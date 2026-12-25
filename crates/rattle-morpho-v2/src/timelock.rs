//! Morpho Vault V2 exact-calldata timelock kernel.
//!
//! # Trust boundary and Morpho Vault V2 alignment
//!
//! Pure `no_std + alloc`, `unsafe`-free, panic-free deterministic state machine
//! over [`VaultStorage`] (`storage_codec`). Performs no host I/O, emits no
//! logs/events, and performs no caller authorization (caller role checks such
//! as `curator` / `sentinel` belong to the outer router).
//!
//! Semantics mirror Morpho Vault V2 (`VaultV2.sol`, `IVaultV2.sol`):
//!
//! - Exact-calldata pending queue (`executable_at` keyed by
//!   `action_key(MODULE, "executable_at", action)` using Keccak-256 over the
//!   entire action byte slice, matching Solidity's
//!   `mapping(bytes data => uint256) public executableAt`).
//! - Special `decreaseTimelock` rule (`VaultV2.sol::submit`): when `action[0..4]`
//!   equals [`DECREASE_TIMELOCK_SELECTOR`] (`bytes4(keccak256("decreaseTimelock(bytes4,uint256)"))`),
//!   the delay is `timelock(action[4..8])` — the current timelock of the target
//!   selector being decreased — rather than `timelock(DECREASE_TIMELOCK_SELECTOR)`.
//! - `DECREASE_TIMELOCK_SELECTOR` is automatically timelocked: [`set_timelock`],
//!   [`increase_timelock`], and [`decrease_timelock`] reject it with
//!   [`VaultError::AutomaticallyTimelocked`], preserving the invariant
//!   `timelock(DECREASE_TIMELOCK_SELECTOR) == 0`, while
//!   [`is_selector_timelocked`] always returns `true` for it.
//! - Abdication (`VaultV2.sol` lines 113–116, `timelocked()`, `abdicate()`):
//!   submitting calldata for an abdicated selector is still permitted (matching
//!   `VaultV2.sol::submit` and `SettersTest.sol::testSetAllocatorAbdicated`),
//!   while [`consume_for_execution`] enforces the exact `VaultV2.sol::timelocked()`
//!   check order: pending exists (`DataNotTimelocked`), then `now >= executable_at`
//!   (`TimelockNotExpired`), then `!abdicated[selector]` (`Abdicated`), and then
//!   deletes the pending record before the curator body executes.
//! - Zero-duration timelocks still require explicit [`submit`] before
//!   [`consume_for_execution`]; once submitted, they are immediately executable
//!   at `now >= submit_time`.

use alloc::vec::Vec;

use crate::storage_codec::{
    action_key, get_bool, get_bytes32, map_key, put_bool, put_bytes32, VaultStorage,
};
use crate::types::{ensure, VaultError, VaultResult, MAX_ACTION_BYTES};
use crate::u256::U256;

/// Storage namespace for the timelock kernel.
pub const MODULE: &str = "timelock";

/// 4-byte EVM selector for `IVaultV2.decreaseTimelock(bytes4,uint256)`.
///
/// Equals `keccak256("decreaseTimelock(bytes4,uint256)")[0..4]`.
pub const DECREASE_TIMELOCK_SELECTOR: [u8; 4] = [0x5c, 0x1a, 0x1a, 0x4f];

const SELECTOR_LEN: usize = 4;
const DECREASE_TIMELOCK_MIN_ACTION_LEN: usize = 8;

const FIELD_TIMELOCK: &str = "timelock";
const FIELD_ABDICATED: &str = "abdicated";
const FIELD_EXECUTABLE_AT: &str = "executable_at";

fn timelock_key(selector: [u8; 4]) -> Vec<u8> {
    map_key(MODULE, FIELD_TIMELOCK, &selector)
}

fn abdicated_key(selector: [u8; 4]) -> Vec<u8> {
    map_key(MODULE, FIELD_ABDICATED, &selector)
}

fn executable_at_key(action: &[u8]) -> Vec<u8> {
    action_key(MODULE, FIELD_EXECUTABLE_AT, action)
}

fn read_u256<S: VaultStorage + ?Sized>(s: &S, key: &[u8]) -> VaultResult<U256> {
    get_bytes32(s, key).map(U256::from_le_bytes)
}

fn write_u256<S: VaultStorage + ?Sized>(s: &mut S, key: &[u8], value: U256) -> VaultResult<()> {
    put_bytes32(s, key, value.to_le_bytes())
}

fn read_pending_executable_at<S: VaultStorage + ?Sized>(
    s: &S,
    key: &[u8],
) -> VaultResult<Option<U256>> {
    match s.get(key) {
        None => Ok(None),
        Some(raw) => {
            let bytes: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::StorageFailure)?;
            Ok(Some(U256::from_le_bytes(bytes)))
        }
    }
}

fn extract_selector(action: &[u8]) -> VaultResult<[u8; 4]> {
    let slice = action
        .get(0..SELECTOR_LEN)
        .ok_or(VaultError::InvalidInput)?;
    slice.try_into().map_err(|_| VaultError::InvalidInput)
}

fn extract_target_selector(action: &[u8]) -> VaultResult<[u8; 4]> {
    let slice = action
        .get(SELECTOR_LEN..DECREASE_TIMELOCK_MIN_ACTION_LEN)
        .ok_or(VaultError::InvalidInput)?;
    slice.try_into().map_err(|_| VaultError::InvalidInput)
}

/// Returns the configured timelock duration for `selector` (`0` when unset or unreadable).
pub fn timelock<S: VaultStorage + ?Sized>(s: &S, selector: [u8; 4]) -> U256 {
    read_u256(s, &timelock_key(selector)).unwrap_or(U256::ZERO)
}

/// Directly sets the timelock duration for `selector`.
///
/// Rejects [`DECREASE_TIMELOCK_SELECTOR`] with [`VaultError::AutomaticallyTimelocked`]
/// because `decreaseTimelock` is automatically timelocked by its target selector
/// and its own `timelock` slot stays `0` (`VaultV2.sol` / Certora `decreaseTimelockTimelock`).
pub fn set_timelock<S: VaultStorage + ?Sized>(
    s: &mut S,
    selector: [u8; 4],
    duration: U256,
) -> VaultResult<()> {
    ensure(
        selector != DECREASE_TIMELOCK_SELECTOR,
        VaultError::AutomaticallyTimelocked,
    )?;
    write_u256(s, &timelock_key(selector), duration)
}

/// Returns the stored `executable_at` timestamp for exact `action` bytes (`0` when absent).
pub fn executable_at<S: VaultStorage + ?Sized>(s: &S, action: &[u8]) -> U256 {
    read_pending_executable_at(s, &executable_at_key(action))
        .ok()
        .flatten()
        .unwrap_or(U256::ZERO)
}

/// Returns `true` if exact `action` bytes currently have a pending timelock submission.
pub fn is_pending<S: VaultStorage + ?Sized>(s: &S, action: &[u8]) -> bool {
    matches!(
        read_pending_executable_at(s, &executable_at_key(action)),
        Ok(Some(_))
    )
}

/// Submits exact `action` calldata into the timelock queue at timestamp `now`.
///
/// Mirrors `VaultV2.sol::submit`:
/// - Rejects `action.len() < 4` or `action.len() > MAX_ACTION_BYTES` with
///   [`VaultError::InvalidInput`].
/// - When `action[0..4] == DECREASE_TIMELOCK_SELECTOR`, requires `action.len() >= 8`
///   (else [`VaultError::InvalidInput`]) and uses `timelock(action[4..8])`;
///   otherwise uses `timelock(action[0..4])`.
/// - Rejects duplicate pending actions with [`VaultError::DataAlreadyPending`].
/// - Computes `now + duration` with checked arithmetic, returning
///   [`VaultError::ArithmeticOverflow`] on overflow without mutating storage.
/// - Does not reject abdicated selectors at submission time (matching
///   `VaultV2.sol` lines 115 & 310–321); abdication is enforced at execution in
///   [`consume_for_execution`].
pub fn submit<S: VaultStorage + ?Sized>(s: &mut S, action: &[u8], now: U256) -> VaultResult<()> {
    ensure(action.len() <= MAX_ACTION_BYTES, VaultError::InvalidInput)?;
    let selector = extract_selector(action)?;
    let duration_selector = if selector == DECREASE_TIMELOCK_SELECTOR {
        extract_target_selector(action)?
    } else {
        selector
    };

    let key = executable_at_key(action);
    ensure(
        read_pending_executable_at(s, &key)?.is_none(),
        VaultError::DataAlreadyPending,
    )?;

    let duration = read_u256(s, &timelock_key(duration_selector))?;
    let exec_at = now.checked_add(duration)?;
    write_u256(s, &key, exec_at)
}

/// Revokes a pending timelocked action, removing its `executable_at` entry.
///
/// Mirrors `VaultV2.sol::revoke`: fails with [`VaultError::DataNotTimelocked`]
/// when `action` is not pending, and with [`VaultError::InvalidInput`] if
/// `action.len() > MAX_ACTION_BYTES`.
pub fn revoke<S: VaultStorage + ?Sized>(s: &mut S, action: &[u8]) -> VaultResult<()> {
    ensure(action.len() <= MAX_ACTION_BYTES, VaultError::InvalidInput)?;
    let key = executable_at_key(action);
    ensure(
        read_pending_executable_at(s, &key)?.is_some(),
        VaultError::DataNotTimelocked,
    )?;
    s.del(&key);
    Ok(())
}

/// Validates and consumes a pending timelocked action before executing its target.
///
/// Mirrors `VaultV2.sol::timelocked()` (lines 323–331) in exact check order:
/// 1. Validates `4 <= action.len() <= MAX_ACTION_BYTES` (`InvalidInput`).
/// 2. Requires a pending submission for the exact `action` bytes (`DataNotTimelocked`).
/// 3. Requires `now >= executable_at` (`TimelockNotExpired`).
/// 4. Requires `!abdicated[action[0..4]]` (`Abdicated`).
/// 5. Deletes the pending entry before returning `Ok(())`, mirroring
///    `VaultV2.sol` clearing `executableAt[msg.data] = 0` before the curator
///    function body executes.
pub fn consume_for_execution<S: VaultStorage + ?Sized>(
    s: &mut S,
    action: &[u8],
    now: U256,
) -> VaultResult<()> {
    ensure(action.len() <= MAX_ACTION_BYTES, VaultError::InvalidInput)?;
    let selector = extract_selector(action)?;
    let key = executable_at_key(action);

    let exec_at = read_pending_executable_at(s, &key)?.ok_or(VaultError::DataNotTimelocked)?;
    ensure(now >= exec_at, VaultError::TimelockNotExpired)?;
    ensure(
        !get_bool(s, &abdicated_key(selector))?,
        VaultError::Abdicated,
    )?;

    s.del(&key);
    Ok(())
}

/// Permanently abdicates `selector` so future executions fail with [`VaultError::Abdicated`].
///
/// Mirrors `VaultV2.sol::abdicate`: idempotent and permitted for any selector
/// (including [`DECREASE_TIMELOCK_SELECTOR`]).
pub fn abdicate<S: VaultStorage + ?Sized>(s: &mut S, selector: [u8; 4]) -> VaultResult<()> {
    put_bool(s, &abdicated_key(selector), true)
}

/// Returns `true` if `selector` has been abdicated (`false` when unset or unreadable).
pub fn is_abdicated<S: VaultStorage + ?Sized>(s: &S, selector: [u8; 4]) -> bool {
    get_bool(s, &abdicated_key(selector)).unwrap_or(false)
}

/// Increases `selector`'s timelock duration to `new_duration` (equal duration allowed).
///
/// Mirrors `VaultV2.sol::increaseTimelock`:
/// - Rejects [`DECREASE_TIMELOCK_SELECTOR`] with [`VaultError::AutomaticallyTimelocked`].
/// - Rejects `new_duration < timelock(selector)` with [`VaultError::TimelockNotIncreasing`].
pub fn increase_timelock<S: VaultStorage + ?Sized>(
    s: &mut S,
    selector: [u8; 4],
    new_duration: U256,
) -> VaultResult<()> {
    ensure(
        selector != DECREASE_TIMELOCK_SELECTOR,
        VaultError::AutomaticallyTimelocked,
    )?;
    let current = read_u256(s, &timelock_key(selector))?;
    ensure(new_duration >= current, VaultError::TimelockNotIncreasing)?;
    set_timelock(s, selector, new_duration)
}

/// Decreases `selector`'s timelock duration to `new_duration` (equal duration allowed).
///
/// Mirrors `VaultV2.sol::decreaseTimelock`:
/// - Rejects [`DECREASE_TIMELOCK_SELECTOR`] with [`VaultError::AutomaticallyTimelocked`].
/// - Rejects `new_duration > timelock(selector)` with [`VaultError::TimelockNotDecreasing`].
pub fn decrease_timelock<S: VaultStorage + ?Sized>(
    s: &mut S,
    selector: [u8; 4],
    new_duration: U256,
) -> VaultResult<()> {
    ensure(
        selector != DECREASE_TIMELOCK_SELECTOR,
        VaultError::AutomaticallyTimelocked,
    )?;
    let current = read_u256(s, &timelock_key(selector))?;
    ensure(new_duration <= current, VaultError::TimelockNotDecreasing)?;
    set_timelock(s, selector, new_duration)
}

/// Returns `true` if `selector` carries a non-zero timelock delay or is
/// automatically timelocked ([`DECREASE_TIMELOCK_SELECTOR`]).
///
/// Ordinary selectors with `timelock(selector) == 0` return `false` (they still
/// require `submit` before execution, but execute with zero delay at the same
/// timestamp). [`DECREASE_TIMELOCK_SELECTOR`] always returns `true` even though
/// its own `timelock` slot is `0`, mirroring `VaultV2.sol`'s automatic timelock.
pub fn is_selector_timelocked<S: VaultStorage + ?Sized>(s: &S, selector: [u8; 4]) -> bool {
    selector == DECREASE_TIMELOCK_SELECTOR || !timelock(s, selector).is_zero()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keccak256;
    use crate::storage_codec::MemoryStorage;
    use crate::types::Bytes;
    use alloc::vec;

    const SEL_SET_ALLOCATOR: [u8; 4] = [0xb1, 0x92, 0xa8, 0x4a]; // setIsAllocator(address,bool)
    const SEL_ADD_ADAPTER: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
    const SEL_REMOVE_ADAPTER: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

    fn encode_action(selector: [u8; 4], payload: &[u8]) -> Bytes {
        let mut out = Vec::with_capacity(4 + payload.len());
        out.extend_from_slice(&selector);
        out.extend_from_slice(payload);
        out
    }

    /// Canonical 68-byte ABI encoding of `decreaseTimelock(bytes4 selector, uint256 newDuration)`.
    fn encode_decrease_timelock_call(target_selector: [u8; 4], new_duration: U256) -> Bytes {
        let mut out = Vec::with_capacity(68);
        out.extend_from_slice(&DECREASE_TIMELOCK_SELECTOR);
        out.extend_from_slice(&target_selector);
        out.extend_from_slice(&[0u8; 28]); // bytes4 right-padded to 32 bytes
        out.extend_from_slice(&new_duration.to_be_bytes());
        out
    }

    #[test]
    fn decrease_timelock_selector_is_pinned_to_vault_v2_signature() {
        let digest = keccak256(b"decreaseTimelock(bytes4,uint256)");
        assert_eq!(DECREASE_TIMELOCK_SELECTOR, digest[0..4]);
        assert_eq!(DECREASE_TIMELOCK_SELECTOR, [0x5c, 0x1a, 0x1a, 0x4f]);

        // Pin against the mismatched 1-arg signature to prevent regression.
        let wrong_digest = keccak256(b"decreaseTimelock(uint256)");
        assert_ne!(DECREASE_TIMELOCK_SELECTOR, wrong_digest[0..4]);

        // Verify test helper selector matches keccak256 too.
        assert_eq!(
            SEL_SET_ALLOCATOR,
            keccak256(b"setIsAllocator(address,bool)")[0..4]
        );
    }

    #[test]
    fn submit_pending_expiry_and_consume_lifecycle() {
        let mut store = MemoryStorage::new();
        let action = encode_action(SEL_SET_ALLOCATOR, &[0x01; 64]);

        // Defaults before submission.
        assert_eq!(timelock(&store, SEL_SET_ALLOCATOR), U256::ZERO);
        assert_eq!(executable_at(&store, &action), U256::ZERO);
        assert!(!is_pending(&store, &action));
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(100)),
            Err(VaultError::DataNotTimelocked)
        );

        // Configure a 3600s timelock and submit at t = 1000.
        increase_timelock(&mut store, SEL_SET_ALLOCATOR, U256::from_u64(3_600)).unwrap();
        submit(&mut store, &action, U256::from_u64(1_000)).unwrap();
        assert!(is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::from_u64(4_600));

        // Duplicate submit fails with DataAlreadyPending without shifting executable_at.
        assert_eq!(
            submit(&mut store, &action, U256::from_u64(2_000)),
            Err(VaultError::DataAlreadyPending)
        );
        assert_eq!(executable_at(&store, &action), U256::from_u64(4_600));

        // Before expiry: TimelockNotExpired, pending record remains intact.
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(4_599)),
            Err(VaultError::TimelockNotExpired)
        );
        assert!(is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::from_u64(4_600));

        // Exact expiry boundary (now == executable_at): succeeds and deletes pending record.
        consume_for_execution(&mut store, &action, U256::from_u64(4_600)).unwrap();
        assert!(!is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::ZERO);

        // Replay fails immediately with DataNotTimelocked.
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(4_600)),
            Err(VaultError::DataNotTimelocked)
        );

        // Re-submitting after consumption works and can be consumed strictly after expiry.
        submit(&mut store, &action, U256::from_u64(5_000)).unwrap();
        assert_eq!(executable_at(&store, &action), U256::from_u64(8_600));
        consume_for_execution(&mut store, &action, U256::from_u64(10_000)).unwrap();
        assert!(!is_pending(&store, &action));
    }

    #[test]
    fn exact_action_bytes_mismatch_and_padding_isolation() {
        let mut store = MemoryStorage::new();
        increase_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(60)).unwrap();

        let action = encode_action(SEL_ADD_ADAPTER, &[0x10; 32]);
        let mut bit_flipped = action.clone();
        bit_flipped[35] ^= 0x01;
        let mut extra_zero_padding = action.clone();
        extra_zero_padding.push(0x00);
        let different_selector = encode_action(SEL_REMOVE_ADAPTER, &[0x10; 32]);

        submit(&mut store, &action, U256::from_u64(100)).unwrap();
        assert!(is_pending(&store, &action));

        for other in [&bit_flipped, &extra_zero_padding, &different_selector] {
            assert!(!is_pending(&store, other));
            assert_eq!(executable_at(&store, other), U256::ZERO);
            assert_eq!(
                consume_for_execution(&mut store, other, U256::from_u64(200)),
                Err(VaultError::DataNotTimelocked)
            );
            assert_eq!(
                revoke(&mut store, other),
                Err(VaultError::DataNotTimelocked)
            );
        }

        // Original exact action is untouched and still executable.
        assert!(is_pending(&store, &action));
        consume_for_execution(&mut store, &action, U256::from_u64(160)).unwrap();
        assert!(!is_pending(&store, &action));
    }

    #[test]
    fn revoke_removes_pending_and_rejects_absent() {
        let mut store = MemoryStorage::new();
        let action = encode_action(SEL_ADD_ADAPTER, &[0x55; 32]);

        assert_eq!(
            revoke(&mut store, &action),
            Err(VaultError::DataNotTimelocked)
        );
        // Short non-pending slice also fails with DataNotTimelocked (matching VaultV2.sol).
        assert_eq!(revoke(&mut store, &[]), Err(VaultError::DataNotTimelocked));

        increase_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(120)).unwrap();
        submit(&mut store, &action, U256::from_u64(500)).unwrap();
        assert!(is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::from_u64(620));

        revoke(&mut store, &action).unwrap();
        assert!(!is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::ZERO);

        // Revoking again or consuming after revoke fails with DataNotTimelocked.
        assert_eq!(
            revoke(&mut store, &action),
            Err(VaultError::DataNotTimelocked)
        );
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(1_000)),
            Err(VaultError::DataNotTimelocked)
        );

        // Re-submission succeeds after revocation.
        submit(&mut store, &action, U256::from_u64(700)).unwrap();
        assert_eq!(executable_at(&store, &action), U256::from_u64(820));
    }

    #[test]
    fn submit_revoke_and_consume_reject_invalid_action_lengths() {
        let mut store = MemoryStorage::new();
        let now = U256::from_u64(1_000);

        // Action shorter than 4-byte selector is rejected on submit and consume.
        for len in 0..4 {
            let short = vec![0xAB; len];
            assert_eq!(
                submit(&mut store, &short, now),
                Err(VaultError::InvalidInput)
            );
            assert_eq!(
                consume_for_execution(&mut store, &short, now),
                Err(VaultError::InvalidInput)
            );
        }

        // decreaseTimelock requires at least 8 bytes (selector + target selector in bytes 4..8).
        for extra in 0..4 {
            let mut short_dec = Vec::with_capacity(4 + extra);
            short_dec.extend_from_slice(&DECREASE_TIMELOCK_SELECTOR);
            short_dec.extend(core::iter::repeat_n(0x11, extra));
            assert_eq!(
                submit(&mut store, &short_dec, now),
                Err(VaultError::InvalidInput)
            );
        }

        // Exact MAX_ACTION_BYTES is accepted; MAX_ACTION_BYTES + 1 is rejected everywhere.
        let mut max_ok = vec![0u8; MAX_ACTION_BYTES];
        max_ok[0..4].copy_from_slice(&SEL_ADD_ADAPTER);
        submit(&mut store, &max_ok, now).unwrap();
        assert!(is_pending(&store, &max_ok));
        revoke(&mut store, &max_ok).unwrap();

        let mut too_big = vec![0u8; MAX_ACTION_BYTES + 1];
        too_big[0..4].copy_from_slice(&SEL_ADD_ADAPTER);
        assert_eq!(
            submit(&mut store, &too_big, now),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(revoke(&mut store, &too_big), Err(VaultError::InvalidInput));
        assert_eq!(
            consume_for_execution(&mut store, &too_big, now),
            Err(VaultError::InvalidInput)
        );
    }

    #[test]
    fn decrease_timelock_uses_target_selector_duration() {
        let mut store = MemoryStorage::new();
        let seven_days = U256::from_u64(7 * 86_400);
        let one_day = U256::from_u64(86_400);

        increase_timelock(&mut store, SEL_ADD_ADAPTER, seven_days).unwrap();
        increase_timelock(&mut store, SEL_REMOVE_ADAPTER, one_day).unwrap();
        assert_eq!(timelock(&store, DECREASE_TIMELOCK_SELECTOR), U256::ZERO);

        // Full 68-byte ABI calldata for decreaseTimelock(SEL_ADD_ADAPTER, one_day).
        let call_add = encode_decrease_timelock_call(SEL_ADD_ADAPTER, one_day);
        assert_eq!(call_add.len(), 68);

        let now = U256::from_u64(10_000);
        submit(&mut store, &call_add, now).unwrap();
        let expected_exec = now.checked_add(seven_days).unwrap();
        assert_eq!(executable_at(&store, &call_add), expected_exec);

        // Cannot execute after 1 day (other selector's delay) or at 7 days - 1s.
        assert_eq!(
            consume_for_execution(&mut store, &call_add, now.checked_add(one_day).unwrap()),
            Err(VaultError::TimelockNotExpired)
        );
        assert_eq!(
            consume_for_execution(
                &mut store,
                &call_add,
                expected_exec.checked_sub(U256::ONE).unwrap()
            ),
            Err(VaultError::TimelockNotExpired)
        );

        // Executes at exactly now + timelock[SEL_ADD_ADAPTER], then decreases timelock.
        consume_for_execution(&mut store, &call_add, expected_exec).unwrap();
        decrease_timelock(&mut store, SEL_ADD_ADAPTER, one_day).unwrap();
        assert_eq!(timelock(&store, SEL_ADD_ADAPTER), one_day);

        // Minimal 8-byte payload [DECREASE_TIMELOCK_SELECTOR || target_selector] also works.
        let mut compact = Vec::with_capacity(8);
        compact.extend_from_slice(&DECREASE_TIMELOCK_SELECTOR);
        compact.extend_from_slice(&SEL_REMOVE_ADAPTER);
        submit(&mut store, &compact, now).unwrap();
        assert_eq!(
            executable_at(&store, &compact),
            now.checked_add(one_day).unwrap()
        );

        // decreaseTimelock targeting DECREASE_TIMELOCK_SELECTOR itself looks up
        // timelock[DECREASE_TIMELOCK_SELECTOR] == 0 (matching SettersTest.sol),
        // even though executing decrease_timelock on it later fails AutomaticallyTimelocked.
        let self_target = encode_decrease_timelock_call(DECREASE_TIMELOCK_SELECTOR, U256::ZERO);
        submit(&mut store, &self_target, now).unwrap();
        assert_eq!(executable_at(&store, &self_target), now);
    }

    #[test]
    fn abdication_blocks_execution_in_exact_vault_v2_order() {
        let mut store = MemoryStorage::new();
        let action = encode_action(SEL_SET_ALLOCATOR, &[0x22; 64]);
        let other_action = encode_action(SEL_ADD_ADAPTER, &[0x22; 32]);

        increase_timelock(&mut store, SEL_SET_ALLOCATOR, U256::from_u64(100)).unwrap();

        assert!(!is_abdicated(&store, SEL_SET_ALLOCATOR));
        abdicate(&mut store, SEL_SET_ALLOCATOR).unwrap();
        assert!(is_abdicated(&store, SEL_SET_ALLOCATOR));
        // Idempotent no-op.
        abdicate(&mut store, SEL_SET_ALLOCATOR).unwrap();
        assert!(is_abdicated(&store, SEL_SET_ALLOCATOR));

        // 1. No pending data => DataNotTimelocked before Abdicated
        //    (matches SettersTest.sol::testSetAllocatorAbdicated).
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(1_000)),
            Err(VaultError::DataNotTimelocked)
        );

        // 2. Submitting an abdicated selector succeeds (VaultV2.sol line 115 & 310-321).
        submit(&mut store, &action, U256::from_u64(1_000)).unwrap();
        assert!(is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::from_u64(1_100));

        // 3. Before expiry => TimelockNotExpired checked before Abdicated (VaultV2.sol lines 327-328).
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(1_050)),
            Err(VaultError::TimelockNotExpired)
        );
        assert!(is_pending(&store, &action));

        // 4. At/after expiry => Abdicated; pending record is not cleared on failure.
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(1_100)),
            Err(VaultError::Abdicated)
        );
        assert!(is_pending(&store, &action));

        // 5. Pending abdicated action can still be revoked.
        revoke(&mut store, &action).unwrap();
        assert!(!is_pending(&store, &action));

        // 6. Unrelated selectors remain unaffected.
        assert!(!is_abdicated(&store, SEL_ADD_ADAPTER));
        submit(&mut store, &other_action, U256::from_u64(1_000)).unwrap();
        consume_for_execution(&mut store, &other_action, U256::from_u64(1_000)).unwrap();

        // 7. Abdicating DECREASE_TIMELOCK_SELECTOR itself is allowed and blocks its execution.
        let dec_call = encode_decrease_timelock_call(SEL_ADD_ADAPTER, U256::ZERO);
        submit(&mut store, &dec_call, U256::from_u64(1_000)).unwrap();
        abdicate(&mut store, DECREASE_TIMELOCK_SELECTOR).unwrap();
        assert!(is_abdicated(&store, DECREASE_TIMELOCK_SELECTOR));
        assert_eq!(
            consume_for_execution(&mut store, &dec_call, U256::from_u64(1_000)),
            Err(VaultError::Abdicated)
        );
    }

    #[test]
    fn increase_decrease_and_set_timelock_rules_and_error_variants() {
        let mut store = MemoryStorage::new();

        // DECREASE_TIMELOCK_SELECTOR is rejected by increase, decrease, and set_timelock.
        assert_eq!(
            increase_timelock(&mut store, DECREASE_TIMELOCK_SELECTOR, U256::from_u64(1)),
            Err(VaultError::AutomaticallyTimelocked)
        );
        assert_eq!(
            increase_timelock(&mut store, DECREASE_TIMELOCK_SELECTOR, U256::ZERO),
            Err(VaultError::AutomaticallyTimelocked)
        );
        assert_eq!(
            decrease_timelock(&mut store, DECREASE_TIMELOCK_SELECTOR, U256::ZERO),
            Err(VaultError::AutomaticallyTimelocked)
        );
        assert_eq!(
            set_timelock(&mut store, DECREASE_TIMELOCK_SELECTOR, U256::from_u64(10)),
            Err(VaultError::AutomaticallyTimelocked)
        );
        assert_eq!(timelock(&store, DECREASE_TIMELOCK_SELECTOR), U256::ZERO);

        // Increase from 0 -> 0 (allowed no-op) -> 500 -> 500 (allowed no-op).
        increase_timelock(&mut store, SEL_ADD_ADAPTER, U256::ZERO).unwrap();
        increase_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(500)).unwrap();
        assert_eq!(timelock(&store, SEL_ADD_ADAPTER), U256::from_u64(500));
        increase_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(500)).unwrap();

        // Strictly smaller duration fails TimelockNotIncreasing without mutating state.
        assert_eq!(
            increase_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(499)),
            Err(VaultError::TimelockNotIncreasing)
        );
        assert_eq!(timelock(&store, SEL_ADD_ADAPTER), U256::from_u64(500));

        // Strictly larger duration fails TimelockNotDecreasing without mutating state.
        assert_eq!(
            decrease_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(501)),
            Err(VaultError::TimelockNotDecreasing)
        );
        assert_eq!(timelock(&store, SEL_ADD_ADAPTER), U256::from_u64(500));

        // Equal and strictly smaller decrease (down to 0) succeed.
        decrease_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(500)).unwrap();
        decrease_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(200)).unwrap();
        assert_eq!(timelock(&store, SEL_ADD_ADAPTER), U256::from_u64(200));
        decrease_timelock(&mut store, SEL_ADD_ADAPTER, U256::ZERO).unwrap();
        assert_eq!(timelock(&store, SEL_ADD_ADAPTER), U256::ZERO);

        // Direct set_timelock allows arbitrary transitions for non-decreaseTimelock selectors,
        // and already-submitted actions keep their initial executable_at (VaultV2.sol line 419).
        set_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(10)).unwrap();
        let action = encode_action(SEL_ADD_ADAPTER, &[0x33; 32]);
        submit(&mut store, &action, U256::from_u64(100)).unwrap();
        assert_eq!(executable_at(&store, &action), U256::from_u64(110));

        increase_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(10_000)).unwrap();
        consume_for_execution(&mut store, &action, U256::from_u64(110)).unwrap();
    }

    #[test]
    fn zero_timelock_and_automatic_selector_behavior() {
        let mut store = MemoryStorage::new();

        // Ordinary selector starts at 0 => not delay-timelocked; decreaseTimelock is always automatic.
        assert!(!is_selector_timelocked(&store, SEL_ADD_ADAPTER));
        assert!(is_selector_timelocked(&store, DECREASE_TIMELOCK_SELECTOR));

        increase_timelock(&mut store, SEL_ADD_ADAPTER, U256::ONE).unwrap();
        assert!(is_selector_timelocked(&store, SEL_ADD_ADAPTER));

        decrease_timelock(&mut store, SEL_ADD_ADAPTER, U256::ZERO).unwrap();
        assert!(!is_selector_timelocked(&store, SEL_ADD_ADAPTER));
        assert!(is_selector_timelocked(&store, DECREASE_TIMELOCK_SELECTOR));

        // Zero timelock still requires explicit submit before consume_for_execution,
        // and executes immediately at the same timestamp (both now > 0 and synthetic now == 0).
        let action = encode_action(SEL_ADD_ADAPTER, &[0x44; 32]);
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(50)),
            Err(VaultError::DataNotTimelocked)
        );
        submit(&mut store, &action, U256::from_u64(50)).unwrap();
        assert!(is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::from_u64(50));
        consume_for_execution(&mut store, &action, U256::from_u64(50)).unwrap();
        assert!(!is_pending(&store, &action));

        // Synthetic now = 0 with duration = 0: presence tracks pending cleanly without sentinel clash.
        submit(&mut store, &action, U256::ZERO).unwrap();
        assert!(is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::ZERO);
        assert_eq!(
            submit(&mut store, &action, U256::ZERO),
            Err(VaultError::DataAlreadyPending)
        );
        consume_for_execution(&mut store, &action, U256::ZERO).unwrap();
        assert!(!is_pending(&store, &action));
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::ZERO),
            Err(VaultError::DataNotTimelocked)
        );
    }

    #[test]
    fn submit_checked_addition_overflow_and_max_boundary() {
        let mut store = MemoryStorage::new();
        let action = encode_action(SEL_ADD_ADAPTER, &[0x77; 32]);

        // VaultV2.sol line 309: timelock = type(uint256).max overflows for any now >= 1.
        set_timelock(&mut store, SEL_ADD_ADAPTER, U256::MAX).unwrap();
        assert_eq!(
            submit(&mut store, &action, U256::ONE),
            Err(VaultError::ArithmeticOverflow)
        );
        assert!(!is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::ZERO);

        // Overflow also surfaces on decreaseTimelock targeting the maxed selector.
        let dec_call = encode_decrease_timelock_call(SEL_ADD_ADAPTER, U256::ZERO);
        assert_eq!(
            submit(&mut store, &dec_call, U256::from_u64(42)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert!(!is_pending(&store, &dec_call));

        // Boundary: now + duration == U256::MAX succeeds; now + duration == U256::MAX + 1 overflows.
        let ten = U256::from_u64(10);
        set_timelock(&mut store, SEL_ADD_ADAPTER, ten).unwrap();
        let max_minus_10 = U256::MAX.checked_sub(ten).unwrap();
        let max_minus_9 = max_minus_10.checked_add(U256::ONE).unwrap();

        assert_eq!(
            submit(&mut store, &action, max_minus_9),
            Err(VaultError::ArithmeticOverflow)
        );
        assert!(!is_pending(&store, &action));

        submit(&mut store, &action, max_minus_10).unwrap();
        assert_eq!(executable_at(&store, &action), U256::MAX);
        assert_eq!(
            consume_for_execution(
                &mut store,
                &action,
                U256::MAX.checked_sub(U256::ONE).unwrap()
            ),
            Err(VaultError::TimelockNotExpired)
        );
        consume_for_execution(&mut store, &action, U256::MAX).unwrap();
        assert!(!is_pending(&store, &action));
    }

    #[test]
    fn corrupted_storage_fails_closed_and_dyn_storage_works() {
        let mut store = MemoryStorage::new();
        let action = encode_action(SEL_ADD_ADAPTER, &[0x99; 32]);

        // Corrupt timelock value -> infallible view defaults to 0; fallible paths fail closed.
        store.put(&timelock_key(SEL_ADD_ADAPTER), &[0xFF; 7]);
        assert_eq!(timelock(&store, SEL_ADD_ADAPTER), U256::ZERO);
        assert_eq!(
            submit(&mut store, &action, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            increase_timelock(&mut store, SEL_ADD_ADAPTER, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            decrease_timelock(&mut store, SEL_ADD_ADAPTER, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        store.del(&timelock_key(SEL_ADD_ADAPTER));

        // Corrupt executable_at entry -> infallible views safe; submit/revoke/consume fail closed.
        store.put(&executable_at_key(&action), &[0xAA; 5]);
        assert!(!is_pending(&store, &action));
        assert_eq!(executable_at(&store, &action), U256::ZERO);
        assert_eq!(
            submit(&mut store, &action, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(revoke(&mut store, &action), Err(VaultError::StorageFailure));
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        store.del(&executable_at_key(&action));

        // Corrupt abdicated bool -> consume fails closed with StorageFailure without deleting pending.
        submit(&mut store, &action, U256::from_u64(10)).unwrap();
        store.put(&abdicated_key(SEL_ADD_ADAPTER), &[0x02]);
        assert!(!is_abdicated(&store, SEL_ADD_ADAPTER));
        assert_eq!(
            consume_for_execution(&mut store, &action, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        assert!(is_pending(&store, &action));
        store.del(&abdicated_key(SEL_ADD_ADAPTER));

        // Trait-object (`dyn VaultStorage`) compatibility across read/write API.
        let dyn_store: &mut dyn VaultStorage = &mut store;
        consume_for_execution(dyn_store, &action, U256::from_u64(10)).unwrap();
        set_timelock(dyn_store, SEL_ADD_ADAPTER, U256::from_u64(30)).unwrap();
        assert_eq!(timelock(dyn_store, SEL_ADD_ADAPTER), U256::from_u64(30));
        assert!(is_selector_timelocked(dyn_store, SEL_ADD_ADAPTER));
    }
}
