//! Adapter-configuration storage kernel for the Morpho Vault V2 reference suite.
//!
//! Mirrors the adapter allowlist, adapter registry pointer, per-adapter force
//! deallocate penalty, and liquidity adapter/data configuration in Morpho Vault
//! V2 (`src/VaultV2.sol`, `src/libraries/ConstantsLib.sol`, and
//! `src/interfaces/IAdapterRegistry.sol`):
//!
//! - `adapters` / `is_adapter` allowlist with deterministic swap-remove
//!   (`add_adapter`, `remove_adapter`, `adapters_len`, `adapter_at`, `is_adapter`)
//! - `adapter_registry` pointer and registry membership enforcement
//!   (`adapter_registry`, `set_adapter_registry`, `require_adapter_in_registry`)
//! - `force_deallocate_penalty` bounded by [`MAX_FORCE_DEALLOCATE_PENALTY`]
//!   (`force_deallocate_penalty`, `set_force_deallocate_penalty`)
//! - `liquidity_adapter` and `liquidity_data` bounded by [`MAX_ACTION_BYTES`]
//!   (`liquidity_adapter`, `liquidity_data`, `set_liquidity_adapter_and_data`)
//!
//! # Trust boundary
//!
//! This module is pure `no_std + alloc` deterministic state management over
//! [`VaultStorage`] and [`AdapterRegistryPort`]. Caller authorization
//! (`curator` / `allocator`) and timelock checks belong to the outer router;
//! this kernel enforces state transitions, bounds, and array invariants only.
//!
//! Following `VaultV2.sol` ("Zero checks are not systematically performed"),
//! `[0u8; 20]` is not rejected as an adapter address in `add_adapter`,
//! `set_force_deallocate_penalty`, or `set_liquidity_adapter_and_data`, and
//! `[0u8; 20]` disables `adapter_registry` or `liquidity_adapter`. Unlike
//! `VaultV2.sol`'s silent no-ops for duplicate adds or missing removes, this
//! kernel explicitly enforces unique bounded membership (`<= MAX_ADAPTERS`)
//! and returns [`VaultError::InvalidInput`] / [`VaultError::NotAdapter`].

use alloc::vec::Vec;

use crate::ports::AdapterRegistryPort;
use crate::storage_codec::{
    array_key, get_address, get_bool, get_bytes, get_bytes32, get_u64, map_key, put_address,
    put_bool, put_bytes, put_bytes32, put_u64, scalar_key, VaultStorage,
};
use crate::types::{
    ensure, Address, Bytes, VaultError, VaultResult, MAX_ACTION_BYTES, MAX_ADAPTERS,
};
use crate::u256::U256;

/// Storage namespace for the adapter-configuration kernel.
pub const MODULE: &str = "adapter";

/// Maximum allowed force-deallocate penalty (`0.02e18` = `2%` in WAD units).
///
/// Mirrors `MAX_FORCE_DEALLOCATE_PENALTY = 0.02e18` in
/// `ConstantsLib.sol`.
pub const MAX_FORCE_DEALLOCATE_PENALTY: U256 = U256::from_u64(20_000_000_000_000_000);

const ZERO_ADDRESS: Address = [0u8; 20];

fn adapters_len_key() -> Vec<u8> {
    scalar_key(MODULE, "adapters_len")
}

fn adapter_slot_key(index: u64) -> Vec<u8> {
    array_key(MODULE, "adapters", index)
}

fn is_adapter_key(adapter: Address) -> Vec<u8> {
    map_key(MODULE, "is_adapter", &adapter)
}

fn adapter_registry_key() -> Vec<u8> {
    scalar_key(MODULE, "adapter_registry")
}

fn force_deallocate_penalty_key(adapter: Address) -> Vec<u8> {
    map_key(MODULE, "force_deallocate_penalty", &adapter)
}

fn liquidity_adapter_key() -> Vec<u8> {
    scalar_key(MODULE, "liquidity_adapter")
}

fn liquidity_data_key() -> Vec<u8> {
    scalar_key(MODULE, "liquidity_data")
}

/// Returns the number of currently allowlisted adapters (`0` when unset).
pub fn adapters_len<S: VaultStorage + ?Sized>(s: &S) -> u64 {
    get_u64(s, &adapters_len_key()).unwrap_or(0)
}

/// Returns the allowlisted adapter at `index`, or [`VaultError::InvalidInput`]
/// when `index >= adapters_len(s)`.
pub fn adapter_at<S: VaultStorage + ?Sized>(s: &S, index: u64) -> VaultResult<Address> {
    let len = get_u64(s, &adapters_len_key())?;
    ensure(index < len, VaultError::InvalidInput)?;
    get_address(s, &adapter_slot_key(index))
}

/// Returns `true` if `adapter` is in the vault's adapter allowlist.
pub fn is_adapter<S: VaultStorage + ?Sized>(s: &S, adapter: Address) -> bool {
    get_bool(s, &is_adapter_key(adapter)).unwrap_or(false)
}

/// Appends `adapter` to the allowlist array and marks `is_adapter[adapter] = true`.
///
/// Mirrors `VaultV2.addAdapter` push ordering and lack of zero-address check,
/// while rejecting duplicates and additions that would exceed [`MAX_ADAPTERS`]
/// with [`VaultError::InvalidInput`]. Caller authorization, timelock, and
/// registry checks are enforced by the outer router.
pub fn add_adapter<S: VaultStorage + ?Sized>(s: &mut S, adapter: Address) -> VaultResult<()> {
    let flag_key = is_adapter_key(adapter);
    ensure(!get_bool(s, &flag_key)?, VaultError::InvalidInput)?;

    let len_key = adapters_len_key();
    let len = get_u64(s, &len_key)?;
    let max_adapters = u64::try_from(MAX_ADAPTERS).map_err(|_| VaultError::CastOverflow)?;
    ensure(len < max_adapters, VaultError::InvalidInput)?;
    let new_len = len.checked_add(1).ok_or(VaultError::ArithmeticOverflow)?;

    put_address(s, &adapter_slot_key(len), adapter)?;
    put_u64(s, &len_key, new_len)?;
    put_bool(s, &flag_key, true)?;
    Ok(())
}

/// Removes `adapter` from the allowlist using swap-with-last removal and marks
/// `is_adapter[adapter] = false`.
///
/// Mirrors `VaultV2.removeAdapter` swap-remove semantics: when removing an
/// element before the tail, the last element moves into the vacated index and
/// the tail slot is popped. Returns [`VaultError::NotAdapter`] if `adapter` is
/// not currently allowlisted.
pub fn remove_adapter<S: VaultStorage + ?Sized>(s: &mut S, adapter: Address) -> VaultResult<()> {
    let flag_key = is_adapter_key(adapter);
    ensure(get_bool(s, &flag_key)?, VaultError::NotAdapter)?;

    let len_key = adapters_len_key();
    let len = get_u64(s, &len_key)?;

    let mut found_idx = None;
    for i in 0..len {
        if get_address(s, &adapter_slot_key(i))? == adapter {
            found_idx = Some(i);
            break;
        }
    }
    let idx = found_idx.ok_or(VaultError::StorageFailure)?;
    let last_idx = len.checked_sub(1).ok_or(VaultError::StorageFailure)?;
    let last_key = adapter_slot_key(last_idx);

    if idx != last_idx {
        let last_addr = get_address(s, &last_key)?;
        put_address(s, &adapter_slot_key(idx), last_addr)?;
    }

    s.del(&last_key);
    put_u64(s, &len_key, last_idx)?;
    put_bool(s, &flag_key, false)?;
    Ok(())
}

/// Returns the configured adapter registry address (`[0u8; 20]` when disabled).
pub fn adapter_registry<S: VaultStorage + ?Sized>(s: &S) -> Address {
    get_address(s, &adapter_registry_key()).unwrap_or(ZERO_ADDRESS)
}

/// Sets the adapter registry address. Passing `[0u8; 20]` disables registry
/// gating.
///
/// Caller authorization, timelock, and retroactive checking of existing
/// adapters against the new registry belong to the outer router.
pub fn set_adapter_registry<S: VaultStorage + ?Sized>(
    s: &mut S,
    new_registry: Address,
) -> VaultResult<()> {
    put_address(s, &adapter_registry_key(), new_registry)
}

/// Verifies that `adapter` is allowlisted and, when `adapter_registry` is
/// non-zero, present in `registry`.
///
/// Returns [`VaultError::NotAdapter`] if `adapter` is not allowlisted, or
/// [`VaultError::NotInAdapterRegistry`] if a non-zero registry is configured
/// and `registry.is_in_registry(adapter)` returns `false`. When the configured
/// registry is `[0u8; 20]`, `registry` is not consulted.
pub fn require_adapter_in_registry<S: VaultStorage + ?Sized, R: AdapterRegistryPort + ?Sized>(
    s: &S,
    registry: &R,
    adapter: Address,
) -> VaultResult<()> {
    ensure(
        get_bool(s, &is_adapter_key(adapter))?,
        VaultError::NotAdapter,
    )?;
    let configured_registry = get_address(s, &adapter_registry_key())?;
    if configured_registry != ZERO_ADDRESS {
        ensure(
            registry.is_in_registry(adapter),
            VaultError::NotInAdapterRegistry,
        )?;
    }
    Ok(())
}

/// Returns the force-deallocate penalty configured for `adapter` (`0` when
/// unset), in WAD units.
pub fn force_deallocate_penalty<S: VaultStorage + ?Sized>(s: &S, adapter: Address) -> U256 {
    get_bytes32(s, &force_deallocate_penalty_key(adapter))
        .map(U256::from_be_bytes)
        .unwrap_or(U256::ZERO)
}

/// Sets the force-deallocate penalty for `adapter`, in WAD units.
///
/// Mirrors `VaultV2.setForceDeallocatePenalty`: rejects values exceeding
/// [`MAX_FORCE_DEALLOCATE_PENALTY`] with [`VaultError::PenaltyTooHigh`], and
/// does not reject `[0u8; 20]` or non-allowlisted adapter addresses.
pub fn set_force_deallocate_penalty<S: VaultStorage + ?Sized>(
    s: &mut S,
    adapter: Address,
    penalty: U256,
) -> VaultResult<()> {
    ensure(
        penalty <= MAX_FORCE_DEALLOCATE_PENALTY,
        VaultError::PenaltyTooHigh,
    )?;
    put_bytes32(
        s,
        &force_deallocate_penalty_key(adapter),
        penalty.to_be_bytes(),
    )
}

/// Returns the configured liquidity adapter address (`[0u8; 20]` when unset).
pub fn liquidity_adapter<S: VaultStorage + ?Sized>(s: &S) -> Address {
    get_address(s, &liquidity_adapter_key()).unwrap_or(ZERO_ADDRESS)
}

/// Returns the configured liquidity adapter calldata (empty when unset).
pub fn liquidity_data<S: VaultStorage + ?Sized>(s: &S) -> Bytes {
    get_bytes(s, &liquidity_data_key()).unwrap_or_default()
}

/// Sets `liquidity_adapter` and `liquidity_data`.
///
/// Validates `data.len() <= MAX_ACTION_BYTES` (returning
/// [`VaultError::InvalidInput`] without mutating storage on oversize input).
/// Mirrors `VaultV2.setLiquidityAdapterAndData`: performs no allowlist or
/// registry check here (whether `liquidity_adapter` is an allowlisted adapter
/// is checked during `allocate` / `deallocate`).
pub fn set_liquidity_adapter_and_data<S: VaultStorage + ?Sized>(
    s: &mut S,
    adapter: Address,
    data: &[u8],
) -> VaultResult<()> {
    ensure(data.len() <= MAX_ACTION_BYTES, VaultError::InvalidInput)?;
    put_address(s, &liquidity_adapter_key(), adapter)?;
    put_bytes(s, &liquidity_data_key(), data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_codec::MemoryStorage;
    use alloc::collections::BTreeSet;
    use alloc::vec;
    use core::cell::Cell;

    fn addr(tag: u8) -> Address {
        let mut out = [0u8; 20];
        out[19] = tag;
        out
    }

    struct MockRegistry {
        allowed: BTreeSet<Address>,
        calls: Cell<usize>,
    }

    impl MockRegistry {
        fn new(adapters: &[Address]) -> Self {
            Self {
                allowed: adapters.iter().copied().collect(),
                calls: Cell::new(0),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.get()
        }
    }

    impl AdapterRegistryPort for MockRegistry {
        fn is_in_registry(&self, adapter: Address) -> bool {
            self.calls.set(self.calls.get() + 1);
            self.allowed.contains(&adapter)
        }
    }

    #[test]
    fn constants_match_morpho_vault_v2_source() {
        assert_eq!(MODULE, "adapter");
        // 0.02e18 = 2% of WAD (1e18).
        assert_eq!(
            MAX_FORCE_DEALLOCATE_PENALTY,
            U256::from_u64(20_000_000_000_000_000)
        );
        assert_eq!(
            MAX_FORCE_DEALLOCATE_PENALTY
                .checked_mul(U256::from_u64(50))
                .unwrap(),
            U256::WAD
        );
    }

    #[test]
    fn defaults_on_empty_storage() {
        let store = MemoryStorage::new();
        let a = addr(0x01);

        assert_eq!(adapters_len(&store), 0);
        assert_eq!(adapter_at(&store, 0), Err(VaultError::InvalidInput));
        assert!(!is_adapter(&store, a));
        assert!(!is_adapter(&store, ZERO_ADDRESS));
        assert_eq!(adapter_registry(&store), ZERO_ADDRESS);
        assert_eq!(force_deallocate_penalty(&store, a), U256::ZERO);
        assert_eq!(liquidity_adapter(&store), ZERO_ADDRESS);
        assert!(liquidity_data(&store).is_empty());
    }

    #[test]
    fn add_and_remove_swap_semantics_middle_last_first_and_readd() {
        let mut store = MemoryStorage::new();
        let a1 = addr(0x01);
        let a2 = addr(0x02);
        let a3 = addr(0x03);
        let a4 = addr(0x04);

        add_adapter(&mut store, a1).unwrap();
        add_adapter(&mut store, a2).unwrap();
        add_adapter(&mut store, a3).unwrap();
        add_adapter(&mut store, a4).unwrap();

        assert_eq!(adapters_len(&store), 4);
        assert_eq!(adapter_at(&store, 0), Ok(a1));
        assert_eq!(adapter_at(&store, 1), Ok(a2));
        assert_eq!(adapter_at(&store, 2), Ok(a3));
        assert_eq!(adapter_at(&store, 3), Ok(a4));
        assert_eq!(adapter_at(&store, 4), Err(VaultError::InvalidInput));
        for a in [a1, a2, a3, a4] {
            assert!(is_adapter(&store, a));
        }
        assert!(!is_adapter(&store, addr(0x05)));

        // Remove middle (a2 at index 1): tail (a4) swaps into index 1 -> [a1, a4, a3].
        remove_adapter(&mut store, a2).unwrap();
        assert_eq!(adapters_len(&store), 3);
        assert_eq!(adapter_at(&store, 0), Ok(a1));
        assert_eq!(adapter_at(&store, 1), Ok(a4));
        assert_eq!(adapter_at(&store, 2), Ok(a3));
        assert_eq!(adapter_at(&store, 3), Err(VaultError::InvalidInput));
        assert_eq!(store.get(&adapter_slot_key(3)), None);
        assert!(!is_adapter(&store, a2));
        assert!(is_adapter(&store, a1));
        assert!(is_adapter(&store, a3));
        assert!(is_adapter(&store, a4));

        // Remove last (a3 at index 2) -> [a1, a4].
        remove_adapter(&mut store, a3).unwrap();
        assert_eq!(adapters_len(&store), 2);
        assert_eq!(adapter_at(&store, 0), Ok(a1));
        assert_eq!(adapter_at(&store, 1), Ok(a4));
        assert_eq!(store.get(&adapter_slot_key(2)), None);
        assert!(!is_adapter(&store, a3));

        // Remove first (a1 at index 0): tail (a4) swaps into index 0 -> [a4].
        remove_adapter(&mut store, a1).unwrap();
        assert_eq!(adapters_len(&store), 1);
        assert_eq!(adapter_at(&store, 0), Ok(a4));
        assert_eq!(store.get(&adapter_slot_key(1)), None);
        assert!(!is_adapter(&store, a1));

        // Remove sole element (a4 at index 0) -> [].
        remove_adapter(&mut store, a4).unwrap();
        assert_eq!(adapters_len(&store), 0);
        assert_eq!(adapter_at(&store, 0), Err(VaultError::InvalidInput));
        assert_eq!(store.get(&adapter_slot_key(0)), None);
        assert!(!is_adapter(&store, a4));

        // Re-adding a previously removed adapter succeeds.
        add_adapter(&mut store, a2).unwrap();
        assert_eq!(adapters_len(&store), 1);
        assert_eq!(adapter_at(&store, 0), Ok(a2));
        assert!(is_adapter(&store, a2));

        // Zero address is allowed by VaultV2.sol ("Zero checks are not systematically performed").
        add_adapter(&mut store, ZERO_ADDRESS).unwrap();
        assert_eq!(adapters_len(&store), 2);
        assert_eq!(adapter_at(&store, 1), Ok(ZERO_ADDRESS));
        assert!(is_adapter(&store, ZERO_ADDRESS));
        remove_adapter(&mut store, ZERO_ADDRESS).unwrap();
        assert_eq!(adapters_len(&store), 1);
        assert!(!is_adapter(&store, ZERO_ADDRESS));
    }

    #[test]
    fn duplicate_add_and_missing_remove_reject_without_mutation() {
        let mut store = MemoryStorage::new();
        let a1 = addr(0x11);
        let missing = addr(0x22);

        // Removing from empty allowlist fails cleanly.
        let before_empty = store.clone();
        assert_eq!(
            remove_adapter(&mut store, missing),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(store, before_empty);

        // Add a1, then attempt duplicate add.
        add_adapter(&mut store, a1).unwrap();
        let snapshot = store.clone();
        assert_eq!(add_adapter(&mut store, a1), Err(VaultError::InvalidInput));
        assert_eq!(store, snapshot);

        // Removing non-existent adapter leaves existing state untouched.
        assert_eq!(
            remove_adapter(&mut store, missing),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(store, snapshot);

        // Removing twice rejects the second call.
        remove_adapter(&mut store, a1).unwrap();
        let after_remove = store.clone();
        assert_eq!(remove_adapter(&mut store, a1), Err(VaultError::NotAdapter));
        assert_eq!(store, after_remove);
    }

    #[test]
    fn add_adapter_enforces_max_adapters_capacity() {
        let mut store = MemoryStorage::new();
        for i in 0..MAX_ADAPTERS {
            let mut a = [0u8; 20];
            a[19] = (i as u8).wrapping_add(1);
            a[18] = (i >> 8) as u8;
            add_adapter(&mut store, a).unwrap();
        }
        assert_eq!(adapters_len(&store), MAX_ADAPTERS as u64);

        let extra = addr(0xFF);
        let at_cap = store.clone();
        assert_eq!(
            add_adapter(&mut store, extra),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(store, at_cap);
        assert!(!is_adapter(&store, extra));

        // Removing one frees a slot so adding `extra` succeeds.
        let middle = adapter_at(&store, 10).unwrap();
        remove_adapter(&mut store, middle).unwrap();
        assert_eq!(adapters_len(&store), (MAX_ADAPTERS - 1) as u64);

        add_adapter(&mut store, extra).unwrap();
        assert_eq!(adapters_len(&store), MAX_ADAPTERS as u64);
        assert_eq!(adapter_at(&store, (MAX_ADAPTERS - 1) as u64), Ok(extra));
        assert!(is_adapter(&store, extra));
    }

    #[test]
    fn adapter_registry_gating_zero_and_nonzero() {
        let mut store = MemoryStorage::new();
        let reg_addr = addr(0xAA);
        let a_in = addr(0x01);
        let a_out = addr(0x02);
        let unlisted = addr(0x03);

        add_adapter(&mut store, a_in).unwrap();
        add_adapter(&mut store, a_out).unwrap();

        let mock = MockRegistry::new(&[a_in, unlisted]);

        // Unlisted adapter always fails with NotAdapter without querying registry.
        assert_eq!(
            require_adapter_in_registry(&store, &mock, unlisted),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(mock.call_count(), 0);

        // Registry zero: any allowlisted adapter passes without consulting registry port.
        assert_eq!(adapter_registry(&store), ZERO_ADDRESS);
        assert_eq!(require_adapter_in_registry(&store, &mock, a_in), Ok(()));
        assert_eq!(require_adapter_in_registry(&store, &mock, a_out), Ok(()));
        assert_eq!(mock.call_count(), 0);

        // Registry nonzero: allowlisted + in registry passes; allowlisted + not in registry fails.
        set_adapter_registry(&mut store, reg_addr).unwrap();
        assert_eq!(adapter_registry(&store), reg_addr);

        assert_eq!(require_adapter_in_registry(&store, &mock, a_in), Ok(()));
        assert_eq!(mock.call_count(), 1);

        assert_eq!(
            require_adapter_in_registry(&store, &mock, a_out),
            Err(VaultError::NotInAdapterRegistry)
        );
        assert_eq!(mock.call_count(), 2);

        // Unlisted adapter still fails with NotAdapter before consulting registry port.
        assert_eq!(
            require_adapter_in_registry(&store, &mock, unlisted),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(mock.call_count(), 2);

        // Clearing registry back to zero disables registry gating again.
        set_adapter_registry(&mut store, ZERO_ADDRESS).unwrap();
        assert_eq!(adapter_registry(&store), ZERO_ADDRESS);
        assert_eq!(require_adapter_in_registry(&store, &mock, a_out), Ok(()));
        assert_eq!(mock.call_count(), 2);

        // Trait-object (`dyn VaultStorage`, `dyn AdapterRegistryPort`) compatibility.
        set_adapter_registry(&mut store, reg_addr).unwrap();
        let dyn_store: &dyn VaultStorage = &store;
        let dyn_reg: &dyn AdapterRegistryPort = &mock;
        assert_eq!(
            require_adapter_in_registry(dyn_store, dyn_reg, a_in),
            Ok(())
        );
        assert_eq!(
            require_adapter_in_registry(dyn_store, dyn_reg, a_out),
            Err(VaultError::NotInAdapterRegistry)
        );
    }

    #[test]
    fn force_deallocate_penalty_max_over_zero_adapter_and_isolation() {
        let mut store = MemoryStorage::new();
        let a1 = addr(0x01);
        let a2 = addr(0x02);

        // Exact max succeeds.
        set_force_deallocate_penalty(&mut store, a1, MAX_FORCE_DEALLOCATE_PENALTY).unwrap();
        assert_eq!(
            force_deallocate_penalty(&store, a1),
            MAX_FORCE_DEALLOCATE_PENALTY
        );
        assert_eq!(force_deallocate_penalty(&store, a2), U256::ZERO);

        // Over max fails with PenaltyTooHigh without mutating stored value.
        let over_one = MAX_FORCE_DEALLOCATE_PENALTY.checked_add(U256::ONE).unwrap();
        let snapshot = store.clone();
        assert_eq!(
            set_force_deallocate_penalty(&mut store, a1, over_one),
            Err(VaultError::PenaltyTooHigh)
        );
        assert_eq!(
            set_force_deallocate_penalty(&mut store, a1, U256::MAX),
            Err(VaultError::PenaltyTooHigh)
        );
        assert_eq!(store, snapshot);
        assert_eq!(
            force_deallocate_penalty(&store, a1),
            MAX_FORCE_DEALLOCATE_PENALTY
        );

        // Resetting to zero and setting non-allowlisted / zero adapter mirrors VaultV2.sol.
        set_force_deallocate_penalty(&mut store, a1, U256::ZERO).unwrap();
        assert_eq!(force_deallocate_penalty(&store, a1), U256::ZERO);

        let mid = U256::from_u64(5_000_000_000_000_000);
        set_force_deallocate_penalty(&mut store, ZERO_ADDRESS, mid).unwrap();
        assert_eq!(force_deallocate_penalty(&store, ZERO_ADDRESS), mid);
        assert_eq!(force_deallocate_penalty(&store, a2), U256::ZERO);
    }

    #[test]
    fn liquidity_adapter_and_data_roundtrip_oversize_and_no_allowlist_check() {
        let mut store = MemoryStorage::new();
        let unlisted_adapter = addr(0x77);
        let other_adapter = addr(0x88);

        // Setting a non-allowlisted adapter succeeds (VaultV2 checks allowlist in allocate/deallocate).
        set_adapter_registry(&mut store, addr(0xCC)).unwrap();
        assert!(!is_adapter(&store, unlisted_adapter));
        let payload = b"market-params-v1";
        set_liquidity_adapter_and_data(&mut store, unlisted_adapter, payload).unwrap();
        assert_eq!(liquidity_adapter(&store), unlisted_adapter);
        assert_eq!(liquidity_data(&store), payload.to_vec());

        // Exact MAX_ACTION_BYTES payload succeeds.
        let exact_max = vec![0xAB; MAX_ACTION_BYTES];
        set_liquidity_adapter_and_data(&mut store, other_adapter, &exact_max).unwrap();
        assert_eq!(liquidity_adapter(&store), other_adapter);
        assert_eq!(liquidity_data(&store), exact_max);

        // Oversize payload (> MAX_ACTION_BYTES) fails atomically without mutating adapter or data.
        let oversize = vec![0xCD; MAX_ACTION_BYTES + 1];
        let snapshot = store.clone();
        assert_eq!(
            set_liquidity_adapter_and_data(&mut store, unlisted_adapter, &oversize),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(store, snapshot);
        assert_eq!(liquidity_adapter(&store), other_adapter);
        assert_eq!(liquidity_data(&store), exact_max);

        // Clearing back to zero address and empty data succeeds.
        set_liquidity_adapter_and_data(&mut store, ZERO_ADDRESS, b"").unwrap();
        assert_eq!(liquidity_adapter(&store), ZERO_ADDRESS);
        assert!(liquidity_data(&store).is_empty());
    }

    #[test]
    fn persistence_in_memory_storage_and_corrupt_storage_rejection() {
        let mut store = MemoryStorage::new();
        let a1 = addr(0x10);
        let a2 = addr(0x20);
        let reg = addr(0x99);
        let pen = U256::from_u64(12_345_678_901_234_567);

        add_adapter(&mut store, a1).unwrap();
        add_adapter(&mut store, a2).unwrap();
        set_adapter_registry(&mut store, reg).unwrap();
        set_force_deallocate_penalty(&mut store, a1, pen).unwrap();
        set_liquidity_adapter_and_data(&mut store, a2, b"liq-data").unwrap();

        // All state persists solely inside MemoryStorage.
        let persisted = store.clone();
        assert!(!persisted.is_empty());
        assert_eq!(adapters_len(&persisted), 2);
        assert_eq!(adapter_at(&persisted, 0), Ok(a1));
        assert_eq!(adapter_at(&persisted, 1), Ok(a2));
        assert!(is_adapter(&persisted, a1));
        assert!(is_adapter(&persisted, a2));
        assert_eq!(adapter_registry(&persisted), reg);
        assert_eq!(force_deallocate_penalty(&persisted, a1), pen);
        assert_eq!(liquidity_adapter(&persisted), a2);
        assert_eq!(liquidity_data(&persisted), b"liq-data".to_vec());

        // Corrupt storage values fail closed on fallible APIs and never panic on total getters.
        let mut corrupt = MemoryStorage::new();
        corrupt.put(&adapters_len_key(), &[0u8; 3]);
        assert_eq!(adapters_len(&corrupt), 0);
        assert_eq!(adapter_at(&corrupt, 0), Err(VaultError::StorageFailure));
        assert_eq!(
            add_adapter(&mut corrupt, a1),
            Err(VaultError::StorageFailure)
        );

        corrupt.clear();
        corrupt.put(&is_adapter_key(a1), &[0x02]);
        assert!(!is_adapter(&corrupt, a1));
        let mock = MockRegistry::new(&[a1]);
        assert_eq!(
            require_adapter_in_registry(&corrupt, &mock, a1),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(mock.call_count(), 0);

        corrupt.clear();
        corrupt.put(&force_deallocate_penalty_key(a1), &[0xFF; 17]);
        assert_eq!(force_deallocate_penalty(&corrupt, a1), U256::ZERO);
    }
}
