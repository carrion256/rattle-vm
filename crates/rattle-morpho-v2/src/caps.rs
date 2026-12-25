//! Id-keyed allocation and cap-invariant kernel for the Morpho Vault V2
//! reference suite.
//!
//! Mirrors the per-id `Caps` storage layout, cap setters, transient
//! `firstTotalAssets` latch, and allocation-update cap enforcement in Morpho
//! Vault V2 (`src/VaultV2.sol` and `src/interfaces/IVaultV2.sol`):
//!
//! - `allocation(id)`, `absolute_cap(id)`, `relative_cap(id)`, `caps(id)`
//! - `first_total_assets()`, `set_first_total_assets_if_unset(total_assets)`
//! - `increase_absolute_cap(id, new_cap)`, `decrease_absolute_cap(id, new_cap)`
//! - `increase_relative_cap(id, new_cap)`, `decrease_relative_cap(id, new_cap)`
//! - `require_relative_cap_ok(id)`
//! - `update_allocation(ids, change)`
//!
//! # Trust boundary
//!
//! This module is pure `no_std + alloc` deterministic state logic over
//! [`VaultStorage`]. Caller authorization (`curator`, `sentinel`, `allocator`)
//! and curator timelock enforcement belong to the outer router; this kernel
//! enforces numeric bounds, monotonicity, and atomic cap invariants only.
//!
//! All `U256` values are stored as 32-byte big-endian words via
//! `storage_codec`. Following `VaultV2.sol`:
//!
//! - Cap setters enforce monotonicity (`>=` for increase, `<=` for decrease),
//!   `uint128` width for `absoluteCap` (`CastOverflow`), and `<= WAD` for
//!   `relativeCap` (`RelativeCapAboveOne`). No-ops (`new == current`) are
//!   allowed, `decrease_absolute_cap` / `decrease_relative_cap` may lower a
//!   cap to `0` or below current `allocation`, and setters do not re-check
//!   existing `allocation`.
//! - Allocation updates (`update_allocation`) mirror `VaultV2.allocateInternal`:
//!   for each `id` in slice order (including duplicate ids), the signed delta is
//!   applied to the running allocation with checked arithmetic
//!   (`ArithmeticOverflow` on underflow/overflow), then `absoluteCap > 0`
//!   (`ZeroAbsoluteCap`), `allocation <= absoluteCap` (`AbsoluteCapExceeded`),
//!   and `relativeCap == WAD || allocation <= floor(firstTotalAssets * relativeCap / WAD)`
//!   (`RelativeCapExceeded`, with `RelativeCapAboveOne` if stored
//!   `relativeCap > WAD`) are enforced against the updated allocation. Writes
//!   are staged in a deterministic `BTreeMap` and committed only if every entry
//!   passes, guaranteeing zero partial writes on error.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::storage_codec::{get_bytes32, map_key, put_bytes32, scalar_key, VaultStorage};
use crate::types::{ensure, Bytes32, VaultError, VaultResult};
use crate::u256::{I256, U256};

/// Storage namespace for the caps kernel.
pub const MODULE: &str = "caps";

const FIELD_ALLOCATION: &str = "allocation";
const FIELD_ABSOLUTE_CAP: &str = "absolute_cap";
const FIELD_RELATIVE_CAP: &str = "relative_cap";
const FIELD_FIRST_TOTAL_ASSETS: &str = "first_total_assets";

fn allocation_key(id: Bytes32) -> Vec<u8> {
    map_key(MODULE, FIELD_ALLOCATION, &id)
}

fn absolute_cap_key(id: Bytes32) -> Vec<u8> {
    map_key(MODULE, FIELD_ABSOLUTE_CAP, &id)
}

fn relative_cap_key(id: Bytes32) -> Vec<u8> {
    map_key(MODULE, FIELD_RELATIVE_CAP, &id)
}

fn first_total_assets_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_FIRST_TOTAL_ASSETS)
}

fn read_u256_checked<S: VaultStorage + ?Sized>(s: &S, key: &[u8]) -> VaultResult<U256> {
    let bytes = get_bytes32(s, key)?;
    Ok(U256::from_be_bytes(bytes))
}

fn read_u256_or_zero<S: VaultStorage + ?Sized>(s: &S, key: &[u8]) -> U256 {
    read_u256_checked(s, key).unwrap_or(U256::ZERO)
}

fn write_u256<S: VaultStorage + ?Sized>(s: &mut S, key: &[u8], value: U256) -> VaultResult<()> {
    put_bytes32(s, key, value.to_be_bytes())
}

/// Returns the current asset allocation for `id` (`0` when unset).
pub fn allocation<S: VaultStorage + ?Sized>(s: &S, id: Bytes32) -> U256 {
    read_u256_or_zero(s, &allocation_key(id))
}

/// Returns the configured absolute cap for `id` (`0` when unset).
pub fn absolute_cap<S: VaultStorage + ?Sized>(s: &S, id: Bytes32) -> U256 {
    read_u256_or_zero(s, &absolute_cap_key(id))
}

/// Returns the configured WAD-scaled relative cap for `id` (`0` when unset).
pub fn relative_cap<S: VaultStorage + ?Sized>(s: &S, id: Bytes32) -> U256 {
    read_u256_or_zero(s, &relative_cap_key(id))
}

/// Returns `(allocation, absolute_cap, relative_cap)` for `id`, matching
/// `IVaultV2.Caps` field order.
pub fn caps<S: VaultStorage + ?Sized>(s: &S, id: Bytes32) -> (U256, U256, U256) {
    (allocation(s, id), absolute_cap(s, id), relative_cap(s, id))
}

/// Returns the transaction-scoped `firstTotalAssets` snapshot (`0` when unset).
pub fn first_total_assets<S: VaultStorage + ?Sized>(s: &S) -> U256 {
    read_u256_or_zero(s, &first_total_assets_key())
}

/// Mirrors `if (firstTotalAssets == 0) firstTotalAssets = newTotalAssets;` in
/// `VaultV2.accrueInterest`.
///
/// Leaves storage unchanged if `first_total_assets` is already non-zero (or if
/// `total_assets` is zero while unset).
pub fn set_first_total_assets_if_unset<S: VaultStorage + ?Sized>(
    s: &mut S,
    total_assets: U256,
) -> VaultResult<()> {
    let key = first_total_assets_key();
    let current = read_u256_checked(s, &key)?;
    if current.is_zero() && !total_assets.is_zero() {
        write_u256(s, &key, total_assets)?;
    }
    Ok(())
}

/// Enforces the relative-cap invariant for `id` against current stored
/// `allocation`, `relative_cap`, and `first_total_assets`:
///
/// 1. `relative_cap <= U256::WAD` (`RelativeCapAboveOne`),
/// 2. `relative_cap == U256::WAD || allocation <= floor(first_total_assets * relative_cap / U256::WAD)`
///    (`RelativeCapExceeded`).
///
/// Mirrors `VaultV2.allocateInternal` lines 557-560 (`mulDivDown` rounding).
pub fn require_relative_cap_ok<S: VaultStorage + ?Sized>(s: &S, id: Bytes32) -> VaultResult<()> {
    let rel_cap = read_u256_checked(s, &relative_cap_key(id))?;
    ensure(rel_cap <= U256::WAD, VaultError::RelativeCapAboveOne)?;
    let alloc = read_u256_checked(s, &allocation_key(id))?;
    if rel_cap == U256::WAD {
        return Ok(());
    }
    let first_ta = read_u256_checked(s, &first_total_assets_key())?;
    let max_allocation = first_ta.mul_div_down(rel_cap, U256::WAD)?;
    ensure(alloc <= max_allocation, VaultError::RelativeCapExceeded)
}

/// Mirrors `VaultV2.increaseAbsoluteCap` numeric and monotonicity checks.
///
/// Enforces `new_cap >= current` (`AbsoluteCapNotIncreasing`) and
/// `new_cap <= u128::MAX` (`CastOverflow`). No-ops (`new_cap == current`,
/// including `0 -> 0`) are permitted and existing `allocation` is not checked.
/// Timelock enforcement belongs to the outer router.
pub fn increase_absolute_cap<S: VaultStorage + ?Sized>(
    s: &mut S,
    id: Bytes32,
    new_cap: U256,
) -> VaultResult<()> {
    let key = absolute_cap_key(id);
    let current = read_u256_checked(s, &key)?;
    ensure(new_cap >= current, VaultError::AbsoluteCapNotIncreasing)?;
    let _ = new_cap.checked_to_u128()?;
    write_u256(s, &key, new_cap)
}

/// Mirrors `VaultV2.decreaseAbsoluteCap` numeric and monotonicity checks.
///
/// Enforces `new_cap <= current` (`AbsoluteCapNotDecreasing`) and
/// `new_cap <= u128::MAX` (`CastOverflow`). Lowering to `0` or below current
/// `allocation` is permitted so curators/sentinels can halt new allocations.
/// Caller authorization (`curator || isSentinel`) belongs to the outer router.
pub fn decrease_absolute_cap<S: VaultStorage + ?Sized>(
    s: &mut S,
    id: Bytes32,
    new_cap: U256,
) -> VaultResult<()> {
    let key = absolute_cap_key(id);
    let current = read_u256_checked(s, &key)?;
    ensure(new_cap <= current, VaultError::AbsoluteCapNotDecreasing)?;
    let _ = new_cap.checked_to_u128()?;
    write_u256(s, &key, new_cap)
}

/// Mirrors `VaultV2.increaseRelativeCap` numeric and monotonicity checks.
///
/// Enforces `new_cap <= U256::WAD` (`RelativeCapAboveOne`) before
/// `new_cap >= current` (`RelativeCapNotIncreasing`). No-ops are permitted and
/// existing `allocation` is not checked. Timelock enforcement belongs to the
/// outer router.
pub fn increase_relative_cap<S: VaultStorage + ?Sized>(
    s: &mut S,
    id: Bytes32,
    new_cap: U256,
) -> VaultResult<()> {
    ensure(new_cap <= U256::WAD, VaultError::RelativeCapAboveOne)?;
    let key = relative_cap_key(id);
    let current = read_u256_checked(s, &key)?;
    ensure(new_cap >= current, VaultError::RelativeCapNotIncreasing)?;
    write_u256(s, &key, new_cap)
}

/// Mirrors `VaultV2.decreaseRelativeCap` numeric and monotonicity checks.
///
/// Enforces `new_cap <= current` (`RelativeCapNotDecreasing`) and
/// `new_cap <= U256::WAD` (`RelativeCapAboveOne`). Lowering to `0` or below
/// current `allocation` is permitted. Caller authorization
/// (`curator || isSentinel`) belongs to the outer router.
pub fn decrease_relative_cap<S: VaultStorage + ?Sized>(
    s: &mut S,
    id: Bytes32,
    new_cap: U256,
) -> VaultResult<()> {
    let key = relative_cap_key(id);
    let current = read_u256_checked(s, &key)?;
    ensure(new_cap <= current, VaultError::RelativeCapNotDecreasing)?;
    ensure(new_cap <= U256::WAD, VaultError::RelativeCapAboveOne)?;
    write_u256(s, &key, new_cap)
}

/// Applies an adapter allocation delta across `ids` and enforces absolute and
/// relative caps on every step, mirroring `VaultV2.allocateInternal`
/// (`src/VaultV2.sol` lines 550-561).
///
/// For each `id` in `ids` (in slice order, accumulating across duplicate ids):
/// 1. `next = current.checked_add_signed(change)?` (`ArithmeticOverflow` on
///    underflow or overflow),
/// 2. `absolute_cap > 0` (`ZeroAbsoluteCap`),
/// 3. `next <= absolute_cap` (`AbsoluteCapExceeded`),
/// 4. `relative_cap <= WAD` (`RelativeCapAboveOne`) and
///    `relative_cap == WAD || next <= floor(first_total_assets * relative_cap / WAD)`
///    (`RelativeCapExceeded`).
///
/// Updates are committed to `s` only after every entry in `ids` passes, so any
/// failure leaves `s` completely unchanged.
pub fn update_allocation<S: VaultStorage + ?Sized>(
    s: &mut S,
    ids: &[Bytes32],
    change: I256,
) -> VaultResult<()> {
    let mut staged: BTreeMap<Bytes32, U256> = BTreeMap::new();
    let mut cached_first_ta: Option<U256> = None;

    for &id in ids {
        let current = match staged.get(&id) {
            Some(&val) => val,
            None => read_u256_checked(s, &allocation_key(id))?,
        };
        let next = current.checked_add_signed(change)?;

        let abs_cap = read_u256_checked(s, &absolute_cap_key(id))?;
        ensure(!abs_cap.is_zero(), VaultError::ZeroAbsoluteCap)?;
        ensure(next <= abs_cap, VaultError::AbsoluteCapExceeded)?;

        let rel_cap = read_u256_checked(s, &relative_cap_key(id))?;
        ensure(rel_cap <= U256::WAD, VaultError::RelativeCapAboveOne)?;
        if rel_cap != U256::WAD {
            let first_ta = match cached_first_ta {
                Some(v) => v,
                None => {
                    let v = read_u256_checked(s, &first_total_assets_key())?;
                    cached_first_ta = Some(v);
                    v
                }
            };
            let max_rel = first_ta.mul_div_down(rel_cap, U256::WAD)?;
            ensure(next <= max_rel, VaultError::RelativeCapExceeded)?;
        }

        staged.insert(id, next);
    }

    for (id, next) in staged {
        write_u256(s, &allocation_key(id), next)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_codec::MemoryStorage;

    fn id(tag: u8) -> Bytes32 {
        let mut out = [0u8; 32];
        out[31] = tag;
        out
    }

    fn u(n: u64) -> U256 {
        U256::from_u64(n)
    }

    fn i(n: i64) -> I256 {
        I256::from_i64(n)
    }

    #[test]
    fn defaults_getters_isolation_and_dyn_storage() {
        let mut store = MemoryStorage::new();
        let a = id(1);
        let b = id(2);

        assert_eq!(allocation(&store, a), U256::ZERO);
        assert_eq!(absolute_cap(&store, a), U256::ZERO);
        assert_eq!(relative_cap(&store, a), U256::ZERO);
        assert_eq!(caps(&store, a), (U256::ZERO, U256::ZERO, U256::ZERO));
        assert_eq!(first_total_assets(&store), U256::ZERO);

        increase_absolute_cap(&mut store, a, u(500)).unwrap();
        increase_relative_cap(&mut store, a, U256::WAD).unwrap();
        update_allocation(&mut store, &[a], i(120)).unwrap();

        assert_eq!(caps(&store, a), (u(120), u(500), U256::WAD));
        assert_eq!(caps(&store, b), (U256::ZERO, U256::ZERO, U256::ZERO));

        // Verify trait-object (`dyn VaultStorage`) compatibility.
        let dyn_store: &mut dyn VaultStorage = &mut store;
        increase_absolute_cap(dyn_store, b, u(77)).unwrap();
        assert_eq!(absolute_cap(dyn_store, b), u(77));
    }

    #[test]
    fn absolute_cap_monotonicity_noops_zero_and_u128_bound() {
        let mut store = MemoryStorage::new();
        let a = id(1);

        // No-op 0 -> 0 is allowed by VaultV2.increaseAbsoluteCap.
        increase_absolute_cap(&mut store, a, U256::ZERO).unwrap();
        assert_eq!(absolute_cap(&store, a), U256::ZERO);

        increase_absolute_cap(&mut store, a, u(100)).unwrap();
        assert_eq!(absolute_cap(&store, a), u(100));

        // No-op 100 -> 100 is allowed.
        increase_absolute_cap(&mut store, a, u(100)).unwrap();
        assert_eq!(absolute_cap(&store, a), u(100));

        // Decreasing via increase_absolute_cap fails without mutating storage.
        let before = store.clone();
        assert_eq!(
            increase_absolute_cap(&mut store, a, u(99)),
            Err(VaultError::AbsoluteCapNotIncreasing)
        );
        assert_eq!(store, before);

        // Overflowing uint128 fails with CastOverflow without mutating storage.
        let u128_max = U256::from_u128(u128::MAX);
        let over_u128 = u128_max.checked_add(U256::ONE).unwrap();
        assert_eq!(
            increase_absolute_cap(&mut store, a, over_u128),
            Err(VaultError::CastOverflow)
        );
        assert_eq!(store, before);

        // Exact u128::MAX succeeds.
        increase_absolute_cap(&mut store, a, u128_max).unwrap();
        assert_eq!(absolute_cap(&store, a), u128_max);

        // Decrease monotonicity + no-op + decrease to zero.
        decrease_absolute_cap(&mut store, a, u(250)).unwrap();
        assert_eq!(absolute_cap(&store, a), u(250));
        decrease_absolute_cap(&mut store, a, u(250)).unwrap();

        let before_inc = store.clone();
        assert_eq!(
            decrease_absolute_cap(&mut store, a, u(251)),
            Err(VaultError::AbsoluteCapNotDecreasing)
        );
        assert_eq!(store, before_inc);

        // Lowering below existing allocation (and all the way to 0) is allowed
        // per VaultV2.sol so curators/sentinels can freeze further allocation.
        increase_relative_cap(&mut store, a, U256::WAD).unwrap();
        update_allocation(&mut store, &[a], i(200)).unwrap();
        decrease_absolute_cap(&mut store, a, u(50)).unwrap();
        assert_eq!(absolute_cap(&store, a), u(50));
        assert_eq!(allocation(&store, a), u(200));

        // Increasing cap while still below existing allocation is also allowed.
        increase_absolute_cap(&mut store, a, u(75)).unwrap();
        assert_eq!(absolute_cap(&store, a), u(75));

        decrease_absolute_cap(&mut store, a, U256::ZERO).unwrap();
        assert_eq!(absolute_cap(&store, a), U256::ZERO);
        assert_eq!(allocation(&store, a), u(200));
    }

    #[test]
    fn relative_cap_monotonicity_wad_bound_and_error_order() {
        let mut store = MemoryStorage::new();
        let a = id(1);
        let half_wad = U256::WAD.checked_div(u(2)).unwrap();
        let wad_plus_one = U256::WAD.checked_add(U256::ONE).unwrap();

        // > WAD fails with RelativeCapAboveOne before monotonicity check.
        let before = store.clone();
        assert_eq!(
            increase_relative_cap(&mut store, a, wad_plus_one),
            Err(VaultError::RelativeCapAboveOne)
        );
        assert_eq!(store, before);

        // No-op 0 -> 0, then increase to 0.5 WAD, no-op, then increase to WAD.
        increase_relative_cap(&mut store, a, U256::ZERO).unwrap();
        increase_relative_cap(&mut store, a, half_wad).unwrap();
        increase_relative_cap(&mut store, a, half_wad).unwrap();
        assert_eq!(relative_cap(&store, a), half_wad);

        let before_dec = store.clone();
        assert_eq!(
            increase_relative_cap(&mut store, a, half_wad.checked_sub(U256::ONE).unwrap()),
            Err(VaultError::RelativeCapNotIncreasing)
        );
        assert_eq!(
            increase_relative_cap(&mut store, a, wad_plus_one),
            Err(VaultError::RelativeCapAboveOne)
        );
        assert_eq!(store, before_dec);

        increase_relative_cap(&mut store, a, U256::WAD).unwrap();
        assert_eq!(relative_cap(&store, a), U256::WAD);

        // Decrease monotonicity, no-op, and decrease to 0.
        decrease_relative_cap(&mut store, a, half_wad).unwrap();
        decrease_relative_cap(&mut store, a, half_wad).unwrap();
        assert_eq!(relative_cap(&store, a), half_wad);

        let before_bad_dec = store.clone();
        assert_eq!(
            decrease_relative_cap(&mut store, a, half_wad.checked_add(U256::ONE).unwrap()),
            Err(VaultError::RelativeCapNotDecreasing)
        );
        assert_eq!(
            decrease_relative_cap(&mut store, a, wad_plus_one),
            Err(VaultError::RelativeCapNotDecreasing)
        );
        assert_eq!(store, before_bad_dec);

        decrease_relative_cap(&mut store, a, U256::ZERO).unwrap();
        assert_eq!(relative_cap(&store, a), U256::ZERO);
    }

    #[test]
    fn first_total_assets_latch_sets_once_when_nonzero() {
        let mut store = MemoryStorage::new();

        // Setting 0 while unset leaves it unset so the next non-zero write latches.
        set_first_total_assets_if_unset(&mut store, U256::ZERO).unwrap();
        assert_eq!(first_total_assets(&store), U256::ZERO);

        set_first_total_assets_if_unset(&mut store, u(1_000)).unwrap();
        assert_eq!(first_total_assets(&store), u(1_000));

        // Subsequent calls do not overwrite the latched value.
        set_first_total_assets_if_unset(&mut store, u(2_000)).unwrap();
        assert_eq!(first_total_assets(&store), u(1_000));
        set_first_total_assets_if_unset(&mut store, U256::ZERO).unwrap();
        assert_eq!(first_total_assets(&store), u(1_000));
    }

    #[test]
    fn require_relative_cap_ok_rounding_and_wad_bypass() {
        let mut store = MemoryStorage::new();
        let a = id(1);

        // relative_cap == WAD passes even when first_total_assets == 0 and allocation > 0.
        increase_absolute_cap(&mut store, a, u(500)).unwrap();
        increase_relative_cap(&mut store, a, U256::WAD).unwrap();
        update_allocation(&mut store, &[a], i(500)).unwrap();
        assert_eq!(first_total_assets(&store), U256::ZERO);
        assert_eq!(require_relative_cap_ok(&store, a), Ok(()));

        // Matches AllocateTest.testAllocateRelativeCapCheckRoundsDown:
        // firstTotalAssets = 100, relativeCap = WAD - 1 => floor(100 * (WAD - 1) / WAD) = 99.
        let mut store2 = MemoryStorage::new();
        let b = id(2);
        let wad_minus_one = U256::WAD.checked_sub(U256::ONE).unwrap();
        set_first_total_assets_if_unset(&mut store2, u(100)).unwrap();
        increase_absolute_cap(&mut store2, b, u(100)).unwrap();
        increase_relative_cap(&mut store2, b, wad_minus_one).unwrap();

        update_allocation(&mut store2, &[b], i(99)).unwrap();
        assert_eq!(require_relative_cap_ok(&store2, b), Ok(()));

        // 100 exceeds floor(100 * (WAD - 1) / WAD) = 99.
        let snap = store2.clone();
        assert_eq!(
            update_allocation(&mut store2, &[b], i(1)),
            Err(VaultError::RelativeCapExceeded)
        );
        assert_eq!(store2, snap);

        // Lowering relative_cap below current allocation causes require_relative_cap_ok to fail.
        decrease_relative_cap(&mut store2, b, U256::WAD.checked_div(u(2)).unwrap()).unwrap();
        assert_eq!(
            require_relative_cap_ok(&store2, b),
            Err(VaultError::RelativeCapExceeded)
        );

        // Direct storage injection of relative_cap > WAD is rejected with RelativeCapAboveOne.
        let over_wad = U256::WAD.checked_add(U256::ONE).unwrap();
        put_bytes32(&mut store2, &relative_cap_key(b), over_wad.to_be_bytes()).unwrap();
        assert_eq!(
            require_relative_cap_ok(&store2, b),
            Err(VaultError::RelativeCapAboveOne)
        );
    }

    #[test]
    fn relative_cap_rounding_precision_on_large_first_total_assets() {
        let mut store = MemoryStorage::new();
        let a = id(1);

        // u128::MAX * (WAD / 3) / WAD must use exact 512-bit intermediate product.
        let large_ta = U256::from_u128(u128::MAX);
        let third_wad = U256::WAD.checked_div(u(3)).unwrap();
        let expected_max = large_ta.mul_div_down(third_wad, U256::WAD).unwrap();

        set_first_total_assets_if_unset(&mut store, large_ta).unwrap();
        increase_absolute_cap(&mut store, a, large_ta).unwrap();
        increase_relative_cap(&mut store, a, third_wad).unwrap();

        update_allocation(&mut store, &[a], I256::from_u256(expected_max)).unwrap();
        assert_eq!(allocation(&store, a), expected_max);
        assert_eq!(require_relative_cap_ok(&store, a), Ok(()));

        // +1 breaches floor(large_ta * third_wad / WAD).
        let before = store.clone();
        assert_eq!(
            update_allocation(&mut store, &[a], i(1)),
            Err(VaultError::RelativeCapExceeded)
        );
        assert_eq!(store, before);
    }

    #[test]
    fn update_allocation_increase_decrease_noop_and_empty_ids() {
        let mut store = MemoryStorage::new();
        let a = id(1);
        let b = id(2);

        // Empty ids slice is a no-op even with zero caps or negative delta.
        update_allocation(&mut store, &[], i(-100)).unwrap();
        assert!(store.is_empty());

        set_first_total_assets_if_unset(&mut store, u(1_000)).unwrap();
        for x in [a, b] {
            increase_absolute_cap(&mut store, x, u(500)).unwrap();
            increase_relative_cap(&mut store, x, U256::WAD.checked_div(u(2)).unwrap()).unwrap();
        }

        // Increase both ids.
        update_allocation(&mut store, &[a, b], i(300)).unwrap();
        assert_eq!(allocation(&store, a), u(300));
        assert_eq!(allocation(&store, b), u(300));

        // No-op delta (0) succeeds when caps hold.
        update_allocation(&mut store, &[a, b], I256::ZERO).unwrap();
        assert_eq!(allocation(&store, a), u(300));
        assert_eq!(allocation(&store, b), u(300));

        // Decrease via negative signed delta.
        update_allocation(&mut store, &[a, b], i(-125)).unwrap();
        assert_eq!(allocation(&store, a), u(175));
        assert_eq!(allocation(&store, b), u(175));

        // Decrease all the way to zero.
        update_allocation(&mut store, &[a, b], i(-175)).unwrap();
        assert_eq!(allocation(&store, a), U256::ZERO);
        assert_eq!(allocation(&store, b), U256::ZERO);
    }

    #[test]
    fn update_allocation_zero_absolute_cap_even_on_zero_delta() {
        let mut store = MemoryStorage::new();
        let a = id(1);

        increase_relative_cap(&mut store, a, U256::WAD).unwrap();
        let before = store.clone();

        // Matches AllocateTest.testAllocateZeroAbsoluteCap (assets == 0).
        assert_eq!(
            update_allocation(&mut store, &[a], I256::ZERO),
            Err(VaultError::ZeroAbsoluteCap)
        );
        assert_eq!(
            update_allocation(&mut store, &[a], i(1)),
            Err(VaultError::ZeroAbsoluteCap)
        );
        assert_eq!(store, before);
    }

    #[test]
    fn update_allocation_signed_underflow_and_overflow_leave_storage_unchanged() {
        let mut store = MemoryStorage::new();
        let a = id(1);
        let b = id(2);

        increase_absolute_cap(&mut store, a, u(500)).unwrap();
        increase_relative_cap(&mut store, a, U256::WAD).unwrap();
        increase_absolute_cap(&mut store, b, u(500)).unwrap();
        increase_relative_cap(&mut store, b, U256::WAD).unwrap();

        update_allocation(&mut store, &[a], i(100)).unwrap();
        update_allocation(&mut store, &[b], i(40)).unwrap();

        // a would become 50, but b underflows (40 - 50 < 0): neither may be written.
        let before = store.clone();
        assert_eq!(
            update_allocation(&mut store, &[a, b], i(-50)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store, before);

        // Unsigned overflow on positive delta (MAX + 1) also returns ArithmeticOverflow.
        put_bytes32(&mut store, &allocation_key(b), U256::MAX.to_be_bytes()).unwrap();
        let before_ovf = store.clone();
        assert_eq!(
            update_allocation(&mut store, &[a, b], i(1)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store, before_ovf);
    }

    #[test]
    fn update_allocation_cap_breach_on_later_id_is_atomic() {
        let mut store = MemoryStorage::new();
        let a = id(1);
        let b = id(2);
        let c = id(3);

        set_first_total_assets_if_unset(&mut store, u(1_000)).unwrap();
        increase_absolute_cap(&mut store, a, u(1_000)).unwrap();
        increase_relative_cap(&mut store, a, U256::WAD).unwrap();

        // b breaches absolute cap.
        increase_absolute_cap(&mut store, b, u(100)).unwrap();
        increase_relative_cap(&mut store, b, U256::WAD).unwrap();

        // c breaches relative cap (20% of 1000 = 200).
        increase_absolute_cap(&mut store, c, u(1_000)).unwrap();
        increase_relative_cap(&mut store, c, U256::WAD.checked_div(u(5)).unwrap()).unwrap();

        let before = store.clone();
        assert_eq!(
            update_allocation(&mut store, &[a, b], i(150)),
            Err(VaultError::AbsoluteCapExceeded)
        );
        assert_eq!(store, before);

        assert_eq!(
            update_allocation(&mut store, &[a, c], i(201)),
            Err(VaultError::RelativeCapExceeded)
        );
        assert_eq!(store, before);

        // Zero absolute cap on a second id leaves first id untouched.
        let d = id(4);
        assert_eq!(
            update_allocation(&mut store, &[a, d], i(10)),
            Err(VaultError::ZeroAbsoluteCap)
        );
        assert_eq!(store, before);

        // Within all caps succeeds atomically.
        update_allocation(&mut store, &[a, c], i(200)).unwrap();
        assert_eq!(allocation(&store, a), u(200));
        assert_eq!(allocation(&store, c), u(200));
    }

    #[test]
    fn update_allocation_duplicate_ids_accumulate_sequentially_and_atomically() {
        let mut store = MemoryStorage::new();
        let a = id(1);
        let b = id(2);

        set_first_total_assets_if_unset(&mut store, u(1_000)).unwrap();
        increase_absolute_cap(&mut store, a, u(100)).unwrap();
        increase_relative_cap(&mut store, a, U256::WAD.checked_div(u(10)).unwrap()).unwrap(); // 100
        increase_absolute_cap(&mut store, b, u(500)).unwrap();
        increase_relative_cap(&mut store, b, U256::WAD).unwrap();

        // [a, b, a] with +40 applies +40 twice to a (-> 80) and once to b (-> 40).
        update_allocation(&mut store, &[a, b, a], i(40)).unwrap();
        assert_eq!(allocation(&store, a), u(80));
        assert_eq!(allocation(&store, b), u(40));

        // [a, a] with +15: first step 95 <= 100, second step 110 > 100 -> reverts atomically.
        let before = store.clone();
        assert_eq!(
            update_allocation(&mut store, &[a, a], i(15)),
            Err(VaultError::AbsoluteCapExceeded)
        );
        assert_eq!(store, before);

        // Same breach against relative cap: raise absolute cap to 200, keep relative max at 100.
        increase_absolute_cap(&mut store, a, u(200)).unwrap();
        let before_rel = store.clone();
        assert_eq!(
            update_allocation(&mut store, &[a, a], i(15)),
            Err(VaultError::RelativeCapExceeded)
        );
        assert_eq!(store, before_rel);

        // [a, a] with -50: first step 80 - 50 = 30, second step 30 - 50 underflows -> atomic rollback.
        assert_eq!(
            update_allocation(&mut store, &[a, a], i(-50)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store, before_rel);

        // Per-iteration check mirrors VaultV2.sol: if allocation is 150 and cap is 100,
        // [a, a] with -30 fails on iteration 0 (120 > 100) even though two steps would reach 90.
        decrease_absolute_cap(&mut store, a, u(100)).unwrap();
        put_bytes32(&mut store, &allocation_key(a), u(150).to_be_bytes()).unwrap();
        let before_over = store.clone();
        assert_eq!(
            update_allocation(&mut store, &[a, a], i(-30)),
            Err(VaultError::AbsoluteCapExceeded)
        );
        assert_eq!(store, before_over);
    }

    #[test]
    fn corrupt_storage_surfaces_storage_failure_and_getters_never_panic() {
        let mut store = MemoryStorage::new();
        let a = id(9);

        store.put(&allocation_key(a), &[0xFF; 31]);
        store.put(&absolute_cap_key(a), &[0xEE; 33]);
        store.put(&relative_cap_key(a), &[]);
        store.put(&first_total_assets_key(), &[1, 2, 3]);

        // Infallible getters default to zero without panicking.
        assert_eq!(allocation(&store, a), U256::ZERO);
        assert_eq!(absolute_cap(&store, a), U256::ZERO);
        assert_eq!(relative_cap(&store, a), U256::ZERO);
        assert_eq!(caps(&store, a), (U256::ZERO, U256::ZERO, U256::ZERO));
        assert_eq!(first_total_assets(&store), U256::ZERO);

        // Fallible entrypoints surface StorageFailure without modifying storage.
        let snap = store.clone();
        assert_eq!(
            set_first_total_assets_if_unset(&mut store, u(1)),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            increase_absolute_cap(&mut store, a, u(10)),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            decrease_absolute_cap(&mut store, a, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            increase_relative_cap(&mut store, a, U256::WAD),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            decrease_relative_cap(&mut store, a, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            require_relative_cap_ok(&store, a),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            update_allocation(&mut store, &[a], I256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(store, snap);
    }
}
