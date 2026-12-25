//! Morpho Vault V2 interest-accrual, max-rate smoothing, and fee kernel.
//!
//! Mirrors the interest storage (`_totalAssets`, `lastUpdate`, `maxRate`), fee
//! storage (`performanceFee`, `performanceFeeRecipient`, `managementFee`,
//! `managementFeeRecipient`), configuration bounds, and
//! `accrueInterestView` / `accrueInterest` mechanics from Morpho Vault V2
//! (`src/VaultV2.sol`, `src/libraries/ConstantsLib.sol`,
//! `src/libraries/ErrorsLib.sol`, and `src/libraries/MathLib.sol`).
//!
//! # Trust boundary and router responsibilities
//!
//! This module is pure `no_std + alloc`, `unsafe`-free, panic-free
//! deterministic state logic over [`VaultStorage`], [`AssetPort`],
//! [`AdapterPort`], and [`GatePredicatePort`]. It emits no events and performs
//! no host I/O beyond the synchronous port traits.
//!
//! - **Authorization & timelocks:** Caller role checks (`allocator` for
//!   `setMaxRate`; `curator` + `timelocked()` for fee/recipient setters) belong
//!   to `crate::authority`, `crate::timelock`, and the outer router.
//! - **Setter accrual coupling:** In `VaultV2.sol`, `setMaxRate`,
//!   `setPerformanceFee`, `setManagementFee`, `setPerformanceFeeRecipient`, and
//!   `setManagementFeeRecipient` validate bounds/invariants, invoke
//!   `accrueInterest()`, and then persist the new parameter. Here the five
//!   config setters are pure [`VaultStorage`] transitions (matching
//!   `crate::caps` and `crate::adapter`): they enforce the exact bounds, error
//!   order, and fee-recipient invariants atomically, and the outer router is
//!   responsible for calling [`accrue_interest`] with the old parameters before
//!   persisting the update (or rolling back on validation failure).
//! - **`firstTotalAssets` ownership:** `firstTotalAssets` storage remains owned
//!   exclusively by [`crate::caps`]. This module queries
//!   [`caps::first_total_assets`] and latches it via
//!   [`caps::set_first_total_assets_if_unset`] without duplicating its storage.
//! - **Atomicity:** [`accrue_interest`] stages all storage mutations
//!   (`_totalAssets`, `firstTotalAssets`, performance/management fee share
//!   minting via [`share_token::create_shares`], and `lastUpdate`) in a
//!   deterministic overlay and commits them only after every check and port
//!   call succeeds, leaving storage completely unchanged on any error.
//!
//! # Storage layout
//!
//! All keys are domain-separated under [`MODULE`] (`"fees"`):
//!
//! - `scalar_key(MODULE, "total_assets")`: 32-byte big-endian [`U256`] bounded
//!   to `u128::MAX` (mirroring `uint128 public _totalAssets`)
//! - `scalar_key(MODULE, "last_update")`: 8-byte little-endian `u64`
//!   (mirroring `uint64 public lastUpdate`)
//! - `scalar_key(MODULE, "max_rate")`: 8-byte little-endian `u64`
//!   (mirroring `uint64 public maxRate`)
//! - `scalar_key(MODULE, "performance_fee")`: 32-byte big-endian [`U256`]
//!   bounded to [`MAX_PERFORMANCE_FEE`] (fits in `uint96`)
//! - `scalar_key(MODULE, "performance_fee_recipient")`: 20-byte [`Address`]
//! - `scalar_key(MODULE, "management_fee")`: 32-byte big-endian [`U256`]
//!   bounded to [`MAX_MANAGEMENT_FEE`] (fits in `uint96`)
//! - `scalar_key(MODULE, "management_fee_recipient")`: 20-byte [`Address`]

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::adapter;
use crate::caps;
use crate::gates::{self, GatePredicatePort};
use crate::ports::{AdapterPort, AssetPort};
use crate::share_token;
use crate::storage_codec::{
    get_address, get_bytes32, get_u64, put_address, put_bytes32, put_u64, scalar_key, VaultStorage,
};
use crate::types::{ensure, Address, VaultError, VaultResult};
use crate::u256::U256;

/// Storage namespace for the interest/rate/fee kernel.
pub const MODULE: &str = "fees";

/// Number of seconds in a 365-day year (`uint256(365 days)` in `ConstantsLib.sol`).
pub const SECONDS_PER_YEAR: u64 = 365 * 86_400;

/// Maximum per-second interest distribution rate (`200e16 / 365 days` = 200% APR in WAD/s).
///
/// Mirrors `MAX_MAX_RATE = 200e16 / uint256(365 days)` in `ConstantsLib.sol`.
pub const MAX_MAX_RATE: U256 = U256::from_u64(2_000_000_000_000_000_000 / SECONDS_PER_YEAR);

/// Maximum performance fee (`0.5e18` = 50% in WAD units).
///
/// Mirrors `MAX_PERFORMANCE_FEE = 0.5e18` in `ConstantsLib.sol`.
pub const MAX_PERFORMANCE_FEE: U256 = U256::from_u64(500_000_000_000_000_000);

/// Maximum per-second management fee (`0.05e18 / 365 days` = 5% APR in WAD/s).
///
/// Mirrors `MAX_MANAGEMENT_FEE = 0.05e18 / uint256(365 days)` in `ConstantsLib.sol`.
pub const MAX_MANAGEMENT_FEE: U256 = U256::from_u64(50_000_000_000_000_000 / SECONDS_PER_YEAR);

const ZERO_ADDRESS: Address = [0u8; 20];

const FIELD_TOTAL_ASSETS: &str = "total_assets";
const FIELD_LAST_UPDATE: &str = "last_update";
const FIELD_MAX_RATE: &str = "max_rate";
const FIELD_PERFORMANCE_FEE: &str = "performance_fee";
const FIELD_PERFORMANCE_FEE_RECIPIENT: &str = "performance_fee_recipient";
const FIELD_MANAGEMENT_FEE: &str = "management_fee";
const FIELD_MANAGEMENT_FEE_RECIPIENT: &str = "management_fee_recipient";

/// Output of [`accrue_interest_view`] and [`accrue_interest`].
///
/// Mirrors the `(newTotalAssets, performanceFeeShares, managementFeeShares)`
/// return tuple of `VaultV2.accrueInterestView`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccrualViewV1 {
    pub new_total_assets: U256,
    pub performance_fee_shares: U256,
    pub management_fee_shares: U256,
}

fn total_assets_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_TOTAL_ASSETS)
}

fn last_update_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_LAST_UPDATE)
}

fn max_rate_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_MAX_RATE)
}

fn performance_fee_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_PERFORMANCE_FEE)
}

fn performance_fee_recipient_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_PERFORMANCE_FEE_RECIPIENT)
}

fn management_fee_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_MANAGEMENT_FEE)
}

fn management_fee_recipient_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_MANAGEMENT_FEE_RECIPIENT)
}

fn read_u256_checked<S: VaultStorage + ?Sized>(s: &S, key: &[u8]) -> VaultResult<U256> {
    let raw = get_bytes32(s, key)?;
    Ok(U256::from_be_bytes(raw))
}

fn read_u256_or_zero<S: VaultStorage + ?Sized>(s: &S, key: &[u8]) -> U256 {
    read_u256_checked(s, key).unwrap_or(U256::ZERO)
}

fn write_u256<S: VaultStorage + ?Sized>(s: &mut S, key: &[u8], value: U256) -> VaultResult<()> {
    put_bytes32(s, key, value.to_be_bytes())
}

/// Deterministic write-overlay over a read-only [`VaultStorage`] snapshot so
/// multi-key transitions across `fees`, `caps`, and `share_token` commit
/// atomically or leave the underlying store untouched on error.
struct StagedStorage<'a, S: VaultStorage + ?Sized> {
    base: &'a S,
    overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl<'a, S: VaultStorage + ?Sized> StagedStorage<'a, S> {
    fn new(base: &'a S) -> Self {
        Self {
            base,
            overlay: BTreeMap::new(),
        }
    }

    fn into_writes(self) -> BTreeMap<Vec<u8>, Option<Vec<u8>>> {
        self.overlay
    }
}

impl<S: VaultStorage + ?Sized> VaultStorage for StagedStorage<'_, S> {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        if let Some(entry) = self.overlay.get(key) {
            return entry.clone();
        }
        self.base.get(key)
    }

    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.overlay.insert(key.to_vec(), Some(value.to_vec()));
    }

    fn del(&mut self, key: &[u8]) {
        self.overlay.insert(key.to_vec(), None);
    }
}

/// Computes Morpho Vault V2's virtual share offset `10 ** max(0, 18 - asset_decimals)`.
///
/// Mirrors `VaultV2.constructor` (`decimalOffset = uint256(18).zeroFloorSub(assetDecimals);
/// virtualShares = 10 ** decimalOffset;`). Because `decimalOffset <= 18`, the
/// result is in `1..=10^18` and never overflows.
pub const fn virtual_shares_for_decimals(asset_decimals: u8) -> U256 {
    let decimal_offset = 18u8.saturating_sub(asset_decimals);
    U256::from_u64(10u64.pow(decimal_offset as u32))
}

/// Returns the last recorded vault total assets (`VaultV2._totalAssets`; `0`
/// when unset or unreadable).
///
/// For live ERC-4626 `totalAssets()` including unaccrued interest/losses, call
/// [`accrue_interest_view`] and read [`AccrualViewV1::new_total_assets`].
pub fn total_assets<S: VaultStorage + ?Sized>(s: &S) -> U256 {
    read_u256_or_zero(s, &total_assets_key())
}

/// Returns the timestamp of the last interest accrual (`VaultV2.lastUpdate`;
/// `0` when unset or unreadable).
pub fn last_update<S: VaultStorage + ?Sized>(s: &S) -> u64 {
    get_u64(s, &last_update_key()).unwrap_or(0)
}

/// Returns the configured maximum per-second interest distribution rate in
/// WAD/s (`VaultV2.maxRate`; `0` when unset or unreadable).
pub fn max_rate<S: VaultStorage + ?Sized>(s: &S) -> U256 {
    U256::from_u64(get_u64(s, &max_rate_key()).unwrap_or(0))
}

/// Returns the configured WAD-scaled performance fee (`VaultV2.performanceFee`;
/// `0` when unset or unreadable).
pub fn performance_fee<S: VaultStorage + ?Sized>(s: &S) -> U256 {
    read_u256_or_zero(s, &performance_fee_key())
}

/// Returns the configured performance fee recipient
/// (`VaultV2.performanceFeeRecipient`; `[0u8; 20]` when unset or unreadable).
pub fn performance_fee_recipient<S: VaultStorage + ?Sized>(s: &S) -> Address {
    get_address(s, &performance_fee_recipient_key()).unwrap_or(ZERO_ADDRESS)
}

/// Returns the configured per-second management fee in WAD/s
/// (`VaultV2.managementFee`; `0` when unset or unreadable).
pub fn management_fee<S: VaultStorage + ?Sized>(s: &S) -> U256 {
    read_u256_or_zero(s, &management_fee_key())
}

/// Returns the configured management fee recipient
/// (`VaultV2.managementFeeRecipient`; `[0u8; 20]` when unset or unreadable).
pub fn management_fee_recipient<S: VaultStorage + ?Sized>(s: &S) -> Address {
    get_address(s, &management_fee_recipient_key()).unwrap_or(ZERO_ADDRESS)
}

/// Initializes `_totalAssets`, `lastUpdate`, and `maxRate`.
///
/// Enforces `initial_total_assets <= u128::MAX` ([`VaultError::CastOverflow`])
/// and `initial_max_rate <= MAX_MAX_RATE` ([`VaultError::MaxRateTooHigh`])
/// before writing any storage slot, so failures leave storage untouched.
pub fn initialize<S: VaultStorage + ?Sized>(
    s: &mut S,
    initial_total_assets: U256,
    initial_last_update: u64,
    initial_max_rate: U256,
) -> VaultResult<()> {
    let _ = initial_total_assets.checked_to_u128()?;
    ensure(initial_max_rate <= MAX_MAX_RATE, VaultError::MaxRateTooHigh)?;
    let max_rate_u64 = initial_max_rate.checked_to_u64()?;

    write_u256(s, &total_assets_key(), initial_total_assets)?;
    put_u64(s, &last_update_key(), initial_last_update)?;
    put_u64(s, &max_rate_key(), max_rate_u64)?;
    Ok(())
}

/// Directly updates stored `_totalAssets` with `VaultV2`'s exact `uint128`
/// narrowing check (`newTotalAssets.toUint128()`).
///
/// Fails with [`VaultError::CastOverflow`] without mutating storage if
/// `new_total_assets > u128::MAX`. Intended for core/router deposit, mint,
/// withdraw, and redeem paths after accrual.
pub fn set_total_assets<S: VaultStorage + ?Sized>(
    s: &mut S,
    new_total_assets: U256,
) -> VaultResult<()> {
    let _ = new_total_assets.checked_to_u128()?;
    write_u256(s, &total_assets_key(), new_total_assets)
}

/// Directly updates stored `lastUpdate` (`uint64`).
pub fn set_last_update<S: VaultStorage + ?Sized>(
    s: &mut S,
    new_last_update: u64,
) -> VaultResult<()> {
    put_u64(s, &last_update_key(), new_last_update)
}

/// Sets `maxRate` in WAD/s (`VaultV2.setMaxRate` bounds check).
///
/// Rejects `new_max_rate > MAX_MAX_RATE` with [`VaultError::MaxRateTooHigh`]
/// without mutating storage. Caller authorization (`allocator`) and pre-update
/// [`accrue_interest`] belong to the outer router.
pub fn set_max_rate<S: VaultStorage + ?Sized>(s: &mut S, new_max_rate: U256) -> VaultResult<()> {
    ensure(new_max_rate <= MAX_MAX_RATE, VaultError::MaxRateTooHigh)?;
    let rate_u64 = new_max_rate.checked_to_u64()?;
    put_u64(s, &max_rate_key(), rate_u64)
}

/// Sets `performanceFee` in WAD units (`VaultV2.setPerformanceFee` checks).
///
/// Mirrors `VaultV2.sol` check order:
/// 1. `new_performance_fee <= MAX_PERFORMANCE_FEE` ([`VaultError::FeeTooHigh`]),
/// 2. `performance_fee_recipient != [0u8; 20] || new_performance_fee == 0`
///    ([`VaultError::FeeInvariantBroken`]).
///
/// Timelock validation and pre-update [`accrue_interest`] belong to the outer
/// router.
pub fn set_performance_fee<S: VaultStorage + ?Sized>(
    s: &mut S,
    new_performance_fee: U256,
) -> VaultResult<()> {
    ensure(
        new_performance_fee <= MAX_PERFORMANCE_FEE,
        VaultError::FeeTooHigh,
    )?;
    let recipient = get_address(s, &performance_fee_recipient_key())?;
    ensure(
        recipient != ZERO_ADDRESS || new_performance_fee.is_zero(),
        VaultError::FeeInvariantBroken,
    )?;
    write_u256(s, &performance_fee_key(), new_performance_fee)
}

/// Sets `managementFee` in WAD/s (`VaultV2.setManagementFee` checks).
///
/// Mirrors `VaultV2.sol` check order:
/// 1. `new_management_fee <= MAX_MANAGEMENT_FEE` ([`VaultError::FeeTooHigh`]),
/// 2. `management_fee_recipient != [0u8; 20] || new_management_fee == 0`
///    ([`VaultError::FeeInvariantBroken`]).
///
/// Timelock validation and pre-update [`accrue_interest`] belong to the outer
/// router.
pub fn set_management_fee<S: VaultStorage + ?Sized>(
    s: &mut S,
    new_management_fee: U256,
) -> VaultResult<()> {
    ensure(
        new_management_fee <= MAX_MANAGEMENT_FEE,
        VaultError::FeeTooHigh,
    )?;
    let recipient = get_address(s, &management_fee_recipient_key())?;
    ensure(
        recipient != ZERO_ADDRESS || new_management_fee.is_zero(),
        VaultError::FeeInvariantBroken,
    )?;
    write_u256(s, &management_fee_key(), new_management_fee)
}

/// Sets `performanceFeeRecipient` (`VaultV2.setPerformanceFeeRecipient` checks).
///
/// Enforces `new_recipient != [0u8; 20] || performance_fee == 0`
/// ([`VaultError::FeeInvariantBroken`]). Setting `[0u8; 20]` is permitted when
/// `performance_fee == 0`. Matching `VaultV2.sol`, `canReceiveShares` is not
/// checked here; it is evaluated during interest accrual. Timelock validation
/// and pre-update [`accrue_interest`] belong to the outer router.
pub fn set_performance_fee_recipient<S: VaultStorage + ?Sized>(
    s: &mut S,
    new_recipient: Address,
) -> VaultResult<()> {
    let current_fee = read_u256_checked(s, &performance_fee_key())?;
    ensure(
        new_recipient != ZERO_ADDRESS || current_fee.is_zero(),
        VaultError::FeeInvariantBroken,
    )?;
    put_address(s, &performance_fee_recipient_key(), new_recipient)
}

/// Sets `managementFeeRecipient` (`VaultV2.setManagementFeeRecipient` checks).
///
/// Enforces `new_recipient != [0u8; 20] || management_fee == 0`
/// ([`VaultError::FeeInvariantBroken`]). Setting `[0u8; 20]` is permitted when
/// `management_fee == 0`. Matching `VaultV2.sol`, `canReceiveShares` is not
/// checked here; it is evaluated during interest accrual. Timelock validation
/// and pre-update [`accrue_interest`] belong to the outer router.
pub fn set_management_fee_recipient<S: VaultStorage + ?Sized>(
    s: &mut S,
    new_recipient: Address,
) -> VaultResult<()> {
    let current_fee = read_u256_checked(s, &management_fee_key())?;
    ensure(
        new_recipient != ZERO_ADDRESS || current_fee.is_zero(),
        VaultError::FeeInvariantBroken,
    )?;
    put_address(s, &management_fee_recipient_key(), new_recipient)
}

/// Computes `(new_total_assets, performance_fee_shares, management_fee_shares)`
/// without mutating storage, mirroring `VaultV2.accrueInterestView`.
///
/// # Generics and parameters
///
/// - `S: VaultStorage + ?Sized`: read-only vault storage holding `fees`,
///   `caps`, `adapter`, `gates`, and `share_token` state.
/// - `A: AssetPort + ?Sized`: underlying ERC-20 asset port (`&mut A` because
///   [`AssetPort::balance_of`] takes `&mut self`; [`AssetPort::decimals`]
///   determines virtual shares via [`virtual_shares_for_decimals`]).
/// - `AD: AdapterPort + ?Sized`: adapter port queried via
///   [`AdapterPort::real_assets`] for each allowlisted adapter in
///   `0..adapter::adapters_len(s)`.
/// - `G: GatePredicatePort + ?Sized`: share-gate predicate port queried via
///   [`gates::can_receive_shares`] only when the corresponding fee is non-zero
///   and accrued (`interest > 0` for performance fee; `elapsed > 0` for
///   management fee).
/// - `vault`: explicit vault address (`address(this)`) used for
///   `asset.balance_of(vault)`.
/// - `now`: current block timestamp (`u64`, mirroring `uint64 lastUpdate`).
///
/// # Semantics
///
/// 1. If `caps::first_total_assets(s) != 0`, returns `(total_assets, 0, 0)`
///    immediately without querying `asset`, `adapters`, or `gate_port`.
/// 2. Computes `elapsed = now - last_update` (`ArithmeticOverflow` if
///    `now < last_update`).
/// 3. Computes `real_assets = asset.balance_of(vault) + sum(adapters.real_assets(adapter_at(i)))`.
/// 4. Caps upward movement by `max_total_assets = _totalAssets + floor((_totalAssets * elapsed) * maxRate / WAD)`:
///    `new_total_assets = min(real_assets, max_total_assets)`, and
///    `interest = zero_floor_sub(new_total_assets, _totalAssets)`.
/// 5. Computes fee assets (rounded down):
///    - `performance_fee_assets = floor(interest * performanceFee / WAD)` when
///      `interest > 0 && performanceFee > 0 && can_receive_shares(perf_recipient)`, else `0`.
///    - `management_fee_assets = floor((new_total_assets * elapsed) * managementFee / WAD)` when
///      `elapsed > 0 && managementFee > 0 && can_receive_shares(mgmt_recipient)`, else `0`.
/// 6. Subtracts both fee amounts from `new_total_assets`
///    (`new_total_assets_without_fees`, returning `ArithmeticOverflow` if fees
///    exceed `new_total_assets`), and converts each fee asset amount to shares
///    rounded down against `(total_supply + virtual_shares) / (new_total_assets_without_fees + 1)`.
pub fn accrue_interest_view<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    AD: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    s: &S,
    asset: &mut A,
    adapters: &AD,
    gate_port: &G,
    vault: Address,
    now: u64,
) -> VaultResult<AccrualViewV1> {
    let current_total_assets = read_u256_checked(s, &total_assets_key())?;

    if !caps::first_total_assets(s).is_zero() {
        return Ok(AccrualViewV1 {
            new_total_assets: current_total_assets,
            performance_fee_shares: U256::ZERO,
            management_fee_shares: U256::ZERO,
        });
    }

    let stored_last_update = get_u64(s, &last_update_key())?;
    let elapsed = now
        .checked_sub(stored_last_update)
        .ok_or(VaultError::ArithmeticOverflow)?;
    let elapsed_u256 = U256::from_u64(elapsed);

    let mut real_assets = asset.balance_of(vault)?;
    let count = adapter::adapters_len(s);
    for i in 0..count {
        let adapter_addr = adapter::adapter_at(s, i)?;
        let adapter_real = adapters.real_assets(adapter_addr)?;
        real_assets = real_assets.checked_add(adapter_real)?;
    }

    let current_max_rate = U256::from_u64(get_u64(s, &max_rate_key())?);
    let max_interest = current_total_assets
        .checked_mul(elapsed_u256)?
        .mul_div_down(current_max_rate, U256::WAD)?;
    let max_total_assets = current_total_assets.checked_add(max_interest)?;
    let new_total_assets = real_assets.min(max_total_assets);
    let interest = new_total_assets.zero_floor_sub(current_total_assets);

    let perf_fee = read_u256_checked(s, &performance_fee_key())?;
    let perf_recipient = get_address(s, &performance_fee_recipient_key())?;
    let performance_fee_assets = if !interest.is_zero()
        && !perf_fee.is_zero()
        && gates::can_receive_shares(s, gate_port, perf_recipient)?
    {
        interest.mul_div_down(perf_fee, U256::WAD)?
    } else {
        U256::ZERO
    };

    let mgmt_fee = read_u256_checked(s, &management_fee_key())?;
    let mgmt_recipient = get_address(s, &management_fee_recipient_key())?;
    let management_fee_assets = if elapsed > 0
        && !mgmt_fee.is_zero()
        && gates::can_receive_shares(s, gate_port, mgmt_recipient)?
    {
        new_total_assets
            .checked_mul(elapsed_u256)?
            .mul_div_down(mgmt_fee, U256::WAD)?
    } else {
        U256::ZERO
    };

    let new_total_assets_without_fees = new_total_assets
        .checked_sub(performance_fee_assets)?
        .checked_sub(management_fee_assets)?;

    let total_supply = share_token::total_supply(s);
    let virtual_shares = virtual_shares_for_decimals(asset.decimals());
    let supply_with_virtual = total_supply.checked_add(virtual_shares)?;
    let denom = new_total_assets_without_fees.checked_add(U256::ONE)?;

    let performance_fee_shares = performance_fee_assets.mul_div_down(supply_with_virtual, denom)?;
    let management_fee_shares = management_fee_assets.mul_div_down(supply_with_virtual, denom)?;

    Ok(AccrualViewV1 {
        new_total_assets,
        performance_fee_shares,
        management_fee_shares,
    })
}

/// Accrues interest, updates `_totalAssets`, latches `caps::first_total_assets`,
/// mints performance and management fee shares via [`share_token::create_shares`],
/// and updates `lastUpdate`, mirroring `VaultV2.accrueInterest`.
///
/// # Generics and parameters
///
/// Same as [`accrue_interest_view`], except `s: &mut S` is mutated on success.
///
/// # Atomicity
///
/// All storage writes (`_totalAssets`, `caps::first_total_assets`, both fee
/// mints, and `lastUpdate`) are staged over `s` and committed only if every
/// check succeeds (`new_total_assets <= u128::MAX`, non-zero recipients when
/// minting, no share balance/supply overflow, and intact storage). Any error
/// leaves `s` byte-for-byte unchanged.
pub fn accrue_interest<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    AD: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    s: &mut S,
    asset: &mut A,
    adapters: &AD,
    gate_port: &G,
    vault: Address,
    now: u64,
) -> VaultResult<AccrualViewV1> {
    let view = accrue_interest_view(&*s, asset, adapters, gate_port, vault, now)?;

    let writes = {
        let mut staged = StagedStorage::new(&*s);
        set_total_assets(&mut staged, view.new_total_assets)?;
        caps::set_first_total_assets_if_unset(&mut staged, view.new_total_assets)?;
        if !view.performance_fee_shares.is_zero() {
            let perf_recipient = get_address(&staged, &performance_fee_recipient_key())?;
            share_token::create_shares(&mut staged, perf_recipient, view.performance_fee_shares)?;
        }
        if !view.management_fee_shares.is_zero() {
            let mgmt_recipient = get_address(&staged, &management_fee_recipient_key())?;
            share_token::create_shares(&mut staged, mgmt_recipient, view.management_fee_shares)?;
        }
        set_last_update(&mut staged, now)?;
        staged.into_writes()
    };

    for (key, value) in writes {
        match value {
            Some(bytes) => s.put(&key, &bytes),
            None => s.del(&key),
        }
    }

    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::AllowAllPredicate;
    use crate::mock_adapter::MockAdapterPort;
    use crate::ports::MemoryAssetPort;
    use crate::storage_codec::MemoryStorage;
    use crate::u256::I256;
    use alloc::collections::BTreeSet;
    use alloc::vec;
    use core::cell::Cell;

    fn addr(tag: u8) -> Address {
        let mut out = [0u8; 20];
        out[19] = tag;
        out
    }

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    struct SelectiveGatePort {
        denied_receive_shares: BTreeSet<Address>,
        fail_with: Option<VaultError>,
        calls: Cell<u64>,
    }

    impl SelectiveGatePort {
        fn denying(accounts: &[Address]) -> Self {
            Self {
                denied_receive_shares: accounts.iter().copied().collect(),
                fail_with: None,
                calls: Cell::new(0),
            }
        }

        fn failing(err: VaultError) -> Self {
            Self {
                denied_receive_shares: BTreeSet::new(),
                fail_with: Some(err),
                calls: Cell::new(0),
            }
        }

        fn call_count(&self) -> u64 {
            self.calls.get()
        }
    }

    impl GatePredicatePort for SelectiveGatePort {
        fn can_receive_shares(&self, _gate: Address, account: Address) -> VaultResult<bool> {
            self.calls.set(self.calls.get() + 1);
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            Ok(!self.denied_receive_shares.contains(&account))
        }

        fn can_send_shares(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
            Ok(true)
        }

        fn can_receive_assets(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
            Ok(true)
        }

        fn can_send_assets(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
            Ok(true)
        }
    }

    #[test]
    fn constants_and_virtual_shares_match_morpho_source() {
        assert_eq!(MODULE, "fees");
        assert_eq!(SECONDS_PER_YEAR, 31_536_000);
        // 200e16 / 365 days = 2_000_000_000_000_000_000 / 31_536_000 = 63_419_583_967
        assert_eq!(MAX_MAX_RATE, u(63_419_583_967));
        // 0.5e18 = 50%
        assert_eq!(MAX_PERFORMANCE_FEE, u(500_000_000_000_000_000));
        assert_eq!(MAX_PERFORMANCE_FEE.checked_mul(u(2)).unwrap(), U256::WAD);
        // 0.05e18 / 365 days = 50_000_000_000_000_000 / 31_536_000 = 1_585_489_599
        assert_eq!(MAX_MANAGEMENT_FEE, u(1_585_489_599));

        assert_eq!(virtual_shares_for_decimals(0), U256::WAD);
        assert_eq!(virtual_shares_for_decimals(6), u(1_000_000_000_000));
        assert_eq!(virtual_shares_for_decimals(8), u(10_000_000_000));
        assert_eq!(virtual_shares_for_decimals(18), U256::ONE);
        assert_eq!(virtual_shares_for_decimals(24), U256::ONE);
        assert_eq!(virtual_shares_for_decimals(u8::MAX), U256::ONE);
    }

    #[test]
    fn defaults_initialize_state_helpers_and_dyn_compatibility() {
        let mut store = MemoryStorage::new();

        // Empty storage defaults.
        assert_eq!(total_assets(&store), U256::ZERO);
        assert_eq!(last_update(&store), 0);
        assert_eq!(max_rate(&store), U256::ZERO);
        assert_eq!(performance_fee(&store), U256::ZERO);
        assert_eq!(performance_fee_recipient(&store), ZERO_ADDRESS);
        assert_eq!(management_fee(&store), U256::ZERO);
        assert_eq!(management_fee_recipient(&store), ZERO_ADDRESS);

        // Initialize rejects > u128::MAX total_assets and > MAX_MAX_RATE atomically.
        let over_u128 = U256::from_u128(u128::MAX).checked_add(U256::ONE).unwrap();
        let over_rate = MAX_MAX_RATE.checked_add(U256::ONE).unwrap();
        assert_eq!(
            initialize(&mut store, over_u128, 1_000, MAX_MAX_RATE),
            Err(VaultError::CastOverflow)
        );
        assert!(store.is_empty());

        assert_eq!(
            initialize(&mut store, u(500), 1_000, over_rate),
            Err(VaultError::MaxRateTooHigh)
        );
        assert!(store.is_empty());

        // Valid initialize populates all three fields.
        initialize(&mut store, u(10_000), 1_700_000_000, MAX_MAX_RATE).unwrap();
        assert_eq!(total_assets(&store), u(10_000));
        assert_eq!(last_update(&store), 1_700_000_000);
        assert_eq!(max_rate(&store), MAX_MAX_RATE);

        // set_total_assets exact u128 boundary and overflow check.
        let u128_max = U256::from_u128(u128::MAX);
        set_total_assets(&mut store, u128_max).unwrap();
        assert_eq!(total_assets(&store), u128_max);

        let snap = store.clone();
        assert_eq!(
            set_total_assets(&mut store, over_u128),
            Err(VaultError::CastOverflow)
        );
        assert_eq!(store, snap);

        set_last_update(&mut store, u64::MAX).unwrap();
        assert_eq!(last_update(&store), u64::MAX);

        // Trait-object compatibility across all four trait bounds.
        set_total_assets(&mut store, u(1_000)).unwrap();
        set_last_update(&mut store, 100).unwrap();
        let vault = addr(0xAA);
        let mut asset = MemoryAssetPort::new(18);
        asset.mint(vault, u(1_000)).unwrap();
        let adapters = MockAdapterPort::new();
        let gate = AllowAllPredicate;

        let dyn_store: &mut dyn VaultStorage = &mut store;
        let dyn_asset: &mut dyn AssetPort = &mut asset;
        let dyn_adapters: &dyn AdapterPort = &adapters;
        let dyn_gate: &dyn GatePredicatePort = &gate;
        let view =
            accrue_interest(dyn_store, dyn_asset, dyn_adapters, dyn_gate, vault, 100).unwrap();
        assert_eq!(
            view,
            AccrualViewV1 {
                new_total_assets: u(1_000),
                performance_fee_shares: U256::ZERO,
                management_fee_shares: U256::ZERO,
            }
        );
    }

    #[test]
    fn config_setters_bounds_error_order_and_atomicity() {
        let mut store = MemoryStorage::new();
        let perf_rcpt = addr(0x11);
        let mgmt_rcpt = addr(0x22);

        // set_max_rate bounds.
        set_max_rate(&mut store, MAX_MAX_RATE).unwrap();
        assert_eq!(max_rate(&store), MAX_MAX_RATE);
        let snap = store.clone();
        assert_eq!(
            set_max_rate(&mut store, MAX_MAX_RATE.checked_add(U256::ONE).unwrap()),
            Err(VaultError::MaxRateTooHigh)
        );
        assert_eq!(
            set_max_rate(&mut store, U256::MAX),
            Err(VaultError::MaxRateTooHigh)
        );
        assert_eq!(store, snap);
        set_max_rate(&mut store, U256::ZERO).unwrap();
        assert_eq!(max_rate(&store), U256::ZERO);

        // set_performance_fee: 0 allowed with zero recipient; FeeTooHigh checked before FeeInvariantBroken.
        set_performance_fee(&mut store, U256::ZERO).unwrap();
        let snap = store.clone();
        assert_eq!(
            set_performance_fee(
                &mut store,
                MAX_PERFORMANCE_FEE.checked_add(U256::ONE).unwrap()
            ),
            Err(VaultError::FeeTooHigh)
        );
        assert_eq!(
            set_performance_fee(&mut store, U256::ONE),
            Err(VaultError::FeeInvariantBroken)
        );
        assert_eq!(store, snap);

        // Setting recipient enables non-zero performance fee; recipient cannot be cleared while fee > 0.
        set_performance_fee_recipient(&mut store, ZERO_ADDRESS).unwrap();
        set_performance_fee_recipient(&mut store, perf_rcpt).unwrap();
        assert_eq!(performance_fee_recipient(&store), perf_rcpt);

        set_performance_fee(&mut store, MAX_PERFORMANCE_FEE).unwrap();
        assert_eq!(performance_fee(&store), MAX_PERFORMANCE_FEE);

        let snap = store.clone();
        assert_eq!(
            set_performance_fee(
                &mut store,
                MAX_PERFORMANCE_FEE.checked_add(U256::ONE).unwrap()
            ),
            Err(VaultError::FeeTooHigh)
        );
        assert_eq!(
            set_performance_fee_recipient(&mut store, ZERO_ADDRESS),
            Err(VaultError::FeeInvariantBroken)
        );
        assert_eq!(store, snap);

        // Lowering fee to 0 allows clearing recipient back to ZERO_ADDRESS.
        set_performance_fee(&mut store, U256::ZERO).unwrap();
        set_performance_fee_recipient(&mut store, ZERO_ADDRESS).unwrap();
        assert_eq!(performance_fee_recipient(&store), ZERO_ADDRESS);

        // set_management_fee: same bounds, error order, and recipient invariant.
        set_management_fee(&mut store, U256::ZERO).unwrap();
        let snap = store.clone();
        assert_eq!(
            set_management_fee(
                &mut store,
                MAX_MANAGEMENT_FEE.checked_add(U256::ONE).unwrap()
            ),
            Err(VaultError::FeeTooHigh)
        );
        assert_eq!(
            set_management_fee(&mut store, U256::ONE),
            Err(VaultError::FeeInvariantBroken)
        );
        assert_eq!(store, snap);

        set_management_fee_recipient(&mut store, ZERO_ADDRESS).unwrap();
        set_management_fee_recipient(&mut store, mgmt_rcpt).unwrap();
        assert_eq!(management_fee_recipient(&store), mgmt_rcpt);

        set_management_fee(&mut store, MAX_MANAGEMENT_FEE).unwrap();
        assert_eq!(management_fee(&store), MAX_MANAGEMENT_FEE);

        let snap = store.clone();
        assert_eq!(
            set_management_fee(
                &mut store,
                MAX_MANAGEMENT_FEE.checked_add(U256::ONE).unwrap()
            ),
            Err(VaultError::FeeTooHigh)
        );
        assert_eq!(
            set_management_fee_recipient(&mut store, ZERO_ADDRESS),
            Err(VaultError::FeeInvariantBroken)
        );
        assert_eq!(store, snap);

        set_management_fee(&mut store, U256::ZERO).unwrap();
        set_management_fee_recipient(&mut store, ZERO_ADDRESS).unwrap();
        assert_eq!(management_fee_recipient(&store), ZERO_ADDRESS);
    }

    #[test]
    fn zero_elapsed_clips_donations_and_realizes_losses_without_fees() {
        let vault = addr(0xAA);
        let depositor = addr(0x01);
        let perf_rcpt = addr(0x11);
        let mgmt_rcpt = addr(0x22);
        let adp = addr(0xA1);

        let mut store = MemoryStorage::new();
        initialize(&mut store, u(1_000_000), 500, MAX_MAX_RATE).unwrap();
        set_performance_fee_recipient(&mut store, perf_rcpt).unwrap();
        set_performance_fee(&mut store, MAX_PERFORMANCE_FEE).unwrap();
        set_management_fee_recipient(&mut store, mgmt_rcpt).unwrap();
        set_management_fee(&mut store, MAX_MANAGEMENT_FEE).unwrap();
        share_token::create_shares(&mut store, depositor, u(1_000_000)).unwrap();
        adapter::add_adapter(&mut store, adp).unwrap();

        // Donation / yield with zero elapsed: maxTotalAssets == _totalAssets, so gain is clipped and no fees mint.
        let mut asset = MemoryAssetPort::new(18);
        asset.mint(vault, u(200_000)).unwrap();
        let mut adapters = MockAdapterPort::new();
        adapters
            .configure_adapter(adp, vec![], u(1_300_000), I256::ZERO)
            .unwrap();

        let view = accrue_interest_view(
            &store,
            &mut asset,
            &adapters,
            &AllowAllPredicate,
            vault,
            500,
        )
        .unwrap();
        assert_eq!(
            view,
            AccrualViewV1 {
                new_total_assets: u(1_000_000),
                performance_fee_shares: U256::ZERO,
                management_fee_shares: U256::ZERO,
            }
        );

        // Negative elapsed (now < last_update) rejects with ArithmeticOverflow atomically.
        let snap = store.clone();
        assert_eq!(
            accrue_interest(
                &mut store,
                &mut asset,
                &adapters,
                &AllowAllPredicate,
                vault,
                499
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store, snap);

        // Loss with zero elapsed IS realized immediately with zero fees.
        adapters.set_real_assets(adp, u(600_000)).unwrap(); // realAssets = 200k + 600k = 800k < 1_000k
        let loss_view = accrue_interest(
            &mut store,
            &mut asset,
            &adapters,
            &AllowAllPredicate,
            vault,
            500,
        )
        .unwrap();
        assert_eq!(
            loss_view,
            AccrualViewV1 {
                new_total_assets: u(800_000),
                performance_fee_shares: U256::ZERO,
                management_fee_shares: U256::ZERO,
            }
        );
        assert_eq!(total_assets(&store), u(800_000));
        assert_eq!(caps::first_total_assets(&store), u(800_000));
        assert_eq!(last_update(&store), 500);
        assert_eq!(share_token::balance_of(&store, perf_rcpt), U256::ZERO);
        assert_eq!(share_token::balance_of(&store, mgmt_rcpt), U256::ZERO);
    }

    #[test]
    fn max_rate_smoothing_and_multi_adapter_interest_clipping() {
        let vault = addr(0xAA);
        let depositor = addr(0x01);
        let perf_rcpt = addr(0x11);
        let adp1 = addr(0xA1);
        let adp2 = addr(0xA2);

        let mut store = MemoryStorage::new();
        // 10% performance fee, 0% management fee, 1_000_000 initial assets.
        let ten_pct_wad = U256::WAD.checked_div(u(10)).unwrap();
        initialize(&mut store, u(1_000_000), 1_000, U256::ZERO).unwrap();
        set_performance_fee_recipient(&mut store, perf_rcpt).unwrap();
        set_performance_fee(&mut store, ten_pct_wad).unwrap();
        share_token::create_shares(&mut store, depositor, u(1_000_000)).unwrap();
        adapter::add_adapter(&mut store, adp1).unwrap();
        adapter::add_adapter(&mut store, adp2).unwrap();

        let mut asset = MemoryAssetPort::new(18);
        asset.mint(vault, u(100_000)).unwrap();
        let mut adapters = MockAdapterPort::new();
        adapters
            .configure_adapter(adp1, vec![], u(700_000), I256::ZERO)
            .unwrap();
        adapters
            .configure_adapter(adp2, vec![], u(700_000), I256::ZERO)
            .unwrap();
        // realAssets = 100k + 700k + 700k = 1_500_000 (500k real yield).

        // With maxRate == 0, all 500k yield is clipped even after 100s.
        let clipped_zero = accrue_interest_view(
            &store,
            &mut asset,
            &adapters,
            &AllowAllPredicate,
            vault,
            1_100,
        )
        .unwrap();
        assert_eq!(
            clipped_zero,
            AccrualViewV1 {
                new_total_assets: u(1_000_000),
                performance_fee_shares: U256::ZERO,
                management_fee_shares: U256::ZERO,
            }
        );

        // A rate above MAX_MAX_RATE (63_419_583_967 WAD/s) is rejected.
        let illegal_rate = u(1_000_000_000_000_000);
        assert_eq!(
            set_max_rate(&mut store, illegal_rate),
            Err(VaultError::MaxRateTooHigh)
        );

        // Set maxRate = 1e10 WAD/s (~31.5% APR). Over elapsed = 10_000_000s:
        // maxInterest = floor((1_000_000 * 10_000_000) * 1e10 / 1e18) = 100_000.
        // maxTotalAssets = 1_100_000 < realAssets (1_500_000), so newTotalAssets = 1_100_000.
        // Performance fee is taken on distributed interest = 100_000 (not 500_000):
        // perfFeeAssets = floor(100_000 * 0.1e18 / 1e18) = 10_000.
        // newTotalAssetsWithoutFees = 1_090_000, denom = 1_090_001.
        // supply + virtualShares (18 dec => 1) = 1_000_001.
        // perfFeeShares = floor(10_000 * 1_000_001 / 1_090_001) = 9_174.
        let legal_rate = u(10_000_000_000); // 1e10 WAD/s
        set_max_rate(&mut store, legal_rate).unwrap();
        let now = 1_000 + 10_000_000;
        let expected_perf_shares = u(10_000).mul_div_down(u(1_000_001), u(1_090_001)).unwrap();
        assert_eq!(expected_perf_shares, u(9_174));

        let view = accrue_interest_view(
            &store,
            &mut asset,
            &adapters,
            &AllowAllPredicate,
            vault,
            now,
        )
        .unwrap();
        assert_eq!(
            view,
            AccrualViewV1 {
                new_total_assets: u(1_100_000),
                performance_fee_shares: u(9_174),
                management_fee_shares: U256::ZERO,
            }
        );

        let accrued = accrue_interest(
            &mut store,
            &mut asset,
            &adapters,
            &AllowAllPredicate,
            vault,
            now,
        )
        .unwrap();
        assert_eq!(accrued, view);
        assert_eq!(total_assets(&store), u(1_100_000));
        assert_eq!(last_update(&store), now);
        assert_eq!(caps::first_total_assets(&store), u(1_100_000));
        assert_eq!(share_token::balance_of(&store, perf_rcpt), u(9_174));
        assert_eq!(share_token::total_supply(&store), u(1_009_174));
    }

    #[test]
    fn performance_fee_threshold_rounding_and_cap_across_decimals() {
        let vault = addr(0xAA);
        let depositor = addr(0x01);
        let perf_rcpt = addr(0x11);

        // 1) Dust interest threshold: fee = 10% (0.1e18).
        //    interest = 9 => floor(9 * 0.1e18 / 1e18) = 0 -> 0 fee shares.
        //    interest = 10 => floor(10 * 0.1e18 / 1e18) = 1 -> non-zero fee shares.
        let mut store = MemoryStorage::new();
        let ten_pct = U256::WAD.checked_div(u(10)).unwrap();
        initialize(&mut store, u(1_000), 100, MAX_MAX_RATE).unwrap();
        set_performance_fee_recipient(&mut store, perf_rcpt).unwrap();
        set_performance_fee(&mut store, ten_pct).unwrap();
        share_token::create_shares(&mut store, depositor, u(1_000_000_000_000_000)).unwrap();

        // 6-decimal asset => virtualShares = 10^12.
        let mut asset6 = MemoryAssetPort::new(6);
        asset6.mint(vault, u(1_009)).unwrap();
        let adapters = MockAdapterPort::new();
        let now = 100 + SECONDS_PER_YEAR;

        let dust_view = accrue_interest_view(
            &store,
            &mut asset6,
            &adapters,
            &AllowAllPredicate,
            vault,
            now,
        )
        .unwrap();
        assert_eq!(dust_view.new_total_assets, u(1_009));
        assert_eq!(dust_view.performance_fee_shares, U256::ZERO);

        // Add 1 more asset -> interest = 10 -> perfFeeAssets = 1.
        // newTotalAssetsWithoutFees = 1_009, denom = 1_010.
        // supply + virtualShares = 1_000_000_000_000_000 + 1_000_000_000_000 = 1_001_000_000_000_000.
        // perfFeeShares = floor(1 * 1_001_000_000_000_000 / 1_010) = 991_089_108_910.
        // Check rounding strictly down (< mul_div_up).
        asset6.mint(vault, U256::ONE).unwrap();
        let threshold_view = accrue_interest_view(
            &store,
            &mut asset6,
            &adapters,
            &AllowAllPredicate,
            vault,
            now,
        )
        .unwrap();
        let expected_down = U256::ONE
            .mul_div_down(u(1_001_000_000_000_000), u(1_010))
            .unwrap();
        let expected_up = U256::ONE
            .mul_div_up(u(1_001_000_000_000_000), u(1_010))
            .unwrap();
        assert_eq!(threshold_view.new_total_assets, u(1_010));
        assert_eq!(threshold_view.performance_fee_shares, expected_down);
        assert!(threshold_view.performance_fee_shares < expected_up);

        // 2) Maximum performance fee (50%) on 18-decimal asset (virtualShares = 1).
        set_performance_fee(&mut store, MAX_PERFORMANCE_FEE).unwrap();
        let mut store18 = MemoryStorage::new();
        initialize(&mut store18, u(1_000_000), 100, MAX_MAX_RATE).unwrap();
        set_performance_fee_recipient(&mut store18, perf_rcpt).unwrap();
        set_performance_fee(&mut store18, MAX_PERFORMANCE_FEE).unwrap();
        share_token::create_shares(&mut store18, depositor, u(1_000_000)).unwrap();

        let mut asset18 = MemoryAssetPort::new(18);
        // 500_001 odd interest -> floor(500_001 * 0.5) = 250_000 (rounds down!).
        asset18.mint(vault, u(1_500_001)).unwrap();
        let cap_view = accrue_interest(
            &mut store18,
            &mut asset18,
            &adapters,
            &AllowAllPredicate,
            vault,
            now,
        )
        .unwrap();
        // newTotalAssetsWithoutFees = 1_500_001 - 250_000 = 1_250_001, denom = 1_250_002.
        // shares = floor(250_000 * 1_000_001 / 1_250_002) = 199_999.
        assert_eq!(cap_view.new_total_assets, u(1_500_001));
        assert_eq!(cap_view.performance_fee_shares, u(199_999));
        assert_eq!(cap_view.management_fee_shares, U256::ZERO);
        assert_eq!(share_token::balance_of(&store18, perf_rcpt), u(199_999));
    }

    #[test]
    fn management_fee_time_weighted_loss_combined_and_same_recipient() {
        let vault = addr(0xAA);
        let depositor = addr(0x01);
        let shared_rcpt = addr(0x33);

        // 1) Combined performance + management fee over 1 full year to the SAME recipient.
        let mut store = MemoryStorage::new();
        let twenty_pct = U256::WAD.checked_div(u(5)).unwrap();
        initialize(&mut store, u(1_000_000), 1_000, MAX_MAX_RATE).unwrap();
        set_performance_fee_recipient(&mut store, shared_rcpt).unwrap();
        set_performance_fee(&mut store, twenty_pct).unwrap();
        set_management_fee_recipient(&mut store, shared_rcpt).unwrap();
        set_management_fee(&mut store, MAX_MANAGEMENT_FEE).unwrap();
        share_token::create_shares(&mut store, depositor, u(1_000_000)).unwrap();

        let mut asset = MemoryAssetPort::new(18);
        asset.mint(vault, u(1_200_000)).unwrap(); // +200_000 interest
        let adapters = MockAdapterPort::new();
        let elapsed = SECONDS_PER_YEAR;
        let now = 1_000 + elapsed;

        let perf_fee_assets = u(200_000).mul_div_down(twenty_pct, U256::WAD).unwrap();
        assert_eq!(perf_fee_assets, u(40_000));
        let mgmt_fee_assets = u(1_200_000)
            .checked_mul(u(elapsed))
            .unwrap()
            .mul_div_down(MAX_MANAGEMENT_FEE, U256::WAD)
            .unwrap();
        // ~5% of 1_200_000 = 59_999 (due to integer floor of MAX_MANAGEMENT_FEE).
        assert_eq!(mgmt_fee_assets, u(59_999));
        let without_fees = u(1_200_000)
            .checked_sub(perf_fee_assets)
            .unwrap()
            .checked_sub(mgmt_fee_assets)
            .unwrap();
        let denom = without_fees.checked_add(U256::ONE).unwrap();
        let expected_perf_shares = perf_fee_assets.mul_div_down(u(1_000_001), denom).unwrap();
        let expected_mgmt_shares = mgmt_fee_assets.mul_div_down(u(1_000_001), denom).unwrap();

        let view = accrue_interest(
            &mut store,
            &mut asset,
            &adapters,
            &AllowAllPredicate,
            vault,
            now,
        )
        .unwrap();
        assert_eq!(view.new_total_assets, u(1_200_000));
        assert_eq!(view.performance_fee_shares, expected_perf_shares);
        assert_eq!(view.management_fee_shares, expected_mgmt_shares);
        assert_eq!(
            share_token::balance_of(&store, shared_rcpt),
            expected_perf_shares
                .checked_add(expected_mgmt_shares)
                .unwrap()
        );
        assert_eq!(
            share_token::total_supply(&store),
            u(1_000_000)
                .checked_add(expected_perf_shares)
                .unwrap()
                .checked_add(expected_mgmt_shares)
                .unwrap()
        );

        // 2) Management fee is still taken on a vault loss (interest == 0).
        let mut loss_store = MemoryStorage::new();
        initialize(&mut loss_store, u(1_000_000), 1_000, MAX_MAX_RATE).unwrap();
        set_performance_fee_recipient(&mut loss_store, shared_rcpt).unwrap();
        set_performance_fee(&mut loss_store, MAX_PERFORMANCE_FEE).unwrap();
        set_management_fee_recipient(&mut loss_store, shared_rcpt).unwrap();
        set_management_fee(&mut loss_store, MAX_MANAGEMENT_FEE).unwrap();
        share_token::create_shares(&mut loss_store, depositor, u(1_000_000)).unwrap();

        let mut loss_asset = MemoryAssetPort::new(18);
        loss_asset.mint(vault, u(500_000)).unwrap(); // 50% loss
        let loss_view = accrue_interest(
            &mut loss_store,
            &mut loss_asset,
            &adapters,
            &AllowAllPredicate,
            vault,
            1_000 + SECONDS_PER_YEAR,
        )
        .unwrap();
        let loss_mgmt_assets = u(500_000)
            .checked_mul(u(SECONDS_PER_YEAR))
            .unwrap()
            .mul_div_down(MAX_MANAGEMENT_FEE, U256::WAD)
            .unwrap();
        let loss_mgmt_shares = loss_mgmt_assets
            .mul_div_down(
                u(1_000_001),
                u(500_000)
                    .checked_sub(loss_mgmt_assets)
                    .unwrap()
                    .checked_add(U256::ONE)
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(loss_view.new_total_assets, u(500_000));
        assert_eq!(loss_view.performance_fee_shares, U256::ZERO);
        assert_eq!(loss_view.management_fee_shares, loss_mgmt_shares);
        assert!(loss_mgmt_shares > U256::ZERO);

        // 3) Over 21 years at 5% management fee (>100% of totalAssets): underflows cleanly and atomically.
        let mut stale_store = MemoryStorage::new();
        initialize(&mut stale_store, u(1_000_000), 0, MAX_MAX_RATE).unwrap();
        set_management_fee_recipient(&mut stale_store, shared_rcpt).unwrap();
        set_management_fee(&mut stale_store, MAX_MANAGEMENT_FEE).unwrap();
        let snap = stale_store.clone();
        assert_eq!(
            accrue_interest(
                &mut stale_store,
                &mut loss_asset,
                &adapters,
                &AllowAllPredicate,
                vault,
                21 * SECONDS_PER_YEAR,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(stale_store, snap);
    }

    #[test]
    fn first_total_assets_latch_and_short_circuit_behavior() {
        let vault = addr(0xAA);
        let depositor = addr(0x01);
        let perf_rcpt = addr(0x11);
        let adp = addr(0xA1);

        let mut store = MemoryStorage::new();
        initialize(&mut store, U256::ZERO, 100, MAX_MAX_RATE).unwrap();
        set_performance_fee_recipient(&mut store, perf_rcpt).unwrap();
        set_performance_fee(&mut store, MAX_PERFORMANCE_FEE).unwrap();
        adapter::add_adapter(&mut store, adp).unwrap();

        let mut asset = MemoryAssetPort::new(18);
        let mut adapters = MockAdapterPort::new();
        adapters
            .configure_adapter(adp, vec![], U256::ZERO, I256::ZERO)
            .unwrap();

        // When newTotalAssets == 0, firstTotalAssets remains 0 (not latched).
        let zero_accrual = accrue_interest(
            &mut store,
            &mut asset,
            &adapters,
            &AllowAllPredicate,
            vault,
            200,
        )
        .unwrap();
        assert_eq!(zero_accrual.new_total_assets, U256::ZERO);
        assert_eq!(caps::first_total_assets(&store), U256::ZERO);
        assert_eq!(last_update(&store), 200);

        // Now deposit/seed vault and accrue: firstTotalAssets latches to 1_000_000.
        set_total_assets(&mut store, u(1_000_000)).unwrap();
        share_token::create_shares(&mut store, depositor, u(1_000_000)).unwrap();
        asset.mint(vault, u(1_000_000)).unwrap();
        adapters.set_real_assets(adp, u(200_000)).unwrap();

        let first = accrue_interest(
            &mut store,
            &mut asset,
            &adapters,
            &AllowAllPredicate,
            vault,
            200 + SECONDS_PER_YEAR,
        )
        .unwrap();
        assert_eq!(first.new_total_assets, u(1_200_000));
        assert!(first.performance_fee_shares > U256::ZERO);
        assert_eq!(caps::first_total_assets(&store), u(1_200_000));

        // Second accrual in same transaction (firstTotalAssets != 0):
        // short-circuits without consulting adapters or gates (even if adapter is missing / gate fails!).
        let broken_adapters = MockAdapterPort::new();
        let failing_gate = SelectiveGatePort::failing(VaultError::AdapterFailure);
        gates::set_receive_shares_gate(&mut store, addr(0xEE)).unwrap();
        let supply_before = share_token::total_supply(&store);

        let second_view = accrue_interest_view(
            &store,
            &mut asset,
            &broken_adapters,
            &failing_gate,
            vault,
            200 + 2 * SECONDS_PER_YEAR,
        )
        .unwrap();
        assert_eq!(
            second_view,
            AccrualViewV1 {
                new_total_assets: u(1_200_000),
                performance_fee_shares: U256::ZERO,
                management_fee_shares: U256::ZERO,
            }
        );
        assert_eq!(failing_gate.call_count(), 0);

        let second = accrue_interest(
            &mut store,
            &mut asset,
            &broken_adapters,
            &failing_gate,
            vault,
            200 + 2 * SECONDS_PER_YEAR,
        )
        .unwrap();
        assert_eq!(second, second_view);
        assert_eq!(total_assets(&store), u(1_200_000));
        assert_eq!(caps::first_total_assets(&store), u(1_200_000));
        assert_eq!(share_token::total_supply(&store), supply_before);
        assert_eq!(last_update(&store), 200 + 2 * SECONDS_PER_YEAR);
        assert_eq!(failing_gate.call_count(), 0);
    }

    #[test]
    fn recipient_gate_denial_short_circuits_and_error_propagation() {
        let vault = addr(0xAA);
        let depositor = addr(0x01);
        let perf_rcpt = addr(0x11);
        let mgmt_rcpt = addr(0x22);
        let gate_addr = addr(0xEE);

        let mut base = MemoryStorage::new();
        let twenty_pct = U256::WAD.checked_div(u(5)).unwrap();
        initialize(&mut base, u(1_000_000), 1_000, MAX_MAX_RATE).unwrap();
        set_performance_fee_recipient(&mut base, perf_rcpt).unwrap();
        set_performance_fee(&mut base, twenty_pct).unwrap();
        set_management_fee_recipient(&mut base, mgmt_rcpt).unwrap();
        set_management_fee(&mut base, MAX_MANAGEMENT_FEE).unwrap();
        gates::set_receive_shares_gate(&mut base, gate_addr).unwrap();
        share_token::create_shares(&mut base, depositor, u(1_000_000)).unwrap();

        let mut asset = MemoryAssetPort::new(18);
        asset.mint(vault, u(1_200_000)).unwrap();
        let adapters = MockAdapterPort::new();
        let now = 1_000 + SECONDS_PER_YEAR;

        // 1) Deny performance fee recipient only: perf shares = 0, mgmt shares still minted!
        let mut s1 = base.clone();
        let deny_perf = SelectiveGatePort::denying(&[perf_rcpt]);
        let v1 = accrue_interest(&mut s1, &mut asset, &adapters, &deny_perf, vault, now).unwrap();
        assert_eq!(v1.new_total_assets, u(1_200_000));
        assert_eq!(v1.performance_fee_shares, U256::ZERO);
        assert!(v1.management_fee_shares > U256::ZERO);
        assert_eq!(share_token::balance_of(&s1, perf_rcpt), U256::ZERO);
        assert_eq!(
            share_token::balance_of(&s1, mgmt_rcpt),
            v1.management_fee_shares
        );
        assert_eq!(deny_perf.call_count(), 2);

        // 2) Deny management fee recipient only: mgmt shares = 0, perf shares still minted!
        let mut s2 = base.clone();
        let deny_mgmt = SelectiveGatePort::denying(&[mgmt_rcpt]);
        let v2 = accrue_interest(&mut s2, &mut asset, &adapters, &deny_mgmt, vault, now).unwrap();
        assert_eq!(v2.new_total_assets, u(1_200_000));
        assert!(v2.performance_fee_shares > U256::ZERO);
        assert_eq!(v2.management_fee_shares, U256::ZERO);
        assert_eq!(
            share_token::balance_of(&s2, perf_rcpt),
            v2.performance_fee_shares
        );
        assert_eq!(share_token::balance_of(&s2, mgmt_rcpt), U256::ZERO);
        assert_eq!(deny_mgmt.call_count(), 2);

        // 3) Deny both recipients: both fee shares = 0, interest still accrues cleanly.
        let mut s3 = base.clone();
        let deny_both = SelectiveGatePort::denying(&[perf_rcpt, mgmt_rcpt]);
        let v3 = accrue_interest(&mut s3, &mut asset, &adapters, &deny_both, vault, now).unwrap();
        assert_eq!(
            v3,
            AccrualViewV1 {
                new_total_assets: u(1_200_000),
                performance_fee_shares: U256::ZERO,
                management_fee_shares: U256::ZERO,
            }
        );
        assert_eq!(total_assets(&s3), u(1_200_000));
        assert_eq!(last_update(&s3), now);

        // 4) Short-circuit: when interest == 0 and elapsed == 0, gate is NEVER invoked.
        let failing_gate = SelectiveGatePort::failing(VaultError::AdapterFailure);
        let no_call =
            accrue_interest_view(&base, &mut asset, &adapters, &failing_gate, vault, 1_000)
                .unwrap();
        assert_eq!(no_call.new_total_assets, u(1_000_000));
        assert_eq!(failing_gate.call_count(), 0);

        // 5) Gate error during an active fee check propagates atomically.
        let mut s5 = base.clone();
        let snap = s5.clone();
        assert_eq!(
            accrue_interest(&mut s5, &mut asset, &adapters, &failing_gate, vault, now),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(s5, snap);
        assert_eq!(failing_gate.call_count(), 1);
    }

    #[test]
    fn accrue_interest_atomicity_on_adapter_cast_mint_and_storage_errors() {
        let vault = addr(0xAA);
        let perf_rcpt = addr(0x11);
        let mgmt_rcpt = addr(0x22);
        let adp = addr(0xA1);

        // 1) Unconfigured adapter error leaves storage unchanged.
        let mut s1 = MemoryStorage::new();
        initialize(&mut s1, u(1_000), 100, MAX_MAX_RATE).unwrap();
        adapter::add_adapter(&mut s1, adp).unwrap();
        let mut asset = MemoryAssetPort::new(18);
        asset.mint(vault, u(1_000)).unwrap();
        let empty_adapters = MockAdapterPort::new();
        let snap1 = s1.clone();
        assert_eq!(
            accrue_interest(
                &mut s1,
                &mut asset,
                &empty_adapters,
                &AllowAllPredicate,
                vault,
                200,
            ),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(s1, snap1);

        // 2) new_total_assets > u128::MAX passes view (U256) but fails accrue_interest atomically with CastOverflow.
        let mut s2 = MemoryStorage::new();
        let u128_max = U256::from_u128(u128::MAX);
        initialize(&mut s2, u128_max, 0, MAX_MAX_RATE).unwrap();
        let mut big_asset = MemoryAssetPort::new(18);
        big_asset
            .mint(vault, u128_max.checked_add(u(1_000)).unwrap())
            .unwrap();
        let view_over = accrue_interest_view(
            &s2,
            &mut big_asset,
            &empty_adapters,
            &AllowAllPredicate,
            vault,
            SECONDS_PER_YEAR,
        )
        .unwrap();
        assert!(view_over.new_total_assets > u128_max);

        let snap2 = s2.clone();
        assert_eq!(
            accrue_interest(
                &mut s2,
                &mut big_asset,
                &empty_adapters,
                &AllowAllPredicate,
                vault,
                SECONDS_PER_YEAR,
            ),
            Err(VaultError::CastOverflow)
        );
        assert_eq!(s2, snap2);

        // 3) Second mint (management_fee_shares) overflows recipient balance AFTER performance_fee_shares
        //    would succeed: entire accrue_interest rolls back atomically (no partial perf mint, no total_assets/last_update/first_total_assets change).
        let mut s3 = MemoryStorage::new();
        let depositor = addr(0x01);
        let ten_pct = U256::WAD.checked_div(u(10)).unwrap();
        initialize(&mut s3, u(1_000_000), 1_000, MAX_MAX_RATE).unwrap();
        set_performance_fee_recipient(&mut s3, perf_rcpt).unwrap();
        set_performance_fee(&mut s3, ten_pct).unwrap();
        set_management_fee_recipient(&mut s3, mgmt_rcpt).unwrap();
        set_management_fee(&mut s3, MAX_MANAGEMENT_FEE).unwrap();
        share_token::create_shares(&mut s3, depositor, u(1_000_000)).unwrap();

        let mut asset3 = MemoryAssetPort::new(18);
        asset3.mint(vault, u(1_200_000)).unwrap();
        let now = 1_000 + SECONDS_PER_YEAR;
        let preview = accrue_interest_view(
            &s3,
            &mut asset3,
            &empty_adapters,
            &AllowAllPredicate,
            vault,
            now,
        )
        .unwrap();
        assert!(preview.performance_fee_shares > U256::ZERO);
        assert!(preview.management_fee_shares > U256::ZERO);

        // Trigger overflow on mgmt_rcpt's balance_of while perf_rcpt mint succeeds first:
        // the entire accrual must revert atomically.
        let mgmt_bal_key =
            crate::storage_codec::map_key(share_token::MODULE, "balance_of", &mgmt_rcpt);
        put_bytes32(&mut s3, &mgmt_bal_key, U256::MAX.to_be_bytes()).unwrap();
        let snap3 = s3.clone();
        assert_eq!(
            accrue_interest(
                &mut s3,
                &mut asset3,
                &empty_adapters,
                &AllowAllPredicate,
                vault,
                now,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(s3, snap3);
        assert_eq!(share_token::balance_of(&s3, perf_rcpt), U256::ZERO);
        assert_eq!(share_token::total_supply(&s3), u(1_000_000));
        assert_eq!(total_assets(&s3), u(1_000_000));
        assert_eq!(last_update(&s3), 1_000);
        assert_eq!(caps::first_total_assets(&s3), U256::ZERO);

        // 4) Corrupted storage fails closed on fallible APIs and never panics on total getters.
        let mut corrupt = MemoryStorage::new();
        corrupt.put(&total_assets_key(), &[0xFF; 31]);
        corrupt.put(&last_update_key(), &[0xFF; 7]);
        corrupt.put(&max_rate_key(), &[0xFF; 9]);
        corrupt.put(&performance_fee_key(), &[0xFF; 3]);
        corrupt.put(&performance_fee_recipient_key(), &[0xFF; 19]);
        corrupt.put(&management_fee_key(), &[0xFF; 33]);
        corrupt.put(&management_fee_recipient_key(), &[0xFF; 21]);

        assert_eq!(total_assets(&corrupt), U256::ZERO);
        assert_eq!(last_update(&corrupt), 0);
        assert_eq!(max_rate(&corrupt), U256::ZERO);
        assert_eq!(performance_fee(&corrupt), U256::ZERO);
        assert_eq!(performance_fee_recipient(&corrupt), ZERO_ADDRESS);
        assert_eq!(management_fee(&corrupt), U256::ZERO);
        assert_eq!(management_fee_recipient(&corrupt), ZERO_ADDRESS);

        let snap_corrupt = corrupt.clone();
        assert_eq!(
            accrue_interest_view(
                &corrupt,
                &mut asset,
                &empty_adapters,
                &AllowAllPredicate,
                vault,
                200,
            ),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            set_performance_fee(&mut corrupt, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            set_management_fee(&mut corrupt, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            set_performance_fee_recipient(&mut corrupt, perf_rcpt),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            set_management_fee_recipient(&mut corrupt, mgmt_rcpt),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(corrupt, snap_corrupt);
    }
}
