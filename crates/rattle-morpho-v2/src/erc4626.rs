//! Morpho Vault V2 ERC-4626 accounting kernel.
//!
//! Composes the landed kernel modules ([`crate::fees`], [`crate::share_token`],
//! [`crate::gates`], [`crate::adapter`], [`crate::caps`], [`crate::allocation`],
//! [`crate::ports`], [`crate::storage_codec`], [`crate::abi`], [`crate::u256`])
//! to implement Morpho Vault V2's ERC-4626 core accounting (`src/VaultV2.sol`):
//!
//! - Constructor/immutable helpers: [`decimal_offset_for_decimals`],
//!   [`decimals_for_asset_decimals`], [`virtual_shares_for_decimals`],
//!   [`initialize`], [`initialize_immutables`], [`asset`], [`decimals`],
//!   [`virtual_shares`].
//! - Accrual and view functions: [`total_assets`], [`accrue_interest_view`],
//!   [`accrue_interest`], [`preview_deposit`], [`preview_mint`],
//!   [`preview_withdraw`], [`preview_redeem`], [`convert_to_shares`],
//!   [`convert_to_assets`].
//! - Intentionally zeroed ERC-4626 `max*` functions: [`max_deposit`],
//!   [`max_mint`], [`max_withdraw`], [`max_redeem`] (matching `VaultV2.sol`
//!   lines 701–719).
//! - Core entrypoints: [`deposit`], [`mint`], [`withdraw`], [`redeem`], and
//!   [`force_deallocate`].
//! - Transaction-boundary helper: [`clear_first_total_assets`] for resetting
//!   [`crate::caps`]'s EVM-transient `firstTotalAssets` latch between
//!   independent transactions.
//!
//! # Trust boundary and atomicity
//!
//! This module is pure `no_std + alloc`, `unsafe`-free, panic-free
//! deterministic state logic over [`VaultStorage`], [`AssetPort`],
//! [`AdapterPort`], [`AdapterRegistryPort`], and [`GatePredicatePort`]. It
//! performs no external calls, receipts, or event emission.
//!
//! - **Storage atomicity:** Every mutating entrypoint (`initialize`,
//!   `initialize_immutables`, `deposit`, `mint`, `withdraw`, `redeem`,
//!   `force_deallocate`) stages all [`VaultStorage`] writes in an isolated
//!   overlay and commits them only after every check, accrual, gate predicate,
//!   adapter call, and asset transfer succeeds. Any error leaves `storage`
//!   byte-for-byte unchanged.
//! - **Asset-port rollback on late failures:** If `deposit`/`mint` pulls
//!   tokens from `caller` into `vault` and a subsequent liquidity-adapter
//!   allocation or transfer fails, `vault` transfers `assets` back to `caller`
//!   before returning the error. Likewise, if `force_deallocate` pulls
//!   deallocated tokens from `adapter` into `vault` and the penalty withdrawal
//!   fails, `vault` returns `assets` to `adapter`. Because [`AssetPort`] does
//!   not expose an allowance-restore primitive, finite ERC-20 allowances
//!   consumed by `transfer_from` before a late adapter/cap revert require
//!   host-level transaction rollback when full EVM revert semantics are needed.
//! - **Transient `firstTotalAssets` semantics:** In `VaultV2.sol`,
//!   `firstTotalAssets` is EIP-1153 transient storage that persists across calls
//!   within a single transaction (e.g. `deposit` -> `allocateInternal`,
//!   `forceDeallocate` -> `withdraw`, or `multicall`) and resets to `0` at the
//!   end of each transaction. Because [`crate::caps`] stores `first_total_assets`
//!   in [`VaultStorage`] without a public reset function, mutating entrypoints
//!   preserve the within-transaction latch and expose
//!   [`clear_first_total_assets`] for the outer router/runtime to invoke at
//!   transaction boundaries.
//! - **Router composition of `forceDeallocate`:** Callers may either invoke
//!   [`force_deallocate`] directly (which executes the full Morpho sequence
//!   atomically in one staged overlay, invoking the internal withdraw path with
//!   `receiver = ctx.vault` and `selector = force_deallocate_selector()`) or
//!   compose the stages manually in a router:
//!   1. `let plan = allocation::force_deallocate_plan_with_sender(...)`
//!   2. `asset.transfer_from(vault, adapter, vault, assets)`
//!   3. `erc4626::withdraw(..., &VaultContextV1::with_selector(vault, now, force_deallocate_selector()), &WithdrawRequestV1 { caller, receiver: vault, owner: on_behalf, assets: plan.penalty_assets })`
//!
//!   When composing manually, wrap all three steps in a single host transaction
//!   so any failure rolls back atomically.
//! - **No global pause:** Matching `VaultV2.sol`, there is no separate pause
//!   flag; restrictions are expressed exclusively through the four gates
//!   ([`crate::gates`]) and caps ([`crate::caps`]), while all four `max*`
//!   functions unconditionally return [`U256::ZERO`].

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::abi;
use crate::adapter;
use crate::allocation;
use crate::caps;
use crate::fees::{self, AccrualViewV1};
use crate::gates::{self, GatePredicatePort};
use crate::kernels::{decimal, exchange};
use crate::ports::{AdapterPort, AdapterRegistryPort, AssetPort};
use crate::share_token;
use crate::storage_codec::{
    get_address, get_bytes, get_bytes32, put_address, put_bytes, put_bytes32, scalar_key,
    VaultStorage,
};
use crate::types::{ensure, Address, Bytes32, VaultError, VaultResult};
use crate::u256::U256;

/// Storage namespace for the ERC-4626 accounting kernel.
pub const MODULE: &str = "erc4626";

const ZERO_ADDRESS: Address = [0u8; 20];

const FIELD_ASSET: &str = "asset";
const FIELD_DECIMALS: &str = "decimals";
const FIELD_VIRTUAL_SHARES: &str = "virtual_shares";
const CAPS_FIELD_FIRST_TOTAL_ASSETS: &str = "first_total_assets";

/// Immutable vault parameters produced by [`initialize`] /
/// [`initialize_immutables`], matching `VaultV2.constructor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultInitV1 {
    /// Underlying ERC-20 asset address (`VaultV2.asset`).
    pub asset: Address,
    /// Vault share decimals `max(18, asset_decimals)` (`VaultV2.decimals`).
    pub decimals: u8,
    /// Virtual share offset `10 ** max(0, 18 - asset_decimals)` (`VaultV2.virtualShares`).
    pub virtual_shares: U256,
    /// Initial `lastUpdate` timestamp recorded in `fees`.
    pub last_update: u64,
}

/// Execution context for ERC-4626 mutating entrypoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultContextV1 {
    /// Vault contract address (`address(this)` in `VaultV2.sol`).
    pub vault: Address,
    /// Current block timestamp (`u64`, mirroring `uint64 lastUpdate`).
    pub now: u64,
    /// Optional 4-byte EVM selector override forwarded to liquidity adapters
    /// (`msg.sig` in `VaultV2.sol`). When `None`, each entrypoint forwards its
    /// own canonical selector.
    pub selector_override: Option<[u8; 4]>,
}

impl VaultContextV1 {
    /// Constructs a context using each entrypoint's default canonical selector.
    pub const fn new(vault: Address, now: u64) -> Self {
        Self {
            vault,
            now,
            selector_override: None,
        }
    }

    /// Constructs a context with an explicit 4-byte selector forwarded to
    /// liquidity adapters (e.g. when routing `forceDeallocate`'s internal
    /// `withdraw` call).
    pub const fn with_selector(vault: Address, now: u64, selector: [u8; 4]) -> Self {
        Self {
            vault,
            now,
            selector_override: Some(selector),
        }
    }
}

/// Request payload for [`deposit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositRequestV1 {
    /// External caller (`msg.sender`), whose assets are pulled and checked
    /// against `sendAssetsGate`.
    pub caller: Address,
    /// Share recipient (`onBehalf`), checked against `receiveSharesGate`.
    pub on_behalf: Address,
    /// Underlying asset amount to deposit.
    pub assets: U256,
}

/// Request payload for [`mint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintRequestV1 {
    /// External caller (`msg.sender`), whose assets are pulled and checked
    /// against `sendAssetsGate`.
    pub caller: Address,
    /// Share recipient (`onBehalf`), checked against `receiveSharesGate`.
    pub on_behalf: Address,
    /// Exact share amount to mint.
    pub shares: U256,
}

/// Request payload for [`withdraw`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawRequestV1 {
    /// External caller (`msg.sender`), who spends `owner`'s share allowance
    /// when `caller != owner`.
    pub caller: Address,
    /// Underlying asset recipient, checked against `receiveAssetsGate` (with
    /// `receiver == vault` always allowed).
    pub receiver: Address,
    /// Share owner (`onBehalf`), checked against `sendSharesGate`.
    pub owner: Address,
    /// Exact underlying asset amount to withdraw.
    pub assets: U256,
}

/// Request payload for [`redeem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedeemRequestV1 {
    /// External caller (`msg.sender`), who spends `owner`'s share allowance
    /// when `caller != owner`.
    pub caller: Address,
    /// Underlying asset recipient, checked against `receiveAssetsGate` (with
    /// `receiver == vault` always allowed).
    pub receiver: Address,
    /// Share owner (`onBehalf`), checked against `sendSharesGate`.
    pub owner: Address,
    /// Exact share amount to burn.
    pub shares: U256,
}

/// Request payload for [`force_deallocate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForceDeallocateRequestV1<'a> {
    /// External caller (`msg.sender`), forwarded to `adapter.deallocate` and
    /// spending `on_behalf`'s share allowance when `caller != on_behalf`.
    pub caller: Address,
    /// Target allowlisted adapter to deallocate from.
    pub adapter: Address,
    /// Opaque adapter deallocation payload.
    pub data: &'a [u8],
    /// Underlying asset amount to deallocate from `adapter` into the vault.
    pub assets: U256,
    /// Share owner paying the penalty withdrawal (`onBehalf`).
    pub on_behalf: Address,
}

/// Result returned by [`force_deallocate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForceDeallocateResultV1 {
    /// Cap ids returned by the adapter's `deallocate` call.
    pub ids: Vec<Bytes32>,
    /// Ceiling-rounded penalty assets (`ceil(assets * penalty / WAD)`).
    pub penalty_assets: U256,
    /// Penalty shares burned from `on_behalf` via withdraw-to-vault semantics.
    pub penalty_shares: U256,
}

/// Returns the 4-byte EVM selector for `IERC4626.deposit(uint256,address)`.
pub fn deposit_selector() -> [u8; 4] {
    abi::selector("deposit(uint256,address)")
}

/// Returns the 4-byte EVM selector for `IERC4626.mint(uint256,address)`.
pub fn mint_selector() -> [u8; 4] {
    abi::selector("mint(uint256,address)")
}

/// Returns the 4-byte EVM selector for `IERC4626.withdraw(uint256,address,address)`.
pub fn withdraw_selector() -> [u8; 4] {
    allocation::withdraw_selector()
}

/// Returns the 4-byte EVM selector for `IERC4626.redeem(uint256,address,address)`.
pub fn redeem_selector() -> [u8; 4] {
    allocation::redeem_selector()
}

/// Returns the 4-byte EVM selector for
/// `IVaultV2.forceDeallocate(address,bytes,uint256,address)`.
pub fn force_deallocate_selector() -> [u8; 4] {
    allocation::force_deallocate_selector()
}

fn asset_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_ASSET)
}

fn decimals_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_DECIMALS)
}

fn virtual_shares_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_VIRTUAL_SHARES)
}

fn caps_first_total_assets_key() -> Vec<u8> {
    scalar_key(caps::MODULE, CAPS_FIELD_FIRST_TOTAL_ASSETS)
}

/// Deterministic write-overlay over a read-only [`VaultStorage`] snapshot so
/// multi-module ERC-4626 transitions commit atomically or leave storage
/// untouched on error.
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

fn commit_writes<S: VaultStorage + ?Sized>(
    storage: &mut S,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) {
    for (key, value) in writes {
        match value {
            Some(bytes) => storage.put(&key, &bytes),
            None => storage.del(&key),
        }
    }
}

/// Computes Morpho Vault V2's decimal offset `max(0, 18 - asset_decimals)`.
///
/// Mirrors `uint256 decimalOffset = uint256(18).zeroFloorSub(assetDecimals)` in
/// `VaultV2.constructor`.
pub const fn decimal_offset_for_decimals(asset_decimals: u8) -> u8 {
    decimal::offset(asset_decimals)
}

/// Computes Morpho Vault V2's vault share decimals `max(18, asset_decimals)`.
///
/// Mirrors `decimals = uint8(assetDecimals + decimalOffset)` in
/// `VaultV2.constructor`.
pub const fn decimals_for_asset_decimals(asset_decimals: u8) -> u8 {
    decimal::normalized_precision(asset_decimals)
}

/// Computes Morpho Vault V2's virtual share offset
/// `10 ** max(0, 18 - asset_decimals)`, delegating to
/// [`fees::virtual_shares_for_decimals`].
pub const fn virtual_shares_for_decimals(asset_decimals: u8) -> U256 {
    decimal::scale_factor(asset_decimals)
}

/// Returns the stored underlying asset address (`[0u8; 20]` when unset).
pub fn asset<S: VaultStorage + ?Sized>(storage: &S) -> Address {
    get_address(storage, &asset_key()).unwrap_or(ZERO_ADDRESS)
}

/// Returns the stored vault share decimal precision (`0` when unset).
pub fn decimals<S: VaultStorage + ?Sized>(storage: &S) -> u8 {
    match get_bytes(storage, &decimals_key()) {
        Ok(raw) if raw.len() == 1 => raw[0],
        _ => 0,
    }
}

/// Returns the stored virtual shares offset (`U256::ZERO` when unset).
pub fn virtual_shares<S: VaultStorage + ?Sized>(storage: &S) -> U256 {
    get_bytes32(storage, &virtual_shares_key())
        .map(U256::from_be_bytes)
        .unwrap_or(U256::ZERO)
}

/// Initializes the ERC-4626 immutables (`asset`, `decimals`, `virtual_shares`)
/// and interest storage (`_totalAssets = 0`, `lastUpdate = now`, `maxRate = 0`)
/// atomically without initializing `share_token` `name`/`symbol`.
///
/// Mirrors `VaultV2.constructor` (where `name` and `symbol` start empty and are
/// later configured by the owner). Rejects `asset_addr == [0u8; 20]` with
/// [`VaultError::ZeroAddress`].
pub fn initialize_immutables<S: VaultStorage + ?Sized, A: AssetPort + ?Sized>(
    storage: &mut S,
    asset_port: &A,
    asset_addr: Address,
    now: u64,
) -> VaultResult<VaultInitV1> {
    ensure(asset_addr != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let asset_decimals = asset_port.decimals();
    let vault_decimals = decimals_for_asset_decimals(asset_decimals);
    let virt_shares = virtual_shares_for_decimals(asset_decimals);

    let writes = {
        let mut staged = StagedStorage::new(&*storage);
        put_address(&mut staged, &asset_key(), asset_addr)?;
        put_bytes(&mut staged, &decimals_key(), &[vault_decimals])?;
        put_bytes32(
            &mut staged,
            &virtual_shares_key(),
            virt_shares.to_be_bytes(),
        )?;
        fees::initialize(&mut staged, U256::ZERO, now, U256::ZERO)?;
        staged.into_writes()
    };

    commit_writes(storage, writes);
    Ok(VaultInitV1 {
        asset: asset_addr,
        decimals: vault_decimals,
        virtual_shares: virt_shares,
        last_update: now,
    })
}

/// Initializes the ERC-4626 immutables (`asset`, `decimals`, `virtual_shares`),
/// interest storage (`_totalAssets = 0`, `lastUpdate = now`, `maxRate = 0`),
/// and share-token metadata (`name`, `symbol`, `decimals`, `total_supply = 0`)
/// atomically.
///
/// Rejects `asset_addr == [0u8; 20]` with [`VaultError::ZeroAddress`] and
/// invalid `name`/`symbol` with [`VaultError::InvalidInput`] without mutating
/// storage.
pub fn initialize<S: VaultStorage + ?Sized, A: AssetPort + ?Sized>(
    storage: &mut S,
    asset_port: &A,
    asset_addr: Address,
    name: &str,
    symbol: &str,
    now: u64,
) -> VaultResult<VaultInitV1> {
    ensure(asset_addr != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let asset_decimals = asset_port.decimals();
    let vault_decimals = decimals_for_asset_decimals(asset_decimals);
    let virt_shares = virtual_shares_for_decimals(asset_decimals);

    let writes = {
        let mut staged = StagedStorage::new(&*storage);
        put_address(&mut staged, &asset_key(), asset_addr)?;
        put_bytes(&mut staged, &decimals_key(), &[vault_decimals])?;
        put_bytes32(
            &mut staged,
            &virtual_shares_key(),
            virt_shares.to_be_bytes(),
        )?;
        fees::initialize(&mut staged, U256::ZERO, now, U256::ZERO)?;
        share_token::initialize(&mut staged, name, symbol, vault_decimals, U256::ZERO)?;
        staged.into_writes()
    };

    commit_writes(storage, writes);
    Ok(VaultInitV1 {
        asset: asset_addr,
        decimals: vault_decimals,
        virtual_shares: virt_shares,
        last_update: now,
    })
}

/// Clears the transaction-scoped `caps::first_total_assets` latch.
///
/// In `VaultV2.sol`, `firstTotalAssets` is EIP-1153 transient storage that
/// resets automatically at the end of each transaction. Because [`crate::caps`]
/// persists `first_total_assets` in [`VaultStorage`], routers and hosts should
/// call this helper between independent transactions while keeping it latched
/// across sub-calls within a single transaction (such as `multicall` or
/// `forceDeallocate` -> `withdraw`).
pub fn clear_first_total_assets<S: VaultStorage + ?Sized>(storage: &mut S) {
    storage.del(&caps_first_total_assets_key());
}

/// Computes Morpho Vault V2's `accrueInterestView()` without mutating storage,
/// delegating directly to [`fees::accrue_interest_view`].
pub fn accrue_interest_view<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
) -> VaultResult<AccrualViewV1> {
    fees::accrue_interest_view(storage, asset, adapters, gates, vault, now)
}

/// Accrues interest, mints fee shares, updates `_totalAssets` and `lastUpdate`,
/// and latches `caps::first_total_assets` atomically, delegating directly to
/// [`fees::accrue_interest`].
pub fn accrue_interest<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
) -> VaultResult<AccrualViewV1> {
    fees::accrue_interest(storage, asset, adapters, gates, vault, now)
}

/// Returns the live accrued total assets of the vault (`VaultV2.totalAssets()`),
/// applying `maxRate` smoothing and adapter `realAssets()` summation without
/// mutating storage.
///
/// Takes immutable `&S` and `&P` (accepting both `&` and `&mut` references at
/// call sites via Rust reborrow coercion) and `&mut A` because
/// [`AssetPort::balance_of`] requires `&mut self`.
pub fn total_assets<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
) -> VaultResult<U256> {
    let view = accrue_interest_view(storage, asset, adapters, gates, vault, now)?;
    Ok(view.new_total_assets)
}

/// Returns `(new_total_assets + 1, new_total_supply + virtual_shares)` after
/// applying [`fees::accrue_interest_view`], matching `VaultV2.sol` lines
/// 660–685.
fn preview_ratio<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
) -> VaultResult<(U256, U256)> {
    let view = fees::accrue_interest_view(storage, asset, adapters, gates, vault, now)?;
    let new_total_supply = share_token::total_supply(storage)
        .checked_add(view.performance_fee_shares)?
        .checked_add(view.management_fee_shares)?;
    let virt_shares = virtual_shares_for_decimals(asset.decimals());
    let total_shares = new_total_supply.checked_add(virt_shares)?;
    let total_assets_plus_one = view.new_total_assets.checked_add(U256::ONE)?;
    Ok((total_assets_plus_one, total_shares))
}

/// Mirrors `VaultV2.previewDeposit(assets)`: returns minted shares rounded
/// **down** using `assets.mul_div_down(newTotalSupply + virtualShares, newTotalAssets + 1)`.
pub fn preview_deposit<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
    assets: U256,
) -> VaultResult<U256> {
    let (total_assets_plus_one, total_shares) =
        preview_ratio(storage, asset, adapters, gates, vault, now)?;
    exchange::convert(
        assets,
        total_shares,
        total_assets_plus_one,
        exchange::Rounding::Down,
    )
}

/// Mirrors `VaultV2.previewMint(shares)`: returns required assets rounded
/// **up** using `shares.mul_div_up(newTotalAssets + 1, newTotalSupply + virtualShares)`.
pub fn preview_mint<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
    shares: U256,
) -> VaultResult<U256> {
    let (total_assets_plus_one, total_shares) =
        preview_ratio(storage, asset, adapters, gates, vault, now)?;
    exchange::convert(
        shares,
        total_assets_plus_one,
        total_shares,
        exchange::Rounding::Up,
    )
}

/// Mirrors `VaultV2.previewWithdraw(assets)`: returns burned shares rounded
/// **up** using `assets.mul_div_up(newTotalSupply + virtualShares, newTotalAssets + 1)`.
pub fn preview_withdraw<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
    assets: U256,
) -> VaultResult<U256> {
    let (total_assets_plus_one, total_shares) =
        preview_ratio(storage, asset, adapters, gates, vault, now)?;
    exchange::convert(
        assets,
        total_shares,
        total_assets_plus_one,
        exchange::Rounding::Up,
    )
}

/// Mirrors `VaultV2.previewRedeem(shares)`: returns withdrawn assets rounded
/// **down** using `shares.mul_div_down(newTotalAssets + 1, newTotalSupply + virtualShares)`.
pub fn preview_redeem<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
    shares: U256,
) -> VaultResult<U256> {
    let (total_assets_plus_one, total_shares) =
        preview_ratio(storage, asset, adapters, gates, vault, now)?;
    exchange::convert(
        shares,
        total_assets_plus_one,
        total_shares,
        exchange::Rounding::Down,
    )
}

/// Mirrors `VaultV2.convertToShares(assets)`: delegates directly to
/// [`preview_deposit`] (rounded down, accounting for unaccrued interest and fees).
pub fn convert_to_shares<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
    assets: U256,
) -> VaultResult<U256> {
    preview_deposit(storage, asset, adapters, gates, vault, now, assets)
}

/// Mirrors `VaultV2.convertToAssets(shares)`: delegates directly to
/// [`preview_redeem`] (rounded down, accounting for unaccrued interest and fees).
pub fn convert_to_assets<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    vault: Address,
    now: u64,
    shares: U256,
) -> VaultResult<U256> {
    preview_redeem(storage, asset, adapters, gates, vault, now, shares)
}

/// Mirrors `VaultV2.maxDeposit(address)`: unconditionally returns [`U256::ZERO`]
/// because gate calls cannot guarantee revert-free upper bounds.
pub const fn max_deposit(_receiver: Address) -> U256 {
    U256::ZERO
}

/// Mirrors `VaultV2.maxMint(address)`: unconditionally returns [`U256::ZERO`]
/// because gate calls cannot guarantee revert-free upper bounds.
pub const fn max_mint(_receiver: Address) -> U256 {
    U256::ZERO
}

/// Mirrors `VaultV2.maxWithdraw(address)`: unconditionally returns [`U256::ZERO`]
/// because gate calls cannot guarantee revert-free upper bounds.
pub const fn max_withdraw(_owner: Address) -> U256 {
    U256::ZERO
}

/// Mirrors `VaultV2.maxRedeem(address)`: unconditionally returns [`U256::ZERO`]
/// because gate calls cannot guarantee revert-free upper bounds.
pub const fn max_redeem(_owner: Address) -> U256 {
    U256::ZERO
}

/// Applies `_totalAssets += assets.toUint128()` on `storage`, mirroring
/// `VaultV2.enter` line 746 (`CastOverflow` if `assets > u128::MAX`;
/// `ArithmeticOverflow` if the `u128` addition overflows).
fn increase_total_assets_u128<S: VaultStorage + ?Sized>(
    storage: &mut S,
    assets: U256,
) -> VaultResult<()> {
    let delta = assets.checked_to_u128()?;
    let current = fees::total_assets(storage).checked_to_u128()?;
    let next = current
        .checked_add(delta)
        .ok_or(VaultError::ArithmeticOverflow)?;
    fees::set_total_assets(storage, U256::from_u128(next))
}

/// Applies `_totalAssets -= assets.toUint128()` on `storage`, mirroring
/// `VaultV2.exit` line 784 (`CastOverflow` if `assets > u128::MAX`;
/// `ArithmeticOverflow` if the `u128` subtraction underflows).
fn decrease_total_assets_u128<S: VaultStorage + ?Sized>(
    storage: &mut S,
    assets: U256,
) -> VaultResult<()> {
    let delta = assets.checked_to_u128()?;
    let current = fees::total_assets(storage).checked_to_u128()?;
    let next = current
        .checked_sub(delta)
        .ok_or(VaultError::ArithmeticOverflow)?;
    fees::set_total_assets(storage, U256::from_u128(next))
}

/// Shared staged implementation of `VaultV2.enter` (`src/VaultV2.sol` lines
/// 740–750) executed after interest accrual and share/asset pricing.
#[allow(clippy::too_many_arguments)]
fn enter_staged<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    staged: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    ctx: &VaultContextV1,
    caller: Address,
    on_behalf: Address,
    assets: U256,
    shares: U256,
    selector: [u8; 4],
) -> VaultResult<()> {
    gates::require_can_receive_shares(staged, gates, on_behalf)?;
    gates::require_can_send_assets(staged, gates, caller)?;

    // Stage share creation and `_totalAssets += assets.toUint128()` before
    // touching `AssetPort` so zero-address (`on_behalf == [0; 20]`), cast, or
    // supply overflow fails without side effects.
    share_token::create_shares(staged, on_behalf, shares)?;
    increase_total_assets_u128(staged, assets)?;

    let liq_adapter = adapter::liquidity_adapter(staged);
    if liq_adapter != ZERO_ADDRESS {
        adapter::require_adapter_in_registry(staged, registry, liq_adapter)?;
    }

    asset.transfer_from(ctx.vault, caller, ctx.vault, assets)?;

    if liq_adapter != ZERO_ADDRESS {
        let liq_data = adapter::liquidity_data(staged);

        // Mirrors `allocateInternal`: accrue interest again before allocating.
        // If `first_total_assets` was already latched above, this short-circuits
        // in O(1); on the very first deposit into an empty vault, this latches
        // `first_total_assets` to the newly deposited `assets` so relative caps
        // evaluate identically to `VaultV2.sol`.
        let alloc_res = (|| -> VaultResult<()> {
            let _ = fees::accrue_interest(staged, asset, adapters, gates, ctx.vault, ctx.now)?;
            let _ = allocation::allocate(
                staged,
                adapters,
                registry,
                liq_adapter,
                &liq_data,
                assets,
                selector,
                caller,
            )?;
            asset.transfer(ctx.vault, liq_adapter, assets)?;
            Ok(())
        })();

        if let Err(err) = alloc_res {
            if !assets.is_zero() && caller != ctx.vault {
                let _ = asset.transfer(ctx.vault, caller, assets);
            }
            return Err(err);
        }
    }

    Ok(())
}

/// Shared staged implementation of `VaultV2.withdraw` + `VaultV2.exit`
/// (`src/VaultV2.sol` lines 753–787), reused by [`withdraw`], [`redeem`], and
/// [`force_deallocate`].
#[allow(clippy::too_many_arguments)]
fn exit_staged<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    staged: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    ctx: &VaultContextV1,
    caller: Address,
    receiver: Address,
    owner: Address,
    assets: U256,
    shares: U256,
    selector: [u8; 4],
) -> VaultResult<()> {
    gates::require_can_send_shares(staged, gates, owner)?;
    gates::require_can_receive_assets(staged, gates, ctx.vault, receiver)?;
    ensure(receiver != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    // Enforce share allowance (when `caller != owner`), share burn, and
    // `_totalAssets -= assets.toUint128()` on staged storage before triggering
    // any liquidity-adapter deallocation or ERC-20 transfer.
    if caller != owner {
        let current_allowance = share_token::allowance(staged, owner, caller);
        if current_allowance != U256::MAX {
            let remaining = current_allowance
                .checked_sub(shares)
                .map_err(|_| VaultError::InsufficientAllowance)?;
            share_token::set_allowance(staged, owner, caller, remaining)?;
        }
    }

    share_token::delete_shares(staged, owner, shares)?;
    decrease_total_assets_u128(staged, assets)?;

    let idle_before = asset.balance_of(ctx.vault)?;
    let pulled_shortfall = if assets > idle_before {
        let shortfall = assets.checked_sub(idle_before)?;
        let liq_adapter = adapter::liquidity_adapter(staged);
        let _ = allocation::ensure_liquidity_with_context(
            staged, asset, adapters, registry, ctx.vault, assets, selector, caller,
        )?;
        Some((liq_adapter, shortfall))
    } else {
        None
    };

    if let Err(err) = asset.transfer(ctx.vault, receiver, assets) {
        if let Some((liq_adapter, shortfall)) = pulled_shortfall {
            if !shortfall.is_zero() && liq_adapter != ctx.vault {
                let _ = asset.transfer(ctx.vault, liq_adapter, shortfall);
            }
        }
        return Err(err);
    }

    Ok(())
}

/// Mirrors `VaultV2.deposit(assets, onBehalf)`: accrues interest, previews
/// minted shares (rounded down), checks `receiveSharesGate(on_behalf)` and
/// `sendAssetsGate(caller)`, pulls `assets` from `caller`, mints shares to
/// `on_behalf`, increments `_totalAssets`, and forwards `assets` to the
/// configured `liquidity_adapter` (if non-zero).
///
/// Returns the minted share amount. Leaves `storage` byte-for-byte unchanged
/// on any error.
pub fn deposit<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    ctx: &VaultContextV1,
    req: &DepositRequestV1,
) -> VaultResult<U256> {
    ensure(ctx.vault != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    ensure(req.caller != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let selector = ctx.selector_override.unwrap_or_else(deposit_selector);
    let (shares, writes) = {
        let mut staged = StagedStorage::new(&*storage);
        let _ = fees::accrue_interest(&mut staged, asset, adapters, gates, ctx.vault, ctx.now)?;
        let shares = preview_deposit(
            &staged, asset, adapters, gates, ctx.vault, ctx.now, req.assets,
        )?;
        enter_staged(
            &mut staged,
            asset,
            adapters,
            registry,
            gates,
            ctx,
            req.caller,
            req.on_behalf,
            req.assets,
            shares,
            selector,
        )?;
        (shares, staged.into_writes())
    };

    commit_writes(storage, writes);
    Ok(shares)
}

/// Mirrors `VaultV2.mint(shares, onBehalf)`: accrues interest, previews
/// required assets (rounded up), checks `receiveSharesGate(on_behalf)` and
/// `sendAssetsGate(caller)`, pulls `assets` from `caller`, mints `shares` to
/// `on_behalf`, increments `_totalAssets`, and forwards `assets` to the
/// configured `liquidity_adapter` (if non-zero).
///
/// Returns the deposited asset amount. Leaves `storage` byte-for-byte unchanged
/// on any error.
pub fn mint<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    ctx: &VaultContextV1,
    req: &MintRequestV1,
) -> VaultResult<U256> {
    ensure(ctx.vault != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    ensure(req.caller != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let selector = ctx.selector_override.unwrap_or_else(mint_selector);
    let (assets, writes) = {
        let mut staged = StagedStorage::new(&*storage);
        let _ = fees::accrue_interest(&mut staged, asset, adapters, gates, ctx.vault, ctx.now)?;
        let assets = preview_mint(
            &staged, asset, adapters, gates, ctx.vault, ctx.now, req.shares,
        )?;
        enter_staged(
            &mut staged,
            asset,
            adapters,
            registry,
            gates,
            ctx,
            req.caller,
            req.on_behalf,
            assets,
            req.shares,
            selector,
        )?;
        (assets, staged.into_writes())
    };

    commit_writes(storage, writes);
    Ok(assets)
}

/// Mirrors `VaultV2.withdraw(assets, receiver, onBehalf)`: accrues interest,
/// previews burned shares (rounded up), checks `sendSharesGate(owner)` and
/// `receiveAssetsGate(receiver)` (exempting `receiver == ctx.vault`), spends
/// share allowance when `caller != owner`, burns `shares`, decrements
/// `_totalAssets`, pulls any liquidity shortfall above idle balance from
/// `liquidity_adapter`, and transfers `assets` to `receiver`.
///
/// Returns the burned share amount. Leaves `storage` byte-for-byte unchanged
/// on any error.
pub fn withdraw<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    ctx: &VaultContextV1,
    req: &WithdrawRequestV1,
) -> VaultResult<U256> {
    ensure(ctx.vault != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    ensure(req.caller != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let selector = ctx.selector_override.unwrap_or_else(withdraw_selector);
    let (shares, writes) = {
        let mut staged = StagedStorage::new(&*storage);
        let _ = fees::accrue_interest(&mut staged, asset, adapters, gates, ctx.vault, ctx.now)?;
        let shares = preview_withdraw(
            &staged, asset, adapters, gates, ctx.vault, ctx.now, req.assets,
        )?;
        exit_staged(
            &mut staged,
            asset,
            adapters,
            registry,
            gates,
            ctx,
            req.caller,
            req.receiver,
            req.owner,
            req.assets,
            shares,
            selector,
        )?;
        (shares, staged.into_writes())
    };

    commit_writes(storage, writes);
    Ok(shares)
}

/// Mirrors `VaultV2.redeem(shares, receiver, onBehalf)`: accrues interest,
/// previews withdrawn assets (rounded down), checks `sendSharesGate(owner)` and
/// `receiveAssetsGate(receiver)` (exempting `receiver == ctx.vault`), spends
/// share allowance when `caller != owner`, burns `shares`, decrements
/// `_totalAssets`, pulls any liquidity shortfall above idle balance from
/// `liquidity_adapter`, and transfers `assets` to `receiver`.
///
/// Returns the withdrawn asset amount. Leaves `storage` byte-for-byte
/// unchanged on any error.
pub fn redeem<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    ctx: &VaultContextV1,
    req: &RedeemRequestV1,
) -> VaultResult<U256> {
    ensure(ctx.vault != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    ensure(req.caller != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let selector = ctx.selector_override.unwrap_or_else(redeem_selector);
    let (assets, writes) = {
        let mut staged = StagedStorage::new(&*storage);
        let _ = fees::accrue_interest(&mut staged, asset, adapters, gates, ctx.vault, ctx.now)?;
        let assets = preview_redeem(
            &staged, asset, adapters, gates, ctx.vault, ctx.now, req.shares,
        )?;
        exit_staged(
            &mut staged,
            asset,
            adapters,
            registry,
            gates,
            ctx,
            req.caller,
            req.receiver,
            req.owner,
            assets,
            req.shares,
            selector,
        )?;
        (assets, staged.into_writes())
    };

    commit_writes(storage, writes);
    Ok(assets)
}

/// Mirrors `VaultV2.forceDeallocate(adapter, data, assets, onBehalf)`
/// (`src/VaultV2.sol` lines 793–802) atomically:
///
/// 1. Executes [`allocation::force_deallocate_plan_with_sender`] (enforcing
///    allowlist, penalty cap `<= 2%`, `ZeroAllocation`, and ceiling-rounded
///    `penalty_assets = ceil(assets * penalty / WAD)` without accruing interest
///    yet).
/// 2. Pulls `assets` from `req.adapter` into `ctx.vault` via
///    `asset.transfer_from(ctx.vault, req.adapter, ctx.vault, req.assets)`.
/// 3. Executes Morpho's internal `withdraw(plan.penalty_assets, ctx.vault,
///    req.on_behalf)` on the same staged overlay: accrues interest, computes
///    `penalty_shares = preview_withdraw(plan.penalty_assets)`, enforces
///    `sendSharesGate(on_behalf)` and share allowance (when `caller != on_behalf`),
///    bypasses `receiveAssetsGate` because `receiver == ctx.vault`, burns
///    `penalty_shares`, and decrements `_totalAssets` by `plan.penalty_assets`
///    while retaining the underlying tokens inside `ctx.vault`.
///
/// If step 3 fails, `ctx.vault` returns `req.assets` to `req.adapter` and
/// `storage` remains byte-for-byte unchanged.
pub fn force_deallocate<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    ctx: &VaultContextV1,
    req: &ForceDeallocateRequestV1<'_>,
) -> VaultResult<ForceDeallocateResultV1> {
    ensure(ctx.vault != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    ensure(req.caller != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let selector = ctx
        .selector_override
        .unwrap_or_else(force_deallocate_selector);
    let (result, writes) = {
        let mut staged = StagedStorage::new(&*storage);
        let plan = allocation::force_deallocate_plan_with_sender(
            &mut staged,
            adapters,
            req.adapter,
            req.data,
            req.assets,
            req.caller,
        )?;

        asset.transfer_from(ctx.vault, req.adapter, ctx.vault, req.assets)?;

        let penalty_res = (|| -> VaultResult<U256> {
            let _ = fees::accrue_interest(&mut staged, asset, adapters, gates, ctx.vault, ctx.now)?;
            let penalty_shares = preview_withdraw(
                &staged,
                asset,
                adapters,
                gates,
                ctx.vault,
                ctx.now,
                plan.penalty_assets,
            )?;
            exit_staged(
                &mut staged,
                asset,
                adapters,
                registry,
                gates,
                ctx,
                req.caller,
                ctx.vault,
                req.on_behalf,
                plan.penalty_assets,
                penalty_shares,
                selector,
            )?;
            Ok(penalty_shares)
        })();

        let penalty_shares = match penalty_res {
            Ok(shares) => shares,
            Err(err) => {
                if !req.assets.is_zero() && req.adapter != ctx.vault {
                    let _ = asset.transfer(ctx.vault, req.adapter, req.assets);
                }
                return Err(err);
            }
        };

        (
            ForceDeallocateResultV1 {
                ids: plan.ids,
                penalty_assets: plan.penalty_assets,
                penalty_shares,
            },
            staged.into_writes(),
        )
    };

    commit_writes(storage, writes);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::AllowAllPredicate;
    use crate::mock_adapter::{MockAdapterCall, MockAdapterPort, MockAdapterRegistry};
    use crate::ports::MemoryAssetPort;
    use crate::storage_codec::MemoryStorage;
    use crate::u256::I256;
    use alloc::collections::BTreeSet;
    use alloc::vec;
    use core::cell::Cell;

    const VAULT: Address = [0xAA; 20];
    const ASSET_ADDR: Address = [0xBB; 20];
    const ALICE: Address = [0x01; 20];
    const BOB: Address = [0x02; 20];
    const CAROL: Address = [0x03; 20];
    const PERF_RCPT: Address = [0x11; 20];
    const MGMT_RCPT: Address = [0x12; 20];
    const ADAPTER_A: Address = [0xA1; 20];
    const ADAPTER_B: Address = [0xA2; 20];
    const REGISTRY_ADDR: Address = [0xE1; 20];
    const GATE_RS: Address = [0xF1; 20];
    const GATE_SS: Address = [0xF2; 20];
    const GATE_RA: Address = [0xF3; 20];
    const GATE_SA: Address = [0xF4; 20];

    const ID_0: Bytes32 = [0x10; 32];
    const ID_1: Bytes32 = [0x20; 32];

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    fn i(v: i64) -> I256 {
        I256::from_i64(v)
    }

    #[derive(Default)]
    struct MockGatePort {
        deny_receive_shares: BTreeSet<Address>,
        deny_send_shares: BTreeSet<Address>,
        deny_receive_assets: BTreeSet<Address>,
        deny_send_assets: BTreeSet<Address>,
        deny_all_receive_assets: bool,
        fail_with: Option<VaultError>,
        receive_assets_calls: Cell<u64>,
    }

    impl GatePredicatePort for MockGatePort {
        fn can_receive_shares(&self, _gate: Address, account: Address) -> VaultResult<bool> {
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            Ok(!self.deny_receive_shares.contains(&account))
        }

        fn can_send_shares(&self, _gate: Address, account: Address) -> VaultResult<bool> {
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            Ok(!self.deny_send_shares.contains(&account))
        }

        fn can_receive_assets(&self, _gate: Address, account: Address) -> VaultResult<bool> {
            self.receive_assets_calls
                .set(self.receive_assets_calls.get() + 1);
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            if self.deny_all_receive_assets {
                return Ok(false);
            }
            Ok(!self.deny_receive_assets.contains(&account))
        }

        fn can_send_assets(&self, _gate: Address, account: Address) -> VaultResult<bool> {
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            Ok(!self.deny_send_assets.contains(&account))
        }
    }

    /// Minimal AssetPort wrapper that fails `transfer` to a specific recipient
    /// to test rollback paths when a late transfer fails.
    struct FailingTransferAssetPort {
        inner: MemoryAssetPort,
        fail_to: Address,
    }

    impl AssetPort for FailingTransferAssetPort {
        fn decimals(&self) -> u8 {
            self.inner.decimals()
        }

        fn balance_of(&mut self, account: Address) -> VaultResult<U256> {
            self.inner.balance_of(account)
        }

        fn transfer(&mut self, from: Address, to: Address, amount: U256) -> VaultResult<()> {
            if to == self.fail_to {
                return Err(VaultError::TransferReverted);
            }
            self.inner.transfer(from, to, amount)
        }

        fn transfer_from(
            &mut self,
            spender: Address,
            from: Address,
            to: Address,
            amount: U256,
        ) -> VaultResult<()> {
            self.inner.transfer_from(spender, from, to, amount)
        }
    }

    fn setup_vault(
        asset_decimals: u8,
        now: u64,
    ) -> (
        MemoryStorage,
        MemoryAssetPort,
        MockAdapterPort,
        MockAdapterRegistry,
    ) {
        let mut store = MemoryStorage::new();
        let asset = MemoryAssetPort::new(asset_decimals);
        initialize(
            &mut store,
            &asset,
            ASSET_ADDR,
            "Morpho Vault V2",
            "mvV2",
            now,
        )
        .unwrap();
        (
            store,
            asset,
            MockAdapterPort::new(),
            MockAdapterRegistry::new(),
        )
    }

    #[test]
    fn constants_init_decimals_virtual_shares_and_zero_max_functions() {
        assert_eq!(MODULE, "erc4626");
        assert_eq!(deposit_selector(), [0x6e, 0x55, 0x3f, 0x65]);
        assert_eq!(mint_selector(), [0x94, 0xbf, 0x80, 0x4d]);
        assert_eq!(withdraw_selector(), [0xb4, 0x60, 0xaf, 0x94]);
        assert_eq!(redeem_selector(), [0xba, 0x08, 0x76, 0x52]);
        assert_eq!(
            force_deallocate_selector(),
            allocation::force_deallocate_selector()
        );

        // Decimals & virtual shares across asset precisions.
        assert_eq!(decimal_offset_for_decimals(0), 18);
        assert_eq!(decimals_for_asset_decimals(0), 18);
        assert_eq!(virtual_shares_for_decimals(0), U256::WAD);

        assert_eq!(decimal_offset_for_decimals(6), 12);
        assert_eq!(decimals_for_asset_decimals(6), 18);
        assert_eq!(virtual_shares_for_decimals(6), u(1_000_000_000_000));

        assert_eq!(decimal_offset_for_decimals(8), 10);
        assert_eq!(decimals_for_asset_decimals(8), 18);
        assert_eq!(virtual_shares_for_decimals(8), u(10_000_000_000));

        assert_eq!(decimal_offset_for_decimals(18), 0);
        assert_eq!(decimals_for_asset_decimals(18), 18);
        assert_eq!(virtual_shares_for_decimals(18), U256::ONE);

        assert_eq!(decimal_offset_for_decimals(24), 0);
        assert_eq!(decimals_for_asset_decimals(24), 24);
        assert_eq!(virtual_shares_for_decimals(24), U256::ONE);

        assert_eq!(decimal_offset_for_decimals(u8::MAX), 0);
        assert_eq!(decimals_for_asset_decimals(u8::MAX), u8::MAX);
        assert_eq!(virtual_shares_for_decimals(u8::MAX), U256::ONE);

        // Max functions always return 0 for every address (Morpho Vault V2 semantics).
        for account in [ZERO_ADDRESS, ALICE, BOB, VAULT] {
            assert_eq!(max_deposit(account), U256::ZERO);
            assert_eq!(max_mint(account), U256::ZERO);
            assert_eq!(max_withdraw(account), U256::ZERO);
            assert_eq!(max_redeem(account), U256::ZERO);
        }

        // Uninitialized getters default cleanly.
        let mut store = MemoryStorage::new();
        assert_eq!(asset(&store), ZERO_ADDRESS);
        assert_eq!(decimals(&store), 0);
        assert_eq!(virtual_shares(&store), U256::ZERO);

        // initialize rejects zero asset or empty name/symbol atomically.
        let usdc = MemoryAssetPort::new(6);
        assert_eq!(
            initialize(&mut store, &usdc, ZERO_ADDRESS, "Vault", "VLT", 100),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            initialize(&mut store, &usdc, ASSET_ADDR, "", "VLT", 100),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            initialize(&mut store, &usdc, ASSET_ADDR, "Vault", "", 100),
            Err(VaultError::InvalidInput)
        );
        assert!(store.is_empty());

        // Valid initialize populates erc4626, fees, and share_token state.
        let init = initialize(&mut store, &usdc, ASSET_ADDR, "Morpho USDC", "mvUSDC", 555).unwrap();
        assert_eq!(
            init,
            VaultInitV1 {
                asset: ASSET_ADDR,
                decimals: 18,
                virtual_shares: u(1_000_000_000_000),
                last_update: 555,
            }
        );
        assert_eq!(asset(&store), ASSET_ADDR);
        assert_eq!(decimals(&store), 18);
        assert_eq!(virtual_shares(&store), u(1_000_000_000_000));
        assert_eq!(fees::total_assets(&store), U256::ZERO);
        assert_eq!(fees::last_update(&store), 555);
        assert_eq!(fees::max_rate(&store), U256::ZERO);
        assert_eq!(share_token::decimals(&store), 18);
        assert_eq!(share_token::name(&store), b"Morpho USDC".to_vec());
        assert_eq!(share_token::symbol(&store), b"mvUSDC".to_vec());
        assert_eq!(share_token::total_supply(&store), U256::ZERO);

        // initialize_immutables sets erc4626 + fees without requiring share_token name/symbol.
        let mut store2 = MemoryStorage::new();
        assert_eq!(
            initialize_immutables(&mut store2, &usdc, ZERO_ADDRESS, 777),
            Err(VaultError::ZeroAddress)
        );
        assert!(store2.is_empty());
        let init2 = initialize_immutables(&mut store2, &usdc, ASSET_ADDR, 777).unwrap();
        assert_eq!(init2.decimals, 18);
        assert_eq!(init2.virtual_shares, u(1_000_000_000_000));
        assert_eq!(fees::last_update(&store2), 777);
        assert!(share_token::name(&store2).is_empty());
    }

    #[test]
    fn first_deposit_virtual_shares_dust_and_inflation_protection() {
        // 6-decimal asset (USDC) => virtualShares = 10^12.
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(6, 1_000);
        fees::set_max_rate(&mut store, fees::MAX_MAX_RATE).unwrap();
        let gates = AllowAllPredicate;

        asset_port.mint(ALICE, u(10_000_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);
        asset_port.mint(BOB, u(10_000_000)).unwrap();
        asset_port.set_allowance(BOB, VAULT, U256::MAX);

        // Attacker deposits 1 raw unit (dust) -> receives 10^12 shares.
        let ctx = VaultContextV1::new(VAULT, 1_000);
        let attacker_shares = deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: U256::ONE,
            },
        )
        .unwrap();
        assert_eq!(attacker_shares, u(1_000_000_000_000));
        assert_eq!(share_token::balance_of(&store, ALICE), attacker_shares);
        assert_eq!(fees::total_assets(&store), U256::ONE);

        // Attacker donates 1_000_000 raw units directly to vault and advances 1 year.
        asset_port.transfer(ALICE, VAULT, u(1_000_000)).unwrap();
        clear_first_total_assets(&mut store);
        // Even with maxRate = 200%/yr over 1 year, maxTotalAssets = 1 + floor(1 * 200%) = 3!
        // Advance enough to recognize full donation by raising stored totalAssets via time?
        // Instead verify maxRate caps the donation to 3 raw units after 1 year!
        let t_1y = 1_000 + fees::SECONDS_PER_YEAR;
        let ta_1y = total_assets(&store, &mut asset_port, &adapters, &gates, VAULT, t_1y).unwrap();
        assert_eq!(ta_1y, u(2)); // 1 + floor(1 * 31_536_000 * 63_419_583_967 / 1e18) = 2

        // Victim deposits 1_000_000 raw units and gets substantial shares (not 0!).
        let ctx_1y = VaultContextV1::new(VAULT, t_1y);
        let victim_shares = deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx_1y,
            &DepositRequestV1 {
                caller: BOB,
                on_behalf: BOB,
                assets: u(1_000_000),
            },
        )
        .unwrap();
        // expected = floor(1_000_000 * (10^12 + 10^12) / (2 + 1)) = 666_666_666_666_666_666
        assert_eq!(
            victim_shares,
            u(1_000_000)
                .mul_div_down(u(2_000_000_000_000), u(3))
                .unwrap()
        );
        assert!(victim_shares > U256::ZERO);

        // Dust deposit on an 18-decimal vault with high share price produces 0 shares but succeeds.
        let (mut store18, mut asset18, mut adapters18, registry18) = setup_vault(18, 100);
        fees::set_total_assets(&mut store18, u(1_000_000)).unwrap();
        share_token::create_shares(&mut store18, ALICE, u(100)).unwrap();
        asset18.mint(VAULT, u(1_000_000)).unwrap();
        asset18.mint(BOB, u(10)).unwrap();
        asset18.set_allowance(BOB, VAULT, u(10));

        let dust_shares = deposit(
            &mut store18,
            &mut asset18,
            &mut adapters18,
            &registry18,
            &gates,
            &VaultContextV1::new(VAULT, 100),
            &DepositRequestV1 {
                caller: BOB,
                on_behalf: BOB,
                assets: u(1),
            },
        )
        .unwrap();
        assert_eq!(dust_shares, U256::ZERO);
        assert_eq!(share_token::balance_of(&store18, BOB), U256::ZERO);
        assert_eq!(fees::total_assets(&store18), u(1_000_001));
        assert_eq!(asset18.raw_balance(VAULT), u(1_000_001));

        // Dust redeem yielding 0 assets burns shares and transfers 0 assets.
        clear_first_total_assets(&mut store18);
        fees::set_total_assets(&mut store18, u(10)).unwrap();
        share_token::create_shares(&mut store18, CAROL, u(100_000)).unwrap();
        // totalAssets = 10, totalSupply = 100_100, virtualShares = 1 => 1 share = floor(11 / 100_101) = 0
        let dust_assets = redeem(
            &mut store18,
            &mut asset18,
            &mut adapters18,
            &registry18,
            &gates,
            &VaultContextV1::new(VAULT, 100),
            &RedeemRequestV1 {
                caller: CAROL,
                receiver: CAROL,
                owner: CAROL,
                shares: U256::ONE,
            },
        )
        .unwrap();
        assert_eq!(dust_assets, U256::ZERO);
        assert_eq!(share_token::balance_of(&store18, CAROL), u(99_999));
        assert_eq!(asset18.raw_balance(CAROL), U256::ZERO);
    }

    #[test]
    fn deposit_mint_withdraw_redeem_proportional_and_exact_rounding_directions() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 1_000);
        fees::set_max_rate(&mut store, fees::MAX_MAX_RATE).unwrap();
        let gates = AllowAllPredicate;

        // Seed vault with initial deposit of 1_000_000 - 123_457 = 876_543 so share price has
        // non-trivial remainder after yield.
        let initial_deposit = u(876_543);
        asset_port.mint(ALICE, u(10_000_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);
        asset_port.mint(BOB, u(10_000_000)).unwrap();
        asset_port.set_allowance(BOB, VAULT, U256::MAX);

        let alice_shares = deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 1_000),
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: initial_deposit,
            },
        )
        .unwrap();
        assert_eq!(alice_shares, initial_deposit);

        // Add yield of 123_457 so totalAssets becomes 1_000_000 over 1 year (non-integer price).
        asset_port.transfer(ALICE, VAULT, u(123_457)).unwrap();
        clear_first_total_assets(&mut store);
        let t1 = 1_000 + fees::SECONDS_PER_YEAR;
        let ta = total_assets(&store, &mut asset_port, &adapters, &gates, VAULT, t1).unwrap();
        assert_eq!(ta, u(1_000_000));
        let ts = share_token::total_supply(&store);
        let vs = virtual_shares_for_decimals(18);
        let num_a = ta.checked_add(U256::ONE).unwrap();
        let num_s = ts.checked_add(vs).unwrap();

        // Confirm remainder != 0 so floor and ceil strictly differ.
        let test_assets = u(10_000);
        let test_shares = u(10_000);
        let dep_down = test_assets.mul_div_down(num_s, num_a).unwrap();
        let dep_up = test_assets.mul_div_up(num_s, num_a).unwrap();
        assert!(dep_down < dep_up);

        let mint_down = test_shares.mul_div_down(num_a, num_s).unwrap();
        let mint_up = test_shares.mul_div_up(num_a, num_s).unwrap();
        assert!(mint_down < mint_up);

        // Verify all 4 preview functions + convert_to_shares + convert_to_assets.
        assert_eq!(
            preview_deposit(
                &store,
                &mut asset_port,
                &adapters,
                &gates,
                VAULT,
                t1,
                test_assets
            )
            .unwrap(),
            dep_down
        );
        assert_eq!(
            convert_to_shares(
                &store,
                &mut asset_port,
                &adapters,
                &gates,
                VAULT,
                t1,
                test_assets
            )
            .unwrap(),
            dep_down
        );
        assert_eq!(
            preview_mint(
                &store,
                &mut asset_port,
                &adapters,
                &gates,
                VAULT,
                t1,
                test_shares
            )
            .unwrap(),
            mint_up
        );
        assert_eq!(
            preview_withdraw(
                &store,
                &mut asset_port,
                &adapters,
                &gates,
                VAULT,
                t1,
                test_assets
            )
            .unwrap(),
            dep_up
        );
        assert_eq!(
            preview_redeem(
                &store,
                &mut asset_port,
                &adapters,
                &gates,
                VAULT,
                t1,
                test_shares
            )
            .unwrap(),
            mint_down
        );
        assert_eq!(
            convert_to_assets(
                &store,
                &mut asset_port,
                &adapters,
                &gates,
                VAULT,
                t1,
                test_shares
            )
            .unwrap(),
            mint_down
        );

        // 1) Deposit: mints exact preview_deposit (rounded down).
        let bob_shares = deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, t1),
            &DepositRequestV1 {
                caller: BOB,
                on_behalf: BOB,
                assets: test_assets,
            },
        )
        .unwrap();
        assert_eq!(bob_shares, dep_down);
        assert_eq!(share_token::balance_of(&store, BOB), dep_down);
        assert_eq!(fees::total_assets(&store), u(1_010_000));

        // 2) Mint: pulls exact preview_mint (rounded up).
        let expected_mint_assets = preview_mint(
            &store,
            &mut asset_port,
            &adapters,
            &gates,
            VAULT,
            t1,
            test_shares,
        )
        .unwrap();
        let minted_assets = mint(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, t1),
            &MintRequestV1 {
                caller: BOB,
                on_behalf: CAROL,
                shares: test_shares,
            },
        )
        .unwrap();
        assert_eq!(minted_assets, expected_mint_assets);
        assert_eq!(share_token::balance_of(&store, CAROL), test_shares);

        // 3) Withdraw: burns exact preview_withdraw (rounded up).
        let expected_wd_shares = preview_withdraw(
            &store,
            &mut asset_port,
            &adapters,
            &gates,
            VAULT,
            t1,
            u(5_000),
        )
        .unwrap();
        let burned = withdraw(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, t1),
            &WithdrawRequestV1 {
                caller: ALICE,
                receiver: CAROL,
                owner: ALICE,
                assets: u(5_000),
            },
        )
        .unwrap();
        assert_eq!(burned, expected_wd_shares);
        assert_eq!(asset_port.raw_balance(CAROL), u(5_000));
        assert_eq!(
            share_token::balance_of(&store, ALICE),
            alice_shares.checked_sub(burned).unwrap()
        );

        // 4) Redeem: transfers exact preview_redeem (rounded down), never profiting depositor.
        let bob_redeem_preview = preview_redeem(
            &store,
            &mut asset_port,
            &adapters,
            &gates,
            VAULT,
            t1,
            bob_shares,
        )
        .unwrap();
        let bob_out = redeem(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, t1),
            &RedeemRequestV1 {
                caller: BOB,
                receiver: BOB,
                owner: BOB,
                shares: bob_shares,
            },
        )
        .unwrap();
        assert_eq!(bob_out, bob_redeem_preview);
        assert!(bob_out <= test_assets);
        assert_eq!(share_token::balance_of(&store, BOB), U256::ZERO);
    }

    #[test]
    fn zero_amount_operations_succeed_and_accrue_interest() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 100);
        let gates = AllowAllPredicate;

        let ctx = VaultContextV1::new(VAULT, 200);
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &ctx,
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: BOB,
                    assets: U256::ZERO,
                },
            ),
            Ok(U256::ZERO)
        );
        assert_eq!(fees::last_update(&store), 200);

        let ctx2 = VaultContextV1::new(VAULT, 300);
        assert_eq!(
            mint(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &ctx2,
                &MintRequestV1 {
                    caller: ALICE,
                    on_behalf: BOB,
                    shares: U256::ZERO,
                },
            ),
            Ok(U256::ZERO)
        );
        assert_eq!(fees::last_update(&store), 300);

        let ctx3 = VaultContextV1::new(VAULT, 400);
        assert_eq!(
            withdraw(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &ctx3,
                &WithdrawRequestV1 {
                    caller: CAROL,
                    receiver: ALICE,
                    owner: BOB,
                    assets: U256::ZERO,
                },
            ),
            Ok(U256::ZERO)
        );
        assert_eq!(fees::last_update(&store), 400);

        let ctx4 = VaultContextV1::new(VAULT, 500);
        assert_eq!(
            redeem(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &ctx4,
                &RedeemRequestV1 {
                    caller: CAROL,
                    receiver: ALICE,
                    owner: BOB,
                    shares: U256::ZERO,
                },
            ),
            Ok(U256::ZERO)
        );
        assert_eq!(fees::last_update(&store), 500);
    }

    #[test]
    fn gates_enforcement_order_atomicity_and_vault_self_receive_exception() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 100);
        asset_port.mint(ALICE, u(10_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);

        // Seed ALICE with 1_000 shares before enabling gates.
        let ctx = VaultContextV1::new(VAULT, 100);
        deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &AllowAllPredicate,
            &ctx,
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(1_000),
            },
        )
        .unwrap();

        gates::set_receive_shares_gate(&mut store, GATE_RS).unwrap();
        gates::set_send_shares_gate(&mut store, GATE_SS).unwrap();
        gates::set_receive_assets_gate(&mut store, GATE_RA).unwrap();
        gates::set_send_assets_gate(&mut store, GATE_SA).unwrap();

        // 1) Both receiveSharesGate and sendAssetsGate deny: receiveSharesGate wins (Morpho order).
        let mut deny_enter_both = MockGatePort::default();
        deny_enter_both.deny_receive_shares.insert(BOB);
        deny_enter_both.deny_send_assets.insert(ALICE);
        let snap_store = store.clone();
        let snap_asset = asset_port.clone();
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &deny_enter_both,
                &VaultContextV1::new(VAULT, 200),
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: BOB,
                    assets: u(500),
                },
            ),
            Err(VaultError::CannotReceiveShares)
        );
        assert_eq!(
            mint(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &deny_enter_both,
                &VaultContextV1::new(VAULT, 200),
                &MintRequestV1 {
                    caller: ALICE,
                    on_behalf: BOB,
                    shares: u(500),
                },
            ),
            Err(VaultError::CannotReceiveShares)
        );
        assert_eq!(store, snap_store);
        assert_eq!(asset_port, snap_asset);

        // 2) Only sendAssetsGate denies -> CannotSendAssets atomically.
        let mut deny_send_assets = MockGatePort::default();
        deny_send_assets.deny_send_assets.insert(ALICE);
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &deny_send_assets,
                &VaultContextV1::new(VAULT, 200),
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: BOB,
                    assets: u(500),
                },
            ),
            Err(VaultError::CannotSendAssets)
        );
        assert_eq!(store, snap_store);
        assert_eq!(asset_port, snap_asset);

        // 3) Both sendSharesGate and receiveAssetsGate deny: sendSharesGate wins (Morpho order).
        let mut deny_exit_both = MockGatePort::default();
        deny_exit_both.deny_send_shares.insert(ALICE);
        deny_exit_both.deny_receive_assets.insert(CAROL);
        assert_eq!(
            withdraw(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &deny_exit_both,
                &VaultContextV1::new(VAULT, 200),
                &WithdrawRequestV1 {
                    caller: ALICE,
                    receiver: CAROL,
                    owner: ALICE,
                    assets: u(100),
                },
            ),
            Err(VaultError::CannotSendShares)
        );
        assert_eq!(
            redeem(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &deny_exit_both,
                &VaultContextV1::new(VAULT, 200),
                &RedeemRequestV1 {
                    caller: ALICE,
                    receiver: CAROL,
                    owner: ALICE,
                    shares: u(100),
                },
            ),
            Err(VaultError::CannotSendShares)
        );
        assert_eq!(store, snap_store);
        assert_eq!(asset_port, snap_asset);

        // 4) Only receiveAssetsGate denies external receiver -> CannotReceiveAssets atomically.
        let deny_all_ra = MockGatePort {
            deny_all_receive_assets: true,
            ..MockGatePort::default()
        };
        assert_eq!(
            withdraw(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &deny_all_ra,
                &VaultContextV1::new(VAULT, 200),
                &WithdrawRequestV1 {
                    caller: ALICE,
                    receiver: CAROL,
                    owner: ALICE,
                    assets: u(100),
                },
            ),
            Err(VaultError::CannotReceiveAssets)
        );
        assert_eq!(deny_all_ra.receive_assets_calls.get(), 1);
        assert_eq!(store, snap_store);
        assert_eq!(asset_port, snap_asset);

        // 5) Vault self-receive exception: receiver == VAULT succeeds WITHOUT consulting
        //    receiveAssetsGate even when the gate denies all accounts!
        let burned = withdraw(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &deny_all_ra,
            &VaultContextV1::new(VAULT, 200),
            &WithdrawRequestV1 {
                caller: ALICE,
                receiver: VAULT,
                owner: ALICE,
                assets: u(100),
            },
        )
        .unwrap();
        assert_eq!(burned, u(100));
        assert_eq!(deny_all_ra.receive_assets_calls.get(), 1); // unchanged!
        assert_eq!(share_token::balance_of(&store, ALICE), u(900));
        assert_eq!(fees::total_assets(&store), u(900));
        assert_eq!(asset_port.raw_balance(VAULT), u(1_000)); // self-transfer keeps tokens in vault

        // 6) Gate port error propagates atomically.
        let err_gate = MockGatePort {
            fail_with: Some(VaultError::AdapterFailure),
            ..MockGatePort::default()
        };
        let snap2 = store.clone();
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &err_gate,
                &VaultContextV1::new(VAULT, 300),
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: BOB,
                    assets: u(50),
                },
            ),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(store, snap2);
    }

    #[test]
    fn owner_on_behalf_authorization_and_allowance_semantics() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 100);
        let gates = AllowAllPredicate;

        asset_port.mint(ALICE, u(5_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);

        // ALICE deposits on behalf of BOB.
        let ctx = VaultContextV1::new(VAULT, 100);
        let shares = deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: BOB,
                assets: u(1_000),
            },
        )
        .unwrap();
        assert_eq!(shares, u(1_000));
        assert_eq!(share_token::balance_of(&store, BOB), u(1_000));
        assert_eq!(share_token::balance_of(&store, ALICE), U256::ZERO);

        // CAROL cannot withdraw BOB's shares without allowance.
        let snap = store.clone();
        assert_eq!(
            withdraw(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &ctx,
                &WithdrawRequestV1 {
                    caller: CAROL,
                    receiver: CAROL,
                    owner: BOB,
                    assets: u(100),
                },
            ),
            Err(VaultError::InsufficientAllowance)
        );
        assert_eq!(store, snap);

        // BOB approves CAROL for 300 shares: withdraw 200 decrements allowance to 100.
        share_token::approve(&mut store, BOB, CAROL, u(300)).unwrap();
        let burned = withdraw(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &WithdrawRequestV1 {
                caller: CAROL,
                receiver: CAROL,
                owner: BOB,
                assets: u(200),
            },
        )
        .unwrap();
        assert_eq!(burned, u(200));
        assert_eq!(share_token::allowance(&store, BOB, CAROL), u(100));
        assert_eq!(share_token::balance_of(&store, BOB), u(800));
        assert_eq!(asset_port.raw_balance(CAROL), u(200));

        // Exceeding remaining allowance fails atomically.
        let snap2 = store.clone();
        assert_eq!(
            redeem(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &ctx,
                &RedeemRequestV1 {
                    caller: CAROL,
                    receiver: CAROL,
                    owner: BOB,
                    shares: u(101),
                },
            ),
            Err(VaultError::InsufficientAllowance)
        );
        assert_eq!(store, snap2);

        // Allowance sufficient (1_000) but balance insufficient (800): fails InsufficientBalance
        // and leaves allowance untouched.
        share_token::approve(&mut store, BOB, CAROL, u(1_000)).unwrap();
        let snap3 = store.clone();
        assert_eq!(
            redeem(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &ctx,
                &RedeemRequestV1 {
                    caller: CAROL,
                    receiver: CAROL,
                    owner: BOB,
                    shares: u(801),
                },
            ),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(store, snap3);

        // Infinite allowance (U256::MAX) is never decremented.
        share_token::approve(&mut store, BOB, CAROL, U256::MAX).unwrap();
        let out = redeem(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &RedeemRequestV1 {
                caller: CAROL,
                receiver: ALICE,
                owner: BOB,
                shares: u(300),
            },
        )
        .unwrap();
        assert_eq!(out, u(300));
        assert_eq!(share_token::allowance(&store, BOB, CAROL), U256::MAX);
        assert_eq!(share_token::balance_of(&store, BOB), u(500));

        // Self-withdraw (`caller == owner`) ignores and preserves finite self-allowance.
        share_token::approve(&mut store, BOB, BOB, u(50)).unwrap();
        withdraw(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &WithdrawRequestV1 {
                caller: BOB,
                receiver: BOB,
                owner: BOB,
                assets: u(250),
            },
        )
        .unwrap();
        assert_eq!(share_token::allowance(&store, BOB, BOB), u(50));
        assert_eq!(share_token::balance_of(&store, BOB), u(250));
    }

    #[test]
    fn liquidity_adapter_entry_shortfall_deallocation_and_rollback() {
        let (mut store, mut asset_port, mut adapters, mut registry) = setup_vault(18, 1_000);
        let gates = AllowAllPredicate;

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        adapter::set_adapter_registry(&mut store, REGISTRY_ADDR).unwrap();
        registry.register(ADAPTER_A);
        adapter::set_liquidity_adapter_and_data(&mut store, ADAPTER_A, b"liq-market").unwrap();

        caps::increase_absolute_cap(&mut store, ID_0, u(10_000)).unwrap();
        caps::increase_relative_cap(&mut store, ID_0, U256::WAD).unwrap();
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(0), i(1_000))
            .unwrap();

        asset_port.mint(ALICE, u(5_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);
        // Adapter approves vault for future shortfall deallocations.
        asset_port.set_allowance(ADAPTER_A, VAULT, U256::MAX);

        // 1) Deposit routes all assets into liquidity adapter and records deposit selector.
        let ctx = VaultContextV1::new(VAULT, 1_000);
        let minted = deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(1_000),
            },
        )
        .unwrap();
        assert_eq!(minted, u(1_000));
        assert_eq!(asset_port.raw_balance(VAULT), U256::ZERO);
        assert_eq!(asset_port.raw_balance(ADAPTER_A), u(1_000));
        assert_eq!(caps::allocation(&store, ID_0), u(1_000));
        assert_eq!(caps::first_total_assets(&store), u(1_000));
        assert_eq!(
            adapters.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: false,
                sender: ALICE,
                assets: u(1_000),
                data: b"liq-market".to_vec(),
                selector: deposit_selector(),
            })
        );
        adapters.set_real_assets(ADAPTER_A, u(1_000)).unwrap();

        // 2) Mint routes exact assets with mint selector.
        adapters.set_allocation_delta(ADAPTER_A, i(500)).unwrap();
        clear_first_total_assets(&mut store);
        let mint_assets = mint(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &MintRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                shares: u(500),
            },
        )
        .unwrap();
        assert_eq!(mint_assets, u(500));
        assert_eq!(asset_port.raw_balance(ADAPTER_A), u(1_500));
        assert_eq!(caps::allocation(&store, ID_0), u(1_500));
        assert_eq!(
            adapters.last_call(ADAPTER_A).unwrap().selector,
            mint_selector()
        );
        adapters.set_real_assets(ADAPTER_A, u(1_500)).unwrap();

        // 3) Give vault 200 idle (keeping total_assets = 1_700 by minting via no-liq deposit).
        adapter::set_liquidity_adapter_and_data(&mut store, ZERO_ADDRESS, b"").unwrap();
        clear_first_total_assets(&mut store);
        deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(200),
            },
        )
        .unwrap();
        assert_eq!(asset_port.raw_balance(VAULT), u(200));

        // 4) Withdraw <= idle (150 <= 200) does NOT consult liquidity adapter.
        adapter::set_liquidity_adapter_and_data(&mut store, ADAPTER_A, b"liq-market").unwrap();
        let calls_before = adapters.call_count(ADAPTER_A);
        withdraw(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &WithdrawRequestV1 {
                caller: ALICE,
                receiver: BOB,
                owner: ALICE,
                assets: u(150),
            },
        )
        .unwrap();
        assert_eq!(adapters.call_count(ADAPTER_A), calls_before);
        assert_eq!(asset_port.raw_balance(VAULT), u(50));
        assert_eq!(asset_port.raw_balance(BOB), u(150));

        // 5) Withdraw > idle (350 > 50) deallocates exact shortfall = 300 from liquidity adapter.
        adapters.set_allocation_delta(ADAPTER_A, i(-300)).unwrap();
        withdraw(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &WithdrawRequestV1 {
                caller: ALICE,
                receiver: BOB,
                owner: ALICE,
                assets: u(350),
            },
        )
        .unwrap();
        assert_eq!(adapters.call_count(ADAPTER_A), calls_before + 1);
        assert_eq!(
            adapters.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: ALICE,
                assets: u(300),
                data: b"liq-market".to_vec(),
                selector: withdraw_selector(),
            })
        );
        assert_eq!(asset_port.raw_balance(VAULT), U256::ZERO);
        assert_eq!(asset_port.raw_balance(ADAPTER_A), u(1_200));
        assert_eq!(asset_port.raw_balance(BOB), u(500));
        assert_eq!(caps::allocation(&store, ID_0), u(1_200));
        adapters.set_real_assets(ADAPTER_A, u(1_200)).unwrap();

        // 6) Redeem exceeding idle pulls exact shortfall with redeem selector.
        adapters.set_allocation_delta(ADAPTER_A, i(-200)).unwrap();
        let out_assets = redeem(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &ctx,
            &RedeemRequestV1 {
                caller: ALICE,
                receiver: CAROL,
                owner: ALICE,
                shares: u(200),
            },
        )
        .unwrap();
        assert_eq!(out_assets, u(200));
        assert_eq!(
            adapters.last_call(ADAPTER_A).unwrap().selector,
            redeem_selector()
        );
        assert_eq!(asset_port.raw_balance(CAROL), u(200));
        assert_eq!(asset_port.raw_balance(ADAPTER_A), u(1_000));
        adapters.set_real_assets(ADAPTER_A, u(1_000)).unwrap();

        // 7) Insufficient idle with no liquidity adapter fails atomically.
        adapter::set_liquidity_adapter_and_data(&mut store, ZERO_ADDRESS, b"").unwrap();
        let snap_store = store.clone();
        let snap_asset = asset_port.clone();
        assert_eq!(
            withdraw(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &ctx,
                &WithdrawRequestV1 {
                    caller: ALICE,
                    receiver: BOB,
                    owner: ALICE,
                    assets: u(100),
                },
            ),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(store, snap_store);
        assert_eq!(asset_port, snap_asset);

        // 8) Cap breach on liquidity-adapter deposit rolls back BOTH storage AND asset balances.
        adapter::set_liquidity_adapter_and_data(&mut store, ADAPTER_A, b"liq-market").unwrap();
        adapters.set_allocation_delta(ADAPTER_A, i(9_500)).unwrap(); // 1000 + 9500 > absCap 10000
        let snap_store2 = store.clone();
        let alice_bal_before = asset_port.raw_balance(ALICE);
        let vault_bal_before = asset_port.raw_balance(VAULT);
        let adp_bal_before = asset_port.raw_balance(ADAPTER_A);
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &ctx,
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: ALICE,
                    assets: u(1_000),
                },
            ),
            Err(VaultError::AbsoluteCapExceeded)
        );
        assert_eq!(store, snap_store2);
        assert_eq!(asset_port.raw_balance(ALICE), alice_bal_before);
        assert_eq!(asset_port.raw_balance(VAULT), vault_bal_before);
        assert_eq!(asset_port.raw_balance(ADAPTER_A), adp_bal_before);

        // 9) Late transfer failure during withdraw restores shortfall to liquidity adapter and
        //    leaves storage completely unchanged.
        adapters.set_allocation_delta(ADAPTER_A, i(-100)).unwrap();
        let mut failing_asset = FailingTransferAssetPort {
            inner: asset_port.clone(),
            fail_to: CAROL,
        };
        let snap_store3 = store.clone();
        assert_eq!(
            withdraw(
                &mut store,
                &mut failing_asset,
                &mut adapters,
                &registry,
                &gates,
                &ctx,
                &WithdrawRequestV1 {
                    caller: ALICE,
                    receiver: CAROL,
                    owner: ALICE,
                    assets: u(100),
                },
            ),
            Err(VaultError::TransferReverted)
        );
        assert_eq!(store, snap_store3);
        assert_eq!(failing_asset.inner.raw_balance(VAULT), U256::ZERO);
        assert_eq!(failing_asset.inner.raw_balance(ADAPTER_A), u(1_000));
        assert_eq!(failing_asset.inner.raw_balance(CAROL), u(200));
    }

    #[test]
    fn first_deposit_with_liquidity_adapter_latches_first_total_assets_for_relative_cap() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 100);
        let gates = AllowAllPredicate;

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        adapter::set_liquidity_adapter_and_data(&mut store, ADAPTER_A, b"init").unwrap();
        caps::increase_absolute_cap(&mut store, ID_0, u(10_000)).unwrap();
        // 50% relative cap: on first deposit of 1_000, firstTotalAssets latches to 1_000 so
        // max relative allocation is 500.
        caps::increase_relative_cap(&mut store, ID_0, U256::WAD.checked_div(u(2)).unwrap())
            .unwrap();

        asset_port.mint(ALICE, u(5_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);

        // Adapter reporting delta = 500 passes because firstTotalAssets latched to 1_000!
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(0), i(500))
            .unwrap();
        deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 100),
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(1_000),
            },
        )
        .unwrap();
        assert_eq!(caps::first_total_assets(&store), u(1_000));
        assert_eq!(caps::allocation(&store, ID_0), u(500));

        // Additional +1 delta exceeds 50% of firstTotalAssets (1_000) and fails atomically.
        adapters.set_allocation_delta(ADAPTER_A, i(1)).unwrap();
        let snap = store.clone();
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 100),
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: ALICE,
                    assets: u(1_000),
                },
            ),
            Err(VaultError::RelativeCapExceeded)
        );
        assert_eq!(store, snap);
    }

    #[test]
    fn fee_accrual_before_operations_and_max_rate_smoothing() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 1_000);
        let gates = AllowAllPredicate;

        // Configure 10% performance fee, 5%/yr management fee, and 1e10 WAD/s (~31.5%/yr) maxRate.
        let ten_pct = U256::WAD.checked_div(u(10)).unwrap();
        fees::set_performance_fee_recipient(&mut store, PERF_RCPT).unwrap();
        fees::set_performance_fee(&mut store, ten_pct).unwrap();
        fees::set_management_fee_recipient(&mut store, MGMT_RCPT).unwrap();
        fees::set_management_fee(&mut store, fees::MAX_MANAGEMENT_FEE).unwrap();
        fees::set_max_rate(&mut store, u(10_000_000_000)).unwrap(); // 1e10 WAD/s

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(0), I256::ZERO)
            .unwrap();

        // Seed vault with 1_000_000 via ALICE.
        asset_port.mint(ALICE, u(2_000_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);
        asset_port.mint(BOB, u(2_000_000)).unwrap();
        asset_port.set_allowance(BOB, VAULT, U256::MAX);

        deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 1_000),
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(1_000_000),
            },
        )
        .unwrap();

        // Adapter reports 500_000 yield, but over elapsed = 10_000_000s at maxRate = 1e10 WAD/s:
        // maxInterest = floor(1_000_000 * 10_000_000 * 1e10 / 1e18) = 100_000 -> newTotalAssets = 1_100_000.
        adapters.set_real_assets(ADAPTER_A, u(500_000)).unwrap();
        let t1 = 1_000 + 10_000_000;

        let view =
            accrue_interest_view(&store, &mut asset_port, &adapters, &gates, VAULT, t1).unwrap();
        assert_eq!(view.new_total_assets, u(1_100_000));
        assert!(view.performance_fee_shares > U256::ZERO);
        assert!(view.management_fee_shares > U256::ZERO);
        assert_eq!(
            total_assets(&store, &mut asset_port, &adapters, &gates, VAULT, t1).unwrap(),
            u(1_100_000)
        );

        // Preview deposit BEFORE accrual must equal actual deposit shares AFTER accrual.
        let expected_bob_shares = preview_deposit(
            &store,
            &mut asset_port,
            &adapters,
            &gates,
            VAULT,
            t1,
            u(110_000),
        )
        .unwrap();
        let actual_bob_shares = deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, t1),
            &DepositRequestV1 {
                caller: BOB,
                on_behalf: BOB,
                assets: u(110_000),
            },
        )
        .unwrap();
        assert_eq!(actual_bob_shares, expected_bob_shares);
        assert_eq!(
            share_token::balance_of(&store, PERF_RCPT),
            view.performance_fee_shares
        );
        assert_eq!(
            share_token::balance_of(&store, MGMT_RCPT),
            view.management_fee_shares
        );
        assert_eq!(fees::total_assets(&store), u(1_210_000));
        assert_eq!(fees::last_update(&store), t1);

        // Next transaction after clearing transient firstTotalAssets accrues more of the
        // smoothed 500_000 yield.
        clear_first_total_assets(&mut store);
        let t2 = t1 + 10_000_000;
        let ta_t2 = total_assets(&store, &mut asset_port, &adapters, &gates, VAULT, t2).unwrap();
        // maxInterest = floor(1_210_000 * 10_000_000 * 1e10 / 1e18) = 121_000 -> 1_331_000 < 1_610_000
        assert_eq!(ta_t2, u(1_331_000));
    }

    #[test]
    fn zero_address_cast_overflow_and_arithmetic_overflow_reverts_atomically() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 500);
        let gates = AllowAllPredicate;

        asset_port.mint(ALICE, U256::MAX).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);

        let snap_store = store.clone();
        let snap_asset = asset_port.clone();

        // Zero vault / caller / on_behalf / receiver.
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(ZERO_ADDRESS, 500),
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: ALICE,
                    assets: u(10),
                },
            ),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 500),
                &DepositRequestV1 {
                    caller: ZERO_ADDRESS,
                    on_behalf: ALICE,
                    assets: u(10),
                },
            ),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 500),
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: ZERO_ADDRESS,
                    assets: u(10),
                },
            ),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            withdraw(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 500),
                &WithdrawRequestV1 {
                    caller: ALICE,
                    receiver: ZERO_ADDRESS,
                    owner: ALICE,
                    assets: U256::ZERO,
                },
            ),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            redeem(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 500),
                &RedeemRequestV1 {
                    caller: ALICE,
                    receiver: ALICE,
                    owner: ZERO_ADDRESS,
                    shares: U256::ZERO,
                },
            ),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(store, snap_store);
        assert_eq!(asset_port, snap_asset);

        // Negative elapsed timestamp (`now < last_update`) fails with ArithmeticOverflow.
        assert_eq!(
            total_assets(&store, &mut asset_port, &adapters, &gates, VAULT, 499),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 499),
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: ALICE,
                    assets: u(1),
                },
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store, snap_store);

        // Deposit exceeding u128::MAX fails with CastOverflow without touching storage or assets.
        let over_u128 = U256::from_u128(u128::MAX).checked_add(U256::ONE).unwrap();
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 500),
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: ALICE,
                    assets: over_u128,
                },
            ),
            Err(VaultError::CastOverflow)
        );
        assert_eq!(store, snap_store);
        assert_eq!(asset_port, snap_asset);

        // Deposit overflowing `_totalAssets + assets > u128::MAX` fails with ArithmeticOverflow.
        let u128_max = U256::from_u128(u128::MAX);
        deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 500),
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u128_max,
            },
        )
        .unwrap();
        let snap_full = store.clone();
        let snap_asset_full = asset_port.clone();
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 500),
                &DepositRequestV1 {
                    caller: ALICE,
                    on_behalf: ALICE,
                    assets: U256::ONE,
                },
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store, snap_full);
        assert_eq!(asset_port, snap_asset_full);

        // preview_mint / preview_withdraw overflow at U256::MAX cleanly without panicking.
        let mut store_ovf = MemoryStorage::new();
        let mut asset_ovf = MemoryAssetPort::new(6); // virtualShares = 10^12
        initialize(&mut store_ovf, &asset_ovf, ASSET_ADDR, "V", "V", 0).unwrap();
        assert_eq!(
            preview_deposit(
                &store_ovf,
                &mut asset_ovf,
                &adapters,
                &gates,
                VAULT,
                0,
                U256::MAX,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            preview_withdraw(
                &store_ovf,
                &mut asset_ovf,
                &adapters,
                &gates,
                VAULT,
                0,
                U256::MAX,
            ),
            Err(VaultError::ArithmeticOverflow)
        );

        // Share supply overflow on mint fails atomically before moving any tokens.
        let mut store_sup = MemoryStorage::new();
        let mut asset_sup = MemoryAssetPort::new(18);
        initialize(&mut store_sup, &asset_sup, ASSET_ADDR, "V", "V", 0).unwrap();
        share_token::create_shares(&mut store_sup, BOB, U256::MAX.checked_sub(u(5)).unwrap())
            .unwrap();
        asset_sup.mint(ALICE, u(100)).unwrap();
        asset_sup.set_allowance(ALICE, VAULT, U256::MAX);
        let snap_sup = store_sup.clone();
        let snap_asset_sup = asset_sup.clone();
        assert_eq!(
            mint(
                &mut store_sup,
                &mut asset_sup,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 0),
                &MintRequestV1 {
                    caller: ALICE,
                    on_behalf: ALICE,
                    shares: u(6),
                },
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store_sup, snap_sup);
        assert_eq!(asset_sup, snap_asset_sup);
    }

    #[test]
    fn force_deallocate_penalty_self_receive_exception_allowance_and_rollback() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 1_000);
        fees::set_max_rate(&mut store, fees::MAX_MAX_RATE).unwrap();

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        caps::increase_absolute_cap(&mut store, ID_0, u(10_000)).unwrap();
        caps::increase_relative_cap(&mut store, ID_0, U256::WAD).unwrap();
        caps::increase_absolute_cap(&mut store, ID_1, u(10_000)).unwrap();
        caps::increase_relative_cap(&mut store, ID_1, U256::WAD).unwrap();

        // Set 1% force-deallocate penalty (0.01e18).
        let one_pct = U256::WAD.checked_div(u(100)).unwrap();
        adapter::set_force_deallocate_penalty(&mut store, ADAPTER_A, one_pct).unwrap();

        asset_port.mint(ALICE, u(1_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);
        asset_port.set_allowance(ADAPTER_A, VAULT, U256::MAX);

        // Deposit 1_000 into vault, then allocate 1_000 into ADAPTER_A.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1], U256::ZERO, i(1_000))
            .unwrap();
        let ctx = VaultContextV1::new(VAULT, 1_000);
        deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &AllowAllPredicate,
            &ctx,
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(1_000),
            },
        )
        .unwrap();

        allocation::allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"alloc",
            u(1_000),
            allocation::allocate_selector(),
            ALICE,
        )
        .unwrap();
        asset_port.transfer(VAULT, ADAPTER_A, u(1_000)).unwrap();
        adapters.set_real_assets(ADAPTER_A, u(1_000)).unwrap();

        // Enable receiveAssetsGate denying EVERY address (including VAULT!).
        gates::set_receive_assets_gate(&mut store, GATE_RA).unwrap();
        let deny_all_ra = MockGatePort {
            deny_all_receive_assets: true,
            ..MockGatePort::default()
        };

        // Force-deallocate 101 assets:
        // penaltyAssets = ceil(101 * 0.01e18 / 1e18) = ceil(1.01) = 2 (ceiling rounding!).
        // penaltyShares = previewWithdraw(2) = 2.
        adapters.set_allocation_delta(ADAPTER_A, i(-101)).unwrap();
        adapters.set_real_assets(ADAPTER_A, u(899)).unwrap();
        clear_first_total_assets(&mut store);

        let res = force_deallocate(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &deny_all_ra,
            &VaultContextV1::new(VAULT, 1_010),
            &ForceDeallocateRequestV1 {
                caller: ALICE,
                adapter: ADAPTER_A,
                data: b"force-exit",
                assets: u(101),
                on_behalf: ALICE,
            },
        )
        .unwrap();

        assert_eq!(
            res,
            ForceDeallocateResultV1 {
                ids: vec![ID_0, ID_1],
                penalty_assets: u(2),
                penalty_shares: u(2),
            }
        );
        // Gate was never consulted because receiver == VAULT.
        assert_eq!(deny_all_ra.receive_assets_calls.get(), 0);
        // Vault holds all 101 deallocated assets, while _totalAssets decreased by 2 (penalty).
        assert_eq!(asset_port.raw_balance(VAULT), u(101));
        assert_eq!(asset_port.raw_balance(ADAPTER_A), u(899));
        assert_eq!(fees::total_assets(&store), u(998));
        assert_eq!(share_token::balance_of(&store, ALICE), u(998));
        assert_eq!(share_token::total_supply(&store), u(998));
        assert_eq!(caps::allocation(&store, ID_0), u(899));
        assert_eq!(caps::allocation(&store, ID_1), u(899));
        assert_eq!(
            adapters.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: ALICE,
                assets: u(101),
                data: b"force-exit".to_vec(),
                selector: force_deallocate_selector(),
            })
        );

        // On-behalf force_deallocate without allowance fails atomically AND returns assets to adapter!
        adapters.set_allocation_delta(ADAPTER_A, i(-100)).unwrap();
        let snap_store = store.clone();
        let vault_bal_before = asset_port.raw_balance(VAULT);
        let adp_bal_before = asset_port.raw_balance(ADAPTER_A);
        assert_eq!(
            force_deallocate(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &AllowAllPredicate,
                &VaultContextV1::new(VAULT, 1_020),
                &ForceDeallocateRequestV1 {
                    caller: BOB,
                    adapter: ADAPTER_A,
                    data: b"no-allow",
                    assets: u(100),
                    on_behalf: ALICE,
                },
            ),
            Err(VaultError::InsufficientAllowance)
        );
        assert_eq!(store, snap_store);
        assert_eq!(asset_port.raw_balance(VAULT), vault_bal_before);
        assert_eq!(asset_port.raw_balance(ADAPTER_A), adp_bal_before);

        // With allowance granted, BOB can force_deallocate on behalf of ALICE and spends penalty_shares.
        share_token::approve(&mut store, ALICE, BOB, u(10)).unwrap();
        let res2 = force_deallocate(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &AllowAllPredicate,
            &VaultContextV1::new(VAULT, 1_020),
            &ForceDeallocateRequestV1 {
                caller: BOB,
                adapter: ADAPTER_A,
                data: b"with-allow",
                assets: u(100),
                on_behalf: ALICE,
            },
        )
        .unwrap();
        assert_eq!(res2.penalty_assets, u(1));
        assert_eq!(res2.penalty_shares, u(1));
        assert_eq!(share_token::allowance(&store, ALICE, BOB), u(9));
        assert_eq!(share_token::balance_of(&store, ALICE), u(997));

        // Unlisted adapter fails with NotAdapter atomically.
        let snap2 = store.clone();
        assert_eq!(
            force_deallocate(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &AllowAllPredicate,
                &VaultContextV1::new(VAULT, 1_030),
                &ForceDeallocateRequestV1 {
                    caller: ALICE,
                    adapter: ADAPTER_B,
                    data: b"",
                    assets: u(50),
                    on_behalf: ALICE,
                },
            ),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(store, snap2);
    }

    #[test]
    fn dyn_trait_object_compatibility_across_all_entrypoints() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 100);
        let gates = AllowAllPredicate;

        asset_port.mint(ALICE, u(2_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);

        let dyn_store: &mut dyn VaultStorage = &mut store;
        let dyn_asset: &mut dyn AssetPort = &mut asset_port;
        let dyn_adapters: &mut dyn AdapterPort = &mut adapters;
        let dyn_registry: &dyn AdapterRegistryPort = &registry;
        let dyn_gates: &dyn GatePredicatePort = &gates;

        let ctx = VaultContextV1::new(VAULT, 100);

        // Passing `&mut dyn` to view functions (verifying reborrow coercion).
        assert_eq!(
            total_assets(dyn_store, dyn_asset, dyn_adapters, dyn_gates, VAULT, 100).unwrap(),
            U256::ZERO
        );
        assert_eq!(
            convert_to_shares(
                dyn_store,
                dyn_asset,
                dyn_adapters,
                dyn_gates,
                VAULT,
                100,
                u(500),
            )
            .unwrap(),
            u(500)
        );

        let shares = deposit(
            dyn_store,
            dyn_asset,
            dyn_adapters,
            dyn_registry,
            dyn_gates,
            &ctx,
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(500),
            },
        )
        .unwrap();
        assert_eq!(shares, u(500));

        let assets_in = mint(
            dyn_store,
            dyn_asset,
            dyn_adapters,
            dyn_registry,
            dyn_gates,
            &ctx,
            &MintRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                shares: u(200),
            },
        )
        .unwrap();
        assert_eq!(assets_in, u(200));

        let burned = withdraw(
            dyn_store,
            dyn_asset,
            dyn_adapters,
            dyn_registry,
            dyn_gates,
            &ctx,
            &WithdrawRequestV1 {
                caller: ALICE,
                receiver: BOB,
                owner: ALICE,
                assets: u(100),
            },
        )
        .unwrap();
        assert_eq!(burned, u(100));

        let out = redeem(
            dyn_store,
            dyn_asset,
            dyn_adapters,
            dyn_registry,
            dyn_gates,
            &ctx,
            &RedeemRequestV1 {
                caller: ALICE,
                receiver: BOB,
                owner: ALICE,
                shares: u(100),
            },
        )
        .unwrap();
        assert_eq!(out, u(100));

        assert_eq!(
            total_assets(dyn_store, dyn_asset, dyn_adapters, dyn_gates, VAULT, 100).unwrap(),
            u(500)
        );
    }

    #[test]
    fn loss_realization_before_operations_reduces_share_price_without_perf_fee() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 1_000);
        let gates = AllowAllPredicate;

        fees::set_performance_fee_recipient(&mut store, PERF_RCPT).unwrap();
        fees::set_performance_fee(&mut store, fees::MAX_PERFORMANCE_FEE).unwrap();
        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], U256::ZERO, i(500))
            .unwrap();

        asset_port.mint(ALICE, u(1_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);

        deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 1_000),
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(1_000),
            },
        )
        .unwrap();

        // Simulate 50% adapter loss: move 500 to adapter and report 0 realAssets (idle = 500).
        asset_port.transfer(VAULT, ADAPTER_A, u(500)).unwrap();
        adapters.set_real_assets(ADAPTER_A, U256::ZERO).unwrap();
        clear_first_total_assets(&mut store);

        // Even with elapsed == 0 and maxRate == 0, loss is realized immediately.
        assert_eq!(
            total_assets(&store, &mut asset_port, &adapters, &gates, VAULT, 1_000).unwrap(),
            u(500)
        );

        let expected_assets = preview_redeem(
            &store,
            &mut asset_port,
            &adapters,
            &gates,
            VAULT,
            1_000,
            u(1_000),
        )
        .unwrap();
        // floor(1_000 * 501 / 1_001) = 500
        assert_eq!(expected_assets, u(500));

        let received = redeem(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 1_000),
            &RedeemRequestV1 {
                caller: ALICE,
                receiver: ALICE,
                owner: ALICE,
                shares: u(1_000),
            },
        )
        .unwrap();
        assert_eq!(received, u(500));
        assert_eq!(fees::total_assets(&store), U256::ZERO);
        assert_eq!(share_token::balance_of(&store, PERF_RCPT), U256::ZERO);
        assert_eq!(share_token::total_supply(&store), U256::ZERO);
    }

    #[test]
    fn failed_asset_transfer_from_reverts_accrual_and_storage_atomically() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 1_000);
        let gates = AllowAllPredicate;

        fees::set_max_rate(&mut store, fees::MAX_MAX_RATE).unwrap();
        fees::set_performance_fee_recipient(&mut store, PERF_RCPT).unwrap();
        fees::set_performance_fee(&mut store, fees::MAX_PERFORMANCE_FEE).unwrap();

        asset_port.mint(ALICE, u(2_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);
        deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 1_000),
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(1_000),
            },
        )
        .unwrap();

        // Donate yield so accrual would mint performance fee shares and advance last_update.
        asset_port.transfer(ALICE, VAULT, u(200)).unwrap();
        clear_first_total_assets(&mut store);

        // BOB has 0 allowance and 0 balance: deposit/mint must fail atomically without
        // committing the accrual, fee mint, firstTotalAssets latch, or lastUpdate!
        let snap_store = store.clone();
        let snap_asset = asset_port.clone();
        let t1 = 1_000 + fees::SECONDS_PER_YEAR;
        assert_eq!(
            deposit(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, t1),
                &DepositRequestV1 {
                    caller: BOB,
                    on_behalf: BOB,
                    assets: u(100),
                },
            ),
            Err(VaultError::InsufficientAllowance)
        );
        assert_eq!(store, snap_store);
        assert_eq!(asset_port, snap_asset);

        // Give BOB allowance but 0 token balance -> InsufficientBalance, still atomic!
        asset_port.set_allowance(BOB, VAULT, u(1_000));
        let snap_asset2 = asset_port.clone();
        assert_eq!(
            mint(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, t1),
                &MintRequestV1 {
                    caller: BOB,
                    on_behalf: BOB,
                    shares: u(100),
                },
            ),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(store, snap_store);
        assert_eq!(asset_port, snap_asset2);
    }

    #[test]
    fn force_deallocate_zero_penalty_max_penalty_and_zero_allocation_revert() {
        let (mut store, mut asset_port, mut adapters, registry) = setup_vault(18, 1_000);
        let gates = AllowAllPredicate;

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        caps::increase_absolute_cap(&mut store, ID_0, u(10_000)).unwrap();
        caps::increase_relative_cap(&mut store, ID_0, U256::WAD).unwrap();
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], U256::ZERO, i(500))
            .unwrap();

        asset_port.mint(ALICE, u(1_000)).unwrap();
        asset_port.set_allowance(ALICE, VAULT, U256::MAX);
        asset_port.set_allowance(ADAPTER_A, VAULT, U256::MAX);

        deposit(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 1_000),
            &DepositRequestV1 {
                caller: ALICE,
                on_behalf: ALICE,
                assets: u(1_000),
            },
        )
        .unwrap();

        // Zero allocation on ID_0 rejects force_deallocate with ZeroAllocation atomically.
        let snap0 = store.clone();
        assert_eq!(
            force_deallocate(
                &mut store,
                &mut asset_port,
                &mut adapters,
                &registry,
                &gates,
                &VaultContextV1::new(VAULT, 1_000),
                &ForceDeallocateRequestV1 {
                    caller: ALICE,
                    adapter: ADAPTER_A,
                    data: b"",
                    assets: u(100),
                    on_behalf: ALICE,
                },
            ),
            Err(VaultError::ZeroAllocation)
        );
        assert_eq!(store, snap0);

        // Allocate 500 to ADAPTER_A.
        allocation::allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"",
            u(500),
            allocation::allocate_selector(),
            ALICE,
        )
        .unwrap();
        asset_port.transfer(VAULT, ADAPTER_A, u(500)).unwrap();
        adapters.set_real_assets(ADAPTER_A, u(500)).unwrap();

        // 1) Zero penalty: pulls 200 assets, burns 0 shares, leaves _totalAssets unchanged.
        adapters.set_allocation_delta(ADAPTER_A, i(-200)).unwrap();
        adapters.set_real_assets(ADAPTER_A, u(300)).unwrap();
        let zero_res = force_deallocate(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 1_000),
            &ForceDeallocateRequestV1 {
                caller: ALICE,
                adapter: ADAPTER_A,
                data: b"zero-pen",
                assets: u(200),
                on_behalf: ALICE,
            },
        )
        .unwrap();
        assert_eq!(zero_res.penalty_assets, U256::ZERO);
        assert_eq!(zero_res.penalty_shares, U256::ZERO);
        assert_eq!(fees::total_assets(&store), u(1_000));
        assert_eq!(share_token::balance_of(&store, ALICE), u(1_000));
        assert_eq!(asset_port.raw_balance(VAULT), u(700));
        assert_eq!(asset_port.raw_balance(ADAPTER_A), u(300));

        // 2) Maximum penalty (2% = MAX_FORCE_DEALLOCATE_PENALTY) on 251 assets:
        //    ceil(251 * 0.02) = ceil(5.02) = 6 penalty assets -> 6 penalty shares.
        adapter::set_force_deallocate_penalty(
            &mut store,
            ADAPTER_A,
            adapter::MAX_FORCE_DEALLOCATE_PENALTY,
        )
        .unwrap();
        adapters.set_allocation_delta(ADAPTER_A, i(-251)).unwrap();
        adapters.set_real_assets(ADAPTER_A, u(49)).unwrap();
        let max_res = force_deallocate(
            &mut store,
            &mut asset_port,
            &mut adapters,
            &registry,
            &gates,
            &VaultContextV1::new(VAULT, 1_000),
            &ForceDeallocateRequestV1 {
                caller: ALICE,
                adapter: ADAPTER_A,
                data: b"max-pen",
                assets: u(251),
                on_behalf: ALICE,
            },
        )
        .unwrap();
        assert_eq!(max_res.penalty_assets, u(6));
        assert_eq!(max_res.penalty_shares, u(6));
        assert_eq!(fees::total_assets(&store), u(994));
        assert_eq!(share_token::balance_of(&store, ALICE), u(994));
        assert_eq!(asset_port.raw_balance(VAULT), u(951));
        assert_eq!(asset_port.raw_balance(ADAPTER_A), u(49));
    }
}
