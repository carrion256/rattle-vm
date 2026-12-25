//! Allocation, deallocation, force-deallocate planning, and liquidity-shortfall
//! kernel for the Morpho Vault V2 reference suite.
//!
//! Mirrors the core allocation and liquidity-adapter state transitions in
//! Morpho Vault V2 (`src/VaultV2.sol` lines 537-589, 773-776, and 793-802;
//! `src/interfaces/IAdapter.sol`):
//!
//! - [`allocate`] — allowlist + optional adapter-registry gate, synchronous
//!   [`AdapterPort::allocate`] dispatch, and atomic [`caps::update_allocation`]
//!   cap enforcement (`ZeroAbsoluteCap`, `AbsoluteCapExceeded`,
//!   `RelativeCapAboveOne`, `RelativeCapExceeded`, `ArithmeticOverflow`).
//! - [`deallocate`] — allowlist gate, synchronous [`AdapterPort::deallocate`]
//!   dispatch, and atomic per-id `ZeroAllocation` + signed-delta update
//!   (without enforcing allocate-only absolute/relative caps, matching
//!   `VaultV2.deallocateInternal`).
//! - [`force_deallocate_plan`] / [`force_deallocate_plan_with_sender`] —
//!   performs the internal deallocation step and computes ceiling-rounded
//!   `penalty_assets = ceil(assets * force_deallocate_penalty[adapter] / WAD)`
//!   in [`ForceDeallocatePlanV1`], leaving ERC-4626 penalty-share withdrawal
//!   to the outer router/core.
//! - [`ensure_liquidity`] / [`ensure_liquidity_with_context`] — inspects the
//!   vault's idle balance on [`AssetPort`], no-ops when idle covers
//!   `required_assets`, and otherwise deallocates and pulls the exact shortfall
//!   `required_assets - idle` through the configured `liquidity_adapter` /
//!   `liquidity_data` atomically.
//!
//! # Trust boundary and router responsibilities
//!
//! This module is pure `no_std + alloc`, `unsafe`-free, panic-free
//! deterministic state logic over [`VaultStorage`], [`AssetPort`],
//! [`AdapterPort`], and [`AdapterRegistryPort`]. It emits no events and burns
//! no vault shares. The outer router/core owns:
//!
//! - Caller authorization (`isAllocator` for `allocate`, `isAllocator ||
//!   isSentinel` for `deallocate`; `forceDeallocate` is permissionless in
//!   `VaultV2.sol`).
//! - Interest accrual (`accrueInterest` / latching `firstTotalAssets`) before
//!   `allocate` and before `forceDeallocate`'s penalty withdrawal.
//! - ERC-20 token custody transfers around standalone [`allocate`]
//!   (`transfer(vault, adapter, assets)`) and standalone [`deallocate`] /
//!   [`force_deallocate_plan`] (`transfer_from(vault, adapter, vault, assets)`).
//!   By contrast, [`ensure_liquidity`] / [`ensure_liquidity_with_context`] take
//!   [`AssetPort`] directly and pull the shortfall via
//!   `transfer_from(vault, liquidity_adapter, vault, shortfall)` so that vault
//!   idle balance is `>= required_assets` on `Ok`.
//! - Executing the ERC-4626 `withdraw(plan.penalty_assets, vault, on_behalf)`
//!   penalty-share burn after [`force_deallocate_plan`].
//!
//! # Intentional differences from `VaultV2.sol`
//!
//! - [`allocate`] and [`ensure_liquidity`] enforce optional non-zero
//!   `adapter_registry` membership via [`adapter::require_adapter_in_registry`]
//!   (in `VaultV2.sol`, `allocateInternal` and `deallocateInternal` check only
//!   `isAdapter[adapter]`; registry membership is checked on `addAdapter` and
//!   `setAdapterRegistry`).
//! - Signed allocation underflow (`allocation + change < 0`) surfaces as
//!   [`VaultError::ArithmeticOverflow`] via [`U256::checked_add_signed`] (and
//!   [`caps::update_allocation`]), rather than Solidity's
//!   `ErrorsLib.CastOverflow` from `int256.toUint256()`.
//! - When `required_assets > idle_assets` and `liquidity_adapter == [0u8; 20]`,
//!   [`ensure_liquidity`] fails immediately with
//!   [`VaultError::InsufficientBalance`] (in `VaultV2.sol`, `exit` skips
//!   `deallocateInternal` and subsequently reverts in `safeTransfer` due to
//!   insufficient vault token balance).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::abi;
use crate::adapter;
use crate::caps;
use crate::ports::{AdapterPort, AdapterRegistryPort, AssetPort};
use crate::storage_codec::{get_bytes32, map_key, put_bytes32, VaultStorage};
use crate::types::{ensure, Address, Bytes32, VaultError, VaultResult};
use crate::u256::{I256, U256};

const ZERO_ADDRESS: Address = [0u8; 20];
const CAPS_FIELD_ALLOCATION: &str = "allocation";

/// Result of the deallocation and penalty-sizing phase of `forceDeallocate`.
///
/// Mirrors `VaultV2.forceDeallocate` lines 797-798 (`ids` returned by
/// `deallocateInternal` and `penaltyAssets = assets.mulDivUp(penalty, WAD)`).
///
/// # Router follow-up semantics
///
/// This kernel does **not** burn shares or pull ERC-20 tokens. After receiving
/// `Ok(plan)`, the outer router/core must:
/// 1. Pull `assets` from `adapter` to `vault` via
///    `asset_port.transfer_from(vault, adapter, vault, assets)`.
/// 2. Execute the ERC-4626 withdrawal `withdraw(plan.penalty_assets, vault,
///    on_behalf)` (accruing interest, enforcing `canSendShares(on_behalf)` and
///    share allowance when `sender != on_behalf`, bypassing `receiveAssetsGate`
///    because the receiver is `vault`, burning `penalty_shares`, and decreasing
///    `_totalAssets` by `plan.penalty_assets`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForceDeallocatePlanV1 {
    /// Cap ids returned by the adapter's `deallocate` call.
    pub ids: Vec<Bytes32>,
    /// Ceiling-rounded penalty assets (`ceil(assets * penalty / WAD)`) to
    /// withdraw from `on_behalf` into the vault.
    pub penalty_assets: U256,
}

/// Returns the 4-byte EVM selector for `IVaultV2.allocate(address,bytes,uint256)`.
pub fn allocate_selector() -> [u8; 4] {
    abi::selector("allocate(address,bytes,uint256)")
}

/// Returns the 4-byte EVM selector for `IVaultV2.deallocate(address,bytes,uint256)`.
pub fn deallocate_selector() -> [u8; 4] {
    abi::selector("deallocate(address,bytes,uint256)")
}

/// Returns the 4-byte EVM selector for
/// `IVaultV2.forceDeallocate(address,bytes,uint256,address)`.
pub fn force_deallocate_selector() -> [u8; 4] {
    abi::selector("forceDeallocate(address,bytes,uint256,address)")
}

/// Returns the 4-byte EVM selector for
/// `IERC4626.withdraw(uint256,address,address)`.
pub fn withdraw_selector() -> [u8; 4] {
    abi::selector("withdraw(uint256,address,address)")
}

/// Returns the 4-byte EVM selector for
/// `IERC4626.redeem(uint256,address,address)`.
pub fn redeem_selector() -> [u8; 4] {
    abi::selector("redeem(uint256,address,address)")
}

fn caps_allocation_key(id: Bytes32) -> Vec<u8> {
    map_key(caps::MODULE, CAPS_FIELD_ALLOCATION, &id)
}

/// Stages deallocation signed-delta updates across `ids` without mutating
/// `storage`, mirroring `VaultV2.deallocateInternal` lines 579-584.
///
/// For each `id` in slice order (accumulating sequentially across duplicate
/// ids):
/// 1. Requires current `allocation > 0` (`VaultError::ZeroAllocation`).
/// 2. Computes `next = current.checked_add_signed(change)?`
///    (`VaultError::ArithmeticOverflow` on underflow/overflow).
///
/// Absolute and relative caps are intentionally **not** enforced on
/// deallocation so allocators, sentinels, and users can exit markets whose caps
/// were lowered to zero or exceeded by accrued interest.
fn stage_deallocate_delta<S: VaultStorage + ?Sized>(
    storage: &S,
    ids: &[Bytes32],
    change: I256,
) -> VaultResult<BTreeMap<Bytes32, U256>> {
    let mut staged: BTreeMap<Bytes32, U256> = BTreeMap::new();

    for &id in ids {
        let current = match staged.get(&id) {
            Some(&val) => val,
            None => {
                let raw = get_bytes32(storage, &caps_allocation_key(id))?;
                U256::from_be_bytes(raw)
            }
        };
        ensure(!current.is_zero(), VaultError::ZeroAllocation)?;
        let next = current.checked_add_signed(change)?;
        staged.insert(id, next);
    }

    Ok(staged)
}

fn commit_staged_allocations<S: VaultStorage + ?Sized>(
    storage: &mut S,
    staged: BTreeMap<Bytes32, U256>,
) -> VaultResult<()> {
    for (id, next) in staged {
        put_bytes32(storage, &caps_allocation_key(id), next.to_be_bytes())?;
    }
    Ok(())
}

/// Allocates `assets` into `adapter` and atomically updates cap allocations.
///
/// Mirrors `VaultV2.allocateInternal` (`src/VaultV2.sol` lines 542-563) without
/// caller authorization, interest accrual, ERC-20 transfer, or events (all of
/// which are router/core-owned):
///
/// 1. Verifies `adapter` is allowlisted and, when `adapter_registry != [0; 20]`,
///    present in `registry` via [`adapter::require_adapter_in_registry`]
///    (`NotAdapter` / `NotInAdapterRegistry`).
/// 2. Allows `assets == 0` and empty `data` per `VaultV2.sol`.
/// 3. Dispatches `adapter_port.allocate(adapter, data, assets, selector, sender)`.
/// 4. Applies `(result.ids, result.change)` atomically via
///    [`caps::update_allocation`], enforcing `ZeroAbsoluteCap`,
///    `AbsoluteCapExceeded`, `RelativeCapAboveOne`, `RelativeCapExceeded`, and
///    checked signed arithmetic (`ArithmeticOverflow`). Any failure leaves
///    `storage` completely unchanged.
///
/// Caller authorization (`isAllocator`) is owned by the outer router.
#[allow(clippy::too_many_arguments)]
pub fn allocate<
    S: VaultStorage + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
>(
    storage: &mut S,
    adapter_port: &mut P,
    registry: &R,
    adapter: Address,
    data: &[u8],
    assets: U256,
    selector: [u8; 4],
    sender: Address,
) -> VaultResult<Vec<Bytes32>> {
    adapter::require_adapter_in_registry(storage, registry, adapter)?;
    let result = adapter_port.allocate(adapter, data, assets, selector, sender)?;
    caps::update_allocation(storage, &result.ids, result.change)?;
    Ok(result.ids)
}

/// Deallocates `assets` from `adapter` and atomically updates stored id
/// allocations.
///
/// Mirrors `VaultV2.deallocateInternal` (`src/VaultV2.sol` lines 570-589)
/// without caller authorization, ERC-20 `transferFrom`, or events (all of which
/// are router/core-owned). Also serves as the shared deallocation helper used
/// by [`force_deallocate_plan`] / [`force_deallocate_plan_with_sender`]:
///
/// 1. Verifies `adapter` is allowlisted (`VaultError::NotAdapter`). Registry
///    membership is intentionally not re-checked here so funds can always be
///    deallocated from an allowlisted adapter.
/// 2. Allows `assets == 0` and empty `data` per `VaultV2.sol`.
/// 3. Dispatches `adapter_port.deallocate(adapter, data, assets, selector, sender)`.
/// 4. Stages and commits `(result.ids, result.change)` atomically: every
///    returned id (including duplicates, in slice order) must have non-zero
///    running allocation (`VaultError::ZeroAllocation`) and non-underflowing
///    signed sum (`VaultError::ArithmeticOverflow`). Any failure leaves
///    `storage` completely unchanged.
///
/// Caller authorization (`isAllocator || isSentinel`) is owned by the outer
/// router.
pub fn deallocate<S: VaultStorage + ?Sized, P: AdapterPort + ?Sized>(
    storage: &mut S,
    adapter_port: &mut P,
    adapter: Address,
    data: &[u8],
    assets: U256,
    selector: [u8; 4],
    sender: Address,
) -> VaultResult<Vec<Bytes32>> {
    ensure(
        adapter::is_adapter(storage, adapter),
        VaultError::NotAdapter,
    )?;
    let result = adapter_port.deallocate(adapter, data, assets, selector, sender)?;
    let staged = stage_deallocate_delta(storage, &result.ids, result.change)?;
    commit_staged_allocations(storage, staged)?;
    Ok(result.ids)
}

/// Executes the internal deallocation and penalty calculation for
/// `VaultV2.forceDeallocate` using `[0u8; 20]` as the forwarded adapter sender.
///
/// See [`force_deallocate_plan_with_sender`] to forward the concrete caller
/// address (`msg.sender`), and [`ForceDeallocatePlanV1`] for the router's
/// required ERC-4626 penalty-withdrawal follow-up. No shares are burned in this
/// kernel.
pub fn force_deallocate_plan<S: VaultStorage + ?Sized, P: AdapterPort + ?Sized>(
    storage: &mut S,
    adapter_port: &mut P,
    adapter: Address,
    data: &[u8],
    assets: U256,
) -> VaultResult<ForceDeallocatePlanV1> {
    force_deallocate_plan_with_sender(storage, adapter_port, adapter, data, assets, ZERO_ADDRESS)
}

/// Executes the internal deallocation and penalty calculation for
/// `VaultV2.forceDeallocate` (`src/VaultV2.sol` lines 793-802) while forwarding
/// `forceDeallocate`'s 4-byte selector and `sender` to `adapter_port`.
///
/// Preconditions and penalty math are validated before mutating storage:
/// 1. `adapter` must be allowlisted (`VaultError::NotAdapter`).
/// 2. Stored `adapter::force_deallocate_penalty(storage, adapter)` must not
///    exceed [`adapter::MAX_FORCE_DEALLOCATE_PENALTY`] (`2%` = `0.02e18`,
///    failing closed with `VaultError::PenaltyTooHigh` on corrupted storage).
/// 3. Computes `penalty_assets = assets.mul_div_up(penalty, U256::WAD)?`
///    (ceiling rounding per `VaultV2.sol` line 798).
/// 4. Runs [`deallocate`] with [`force_deallocate_selector`] and `sender`.
///
/// No shares are burned and no ERC-20 tokens are transferred in this kernel;
/// see [`ForceDeallocatePlanV1`] for the router's follow-up steps.
pub fn force_deallocate_plan_with_sender<S: VaultStorage + ?Sized, P: AdapterPort + ?Sized>(
    storage: &mut S,
    adapter_port: &mut P,
    adapter: Address,
    data: &[u8],
    assets: U256,
    sender: Address,
) -> VaultResult<ForceDeallocatePlanV1> {
    ensure(
        adapter::is_adapter(storage, adapter),
        VaultError::NotAdapter,
    )?;
    let penalty = adapter::force_deallocate_penalty(storage, adapter);
    ensure(
        penalty <= adapter::MAX_FORCE_DEALLOCATE_PENALTY,
        VaultError::PenaltyTooHigh,
    )?;
    let penalty_assets = assets.mul_div_up(penalty, U256::WAD)?;
    let ids = deallocate(
        storage,
        adapter_port,
        adapter,
        data,
        assets,
        force_deallocate_selector(),
        sender,
    )?;
    Ok(ForceDeallocatePlanV1 {
        ids,
        penalty_assets,
    })
}

/// Ensures `vault` holds at least `required_assets` of idle underlying tokens
/// by pulling any shortfall from the configured liquidity adapter.
///
/// Wrapper over [`ensure_liquidity_with_context`] that forwards the canonical
/// ERC-4626 `withdraw(uint256,address,address)` selector ([`withdraw_selector`])
/// and `vault` as the forwarded `sender`. Callers executing `redeem` or wishing
/// to forward the external `msg.sender` should call
/// [`ensure_liquidity_with_context`] directly.
pub fn ensure_liquidity<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
>(
    storage: &mut S,
    asset_port: &mut A,
    adapter_port: &mut P,
    registry: &R,
    vault: Address,
    required_assets: U256,
) -> VaultResult<()> {
    let _ = ensure_liquidity_with_context(
        storage,
        asset_port,
        adapter_port,
        registry,
        vault,
        required_assets,
        withdraw_selector(),
        vault,
    )?;
    Ok(())
}

/// Ensures `vault` holds at least `required_assets` of idle underlying tokens,
/// forwarding explicit `(selector, sender)` context to the liquidity adapter
/// when a shortfall must be deallocated.
///
/// Mirrors the liquidity-shortfall path in `VaultV2.exit` (`src/VaultV2.sol`
/// lines 773-776) combined with `VaultV2.deallocateInternal` (lines 570-589):
///
/// 1. Reads `idle = asset_port.balance_of(vault)?`. If `required_assets <=
///    idle`, returns `Ok(Vec::new())` immediately without consulting the
///    liquidity adapter, registry, or storage.
/// 2. Computes `shortfall = required_assets - idle`.
/// 3. Reads `liq_adapter = adapter::liquidity_adapter(storage)`. If unset
///    (`[0u8; 20]`), returns `Err(VaultError::InsufficientBalance)`.
/// 4. Enforces allowlist + optional registry membership via
///    [`adapter::require_adapter_in_registry`] before any adapter call or
///    mutation.
/// 5. Reads `liq_data = adapter::liquidity_data(storage)` and dispatches
///    `adapter_port.deallocate(liq_adapter, &liq_data, shortfall, selector, sender)`.
/// 6. Stages all returned id allocation deltas via `stage_deallocate_delta`
///    (enforcing `ZeroAllocation` and checked signed arithmetic) **before**
///    touching `asset_port` or writing to `storage`.
/// 7. Pulls `shortfall` into `vault` via
///    `asset_port.transfer_from(vault, liq_adapter, vault, shortfall)?`. If the
///    transfer fails (e.g. `InsufficientAllowance` or `InsufficientBalance`),
///    `storage` remains completely unchanged.
/// 8. Commits the staged id allocation updates to `storage` and returns the
///    adapter's `ids`.
#[allow(clippy::too_many_arguments)]
pub fn ensure_liquidity_with_context<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
>(
    storage: &mut S,
    asset_port: &mut A,
    adapter_port: &mut P,
    registry: &R,
    vault: Address,
    required_assets: U256,
    selector: [u8; 4],
    sender: Address,
) -> VaultResult<Vec<Bytes32>> {
    let idle_assets = asset_port.balance_of(vault)?;
    if required_assets <= idle_assets {
        return Ok(Vec::new());
    }

    let shortfall = required_assets.checked_sub(idle_assets)?;
    let liq_adapter = adapter::liquidity_adapter(storage);
    ensure(liq_adapter != ZERO_ADDRESS, VaultError::InsufficientBalance)?;

    adapter::require_adapter_in_registry(storage, registry, liq_adapter)?;
    let liq_data = adapter::liquidity_data(storage);

    let result = adapter_port.deallocate(liq_adapter, &liq_data, shortfall, selector, sender)?;
    let staged = stage_deallocate_delta(storage, &result.ids, result.change)?;

    asset_port.transfer_from(vault, liq_adapter, vault, shortfall)?;
    commit_staged_allocations(storage, staged)?;
    Ok(result.ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_adapter::{MockAdapterCall, MockAdapterPort, MockAdapterRegistry};
    use crate::ports::MemoryAssetPort;
    use crate::storage_codec::MemoryStorage;
    use alloc::vec;

    const VAULT: Address = [0x10; 20];
    const ADAPTER_A: Address = [0xA1; 20];
    const ADAPTER_B: Address = [0xA2; 20];
    const REGISTRY_ADDR: Address = [0xEE; 20];
    const ALLOCATOR: Address = [0x21; 20];
    const SENTINEL: Address = [0x22; 20];
    const USER: Address = [0x33; 20];

    const ID_0: Bytes32 = [0x01; 32];
    const ID_1: Bytes32 = [0x02; 32];
    const ID_2: Bytes32 = [0x03; 32];

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    fn i(v: i64) -> I256 {
        I256::from_i64(v)
    }

    fn setup_caps_full(store: &mut MemoryStorage, id: Bytes32, abs_cap: U256) {
        caps::increase_absolute_cap(store, id, abs_cap).unwrap();
        caps::increase_relative_cap(store, id, U256::WAD).unwrap();
    }

    #[test]
    fn selectors_match_canonical_vault_v2_and_erc4626_signatures() {
        assert_eq!(withdraw_selector(), [0xb4, 0x60, 0xaf, 0x94]);
        assert_eq!(redeem_selector(), [0xba, 0x08, 0x76, 0x52]);
        assert_eq!(
            allocate_selector(),
            abi::selector("allocate(address,bytes,uint256)")
        );
        assert_eq!(
            deallocate_selector(),
            abi::selector("deallocate(address,bytes,uint256)")
        );
        assert_eq!(
            force_deallocate_selector(),
            abi::selector("forceDeallocate(address,bytes,uint256,address)")
        );
        // Distinct selectors across operations.
        let all = [
            allocate_selector(),
            deallocate_selector(),
            force_deallocate_selector(),
            withdraw_selector(),
            redeem_selector(),
        ];
        for idx in 0..all.len() {
            for other in (idx + 1)..all.len() {
                assert_ne!(all[idx], all[other]);
            }
        }
    }

    #[test]
    fn allocate_and_deallocate_success_updates_caps_and_forwards_context() {
        let mut store = MemoryStorage::new();
        let mut adapters = MockAdapterPort::new();
        let mut registry = MockAdapterRegistry::new();

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        adapter::set_adapter_registry(&mut store, REGISTRY_ADDR).unwrap();
        registry.register(ADAPTER_A);

        caps::set_first_total_assets_if_unset(&mut store, u(1_000)).unwrap();
        caps::increase_absolute_cap(&mut store, ID_0, u(600)).unwrap();
        caps::increase_relative_cap(&mut store, ID_0, U256::WAD.checked_div(u(2)).unwrap())
            .unwrap(); // 50% -> 500
        setup_caps_full(&mut store, ID_1, u(1_000));

        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1], u(0), i(400))
            .unwrap();

        let alloc_ids = allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"market-params",
            u(400),
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(alloc_ids, vec![ID_0, ID_1]);
        assert_eq!(caps::allocation(&store, ID_0), u(400));
        assert_eq!(caps::allocation(&store, ID_1), u(400));
        assert_eq!(adapters.call_count(ADAPTER_A), 1);
        assert_eq!(
            adapters.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: false,
                sender: ALLOCATOR,
                assets: u(400),
                data: b"market-params".to_vec(),
                selector: allocate_selector(),
            })
        );

        // Zero-asset allocate with empty data succeeds when caps hold (VaultV2 semantics).
        adapters
            .set_allocation_delta(ADAPTER_A, I256::ZERO)
            .unwrap();
        let zero_alloc = allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"",
            U256::ZERO,
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(zero_alloc, vec![ID_0, ID_1]);
        assert_eq!(caps::allocation(&store, ID_0), u(400));
        assert_eq!(caps::allocation(&store, ID_1), u(400));

        // Deallocate reduces allocation and forwards selector/sender/data.
        adapters.set_allocation_delta(ADAPTER_A, i(-150)).unwrap();
        let dealloc_ids = deallocate(
            &mut store,
            &mut adapters,
            ADAPTER_A,
            b"exit-params",
            u(150),
            deallocate_selector(),
            SENTINEL,
        )
        .unwrap();
        assert_eq!(dealloc_ids, vec![ID_0, ID_1]);
        assert_eq!(caps::allocation(&store, ID_0), u(250));
        assert_eq!(caps::allocation(&store, ID_1), u(250));
        assert_eq!(
            adapters.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: SENTINEL,
                assets: u(150),
                data: b"exit-params".to_vec(),
                selector: deallocate_selector(),
            })
        );

        // Zero-asset deallocate succeeds when allocation > 0 (AllocateTest.testDeallocate).
        adapters
            .set_allocation_delta(ADAPTER_A, I256::ZERO)
            .unwrap();
        let zero_dealloc = deallocate(
            &mut store,
            &mut adapters,
            ADAPTER_A,
            b"",
            U256::ZERO,
            deallocate_selector(),
            SENTINEL,
        )
        .unwrap();
        assert_eq!(zero_dealloc, vec![ID_0, ID_1]);
        assert_eq!(caps::allocation(&store, ID_0), u(250));

        // Deallocate still succeeds even if curator froze caps to zero or adapter reports
        // positive interest delta (VaultV2.deallocateInternal does not enforce caps).
        caps::decrease_absolute_cap(&mut store, ID_0, U256::ZERO).unwrap();
        caps::decrease_relative_cap(&mut store, ID_0, U256::ZERO).unwrap();
        adapters.set_allocation_delta(ADAPTER_A, i(50)).unwrap();
        deallocate(
            &mut store,
            &mut adapters,
            ADAPTER_A,
            b"interest",
            u(10),
            deallocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(caps::allocation(&store, ID_0), u(300));
        assert_eq!(caps::allocation(&store, ID_1), u(300));

        // Deallocate down to zero succeeds; a subsequent deallocate then fails ZeroAllocation.
        adapters.set_allocation_delta(ADAPTER_A, i(-300)).unwrap();
        deallocate(
            &mut store,
            &mut adapters,
            ADAPTER_A,
            b"full-exit",
            u(300),
            deallocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(caps::allocation(&store, ID_0), U256::ZERO);
        assert_eq!(caps::allocation(&store, ID_1), U256::ZERO);
    }

    #[test]
    fn allocate_and_deallocate_reject_nonadapter_and_registry_denial_before_adapter_call() {
        let mut store = MemoryStorage::new();
        let mut adapters = MockAdapterPort::new();
        let mut registry = MockAdapterRegistry::new();

        setup_caps_full(&mut store, ID_0, u(1_000));
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(0), i(100))
            .unwrap();
        adapters
            .configure_adapter(ADAPTER_B, vec![ID_0], u(0), i(100))
            .unwrap();
        registry.register(ADAPTER_A);

        // Unlisted adapter fails with NotAdapter without calling adapter_port.
        let before = store.clone();
        assert_eq!(
            allocate(
                &mut store,
                &mut adapters,
                &registry,
                ADAPTER_A,
                b"",
                u(100),
                allocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(
            deallocate(
                &mut store,
                &mut adapters,
                ADAPTER_A,
                b"",
                u(100),
                deallocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(adapters.call_count(ADAPTER_A), 0);
        assert_eq!(store, before);

        // Allowlist both adapters; when registry is disabled (zero), unregistered ADAPTER_B passes.
        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        adapter::add_adapter(&mut store, ADAPTER_B).unwrap();
        allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_B,
            b"",
            u(100),
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(caps::allocation(&store, ID_0), u(100));
        assert_eq!(adapters.call_count(ADAPTER_B), 1);

        // Enable non-zero adapter registry: unregistered ADAPTER_B is denied on allocate
        // before calling adapter_port, while registered ADAPTER_A passes.
        adapter::set_adapter_registry(&mut store, REGISTRY_ADDR).unwrap();
        let snap = store.clone();
        assert_eq!(
            allocate(
                &mut store,
                &mut adapters,
                &registry,
                ADAPTER_B,
                b"",
                u(100),
                allocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::NotInAdapterRegistry)
        );
        assert_eq!(adapters.call_count(ADAPTER_B), 1);
        assert_eq!(store, snap);

        allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"",
            u(100),
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(caps::allocation(&store, ID_0), u(200));

        // Deallocate does NOT re-check registry, so funds can still exit ADAPTER_B.
        adapters.set_allocation_delta(ADAPTER_B, i(-50)).unwrap();
        deallocate(
            &mut store,
            &mut adapters,
            ADAPTER_B,
            b"",
            u(50),
            deallocate_selector(),
            SENTINEL,
        )
        .unwrap();
        assert_eq!(caps::allocation(&store, ID_0), u(150));
    }

    #[test]
    fn cap_breach_and_zero_allocation_roll_back_storage_atomically() {
        let mut store = MemoryStorage::new();
        let mut adapters = MockAdapterPort::new();
        let registry = MockAdapterRegistry::new();

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        caps::set_first_total_assets_if_unset(&mut store, u(1_000)).unwrap();

        // ID_0 has generous caps; ID_1 has small absolute cap; ID_2 has small relative cap.
        setup_caps_full(&mut store, ID_0, u(1_000));
        setup_caps_full(&mut store, ID_1, u(100));
        caps::increase_absolute_cap(&mut store, ID_2, u(1_000)).unwrap();
        caps::increase_relative_cap(&mut store, ID_2, U256::WAD.checked_div(u(5)).unwrap())
            .unwrap(); // 200

        // 1. ZeroAbsoluteCap on a later id (even with 0 assets / 0 delta) rolls back ID_0.
        let uncapped_id: Bytes32 = [0x99; 32];
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, uncapped_id], u(0), I256::ZERO)
            .unwrap();
        let snap0 = store.clone();
        assert_eq!(
            allocate(
                &mut store,
                &mut adapters,
                &registry,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::ZeroAbsoluteCap)
        );
        assert_eq!(store, snap0);

        // 2. AbsoluteCapExceeded on second id leaves ID_0 untouched.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1], u(0), i(150))
            .unwrap();
        assert_eq!(
            allocate(
                &mut store,
                &mut adapters,
                &registry,
                ADAPTER_A,
                b"",
                u(150),
                allocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::AbsoluteCapExceeded)
        );
        assert_eq!(store, snap0);

        // 3. RelativeCapExceeded on second id leaves ID_0 untouched.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_2], u(0), i(201))
            .unwrap();
        assert_eq!(
            allocate(
                &mut store,
                &mut adapters,
                &registry,
                ADAPTER_A,
                b"",
                u(201),
                allocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::RelativeCapExceeded)
        );
        assert_eq!(store, snap0);

        // Allocate valid amount to ID_0 only so ID_0 = 100, ID_1 = 0.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(0), i(100))
            .unwrap();
        allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"",
            u(100),
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(caps::allocation(&store, ID_0), u(100));

        // 4. Negative delta underflow on allocate rolls back storage atomically.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(0), i(-101))
            .unwrap();
        let snap1 = store.clone();
        assert_eq!(
            allocate(
                &mut store,
                &mut adapters,
                &registry,
                ADAPTER_A,
                b"",
                u(10),
                allocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store, snap1);

        // 5. Deallocate ZeroAllocation on second id (ID_1 == 0) leaves ID_0 untouched.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1], u(0), i(-25))
            .unwrap();
        assert_eq!(
            deallocate(
                &mut store,
                &mut adapters,
                ADAPTER_A,
                b"",
                u(25),
                deallocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::ZeroAllocation)
        );
        assert_eq!(store, snap1);

        // Zero-asset deallocate on zero-allocated id also fails ZeroAllocation.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_1], u(0), I256::ZERO)
            .unwrap();
        assert_eq!(
            deallocate(
                &mut store,
                &mut adapters,
                ADAPTER_A,
                b"",
                U256::ZERO,
                deallocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::ZeroAllocation)
        );
        assert_eq!(store, snap1);

        // 6. Deallocate underflow on second id leaves first id untouched.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_1], u(0), i(30))
            .unwrap();
        allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"",
            u(30),
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        let snap2 = store.clone();
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1], u(0), i(-50))
            .unwrap();
        assert_eq!(
            deallocate(
                &mut store,
                &mut adapters,
                ADAPTER_A,
                b"",
                u(50),
                deallocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store, snap2);
    }

    #[test]
    fn duplicate_and_signed_ids_accumulate_sequentially_and_atomically() {
        let mut store = MemoryStorage::new();
        let mut adapters = MockAdapterPort::new();
        let registry = MockAdapterRegistry::new();

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        setup_caps_full(&mut store, ID_0, u(100));
        setup_caps_full(&mut store, ID_1, u(500));

        // Duplicate ids [ID_0, ID_1, ID_0] with +40 => ID_0 = 80, ID_1 = 40.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1, ID_0], u(0), i(40))
            .unwrap();
        let ids = allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"dup-alloc",
            u(40),
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(ids, vec![ID_0, ID_1, ID_0]);
        assert_eq!(caps::allocation(&store, ID_0), u(80));
        assert_eq!(caps::allocation(&store, ID_1), u(40));

        // Second occurrence breaches absolute cap (80 + 15 = 95 <= 100, 95 + 15 = 110 > 100).
        let snap = store.clone();
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_0], u(0), i(15))
            .unwrap();
        assert_eq!(
            allocate(
                &mut store,
                &mut adapters,
                &registry,
                ADAPTER_A,
                b"dup-breach",
                u(15),
                allocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::AbsoluteCapExceeded)
        );
        assert_eq!(store, snap);

        // Negative signed delta on allocate reduces allocation cleanly.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(0), i(-20))
            .unwrap();
        allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"loss-on-alloc",
            u(0),
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(caps::allocation(&store, ID_0), u(60));

        // Duplicate ids on deallocate: [ID_0, ID_0] with -25 => 60 -> 35 -> 10.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_0], u(0), i(-25))
            .unwrap();
        deallocate(
            &mut store,
            &mut adapters,
            ADAPTER_A,
            b"dup-dealloc",
            u(25),
            deallocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assert_eq!(caps::allocation(&store, ID_0), u(10));

        // Duplicate ids where first step reaches 0 makes second step fail ZeroAllocation atomically.
        let snap_ten = store.clone();
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_0], u(0), i(-10))
            .unwrap();
        assert_eq!(
            deallocate(
                &mut store,
                &mut adapters,
                ADAPTER_A,
                b"dup-zero",
                u(10),
                deallocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::ZeroAllocation)
        );
        assert_eq!(store, snap_ten);

        // Duplicate ids where second step underflows fails ArithmeticOverflow atomically.
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_0], u(0), i(-6))
            .unwrap();
        assert_eq!(
            deallocate(
                &mut store,
                &mut adapters,
                ADAPTER_A,
                b"dup-underflow",
                u(6),
                deallocate_selector(),
                ALLOCATOR,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(store, snap_ten);
    }

    #[test]
    fn force_deallocate_plan_penalty_ceil_rounding_and_max_two_percent_bound() {
        let mut store = MemoryStorage::new();
        let mut adapters = MockAdapterPort::new();
        let registry = MockAdapterRegistry::new();

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        setup_caps_full(&mut store, ID_0, U256::from_u128(u128::MAX));
        setup_caps_full(&mut store, ID_1, U256::from_u128(u128::MAX));

        // Seed large allocation.
        let seed = U256::from_u128(u128::MAX);
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1], seed, I256::from_u256(seed))
            .unwrap();
        allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"",
            seed,
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();

        // 1. Zero penalty => penalty_assets = 0.
        adapters.set_allocation_delta(ADAPTER_A, i(-100)).unwrap();
        let plan_zero =
            force_deallocate_plan(&mut store, &mut adapters, ADAPTER_A, b"fd-0", u(100)).unwrap();
        assert_eq!(
            plan_zero,
            ForceDeallocatePlanV1 {
                ids: vec![ID_0, ID_1],
                penalty_assets: U256::ZERO,
            }
        );
        assert_eq!(
            adapters.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: ZERO_ADDRESS,
                assets: u(100),
                data: b"fd-0".to_vec(),
                selector: force_deallocate_selector(),
            })
        );

        // 2. Exact 2% max bound (MAX_FORCE_DEALLOCATE_PENALTY = 0.02e18):
        //    - assets = 100 => exact 2
        //    - assets = 101 => 2.02 -> ceil = 3
        //    - assets = 1   => 0.02 -> ceil = 1
        //    - assets = 0   => 0
        adapter::set_force_deallocate_penalty(
            &mut store,
            ADAPTER_A,
            adapter::MAX_FORCE_DEALLOCATE_PENALTY,
        )
        .unwrap();

        adapters.set_allocation_delta(ADAPTER_A, i(-100)).unwrap();
        let plan_exact = force_deallocate_plan_with_sender(
            &mut store,
            &mut adapters,
            ADAPTER_A,
            b"fd-exact",
            u(100),
            USER,
        )
        .unwrap();
        assert_eq!(plan_exact.penalty_assets, u(2));
        assert_eq!(
            adapters.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: USER,
                assets: u(100),
                data: b"fd-exact".to_vec(),
                selector: force_deallocate_selector(),
            })
        );

        adapters.set_allocation_delta(ADAPTER_A, i(-101)).unwrap();
        let plan_ceil =
            force_deallocate_plan(&mut store, &mut adapters, ADAPTER_A, b"fd-ceil", u(101))
                .unwrap();
        assert_eq!(plan_ceil.penalty_assets, u(3));

        adapters.set_allocation_delta(ADAPTER_A, i(-1)).unwrap();
        let plan_dust =
            force_deallocate_plan(&mut store, &mut adapters, ADAPTER_A, b"fd-dust", u(1)).unwrap();
        assert_eq!(plan_dust.penalty_assets, u(1));

        adapters
            .set_allocation_delta(ADAPTER_A, I256::ZERO)
            .unwrap();
        let plan_zero_assets = force_deallocate_plan(
            &mut store,
            &mut adapters,
            ADAPTER_A,
            b"fd-zero-assets",
            U256::ZERO,
        )
        .unwrap();
        assert_eq!(plan_zero_assets.penalty_assets, U256::ZERO);

        // 3. Large assets (u128::MAX) uses exact 512-bit intermediate mul_div_up without overflow.
        let large_assets = U256::from_u128(1_000_000_000_000_000_000_000_000_001u128);
        let expected_large_penalty = large_assets
            .mul_div_up(adapter::MAX_FORCE_DEALLOCATE_PENALTY, U256::WAD)
            .unwrap();
        adapters
            .set_allocation_delta(ADAPTER_A, I256::from_parts(true, large_assets))
            .unwrap();
        let plan_large = force_deallocate_plan(
            &mut store,
            &mut adapters,
            ADAPTER_A,
            b"fd-large",
            large_assets,
        )
        .unwrap();
        assert_eq!(plan_large.penalty_assets, expected_large_penalty);

        // 4. Setting > 2% via adapter setter is rejected, and even direct storage corruption > 2%
        //    is caught atomically before calling adapter_port or modifying allocations.
        let over_max = adapter::MAX_FORCE_DEALLOCATE_PENALTY
            .checked_add(U256::ONE)
            .unwrap();
        assert_eq!(
            adapter::set_force_deallocate_penalty(&mut store, ADAPTER_A, over_max),
            Err(VaultError::PenaltyTooHigh)
        );
        let corrupt_key = map_key(adapter::MODULE, "force_deallocate_penalty", &ADAPTER_A);
        put_bytes32(&mut store, &corrupt_key, over_max.to_be_bytes()).unwrap();
        let calls_before = adapters.call_count(ADAPTER_A);
        let snap_corrupt = store.clone();
        assert_eq!(
            force_deallocate_plan(&mut store, &mut adapters, ADAPTER_A, b"fd-bad", u(100)),
            Err(VaultError::PenaltyTooHigh)
        );
        assert_eq!(adapters.call_count(ADAPTER_A), calls_before);
        assert_eq!(store, snap_corrupt);

        // 5. Non-adapter fails NotAdapter before calling adapter_port.
        assert_eq!(
            force_deallocate_plan(&mut store, &mut adapters, ADAPTER_B, b"", u(10)),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(adapters.call_count(ADAPTER_B), 0);
    }

    #[test]
    fn ensure_liquidity_noop_when_idle_sufficient_and_exact_shortfall_pull() {
        let mut store = MemoryStorage::new();
        let mut assets = MemoryAssetPort::new(6);
        let mut adapters = MockAdapterPort::new();
        let mut registry = MockAdapterRegistry::new();

        assets.mint(VAULT, u(300)).unwrap();
        assets.mint(ADAPTER_A, u(700)).unwrap();
        assets.set_allowance(ADAPTER_A, VAULT, U256::MAX);

        // Idle sufficient (required <= idle, including exact equality and 0):
        // succeeds even with NO liquidity adapter configured.
        ensure_liquidity(
            &mut store,
            &mut assets,
            &mut adapters,
            &registry,
            VAULT,
            U256::ZERO,
        )
        .unwrap();
        ensure_liquidity(
            &mut store,
            &mut assets,
            &mut adapters,
            &registry,
            VAULT,
            u(250),
        )
        .unwrap();
        ensure_liquidity(
            &mut store,
            &mut assets,
            &mut adapters,
            &registry,
            VAULT,
            u(300),
        )
        .unwrap();
        assert_eq!(assets.raw_balance(VAULT), u(300));
        assert_eq!(assets.raw_balance(ADAPTER_A), u(700));
        assert_eq!(adapters.call_count(ADAPTER_A), 0);

        // Configure allowlisted, registered liquidity adapter with allocation = 700.
        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        adapter::set_adapter_registry(&mut store, REGISTRY_ADDR).unwrap();
        registry.register(ADAPTER_A);
        adapter::set_liquidity_adapter_and_data(&mut store, ADAPTER_A, b"liq-market-1").unwrap();

        setup_caps_full(&mut store, ID_0, u(1_000));
        setup_caps_full(&mut store, ID_1, u(1_000));
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1], u(700), i(700))
            .unwrap();
        allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"seed",
            u(700),
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();

        // Required = 550, idle = 300 => exact shortfall = 250.
        adapters.set_allocation_delta(ADAPTER_A, i(-250)).unwrap();
        ensure_liquidity(
            &mut store,
            &mut assets,
            &mut adapters,
            &registry,
            VAULT,
            u(550),
        )
        .unwrap();

        assert_eq!(assets.raw_balance(VAULT), u(550));
        assert_eq!(assets.raw_balance(ADAPTER_A), u(450));
        assert_eq!(caps::allocation(&store, ID_0), u(450));
        assert_eq!(caps::allocation(&store, ID_1), u(450));
        assert_eq!(
            adapters.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: VAULT,
                assets: u(250),
                data: b"liq-market-1".to_vec(),
                selector: withdraw_selector(),
            })
        );

        // Custom context (redeem selector + external caller) via ensure_liquidity_with_context:
        // Required = 700, idle = 550 => shortfall = 150.
        adapters.set_allocation_delta(ADAPTER_A, i(-150)).unwrap();
        let pulled_ids = ensure_liquidity_with_context(
            &mut store,
            &mut assets,
            &mut adapters,
            &registry,
            VAULT,
            u(700),
            redeem_selector(),
            USER,
        )
        .unwrap();
        assert_eq!(pulled_ids, vec![ID_0, ID_1]);
        assert_eq!(assets.raw_balance(VAULT), u(700));
        assert_eq!(assets.raw_balance(ADAPTER_A), u(300));
        assert_eq!(caps::allocation(&store, ID_0), u(300));
        assert_eq!(caps::allocation(&store, ID_1), u(300));
        assert_eq!(
            adapters.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: USER,
                assets: u(150),
                data: b"liq-market-1".to_vec(),
                selector: redeem_selector(),
            })
        );
    }

    #[test]
    fn ensure_liquidity_missing_adapter_and_error_atomicity() {
        let mut store = MemoryStorage::new();
        let mut assets = MemoryAssetPort::new(18);
        let mut adapters = MockAdapterPort::new();
        let mut registry = MockAdapterRegistry::new();

        assets.mint(VAULT, u(100)).unwrap();
        assets.mint(ADAPTER_A, u(500)).unwrap();

        // 1. Unset liquidity adapter with shortfall > 0 -> InsufficientBalance, no mutations.
        let store_snap = store.clone();
        let assets_snap = assets.clone();
        assert_eq!(
            ensure_liquidity(
                &mut store,
                &mut assets,
                &mut adapters,
                &registry,
                VAULT,
                u(150),
            ),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(store, store_snap);
        assert_eq!(assets, assets_snap);

        // 2. Configured liquidity adapter that is NOT allowlisted -> NotAdapter, no adapter call.
        adapter::set_liquidity_adapter_and_data(&mut store, ADAPTER_A, b"liq").unwrap();
        let store_snap2 = store.clone();
        assert_eq!(
            ensure_liquidity(
                &mut store,
                &mut assets,
                &mut adapters,
                &registry,
                VAULT,
                u(150),
            ),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(adapters.call_count(ADAPTER_A), 0);
        assert_eq!(store, store_snap2);
        assert_eq!(assets, assets_snap);

        // 3. Allowlisted liquidity adapter denied by non-zero registry -> NotInAdapterRegistry.
        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        adapter::set_adapter_registry(&mut store, REGISTRY_ADDR).unwrap();
        let store_snap3 = store.clone();
        assert_eq!(
            ensure_liquidity(
                &mut store,
                &mut assets,
                &mut adapters,
                &registry,
                VAULT,
                u(150),
            ),
            Err(VaultError::NotInAdapterRegistry)
        );
        assert_eq!(adapters.call_count(ADAPTER_A), 0);
        assert_eq!(store, store_snap3);
        assert_eq!(assets, assets_snap);

        // 4. Register adapter, but adapter_port unconfigured -> AdapterFailure, no mutations.
        registry.register(ADAPTER_A);
        assert_eq!(
            ensure_liquidity(
                &mut store,
                &mut assets,
                &mut adapters,
                &registry,
                VAULT,
                u(150),
            ),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(store, store_snap3);
        assert_eq!(assets, assets_snap);

        // 5. Adapter returns ZeroAllocation id (ID_1 == 0) -> rolls back before transfer_from
        //    and before any storage writes.
        setup_caps_full(&mut store, ID_0, u(1_000));
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(500), i(500))
            .unwrap();
        allocate(
            &mut store,
            &mut adapters,
            &registry,
            ADAPTER_A,
            b"",
            u(500),
            allocate_selector(),
            ALLOCATOR,
        )
        .unwrap();
        assets.set_allowance(ADAPTER_A, VAULT, U256::MAX);
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1], u(500), i(-50))
            .unwrap();
        let store_snap4 = store.clone();
        let assets_snap4 = assets.clone();
        assert_eq!(
            ensure_liquidity(
                &mut store,
                &mut assets,
                &mut adapters,
                &registry,
                VAULT,
                u(150),
            ),
            Err(VaultError::ZeroAllocation)
        );
        assert_eq!(store, store_snap4);
        assert_eq!(assets, assets_snap4);

        // 6. Allocation staging succeeds, but transfer_from fails (InsufficientAllowance):
        //    storage MUST remain unchanged (no partial allocation decrement).
        assets.set_allowance(ADAPTER_A, VAULT, u(49));
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(500), i(-50))
            .unwrap();
        let store_snap5 = store.clone();
        let assets_snap5 = assets.clone();
        assert_eq!(
            ensure_liquidity(
                &mut store,
                &mut assets,
                &mut adapters,
                &registry,
                VAULT,
                u(150),
            ),
            Err(VaultError::InsufficientAllowance)
        );
        assert_eq!(store, store_snap5);
        assert_eq!(assets, assets_snap5);
        assert_eq!(caps::allocation(&store, ID_0), u(500));

        // 7. Allowance sufficient, but adapter holds insufficient tokens (InsufficientBalance):
        //    storage and balances MUST remain unchanged.
        assets.set_allowance(ADAPTER_A, VAULT, U256::MAX);
        let store_snap6 = store.clone();
        let assets_snap6 = assets.clone();
        assert_eq!(
            ensure_liquidity(
                &mut store,
                &mut assets,
                &mut adapters,
                &registry,
                VAULT,
                u(601), // shortfall = 501 > adapter balance 500
            ),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(store, store_snap6);
        assert_eq!(assets, assets_snap6);
        assert_eq!(caps::allocation(&store, ID_0), u(500));
    }

    #[test]
    fn trait_object_dispatch_and_corrupt_allocation_storage_fail_closed() {
        let mut store = MemoryStorage::new();
        let mut assets = MemoryAssetPort::new(6);
        let mut adapters = MockAdapterPort::new();
        let mut registry = MockAdapterRegistry::new();

        adapter::add_adapter(&mut store, ADAPTER_A).unwrap();
        adapter::set_liquidity_adapter_and_data(&mut store, ADAPTER_A, b"dyn").unwrap();
        registry.register(ADAPTER_A);
        setup_caps_full(&mut store, ID_0, u(1_000));
        adapters
            .configure_adapter(ADAPTER_A, vec![ID_0], u(200), i(200))
            .unwrap();
        assets.mint(ADAPTER_A, u(200)).unwrap();
        assets.set_allowance(ADAPTER_A, VAULT, U256::MAX);

        {
            let dyn_store: &mut dyn VaultStorage = &mut store;
            let dyn_assets: &mut dyn AssetPort = &mut assets;
            let dyn_adapters: &mut dyn AdapterPort = &mut adapters;
            let dyn_registry: &dyn AdapterRegistryPort = &registry;

            let ids = allocate(
                dyn_store,
                dyn_adapters,
                dyn_registry,
                ADAPTER_A,
                b"dyn",
                u(200),
                allocate_selector(),
                ALLOCATOR,
            )
            .unwrap();
            assert_eq!(ids, vec![ID_0]);

            // Corrupt allocation bytes surface StorageFailure on deallocate without mutating.
            dyn_store.put(&caps_allocation_key(ID_0), &[0xFF; 31]);
            assert_eq!(
                deallocate(
                    dyn_store,
                    dyn_adapters,
                    ADAPTER_A,
                    b"dyn",
                    u(50),
                    deallocate_selector(),
                    ALLOCATOR,
                ),
                Err(VaultError::StorageFailure)
            );
            assert_eq!(
                ensure_liquidity(
                    dyn_store,
                    dyn_assets,
                    dyn_adapters,
                    dyn_registry,
                    VAULT,
                    u(50),
                ),
                Err(VaultError::StorageFailure)
            );
        }
        assert_eq!(assets.raw_balance(VAULT), U256::ZERO);
    }
}
