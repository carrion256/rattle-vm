//! Morpho Vault V2 canonical EVM ABI router and kernel composition layer.
//!
//! Dispatches canonical EVM calldata (`selector || abi_encoded_args`) across
//! the landed `rattle-morpho-v2` kernels (`authority`, `timelock`, `gates`,
//! `adapter`, `share_token`, `caps`, `fees`, `allocation`, `permit`,
//! `erc4626`) and returns canonical ABI-encoded outputs plus deterministic
//! `EventsLib` log records ([`RouterResultV1`]).
//!
//! # Trust boundary and determinism
//!
//! This module is pure `no_std + alloc`, `#![forbid(unsafe_code)]`, and
//! panic/unwrap/expect-free outside tests. Every external interaction crosses
//! the synchronous port traits ([`VaultStorage`], [`AssetPort`],
//! [`AdapterPort`], [`AdapterRegistryPort`], [`GatePredicatePort`],
//! [`PrecompilePort`]); no NEAR calls, receipts, or promises are issued.
//!
//! # Atomicity and rollback semantics
//!
//! Every top-level call ([`dispatch`], [`dispatch_with_events`],
//! [`dispatch_tx`]) executes against an isolated deterministic
//! [`VaultStorage`] write overlay (`StagedStorage`) and commits writes to
//! `storage` only if the entire call — including every element of a
//! `multicall(bytes[])` batch — succeeds. On any error, `storage` remains
//! byte-for-byte unchanged and all buffered events are discarded.
//!
//! **Cross-port rollback caveat:** `StagedStorage` rolls back [`VaultStorage`]
//! mutations atomically. If an earlier sub-call in `multicall` already mutated
//! external ports ([`AssetPort`] or [`AdapterPort`]) before a later sub-call
//! failed, reverting those external port side effects requires host-level
//! transaction staging (such as `HostChangeSetV1`).
//!
//! # Transient `firstTotalAssets` lifecycle
//!
//! Matching [`crate::erc4626`], [`dispatch`] and [`dispatch_with_events`]
//! preserve `caps::first_total_assets` in storage so callers can observe
//! `firstTotalAssets()` and keep the latch across sub-calls within a single
//! transaction. Hosts resetting EVM EIP-1153 transient state between
//! independent transactions should invoke
//! [`erc4626::clear_first_total_assets`] after each transaction or call
//! [`dispatch_tx`].
//!
//! # Wrapper differences from individual kernels (`VaultV2.sol` alignment)
//!
//! - **`setIsAllocator(address,bool)`:** `authority::set_is_allocator` enforces
//!   `caller == curator` directly because the `authority` kernel does not own
//!   timelocks. In `VaultV2.sol`, `setIsAllocator` is a `timelocked()` method:
//!   only `curator` may `submit`, and **any** caller may execute once the
//!   timelock expires. This router enforces `timelock::consume_for_execution`
//!   first, then delegates to `authority::set_is_allocator` using the current
//!   curator (falling back to the exact `authority` storage slot only if the
//!   curator was renounced to `[0u8; 20]` between `submit` and execution).
//! - **`addAdapter(address)` / `removeAdapter(address)`:** `adapter.rs` rejects
//!   duplicate adds (`InvalidInput`) and missing removes (`NotAdapter`). To
//!   match `VaultV2.sol` ("No-ops are allowed"), this router checks
//!   `adapter::is_adapter` after `timelocked()` (and after the registry check
//!   in `addAdapter`) and delegates actual list mutations to
//!   `adapter::add_adapter` / `adapter::remove_adapter`.
//! - **`setName(string)` / `setSymbol(string)`:** Reuses
//!   `share_token::set_name` / `share_token::set_symbol`, which enforce
//!   non-empty UTF-8 strings up to `MAX_ACTION_BYTES` (stricter than
//!   `VaultV2.sol`, which permits empty strings).
//! - **`allocate` / liquidity-shortfall pulls:** Delegated to
//!   `allocation::allocate` and `erc4626` (`ensure_liquidity_with_context`),
//!   which enforce optional non-zero `adapterRegistry` membership on allocation
//!   and liquidity pulls in addition to `addAdapter` / `setAdapterRegistry`.
//!
//! # Event emission
//!
//! [`dispatch_with_events`] and [`dispatch_tx`] emit deterministic
//! [`RouterEventV1`] records carrying canonical `EventsLib.sol` signature
//! hashes (`topic0`), indexed topics, and canonical ABI-encoded data for all
//! mutating vault entrypoints (`Deposit`, `Withdraw`, `ForceDeallocate`,
//! `Transfer`, `Approval`, `AllowanceUpdatedByTransferFrom`, `Permit`,
//! `Allocate`, `Deallocate`, `AccrueInterest`, `Submit`, `Accept`, `Revoke`,
//! and all role/gate/adapter/cap/fee/timelock/rate/penalty setters). Internal
//! `Transfer(0, ...)` / `AccrueInterest` sub-events inside `erc4626` core
//! calls (`deposit`, `mint`, `withdraw`, `redeem`, `forceDeallocate`) are not
//! synthesized separately because `erc4626` performs those transitions
//! internally.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::abi::{self, AbiArg, AbiReader};
use crate::adapter;
use crate::allocation;
use crate::authority;
use crate::caps;
use crate::crypto::{self, PrecompilePort};
use crate::erc4626::{
    self, DepositRequestV1, ForceDeallocateRequestV1, MintRequestV1, RedeemRequestV1,
    VaultContextV1, WithdrawRequestV1,
};
use crate::fees;
use crate::gates::{self, GatePredicatePort};
use crate::permit;
use crate::ports::{AdapterPort, AdapterRegistryPort, AssetPort};
use crate::share_token;
use crate::storage_codec::{map_key, put_bool, VaultStorage};
use crate::timelock;
use crate::types::{ensure, Address, Bytes, Bytes32, VaultError, VaultResult, MAX_ABI_BYTES};
use crate::u256::{I256, U256};

const ZERO_ADDRESS: Address = [0u8; 20];
const WORD_SIZE: usize = 32;

/// Maximum recursion depth permitted for nested `multicall(bytes[])` calls.
pub const MAX_MULTICALL_DEPTH: usize = 8;

/// Execution context for a routed Morpho Vault V2 call.
///
/// Mirrors the EVM call environment needed across all kernels:
/// - `vault`: `address(this)` (EIP-712 `verifyingContract`, asset custody
///   holder, and `canReceiveAssets` self-exemption).
/// - `caller`: `msg.sender` (role checks, share transfers, ERC-4626 caller,
///   and adapter callback forwarding).
/// - `chain_id`: `block.chainid` (EIP-712 `DOMAIN_SEPARATOR`).
/// - `now`: `block.timestamp` as `u64` (matching `VaultV2.lastUpdate` /
///   `fees` / `erc4626`; widened via [`Self::block_timestamp`] for `U256`
///   timelock and permit deadline checks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterContextV1 {
    /// Vault contract address (`address(this)`).
    pub vault: Address,
    /// External caller address (`msg.sender`).
    pub caller: Address,
    /// EVM chain identifier (`block.chainid`).
    pub chain_id: U256,
    /// Current block timestamp in seconds (`block.timestamp`, `uint64`).
    pub now: u64,
}

impl RouterContextV1 {
    /// Constructs a new router call context.
    pub const fn new(vault: Address, caller: Address, chain_id: U256, now: u64) -> Self {
        Self {
            vault,
            caller,
            chain_id,
            now,
        }
    }

    /// Returns `self.now` widened to [`U256`] (`block.timestamp`) for timelock
    /// and EIP-2612 permit deadline comparisons.
    pub const fn block_timestamp(&self) -> U256 {
        U256::from_u64(self.now)
    }

    const fn vault_ctx(&self) -> VaultContextV1 {
        VaultContextV1::new(self.vault, self.now)
    }
}

/// Deterministic EVM-compatible event log emitted by [`dispatch_with_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterEventV1 {
    /// Canonical `keccak256(event_signature)` topic0 hash (`EventsLib.sol`).
    pub topic0: Bytes32,
    /// Indexed event topics (excluding `topic0`), each encoded as a 32-byte word.
    pub topics: Vec<Bytes32>,
    /// Canonical ABI-encoded non-indexed event arguments.
    pub data: Bytes,
}

/// Return value of [`dispatch_with_events`] and [`dispatch_tx`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterResultV1 {
    /// Canonical ABI-encoded return payload (empty for `void` entrypoints).
    pub output: Bytes,
    /// Deterministic ordered log of canonical `EventsLib` events emitted during
    /// execution (empty on views and discarded on error/rollback).
    pub events: Vec<RouterEventV1>,
}

/// Encodes a 4-byte EVM `bytes4` selector into its canonical 32-byte ABI word
/// (left-aligned, right-padded with 28 zero bytes).
pub const fn bytes4_to_word(sel: [u8; 4]) -> Bytes32 {
    let mut word = [0u8; 32];
    word[0] = sel[0];
    word[1] = sel[1];
    word[2] = sel[2];
    word[3] = sel[3];
    word
}

/// Computes the canonical EVM event `topic0` (`keccak256(signature)`).
pub fn event_topic0(signature: &str) -> Bytes32 {
    crypto::keccak256(signature.as_bytes())
}

/// Dispatches canonical EVM calldata against a Morpho Vault V2 instance and
/// returns the canonical ABI-encoded return bytes.
///
/// Storage mutations are staged atomically and committed only on `Ok`. To
/// inspect emitted `EventsLib` events, call [`dispatch_with_events`].
#[allow(clippy::too_many_arguments)]
pub fn dispatch<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
    C: PrecompilePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    precompiles: &mut C,
    context: &RouterContextV1,
    calldata: &[u8],
) -> VaultResult<Bytes> {
    dispatch_with_events(
        storage,
        asset,
        adapters,
        registry,
        gates,
        precompiles,
        context,
        calldata,
    )
    .map(|res| res.output)
}

/// Dispatches canonical EVM calldata against a Morpho Vault V2 instance,
/// returning both the canonical ABI-encoded output and emitted
/// [`RouterEventV1`] records.
///
/// Storage mutations are staged in a deterministic overlay (`StagedStorage`)
/// and committed to `storage` only if the call (including every element of a
/// `multicall` batch) succeeds.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_with_events<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
    C: PrecompilePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    precompiles: &mut C,
    context: &RouterContextV1,
    calldata: &[u8],
) -> VaultResult<RouterResultV1> {
    let mut events = Vec::new();
    let (output, writes) = {
        let mut staged = StagedStorage::new(&*storage);
        let output = dispatch_inner(
            &mut staged,
            asset,
            adapters,
            registry,
            gates,
            precompiles,
            context,
            calldata,
            &mut events,
            0,
        )?;
        (output, staged.into_writes())
    };
    commit_writes(storage, writes);
    Ok(RouterResultV1 { output, events })
}

/// Transaction-boundary wrapper over [`dispatch_with_events`] that clears
/// `caps::first_total_assets` (`erc4626::clear_first_total_assets`) after the
/// top-level call completes, mirroring EVM EIP-1153 transient storage reset
/// between independent transactions.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_tx<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
    C: PrecompilePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    precompiles: &mut C,
    context: &RouterContextV1,
    calldata: &[u8],
) -> VaultResult<RouterResultV1> {
    let res = dispatch_with_events(
        storage,
        asset,
        adapters,
        registry,
        gates,
        precompiles,
        context,
        calldata,
    );
    erc4626::clear_first_total_assets(storage);
    res
}

/// Deterministic write-overlay over a read-only [`VaultStorage`] snapshot so
/// single calls and `multicall` batches commit atomically or roll back cleanly.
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

fn read_bytes4(reader: &mut AbiReader<'_>) -> VaultResult<[u8; 4]> {
    let word = reader.read_raw_word()?;
    ensure(
        word[4..WORD_SIZE].iter().all(|&b| b == 0),
        VaultError::InvalidInput,
    )?;
    Ok([word[0], word[1], word[2], word[3]])
}

fn read_u8(reader: &mut AbiReader<'_>) -> VaultResult<u8> {
    let word = reader.read_raw_word()?;
    ensure(
        word[..WORD_SIZE - 1].iter().all(|&b| b == 0),
        VaultError::InvalidInput,
    )?;
    Ok(word[WORD_SIZE - 1])
}

fn address_topic(addr: Address) -> Bytes32 {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(&addr);
    word
}

fn leading_selector_or_zero(data: &[u8]) -> [u8; 4] {
    let mut sel = [0u8; 4];
    let n = data.len().min(4);
    if let (Some(dst), Some(src)) = (sel.get_mut(..n), data.get(..n)) {
        dst.copy_from_slice(src);
    }
    sel
}

fn i256_to_be_word(value: I256) -> VaultResult<Bytes32> {
    if !value.is_negative() {
        Ok(value.magnitude().to_be_bytes())
    } else {
        // Two's complement: 2^256 - |value| = (U256::MAX - |value|) + 1.
        let inv = U256::MAX.checked_sub(value.magnitude())?;
        let twos = inv.checked_add(U256::ONE)?;
        Ok(twos.to_be_bytes())
    }
}

fn usize_to_word(value: usize) -> VaultResult<Bytes32> {
    let as_u64 = u64::try_from(value).map_err(|_| VaultError::InvalidInput)?;
    Ok(U256::from_u64(as_u64).to_be_bytes())
}

fn encode_allocate_like_event_data(
    assets: U256,
    ids: &[Bytes32],
    change: I256,
) -> VaultResult<Bytes> {
    // Non-indexed ABI tuple: (uint256 assets, bytes32[] ids, int256 change)
    let tail_words = 1usize
        .checked_add(ids.len())
        .ok_or(VaultError::InvalidInput)?;
    let total_len = 3usize
        .checked_add(tail_words)
        .and_then(|w| w.checked_mul(WORD_SIZE))
        .ok_or(VaultError::InvalidInput)?;
    ensure(total_len <= MAX_ABI_BYTES, VaultError::InvalidInput)?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&assets.to_be_bytes());
    out.extend_from_slice(&usize_to_word(3 * WORD_SIZE)?);
    out.extend_from_slice(&i256_to_be_word(change)?);
    out.extend_from_slice(&usize_to_word(ids.len())?);
    for id in ids {
        out.extend_from_slice(id);
    }
    Ok(out)
}

fn encode_force_deallocate_event_data(
    adapter_addr: Address,
    assets: U256,
    ids: &[Bytes32],
    penalty_assets: U256,
) -> VaultResult<Bytes> {
    // Non-indexed ABI tuple: (address adapter, uint256 assets, bytes32[] ids, uint256 penaltyAssets)
    let tail_words = 1usize
        .checked_add(ids.len())
        .ok_or(VaultError::InvalidInput)?;
    let total_len = 4usize
        .checked_add(tail_words)
        .and_then(|w| w.checked_mul(WORD_SIZE))
        .ok_or(VaultError::InvalidInput)?;
    ensure(total_len <= MAX_ABI_BYTES, VaultError::InvalidInput)?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&address_topic(adapter_addr));
    out.extend_from_slice(&assets.to_be_bytes());
    out.extend_from_slice(&usize_to_word(4 * WORD_SIZE)?);
    out.extend_from_slice(&penalty_assets.to_be_bytes());
    out.extend_from_slice(&usize_to_word(ids.len())?);
    for id in ids {
        out.extend_from_slice(id);
    }
    Ok(out)
}

fn push_event(events: &mut Vec<RouterEventV1>, signature: &str, topics: Vec<Bytes32>, data: Bytes) {
    events.push(RouterEventV1 {
        topic0: event_topic0(signature),
        topics,
        data,
    });
}

fn emit_accrue_event(
    events: &mut Vec<RouterEventV1>,
    prev_total_assets: U256,
    view: fees::AccrualViewV1,
) -> VaultResult<()> {
    let data = abi::encode_arguments(&[
        AbiArg::Uint(prev_total_assets),
        AbiArg::Uint(view.new_total_assets),
        AbiArg::Uint(view.performance_fee_shares),
        AbiArg::Uint(view.management_fee_shares),
    ])?;
    push_event(
        events,
        "AccrueInterest(uint256,uint256,uint256,uint256)",
        Vec::new(),
        data,
    );
    Ok(())
}

fn require_curator_only<S: VaultStorage + ?Sized>(s: &S, caller: Address) -> VaultResult<()> {
    ensure(
        caller != ZERO_ADDRESS && caller == authority::curator(s),
        VaultError::Unauthorized,
    )
}

fn require_curator_or_sentinel<S: VaultStorage + ?Sized>(
    s: &S,
    caller: Address,
) -> VaultResult<()> {
    ensure(
        caller != ZERO_ADDRESS
            && (caller == authority::curator(s) || authority::is_sentinel(s, caller)),
        VaultError::Unauthorized,
    )
}

fn require_allocator_only<S: VaultStorage + ?Sized>(s: &S, caller: Address) -> VaultResult<()> {
    ensure(
        caller != ZERO_ADDRESS && authority::is_allocator(s, caller),
        VaultError::Unauthorized,
    )
}

fn require_allocator_or_sentinel<S: VaultStorage + ?Sized>(
    s: &S,
    caller: Address,
) -> VaultResult<()> {
    ensure(
        caller != ZERO_ADDRESS
            && (authority::is_allocator(s, caller) || authority::is_sentinel(s, caller)),
        VaultError::Unauthorized,
    )
}

fn consume_timelocked<S: VaultStorage + ?Sized>(
    storage: &mut S,
    calldata: &[u8],
    context: &RouterContextV1,
    events: &mut Vec<RouterEventV1>,
) -> VaultResult<()> {
    timelock::consume_for_execution(storage, calldata, context.block_timestamp())?;
    let sel = leading_selector_or_zero(calldata);
    let data = abi::encode_arguments(&[AbiArg::Bytes(calldata.to_vec())])?;
    push_event(
        events,
        "Accept(bytes4,bytes)",
        vec![bytes4_to_word(sel)],
        data,
    );
    Ok(())
}

/// Infers the signed per-occurrence `change` applied by `allocation::allocate`
/// or `allocation::deallocate` from the before/after storage delta of `ids[0]`.
fn infer_allocation_change<S1: VaultStorage + ?Sized, S2: VaultStorage + ?Sized>(
    before: &S1,
    after: &S2,
    ids: &[Bytes32],
) -> VaultResult<I256> {
    let Some(&first_id) = ids.first() else {
        return Ok(I256::ZERO);
    };
    let prev = caps::allocation(before, first_id);
    let next = caps::allocation(after, first_id);
    let total_delta = U256::signed_difference(next, prev);
    let occurrences = ids.iter().filter(|&&id| id == first_id).count();
    if occurrences <= 1 {
        return Ok(total_delta);
    }
    let count_u64 = u64::try_from(occurrences).map_err(|_| VaultError::CastOverflow)?;
    let per_occurrence = total_delta
        .magnitude()
        .checked_div(U256::from_u64(count_u64))?;
    Ok(I256::from_parts(total_delta.is_negative(), per_occurrence))
}

#[allow(clippy::too_many_arguments)]
fn dispatch_inner<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
    C: PrecompilePort + ?Sized,
>(
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    precompiles: &mut C,
    context: &RouterContextV1,
    calldata: &[u8],
    events: &mut Vec<RouterEventV1>,
    depth: usize,
) -> VaultResult<Bytes> {
    let (sel, mut reader) = AbiReader::selector(calldata)?;

    if let Some(res) = try_dispatch_erc4626(
        sel,
        &mut reader,
        storage,
        asset,
        adapters,
        registry,
        gates,
        context,
        events,
    ) {
        return res;
    }

    if let Some(res) = try_dispatch_erc20_2612(
        sel,
        &mut reader,
        storage,
        gates,
        precompiles,
        context,
        events,
    ) {
        return res;
    }

    if let Some(res) =
        try_dispatch_views(sel, &mut reader, storage, asset, adapters, gates, context)
    {
        return res;
    }

    if let Some(res) = try_dispatch_admin_and_allocation(
        sel,
        &mut reader,
        calldata,
        storage,
        asset,
        adapters,
        registry,
        gates,
        precompiles,
        context,
        events,
    ) {
        return res;
    }

    if sel == abi::selector("multicall(bytes[])") {
        ensure(depth < MAX_MULTICALL_DEPTH, VaultError::InvalidInput)?;
        let calls = reader.read_bytes_array()?;
        let next_depth = depth.checked_add(1).ok_or(VaultError::InvalidInput)?;
        for sub_call in &calls {
            let _ = dispatch_inner(
                storage,
                asset,
                adapters,
                registry,
                gates,
                precompiles,
                context,
                sub_call,
                events,
                next_depth,
            )?;
        }
        return Ok(Vec::new());
    }

    Err(VaultError::InvalidInput)
}

#[allow(clippy::too_many_arguments)]
fn try_dispatch_erc4626<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    sel: [u8; 4],
    reader: &mut AbiReader<'_>,
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    context: &RouterContextV1,
    events: &mut Vec<RouterEventV1>,
) -> Option<VaultResult<Bytes>> {
    if sel == abi::selector("asset()") {
        return Some(abi::encode_arguments(&[AbiArg::Address(erc4626::asset(
            storage,
        ))]));
    }
    if sel == abi::selector("totalAssets()") {
        return Some(
            erc4626::total_assets(storage, asset, adapters, gates, context.vault, context.now)
                .and_then(|v| abi::encode_arguments(&[AbiArg::Uint(v)])),
        );
    }
    if sel == abi::selector("convertToShares(uint256)") {
        return Some((|| {
            let assets = reader.read_u256()?;
            let shares = erc4626::convert_to_shares(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
                assets,
            )?;
            abi::encode_arguments(&[AbiArg::Uint(shares)])
        })());
    }
    if sel == abi::selector("convertToAssets(uint256)") {
        return Some((|| {
            let shares = reader.read_u256()?;
            let assets = erc4626::convert_to_assets(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
                shares,
            )?;
            abi::encode_arguments(&[AbiArg::Uint(assets)])
        })());
    }
    if sel == abi::selector("maxDeposit(address)") {
        return Some((|| {
            let on_behalf = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Uint(erc4626::max_deposit(on_behalf))])
        })());
    }
    if sel == abi::selector("maxMint(address)") {
        return Some((|| {
            let on_behalf = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Uint(erc4626::max_mint(on_behalf))])
        })());
    }
    if sel == abi::selector("maxWithdraw(address)") {
        return Some((|| {
            let owner = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Uint(erc4626::max_withdraw(owner))])
        })());
    }
    if sel == abi::selector("maxRedeem(address)") {
        return Some((|| {
            let owner = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Uint(erc4626::max_redeem(owner))])
        })());
    }
    if sel == abi::selector("previewDeposit(uint256)") {
        return Some((|| {
            let assets = reader.read_u256()?;
            let shares = erc4626::preview_deposit(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
                assets,
            )?;
            abi::encode_arguments(&[AbiArg::Uint(shares)])
        })());
    }
    if sel == abi::selector("previewMint(uint256)") {
        return Some((|| {
            let shares = reader.read_u256()?;
            let assets = erc4626::preview_mint(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
                shares,
            )?;
            abi::encode_arguments(&[AbiArg::Uint(assets)])
        })());
    }
    if sel == abi::selector("previewWithdraw(uint256)") {
        return Some((|| {
            let assets = reader.read_u256()?;
            let shares = erc4626::preview_withdraw(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
                assets,
            )?;
            abi::encode_arguments(&[AbiArg::Uint(shares)])
        })());
    }
    if sel == abi::selector("previewRedeem(uint256)") {
        return Some((|| {
            let shares = reader.read_u256()?;
            let assets = erc4626::preview_redeem(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
                shares,
            )?;
            abi::encode_arguments(&[AbiArg::Uint(assets)])
        })());
    }
    if sel == erc4626::deposit_selector() {
        return Some((|| {
            let assets = reader.read_u256()?;
            let on_behalf = reader.read_address()?;
            let shares = erc4626::deposit(
                storage,
                asset,
                adapters,
                registry,
                gates,
                &context.vault_ctx(),
                &DepositRequestV1 {
                    caller: context.caller,
                    on_behalf,
                    assets,
                },
            )?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(assets), AbiArg::Uint(shares)])?;
            push_event(
                events,
                "Deposit(address,address,uint256,uint256)",
                vec![address_topic(context.caller), address_topic(on_behalf)],
                ev_data,
            );
            abi::encode_arguments(&[AbiArg::Uint(shares)])
        })());
    }
    if sel == erc4626::mint_selector() {
        return Some((|| {
            let shares = reader.read_u256()?;
            let on_behalf = reader.read_address()?;
            let assets = erc4626::mint(
                storage,
                asset,
                adapters,
                registry,
                gates,
                &context.vault_ctx(),
                &MintRequestV1 {
                    caller: context.caller,
                    on_behalf,
                    shares,
                },
            )?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(assets), AbiArg::Uint(shares)])?;
            push_event(
                events,
                "Deposit(address,address,uint256,uint256)",
                vec![address_topic(context.caller), address_topic(on_behalf)],
                ev_data,
            );
            abi::encode_arguments(&[AbiArg::Uint(assets)])
        })());
    }
    if sel == erc4626::withdraw_selector() {
        return Some((|| {
            let assets = reader.read_u256()?;
            let receiver = reader.read_address()?;
            let on_behalf = reader.read_address()?;
            let shares = erc4626::withdraw(
                storage,
                asset,
                adapters,
                registry,
                gates,
                &context.vault_ctx(),
                &WithdrawRequestV1 {
                    caller: context.caller,
                    receiver,
                    owner: on_behalf,
                    assets,
                },
            )?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(assets), AbiArg::Uint(shares)])?;
            push_event(
                events,
                "Withdraw(address,address,address,uint256,uint256)",
                vec![
                    address_topic(context.caller),
                    address_topic(receiver),
                    address_topic(on_behalf),
                ],
                ev_data,
            );
            abi::encode_arguments(&[AbiArg::Uint(shares)])
        })());
    }
    if sel == erc4626::redeem_selector() {
        return Some((|| {
            let shares = reader.read_u256()?;
            let receiver = reader.read_address()?;
            let on_behalf = reader.read_address()?;
            let assets = erc4626::redeem(
                storage,
                asset,
                adapters,
                registry,
                gates,
                &context.vault_ctx(),
                &RedeemRequestV1 {
                    caller: context.caller,
                    receiver,
                    owner: on_behalf,
                    shares,
                },
            )?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(assets), AbiArg::Uint(shares)])?;
            push_event(
                events,
                "Withdraw(address,address,address,uint256,uint256)",
                vec![
                    address_topic(context.caller),
                    address_topic(receiver),
                    address_topic(on_behalf),
                ],
                ev_data,
            );
            abi::encode_arguments(&[AbiArg::Uint(assets)])
        })());
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn try_dispatch_erc20_2612<
    S: VaultStorage + ?Sized,
    G: GatePredicatePort + ?Sized,
    C: PrecompilePort + ?Sized,
>(
    sel: [u8; 4],
    reader: &mut AbiReader<'_>,
    storage: &mut S,
    gates: &G,
    precompiles: &mut C,
    context: &RouterContextV1,
    events: &mut Vec<RouterEventV1>,
) -> Option<VaultResult<Bytes>> {
    if sel == abi::selector("name()") {
        return Some(abi::encode_arguments(&[AbiArg::Bytes(share_token::name(
            storage,
        ))]));
    }
    if sel == abi::selector("symbol()") {
        return Some(abi::encode_arguments(&[AbiArg::Bytes(
            share_token::symbol(storage),
        )]));
    }
    if sel == abi::selector("decimals()") {
        let erc_dec = erc4626::decimals(storage);
        let dec = if erc_dec != 0 {
            erc_dec
        } else {
            share_token::decimals(storage)
        };
        return Some(abi::encode_arguments(&[AbiArg::Uint(U256::from_u64(
            u64::from(dec),
        ))]));
    }
    if sel == abi::selector("totalSupply()") {
        return Some(abi::encode_arguments(&[AbiArg::Uint(
            share_token::total_supply(storage),
        )]));
    }
    if sel == abi::selector("balanceOf(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Uint(share_token::balance_of(storage, account))])
        })());
    }
    if sel == abi::selector("allowance(address,address)") {
        return Some((|| {
            let owner = reader.read_address()?;
            let spender = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Uint(share_token::allowance(
                storage, owner, spender,
            ))])
        })());
    }
    if sel == abi::selector("nonces(address)") {
        return Some((|| {
            let owner = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Uint(share_token::nonce(storage, owner))])
        })());
    }
    if sel == abi::selector("DOMAIN_SEPARATOR()") {
        let sep = permit::domain_separator_with_port(precompiles, context.chain_id, context.vault);
        return Some(abi::encode_arguments(&[AbiArg::Bytes32(sep)]));
    }
    if sel == abi::selector("virtualShares()") {
        return Some(abi::encode_arguments(&[AbiArg::Uint(
            erc4626::virtual_shares(storage),
        )]));
    }
    if sel == abi::selector("transfer(address,uint256)") {
        return Some((|| {
            let to = reader.read_address()?;
            let shares = reader.read_u256()?;
            ensure(to != ZERO_ADDRESS, VaultError::ZeroAddress)?;
            gates::require_can_send_shares(storage, gates, context.caller)?;
            gates::require_can_receive_shares(storage, gates, to)?;
            share_token::transfer(storage, context.caller, to, shares)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(shares)])?;
            push_event(
                events,
                "Transfer(address,address,uint256)",
                vec![address_topic(context.caller), address_topic(to)],
                ev_data,
            );
            abi::encode_arguments(&[AbiArg::Bool(true)])
        })());
    }
    if sel == abi::selector("transferFrom(address,address,uint256)") {
        return Some((|| {
            let from = reader.read_address()?;
            let to = reader.read_address()?;
            let shares = reader.read_u256()?;
            ensure(from != ZERO_ADDRESS, VaultError::ZeroAddress)?;
            ensure(to != ZERO_ADDRESS, VaultError::ZeroAddress)?;
            gates::require_can_send_shares(storage, gates, from)?;
            gates::require_can_receive_shares(storage, gates, to)?;
            let prev_allowance = if context.caller != from {
                Some(share_token::allowance(storage, from, context.caller))
            } else {
                None
            };
            share_token::transfer_from(storage, context.caller, from, to, shares)?;
            if let Some(prev) = prev_allowance {
                if prev != U256::MAX {
                    let updated = share_token::allowance(storage, from, context.caller);
                    let ev_data = abi::encode_arguments(&[AbiArg::Uint(updated)])?;
                    push_event(
                        events,
                        "AllowanceUpdatedByTransferFrom(address,address,uint256)",
                        vec![address_topic(from), address_topic(context.caller)],
                        ev_data,
                    );
                }
            }
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(shares)])?;
            push_event(
                events,
                "Transfer(address,address,uint256)",
                vec![address_topic(from), address_topic(to)],
                ev_data,
            );
            abi::encode_arguments(&[AbiArg::Bool(true)])
        })());
    }
    if sel == abi::selector("approve(address,uint256)") {
        return Some((|| {
            let spender = reader.read_address()?;
            let shares = reader.read_u256()?;
            share_token::approve(storage, context.caller, spender, shares)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(shares)])?;
            push_event(
                events,
                "Approval(address,address,uint256)",
                vec![address_topic(context.caller), address_topic(spender)],
                ev_data,
            );
            abi::encode_arguments(&[AbiArg::Bool(true)])
        })());
    }
    if sel == abi::selector("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)") {
        return Some((|| {
            let owner = reader.read_address()?;
            let spender = reader.read_address()?;
            let shares = reader.read_u256()?;
            let deadline = reader.read_u256()?;
            let v = read_u8(reader)?;
            let r = reader.read_bytes32()?;
            let s = reader.read_bytes32()?;

            ensure(
                deadline >= context.block_timestamp(),
                VaultError::PermitDeadlineExpired,
            )?;
            ensure(owner != ZERO_ADDRESS, VaultError::InvalidSigner)?;

            let nonce = share_token::consume_nonce(storage, owner)?;
            let domain_sep =
                permit::domain_separator_with_port(precompiles, context.chain_id, context.vault);
            permit::check_permit_signature_with_port(
                precompiles,
                &domain_sep,
                owner,
                spender,
                shares,
                nonce,
                deadline,
                v,
                &r,
                &s,
            )?;
            share_token::set_allowance(storage, owner, spender, shares)?;

            let approval_data = abi::encode_arguments(&[AbiArg::Uint(shares)])?;
            push_event(
                events,
                "Approval(address,address,uint256)",
                vec![address_topic(owner), address_topic(spender)],
                approval_data,
            );
            let permit_data = abi::encode_arguments(&[
                AbiArg::Uint(shares),
                AbiArg::Uint(nonce),
                AbiArg::Uint(deadline),
            ])?;
            push_event(
                events,
                "Permit(address,address,uint256,uint256,uint256)",
                vec![address_topic(owner), address_topic(spender)],
                permit_data,
            );
            Ok(Vec::new())
        })());
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn try_dispatch_views<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    G: GatePredicatePort + ?Sized,
>(
    sel: [u8; 4],
    reader: &mut AbiReader<'_>,
    storage: &S,
    asset: &mut A,
    adapters: &P,
    gates: &G,
    context: &RouterContextV1,
) -> Option<VaultResult<Bytes>> {
    if sel == abi::selector("owner()") {
        return Some(abi::encode_arguments(&[AbiArg::Address(authority::owner(
            storage,
        ))]));
    }
    if sel == abi::selector("curator()") {
        return Some(abi::encode_arguments(&[AbiArg::Address(
            authority::curator(storage),
        )]));
    }
    if sel == abi::selector("receiveSharesGate()") {
        return Some(
            gates::receive_shares_gate(storage)
                .and_then(|a| abi::encode_arguments(&[AbiArg::Address(a)])),
        );
    }
    if sel == abi::selector("sendSharesGate()") {
        return Some(
            gates::send_shares_gate(storage)
                .and_then(|a| abi::encode_arguments(&[AbiArg::Address(a)])),
        );
    }
    if sel == abi::selector("receiveAssetsGate()") {
        return Some(
            gates::receive_assets_gate(storage)
                .and_then(|a| abi::encode_arguments(&[AbiArg::Address(a)])),
        );
    }
    if sel == abi::selector("sendAssetsGate()") {
        return Some(
            gates::send_assets_gate(storage)
                .and_then(|a| abi::encode_arguments(&[AbiArg::Address(a)])),
        );
    }
    if sel == abi::selector("adapterRegistry()") {
        return Some(abi::encode_arguments(&[AbiArg::Address(
            adapter::adapter_registry(storage),
        )]));
    }
    if sel == abi::selector("isSentinel(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Bool(authority::is_sentinel(storage, account))])
        })());
    }
    if sel == abi::selector("isAllocator(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Bool(authority::is_allocator(storage, account))])
        })());
    }
    if sel == abi::selector("firstTotalAssets()") {
        return Some(abi::encode_arguments(&[AbiArg::Uint(
            caps::first_total_assets(storage),
        )]));
    }
    if sel == abi::selector("_totalAssets()") {
        return Some(abi::encode_arguments(&[AbiArg::Uint(fees::total_assets(
            storage,
        ))]));
    }
    if sel == abi::selector("lastUpdate()") {
        return Some(abi::encode_arguments(&[AbiArg::Uint(U256::from_u64(
            fees::last_update(storage),
        ))]));
    }
    if sel == abi::selector("maxRate()") {
        return Some(abi::encode_arguments(&[AbiArg::Uint(fees::max_rate(
            storage,
        ))]));
    }
    if sel == abi::selector("adapters(uint256)") {
        return Some((|| {
            let index = reader.read_u256()?;
            let idx = index
                .checked_to_u64()
                .map_err(|_| VaultError::InvalidInput)?;
            let addr = adapter::adapter_at(storage, idx)?;
            abi::encode_arguments(&[AbiArg::Address(addr)])
        })());
    }
    if sel == abi::selector("adaptersLength()") {
        return Some(abi::encode_arguments(&[AbiArg::Uint(U256::from_u64(
            adapter::adapters_len(storage),
        ))]));
    }
    if sel == abi::selector("isAdapter(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Bool(adapter::is_adapter(storage, account))])
        })());
    }
    if sel == abi::selector("allocation(bytes32)") {
        return Some((|| {
            let id = reader.read_bytes32()?;
            abi::encode_arguments(&[AbiArg::Uint(caps::allocation(storage, id))])
        })());
    }
    if sel == abi::selector("absoluteCap(bytes32)") {
        return Some((|| {
            let id = reader.read_bytes32()?;
            abi::encode_arguments(&[AbiArg::Uint(caps::absolute_cap(storage, id))])
        })());
    }
    if sel == abi::selector("relativeCap(bytes32)") {
        return Some((|| {
            let id = reader.read_bytes32()?;
            abi::encode_arguments(&[AbiArg::Uint(caps::relative_cap(storage, id))])
        })());
    }
    if sel == abi::selector("forceDeallocatePenalty(address)") {
        return Some((|| {
            let adapter_addr = reader.read_address()?;
            abi::encode_arguments(&[AbiArg::Uint(adapter::force_deallocate_penalty(
                storage,
                adapter_addr,
            ))])
        })());
    }
    if sel == abi::selector("liquidityAdapter()") {
        return Some(abi::encode_arguments(&[AbiArg::Address(
            adapter::liquidity_adapter(storage),
        )]));
    }
    if sel == abi::selector("liquidityData()") {
        return Some(abi::encode_arguments(&[AbiArg::Bytes(
            adapter::liquidity_data(storage),
        )]));
    }
    if sel == abi::selector("timelock(bytes4)") {
        return Some((|| {
            let target = read_bytes4(reader)?;
            abi::encode_arguments(&[AbiArg::Uint(timelock::timelock(storage, target))])
        })());
    }
    if sel == abi::selector("abdicated(bytes4)") {
        return Some((|| {
            let target = read_bytes4(reader)?;
            abi::encode_arguments(&[AbiArg::Bool(timelock::is_abdicated(storage, target))])
        })());
    }
    if sel == abi::selector("executableAt(bytes)") {
        return Some((|| {
            let action = reader.read_bytes()?;
            abi::encode_arguments(&[AbiArg::Uint(timelock::executable_at(storage, &action))])
        })());
    }
    if sel == abi::selector("performanceFee()") {
        return Some(abi::encode_arguments(&[AbiArg::Uint(
            fees::performance_fee(storage),
        )]));
    }
    if sel == abi::selector("performanceFeeRecipient()") {
        return Some(abi::encode_arguments(&[AbiArg::Address(
            fees::performance_fee_recipient(storage),
        )]));
    }
    if sel == abi::selector("managementFee()") {
        return Some(abi::encode_arguments(&[AbiArg::Uint(
            fees::management_fee(storage),
        )]));
    }
    if sel == abi::selector("managementFeeRecipient()") {
        return Some(abi::encode_arguments(&[AbiArg::Address(
            fees::management_fee_recipient(storage),
        )]));
    }
    if sel == abi::selector("canSendShares(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            let ok = gates::can_send_shares(storage, gates, account)?;
            abi::encode_arguments(&[AbiArg::Bool(ok)])
        })());
    }
    if sel == abi::selector("canReceiveShares(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            let ok = gates::can_receive_shares(storage, gates, account)?;
            abi::encode_arguments(&[AbiArg::Bool(ok)])
        })());
    }
    if sel == abi::selector("canSendAssets(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            let ok = gates::can_send_assets(storage, gates, account)?;
            abi::encode_arguments(&[AbiArg::Bool(ok)])
        })());
    }
    if sel == abi::selector("canReceiveAssets(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            let ok = gates::can_receive_assets(storage, gates, context.vault, account)?;
            abi::encode_arguments(&[AbiArg::Bool(ok)])
        })());
    }
    if sel == abi::selector("accrueInterestView()") {
        return Some((|| {
            let view = erc4626::accrue_interest_view(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
            )?;
            abi::encode_arguments(&[
                AbiArg::Uint(view.new_total_assets),
                AbiArg::Uint(view.performance_fee_shares),
                AbiArg::Uint(view.management_fee_shares),
            ])
        })());
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn try_dispatch_admin_and_allocation<
    S: VaultStorage + ?Sized,
    A: AssetPort + ?Sized,
    P: AdapterPort + ?Sized,
    R: AdapterRegistryPort + ?Sized,
    G: GatePredicatePort + ?Sized,
    C: PrecompilePort + ?Sized,
>(
    sel: [u8; 4],
    reader: &mut AbiReader<'_>,
    calldata: &[u8],
    storage: &mut S,
    asset: &mut A,
    adapters: &mut P,
    registry: &R,
    gates: &G,
    precompiles: &mut C,
    context: &RouterContextV1,
    events: &mut Vec<RouterEventV1>,
) -> Option<VaultResult<Bytes>> {
    // --- Owner functions (direct owner only, no timelock) ---
    if sel == abi::selector("setOwner(address)") {
        return Some((|| {
            let new_owner = reader.read_address()?;
            authority::set_owner(storage, context.caller, new_owner)?;
            push_event(
                events,
                "SetOwner(address)",
                vec![address_topic(new_owner)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setCurator(address)") {
        return Some((|| {
            let new_curator = reader.read_address()?;
            authority::set_curator(storage, context.caller, new_curator)?;
            push_event(
                events,
                "SetCurator(address)",
                vec![address_topic(new_curator)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setIsSentinel(address,bool)") {
        return Some((|| {
            let account = reader.read_address()?;
            let new_is_sentinel = reader.read_bool()?;
            authority::set_is_sentinel(storage, context.caller, account, new_is_sentinel)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Bool(new_is_sentinel)])?;
            push_event(
                events,
                "SetIsSentinel(address,bool)",
                vec![address_topic(account)],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setName(string)") {
        return Some((|| {
            let raw_name = reader.read_bytes()?;
            authority::require_owner(storage, context.caller)?;
            let name_str = core::str::from_utf8(&raw_name).map_err(|_| VaultError::InvalidInput)?;
            share_token::set_name(storage, name_str)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Bytes(raw_name)])?;
            push_event(events, "SetName(string)", Vec::new(), ev_data);
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setSymbol(string)") {
        return Some((|| {
            let raw_symbol = reader.read_bytes()?;
            authority::require_owner(storage, context.caller)?;
            let symbol_str =
                core::str::from_utf8(&raw_symbol).map_err(|_| VaultError::InvalidInput)?;
            share_token::set_symbol(storage, symbol_str)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Bytes(raw_symbol)])?;
            push_event(events, "SetSymbol(string)", Vec::new(), ev_data);
            Ok(Vec::new())
        })());
    }

    // --- Timelock queue management ---
    if sel == abi::selector("submit(bytes)") {
        return Some((|| {
            let data = reader.read_bytes()?;
            require_curator_only(storage, context.caller)?;
            timelock::submit(storage, &data, context.block_timestamp())?;
            let exec_at = timelock::executable_at(storage, &data);
            let inner_sel = leading_selector_or_zero(&data);
            let ev_data = abi::encode_arguments(&[AbiArg::Bytes(data), AbiArg::Uint(exec_at)])?;
            push_event(
                events,
                "Submit(bytes4,bytes,uint256)",
                vec![bytes4_to_word(inner_sel)],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("revoke(bytes)") {
        return Some((|| {
            let data = reader.read_bytes()?;
            require_curator_or_sentinel(storage, context.caller)?;
            timelock::revoke(storage, &data)?;
            let inner_sel = leading_selector_or_zero(&data);
            let ev_data = abi::encode_arguments(&[AbiArg::Bytes(data)])?;
            push_event(
                events,
                "Revoke(address,bytes4,bytes)",
                vec![address_topic(context.caller), bytes4_to_word(inner_sel)],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }

    // --- Timelocked curator functions (anyone may execute after curator submits + expiry) ---
    if sel == abi::selector("setIsAllocator(address,bool)") {
        return Some((|| {
            let account = reader.read_address()?;
            let new_is_allocator = reader.read_bool()?;
            consume_timelocked(storage, calldata, context, events)?;
            let current_curator = authority::curator(storage);
            if current_curator != ZERO_ADDRESS {
                authority::set_is_allocator(storage, current_curator, account, new_is_allocator)?;
            } else {
                // Curator was renounced after submit; VaultV2.sol's timelocked()
                // still allows execution once submitted and expired.
                put_bool(
                    storage,
                    &map_key(authority::MODULE, "is_allocator", &account),
                    new_is_allocator,
                )?;
            }
            let ev_data = abi::encode_arguments(&[AbiArg::Bool(new_is_allocator)])?;
            push_event(
                events,
                "SetIsAllocator(address,bool)",
                vec![address_topic(account)],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setReceiveSharesGate(address)") {
        return Some((|| {
            let new_gate = reader.read_address()?;
            consume_timelocked(storage, calldata, context, events)?;
            gates::set_receive_shares_gate(storage, new_gate)?;
            push_event(
                events,
                "SetReceiveSharesGate(address)",
                vec![address_topic(new_gate)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setSendSharesGate(address)") {
        return Some((|| {
            let new_gate = reader.read_address()?;
            consume_timelocked(storage, calldata, context, events)?;
            gates::set_send_shares_gate(storage, new_gate)?;
            push_event(
                events,
                "SetSendSharesGate(address)",
                vec![address_topic(new_gate)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setReceiveAssetsGate(address)") {
        return Some((|| {
            let new_gate = reader.read_address()?;
            consume_timelocked(storage, calldata, context, events)?;
            gates::set_receive_assets_gate(storage, new_gate)?;
            push_event(
                events,
                "SetReceiveAssetsGate(address)",
                vec![address_topic(new_gate)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setSendAssetsGate(address)") {
        return Some((|| {
            let new_gate = reader.read_address()?;
            consume_timelocked(storage, calldata, context, events)?;
            gates::set_send_assets_gate(storage, new_gate)?;
            push_event(
                events,
                "SetSendAssetsGate(address)",
                vec![address_topic(new_gate)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setAdapterRegistry(address)") {
        return Some((|| {
            let new_registry = reader.read_address()?;
            consume_timelocked(storage, calldata, context, events)?;
            if new_registry != ZERO_ADDRESS {
                let len = adapter::adapters_len(storage);
                for i in 0..len {
                    let existing = adapter::adapter_at(storage, i)?;
                    ensure(
                        registry.is_in_registry(existing),
                        VaultError::NotInAdapterRegistry,
                    )?;
                }
            }
            adapter::set_adapter_registry(storage, new_registry)?;
            push_event(
                events,
                "SetAdapterRegistry(address)",
                vec![address_topic(new_registry)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("addAdapter(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            consume_timelocked(storage, calldata, context, events)?;
            if adapter::adapter_registry(storage) != ZERO_ADDRESS {
                ensure(
                    registry.is_in_registry(account),
                    VaultError::NotInAdapterRegistry,
                )?;
            }
            if !adapter::is_adapter(storage, account) {
                adapter::add_adapter(storage, account)?;
            }
            push_event(
                events,
                "AddAdapter(address)",
                vec![address_topic(account)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("removeAdapter(address)") {
        return Some((|| {
            let account = reader.read_address()?;
            consume_timelocked(storage, calldata, context, events)?;
            if adapter::is_adapter(storage, account) {
                adapter::remove_adapter(storage, account)?;
            }
            push_event(
                events,
                "RemoveAdapter(address)",
                vec![address_topic(account)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("increaseTimelock(bytes4,uint256)") {
        return Some((|| {
            let target = read_bytes4(reader)?;
            let new_duration = reader.read_u256()?;
            consume_timelocked(storage, calldata, context, events)?;
            timelock::increase_timelock(storage, target, new_duration)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(new_duration)])?;
            push_event(
                events,
                "IncreaseTimelock(bytes4,uint256)",
                vec![bytes4_to_word(target)],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == timelock::DECREASE_TIMELOCK_SELECTOR {
        return Some((|| {
            let target = read_bytes4(reader)?;
            let new_duration = reader.read_u256()?;
            consume_timelocked(storage, calldata, context, events)?;
            timelock::decrease_timelock(storage, target, new_duration)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(new_duration)])?;
            push_event(
                events,
                "DecreaseTimelock(bytes4,uint256)",
                vec![bytes4_to_word(target)],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("abdicate(bytes4)") {
        return Some((|| {
            let target = read_bytes4(reader)?;
            consume_timelocked(storage, calldata, context, events)?;
            timelock::abdicate(storage, target)?;
            push_event(
                events,
                "Abdicate(bytes4)",
                vec![bytes4_to_word(target)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setPerformanceFee(uint256)") {
        return Some((|| {
            let new_fee = reader.read_u256()?;
            consume_timelocked(storage, calldata, context, events)?;
            ensure(new_fee <= fees::MAX_PERFORMANCE_FEE, VaultError::FeeTooHigh)?;
            ensure(
                fees::performance_fee_recipient(storage) != ZERO_ADDRESS || new_fee.is_zero(),
                VaultError::FeeInvariantBroken,
            )?;
            let prev_ta = fees::total_assets(storage);
            let view = erc4626::accrue_interest(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
            )?;
            emit_accrue_event(events, prev_ta, view)?;
            fees::set_performance_fee(storage, new_fee)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(new_fee)])?;
            push_event(events, "SetPerformanceFee(uint256)", Vec::new(), ev_data);
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setManagementFee(uint256)") {
        return Some((|| {
            let new_fee = reader.read_u256()?;
            consume_timelocked(storage, calldata, context, events)?;
            ensure(new_fee <= fees::MAX_MANAGEMENT_FEE, VaultError::FeeTooHigh)?;
            ensure(
                fees::management_fee_recipient(storage) != ZERO_ADDRESS || new_fee.is_zero(),
                VaultError::FeeInvariantBroken,
            )?;
            let prev_ta = fees::total_assets(storage);
            let view = erc4626::accrue_interest(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
            )?;
            emit_accrue_event(events, prev_ta, view)?;
            fees::set_management_fee(storage, new_fee)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(new_fee)])?;
            push_event(events, "SetManagementFee(uint256)", Vec::new(), ev_data);
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setPerformanceFeeRecipient(address)") {
        return Some((|| {
            let new_recipient = reader.read_address()?;
            consume_timelocked(storage, calldata, context, events)?;
            ensure(
                new_recipient != ZERO_ADDRESS || fees::performance_fee(storage).is_zero(),
                VaultError::FeeInvariantBroken,
            )?;
            let prev_ta = fees::total_assets(storage);
            let view = erc4626::accrue_interest(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
            )?;
            emit_accrue_event(events, prev_ta, view)?;
            fees::set_performance_fee_recipient(storage, new_recipient)?;
            push_event(
                events,
                "SetPerformanceFeeRecipient(address)",
                vec![address_topic(new_recipient)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setManagementFeeRecipient(address)") {
        return Some((|| {
            let new_recipient = reader.read_address()?;
            consume_timelocked(storage, calldata, context, events)?;
            ensure(
                new_recipient != ZERO_ADDRESS || fees::management_fee(storage).is_zero(),
                VaultError::FeeInvariantBroken,
            )?;
            let prev_ta = fees::total_assets(storage);
            let view = erc4626::accrue_interest(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
            )?;
            emit_accrue_event(events, prev_ta, view)?;
            fees::set_management_fee_recipient(storage, new_recipient)?;
            push_event(
                events,
                "SetManagementFeeRecipient(address)",
                vec![address_topic(new_recipient)],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("increaseAbsoluteCap(bytes,uint256)") {
        return Some((|| {
            let id_data = reader.read_bytes()?;
            let new_cap = reader.read_u256()?;
            consume_timelocked(storage, calldata, context, events)?;
            let id = precompiles.keccak256(&id_data);
            caps::increase_absolute_cap(storage, id, new_cap)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Bytes(id_data), AbiArg::Uint(new_cap)])?;
            push_event(
                events,
                "IncreaseAbsoluteCap(bytes32,bytes,uint256)",
                vec![id],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("decreaseAbsoluteCap(bytes,uint256)") {
        return Some((|| {
            let id_data = reader.read_bytes()?;
            let new_cap = reader.read_u256()?;
            require_curator_or_sentinel(storage, context.caller)?;
            let id = precompiles.keccak256(&id_data);
            caps::decrease_absolute_cap(storage, id, new_cap)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Bytes(id_data), AbiArg::Uint(new_cap)])?;
            push_event(
                events,
                "DecreaseAbsoluteCap(address,bytes32,bytes,uint256)",
                vec![address_topic(context.caller), id],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("increaseRelativeCap(bytes,uint256)") {
        return Some((|| {
            let id_data = reader.read_bytes()?;
            let new_cap = reader.read_u256()?;
            consume_timelocked(storage, calldata, context, events)?;
            let id = precompiles.keccak256(&id_data);
            caps::increase_relative_cap(storage, id, new_cap)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Bytes(id_data), AbiArg::Uint(new_cap)])?;
            push_event(
                events,
                "IncreaseRelativeCap(bytes32,bytes,uint256)",
                vec![id],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("decreaseRelativeCap(bytes,uint256)") {
        return Some((|| {
            let id_data = reader.read_bytes()?;
            let new_cap = reader.read_u256()?;
            require_curator_or_sentinel(storage, context.caller)?;
            let id = precompiles.keccak256(&id_data);
            caps::decrease_relative_cap(storage, id, new_cap)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Bytes(id_data), AbiArg::Uint(new_cap)])?;
            push_event(
                events,
                "DecreaseRelativeCap(address,bytes32,bytes,uint256)",
                vec![address_topic(context.caller), id],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setForceDeallocatePenalty(address,uint256)") {
        return Some((|| {
            let adapter_addr = reader.read_address()?;
            let new_penalty = reader.read_u256()?;
            consume_timelocked(storage, calldata, context, events)?;
            adapter::set_force_deallocate_penalty(storage, adapter_addr, new_penalty)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(new_penalty)])?;
            push_event(
                events,
                "SetForceDeallocatePenalty(address,uint256)",
                vec![address_topic(adapter_addr)],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }

    // --- Allocator / sentinel / exchange-rate / force-deallocate functions ---
    if sel == abi::selector("setMaxRate(uint256)") {
        return Some((|| {
            let new_max_rate = reader.read_u256()?;
            require_allocator_only(storage, context.caller)?;
            ensure(
                new_max_rate <= fees::MAX_MAX_RATE,
                VaultError::MaxRateTooHigh,
            )?;
            let prev_ta = fees::total_assets(storage);
            let view = erc4626::accrue_interest(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
            )?;
            emit_accrue_event(events, prev_ta, view)?;
            fees::set_max_rate(storage, new_max_rate)?;
            let ev_data = abi::encode_arguments(&[AbiArg::Uint(new_max_rate)])?;
            push_event(events, "SetMaxRate(uint256)", Vec::new(), ev_data);
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("setLiquidityAdapterAndData(address,bytes)") {
        return Some((|| {
            let new_adapter = reader.read_address()?;
            let new_data = reader.read_bytes()?;
            require_allocator_only(storage, context.caller)?;
            adapter::set_liquidity_adapter_and_data(storage, new_adapter, &new_data)?;
            let data_hash = precompiles.keccak256(&new_data);
            push_event(
                events,
                "SetLiquidityAdapterAndData(address,address,bytes)",
                vec![
                    address_topic(context.caller),
                    address_topic(new_adapter),
                    data_hash,
                ],
                Vec::new(),
            );
            Ok(Vec::new())
        })());
    }
    if sel == allocation::allocate_selector() {
        return Some((|| {
            let adapter_addr = reader.read_address()?;
            let data = reader.read_bytes()?;
            let assets = reader.read_u256()?;
            require_allocator_only(storage, context.caller)?;
            ensure(context.vault != ZERO_ADDRESS, VaultError::ZeroAddress)?;
            adapter::require_adapter_in_registry(storage, registry, adapter_addr)?;

            let prev_ta = fees::total_assets(storage);
            let view = erc4626::accrue_interest(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
            )?;
            ensure(
                asset.balance_of(context.vault)? >= assets,
                VaultError::InsufficientBalance,
            )?;

            let (ids, change, alloc_writes) = {
                let mut inner = StagedStorage::new(&*storage);
                let ids = allocation::allocate(
                    &mut inner,
                    adapters,
                    registry,
                    adapter_addr,
                    &data,
                    assets,
                    allocation::allocate_selector(),
                    context.caller,
                )?;
                let change = infer_allocation_change(&*storage, &inner, &ids)?;
                (ids, change, inner.into_writes())
            };
            asset.transfer(context.vault, adapter_addr, assets)?;
            commit_writes(storage, alloc_writes);

            emit_accrue_event(events, prev_ta, view)?;
            let ev_data = encode_allocate_like_event_data(assets, &ids, change)?;
            push_event(
                events,
                "Allocate(address,address,uint256,bytes32[],int256)",
                vec![address_topic(context.caller), address_topic(adapter_addr)],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == allocation::deallocate_selector() {
        return Some((|| {
            let adapter_addr = reader.read_address()?;
            let data = reader.read_bytes()?;
            let assets = reader.read_u256()?;
            require_allocator_or_sentinel(storage, context.caller)?;
            ensure(context.vault != ZERO_ADDRESS, VaultError::ZeroAddress)?;

            let (ids, change, dealloc_writes) = {
                let mut inner = StagedStorage::new(&*storage);
                let ids = allocation::deallocate(
                    &mut inner,
                    adapters,
                    adapter_addr,
                    &data,
                    assets,
                    allocation::deallocate_selector(),
                    context.caller,
                )?;
                let change = infer_allocation_change(&*storage, &inner, &ids)?;
                (ids, change, inner.into_writes())
            };
            asset.transfer_from(context.vault, adapter_addr, context.vault, assets)?;
            commit_writes(storage, dealloc_writes);

            let ev_data = encode_allocate_like_event_data(assets, &ids, change)?;
            push_event(
                events,
                "Deallocate(address,address,uint256,bytes32[],int256)",
                vec![address_topic(context.caller), address_topic(adapter_addr)],
                ev_data,
            );
            Ok(Vec::new())
        })());
    }
    if sel == abi::selector("accrueInterest()") {
        return Some((|| {
            let prev_ta = fees::total_assets(storage);
            let view = erc4626::accrue_interest(
                storage,
                asset,
                adapters,
                gates,
                context.vault,
                context.now,
            )?;
            emit_accrue_event(events, prev_ta, view)?;
            Ok(Vec::new())
        })());
    }
    if sel == erc4626::force_deallocate_selector() {
        return Some((|| {
            let adapter_addr = reader.read_address()?;
            let data = reader.read_bytes()?;
            let assets = reader.read_u256()?;
            let on_behalf = reader.read_address()?;

            let res = erc4626::force_deallocate(
                storage,
                asset,
                adapters,
                registry,
                gates,
                &context.vault_ctx(),
                &ForceDeallocateRequestV1 {
                    caller: context.caller,
                    adapter: adapter_addr,
                    data: &data,
                    assets,
                    on_behalf,
                },
            )?;
            let ev_data = encode_force_deallocate_event_data(
                adapter_addr,
                assets,
                &res.ids,
                res.penalty_assets,
            )?;
            push_event(
                events,
                "ForceDeallocate(address,address,uint256,address,bytes32[],uint256)",
                vec![address_topic(context.caller), address_topic(on_behalf)],
                ev_data,
            );
            abi::encode_arguments(&[AbiArg::Uint(res.penalty_shares)])
        })());
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SoftwarePrecompile;
    use crate::gates::AllowAllPredicate;
    use crate::mock_adapter::{MockAdapterPort, MockAdapterRegistry};
    use crate::ports::MemoryAssetPort;
    use crate::storage_codec::MemoryStorage;
    use crate::whitelist_gates::{self, WhitelistGateKind, WhitelistGatesPort};
    use k256::ecdsa::SigningKey;

    const VAULT: Address = [0x10; 20];
    const ASSET_ADDR: Address = [0x20; 20];
    const OWNER: Address = [0x31; 20];
    const OWNER_2: Address = [0x32; 20];
    const CURATOR: Address = [0x41; 20];
    const CURATOR_2: Address = [0x42; 20];
    const SENTINEL: Address = [0x51; 20];
    const ALLOCATOR: Address = [0x61; 20];
    const ALICE: Address = [0x71; 20];
    const BOB: Address = [0x72; 20];
    const STRANGER: Address = [0x99; 20];
    const FEE_RECIPIENT: Address = [0x88; 20];
    const ADAPTER_A: Address = [0xA1; 20];
    const ADAPTER_B: Address = [0xA2; 20];
    const REGISTRY_ADDR: Address = [0xB1; 20];
    const GATE_RS: Address = [0xC1; 20];
    const GATE_SS: Address = [0xC2; 20];
    const GATE_RA: Address = [0xC3; 20];
    const GATE_SA: Address = [0xC4; 20];
    const CHAIN_ID: U256 = U256::from_u64(1);
    const T0: u64 = 1_000_000;

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    fn i(v: i64) -> I256 {
        I256::from_i64(v)
    }

    fn ctx(caller: Address, now: u64) -> RouterContextV1 {
        RouterContextV1::new(VAULT, caller, CHAIN_ID, now)
    }

    struct Env {
        storage: MemoryStorage,
        asset: MemoryAssetPort,
        adapters: MockAdapterPort,
        registry: MockAdapterRegistry,
        gates: AllowAllPredicate,
        precompiles: SoftwarePrecompile,
    }

    impl Env {
        fn new(decimals: u8) -> Self {
            let mut storage = MemoryStorage::new();
            let asset = MemoryAssetPort::new(decimals);
            authority::initialize(&mut storage, OWNER, CURATOR).unwrap();
            erc4626::initialize(
                &mut storage,
                &asset,
                ASSET_ADDR,
                "Morpho Vault",
                "mvUSD",
                T0,
            )
            .unwrap();
            Self {
                storage,
                asset,
                adapters: MockAdapterPort::new(),
                registry: MockAdapterRegistry::new(),
                gates: AllowAllPredicate,
                precompiles: SoftwarePrecompile,
            }
        }

        fn call(&mut self, caller: Address, now: u64, calldata: &[u8]) -> VaultResult<Bytes> {
            dispatch(
                &mut self.storage,
                &mut self.asset,
                &mut self.adapters,
                &self.registry,
                &self.gates,
                &mut self.precompiles,
                &ctx(caller, now),
                calldata,
            )
        }

        fn call_with_events(
            &mut self,
            caller: Address,
            now: u64,
            calldata: &[u8],
        ) -> VaultResult<RouterResultV1> {
            dispatch_with_events(
                &mut self.storage,
                &mut self.asset,
                &mut self.adapters,
                &self.registry,
                &self.gates,
                &mut self.precompiles,
                &ctx(caller, now),
                calldata,
            )
        }

        fn submit_and_exec(&mut self, now: u64, action: &[u8]) -> VaultResult<RouterResultV1> {
            let submit_call =
                abi::encode_call("submit(bytes)", &[AbiArg::Bytes(action.to_vec())]).unwrap();
            self.call(CURATOR, now, &submit_call)?;
            self.call_with_events(STRANGER, now, action)
        }
    }

    fn dec_u256(bytes: &[u8]) -> U256 {
        let mut r = AbiReader::new(bytes).unwrap();
        r.read_u256().unwrap()
    }

    fn dec_addr(bytes: &[u8]) -> Address {
        let mut r = AbiReader::new(bytes).unwrap();
        r.read_address().unwrap()
    }

    fn dec_bool(bytes: &[u8]) -> bool {
        let mut r = AbiReader::new(bytes).unwrap();
        r.read_bool().unwrap()
    }

    fn dec_bytes(bytes: &[u8]) -> Bytes {
        let mut r = AbiReader::new(bytes).unwrap();
        r.read_bytes().unwrap()
    }

    fn dec_bytes32(bytes: &[u8]) -> Bytes32 {
        let mut r = AbiReader::new(bytes).unwrap();
        r.read_bytes32().unwrap()
    }

    struct DenyGatePort {
        deny_send_shares: Option<Address>,
        deny_receive_shares: Option<Address>,
        deny_send_assets: Option<Address>,
        deny_receive_assets: Option<Address>,
    }

    impl GatePredicatePort for DenyGatePort {
        fn can_receive_shares(&self, _gate: Address, account: Address) -> VaultResult<bool> {
            Ok(self.deny_receive_shares != Some(account))
        }

        fn can_send_shares(&self, _gate: Address, account: Address) -> VaultResult<bool> {
            Ok(self.deny_send_shares != Some(account))
        }

        fn can_receive_assets(&self, _gate: Address, account: Address) -> VaultResult<bool> {
            Ok(self.deny_receive_assets != Some(account))
        }

        fn can_send_assets(&self, _gate: Address, account: Address) -> VaultResult<bool> {
            Ok(self.deny_send_assets != Some(account))
        }
    }

    fn address_from_signing_key(key: &SigningKey) -> Address {
        let encoded = key.verifying_key().to_encoded_point(false);
        let hash = crypto::keccak256(&encoded.as_bytes()[1..65]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash[12..32]);
        addr
    }

    fn sign_digest_evm(key: &SigningKey, digest: &Bytes32) -> (u8, Bytes32, Bytes32) {
        let (sig, recid) = key.sign_prehash_recoverable(digest).expect("sign prehash");
        let bytes = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[0..32]);
        s.copy_from_slice(&bytes[32..64]);
        let v = 27 + u8::from(recid.is_y_odd());
        (v, r, s)
    }

    #[test]
    fn erc4626_deposit_mint_withdraw_redeem_and_views_end_to_end() {
        let mut env = Env::new(6); // USDC -> decimals = 18, virtualShares = 10^12
        env.asset.mint(ALICE, u(10_000_000)).unwrap();
        env.asset.set_allowance(ALICE, VAULT, U256::MAX);

        // Static / metadata views
        assert_eq!(
            dec_addr(
                &env.call(STRANGER, T0, &abi::encode_call("asset()", &[]).unwrap())
                    .unwrap()
            ),
            ASSET_ADDR
        );
        assert_eq!(
            dec_u256(
                &env.call(STRANGER, T0, &abi::encode_call("decimals()", &[]).unwrap())
                    .unwrap()
            ),
            u(18)
        );
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("virtualShares()", &[]).unwrap()
                )
                .unwrap()
            ),
            u(1_000_000_000_000)
        );
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("lastUpdate()", &[]).unwrap()
                )
                .unwrap()
            ),
            u(T0)
        );

        // All four max* functions return 0 per VaultV2.sol.
        for sig in [
            "maxDeposit(address)",
            "maxMint(address)",
            "maxWithdraw(address)",
            "maxRedeem(address)",
        ] {
            let call = abi::encode_call(sig, &[AbiArg::Address(ALICE)]).unwrap();
            assert_eq!(
                dec_u256(&env.call(STRANGER, T0, &call).unwrap()),
                U256::ZERO
            );
        }

        // Preview deposit & convertToShares before deposit.
        let prev_dep = dec_u256(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("previewDeposit(uint256)", &[AbiArg::Uint(u(1_000_000))])
                    .unwrap(),
            )
            .unwrap(),
        );
        let conv_shares = dec_u256(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("convertToShares(uint256)", &[AbiArg::Uint(u(1_000_000))])
                    .unwrap(),
            )
            .unwrap(),
        );
        assert_eq!(prev_dep, conv_shares);
        assert!(prev_dep > U256::ZERO);

        // Deposit 1_000_000 via ABI and check Deposit event.
        let dep_call = abi::encode_call(
            "deposit(uint256,address)",
            &[AbiArg::Uint(u(1_000_000)), AbiArg::Address(ALICE)],
        )
        .unwrap();
        let dep_res = env.call_with_events(ALICE, T0, &dep_call).unwrap();
        let minted_shares = dec_u256(&dep_res.output);
        assert_eq!(minted_shares, prev_dep);
        assert_eq!(dep_res.events.len(), 1);
        assert_eq!(
            dep_res.events[0].topic0,
            event_topic0("Deposit(address,address,uint256,uint256)")
        );

        // totalAssets / _totalAssets / balanceOf / totalSupply
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("totalAssets()", &[]).unwrap()
                )
                .unwrap()
            ),
            u(1_000_000)
        );
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("_totalAssets()", &[]).unwrap()
                )
                .unwrap()
            ),
            u(1_000_000)
        );
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("balanceOf(address)", &[AbiArg::Address(ALICE)]).unwrap()
                )
                .unwrap()
            ),
            minted_shares
        );
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("totalSupply()", &[]).unwrap()
                )
                .unwrap()
            ),
            minted_shares
        );

        // Mint exact shares to BOB.
        let want_shares = u(500_000_000_000_000_000);
        let prev_mint = dec_u256(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("previewMint(uint256)", &[AbiArg::Uint(want_shares)]).unwrap(),
            )
            .unwrap(),
        );
        let mint_call = abi::encode_call(
            "mint(uint256,address)",
            &[AbiArg::Uint(want_shares), AbiArg::Address(BOB)],
        )
        .unwrap();
        let assets_used = dec_u256(&env.call(ALICE, T0, &mint_call).unwrap());
        assert_eq!(assets_used, prev_mint);

        // Preview withdraw & withdraw partial assets from ALICE to BOB.
        let prev_wd = dec_u256(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("previewWithdraw(uint256)", &[AbiArg::Uint(u(250_000))]).unwrap(),
            )
            .unwrap(),
        );
        let wd_call = abi::encode_call(
            "withdraw(uint256,address,address)",
            &[
                AbiArg::Uint(u(250_000)),
                AbiArg::Address(BOB),
                AbiArg::Address(ALICE),
            ],
        )
        .unwrap();
        let wd_res = env.call_with_events(ALICE, T0, &wd_call).unwrap();
        assert_eq!(dec_u256(&wd_res.output), prev_wd);
        assert_eq!(
            wd_res.events[0].topic0,
            event_topic0("Withdraw(address,address,address,uint256,uint256)")
        );
        assert_eq!(env.asset.raw_balance(BOB), u(250_000));

        // Preview redeem / convertToAssets & redeem BOB's shares.
        let prev_red = dec_u256(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("previewRedeem(uint256)", &[AbiArg::Uint(want_shares)]).unwrap(),
            )
            .unwrap(),
        );
        let conv_assets = dec_u256(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("convertToAssets(uint256)", &[AbiArg::Uint(want_shares)])
                    .unwrap(),
            )
            .unwrap(),
        );
        assert_eq!(prev_red, conv_assets);

        let red_call = abi::encode_call(
            "redeem(uint256,address,address)",
            &[
                AbiArg::Uint(want_shares),
                AbiArg::Address(BOB),
                AbiArg::Address(BOB),
            ],
        )
        .unwrap();
        let assets_out = dec_u256(&env.call(BOB, T0, &red_call).unwrap());
        assert_eq!(assets_out, prev_red);
        assert_eq!(
            env.asset.raw_balance(BOB),
            u(250_000).checked_add(assets_out).unwrap()
        );
    }

    #[test]
    fn share_transfer_transfer_from_approval_and_gates_enforcement() {
        let mut env = Env::new(18);
        env.asset.mint(ALICE, u(1_000)).unwrap();
        env.asset.set_allowance(ALICE, VAULT, U256::MAX);

        // Deposit 1000 shares to ALICE.
        let dep_call = abi::encode_call(
            "deposit(uint256,address)",
            &[AbiArg::Uint(u(1_000)), AbiArg::Address(ALICE)],
        )
        .unwrap();
        let alice_shares = dec_u256(&env.call(ALICE, T0, &dep_call).unwrap());

        // Transfer 200 shares to BOB.
        let xfer = abi::encode_call(
            "transfer(address,uint256)",
            &[AbiArg::Address(BOB), AbiArg::Uint(u(200))],
        )
        .unwrap();
        let xfer_res = env.call_with_events(ALICE, T0, &xfer).unwrap();
        assert!(dec_bool(&xfer_res.output));
        assert_eq!(
            xfer_res.events[0].topic0,
            event_topic0("Transfer(address,address,uint256)")
        );

        // Approve STRANGER for 300 shares, then transferFrom 120 shares.
        let appr = abi::encode_call(
            "approve(address,uint256)",
            &[AbiArg::Address(STRANGER), AbiArg::Uint(u(300))],
        )
        .unwrap();
        assert!(dec_bool(&env.call(ALICE, T0, &appr).unwrap()));
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call(
                        "allowance(address,address)",
                        &[AbiArg::Address(ALICE), AbiArg::Address(STRANGER)]
                    )
                    .unwrap()
                )
                .unwrap()
            ),
            u(300)
        );

        let xfer_from = abi::encode_call(
            "transferFrom(address,address,uint256)",
            &[
                AbiArg::Address(ALICE),
                AbiArg::Address(BOB),
                AbiArg::Uint(u(120)),
            ],
        )
        .unwrap();
        let xf_res = env.call_with_events(STRANGER, T0, &xfer_from).unwrap();
        assert!(dec_bool(&xf_res.output));
        assert_eq!(xf_res.events.len(), 2);
        assert_eq!(
            xf_res.events[0].topic0,
            event_topic0("AllowanceUpdatedByTransferFrom(address,address,uint256)")
        );
        assert_eq!(
            xf_res.events[1].topic0,
            event_topic0("Transfer(address,address,uint256)")
        );
        assert_eq!(
            share_token::allowance(&env.storage, ALICE, STRANGER),
            u(180)
        );
        assert_eq!(share_token::balance_of(&env.storage, BOB), u(320));
        assert_eq!(
            share_token::balance_of(&env.storage, ALICE),
            alice_shares.checked_sub(u(320)).unwrap()
        );

        // Configure all four gates through timelock.
        for (sig, gate_addr) in [
            ("setReceiveSharesGate(address)", GATE_RS),
            ("setSendSharesGate(address)", GATE_SS),
            ("setReceiveAssetsGate(address)", GATE_RA),
            ("setSendAssetsGate(address)", GATE_SA),
        ] {
            let action = abi::encode_call(sig, &[AbiArg::Address(gate_addr)]).unwrap();
            env.submit_and_exec(T0, &action).unwrap();
        }
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("receiveSharesGate()", &[]).unwrap()
                )
                .unwrap()
            ),
            GATE_RS
        );
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("sendSharesGate()", &[]).unwrap()
                )
                .unwrap()
            ),
            GATE_SS
        );
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("receiveAssetsGate()", &[]).unwrap()
                )
                .unwrap()
            ),
            GATE_RA
        );
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("sendAssetsGate()", &[]).unwrap()
                )
                .unwrap()
            ),
            GATE_SA
        );

        // Deny sendShares for ALICE, receiveShares for BOB, sendAssets for ALICE, receiveAssets for BOB.
        let deny_gates = DenyGatePort {
            deny_send_shares: Some(ALICE),
            deny_receive_shares: Some(BOB),
            deny_send_assets: Some(ALICE),
            deny_receive_assets: Some(BOB),
        };

        // Gate view queries reflect predicates (and VAULT is always exempt from receiveAssetsGate).
        let can_ss = dispatch(
            &mut env.storage,
            &mut env.asset,
            &mut env.adapters,
            &env.registry,
            &deny_gates,
            &mut env.precompiles,
            &ctx(STRANGER, T0),
            &abi::encode_call("canSendShares(address)", &[AbiArg::Address(ALICE)]).unwrap(),
        )
        .unwrap();
        assert!(!dec_bool(&can_ss));

        let can_rs = dispatch(
            &mut env.storage,
            &mut env.asset,
            &mut env.adapters,
            &env.registry,
            &deny_gates,
            &mut env.precompiles,
            &ctx(STRANGER, T0),
            &abi::encode_call("canReceiveShares(address)", &[AbiArg::Address(BOB)]).unwrap(),
        )
        .unwrap();
        assert!(!dec_bool(&can_rs));

        let can_sa = dispatch(
            &mut env.storage,
            &mut env.asset,
            &mut env.adapters,
            &env.registry,
            &deny_gates,
            &mut env.precompiles,
            &ctx(STRANGER, T0),
            &abi::encode_call("canSendAssets(address)", &[AbiArg::Address(ALICE)]).unwrap(),
        )
        .unwrap();
        assert!(!dec_bool(&can_sa));

        let can_ra_vault = dispatch(
            &mut env.storage,
            &mut env.asset,
            &mut env.adapters,
            &env.registry,
            &deny_gates,
            &mut env.precompiles,
            &ctx(STRANGER, T0),
            &abi::encode_call("canReceiveAssets(address)", &[AbiArg::Address(VAULT)]).unwrap(),
        )
        .unwrap();
        assert!(dec_bool(&can_ra_vault));

        // transfer blocked by sendSharesGate(ALICE) before mutating balances.
        let before = env.storage.clone();
        assert_eq!(
            dispatch(
                &mut env.storage,
                &mut env.asset,
                &mut env.adapters,
                &env.registry,
                &deny_gates,
                &mut env.precompiles,
                &ctx(ALICE, T0),
                &xfer,
            ),
            Err(VaultError::CannotSendShares)
        );
        // transferFrom from BOB to BOB blocked by receiveSharesGate(BOB).
        let bob_to_bob = abi::encode_call(
            "transferFrom(address,address,uint256)",
            &[
                AbiArg::Address(BOB),
                AbiArg::Address(BOB),
                AbiArg::Uint(u(10)),
            ],
        )
        .unwrap();
        assert_eq!(
            dispatch(
                &mut env.storage,
                &mut env.asset,
                &mut env.adapters,
                &env.registry,
                &deny_gates,
                &mut env.precompiles,
                &ctx(BOB, T0),
                &bob_to_bob,
            ),
            Err(VaultError::CannotReceiveShares)
        );
        // withdraw to BOB blocked by receiveAssetsGate(BOB).
        let bob_wd = abi::encode_call(
            "withdraw(uint256,address,address)",
            &[
                AbiArg::Uint(u(10)),
                AbiArg::Address(BOB),
                AbiArg::Address(BOB),
            ],
        )
        .unwrap();
        assert_eq!(
            dispatch(
                &mut env.storage,
                &mut env.asset,
                &mut env.adapters,
                &env.registry,
                &deny_gates,
                &mut env.precompiles,
                &ctx(BOB, T0),
                &bob_wd,
            ),
            Err(VaultError::CannotReceiveAssets)
        );
        assert_eq!(env.storage, before);

        // Also test integration with periphery WhitelistGatesPort.
        let mut wl_store = MemoryStorage::new();
        whitelist_gates::initialize(&mut wl_store, WhitelistGateKind::ReceiveShares, OWNER)
            .unwrap();
        whitelist_gates::set_is_whitelister(
            &mut wl_store,
            WhitelistGateKind::ReceiveShares,
            OWNER,
            OWNER,
            true,
        )
        .unwrap();
        whitelist_gates::set_is_whitelisted(
            &mut wl_store,
            WhitelistGateKind::ReceiveShares,
            OWNER,
            ALICE,
            true,
        )
        .unwrap();
        let wl_port = WhitelistGatesPort::direct(&wl_store);
        assert!(dec_bool(
            &dispatch(
                &mut env.storage,
                &mut env.asset,
                &mut env.adapters,
                &env.registry,
                &wl_port,
                &mut env.precompiles,
                &ctx(STRANGER, T0),
                &abi::encode_call("canReceiveShares(address)", &[AbiArg::Address(ALICE)]).unwrap(),
            )
            .unwrap()
        ));
        assert!(!dec_bool(
            &dispatch(
                &mut env.storage,
                &mut env.asset,
                &mut env.adapters,
                &env.registry,
                &wl_port,
                &mut env.precompiles,
                &ctx(STRANGER, T0),
                &abi::encode_call("canReceiveShares(address)", &[AbiArg::Address(BOB)]).unwrap(),
            )
            .unwrap()
        ));
    }

    #[test]
    fn eip2612_permit_via_software_precompile_and_replay_expiry_guards() {
        let mut env = Env::new(18);
        let secret = [0x42u8; 32];
        let key = SigningKey::from_bytes((&secret).into()).unwrap();
        let signer = address_from_signing_key(&key);
        let value = u(777_777);
        let deadline = u(T0 + 600);

        let domain_sep = dec_bytes32(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("DOMAIN_SEPARATOR()", &[]).unwrap(),
            )
            .unwrap(),
        );
        assert_eq!(domain_sep, permit::domain_separator(CHAIN_ID, VAULT));

        let nonce0 = dec_u256(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("nonces(address)", &[AbiArg::Address(signer)]).unwrap(),
            )
            .unwrap(),
        );
        assert_eq!(nonce0, U256::ZERO);

        let struct_hash = permit::permit_struct_hash(signer, BOB, value, nonce0, deadline).unwrap();
        let digest = permit::permit_digest(&domain_sep, &struct_hash);
        let (v, r, s) = sign_digest_evm(&key, &digest);

        let permit_call = abi::encode_call(
            "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
            &[
                AbiArg::Address(signer),
                AbiArg::Address(BOB),
                AbiArg::Uint(value),
                AbiArg::Uint(deadline),
                AbiArg::Uint(u(u64::from(v))),
                AbiArg::Bytes32(r),
                AbiArg::Bytes32(s),
            ],
        )
        .unwrap();

        // Expired timestamp fails with PermitDeadlineExpired without advancing nonce.
        assert_eq!(
            env.call(STRANGER, T0 + 601, &permit_call),
            Err(VaultError::PermitDeadlineExpired)
        );
        assert_eq!(share_token::nonce(&env.storage, signer), U256::ZERO);

        // Tampered s fails with InvalidSigner without advancing nonce.
        let mut bad_s = s;
        bad_s[31] ^= 0x01;
        let bad_permit = abi::encode_call(
            "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
            &[
                AbiArg::Address(signer),
                AbiArg::Address(BOB),
                AbiArg::Uint(value),
                AbiArg::Uint(deadline),
                AbiArg::Uint(u(u64::from(v))),
                AbiArg::Bytes32(r),
                AbiArg::Bytes32(bad_s),
            ],
        )
        .unwrap();
        assert_eq!(
            env.call(STRANGER, T0, &bad_permit),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(share_token::nonce(&env.storage, signer), U256::ZERO);

        // Valid permit succeeds (permissionless caller = STRANGER) and emits Approval + Permit.
        let res = env.call_with_events(STRANGER, T0, &permit_call).unwrap();
        assert!(res.output.is_empty());
        assert_eq!(res.events.len(), 2);
        assert_eq!(
            res.events[0].topic0,
            event_topic0("Approval(address,address,uint256)")
        );
        assert_eq!(
            res.events[1].topic0,
            event_topic0("Permit(address,address,uint256,uint256,uint256)")
        );
        assert_eq!(share_token::allowance(&env.storage, signer, BOB), value);
        assert_eq!(share_token::nonce(&env.storage, signer), U256::ONE);

        // Replaying the same permit fails with InvalidSigner and leaves nonce at 1.
        assert_eq!(
            env.call(STRANGER, T0, &permit_call),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(share_token::nonce(&env.storage, signer), U256::ONE);
    }

    #[test]
    fn owner_curator_sentinel_allocator_auth_and_timelock_lifecycle() {
        let mut env = Env::new(18);

        // Owner-only setters reject non-owners.
        let set_sent = abi::encode_call(
            "setIsSentinel(address,bool)",
            &[AbiArg::Address(SENTINEL), AbiArg::Bool(true)],
        )
        .unwrap();
        assert_eq!(
            env.call(CURATOR, T0, &set_sent),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            env.call(STRANGER, T0, &set_sent),
            Err(VaultError::Unauthorized)
        );
        env.call(OWNER, T0, &set_sent).unwrap();
        assert!(dec_bool(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("isSentinel(address)", &[AbiArg::Address(SENTINEL)]).unwrap()
            )
            .unwrap()
        ));

        // setName / setSymbol owner-only.
        let set_name =
            abi::encode_call("setName(string)", &[AbiArg::Bytes(b"Vault Two".to_vec())]).unwrap();
        let set_sym =
            abi::encode_call("setSymbol(string)", &[AbiArg::Bytes(b"v2USD".to_vec())]).unwrap();
        assert_eq!(
            env.call(CURATOR, T0, &set_name),
            Err(VaultError::Unauthorized)
        );
        env.call(OWNER, T0, &set_name).unwrap();
        env.call(OWNER, T0, &set_sym).unwrap();
        assert_eq!(
            dec_bytes(
                &env.call(STRANGER, T0, &abi::encode_call("name()", &[]).unwrap())
                    .unwrap()
            ),
            b"Vault Two"
        );
        assert_eq!(
            dec_bytes(
                &env.call(STRANGER, T0, &abi::encode_call("symbol()", &[]).unwrap())
                    .unwrap()
            ),
            b"v2USD"
        );

        // Increase timelock on setIsAllocator to 3600s (initial timelock is 0s, still requires submit).
        let sel_alloc = abi::selector("setIsAllocator(address,bool)");
        let inc_tl = abi::encode_call(
            "increaseTimelock(bytes4,uint256)",
            &[
                AbiArg::Bytes32(bytes4_to_word(sel_alloc)),
                AbiArg::Uint(u(3600)),
            ],
        )
        .unwrap();
        assert_eq!(
            env.call(CURATOR, T0, &inc_tl),
            Err(VaultError::DataNotTimelocked)
        );

        // Only curator can submit (not owner, not sentinel).
        let submit_inc =
            abi::encode_call("submit(bytes)", &[AbiArg::Bytes(inc_tl.clone())]).unwrap();
        assert_eq!(
            env.call(OWNER, T0, &submit_inc),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            env.call(SENTINEL, T0, &submit_inc),
            Err(VaultError::Unauthorized)
        );
        env.call(CURATOR, T0, &submit_inc).unwrap();

        // Anyone (STRANGER) can execute once expired.
        env.call(STRANGER, T0, &inc_tl).unwrap();
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call(
                        "timelock(bytes4)",
                        &[AbiArg::Bytes32(bytes4_to_word(sel_alloc))]
                    )
                    .unwrap()
                )
                .unwrap()
            ),
            u(3600)
        );

        // Submit setIsAllocator(ALLOCATOR, true): executable at T0 + 3600.
        let set_alloc = abi::encode_call(
            "setIsAllocator(address,bool)",
            &[AbiArg::Address(ALLOCATOR), AbiArg::Bool(true)],
        )
        .unwrap();
        let submit_alloc =
            abi::encode_call("submit(bytes)", &[AbiArg::Bytes(set_alloc.clone())]).unwrap();
        env.call(CURATOR, T0, &submit_alloc).unwrap();
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("executableAt(bytes)", &[AbiArg::Bytes(set_alloc.clone())])
                        .unwrap()
                )
                .unwrap()
            ),
            u(T0 + 3600)
        );

        // Sentinel can revoke (owner/stranger cannot).
        let revoke_alloc =
            abi::encode_call("revoke(bytes)", &[AbiArg::Bytes(set_alloc.clone())]).unwrap();
        assert_eq!(
            env.call(OWNER, T0, &revoke_alloc),
            Err(VaultError::Unauthorized)
        );
        env.call(SENTINEL, T0, &revoke_alloc).unwrap();
        assert_eq!(
            env.call(STRANGER, T0 + 3600, &set_alloc),
            Err(VaultError::DataNotTimelocked)
        );

        // Re-submit, verify TimelockNotExpired before T0+3600, then execute by STRANGER at T0+3600.
        env.call(CURATOR, T0, &submit_alloc).unwrap();
        assert_eq!(
            env.call(STRANGER, T0 + 3599, &set_alloc),
            Err(VaultError::TimelockNotExpired)
        );
        let exec_res = env
            .call_with_events(STRANGER, T0 + 3600, &set_alloc)
            .unwrap();
        assert_eq!(exec_res.events.len(), 2);
        assert_eq!(
            exec_res.events[0].topic0,
            event_topic0("Accept(bytes4,bytes)")
        );
        assert_eq!(
            exec_res.events[1].topic0,
            event_topic0("SetIsAllocator(address,bool)")
        );
        assert!(dec_bool(
            &env.call(
                STRANGER,
                T0 + 3600,
                &abi::encode_call("isAllocator(address)", &[AbiArg::Address(ALLOCATOR)]).unwrap()
            )
            .unwrap()
        ));

        // decreaseTimelock on sel_alloc inherits sel_alloc's 3600s delay!
        let dec_tl = abi::encode_call(
            "decreaseTimelock(bytes4,uint256)",
            &[
                AbiArg::Bytes32(bytes4_to_word(sel_alloc)),
                AbiArg::Uint(u(600)),
            ],
        )
        .unwrap();
        env.call(
            CURATOR,
            T0 + 3600,
            &abi::encode_call("submit(bytes)", &[AbiArg::Bytes(dec_tl.clone())]).unwrap(),
        )
        .unwrap();
        assert_eq!(
            env.call(STRANGER, T0 + 3600 + 3599, &dec_tl),
            Err(VaultError::TimelockNotExpired)
        );
        env.call(STRANGER, T0 + 3600 + 3600, &dec_tl).unwrap();
        assert_eq!(timelock::timelock(&env.storage, sel_alloc), u(600));

        // Abdicate sel_alloc and verify future execution fails with Abdicated.
        let abd = abi::encode_call(
            "abdicate(bytes4)",
            &[AbiArg::Bytes32(bytes4_to_word(sel_alloc))],
        )
        .unwrap();
        env.submit_and_exec(T0 + 7200, &abd).unwrap();
        assert!(dec_bool(
            &env.call(
                STRANGER,
                T0 + 7200,
                &abi::encode_call(
                    "abdicated(bytes4)",
                    &[AbiArg::Bytes32(bytes4_to_word(sel_alloc))]
                )
                .unwrap()
            )
            .unwrap()
        ));
        env.call(CURATOR, T0 + 7200, &submit_alloc).unwrap();
        assert_eq!(
            env.call(STRANGER, T0 + 7200 + 600, &set_alloc),
            Err(VaultError::Abdicated)
        );

        // Owner rotates curator & owner.
        env.call(
            OWNER,
            T0 + 8000,
            &abi::encode_call("setCurator(address)", &[AbiArg::Address(CURATOR_2)]).unwrap(),
        )
        .unwrap();
        env.call(
            OWNER,
            T0 + 8000,
            &abi::encode_call("setOwner(address)", &[AbiArg::Address(OWNER_2)]).unwrap(),
        )
        .unwrap();
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0 + 8000,
                    &abi::encode_call("owner()", &[]).unwrap()
                )
                .unwrap()
            ),
            OWNER_2
        );
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0 + 8000,
                    &abi::encode_call("curator()", &[]).unwrap()
                )
                .unwrap()
            ),
            CURATOR_2
        );
    }

    #[test]
    fn cap_fee_max_rate_and_penalty_setters_and_accrual_ordering() {
        let mut env = Env::new(18);
        let id_data = b"market-usdc-weth".to_vec();
        let id = crypto::keccak256(&id_data);

        // Appoint sentinel and allocator.
        env.call(
            OWNER,
            T0,
            &abi::encode_call(
                "setIsSentinel(address,bool)",
                &[AbiArg::Address(SENTINEL), AbiArg::Bool(true)],
            )
            .unwrap(),
        )
        .unwrap();
        let set_alloc = abi::encode_call(
            "setIsAllocator(address,bool)",
            &[AbiArg::Address(ALLOCATOR), AbiArg::Bool(true)],
        )
        .unwrap();
        env.submit_and_exec(T0, &set_alloc).unwrap();

        // Increase absolute & relative caps (timelocked), then decrease immediately via sentinel/curator.
        let inc_abs = abi::encode_call(
            "increaseAbsoluteCap(bytes,uint256)",
            &[AbiArg::Bytes(id_data.clone()), AbiArg::Uint(u(5_000))],
        )
        .unwrap();
        env.submit_and_exec(T0, &inc_abs).unwrap();
        let inc_rel = abi::encode_call(
            "increaseRelativeCap(bytes,uint256)",
            &[AbiArg::Bytes(id_data.clone()), AbiArg::Uint(U256::WAD)],
        )
        .unwrap();
        env.submit_and_exec(T0, &inc_rel).unwrap();

        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("absoluteCap(bytes32)", &[AbiArg::Bytes32(id)]).unwrap()
                )
                .unwrap()
            ),
            u(5_000)
        );
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("relativeCap(bytes32)", &[AbiArg::Bytes32(id)]).unwrap()
                )
                .unwrap()
            ),
            U256::WAD
        );

        let dec_abs = abi::encode_call(
            "decreaseAbsoluteCap(bytes,uint256)",
            &[AbiArg::Bytes(id_data.clone()), AbiArg::Uint(u(2_000))],
        )
        .unwrap();
        assert_eq!(env.call(OWNER, T0, &dec_abs), Err(VaultError::Unauthorized));
        assert_eq!(
            env.call(ALLOCATOR, T0, &dec_abs),
            Err(VaultError::Unauthorized)
        );
        env.call(SENTINEL, T0, &dec_abs).unwrap();
        assert_eq!(caps::absolute_cap(&env.storage, id), u(2_000));

        let dec_rel = abi::encode_call(
            "decreaseRelativeCap(bytes,uint256)",
            &[
                AbiArg::Bytes(id_data),
                AbiArg::Uint(U256::WAD.checked_div(u(2)).unwrap()),
            ],
        )
        .unwrap();
        env.call(CURATOR, T0, &dec_rel).unwrap();
        assert_eq!(
            caps::relative_cap(&env.storage, id),
            U256::WAD.checked_div(u(2)).unwrap()
        );

        // Fee setters enforce FeeInvariantBroken before accrual; setting recipients first succeeds.
        let bad_perf_fee = abi::encode_call(
            "setPerformanceFee(uint256)",
            &[AbiArg::Uint(u(100_000_000_000_000_000))],
        )
        .unwrap();
        assert_eq!(
            env.submit_and_exec(T0, &bad_perf_fee),
            Err(VaultError::FeeInvariantBroken)
        );

        let set_perf_rec = abi::encode_call(
            "setPerformanceFeeRecipient(address)",
            &[AbiArg::Address(FEE_RECIPIENT)],
        )
        .unwrap();
        let set_mgmt_rec = abi::encode_call(
            "setManagementFeeRecipient(address)",
            &[AbiArg::Address(FEE_RECIPIENT)],
        )
        .unwrap();
        env.submit_and_exec(T0, &set_perf_rec).unwrap();
        env.submit_and_exec(T0, &set_mgmt_rec).unwrap();

        // Because the failed execution above rolled back atomically, `bad_perf_fee`
        // (same calldata as `set_perf_fee`) remains pending and can be executed directly.
        let set_perf_fee = abi::encode_call(
            "setPerformanceFee(uint256)",
            &[AbiArg::Uint(u(100_000_000_000_000_000))], // 10%
        )
        .unwrap();
        let set_mgmt_fee = abi::encode_call(
            "setManagementFee(uint256)",
            &[AbiArg::Uint(fees::MAX_MANAGEMENT_FEE)],
        )
        .unwrap();
        env.call(STRANGER, T0, &set_perf_fee).unwrap();
        env.submit_and_exec(T0, &set_mgmt_fee).unwrap();

        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("performanceFee()", &[]).unwrap()
                )
                .unwrap()
            ),
            u(100_000_000_000_000_000)
        );
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("performanceFeeRecipient()", &[]).unwrap()
                )
                .unwrap()
            ),
            FEE_RECIPIENT
        );
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("managementFee()", &[]).unwrap()
                )
                .unwrap()
            ),
            fees::MAX_MANAGEMENT_FEE
        );
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("managementFeeRecipient()", &[]).unwrap()
                )
                .unwrap()
            ),
            FEE_RECIPIENT
        );

        // setMaxRate: allocator-only, bounded by MAX_MAX_RATE.
        let set_rate =
            abi::encode_call("setMaxRate(uint256)", &[AbiArg::Uint(fees::MAX_MAX_RATE)]).unwrap();
        assert_eq!(
            env.call(CURATOR, T0, &set_rate),
            Err(VaultError::Unauthorized)
        );
        env.call(ALLOCATOR, T0, &set_rate).unwrap();
        assert_eq!(
            dec_u256(
                &env.call(STRANGER, T0, &abi::encode_call("maxRate()", &[]).unwrap())
                    .unwrap()
            ),
            fees::MAX_MAX_RATE
        );

        // setForceDeallocatePenalty: timelocked, bounded by MAX_FORCE_DEALLOCATE_PENALTY.
        let too_high_pen = abi::encode_call(
            "setForceDeallocatePenalty(address,uint256)",
            &[
                AbiArg::Address(ADAPTER_A),
                AbiArg::Uint(
                    adapter::MAX_FORCE_DEALLOCATE_PENALTY
                        .checked_add(U256::ONE)
                        .unwrap(),
                ),
            ],
        )
        .unwrap();
        assert_eq!(
            env.submit_and_exec(T0, &too_high_pen),
            Err(VaultError::PenaltyTooHigh)
        );

        let set_pen = abi::encode_call(
            "setForceDeallocatePenalty(address,uint256)",
            &[
                AbiArg::Address(ADAPTER_A),
                AbiArg::Uint(u(10_000_000_000_000_000)), // 1%
            ],
        )
        .unwrap();
        env.submit_and_exec(T0, &set_pen).unwrap();
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call(
                        "forceDeallocatePenalty(address)",
                        &[AbiArg::Address(ADAPTER_A)]
                    )
                    .unwrap()
                )
                .unwrap()
            ),
            u(10_000_000_000_000_000)
        );
    }

    #[test]
    fn adapter_add_remove_and_retroactive_registry_enforcement() {
        let mut env = Env::new(18);

        let add_a = abi::encode_call("addAdapter(address)", &[AbiArg::Address(ADAPTER_A)]).unwrap();
        let add_b = abi::encode_call("addAdapter(address)", &[AbiArg::Address(ADAPTER_B)]).unwrap();
        let rem_a =
            abi::encode_call("removeAdapter(address)", &[AbiArg::Address(ADAPTER_A)]).unwrap();

        // Add A and B while registry is disabled (0).
        env.submit_and_exec(T0, &add_a).unwrap();
        env.submit_and_exec(T0, &add_b).unwrap();
        // Idempotent duplicate add succeeds per VaultV2.sol without duplicating list entry.
        env.submit_and_exec(T0, &add_a).unwrap();

        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("adaptersLength()", &[]).unwrap()
                )
                .unwrap()
            ),
            u(2)
        );
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("adapters(uint256)", &[AbiArg::Uint(u(0))]).unwrap()
                )
                .unwrap()
            ),
            ADAPTER_A
        );
        assert!(dec_bool(
            &env.call(
                STRANGER,
                T0,
                &abi::encode_call("isAdapter(address)", &[AbiArg::Address(ADAPTER_B)]).unwrap()
            )
            .unwrap()
        ));

        // Retroactive registry check fails when ADAPTER_B is missing from registry.
        env.registry.register(ADAPTER_A);
        let set_reg = abi::encode_call(
            "setAdapterRegistry(address)",
            &[AbiArg::Address(REGISTRY_ADDR)],
        )
        .unwrap();
        assert_eq!(
            env.submit_and_exec(T0, &set_reg),
            Err(VaultError::NotInAdapterRegistry)
        );

        // Register ADAPTER_B and retry execution directly (failed execution kept it pending).
        env.registry.register(ADAPTER_B);
        env.call(STRANGER, T0, &set_reg).unwrap();
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("adapterRegistry()", &[]).unwrap()
                )
                .unwrap()
            ),
            REGISTRY_ADDR
        );

        // Adding unregistered adapter fails with NotInAdapterRegistry.
        let add_unreg =
            abi::encode_call("addAdapter(address)", &[AbiArg::Address(STRANGER)]).unwrap();
        assert_eq!(
            env.submit_and_exec(T0, &add_unreg),
            Err(VaultError::NotInAdapterRegistry)
        );

        // Remove ADAPTER_A -> swap-remove moves ADAPTER_B to index 0; removing again is no-op.
        env.submit_and_exec(T0, &rem_a).unwrap();
        env.submit_and_exec(T0, &rem_a).unwrap();
        assert_eq!(adapter::adapters_len(&env.storage), 1);
        assert_eq!(adapter::adapter_at(&env.storage, 0), Ok(ADAPTER_B));
        assert!(!adapter::is_adapter(&env.storage, ADAPTER_A));
    }

    #[test]
    fn allocate_deallocate_liquidity_shortfall_and_force_deallocate() {
        let mut env = Env::new(18);
        let id_data = b"pool-a".to_vec();
        let id = crypto::keccak256(&id_data);

        // Setup roles, adapter, caps, penalty.
        env.call(
            OWNER,
            T0,
            &abi::encode_call(
                "setIsSentinel(address,bool)",
                &[AbiArg::Address(SENTINEL), AbiArg::Bool(true)],
            )
            .unwrap(),
        )
        .unwrap();
        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "setIsAllocator(address,bool)",
                &[AbiArg::Address(ALLOCATOR), AbiArg::Bool(true)],
            )
            .unwrap(),
        )
        .unwrap();
        env.submit_and_exec(
            T0,
            &abi::encode_call("addAdapter(address)", &[AbiArg::Address(ADAPTER_A)]).unwrap(),
        )
        .unwrap();
        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "increaseAbsoluteCap(bytes,uint256)",
                &[AbiArg::Bytes(id_data.clone()), AbiArg::Uint(u(10_000))],
            )
            .unwrap(),
        )
        .unwrap();
        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "increaseRelativeCap(bytes,uint256)",
                &[AbiArg::Bytes(id_data), AbiArg::Uint(U256::WAD)],
            )
            .unwrap(),
        )
        .unwrap();
        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "setForceDeallocatePenalty(address,uint256)",
                &[
                    AbiArg::Address(ADAPTER_A),
                    AbiArg::Uint(u(10_000_000_000_000_000)), // 1%
                ],
            )
            .unwrap(),
        )
        .unwrap();

        // Configure adapter and seed ALICE with 1_000 assets.
        env.adapters
            .configure_adapter(ADAPTER_A, vec![id], U256::ZERO, i(600))
            .unwrap();
        env.asset.mint(ALICE, u(1_000)).unwrap();
        env.asset.set_allowance(ALICE, VAULT, U256::MAX);
        env.asset.set_allowance(ADAPTER_A, VAULT, U256::MAX);

        // ALICE deposits 1_000 (stays idle initially).
        env.call(
            ALICE,
            T0,
            &abi::encode_call(
                "deposit(uint256,address)",
                &[AbiArg::Uint(u(1_000)), AbiArg::Address(ALICE)],
            )
            .unwrap(),
        )
        .unwrap();
        erc4626::clear_first_total_assets(&mut env.storage);

        // Allocator allocates 600 to ADAPTER_A (stranger/sentinel rejected).
        let alloc_call = abi::encode_call(
            "allocate(address,bytes,uint256)",
            &[
                AbiArg::Address(ADAPTER_A),
                AbiArg::Bytes(b"ctx".to_vec()),
                AbiArg::Uint(u(600)),
            ],
        )
        .unwrap();
        assert_eq!(
            env.call(SENTINEL, T0, &alloc_call),
            Err(VaultError::Unauthorized)
        );
        let alloc_res = env.call_with_events(ALLOCATOR, T0, &alloc_call).unwrap();
        assert_eq!(alloc_res.events.len(), 2);
        assert_eq!(
            alloc_res.events[0].topic0,
            event_topic0("AccrueInterest(uint256,uint256,uint256,uint256)")
        );
        assert_eq!(
            alloc_res.events[1].topic0,
            event_topic0("Allocate(address,address,uint256,bytes32[],int256)")
        );
        assert_eq!(env.asset.raw_balance(VAULT), u(400));
        assert_eq!(env.asset.raw_balance(ADAPTER_A), u(600));
        env.adapters.set_real_assets(ADAPTER_A, u(600)).unwrap();
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("allocation(bytes32)", &[AbiArg::Bytes32(id)]).unwrap()
                )
                .unwrap()
            ),
            u(600)
        );
        assert_eq!(
            dec_u256(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("firstTotalAssets()", &[]).unwrap()
                )
                .unwrap()
            ),
            u(1_000)
        );

        // Sentinel deallocates 100 back to vault.
        env.adapters
            .set_allocation_delta(ADAPTER_A, i(-100))
            .unwrap();
        let dealloc_call = abi::encode_call(
            "deallocate(address,bytes,uint256)",
            &[
                AbiArg::Address(ADAPTER_A),
                AbiArg::Bytes(b"ctx".to_vec()),
                AbiArg::Uint(u(100)),
            ],
        )
        .unwrap();
        assert_eq!(
            env.call(STRANGER, T0, &dealloc_call),
            Err(VaultError::Unauthorized)
        );
        env.call(SENTINEL, T0, &dealloc_call).unwrap();
        env.adapters.set_real_assets(ADAPTER_A, u(500)).unwrap();
        assert_eq!(env.asset.raw_balance(VAULT), u(500));
        assert_eq!(caps::allocation(&env.storage, id), u(500));

        // Configure liquidity adapter and withdraw 700 (500 idle + 200 shortfall from ADAPTER_A).
        let set_liq = abi::encode_call(
            "setLiquidityAdapterAndData(address,bytes)",
            &[AbiArg::Address(ADAPTER_A), AbiArg::Bytes(b"liq".to_vec())],
        )
        .unwrap();
        env.call(ALLOCATOR, T0, &set_liq).unwrap();
        assert_eq!(
            dec_addr(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("liquidityAdapter()", &[]).unwrap()
                )
                .unwrap()
            ),
            ADAPTER_A
        );
        assert_eq!(
            dec_bytes(
                &env.call(
                    STRANGER,
                    T0,
                    &abi::encode_call("liquidityData()", &[]).unwrap()
                )
                .unwrap()
            ),
            b"liq"
        );

        env.adapters
            .set_allocation_delta(ADAPTER_A, i(-200))
            .unwrap();
        let wd_700 = abi::encode_call(
            "withdraw(uint256,address,address)",
            &[
                AbiArg::Uint(u(700)),
                AbiArg::Address(ALICE),
                AbiArg::Address(ALICE),
            ],
        )
        .unwrap();
        env.call(ALICE, T0, &wd_700).unwrap();
        env.adapters.set_real_assets(ADAPTER_A, u(300)).unwrap();
        assert_eq!(env.asset.raw_balance(ALICE), u(700));
        assert_eq!(env.asset.raw_balance(VAULT), U256::ZERO);
        assert_eq!(env.asset.raw_balance(ADAPTER_A), u(300));
        assert_eq!(caps::allocation(&env.storage, id), u(300));

        // Permissionless forceDeallocate of 100 by ALICE (1% penalty = 1 asset burned as penalty shares).
        erc4626::clear_first_total_assets(&mut env.storage);
        env.adapters
            .set_allocation_delta(ADAPTER_A, i(-100))
            .unwrap();
        let fd_call = abi::encode_call(
            "forceDeallocate(address,bytes,uint256,address)",
            &[
                AbiArg::Address(ADAPTER_A),
                AbiArg::Bytes(b"fd".to_vec()),
                AbiArg::Uint(u(100)),
                AbiArg::Address(ALICE),
            ],
        )
        .unwrap();
        let fd_res = env.call_with_events(ALICE, T0, &fd_call).unwrap();
        let penalty_shares = dec_u256(&fd_res.output);
        assert!(penalty_shares > U256::ZERO);
        assert_eq!(
            fd_res.events[0].topic0,
            event_topic0("ForceDeallocate(address,address,uint256,address,bytes32[],uint256)")
        );
        assert_eq!(env.asset.raw_balance(VAULT), u(100));
        assert_eq!(caps::allocation(&env.storage, id), u(200));
    }

    #[test]
    fn multicall_success_and_atomic_storage_rollback() {
        let mut env = Env::new(18);

        let set_alloc = abi::encode_call(
            "setIsAllocator(address,bool)",
            &[AbiArg::Address(ALLOCATOR), AbiArg::Bool(true)],
        )
        .unwrap();
        let submit_alloc =
            abi::encode_call("submit(bytes)", &[AbiArg::Bytes(set_alloc.clone())]).unwrap();
        let add_a = abi::encode_call("addAdapter(address)", &[AbiArg::Address(ADAPTER_A)]).unwrap();
        let submit_add_a =
            abi::encode_call("submit(bytes)", &[AbiArg::Bytes(add_a.clone())]).unwrap();

        // Successful batch: submit + execute two timelocked actions in a single multicall.
        let batch_ok = abi::encode_call(
            "multicall(bytes[])",
            &[AbiArg::BytesArray(vec![
                submit_alloc,
                set_alloc,
                submit_add_a,
                add_a,
            ])],
        )
        .unwrap();
        let res = env.call_with_events(CURATOR, T0, &batch_ok).unwrap();
        assert!(res.output.is_empty());
        assert_eq!(res.events.len(), 6); // 2x (Submit + Accept + Action)
        assert!(authority::is_allocator(&env.storage, ALLOCATOR));
        assert!(adapter::is_adapter(&env.storage, ADAPTER_A));

        // Failing batch: valid mutation followed by unauthorized owner call -> full storage rollback.
        let add_b = abi::encode_call("addAdapter(address)", &[AbiArg::Address(ADAPTER_B)]).unwrap();
        let submit_add_b =
            abi::encode_call("submit(bytes)", &[AbiArg::Bytes(add_b.clone())]).unwrap();
        let illegal_set_owner =
            abi::encode_call("setOwner(address)", &[AbiArg::Address(CURATOR)]).unwrap();
        let batch_fail = abi::encode_call(
            "multicall(bytes[])",
            &[AbiArg::BytesArray(vec![
                submit_add_b,
                add_b,
                illegal_set_owner,
            ])],
        )
        .unwrap();

        let snapshot = env.storage.clone();
        assert_eq!(
            env.call(CURATOR, T0, &batch_fail),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(env.storage, snapshot);
        assert!(!adapter::is_adapter(&env.storage, ADAPTER_B));
    }

    #[test]
    fn unsupported_selector_malformed_calldata_and_dispatch_tx_reset() {
        let mut env = Env::new(18);
        env.asset.mint(ALICE, u(500)).unwrap();
        env.asset.set_allowance(ALICE, VAULT, U256::MAX);

        // Short calldata (< 4 bytes), unaligned calldata, and unknown selector.
        assert_eq!(env.call(STRANGER, T0, &[]), Err(VaultError::InvalidInput));
        assert_eq!(
            env.call(STRANGER, T0, &[0x01, 0x02, 0x03]),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            env.call(STRANGER, T0, &[0xde, 0xad, 0xbe, 0xef, 0x00]),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            env.call(STRANGER, T0, &[0xde, 0xad, 0xbe, 0xef]),
            Err(VaultError::InvalidInput)
        );

        // Non-canonical bytes4 (non-zero trailing byte) rejected.
        let mut bad_b4 = [0u8; 32];
        bad_b4[0..4].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        bad_b4[31] = 1;
        let bad_tl_call = abi::encode_call("timelock(bytes4)", &[AbiArg::Bytes32(bad_b4)]).unwrap();
        assert_eq!(
            env.call(STRANGER, T0, &bad_tl_call),
            Err(VaultError::InvalidInput)
        );

        // Non-canonical uint8 (v = 256) in permit rejected.
        let bad_v_permit = abi::encode_call(
            "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
            &[
                AbiArg::Address(ALICE),
                AbiArg::Address(BOB),
                AbiArg::Uint(u(1)),
                AbiArg::Uint(u(T0 + 10)),
                AbiArg::Uint(u(256)),
                AbiArg::Bytes32([1u8; 32]),
                AbiArg::Bytes32([2u8; 32]),
            ],
        )
        .unwrap();
        assert_eq!(
            env.call(STRANGER, T0, &bad_v_permit),
            Err(VaultError::InvalidInput)
        );

        // dispatch_tx automatically clears transient firstTotalAssets after deposit.
        let dep_call = abi::encode_call(
            "deposit(uint256,address)",
            &[AbiArg::Uint(u(500)), AbiArg::Address(ALICE)],
        )
        .unwrap();
        let tx_res = dispatch_tx(
            &mut env.storage,
            &mut env.asset,
            &mut env.adapters,
            &env.registry,
            &env.gates,
            &mut env.precompiles,
            &ctx(ALICE, T0),
            &dep_call,
        )
        .unwrap();
        assert!(dec_u256(&tx_res.output) > U256::ZERO);
        assert_eq!(caps::first_total_assets(&env.storage), U256::ZERO);

        // accrueInterest() latches firstTotalAssets, and accrueInterestView() returns 3 words.
        env.call(
            STRANGER,
            T0 + 10,
            &abi::encode_call("accrueInterest()", &[]).unwrap(),
        )
        .unwrap();
        assert_eq!(caps::first_total_assets(&env.storage), u(500));
        let view_bytes = env
            .call(
                STRANGER,
                T0 + 10,
                &abi::encode_call("accrueInterestView()", &[]).unwrap(),
            )
            .unwrap();
        let mut vr = AbiReader::new(&view_bytes).unwrap();
        assert_eq!(vr.read_u256().unwrap(), u(500));
        assert_eq!(vr.read_u256().unwrap(), U256::ZERO);
        assert_eq!(vr.read_u256().unwrap(), U256::ZERO);
    }

    #[test]
    fn post_submit_curator_renunciation_and_nested_multicall_depth_bound() {
        let mut env = Env::new(18);

        // Submit setIsAllocator, then owner renounces curator to address(0).
        // Per VaultV2.sol, the submitted action remains executable via timelocked().
        let set_alloc = abi::encode_call(
            "setIsAllocator(address,bool)",
            &[AbiArg::Address(ALLOCATOR), AbiArg::Bool(true)],
        )
        .unwrap();
        env.call(
            CURATOR,
            T0,
            &abi::encode_call("submit(bytes)", &[AbiArg::Bytes(set_alloc.clone())]).unwrap(),
        )
        .unwrap();
        env.call(
            OWNER,
            T0,
            &abi::encode_call("setCurator(address)", &[AbiArg::Address(ZERO_ADDRESS)]).unwrap(),
        )
        .unwrap();
        env.call(STRANGER, T0, &set_alloc).unwrap();
        assert!(authority::is_allocator(&env.storage, ALLOCATOR));

        // Nested multicall exceeding MAX_MULTICALL_DEPTH is rejected cleanly without stack overflow.
        let mut nested = abi::encode_call("owner()", &[]).unwrap();
        for _ in 0..=MAX_MULTICALL_DEPTH {
            nested = abi::encode_call("multicall(bytes[])", &[AbiArg::BytesArray(vec![nested])])
                .unwrap();
        }
        assert_eq!(
            env.call(STRANGER, T0, &nested),
            Err(VaultError::InvalidInput)
        );
    }

    #[test]
    fn allocate_cap_breach_and_no_liquidity_adapter_shortfall_are_atomic() {
        let mut env = Env::new(18);
        let id_data = b"capped-market".to_vec();
        let id = crypto::keccak256(&id_data);

        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "setIsAllocator(address,bool)",
                &[AbiArg::Address(ALLOCATOR), AbiArg::Bool(true)],
            )
            .unwrap(),
        )
        .unwrap();
        env.submit_and_exec(
            T0,
            &abi::encode_call("addAdapter(address)", &[AbiArg::Address(ADAPTER_A)]).unwrap(),
        )
        .unwrap();
        // Absolute cap = 500, relative cap = 40% (0.4 WAD).
        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "increaseAbsoluteCap(bytes,uint256)",
                &[AbiArg::Bytes(id_data.clone()), AbiArg::Uint(u(500))],
            )
            .unwrap(),
        )
        .unwrap();
        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "increaseRelativeCap(bytes,uint256)",
                &[
                    AbiArg::Bytes(id_data),
                    AbiArg::Uint(u(400_000_000_000_000_000)),
                ],
            )
            .unwrap(),
        )
        .unwrap();

        env.adapters
            .configure_adapter(ADAPTER_A, vec![id], U256::ZERO, i(450))
            .unwrap();
        env.asset.mint(ALICE, u(1_000)).unwrap();
        env.asset.set_allowance(ALICE, VAULT, U256::MAX);
        env.call(
            ALICE,
            T0,
            &abi::encode_call(
                "deposit(uint256,address)",
                &[AbiArg::Uint(u(1_000)), AbiArg::Address(ALICE)],
            )
            .unwrap(),
        )
        .unwrap();
        erc4626::clear_first_total_assets(&mut env.storage);

        // Exceeding relative cap (450 > 40% of 1000) fails cleanly without transferring assets.
        let alloc_450 = abi::encode_call(
            "allocate(address,bytes,uint256)",
            &[
                AbiArg::Address(ADAPTER_A),
                AbiArg::Bytes(Vec::new()),
                AbiArg::Uint(u(450)),
            ],
        )
        .unwrap();
        let store_before = env.storage.clone();
        assert_eq!(
            env.call(ALLOCATOR, T0, &alloc_450),
            Err(VaultError::RelativeCapExceeded)
        );
        assert_eq!(env.storage, store_before);
        assert_eq!(env.asset.raw_balance(VAULT), u(1_000));
        assert_eq!(env.asset.raw_balance(ADAPTER_A), U256::ZERO);

        // Allocate 400 succeeds; vault now holds 600 idle and 400 in ADAPTER_A (no liquidityAdapter).
        env.adapters
            .set_allocation_delta(ADAPTER_A, i(400))
            .unwrap();
        let alloc_400 = abi::encode_call(
            "allocate(address,bytes,uint256)",
            &[
                AbiArg::Address(ADAPTER_A),
                AbiArg::Bytes(Vec::new()),
                AbiArg::Uint(u(400)),
            ],
        )
        .unwrap();
        env.call(ALLOCATOR, T0, &alloc_400).unwrap();
        env.adapters.set_real_assets(ADAPTER_A, u(400)).unwrap();

        // Withdraw 700 (> 600 idle) with liquidityAdapter == 0 fails with InsufficientBalance atomically.
        let wd_700 = abi::encode_call(
            "withdraw(uint256,address,address)",
            &[
                AbiArg::Uint(u(700)),
                AbiArg::Address(ALICE),
                AbiArg::Address(ALICE),
            ],
        )
        .unwrap();
        let before_wd = env.storage.clone();
        assert_eq!(
            env.call(ALICE, T0, &wd_700),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(env.storage, before_wd);
        assert_eq!(env.asset.raw_balance(VAULT), u(600));
    }

    #[test]
    fn fee_setter_accrues_with_old_parameters_and_dyn_ports_dispatch() {
        let mut env = Env::new(18);
        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "setIsAllocator(address,bool)",
                &[AbiArg::Address(ALLOCATOR), AbiArg::Bool(true)],
            )
            .unwrap(),
        )
        .unwrap();
        env.submit_and_exec(
            T0,
            &abi::encode_call("addAdapter(address)", &[AbiArg::Address(ADAPTER_A)]).unwrap(),
        )
        .unwrap();
        env.adapters
            .configure_adapter(ADAPTER_A, vec![[1u8; 32]], U256::ZERO, I256::ZERO)
            .unwrap();
        env.call(
            ALLOCATOR,
            T0,
            &abi::encode_call("setMaxRate(uint256)", &[AbiArg::Uint(fees::MAX_MAX_RATE)]).unwrap(),
        )
        .unwrap();

        // Deposit 1_000_000, clear transient latch, set 10% performance fee, then earn 100_000 interest.
        env.asset.mint(ALICE, u(1_000_000)).unwrap();
        env.asset.set_allowance(ALICE, VAULT, U256::MAX);
        env.call(
            ALICE,
            T0,
            &abi::encode_call(
                "deposit(uint256,address)",
                &[AbiArg::Uint(u(1_000_000)), AbiArg::Address(ALICE)],
            )
            .unwrap(),
        )
        .unwrap();
        erc4626::clear_first_total_assets(&mut env.storage);

        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "setPerformanceFeeRecipient(address)",
                &[AbiArg::Address(FEE_RECIPIENT)],
            )
            .unwrap(),
        )
        .unwrap();
        env.submit_and_exec(
            T0,
            &abi::encode_call(
                "setPerformanceFee(uint256)",
                &[AbiArg::Uint(u(100_000_000_000_000_000))], // 10%
            )
            .unwrap(),
        )
        .unwrap();
        erc4626::clear_first_total_assets(&mut env.storage);

        // Adapter reports +100_000 interest at T0 + 30 days (within 200% APR maxRate cap);
        // lowering fee to 0% must accrue full +100_000 with the OLD 10% fee first.
        env.adapters.set_real_assets(ADAPTER_A, u(100_000)).unwrap();
        let t1 = T0 + 30 * 86_400;
        let zero_fee =
            abi::encode_call("setPerformanceFee(uint256)", &[AbiArg::Uint(U256::ZERO)]).unwrap();
        let res = env.submit_and_exec(t1, &zero_fee).unwrap();
        assert_eq!(res.events.len(), 3); // Accept, AccrueInterest, SetPerformanceFee
        assert_eq!(res.events[0].topic0, event_topic0("Accept(bytes4,bytes)"));
        assert_eq!(
            res.events[1].topic0,
            event_topic0("AccrueInterest(uint256,uint256,uint256,uint256)")
        );
        assert_eq!(
            res.events[2].topic0,
            event_topic0("SetPerformanceFee(uint256)")
        );
        assert!(share_token::balance_of(&env.storage, FEE_RECIPIENT) > U256::ZERO);
        assert_eq!(fees::performance_fee(&env.storage), U256::ZERO);

        // Verify dyn trait-object dispatch works across all six port traits.
        let s_dyn: &mut dyn VaultStorage = &mut env.storage;
        let a_dyn: &mut dyn AssetPort = &mut env.asset;
        let p_dyn: &mut dyn AdapterPort = &mut env.adapters;
        let r_dyn: &dyn AdapterRegistryPort = &env.registry;
        let g_dyn: &dyn GatePredicatePort = &env.gates;
        let c_dyn: &mut dyn PrecompilePort = &mut env.precompiles;
        let out = dispatch(
            s_dyn,
            a_dyn,
            p_dyn,
            r_dyn,
            g_dyn,
            c_dyn,
            &ctx(STRANGER, t1),
            &abi::encode_call("totalAssets()", &[]).unwrap(),
        )
        .unwrap();
        assert_eq!(dec_u256(&out), u(1_100_000));
    }
}
