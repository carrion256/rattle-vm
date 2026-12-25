//! Periphery whitelist gate kernels for the Morpho Vault V2 reference suite.
//!
//! Mirrors Morpho Vault V2's two EIP-712 whitelist gate contracts:
//!
//! - [`receive_shares`] (`WhitelistReceiveSharesGate.sol`,
//!   `IWhitelistReceiveSharesGate.sol`) — controls `canReceiveShares(account)`
//!   via `isWhitelisted[account]`.
//! - [`send_assets`] (`WhitelistSendAssetsGate.sol`,
//!   `IWhitelistSendAssetsGate.sol`) — controls `canSendAssets(account)` via
//!   `isWhitelisted[isIntermediary[account] ? IIntermediary(account).initiator() : account]`.
//!
//! # Trust boundary and Solidity alignment
//!
//! This module is pure `no_std + alloc`, `unsafe`-free, panic-free
//! deterministic state management over [`VaultStorage`], [`PrecompilePort`],
//! and [`IntermediaryPort`]. Both gates share identical role, nonce, and
//! EIP-712 signature semantics while keeping isolated storage namespaces
//! ([`MODULE_RECEIVE_SHARES`] and [`MODULE_SEND_ASSETS`]):
//!
//! - **Roles**: [`initialize`] models each gate's one-shot constructor
//!   (`constructor(address _roleSetter)`), setting `roleSetter` without
//!   implicitly granting `isWhitelister`. Only `roleSetter` may call
//!   `set_role_setter` and `set_is_whitelister`. Only a whitelister may call
//!   `set_is_whitelisted` and (on the send-assets gate) `set_is_intermediary`.
//! - **Zero-address and no-op rules**: Following the Solidity sources ("No-ops
//!   are allowed. Zero checks are not systematically performed."), target
//!   arguments (`_roleSetter` in `initialize`, `new_role_setter`, `account`,
//!   `intermediary`) are not zero-checked and no-op writes succeed. Caller
//!   authorization checks reject `ZERO_ADDRESS` with [`VaultError::Unauthorized`]
//!   so an uninitialized or renounced `roleSetter` slot can never authenticate
//!   `[0u8; 20]`.
//! - **EIP-712 signatures**: `set_is_whitelisted_with_sig` uses
//!   `DOMAIN_TYPEHASH` from `ConstantsLib.sol` and
//!   `SET_IS_WHITELISTED_TYPEHASH` from the gate interfaces, dynamically
//!   computing `DOMAIN_SEPARATOR(chain_id, contract_address)` on every call.
//!   Enforces `deadline >= now`, checks `nonce + 1` for 256-bit overflow before
//!   recovery, recovers via `ecrecover` (without EIP-2 low-`s` restriction,
//!   matching Solidity's `@dev Signature malleability is not explicitly
//!   prevented but it is not a problem thanks to the nonce`), requires
//!   `recovered != ZERO_ADDRESS && recovered == whitelister && is_whitelister[recovered]`,
//!   and commits the incremented nonce and whitelist flag only after all checks
//!   succeed (mirroring Solidity revert atomicity).
//! - **Error mapping**: Solidity custom errors map to [`VaultError`] variants:
//!   - `NotRoleSetter()` / `NotWhitelister()` -> [`VaultError::Unauthorized`]
//!   - `DeadlineExpired()` -> [`VaultError::PermitDeadlineExpired`]
//!   - `InvalidSigner()` -> [`VaultError::InvalidSigner`]
//!   - `nonces[whitelister][account]++` overflow -> [`VaultError::ArithmeticOverflow`]
//! - **Out of scope**: Solidity `multicall(bytes[] calldata)` delegatecall
//!   dispatch belongs to an outer router, not this storage kernel.
//! - **Gate ports**: [`WhitelistReceiveSharesPort`], [`WhitelistSendAssetsPort`],
//!   and [`WhitelistGatesPort`] implement [`GatePredicatePort`] so these
//!   kernels plug directly into [`crate::gates`].

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::abi::{encode_arguments, AbiArg};
use crate::crypto::{keccak256, PrecompilePort, SoftwarePrecompile};
use crate::gates::GatePredicatePort;
use crate::storage_codec::{
    get_address, get_bool, get_bytes32, map_key, pair_map_key, put_address, put_bool, put_bytes32,
    scalar_key, VaultStorage,
};
use crate::types::{ensure, Address, Bytes32, VaultError, VaultResult};
use crate::u256::U256;

/// Storage namespace for the `WhitelistReceiveSharesGate` kernel.
pub const MODULE_RECEIVE_SHARES: &str = "whitelist_receive_shares";

/// Storage namespace for the `WhitelistSendAssetsGate` kernel.
pub const MODULE_SEND_ASSETS: &str = "whitelist_send_assets";

/// EIP-712 domain type string from `src/libraries/ConstantsLib.sol`.
pub const DOMAIN_TYPEHASH_PREIMAGE: &str =
    "EIP712Domain(uint256 chainId,address verifyingContract)";

/// EIP-712 struct type string from `IWhitelistReceiveSharesGate.sol` and
/// `IWhitelistSendAssetsGate.sol`.
pub const SET_IS_WHITELISTED_TYPEHASH_PREIMAGE: &str =
    "SetIsWhitelisted(address whitelister,address account,bool newIsWhitelisted,uint256 nonce,uint256 deadline)";

const ZERO_ADDRESS: Address = [0u8; 20];

const FIELD_INITIALIZED: &str = "initialized";
const FIELD_ROLE_SETTER: &str = "role_setter";
const FIELD_IS_WHITELISTER: &str = "is_whitelister";
const FIELD_IS_WHITELISTED: &str = "is_whitelisted";
const FIELD_IS_INTERMEDIARY: &str = "is_intermediary";
const FIELD_NONCES: &str = "nonces";

/// Identifies which periphery whitelist gate storage namespace to operate on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhitelistGateKind {
    ReceiveShares,
    SendAssets,
}

impl WhitelistGateKind {
    /// Returns the deterministic storage namespace for this gate kind.
    pub const fn module(self) -> &'static str {
        match self {
            Self::ReceiveShares => MODULE_RECEIVE_SHARES,
            Self::SendAssets => MODULE_SEND_ASSETS,
        }
    }
}

/// Computes `DOMAIN_TYPEHASH = keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`
/// (`ConstantsLib.sol`).
pub fn domain_typehash() -> Bytes32 {
    keccak256(DOMAIN_TYPEHASH_PREIMAGE.as_bytes())
}

/// Computes `SET_IS_WHITELISTED_TYPEHASH = keccak256("SetIsWhitelisted(address whitelister,address account,bool newIsWhitelisted,uint256 nonce,uint256 deadline)")`.
pub fn set_is_whitelisted_typehash() -> Bytes32 {
    keccak256(SET_IS_WHITELISTED_TYPEHASH_PREIMAGE.as_bytes())
}

/// Computes `DOMAIN_SEPARATOR() = keccak256(abi.encode(DOMAIN_TYPEHASH, chainId, verifyingContract))`.
pub fn domain_separator(chain_id: U256, contract_address: Address) -> VaultResult<Bytes32> {
    let mut precompile = SoftwarePrecompile;
    domain_separator_with_port(&mut precompile, chain_id, contract_address)
}

fn domain_separator_with_port<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    chain_id: U256,
    contract_address: Address,
) -> VaultResult<Bytes32> {
    let typehash = precompile.keccak256(DOMAIN_TYPEHASH_PREIMAGE.as_bytes());
    let encoded = encode_arguments(&[
        AbiArg::Bytes32(typehash),
        AbiArg::Uint(chain_id),
        AbiArg::Address(contract_address),
    ])?;
    Ok(precompile.keccak256(&encoded))
}

/// Computes `hashStruct = keccak256(abi.encode(SET_IS_WHITELISTED_TYPEHASH, whitelister, account, newIsWhitelisted, nonce, deadline))`.
pub fn hash_set_is_whitelisted_struct(
    whitelister: Address,
    account: Address,
    new_is_whitelisted: bool,
    nonce: U256,
    deadline: U256,
) -> VaultResult<Bytes32> {
    let mut precompile = SoftwarePrecompile;
    hash_set_is_whitelisted_struct_with_port(
        &mut precompile,
        whitelister,
        account,
        new_is_whitelisted,
        nonce,
        deadline,
    )
}

fn hash_set_is_whitelisted_struct_with_port<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    whitelister: Address,
    account: Address,
    new_is_whitelisted: bool,
    nonce: U256,
    deadline: U256,
) -> VaultResult<Bytes32> {
    let typehash = precompile.keccak256(SET_IS_WHITELISTED_TYPEHASH_PREIMAGE.as_bytes());
    let encoded = encode_arguments(&[
        AbiArg::Bytes32(typehash),
        AbiArg::Address(whitelister),
        AbiArg::Address(account),
        AbiArg::Bool(new_is_whitelisted),
        AbiArg::Uint(nonce),
        AbiArg::Uint(deadline),
    ])?;
    Ok(precompile.keccak256(&encoded))
}

/// Computes `keccak256(abi.encodePacked("\x19\x01", domain_separator, hash_struct))`.
pub fn eip712_digest(domain_sep: Bytes32, hash_struct: Bytes32) -> Bytes32 {
    let mut precompile = SoftwarePrecompile;
    eip712_digest_with_port(&mut precompile, domain_sep, hash_struct)
}

fn eip712_digest_with_port<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    domain_sep: Bytes32,
    hash_struct: Bytes32,
) -> Bytes32 {
    let mut payload = [0u8; 66];
    payload[0] = 0x19;
    payload[1] = 0x01;
    payload[2..34].copy_from_slice(&domain_sep);
    payload[34..66].copy_from_slice(&hash_struct);
    precompile.keccak256(&payload)
}

/// Host port for `IIntermediary(account).initiator()` used by
/// `WhitelistSendAssetsGate.canSendAssets`.
///
/// Implementations are called only when `is_intermediary[account]` is `true`.
/// Returning `Err(_)` models an intermediary contract reverting on
/// `initiator()`.
pub trait IntermediaryPort {
    /// Evaluates `IIntermediary(intermediary).initiator()`.
    fn initiator(&self, intermediary: Address) -> VaultResult<Address>;
}

/// Deterministic [`IntermediaryPort`] for setups with no trusted
/// intermediaries.
///
/// Any invocation fails with [`VaultError::AdapterFailure`]; non-intermediary
/// accounts never invoke the port.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NoIntermediaries;

static NO_INTERMEDIARIES: NoIntermediaries = NoIntermediaries;

impl IntermediaryPort for NoIntermediaries {
    fn initiator(&self, _intermediary: Address) -> VaultResult<Address> {
        Err(VaultError::AdapterFailure)
    }
}

/// Deterministic in-memory [`IntermediaryPort`] backed by a [`BTreeMap`].
///
/// Supports configuring live `initiator()` return addresses as well as
/// explicitly reverting intermediaries for negative testing.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MemoryIntermediaryPort {
    initiators: BTreeMap<Address, VaultResult<Address>>,
}

impl MemoryIntermediaryPort {
    /// Creates an empty in-memory intermediary map.
    pub fn new() -> Self {
        Self {
            initiators: BTreeMap::new(),
        }
    }

    /// Configures `intermediary.initiator()` to return `Ok(initiator)`.
    pub fn set_initiator(&mut self, intermediary: Address, initiator: Address) {
        self.initiators.insert(intermediary, Ok(initiator));
    }

    /// Configures `intermediary.initiator()` to fail with `error` (modeling a
    /// reverting `IIntermediary.initiator()` call).
    pub fn set_reverting(&mut self, intermediary: Address, error: VaultError) {
        self.initiators.insert(intermediary, Err(error));
    }

    /// Removes any configured entry for `intermediary`.
    pub fn remove(&mut self, intermediary: Address) {
        self.initiators.remove(&intermediary);
    }
}

impl IntermediaryPort for MemoryIntermediaryPort {
    fn initiator(&self, intermediary: Address) -> VaultResult<Address> {
        match self.initiators.get(&intermediary) {
            Some(result) => *result,
            None => Err(VaultError::AdapterFailure),
        }
    }
}

fn initialized_key(kind: WhitelistGateKind) -> Vec<u8> {
    scalar_key(kind.module(), FIELD_INITIALIZED)
}

fn role_setter_key(kind: WhitelistGateKind) -> Vec<u8> {
    scalar_key(kind.module(), FIELD_ROLE_SETTER)
}

fn is_whitelister_key(kind: WhitelistGateKind, account: Address) -> Vec<u8> {
    map_key(kind.module(), FIELD_IS_WHITELISTER, &account)
}

fn is_whitelisted_key(kind: WhitelistGateKind, account: Address) -> Vec<u8> {
    map_key(kind.module(), FIELD_IS_WHITELISTED, &account)
}

fn is_intermediary_key(account: Address) -> Vec<u8> {
    map_key(MODULE_SEND_ASSETS, FIELD_IS_INTERMEDIARY, &account)
}

fn nonce_key(kind: WhitelistGateKind, whitelister: Address, account: Address) -> Vec<u8> {
    pair_map_key(kind.module(), FIELD_NONCES, &whitelister, &account)
}

fn require_role_setter<S: VaultStorage + ?Sized>(
    storage: &S,
    kind: WhitelistGateKind,
    caller: Address,
) -> VaultResult<()> {
    ensure(caller != ZERO_ADDRESS, VaultError::Unauthorized)?;
    let current = get_address(storage, &role_setter_key(kind))?;
    ensure(caller == current, VaultError::Unauthorized)
}

fn require_whitelister<S: VaultStorage + ?Sized>(
    storage: &S,
    kind: WhitelistGateKind,
    caller: Address,
) -> VaultResult<()> {
    ensure(caller != ZERO_ADDRESS, VaultError::Unauthorized)?;
    ensure(
        get_bool(storage, &is_whitelister_key(kind, caller))?,
        VaultError::Unauthorized,
    )
}

/// Initializes a whitelist gate's `roleSetter` once (modeling the Solidity
/// constructor `constructor(address _roleSetter)`).
///
/// Mirrors Solidity's lack of zero-address restriction on `_roleSetter` while
/// enforcing strictly one-shot initialization: once initialized (or if a
/// non-zero `role_setter` is already stored), subsequent calls fail with
/// [`VaultError::Unauthorized`] without mutating storage. Does not grant
/// `is_whitelister` to `role_setter`.
pub fn initialize<S: VaultStorage + ?Sized>(
    storage: &mut S,
    kind: WhitelistGateKind,
    role_setter: Address,
) -> VaultResult<()> {
    let init_key = initialized_key(kind);
    let rs_key = role_setter_key(kind);
    let already_initialized =
        get_bool(storage, &init_key)? || get_address(storage, &rs_key)? != ZERO_ADDRESS;
    ensure(!already_initialized, VaultError::Unauthorized)?;

    put_address(storage, &rs_key, role_setter)?;
    put_bool(storage, &init_key, true)?;
    Ok(())
}

/// Reads `roleSetter` (`[0u8; 20]` when unset).
pub fn role_setter<S: VaultStorage + ?Sized>(
    storage: &S,
    kind: WhitelistGateKind,
) -> VaultResult<Address> {
    get_address(storage, &role_setter_key(kind))
}

/// Rotates `roleSetter` to `new_role_setter` (`setRoleSetter`).
///
/// Only the current non-zero `roleSetter` may call. Setting `new_role_setter`
/// to `[0u8; 20]` renounces the role; no-op writes are allowed.
pub fn set_role_setter<S: VaultStorage + ?Sized>(
    storage: &mut S,
    kind: WhitelistGateKind,
    caller: Address,
    new_role_setter: Address,
) -> VaultResult<()> {
    require_role_setter(storage, kind, caller)?;
    put_address(storage, &role_setter_key(kind), new_role_setter)
}

/// Reads `isWhitelister[account]` (`false` when unset).
pub fn is_whitelister<S: VaultStorage + ?Sized>(
    storage: &S,
    kind: WhitelistGateKind,
    account: Address,
) -> VaultResult<bool> {
    get_bool(storage, &is_whitelister_key(kind, account))
}

/// Grants or revokes whitelister authority for `account` (`setIsWhitelister`).
///
/// Only the current non-zero `roleSetter` may call; whitelisters themselves
/// cannot manage the whitelister set unless they are also `roleSetter`.
/// No-ops and zero `account` targets are allowed, matching Solidity.
pub fn set_is_whitelister<S: VaultStorage + ?Sized>(
    storage: &mut S,
    kind: WhitelistGateKind,
    caller: Address,
    account: Address,
    new_is_whitelister: bool,
) -> VaultResult<()> {
    require_role_setter(storage, kind, caller)?;
    put_bool(
        storage,
        &is_whitelister_key(kind, account),
        new_is_whitelister,
    )
}

/// Reads `isWhitelisted[account]` (`false` when unset).
pub fn is_whitelisted<S: VaultStorage + ?Sized>(
    storage: &S,
    kind: WhitelistGateKind,
    account: Address,
) -> VaultResult<bool> {
    get_bool(storage, &is_whitelisted_key(kind, account))
}

/// Reads `nonces[whitelister][account]` (`U256::ZERO` when unset).
pub fn nonce<S: VaultStorage + ?Sized>(
    storage: &S,
    kind: WhitelistGateKind,
    whitelister: Address,
    account: Address,
) -> VaultResult<U256> {
    get_bytes32(storage, &nonce_key(kind, whitelister, account)).map(U256::from_be_bytes)
}

/// Directly sets `isWhitelisted[account]` (`setIsWhitelisted`).
///
/// Requires `whitelister` to be non-zero and authorized in `isWhitelister`.
/// No-ops and zero `account` targets are allowed, matching Solidity.
pub fn set_is_whitelisted<S: VaultStorage + ?Sized>(
    storage: &mut S,
    kind: WhitelistGateKind,
    whitelister: Address,
    account: Address,
    new_is_whitelisted: bool,
) -> VaultResult<()> {
    require_whitelister(storage, kind, whitelister)?;
    put_bool(
        storage,
        &is_whitelisted_key(kind, account),
        new_is_whitelisted,
    )
}

/// Sets `isWhitelisted[account]` via a whitelister's EIP-712 signature
/// (`setIsWhitelistedWithSig`), using [`SoftwarePrecompile`].
///
/// Mirrors Solidity's exact validation order and atomic revert behavior:
/// 1. Requires `deadline >= now` (else [`VaultError::PermitDeadlineExpired`]).
/// 2. Reads `current_nonce = nonces[whitelister][account]` and checks
///    `current_nonce + 1` (else [`VaultError::ArithmeticOverflow`]).
/// 3. Computes `hashStruct` with `current_nonce` (post-increment semantics),
///    computes `DOMAIN_SEPARATOR(chain_id, contract_address)`, and computes
///    `keccak256("\x19\x01" || domain_separator || hash_struct)`.
/// 4. Recovers signer via `ecrecover` and requires
///    `recovered != ZERO_ADDRESS && recovered == whitelister && is_whitelister[recovered]`
///    (else [`VaultError::InvalidSigner`]).
/// 5. Only after all checks pass, writes `next_nonce` and `new_is_whitelisted`.
#[allow(clippy::too_many_arguments)]
pub fn set_is_whitelisted_with_sig<S: VaultStorage + ?Sized>(
    storage: &mut S,
    kind: WhitelistGateKind,
    contract_address: Address,
    chain_id: U256,
    whitelister: Address,
    account: Address,
    new_is_whitelisted: bool,
    deadline: U256,
    v: u8,
    r: Bytes32,
    s: Bytes32,
    now: U256,
) -> VaultResult<()> {
    let mut precompile = SoftwarePrecompile;
    set_is_whitelisted_with_sig_port(
        storage,
        &mut precompile,
        kind,
        contract_address,
        chain_id,
        whitelister,
        account,
        new_is_whitelisted,
        deadline,
        v,
        r,
        s,
        now,
    )
}

/// Sets `isWhitelisted[account]` via a whitelister's EIP-712 signature using an
/// explicit [`PrecompilePort`].
#[allow(clippy::too_many_arguments)]
pub fn set_is_whitelisted_with_sig_port<S: VaultStorage + ?Sized, P: PrecompilePort + ?Sized>(
    storage: &mut S,
    precompile: &mut P,
    kind: WhitelistGateKind,
    contract_address: Address,
    chain_id: U256,
    whitelister: Address,
    account: Address,
    new_is_whitelisted: bool,
    deadline: U256,
    v: u8,
    r: Bytes32,
    s: Bytes32,
    now: U256,
) -> VaultResult<()> {
    ensure(deadline >= now, VaultError::PermitDeadlineExpired)?;

    let n_key = nonce_key(kind, whitelister, account);
    let current_nonce = get_bytes32(storage, &n_key).map(U256::from_be_bytes)?;
    let next_nonce = current_nonce.checked_add(U256::ONE)?;

    let hash_struct = hash_set_is_whitelisted_struct_with_port(
        precompile,
        whitelister,
        account,
        new_is_whitelisted,
        current_nonce,
        deadline,
    )?;
    let domain_sep = domain_separator_with_port(precompile, chain_id, contract_address)?;
    let digest = eip712_digest_with_port(precompile, domain_sep, hash_struct);

    let recovered = precompile
        .ecrecover(&digest, v, &r, &s)
        .ok_or(VaultError::InvalidSigner)?;
    ensure(
        recovered != ZERO_ADDRESS && recovered == whitelister,
        VaultError::InvalidSigner,
    )?;
    let whitelister_authorized = get_bool(storage, &is_whitelister_key(kind, recovered))?;
    ensure(whitelister_authorized, VaultError::InvalidSigner)?;

    put_bytes32(storage, &n_key, next_nonce.to_be_bytes())?;
    put_bool(
        storage,
        &is_whitelisted_key(kind, account),
        new_is_whitelisted,
    )?;
    Ok(())
}

/// Evaluates `WhitelistReceiveSharesGate.canReceiveShares(account)`.
pub fn can_receive_shares<S: VaultStorage + ?Sized>(
    storage: &S,
    account: Address,
) -> VaultResult<bool> {
    is_whitelisted(storage, WhitelistGateKind::ReceiveShares, account)
}

/// Reads `WhitelistSendAssetsGate.isIntermediary(account)` (`false` when unset).
pub fn is_intermediary<S: VaultStorage + ?Sized>(
    storage: &S,
    account: Address,
) -> VaultResult<bool> {
    get_bool(storage, &is_intermediary_key(account))
}

/// Sets `WhitelistSendAssetsGate.isIntermediary[intermediary]`
/// (`setIsIntermediary`).
///
/// Mirrors `WhitelistSendAssetsGate.sol`: authorized by `isWhitelister` (not
/// `roleSetter`). No-ops and zero `intermediary` targets are allowed.
pub fn set_is_intermediary<S: VaultStorage + ?Sized>(
    storage: &mut S,
    whitelister: Address,
    intermediary: Address,
    new_is_intermediary: bool,
) -> VaultResult<()> {
    require_whitelister(storage, WhitelistGateKind::SendAssets, whitelister)?;
    put_bool(
        storage,
        &is_intermediary_key(intermediary),
        new_is_intermediary,
    )
}

/// Evaluates `WhitelistSendAssetsGate.canSendAssets(account)`.
///
/// Mirrors `WhitelistSendAssetsGate.sol`:
/// `isWhitelisted[isIntermediary[account] ? IIntermediary(account).initiator() : account]`.
///
/// When `is_intermediary[account]` is `false`, `intermediaries` is not invoked
/// and `is_whitelisted[account]` is checked directly. When `true`, performs a
/// single-hop lookup via `intermediaries.initiator(account)` (propagating any
/// error) and checks `is_whitelisted[initiator]`, ignoring `account`'s own
/// whitelist entry.
pub fn can_send_assets<S: VaultStorage + ?Sized, I: IntermediaryPort + ?Sized>(
    storage: &S,
    intermediaries: &I,
    account: Address,
) -> VaultResult<bool> {
    let target = if is_intermediary(storage, account)? {
        intermediaries.initiator(account)?
    } else {
        account
    };
    is_whitelisted(storage, WhitelistGateKind::SendAssets, target)
}

/// Gate-scoped entrypoints for `WhitelistReceiveSharesGate`
/// ([`MODULE_RECEIVE_SHARES`]).
pub mod receive_shares {
    use super::*;

    /// Storage namespace for `WhitelistReceiveSharesGate`.
    pub const MODULE: &str = MODULE_RECEIVE_SHARES;

    /// Initializes `roleSetter` once (`constructor(address _roleSetter)`).
    pub fn initialize<S: VaultStorage + ?Sized>(
        storage: &mut S,
        role_setter_addr: Address,
    ) -> VaultResult<()> {
        super::initialize(storage, WhitelistGateKind::ReceiveShares, role_setter_addr)
    }

    /// Reads `roleSetter`.
    pub fn role_setter<S: VaultStorage + ?Sized>(storage: &S) -> VaultResult<Address> {
        super::role_setter(storage, WhitelistGateKind::ReceiveShares)
    }

    /// Rotates `roleSetter` (current `roleSetter` only).
    pub fn set_role_setter<S: VaultStorage + ?Sized>(
        storage: &mut S,
        caller: Address,
        new_role_setter: Address,
    ) -> VaultResult<()> {
        super::set_role_setter(
            storage,
            WhitelistGateKind::ReceiveShares,
            caller,
            new_role_setter,
        )
    }

    /// Reads `isWhitelister[account]`.
    pub fn is_whitelister<S: VaultStorage + ?Sized>(
        storage: &S,
        account: Address,
    ) -> VaultResult<bool> {
        super::is_whitelister(storage, WhitelistGateKind::ReceiveShares, account)
    }

    /// Sets `isWhitelister[account]` (`roleSetter` only).
    pub fn set_is_whitelister<S: VaultStorage + ?Sized>(
        storage: &mut S,
        caller: Address,
        account: Address,
        new_is_whitelister: bool,
    ) -> VaultResult<()> {
        super::set_is_whitelister(
            storage,
            WhitelistGateKind::ReceiveShares,
            caller,
            account,
            new_is_whitelister,
        )
    }

    /// Reads `isWhitelisted[account]`.
    pub fn is_whitelisted<S: VaultStorage + ?Sized>(
        storage: &S,
        account: Address,
    ) -> VaultResult<bool> {
        super::is_whitelisted(storage, WhitelistGateKind::ReceiveShares, account)
    }

    /// Reads `nonces[whitelister][account]`.
    pub fn nonce<S: VaultStorage + ?Sized>(
        storage: &S,
        whitelister: Address,
        account: Address,
    ) -> VaultResult<U256> {
        super::nonce(
            storage,
            WhitelistGateKind::ReceiveShares,
            whitelister,
            account,
        )
    }

    /// Directly sets `isWhitelisted[account]` (whitelister only).
    pub fn set_is_whitelisted<S: VaultStorage + ?Sized>(
        storage: &mut S,
        whitelister: Address,
        account: Address,
        new_is_whitelisted: bool,
    ) -> VaultResult<()> {
        super::set_is_whitelisted(
            storage,
            WhitelistGateKind::ReceiveShares,
            whitelister,
            account,
            new_is_whitelisted,
        )
    }

    /// Sets `isWhitelisted[account]` via EIP-712 signature using
    /// [`SoftwarePrecompile`].
    #[allow(clippy::too_many_arguments)]
    pub fn set_is_whitelisted_with_sig<S: VaultStorage + ?Sized>(
        storage: &mut S,
        contract_address: Address,
        chain_id: U256,
        whitelister: Address,
        account: Address,
        new_is_whitelisted: bool,
        deadline: U256,
        v: u8,
        r: Bytes32,
        s: Bytes32,
        now: U256,
    ) -> VaultResult<()> {
        super::set_is_whitelisted_with_sig(
            storage,
            WhitelistGateKind::ReceiveShares,
            contract_address,
            chain_id,
            whitelister,
            account,
            new_is_whitelisted,
            deadline,
            v,
            r,
            s,
            now,
        )
    }

    /// Sets `isWhitelisted[account]` via EIP-712 signature using an explicit
    /// [`PrecompilePort`].
    #[allow(clippy::too_many_arguments)]
    pub fn set_is_whitelisted_with_sig_port<
        S: VaultStorage + ?Sized,
        P: PrecompilePort + ?Sized,
    >(
        storage: &mut S,
        precompile: &mut P,
        contract_address: Address,
        chain_id: U256,
        whitelister: Address,
        account: Address,
        new_is_whitelisted: bool,
        deadline: U256,
        v: u8,
        r: Bytes32,
        s: Bytes32,
        now: U256,
    ) -> VaultResult<()> {
        super::set_is_whitelisted_with_sig_port(
            storage,
            precompile,
            WhitelistGateKind::ReceiveShares,
            contract_address,
            chain_id,
            whitelister,
            account,
            new_is_whitelisted,
            deadline,
            v,
            r,
            s,
            now,
        )
    }

    /// Evaluates `canReceiveShares(account)`.
    pub fn can_receive_shares<S: VaultStorage + ?Sized>(
        storage: &S,
        account: Address,
    ) -> VaultResult<bool> {
        super::can_receive_shares(storage, account)
    }
}

/// Gate-scoped entrypoints for `WhitelistSendAssetsGate`
/// ([`MODULE_SEND_ASSETS`]).
pub mod send_assets {
    use super::*;

    /// Storage namespace for `WhitelistSendAssetsGate`.
    pub const MODULE: &str = MODULE_SEND_ASSETS;

    /// Initializes `roleSetter` once (`constructor(address _roleSetter)`).
    pub fn initialize<S: VaultStorage + ?Sized>(
        storage: &mut S,
        role_setter_addr: Address,
    ) -> VaultResult<()> {
        super::initialize(storage, WhitelistGateKind::SendAssets, role_setter_addr)
    }

    /// Reads `roleSetter`.
    pub fn role_setter<S: VaultStorage + ?Sized>(storage: &S) -> VaultResult<Address> {
        super::role_setter(storage, WhitelistGateKind::SendAssets)
    }

    /// Rotates `roleSetter` (current `roleSetter` only).
    pub fn set_role_setter<S: VaultStorage + ?Sized>(
        storage: &mut S,
        caller: Address,
        new_role_setter: Address,
    ) -> VaultResult<()> {
        super::set_role_setter(
            storage,
            WhitelistGateKind::SendAssets,
            caller,
            new_role_setter,
        )
    }

    /// Reads `isWhitelister[account]`.
    pub fn is_whitelister<S: VaultStorage + ?Sized>(
        storage: &S,
        account: Address,
    ) -> VaultResult<bool> {
        super::is_whitelister(storage, WhitelistGateKind::SendAssets, account)
    }

    /// Sets `isWhitelister[account]` (`roleSetter` only).
    pub fn set_is_whitelister<S: VaultStorage + ?Sized>(
        storage: &mut S,
        caller: Address,
        account: Address,
        new_is_whitelister: bool,
    ) -> VaultResult<()> {
        super::set_is_whitelister(
            storage,
            WhitelistGateKind::SendAssets,
            caller,
            account,
            new_is_whitelister,
        )
    }

    /// Reads `isWhitelisted[account]`.
    pub fn is_whitelisted<S: VaultStorage + ?Sized>(
        storage: &S,
        account: Address,
    ) -> VaultResult<bool> {
        super::is_whitelisted(storage, WhitelistGateKind::SendAssets, account)
    }

    /// Reads `isIntermediary[account]`.
    pub fn is_intermediary<S: VaultStorage + ?Sized>(
        storage: &S,
        account: Address,
    ) -> VaultResult<bool> {
        super::is_intermediary(storage, account)
    }

    /// Sets `isIntermediary[intermediary]` (whitelister only).
    pub fn set_is_intermediary<S: VaultStorage + ?Sized>(
        storage: &mut S,
        whitelister: Address,
        intermediary: Address,
        new_is_intermediary: bool,
    ) -> VaultResult<()> {
        super::set_is_intermediary(storage, whitelister, intermediary, new_is_intermediary)
    }

    /// Reads `nonces[whitelister][account]`.
    pub fn nonce<S: VaultStorage + ?Sized>(
        storage: &S,
        whitelister: Address,
        account: Address,
    ) -> VaultResult<U256> {
        super::nonce(storage, WhitelistGateKind::SendAssets, whitelister, account)
    }

    /// Directly sets `isWhitelisted[account]` (whitelister only).
    pub fn set_is_whitelisted<S: VaultStorage + ?Sized>(
        storage: &mut S,
        whitelister: Address,
        account: Address,
        new_is_whitelisted: bool,
    ) -> VaultResult<()> {
        super::set_is_whitelisted(
            storage,
            WhitelistGateKind::SendAssets,
            whitelister,
            account,
            new_is_whitelisted,
        )
    }

    /// Sets `isWhitelisted[account]` via EIP-712 signature using
    /// [`SoftwarePrecompile`].
    #[allow(clippy::too_many_arguments)]
    pub fn set_is_whitelisted_with_sig<S: VaultStorage + ?Sized>(
        storage: &mut S,
        contract_address: Address,
        chain_id: U256,
        whitelister: Address,
        account: Address,
        new_is_whitelisted: bool,
        deadline: U256,
        v: u8,
        r: Bytes32,
        s: Bytes32,
        now: U256,
    ) -> VaultResult<()> {
        super::set_is_whitelisted_with_sig(
            storage,
            WhitelistGateKind::SendAssets,
            contract_address,
            chain_id,
            whitelister,
            account,
            new_is_whitelisted,
            deadline,
            v,
            r,
            s,
            now,
        )
    }

    /// Sets `isWhitelisted[account]` via EIP-712 signature using an explicit
    /// [`PrecompilePort`].
    #[allow(clippy::too_many_arguments)]
    pub fn set_is_whitelisted_with_sig_port<
        S: VaultStorage + ?Sized,
        P: PrecompilePort + ?Sized,
    >(
        storage: &mut S,
        precompile: &mut P,
        contract_address: Address,
        chain_id: U256,
        whitelister: Address,
        account: Address,
        new_is_whitelisted: bool,
        deadline: U256,
        v: u8,
        r: Bytes32,
        s: Bytes32,
        now: U256,
    ) -> VaultResult<()> {
        super::set_is_whitelisted_with_sig_port(
            storage,
            precompile,
            WhitelistGateKind::SendAssets,
            contract_address,
            chain_id,
            whitelister,
            account,
            new_is_whitelisted,
            deadline,
            v,
            r,
            s,
            now,
        )
    }

    /// Evaluates `canSendAssets(account)`.
    pub fn can_send_assets<S: VaultStorage + ?Sized, I: IntermediaryPort + ?Sized>(
        storage: &S,
        intermediaries: &I,
        account: Address,
    ) -> VaultResult<bool> {
        super::can_send_assets(storage, intermediaries, account)
    }
}

/// [`GatePredicatePort`] adapter backed by `WhitelistReceiveSharesGate` state.
///
/// `can_receive_shares` enforces `receive_shares::can_receive_shares`; the
/// other three gate methods allow all accounts (`Ok(true)`).
#[derive(Clone, Copy)]
pub struct WhitelistReceiveSharesPort<'a, S: VaultStorage + ?Sized> {
    storage: &'a S,
}

impl<'a, S: VaultStorage + ?Sized> WhitelistReceiveSharesPort<'a, S> {
    /// Creates a gate predicate port reading `WhitelistReceiveSharesGate` state
    /// from `storage`.
    pub fn new(storage: &'a S) -> Self {
        Self { storage }
    }
}

impl<S: VaultStorage + ?Sized> GatePredicatePort for WhitelistReceiveSharesPort<'_, S> {
    fn can_receive_shares(&self, _gate: Address, account: Address) -> VaultResult<bool> {
        can_receive_shares(self.storage, account)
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

/// [`GatePredicatePort`] adapter backed by `WhitelistSendAssetsGate` state and
/// an [`IntermediaryPort`].
///
/// `can_send_assets` enforces `send_assets::can_send_assets`; the other three
/// gate methods allow all accounts (`Ok(true)`).
#[derive(Clone, Copy)]
pub struct WhitelistSendAssetsPort<
    'a,
    S: VaultStorage + ?Sized,
    I: IntermediaryPort + ?Sized = NoIntermediaries,
> {
    storage: &'a S,
    intermediaries: &'a I,
}

impl<'a, S: VaultStorage + ?Sized, I: IntermediaryPort + ?Sized> WhitelistSendAssetsPort<'a, S, I> {
    /// Creates a gate predicate port reading `WhitelistSendAssetsGate` state
    /// from `storage` and resolving intermediaries through `intermediaries`.
    pub fn new(storage: &'a S, intermediaries: &'a I) -> Self {
        Self {
            storage,
            intermediaries,
        }
    }
}

impl<'a, S: VaultStorage + ?Sized> WhitelistSendAssetsPort<'a, S, NoIntermediaries> {
    /// Creates a gate predicate port with [`NoIntermediaries`] for direct
    /// whitelisting setups.
    pub fn direct(storage: &'a S) -> Self {
        Self {
            storage,
            intermediaries: &NO_INTERMEDIARIES,
        }
    }
}

impl<S: VaultStorage + ?Sized, I: IntermediaryPort + ?Sized> GatePredicatePort
    for WhitelistSendAssetsPort<'_, S, I>
{
    fn can_receive_shares(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
        Ok(true)
    }

    fn can_send_shares(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
        Ok(true)
    }

    fn can_receive_assets(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
        Ok(true)
    }

    fn can_send_assets(&self, _gate: Address, account: Address) -> VaultResult<bool> {
        can_send_assets(self.storage, self.intermediaries, account)
    }
}

/// Combined [`GatePredicatePort`] enforcing both `WhitelistReceiveSharesGate`
/// (`can_receive_shares`) and `WhitelistSendAssetsGate` (`can_send_assets`)
/// from a shared [`VaultStorage`], while allowing `send_shares` and
/// `receive_assets`.
#[derive(Clone, Copy)]
pub struct WhitelistGatesPort<
    'a,
    S: VaultStorage + ?Sized,
    I: IntermediaryPort + ?Sized = NoIntermediaries,
> {
    storage: &'a S,
    intermediaries: &'a I,
}

impl<'a, S: VaultStorage + ?Sized, I: IntermediaryPort + ?Sized> WhitelistGatesPort<'a, S, I> {
    /// Creates a combined receive-shares + send-assets whitelist gate port.
    pub fn new(storage: &'a S, intermediaries: &'a I) -> Self {
        Self {
            storage,
            intermediaries,
        }
    }
}

impl<'a, S: VaultStorage + ?Sized> WhitelistGatesPort<'a, S, NoIntermediaries> {
    /// Creates a combined whitelist gate port with [`NoIntermediaries`].
    pub fn direct(storage: &'a S) -> Self {
        Self {
            storage,
            intermediaries: &NO_INTERMEDIARIES,
        }
    }
}

impl<S: VaultStorage + ?Sized, I: IntermediaryPort + ?Sized> GatePredicatePort
    for WhitelistGatesPort<'_, S, I>
{
    fn can_receive_shares(&self, _gate: Address, account: Address) -> VaultResult<bool> {
        can_receive_shares(self.storage, account)
    }

    fn can_send_shares(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
        Ok(true)
    }

    fn can_receive_assets(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
        Ok(true)
    }

    fn can_send_assets(&self, _gate: Address, account: Address) -> VaultResult<bool> {
        can_send_assets(self.storage, self.intermediaries, account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates;
    use crate::storage_codec::MemoryStorage;
    use k256::ecdsa::SigningKey;

    const ROLE_SETTER: Address = [0x11; 20];
    const ROLE_SETTER_2: Address = [0x12; 20];
    const ALICE: Address = [0xA1; 20];
    const BOB: Address = [0xB2; 20];
    const STRANGER: Address = [0x99; 20];
    const INTERMEDIARY: Address = [0xC1; 20];
    const INTERMEDIARY_2: Address = [0xC2; 20];
    const GATE_RECEIVE_ADDR: Address = [0xD1; 20];
    const GATE_SEND_ADDR: Address = [0xD2; 20];
    const VAULT_ADDR: Address = [0xEE; 20];

    /// secp256k1 curve order `n`, used to construct malleable high-`s` twins.
    const SECP256K1_N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    fn signing_key_from_u64(seed: u64) -> SigningKey {
        let mut secret = [0u8; 32];
        secret[24..32].copy_from_slice(&seed.to_be_bytes());
        SigningKey::from_bytes((&secret).into()).expect("valid secp256k1 private key")
    }

    fn address_of(key: &SigningKey) -> Address {
        let encoded = key.verifying_key().to_encoded_point(false);
        let digest = keccak256(&encoded.as_bytes()[1..65]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&digest[12..32]);
        addr
    }

    fn sign_digest(key: &SigningKey, digest: &Bytes32) -> (u8, Bytes32, Bytes32) {
        let (sig, recid) = key
            .sign_prehash_recoverable(digest)
            .expect("sign EIP-712 digest");
        assert!(!recid.is_x_reduced());
        let raw = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&raw[0..32]);
        s.copy_from_slice(&raw[32..64]);
        let v = 27 + u8::from(recid.is_y_odd());
        (v, r, s)
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_set_is_whitelisted(
        key: &SigningKey,
        contract_address: Address,
        chain_id: U256,
        whitelister: Address,
        account: Address,
        new_is_whitelisted: bool,
        nonce_val: U256,
        deadline: U256,
    ) -> (u8, Bytes32, Bytes32) {
        let hash_struct = hash_set_is_whitelisted_struct(
            whitelister,
            account,
            new_is_whitelisted,
            nonce_val,
            deadline,
        )
        .expect("encode struct hash");
        let domain_sep =
            domain_separator(chain_id, contract_address).expect("encode domain separator");
        let digest = eip712_digest(domain_sep, hash_struct);
        sign_digest(key, &digest)
    }

    fn sub_be_u256(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let lhs = u16::from(a[i]);
            let rhs = u16::from(b[i]) + borrow;
            if lhs >= rhs {
                out[i] = (lhs - rhs) as u8;
                borrow = 0;
            } else {
                out[i] = (lhs + 256 - rhs) as u8;
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0);
        out
    }

    #[test]
    fn constants_and_eip712_typehashes_match_solidity_definitions() {
        assert_eq!(MODULE_RECEIVE_SHARES, "whitelist_receive_shares");
        assert_eq!(MODULE_SEND_ASSETS, "whitelist_send_assets");
        assert_eq!(receive_shares::MODULE, MODULE_RECEIVE_SHARES);
        assert_eq!(send_assets::MODULE, MODULE_SEND_ASSETS);
        assert_eq!(
            WhitelistGateKind::ReceiveShares.module(),
            MODULE_RECEIVE_SHARES
        );
        assert_eq!(WhitelistGateKind::SendAssets.module(), MODULE_SEND_ASSETS);

        // Known Ethereum EIP-712 DOMAIN_TYPEHASH for (uint256 chainId, address verifyingContract):
        // keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")
        // = 0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218
        let expected_domain_typehash: Bytes32 = [
            0x47, 0xe7, 0x95, 0x34, 0xa2, 0x45, 0x95, 0x2e, 0x8b, 0x16, 0x89, 0x3a, 0x33, 0x6b,
            0x85, 0xa3, 0xd9, 0xea, 0x9f, 0xa8, 0xc5, 0x73, 0xf3, 0xd8, 0x03, 0xaf, 0xb9, 0x2a,
            0x79, 0x46, 0x92, 0x18,
        ];
        assert_eq!(domain_typehash(), expected_domain_typehash);

        let expected_set_typehash = keccak256(
            b"SetIsWhitelisted(address whitelister,address account,bool newIsWhitelisted,uint256 nonce,uint256 deadline)",
        );
        assert_eq!(set_is_whitelisted_typehash(), expected_set_typehash);

        // Verify DOMAIN_SEPARATOR layout matches abi.encode(DOMAIN_TYPEHASH, chainId, address(this)).
        let chain_id = U256::from_u64(1);
        let mut expected_preimage = [0u8; 96];
        expected_preimage[0..32].copy_from_slice(&expected_domain_typehash);
        expected_preimage[32..64].copy_from_slice(&chain_id.to_be_bytes());
        expected_preimage[76..96].copy_from_slice(&GATE_RECEIVE_ADDR);
        assert_eq!(
            domain_separator(chain_id, GATE_RECEIVE_ADDR),
            Ok(keccak256(&expected_preimage))
        );

        // Distinct chainId or contract address changes domain separator.
        assert_ne!(
            domain_separator(U256::from_u64(1), GATE_RECEIVE_ADDR).unwrap(),
            domain_separator(U256::from_u64(8453), GATE_RECEIVE_ADDR).unwrap()
        );
        assert_ne!(
            domain_separator(U256::from_u64(1), GATE_RECEIVE_ADDR).unwrap(),
            domain_separator(U256::from_u64(1), GATE_SEND_ADDR).unwrap()
        );
    }

    #[test]
    fn initialize_role_setter_and_whitelister_auth_for_both_gates() {
        for kind in [
            WhitelistGateKind::ReceiveShares,
            WhitelistGateKind::SendAssets,
        ] {
            let mut s = MemoryStorage::new();

            // Uninitialized defaults fail closed.
            assert_eq!(role_setter(&s, kind), Ok(ZERO_ADDRESS));
            assert_eq!(is_whitelister(&s, kind, ROLE_SETTER), Ok(false));
            assert_eq!(is_whitelisted(&s, kind, ALICE), Ok(false));
            assert_eq!(nonce(&s, kind, ROLE_SETTER, ALICE), Ok(U256::ZERO));
            assert_eq!(
                set_role_setter(&mut s, kind, ZERO_ADDRESS, STRANGER),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                set_is_whitelister(&mut s, kind, ZERO_ADDRESS, STRANGER, true),
                Err(VaultError::Unauthorized)
            );

            // One-shot initialize sets roleSetter without granting isWhitelister.
            initialize(&mut s, kind, ROLE_SETTER).unwrap();
            assert_eq!(role_setter(&s, kind), Ok(ROLE_SETTER));
            assert_eq!(is_whitelister(&s, kind, ROLE_SETTER), Ok(false));

            // Re-initialization always fails without mutating state.
            let snap = s.clone();
            assert_eq!(
                initialize(&mut s, kind, ROLE_SETTER_2),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                initialize(&mut s, kind, ROLE_SETTER),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(s, snap);

            // Only roleSetter may appoint whitelisters or rotate roleSetter.
            let whitelister_a = address_of(&signing_key_from_u64(0xA11CE));
            let whitelister_b = address_of(&signing_key_from_u64(0xB0B));

            assert_eq!(
                set_is_whitelister(&mut s, kind, STRANGER, whitelister_a, true),
                Err(VaultError::Unauthorized)
            );
            set_is_whitelister(&mut s, kind, ROLE_SETTER, whitelister_a, true).unwrap();
            assert_eq!(is_whitelister(&s, kind, whitelister_a), Ok(true));

            // Whitelister cannot manage whitelisters or rotate roleSetter.
            assert_eq!(
                set_is_whitelister(&mut s, kind, whitelister_a, whitelister_b, true),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                set_role_setter(&mut s, kind, whitelister_a, whitelister_a),
                Err(VaultError::Unauthorized)
            );

            // No-op and zero-address target mirror Solidity.
            set_is_whitelister(&mut s, kind, ROLE_SETTER, whitelister_a, true).unwrap();
            set_is_whitelister(&mut s, kind, ROLE_SETTER, ZERO_ADDRESS, true).unwrap();
            assert_eq!(is_whitelister(&s, kind, ZERO_ADDRESS), Ok(true));
            assert_eq!(
                set_is_whitelisted(&mut s, kind, ZERO_ADDRESS, ALICE, true),
                Err(VaultError::Unauthorized)
            );

            // RoleSetter rotation transfers authority cleanly.
            set_role_setter(&mut s, kind, ROLE_SETTER, ROLE_SETTER_2).unwrap();
            assert_eq!(role_setter(&s, kind), Ok(ROLE_SETTER_2));
            assert_eq!(
                set_is_whitelister(&mut s, kind, ROLE_SETTER, whitelister_b, true),
                Err(VaultError::Unauthorized)
            );
            set_is_whitelister(&mut s, kind, ROLE_SETTER_2, whitelister_b, true).unwrap();
            assert_eq!(is_whitelister(&s, kind, whitelister_b), Ok(true));

            // Renouncing roleSetter to ZERO_ADDRESS locks admin setters and blocks re-init.
            set_role_setter(&mut s, kind, ROLE_SETTER_2, ZERO_ADDRESS).unwrap();
            assert_eq!(role_setter(&s, kind), Ok(ZERO_ADDRESS));
            assert_eq!(
                set_role_setter(&mut s, kind, ZERO_ADDRESS, ROLE_SETTER),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                set_is_whitelister(&mut s, kind, ZERO_ADDRESS, STRANGER, true),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                initialize(&mut s, kind, ROLE_SETTER),
                Err(VaultError::Unauthorized)
            );

            // Fresh gate initialized with ZERO_ADDRESS matches constructor(address(0)):
            // permanently locked and cannot be re-initialized.
            let mut zero_init = MemoryStorage::new();
            initialize(&mut zero_init, kind, ZERO_ADDRESS).unwrap();
            assert_eq!(role_setter(&zero_init, kind), Ok(ZERO_ADDRESS));
            assert_eq!(
                initialize(&mut zero_init, kind, ROLE_SETTER),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                set_role_setter(&mut zero_init, kind, ZERO_ADDRESS, ROLE_SETTER),
                Err(VaultError::Unauthorized)
            );
        }
    }

    #[test]
    fn direct_whitelist_authorization_noop_zero_and_namespace_isolation() {
        let mut s = MemoryStorage::new();
        let w1 = address_of(&signing_key_from_u64(0x101));
        let w2 = address_of(&signing_key_from_u64(0x202));

        receive_shares::initialize(&mut s, ROLE_SETTER).unwrap();
        send_assets::initialize(&mut s, ROLE_SETTER_2).unwrap();

        receive_shares::set_is_whitelister(&mut s, ROLE_SETTER, w1, true).unwrap();
        receive_shares::set_is_whitelister(&mut s, ROLE_SETTER, w2, true).unwrap();
        send_assets::set_is_whitelister(&mut s, ROLE_SETTER_2, w2, true).unwrap();

        // Role setter is NOT implicitly a whitelister.
        assert_eq!(
            receive_shares::set_is_whitelisted(&mut s, ROLE_SETTER, ALICE, true),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            send_assets::set_is_whitelisted(&mut s, ROLE_SETTER_2, ALICE, true),
            Err(VaultError::Unauthorized)
        );

        // Stranger and cross-gate whitelister rejected.
        assert_eq!(
            receive_shares::set_is_whitelisted(&mut s, STRANGER, ALICE, true),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            send_assets::set_is_whitelisted(&mut s, w1, ALICE, true),
            Err(VaultError::Unauthorized)
        );

        // Multiple whitelisters can mutate independently; no-ops and zero targets succeed.
        receive_shares::set_is_whitelisted(&mut s, w1, ALICE, true).unwrap();
        receive_shares::set_is_whitelisted(&mut s, w1, ALICE, true).unwrap(); // no-op
        receive_shares::set_is_whitelisted(&mut s, w2, BOB, true).unwrap();
        receive_shares::set_is_whitelisted(&mut s, w1, ZERO_ADDRESS, true).unwrap();

        assert_eq!(receive_shares::is_whitelisted(&s, ALICE), Ok(true));
        assert_eq!(receive_shares::is_whitelisted(&s, BOB), Ok(true));
        assert_eq!(receive_shares::is_whitelisted(&s, ZERO_ADDRESS), Ok(true));
        assert_eq!(receive_shares::can_receive_shares(&s, ALICE), Ok(true));
        assert_eq!(receive_shares::can_receive_shares(&s, STRANGER), Ok(false));

        // Send-assets namespace remains completely isolated.
        assert_eq!(send_assets::is_whitelisted(&s, ALICE), Ok(false));
        assert_eq!(send_assets::is_whitelisted(&s, BOB), Ok(false));
        assert_eq!(send_assets::role_setter(&s), Ok(ROLE_SETTER_2));
        assert_eq!(receive_shares::role_setter(&s), Ok(ROLE_SETTER));

        // Revoking w1 immediately blocks further mutations by w1 while w2 still works.
        receive_shares::set_is_whitelister(&mut s, ROLE_SETTER, w1, false).unwrap();
        assert_eq!(
            receive_shares::set_is_whitelisted(&mut s, w1, ALICE, false),
            Err(VaultError::Unauthorized)
        );
        receive_shares::set_is_whitelisted(&mut s, w2, ALICE, false).unwrap();
        assert_eq!(receive_shares::is_whitelisted(&s, ALICE), Ok(false));
    }

    #[test]
    fn signature_whitelist_success_nonce_increment_and_replay_rejection() {
        let w1_key = signing_key_from_u64(0xA11CE);
        let w2_key = signing_key_from_u64(0xB0B);
        let w1 = address_of(&w1_key);
        let w2 = address_of(&w2_key);
        let chain_id = U256::from_u64(1);
        let now = U256::from_u64(1_700_000_000);
        let deadline = U256::from_u64(1_700_086_400);

        for (kind, contract_addr) in [
            (WhitelistGateKind::ReceiveShares, GATE_RECEIVE_ADDR),
            (WhitelistGateKind::SendAssets, GATE_SEND_ADDR),
        ] {
            let mut s = MemoryStorage::new();
            initialize(&mut s, kind, ROLE_SETTER).unwrap();
            set_is_whitelister(&mut s, kind, ROLE_SETTER, w1, true).unwrap();
            set_is_whitelister(&mut s, kind, ROLE_SETTER, w2, true).unwrap();

            // Nonce 0 -> succeeds, increments nonce to 1, sets isWhitelisted[ALICE] = true.
            let (v0, r0, s0) = sign_set_is_whitelisted(
                &w1_key,
                contract_addr,
                chain_id,
                w1,
                ALICE,
                true,
                U256::ZERO,
                deadline,
            );
            set_is_whitelisted_with_sig(
                &mut s,
                kind,
                contract_addr,
                chain_id,
                w1,
                ALICE,
                true,
                deadline,
                v0,
                r0,
                s0,
                now,
            )
            .unwrap();
            assert_eq!(is_whitelisted(&s, kind, ALICE), Ok(true));
            assert_eq!(nonce(&s, kind, w1, ALICE), Ok(U256::ONE));
            assert_eq!(nonce(&s, kind, w2, ALICE), Ok(U256::ZERO));
            assert_eq!(nonce(&s, kind, w1, BOB), Ok(U256::ZERO));

            // Exact replay fails with InvalidSigner and leaves nonce at 1.
            let snap = s.clone();
            assert_eq!(
                set_is_whitelisted_with_sig(
                    &mut s,
                    kind,
                    contract_addr,
                    chain_id,
                    w1,
                    ALICE,
                    true,
                    deadline,
                    v0,
                    r0,
                    s0,
                    now,
                ),
                Err(VaultError::InvalidSigner)
            );
            assert_eq!(s, snap);

            // Malleable high-s twin of the spent nonce-0 signature is also rejected by nonce.
            let high_s0 = sub_be_u256(&SECP256K1_N, &s0);
            let flipped_v0 = if v0 == 27 { 28 } else { 27 };
            assert_eq!(
                set_is_whitelisted_with_sig(
                    &mut s,
                    kind,
                    contract_addr,
                    chain_id,
                    w1,
                    ALICE,
                    true,
                    deadline,
                    flipped_v0,
                    r0,
                    high_s0,
                    now,
                ),
                Err(VaultError::InvalidSigner)
            );
            assert_eq!(s, snap);

            // Independent whitelister w2 signs for the same account at its own nonce 0
            // using exact boundary deadline == now.
            let (v_w2, r_w2, s_w2) = sign_set_is_whitelisted(
                &w2_key,
                contract_addr,
                chain_id,
                w2,
                ALICE,
                false,
                U256::ZERO,
                now,
            );
            set_is_whitelisted_with_sig(
                &mut s,
                kind,
                contract_addr,
                chain_id,
                w2,
                ALICE,
                false,
                now,
                v_w2,
                r_w2,
                s_w2,
                now,
            )
            .unwrap();
            assert_eq!(is_whitelisted(&s, kind, ALICE), Ok(false));
            assert_eq!(nonce(&s, kind, w1, ALICE), Ok(U256::ONE));
            assert_eq!(nonce(&s, kind, w2, ALICE), Ok(U256::ONE));

            // w1 signs at nonce 1 with a malleable high-s signature: succeeds per Solidity
            // ecrecover semantics, increments nonce to 2, and blocks the low-s twin.
            let (v1, r1, s1) = sign_set_is_whitelisted(
                &w1_key,
                contract_addr,
                chain_id,
                w1,
                ALICE,
                true,
                U256::ONE,
                U256::MAX,
            );
            let high_s1 = sub_be_u256(&SECP256K1_N, &s1);
            let flipped_v1 = if v1 == 27 { 28 } else { 27 };
            set_is_whitelisted_with_sig(
                &mut s,
                kind,
                contract_addr,
                chain_id,
                w1,
                ALICE,
                true,
                U256::MAX,
                flipped_v1,
                r1,
                high_s1,
                U256::MAX,
            )
            .unwrap();
            assert_eq!(is_whitelisted(&s, kind, ALICE), Ok(true));
            assert_eq!(nonce(&s, kind, w1, ALICE), Ok(U256::from_u64(2)));

            // Low-s twin cannot replay.
            assert_eq!(
                set_is_whitelisted_with_sig(
                    &mut s,
                    kind,
                    contract_addr,
                    chain_id,
                    w1,
                    ALICE,
                    true,
                    U256::MAX,
                    v1,
                    r1,
                    s1,
                    U256::MAX,
                ),
                Err(VaultError::InvalidSigner)
            );
            assert_eq!(nonce(&s, kind, w1, ALICE), Ok(U256::from_u64(2)));
        }
    }

    #[test]
    fn signature_rejects_expired_deadline_tampering_invalid_signer_domain_and_nonce_overflow() {
        let w1_key = signing_key_from_u64(0xA11CE);
        let w2_key = signing_key_from_u64(0xB0B);
        let rogue_key = signing_key_from_u64(0xDEAD);
        let w1 = address_of(&w1_key);
        let w2 = address_of(&w2_key);
        let rogue = address_of(&rogue_key);
        let chain_id = U256::from_u64(1);
        let now = U256::from_u64(1_000);
        let deadline = U256::from_u64(2_000);

        let mut s = MemoryStorage::new();
        receive_shares::initialize(&mut s, ROLE_SETTER).unwrap();
        receive_shares::set_is_whitelister(&mut s, ROLE_SETTER, w1, true).unwrap();
        receive_shares::set_is_whitelister(&mut s, ROLE_SETTER, w2, true).unwrap();

        let (v, r, sig_s) = sign_set_is_whitelisted(
            &w1_key,
            GATE_RECEIVE_ADDR,
            chain_id,
            w1,
            ALICE,
            true,
            U256::ZERO,
            deadline,
        );
        let clean = s.clone();

        // 1. Expired deadline (deadline < now).
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_RECEIVE_ADDR,
                chain_id,
                w1,
                ALICE,
                true,
                deadline,
                v,
                r,
                sig_s,
                deadline.checked_add(U256::ONE).unwrap(),
            ),
            Err(VaultError::PermitDeadlineExpired)
        );
        assert_eq!(s, clean);

        // 2. Wrong account.
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_RECEIVE_ADDR,
                chain_id,
                w1,
                BOB,
                true,
                deadline,
                v,
                r,
                sig_s,
                now,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(s, clean);

        // 3. Wrong new_is_whitelisted.
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_RECEIVE_ADDR,
                chain_id,
                w1,
                ALICE,
                false,
                deadline,
                v,
                r,
                sig_s,
                now,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(s, clean);

        // 4. Wrong deadline.
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_RECEIVE_ADDR,
                chain_id,
                w1,
                ALICE,
                true,
                deadline.checked_add(U256::ONE).unwrap(),
                v,
                r,
                sig_s,
                now,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(s, clean);

        // 5. Wrong whitelister argument (even if w2 is also a valid whitelister).
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_RECEIVE_ADDR,
                chain_id,
                w2,
                ALICE,
                true,
                deadline,
                v,
                r,
                sig_s,
                now,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(s, clean);

        // 6. Wrong chain_id (domain binding).
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_RECEIVE_ADDR,
                U256::from_u64(8453),
                w1,
                ALICE,
                true,
                deadline,
                v,
                r,
                sig_s,
                now,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(s, clean);

        // 7. Wrong contract_address (domain binding).
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_SEND_ADDR,
                chain_id,
                w1,
                ALICE,
                true,
                deadline,
                v,
                r,
                sig_s,
                now,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(s, clean);

        // 8. Malformed ECDSA parameters (bad v / zero r / zero s).
        for (bad_v, bad_r, bad_s) in [
            (26u8, r, sig_s),
            (29u8, r, sig_s),
            (v, [0u8; 32], sig_s),
            (v, r, [0u8; 32]),
        ] {
            assert_eq!(
                receive_shares::set_is_whitelisted_with_sig(
                    &mut s,
                    GATE_RECEIVE_ADDR,
                    chain_id,
                    w1,
                    ALICE,
                    true,
                    deadline,
                    bad_v,
                    bad_r,
                    bad_s,
                    now,
                ),
                Err(VaultError::InvalidSigner)
            );
            assert_eq!(s, clean);
        }

        // 9. Valid signature from non-whitelister (rogue).
        let (vr, rr, sr) = sign_set_is_whitelisted(
            &rogue_key,
            GATE_RECEIVE_ADDR,
            chain_id,
            rogue,
            ALICE,
            true,
            U256::ZERO,
            deadline,
        );
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_RECEIVE_ADDR,
                chain_id,
                rogue,
                ALICE,
                true,
                deadline,
                vr,
                rr,
                sr,
                now,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(s, clean);

        // 10. Valid signature from whitelister whose role was revoked before submission.
        receive_shares::set_is_whitelister(&mut s, ROLE_SETTER, w1, false).unwrap();
        let after_revoke = s.clone();
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_RECEIVE_ADDR,
                chain_id,
                w1,
                ALICE,
                true,
                deadline,
                v,
                r,
                sig_s,
                now,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(s, after_revoke);
        receive_shares::set_is_whitelister(&mut s, ROLE_SETTER, w1, true).unwrap();

        // 11. Zero whitelister rejected even if isWhitelister[0] is true and a custom
        // PrecompilePort returns Some(ZERO_ADDRESS).
        receive_shares::set_is_whitelister(&mut s, ROLE_SETTER, ZERO_ADDRESS, true).unwrap();
        struct ZeroRecoverPrecompile;
        impl PrecompilePort for ZeroRecoverPrecompile {
            fn keccak256(&mut self, data: &[u8]) -> [u8; 32] {
                keccak256(data)
            }
            fn ecrecover(
                &mut self,
                _: &[u8; 32],
                _: u8,
                _: &[u8; 32],
                _: &[u8; 32],
            ) -> Option<Address> {
                Some(ZERO_ADDRESS)
            }
        }
        let before_zero = s.clone();
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig_port(
                &mut s,
                &mut ZeroRecoverPrecompile,
                GATE_RECEIVE_ADDR,
                chain_id,
                ZERO_ADDRESS,
                ALICE,
                true,
                deadline,
                v,
                r,
                sig_s,
                now,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(s, before_zero);

        // 12. Nonce == U256::MAX overflows cleanly without panic or mutation.
        let n_key = nonce_key(WhitelistGateKind::ReceiveShares, w1, ALICE);
        put_bytes32(&mut s, &n_key, U256::MAX.to_be_bytes()).unwrap();
        let at_max = s.clone();
        let (vm, rm, sm) = sign_set_is_whitelisted(
            &w1_key,
            GATE_RECEIVE_ADDR,
            chain_id,
            w1,
            ALICE,
            true,
            U256::MAX,
            deadline,
        );
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s,
                GATE_RECEIVE_ADDR,
                chain_id,
                w1,
                ALICE,
                true,
                deadline,
                vm,
                rm,
                sm,
                now,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(s, at_max);
    }

    #[test]
    fn send_assets_intermediary_indirection_auth_single_hop_and_reverts() {
        let mut s = MemoryStorage::new();
        let whitelister = address_of(&signing_key_from_u64(0x501));
        send_assets::initialize(&mut s, ROLE_SETTER).unwrap();
        send_assets::set_is_whitelister(&mut s, ROLE_SETTER, whitelister, true).unwrap();

        // Only whitelisters may call set_is_intermediary (roleSetter and stranger fail).
        assert_eq!(
            send_assets::set_is_intermediary(&mut s, ROLE_SETTER, INTERMEDIARY, true),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            send_assets::set_is_intermediary(&mut s, STRANGER, INTERMEDIARY, true),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            send_assets::set_is_intermediary(&mut s, ZERO_ADDRESS, INTERMEDIARY, true),
            Err(VaultError::Unauthorized)
        );

        // Direct account check never invokes IntermediaryPort (even with NoIntermediaries).
        send_assets::set_is_whitelisted(&mut s, whitelister, ALICE, true).unwrap();
        assert_eq!(
            send_assets::can_send_assets(&s, &NoIntermediaries, ALICE),
            Ok(true)
        );
        assert_eq!(
            send_assets::can_send_assets(&s, &NoIntermediaries, BOB),
            Ok(false)
        );

        // Register INTERMEDIARY with initiator ALICE -> allowed via ALICE's whitelist.
        let mut intermediaries = MemoryIntermediaryPort::new();
        intermediaries.set_initiator(INTERMEDIARY, ALICE);
        send_assets::set_is_intermediary(&mut s, whitelister, INTERMEDIARY, true).unwrap();
        assert_eq!(send_assets::is_intermediary(&s, INTERMEDIARY), Ok(true));
        assert_eq!(
            send_assets::can_send_assets(&s, &intermediaries, INTERMEDIARY),
            Ok(true)
        );

        // Switching initiator to non-whitelisted BOB denies INTERMEDIARY even if
        // INTERMEDIARY itself is whitelisted (matches testIntermediaryIgnoresOwnWhitelistUntilDisabled).
        send_assets::set_is_whitelisted(&mut s, whitelister, INTERMEDIARY, true).unwrap();
        intermediaries.set_initiator(INTERMEDIARY, BOB);
        assert_eq!(
            send_assets::can_send_assets(&s, &intermediaries, INTERMEDIARY),
            Ok(false)
        );

        // Disabling is_intermediary falls back to INTERMEDIARY's own whitelist entry.
        send_assets::set_is_intermediary(&mut s, whitelister, INTERMEDIARY, false).unwrap();
        assert_eq!(send_assets::is_intermediary(&s, INTERMEDIARY), Ok(false));
        assert_eq!(
            send_assets::can_send_assets(&s, &NoIntermediaries, INTERMEDIARY),
            Ok(true)
        );

        // Single-hop rule: if INTERMEDIARY's initiator is INTERMEDIARY_2 (which is also
        // marked intermediary and not whitelisted), can_send_assets checks
        // isWhitelisted[INTERMEDIARY_2] directly without recursing into INTERMEDIARY_2.initiator().
        send_assets::set_is_intermediary(&mut s, whitelister, INTERMEDIARY, true).unwrap();
        send_assets::set_is_intermediary(&mut s, whitelister, INTERMEDIARY_2, true).unwrap();
        intermediaries.set_initiator(INTERMEDIARY, INTERMEDIARY_2);
        intermediaries.set_initiator(INTERMEDIARY_2, ALICE);
        assert_eq!(
            send_assets::can_send_assets(&s, &intermediaries, INTERMEDIARY),
            Ok(false)
        );
        send_assets::set_is_whitelisted(&mut s, whitelister, INTERMEDIARY_2, true).unwrap();
        assert_eq!(
            send_assets::can_send_assets(&s, &intermediaries, INTERMEDIARY),
            Ok(true)
        );

        // Reverting intermediary propagates error from can_send_assets.
        intermediaries.set_reverting(INTERMEDIARY, VaultError::AdapterFailure);
        assert_eq!(
            send_assets::can_send_assets(&s, &intermediaries, INTERMEDIARY),
            Err(VaultError::AdapterFailure)
        );
        // Unregistered intermediary in NoIntermediaries also returns AdapterFailure.
        assert_eq!(
            send_assets::can_send_assets(&s, &NoIntermediaries, INTERMEDIARY),
            Err(VaultError::AdapterFailure)
        );
    }

    #[test]
    fn gate_predicate_ports_integrate_with_crate_gates() {
        let mut s = MemoryStorage::new();
        let whitelister = address_of(&signing_key_from_u64(0x707));

        // Configure vault gate slots in crate::gates namespace (same MemoryStorage).
        gates::set_receive_shares_gate(&mut s, GATE_RECEIVE_ADDR).unwrap();
        gates::set_send_shares_gate(&mut s, [0xE1; 20]).unwrap();
        gates::set_receive_assets_gate(&mut s, [0xE2; 20]).unwrap();
        gates::set_send_assets_gate(&mut s, GATE_SEND_ADDR).unwrap();

        // Configure both whitelist gates.
        receive_shares::initialize(&mut s, ROLE_SETTER).unwrap();
        receive_shares::set_is_whitelister(&mut s, ROLE_SETTER, whitelister, true).unwrap();
        receive_shares::set_is_whitelisted(&mut s, whitelister, ALICE, true).unwrap();

        send_assets::initialize(&mut s, ROLE_SETTER).unwrap();
        send_assets::set_is_whitelister(&mut s, ROLE_SETTER, whitelister, true).unwrap();
        send_assets::set_is_whitelisted(&mut s, whitelister, BOB, true).unwrap();
        send_assets::set_is_intermediary(&mut s, whitelister, INTERMEDIARY, true).unwrap();

        let mut intermediaries = MemoryIntermediaryPort::new();
        intermediaries.set_initiator(INTERMEDIARY, BOB);

        // 1. WhitelistReceiveSharesPort checks receive_shares and allows the other 3 gates.
        let recv_port = WhitelistReceiveSharesPort::new(&s);
        assert_eq!(gates::can_receive_shares(&s, &recv_port, ALICE), Ok(true));
        assert_eq!(gates::can_receive_shares(&s, &recv_port, BOB), Ok(false));
        assert_eq!(
            gates::require_can_receive_shares(&s, &recv_port, BOB),
            Err(VaultError::CannotReceiveShares)
        );
        assert_eq!(gates::can_send_shares(&s, &recv_port, STRANGER), Ok(true));
        assert_eq!(
            gates::can_receive_assets(&s, &recv_port, VAULT_ADDR, STRANGER),
            Ok(true)
        );
        assert_eq!(gates::can_send_assets(&s, &recv_port, STRANGER), Ok(true));

        // 2. WhitelistSendAssetsPort checks send_assets (direct + intermediary) and allows the other 3.
        let send_port = WhitelistSendAssetsPort::new(&s, &intermediaries);
        assert_eq!(gates::can_send_assets(&s, &send_port, BOB), Ok(true));
        assert_eq!(
            gates::can_send_assets(&s, &send_port, INTERMEDIARY),
            Ok(true)
        );
        assert_eq!(gates::can_send_assets(&s, &send_port, ALICE), Ok(false));
        assert_eq!(
            gates::require_can_send_assets(&s, &send_port, ALICE),
            Err(VaultError::CannotSendAssets)
        );
        assert_eq!(
            gates::can_receive_shares(&s, &send_port, STRANGER),
            Ok(true)
        );
        assert_eq!(gates::can_send_shares(&s, &send_port, STRANGER), Ok(true));
        assert_eq!(
            gates::can_receive_assets(&s, &send_port, VAULT_ADDR, STRANGER),
            Ok(true)
        );

        // Direct send-assets port without intermediaries works for non-intermediaries.
        let direct_send_port = WhitelistSendAssetsPort::direct(&s);
        assert_eq!(gates::can_send_assets(&s, &direct_send_port, BOB), Ok(true));
        assert_eq!(
            gates::can_send_assets(&s, &direct_send_port, INTERMEDIARY),
            Err(VaultError::AdapterFailure)
        );

        // 3. Combined WhitelistGatesPort enforces both receive_shares and send_assets.
        let combined = WhitelistGatesPort::new(&s, &intermediaries);
        let dyn_port: &dyn GatePredicatePort = &combined;
        let dyn_store: &dyn VaultStorage = &s;
        assert_eq!(
            gates::require_can_receive_shares(dyn_store, dyn_port, ALICE),
            Ok(())
        );
        assert_eq!(
            gates::require_can_receive_shares(dyn_store, dyn_port, BOB),
            Err(VaultError::CannotReceiveShares)
        );
        assert_eq!(
            gates::require_can_send_assets(dyn_store, dyn_port, INTERMEDIARY),
            Ok(())
        );
        assert_eq!(
            gates::require_can_send_assets(dyn_store, dyn_port, ALICE),
            Err(VaultError::CannotSendAssets)
        );
        assert_eq!(
            gates::require_can_send_shares(dyn_store, dyn_port, STRANGER),
            Ok(())
        );
        assert_eq!(
            gates::require_can_receive_assets(dyn_store, dyn_port, VAULT_ADDR, STRANGER),
            Ok(())
        );
    }

    #[test]
    fn corrupted_storage_fails_closed_without_panicking() {
        let mut s = MemoryStorage::new();
        let w_key = signing_key_from_u64(0x909);
        let w = address_of(&w_key);

        // Corrupt role_setter bytes.
        s.put(
            &role_setter_key(WhitelistGateKind::ReceiveShares),
            &[0xFF; 5],
        );
        assert_eq!(
            receive_shares::role_setter(&s),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            receive_shares::set_role_setter(&mut s, ROLE_SETTER, ROLE_SETTER_2),
            Err(VaultError::StorageFailure)
        );

        // Corrupt nonce bytes.
        let mut s2 = MemoryStorage::new();
        receive_shares::initialize(&mut s2, ROLE_SETTER).unwrap();
        receive_shares::set_is_whitelister(&mut s2, ROLE_SETTER, w, true).unwrap();
        s2.put(
            &nonce_key(WhitelistGateKind::ReceiveShares, w, ALICE),
            &[0xAA; 7],
        );
        assert_eq!(
            receive_shares::nonce(&s2, w, ALICE),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            receive_shares::set_is_whitelisted_with_sig(
                &mut s2,
                GATE_RECEIVE_ADDR,
                U256::ONE,
                w,
                ALICE,
                true,
                U256::from_u64(100),
                27,
                [1u8; 32],
                [1u8; 32],
                U256::ZERO,
            ),
            Err(VaultError::StorageFailure)
        );

        // Corrupt is_intermediary bool byte.
        let mut s3 = MemoryStorage::new();
        s3.put(&is_intermediary_key(INTERMEDIARY), &[0x02]);
        assert_eq!(
            send_assets::is_intermediary(&s3, INTERMEDIARY),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            send_assets::can_send_assets(&s3, &NoIntermediaries, INTERMEDIARY),
            Err(VaultError::StorageFailure)
        );
    }

    #[test]
    fn known_ethereum_key_both_v_parities_and_precompile_port_dispatch() {
        // Known Ethereum vector from ethers-rs / web3.js:
        // privkey: 0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318
        // address: 0x2c7536E3605D9C16a7a3D7b1898e529396a65c23
        let secret: [u8; 32] = [
            0x4c, 0x08, 0x83, 0xa6, 0x91, 0x02, 0x93, 0x7d, 0x62, 0x31, 0x47, 0x1b, 0x5d, 0xbb,
            0x62, 0x04, 0xfe, 0x51, 0x29, 0x61, 0x70, 0x82, 0x79, 0x2a, 0xe4, 0x68, 0xd0, 0x1a,
            0x3f, 0x36, 0x23, 0x18,
        ];
        let expected_whitelister: Address = [
            0x2c, 0x75, 0x36, 0xe3, 0x60, 0x5d, 0x9c, 0x16, 0xa7, 0xa3, 0xd7, 0xb1, 0x89, 0x8e,
            0x52, 0x93, 0x96, 0xa6, 0x5c, 0x23,
        ];
        let key = SigningKey::from_bytes((&secret).into()).expect("valid known secp256k1 key");
        assert_eq!(address_of(&key), expected_whitelister);

        let mut s = MemoryStorage::new();
        send_assets::initialize(&mut s, ROLE_SETTER).unwrap();
        send_assets::set_is_whitelister(&mut s, ROLE_SETTER, expected_whitelister, true).unwrap();

        struct CountingPrecompile {
            keccak_calls: usize,
            ecrecover_calls: usize,
        }
        impl PrecompilePort for CountingPrecompile {
            fn keccak256(&mut self, data: &[u8]) -> [u8; 32] {
                self.keccak_calls += 1;
                keccak256(data)
            }
            fn ecrecover(
                &mut self,
                digest: &[u8; 32],
                v: u8,
                r: &[u8; 32],
                s: &[u8; 32],
            ) -> Option<Address> {
                self.ecrecover_calls += 1;
                crate::crypto::ecrecover(digest, v, r, s)
            }
        }

        let mut precompile = CountingPrecompile {
            keccak_calls: 0,
            ecrecover_calls: 0,
        };
        let chain_id = U256::from_u64(1);
        let now = U256::from_u64(500);
        let mut saw_v27 = false;
        let mut saw_v28 = false;

        for step in 0u64..16 {
            let expected_nonce = U256::from_u64(step);
            let new_val = step % 2 == 0;
            let deadline = U256::from_u64(1_000 + step);
            let (v, r, sig_s) = sign_set_is_whitelisted(
                &key,
                GATE_SEND_ADDR,
                chain_id,
                expected_whitelister,
                ALICE,
                new_val,
                expected_nonce,
                deadline,
            );
            if v == 27 {
                saw_v27 = true;
            } else if v == 28 {
                saw_v28 = true;
            }

            if step == 0 {
                send_assets::set_is_whitelisted_with_sig(
                    &mut s,
                    GATE_SEND_ADDR,
                    chain_id,
                    expected_whitelister,
                    ALICE,
                    new_val,
                    deadline,
                    v,
                    r,
                    sig_s,
                    now,
                )
                .unwrap();
            } else {
                send_assets::set_is_whitelisted_with_sig_port(
                    &mut s,
                    &mut precompile,
                    GATE_SEND_ADDR,
                    chain_id,
                    expected_whitelister,
                    ALICE,
                    new_val,
                    deadline,
                    v,
                    r,
                    sig_s,
                    now,
                )
                .unwrap();
            }
            assert_eq!(send_assets::is_whitelisted(&s, ALICE), Ok(new_val));
            assert_eq!(
                send_assets::nonce(&s, expected_whitelister, ALICE),
                Ok(U256::from_u64(step + 1))
            );
        }

        assert!(saw_v27, "expected at least one v=27 signature");
        assert!(saw_v28, "expected at least one v=28 signature");
        assert_eq!(precompile.ecrecover_calls, 15);
        assert!(precompile.keccak_calls >= 15 * 3);
    }
}
