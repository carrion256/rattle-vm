//! Lowered MIR -> validated `.rvm` integration tests for Morpho Vault V2
//! periphery whitelist gates (`rattle_morpho_v2::whitelist_gates`) composed
//! with `rattle_morpho_v2::gates` and the `erc4626`/`allocation` adapter
//! protocol.
//!
//! # Architecture and trust boundary
//!
//! This test constructs a real `rattle_mir_lower::mir::MirProgram` covering
//! every public entrypoint of `WhitelistReceiveSharesGate`
//! (`whitelist_receive_shares`) and `WhitelistSendAssetsGate`
//! (`whitelist_send_assets`), plus the `gates` no-op (`UNCONDITIONAL`) /
//! whitelist dispatch layer, `erc4626` `max_*` baseline, and policy-before-
//! adapter composition matching `erc4626.rs` / `allocation.rs`.
//!
//! The program lowers directly through `rattle_mir_lower::lower` into a
//! validated `.rvm` container using direct `rattle_storage_read` (ID 3),
//! `rattle_storage_write` (ID 4), `rattle_keccak256` (ID 9), and
//! `rattle_ecrecover` (ID 10) syscalls, validates via both
//! `vm_interp::validate_bytecode` and
//! `vm_interp::validate_bytecode_manifest_free`, and executes through
//! `vm_interp::Interpreter` + `rattle_near::near_host::NearHost` + `GasMeter`.
//! Native `rattle_morpho_v2` is used solely as an independent behavioral and
//! byte-for-byte storage oracle.
//!
//! Every `U256` storage value (`nonces[whitelister][account]`) and wire
//! assertion uses canonical 32-byte big-endian encoding, and every transition
//! and rollback is checked against `storage_root`.
//!
//! Out of scope by design: no host-side absolute-liquidity permission
//! predicates and no Solidity `multicall(bytes[])` delegatecall dispatch.
//!
//! Status note: tests lowered execution parity against the native reference
//! only (unverified source, unverified runtime).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition,
};
use rattle_morpho_v2::crypto::{ecrecover, keccak256, PrecompilePort, SoftwarePrecompile};
use rattle_morpho_v2::erc4626;
use rattle_morpho_v2::gates::{self, AllowAllPredicate};
use rattle_morpho_v2::mock_adapter::MockAdapterPort;
use rattle_morpho_v2::ports::AdapterPort;
use rattle_morpho_v2::storage_codec::{
    map_key, pair_map_key, put_bytes32, scalar_key, MemoryStorage, VaultStorage,
};
use rattle_morpho_v2::types::{Address, Bytes32, VaultError, VaultResult};
use rattle_morpho_v2::u256::{I256, U256};
use rattle_morpho_v2::whitelist_gates::{
    self, IntermediaryPort, MemoryIntermediaryPort, NoIntermediaries, WhitelistGateKind,
    WhitelistGatesPort, WhitelistReceiveSharesPort, WhitelistSendAssetsPort,
    DOMAIN_TYPEHASH_PREIMAGE, MODULE_RECEIVE_SHARES, MODULE_SEND_ASSETS,
    SET_IS_WHITELISTED_TYPEHASH_PREIMAGE,
};
use rattle_near::abi_wire::{
    canonical_bytecode_hash, copy_return_bytes_from_guest, resolve_export_selector,
};
use rattle_near::near_host::{NearHost, NearHostBackend};
use rattle_near::storage_keys::guest_storage_key;
use vm_exec_core::ExitReason;
use vm_gas::{words32, GasMeter, GasSchedule};
use vm_interp::abi::HostCode;
use vm_interp::{Interpreter, RunError, DEFAULT_MEMORY_SIZE_BYTES_V1};
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_VIEW_V1};
use vm_spec::opcodes::Opcode;
use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;
use vm_types::{Gas, ReadContextV1};

const VM_GAS_BUDGET: Gas = 6_000_000;

const ZERO_ADDR: Address = [0u8; 20];
const MAX_ADDR: Address = [0xFF; 20];
const ROLE_SETTER: Address = [0x11; 20];
const ROLE_SETTER_2: Address = [0x12; 20];
const ALICE: Address = [0xA1; 20];
const BOB: Address = [0xB2; 20];
const STRANGER: Address = [0x99; 20];
const INTERMEDIARY: Address = [0xC1; 20];
const INTERMEDIARY_2: Address = [0xC2; 20];
const GATE_RS_ADDR: Address = [0xD1; 20];
const GATE_SA_ADDR: Address = [0xD2; 20];
const ADAPTER_ADDR: Address = [0xAD; 20];

// Disjoint host-port bridge (`b"mwlgp\x01"`, disjoint from `b"mv2\x01"`).
const PORT_PFX: &[u8] = b"mwlgp\x01";
const PORT_INTERMEDIARY_INIT: u8 = 1; // 27B -> status[1] || initiator[20]
const PORT_ADAPTER_ALLOCATE: u8 = 2; // 83B -> status[1]

// Canonical wire status tags returned by lowered entrypoints.
const STATUS_OK: u8 = 0;
const ERR_UNAUTHORIZED: u8 = 1;
const ERR_DEADLINE_EXPIRED: u8 = 2;
const ERR_INVALID_SIGNER: u8 = 3;
const ERR_ARITH_OVERFLOW: u8 = 4;
const ERR_CANNOT_RECEIVE_SHARES: u8 = 5;
const ERR_CANNOT_SEND_ASSETS: u8 = 6;
const ERR_ADAPTER_FAILURE: u8 = 7;
const ERR_STORAGE_FAILURE: u8 = 8;

const ERR_MAP: &[(u8, VaultError)] = &[
    (ERR_UNAUTHORIZED, VaultError::Unauthorized),
    (ERR_DEADLINE_EXPIRED, VaultError::PermitDeadlineExpired),
    (ERR_INVALID_SIGNER, VaultError::InvalidSigner),
    (ERR_ARITH_OVERFLOW, VaultError::ArithmeticOverflow),
    (ERR_CANNOT_RECEIVE_SHARES, VaultError::CannotReceiveShares),
    (ERR_CANNOT_SEND_ASSETS, VaultError::CannotSendAssets),
    (ERR_ADAPTER_FAILURE, VaultError::AdapterFailure),
    (ERR_STORAGE_FAILURE, VaultError::StorageFailure),
];

fn enc_err(e: VaultError) -> u8 {
    ERR_MAP
        .iter()
        .find(|(_, v)| *v == e)
        .map(|(k, _)| *k)
        .unwrap_or(ERR_ADAPTER_FAILURE)
}

fn dec_err(tag: u8) -> VaultError {
    ERR_MAP
        .iter()
        .find(|(k, _)| *k == tag)
        .expect("known error tag")
        .1
}

// Alphabetical root function indices (`c_*` roots precede `h_*` helpers).
const FN_ERC4626_MAX_BOUNDS: u32 = 0;
const FN_GATE_CAN_RECEIVE_SHARES: u32 = 1;
const FN_GATE_CAN_SEND_ASSETS: u32 = 2;
const FN_GATE_ENTER_CHECK_AND_ALLOCATE: u32 = 3;
const FN_GATE_SET_RECEIVE_SHARES_GATE: u32 = 4;
const FN_GATE_SET_SEND_ASSETS_GATE: u32 = 5;
const FN_RS_CAN_RECEIVE_SHARES: u32 = 6;
const FN_RS_INITIALIZE: u32 = 7;
const FN_RS_IS_WHITELISTED: u32 = 8;
const FN_RS_IS_WHITELISTER: u32 = 9;
const FN_RS_NONCE: u32 = 10;
const FN_RS_ROLE_SETTER: u32 = 11;
const FN_RS_SET_IS_WHITELISTED: u32 = 12;
const FN_RS_SET_IS_WHITELISTED_WITH_SIG: u32 = 13;
const FN_RS_SET_IS_WHITELISTER: u32 = 14;
const FN_RS_SET_ROLE_SETTER: u32 = 15;
const FN_SA_CAN_SEND_ASSETS: u32 = 16;
const FN_SA_INITIALIZE: u32 = 17;
const FN_SA_IS_INTERMEDIARY: u32 = 18;
const FN_SA_IS_WHITELISTED: u32 = 19;
const FN_SA_IS_WHITELISTER: u32 = 20;
const FN_SA_NONCE: u32 = 21;
const FN_SA_ROLE_SETTER: u32 = 22;
const FN_SA_SET_IS_INTERMEDIARY: u32 = 23;
const FN_SA_SET_IS_WHITELISTED: u32 = 24;
const FN_SA_SET_IS_WHITELISTED_WITH_SIG: u32 = 25;
const FN_SA_SET_IS_WHITELISTER: u32 = 26;
const FN_SA_SET_ROLE_SETTER: u32 = 27;

const U8: Ty = Ty::Int(IntTy::U8);
const U32: Ty = Ty::Int(IntTy::U32);
const U64: Ty = Ty::Int(IntTy::U64);
const PTR: Ty = Ty::RawPointer;

// Helper function IDs (roots use 1..=28).
const H_ZERO: u64 = 100;
const H_COPY: u64 = 101;
const H_IS_ZERO: u64 = 102;
const H_BYTES_EQ: u64 = 103;
const H_U256_LT: u64 = 104;
const H_U256_ADD: u64 = 105;
const H_READ_CHK: u64 = 106;
const H_READ_BOOL: u64 = 107;
const H_BUILD_MAP_KEY: u64 = 108;
const H_BUILD_NONCE_KEY: u64 = 109;
const H_REQ_ROLE_SETTER: u64 = 110;
const H_REQ_WHITELISTER: u64 = 111;
const H_INITIALIZE: u64 = 112;
const H_ROLE_SETTER: u64 = 113;
const H_SET_ROLE_SETTER: u64 = 114;
const H_GET_MAP_BOOL: u64 = 115;
const H_SET_IS_WHITELISTER: u64 = 116;
const H_SET_IS_WHITELISTED: u64 = 117;
const H_SET_IS_INTERMEDIARY: u64 = 118;
const H_GET_NONCE: u64 = 119;
const H_SET_WITH_SIG: u64 = 120;
const H_CAN_SEND_ASSETS: u64 = 121;
const H_GATE_CAN_RS: u64 = 122;
const H_GATE_CAN_SA: u64 = 123;
const H_GATE_ENTER_ALLOC: u64 = 124;

// Workspace type IDs.
const TY_WS_SM: u64 = 200; // 128B (keys / flags / addresses / small port reqs)
const TY_WS_OUT: u64 = 201; // 144B (entry output staging)
const TY_WS_SIG: u64 = 202; // 768B (EIP-712 + ecrecover + nonce + keys)

// Static type & value ID bases.
const TY_ST_BASE: u64 = 220;
const ST_BASE: u64 = 320;

// Static table indices:
// 0=rs_init 1=rs_rs 2=rs_wlr 3=rs_wld 4=rs_nc
// 5=sa_init 6=sa_rs 7=sa_wlr 8=sa_wld 9=sa_int 10=sa_nc
// 11=g_rs 12=g_sa 13=dom_pre 14=set_pre 15=port_pfx 16=one 17=lp20
const ST_RS_INIT: u64 = 0;
const ST_RS_RS: u64 = 1;
const ST_RS_WLR: u64 = 2;
const ST_RS_WLD: u64 = 3;
const ST_RS_NC: u64 = 4;
const ST_SA_INIT: u64 = 5;
const ST_SA_RS: u64 = 6;
const ST_SA_WLR: u64 = 7;
const ST_SA_WLD: u64 = 8;
const ST_SA_INT: u64 = 9;
const ST_SA_NC: u64 = 10;
const ST_G_RS: u64 = 11;
const ST_G_SA: u64 = 12;
const ST_DOM_PRE: u64 = 13;
const ST_SET_PRE: u64 = 14;
const ST_PORT_PFX: u64 = 15;
const ST_ONE: u64 = 16;
const ST_LP20: u64 = 17;

// ============================================================================
// Pure-Rust secp256k1 deterministic EIP-712 signer (zero extra dependencies)
// ============================================================================

/// secp256k1 curve order `n`.
const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// secp256k1 generator `G.x` (even `G.y`, so `k = 1` has `v = 27`).
const SECP256K1_GX: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

fn secp_n() -> U256 {
    U256::from_be_bytes(SECP256K1_N)
}

fn mod_n(x: U256) -> U256 {
    let n = secp_n();
    if x >= n {
        x.checked_sub(n).expect("x >= n")
    } else {
        x
    }
}

fn add_mod_n(a: U256, b: U256) -> U256 {
    let n = secp_n();
    let a = mod_n(a);
    let b = mod_n(b);
    let gap = n.checked_sub(b).expect("b < n");
    if a >= gap {
        a.checked_sub(gap).expect("a >= n - b")
    } else {
        a.checked_add(b).expect("a + b < n")
    }
}

fn mul_mod_n(a: U256, b: U256) -> U256 {
    let mut acc = U256::ZERO;
    let mut base = mod_n(a);
    let bytes = b.to_be_bytes();
    for &byte in bytes.iter().rev() {
        for bit in 0..8 {
            if (byte >> bit) & 1 == 1 {
                acc = add_mod_n(acc, base);
            }
            base = add_mod_n(base, base);
        }
    }
    acc
}

/// Deterministic real secp256k1 signature with `k = 1` (`R = G`, `r = G.x`, `v = 27`,
/// `s = (z + r * d) mod n`). Verifies directly under `k256` in `ecrecover`.
fn sign_digest_evm(privkey: U256, digest: &Bytes32) -> (u8, Bytes32, Bytes32) {
    let r = U256::from_be_bytes(SECP256K1_GX);
    let z = mod_n(U256::from_be_bytes(*digest));
    let rd = mul_mod_n(r, mod_n(privkey));
    let s = add_mod_n(z, rd);
    assert!(!s.is_zero(), "degenerate s == 0");
    (27, SECP256K1_GX, s.to_be_bytes())
}

/// Produces the malleable `(v', r, n - s)` secp256k1 twin (switches low-s <-> high-s and 27 <-> 28).
fn malleable_twin(v: u8, r: Bytes32, s: Bytes32) -> (u8, Bytes32, Bytes32) {
    let s_u = U256::from_be_bytes(s);
    let twin_s = secp_n().checked_sub(s_u).expect("s < n");
    let twin_v = if v == 27 { 28 } else { 27 };
    (twin_v, r, twin_s.to_be_bytes())
}

/// Derives the exact Ethereum address of `privkey` via `ecrecover` over a fixed prehash.
fn address_for_privkey(privkey: U256) -> Address {
    let probe = keccak256(b"rattle-morpho-v2:addr-probe");
    let (v, r, s) = sign_digest_evm(privkey, &probe);
    ecrecover(&probe, v, &r, &s).expect("valid secp256k1 key recovers address")
}

#[allow(clippy::too_many_arguments)]
fn sign_set_is_whitelisted(
    privkey: U256,
    contract_address: Address,
    chain_id: U256,
    whitelister: Address,
    account: Address,
    new_is_whitelisted: bool,
    nonce_val: U256,
    deadline: U256,
) -> (u8, Bytes32, Bytes32) {
    let hash_struct = whitelist_gates::hash_set_is_whitelisted_struct(
        whitelister,
        account,
        new_is_whitelisted,
        nonce_val,
        deadline,
    )
    .expect("struct hash");
    let dom = whitelist_gates::domain_separator(chain_id, contract_address).expect("domain sep");
    let digest = whitelist_gates::eip712_digest(dom, hash_struct);
    sign_digest_evm(privkey, &digest)
}

fn limbs(l: [u64; 4]) -> U256 {
    let mut out = [0u8; 32];
    for (i, w) in l.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
    }
    U256::from_be_bytes(out)
}

// ============================================================================
// Deterministic storage root and NEAR test backend
// ============================================================================

fn storage_root(entries: &BTreeMap<Vec<u8>, Vec<u8>>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rattle-near:morpho-whitelist-gates:storage-root:v1");
    hasher.update(&(entries.len() as u64).to_be_bytes());
    for (k, v) in entries {
        hasher.update(&(k.len() as u64).to_be_bytes());
        hasher.update(k);
        hasher.update(&(v.len() as u64).to_be_bytes());
        hasher.update(v);
    }
    *hasher.finalize().as_bytes()
}

fn oracle_map(store: &MemoryStorage) -> BTreeMap<Vec<u8>, Vec<u8>> {
    store.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn module_subroot(entries: &BTreeMap<Vec<u8>, Vec<u8>>, module: &str) -> [u8; 32] {
    let needle = {
        let mut v = Vec::new();
        v.extend_from_slice(&(module.len() as u32).to_le_bytes());
        v.extend_from_slice(module.as_bytes());
        v
    };
    let filtered: BTreeMap<Vec<u8>, Vec<u8>> = entries
        .iter()
        .filter(|(k, _)| k.len() >= 5 + needle.len() && k[5..5 + needle.len()] == needle[..])
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    storage_root(&filtered)
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    keccak_calls: u32,
    ecrecover_calls: u32,
    intermediary_calls: u32,
    adapter_allocate_calls: u32,
    last_adapter_call: Option<(Address, U256, [u8; 4], Address)>,
    fail_writes: bool,
    force_zero_ecrecover: bool,
}

struct TestNearBackend<'a> {
    kv: Rc<RefCell<KvState>>,
    intermediaries: &'a MemoryIntermediaryPort,
    adapters: &'a RefCell<MockAdapterPort>,
}

impl NearHostBackend for TestNearBackend<'_> {
    fn input(&mut self, _: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        Ok(300_000_000_000_000)
    }

    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        if key.len() > 33 && key[33..].starts_with(PORT_PFX) {
            let body = &key[33 + PORT_PFX.len()..];
            let resp = match body {
                [PORT_INTERMEDIARY_INIT, r @ ..] if r.len() == 20 => {
                    let addr: Address = r.try_into().map_err(|_| ErrorCode::StorageFault)?;
                    self.kv.borrow_mut().intermediary_calls += 1;
                    let mut out = vec![0u8; 21];
                    match self.intermediaries.initiator(addr) {
                        Ok(init) => out[1..21].copy_from_slice(&init),
                        Err(e) => out[0] = enc_err(e),
                    }
                    out
                }
                [PORT_ADAPTER_ALLOCATE, r @ ..] if r.len() == 76 => {
                    let adp: Address = r[0..20].try_into().map_err(|_| ErrorCode::StorageFault)?;
                    let assets = U256::from_be_bytes(
                        r[20..52].try_into().map_err(|_| ErrorCode::StorageFault)?,
                    );
                    let selector: [u8; 4] =
                        r[52..56].try_into().map_err(|_| ErrorCode::StorageFault)?;
                    let sender: Address =
                        r[56..76].try_into().map_err(|_| ErrorCode::StorageFault)?;
                    {
                        let mut st = self.kv.borrow_mut();
                        st.adapter_allocate_calls += 1;
                        st.last_adapter_call = Some((adp, assets, selector, sender));
                    }
                    match self
                        .adapters
                        .borrow_mut()
                        .allocate(adp, &[], assets, selector, sender)
                    {
                        Ok(_) => vec![STATUS_OK],
                        Err(e) => vec![enc_err(e)],
                    }
                }
                _ => return Err(ErrorCode::StorageFault),
            };
            return Ok(Some(resp));
        }
        match self.kv.borrow().entries.get(key) {
            None => Ok(None),
            Some(v) if v.len() as u64 > max_len => Err(ErrorCode::StorageFault),
            Some(v) => Ok(Some(v.clone())),
        }
    }

    fn storage_write(&mut self, key: &[u8], val: &[u8]) -> Result<(), ErrorCode> {
        let mut st = self.kv.borrow_mut();
        if st.fail_writes {
            return Err(ErrorCode::StorageFault);
        }
        st.entries.insert(key.to_vec(), val.to_vec());
        Ok(())
    }

    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
        let mut st = self.kv.borrow_mut();
        if st.fail_writes {
            return Err(ErrorCode::StorageFault);
        }
        st.entries.remove(key);
        Ok(())
    }

    fn context(&mut self, _: u64) -> Result<ReadContextV1, ErrorCode> {
        Err(ErrorCode::ContextFault)
    }

    fn keccak256(&mut self, data: &[u8]) -> Result<[u8; 32], HostCode> {
        self.kv.borrow_mut().keccak_calls += 1;
        let mut pre = SoftwarePrecompile;
        Ok(pre.keccak256(data))
    }

    fn ecrecover(
        &mut self,
        digest: &[u8; 32],
        v: u8,
        r: &[u8; 32],
        s: &[u8; 32],
    ) -> Result<Option<[u8; 20]>, HostCode> {
        let zero_mode = {
            let mut st = self.kv.borrow_mut();
            st.ecrecover_calls += 1;
            st.force_zero_ecrecover
        };
        if zero_mode {
            return Ok(Some(ZERO_ADDR));
        }
        let mut pre = SoftwarePrecompile;
        Ok(pre.ecrecover(digest, v, r, s))
    }

    fn log_utf8(&mut self, _: &[u8]) {}
    fn value_return(&mut self, _: &[u8]) {}
    fn fail_utf8(&mut self, _: &[u8]) -> ErrorCode {
        ErrorCode::HostError
    }
}

// ============================================================================
// Compact MIR builder
// ============================================================================

fn cp(l: u32) -> Operand {
    Operand::Copy(l)
}
fn k(ty: Ty, v: u64) -> Operand {
    Operand::Constant(ty, v)
}
fn ret8(v: u8) -> Statement {
    Statement::Return(k(U8, u64::from(v)))
}
fn bin(d: u32, op: BinaryOp, ty: Ty, a: Operand, b: Operand) -> Statement {
    Statement::Assign(d, Rvalue::Binary(op, ty, a, b))
}
fn cast(d: u32, f: Ty, t: Ty, v: Operand) -> Statement {
    Statement::Assign(d, Rvalue::Cast(f, t, v))
}
fn call(d: u32, id: u64, args: &[Operand]) -> Statement {
    Statement::Call(d, FunctionRef::Function(id, Vec::new()), args.to_vec())
}
fn sys(d: u32, name: &[u8], args: &[Operand]) -> Statement {
    Statement::Assign(
        d,
        Rvalue::Intrinsic(Intrinsic::SystemCall(name.to_vec()), args.to_vec()),
    )
}
fn srd(d: u32, kp: u32, kl: Operand, op: u32, ol: u64) -> Statement {
    sys(d, b"rattle_storage_read", &[cp(kp), kl, cp(op), k(U32, ol)])
}
fn swr(d: u32, kp: u32, kl: Operand, vp: u32, vl: u64) -> Statement {
    sys(
        d,
        b"rattle_storage_write",
        &[cp(kp), kl, cp(vp), k(U32, vl)],
    )
}
fn kecc(d: u32, ip: u32, il: u64, op: u32) -> Statement {
    sys(d, b"rattle_keccak256", &[cp(ip), k(U32, il), cp(op)])
}
fn ecrec(d: u32, ip: u32, op: u32) -> Statement {
    sys(d, b"rattle_ecrecover", &[cp(ip), k(U32, 128), cp(op)])
}
fn cond(c: u32, t: Vec<Statement>, e: Vec<Statement>) -> Statement {
    Statement::Cond(cp(c), t, e)
}
fn at(p: u32, o: Operand) -> Place {
    Place {
        pointer: cp(p),
        ty: U8,
        projections: vec![Projection::Further(o)],
    }
}
fn ld8(d: u32, p: u32, o: Operand) -> Statement {
    Statement::Assign(d, Rvalue::Load(at(p, o)))
}
fn st8(p: u32, o: Operand, v: Operand) -> Statement {
    Statement::Store(at(p, o), v)
}
fn poff(d: u32, b: u32, o: u64) -> Statement {
    Statement::Assign(d, Rvalue::AddressOf(at(b, k(U32, o))))
}
fn poff_dyn(d: u32, b: u32, o: u32) -> Statement {
    Statement::Assign(d, Rvalue::AddressOf(at(b, cp(o))))
}
fn sptr(d: u32, i: u64) -> Statement {
    Statement::Assign(d, Rvalue::StaticPointer(ST_BASE + i))
}
fn copy(u: u32, d: u32, s: u32, n: u64) -> Statement {
    call(u, H_COPY, &[cp(d), cp(s), k(U32, n)])
}
fn copy_dyn(u: u32, d: u32, s: u32, n: u32) -> Statement {
    call(u, H_COPY, &[cp(d), cp(s), cp(n)])
}
fn zero(u: u32, d: u32, n: u64) -> Statement {
    call(u, H_ZERO, &[cp(d), k(U32, n)])
}
fn bail(c: u32, e: u8) -> Statement {
    cond(c, vec![ret8(e)], Vec::new())
}
fn ret_err(s: &mut Vec<Statement>, st: u32, ne: u32) {
    s.push(bin(ne, BinaryOp::Ne, U8, cp(st), k(U8, 0)));
    s.push(cond(ne, vec![Statement::Return(cp(st))], Vec::new()));
}
fn loop_u(i: u32, d: u32, ty: Ty, lim: Operand, mut inn: Vec<Statement>) -> Vec<Statement> {
    let mut b = vec![
        bin(d, BinaryOp::Ge, ty, cp(i), lim),
        cond(d, vec![Statement::Exit(1)], vec![]),
    ];
    b.append(&mut inn);
    b.push(bin(i, BinaryOp::Add(Mode::Strict), ty, cp(i), k(ty, 1)));
    vec![
        Statement::Assign(i, Rvalue::Operand(k(ty, 0))),
        Statement::Block(vec![Statement::Loop(b)]),
    ]
}

struct FnB {
    p: Vec<Ty>,
    v: Vec<Ty>,
    t: Vec<Term>,
}
impl FnB {
    fn new(p: Vec<Ty>, ws_ty: Option<u64>) -> Self {
        let t = ws_ty
            .map(|id| vec![Term::Named(id, Vec::new())])
            .unwrap_or_default();
        Self {
            p,
            v: Vec::new(),
            t,
        }
    }
    fn l(&mut self, ty: Ty) -> u32 {
        let i = (self.p.len() + self.v.len()) as u32;
        self.v.push(ty);
        i
    }
    fn ls<const N: usize>(&mut self, ty: Ty) -> [u32; N] {
        std::array::from_fn(|_| self.l(ty))
    }
    fn build(self, id: u64, name: &str, result: Ty, body: Vec<Statement>) -> Function {
        let generics = Generics {
            parameter_count: 0,
            terms: self.t,
        };
        Function {
            id,
            name: name.to_string(),
            generics,
            parameters: self.p,
            result,
            variables: self.v,
            entry: Entry::Start,
            body,
        }
    }
}

fn buf_decl(id: u64, name: &str, len: usize) -> Declaration {
    let generics = Generics {
        parameter_count: 0,
        terms: Vec::new(),
    };
    let td = TypeDefinition {
        generics,
        variants: vec![vec![U8; len]],
        repr: Repr::default(),
        hides_niche: false,
    };
    Declaration {
        id,
        name: name.to_string(),
        kind: DeclarationKind::Type(td),
    }
}

fn static_decls(tid: u64, sid: u64, name: &str, bytes: &[u8]) -> [Declaration; 2] {
    let fields = bytes
        .iter()
        .map(|&b| Constant::Scalar(U8, u128::from(b)))
        .collect();
    let st = Static {
        id: sid,
        name: name.to_string(),
        terms: vec![Term::Named(tid, Vec::new())],
        ty: Ty::Term(0),
        initial: Constant::Aggregate(Ty::Term(0), 0, fields),
        writable: false,
    };
    [
        buf_decl(tid, &format!("K_{name}"), bytes.len()),
        Declaration {
            id: sid,
            name: name.to_string(),
            kind: DeclarationKind::Static(st),
        },
    ]
}

// ============================================================================
// MIR helpers (`h_*`) implementing full whitelist_gates + gates semantics
// ============================================================================

fn build_helpers(kl: &[u64]) -> Vec<Function> {
    let mut fns = Vec::new();
    let ur = || Statement::Return(k(Ty::Unit, 0));

    // h_zero(dst, len)
    let mut b = FnB::new(vec![PTR, U32], None);
    let (i, d) = (b.l(U32), b.l(Ty::Bool));
    let mut body = loop_u(i, d, U32, cp(1), vec![st8(0, cp(i), k(U8, 0))]);
    body.push(ur());
    fns.push(b.build(H_ZERO, "h_zero", Ty::Unit, body));

    // h_copy(dst, src, len)
    let mut b = FnB::new(vec![PTR, PTR, U32], None);
    let (i, d, v) = (b.l(U32), b.l(Ty::Bool), b.l(U8));
    let mut body = loop_u(
        i,
        d,
        U32,
        cp(2),
        vec![ld8(v, 1, cp(i)), st8(0, cp(i), cp(v))],
    );
    body.push(ur());
    fns.push(b.build(H_COPY, "h_copy", Ty::Unit, body));

    // h_is_zero(ptr, len) -> bool
    let mut b = FnB::new(vec![PTR, U32], None);
    let (i, v) = (b.l(U32), b.l(U8));
    let [d, nz] = b.ls(Ty::Bool);
    let inn = vec![
        ld8(v, 0, cp(i)),
        bin(nz, BinaryOp::Ne, U8, cp(v), k(U8, 0)),
        cond(nz, vec![Statement::Return(k(Ty::Bool, 0))], Vec::new()),
    ];
    let mut body = loop_u(i, d, U32, cp(1), inn);
    body.push(Statement::Return(k(Ty::Bool, 1)));
    fns.push(b.build(H_IS_ZERO, "h_is_zero", Ty::Bool, body));

    // h_bytes_eq(a, b, len) -> bool
    let mut b = FnB::new(vec![PTR, PTR, U32], None);
    let i = b.l(U32);
    let [av, bv] = b.ls(U8);
    let [d, ne] = b.ls(Ty::Bool);
    let inn = vec![
        ld8(av, 0, cp(i)),
        ld8(bv, 1, cp(i)),
        bin(ne, BinaryOp::Ne, U8, cp(av), cp(bv)),
        cond(ne, vec![Statement::Return(k(Ty::Bool, 0))], Vec::new()),
    ];
    let mut body = loop_u(i, d, U32, cp(2), inn);
    body.push(Statement::Return(k(Ty::Bool, 1)));
    fns.push(b.build(H_BYTES_EQ, "h_bytes_eq", Ty::Bool, body));

    // h_u256_lt(a, b) -> bool (canonical 32-byte BE unsigned `<`)
    let mut b = FnB::new(vec![PTR; 2], None);
    let i = b.l(U32);
    let [ab, bb] = b.ls(U8);
    let [d, lt, gt] = b.ls(Ty::Bool);
    let inn = vec![
        ld8(ab, 0, cp(i)),
        ld8(bb, 1, cp(i)),
        bin(lt, BinaryOp::Lt, U8, cp(ab), cp(bb)),
        cond(lt, vec![Statement::Return(k(Ty::Bool, 1))], Vec::new()),
        bin(gt, BinaryOp::Gt, U8, cp(ab), cp(bb)),
        cond(gt, vec![Statement::Return(k(Ty::Bool, 0))], Vec::new()),
    ];
    let mut body = loop_u(i, d, U32, k(U32, 32), inn);
    body.push(Statement::Return(k(Ty::Bool, 0)));
    fns.push(b.build(H_U256_LT, "h_u256_lt", Ty::Bool, body));

    // h_u256_add(a, b, out) -> bool (canonical 32-byte BE checked add; false on 256-bit overflow)
    let mut b = FnB::new(vec![PTR; 3], None);
    let [i, pos, c, av, bv, t1, t2, lo32, hi] = b.ls(U32);
    let [ab, bb, lo] = b.ls(U8);
    let [d, ok] = b.ls(Ty::Bool);
    let inn = vec![
        bin(pos, BinaryOp::Sub(Mode::Strict), U32, k(U32, 31), cp(i)),
        ld8(ab, 0, cp(pos)),
        ld8(bb, 1, cp(pos)),
        cast(av, U8, U32, cp(ab)),
        cast(bv, U8, U32, cp(bb)),
        bin(t1, BinaryOp::Add(Mode::Strict), U32, cp(av), cp(bv)),
        bin(t2, BinaryOp::Add(Mode::Strict), U32, cp(t1), cp(c)),
        bin(lo32, BinaryOp::BitAnd, U32, cp(t2), k(U32, 0xFF)),
        cast(lo, U32, U8, cp(lo32)),
        st8(2, cp(pos), cp(lo)),
        bin(hi, BinaryOp::Shr(Mode::Strict), U32, cp(t2), k(U32, 8)),
        Statement::Assign(c, Rvalue::Operand(cp(hi))),
    ];
    let mut body = vec![Statement::Assign(c, Rvalue::Operand(k(U32, 0)))];
    body.extend(loop_u(i, d, U32, k(U32, 32), inn));
    body.extend([
        bin(ok, BinaryOp::Eq, U32, cp(c), k(U32, 0)),
        Statement::Return(cp(ok)),
    ]);
    fns.push(b.build(H_U256_ADD, "h_u256_add", Ty::Bool, body));

    // h_read_chk(kp, kl, out, vl) -> u8
    let mut b = FnB::new(vec![PTR, U32, PTR, U32], None);
    let [desc, l64, want] = b.ls(U64);
    let [abs, bad] = b.ls(Ty::Bool);
    let u = b.l(Ty::Unit);
    let a_arm = vec![call(u, H_ZERO, &[cp(2), cp(3)]), ret8(STATUS_OK)];
    let body = vec![
        sys(desc, b"rattle_storage_read", &[cp(0), cp(1), cp(2), cp(3)]),
        bin(abs, BinaryOp::Eq, U64, cp(desc), k(U64, 0)),
        cond(abs, a_arm, Vec::new()),
        cast(l64, U32, U64, cp(3)),
        bin(want, BinaryOp::BitOr, U64, k(U64, 1u64 << 63), cp(l64)),
        bin(bad, BinaryOp::Ne, U64, cp(desc), cp(want)),
        bail(bad, ERR_STORAGE_FAILURE),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_READ_CHK, "h_read_chk", U8, body));

    // h_read_bool(kp, kl, out) -> u8
    let mut b = FnB::new(vec![PTR, U32, PTR], None);
    let [st, bv] = b.ls(U8);
    let [ne, bad] = b.ls(Ty::Bool);
    let body = vec![
        call(st, H_READ_CHK, &[cp(0), cp(1), cp(2), k(U32, 1)]),
        bin(ne, BinaryOp::Ne, U8, cp(st), k(U8, 0)),
        cond(ne, vec![Statement::Return(cp(st))], Vec::new()),
        ld8(bv, 2, k(U32, 0)),
        bin(bad, BinaryOp::Gt, U8, cp(bv), k(U8, 1)),
        bail(bad, ERR_STORAGE_FAILURE),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_READ_BOOL, "h_read_bool", U8, body));

    // h_build_map_key(kind: u8, ftag: u8, addr: ptr, dst: ptr) -> u32
    // ftag: 0=is_whitelister, 1=is_whitelisted, 2=is_intermediary (SA only)
    let mut b = FnB::new(vec![U8, U8, PTR, PTR], None);
    let [sp, pa] = b.ls(PTR);
    let [plen, tot] = b.ls(U32);
    let [is_rs, is_f0, is_f1] = b.ls(Ty::Bool);
    let u = b.l(Ty::Unit);
    let pick_rs = vec![
        bin(is_f0, BinaryOp::Eq, U8, cp(1), k(U8, 0)),
        cond(
            is_f0,
            vec![
                sptr(sp, ST_RS_WLR),
                Statement::Assign(plen, Rvalue::Operand(k(U32, kl[ST_RS_WLR as usize]))),
            ],
            vec![
                sptr(sp, ST_RS_WLD),
                Statement::Assign(plen, Rvalue::Operand(k(U32, kl[ST_RS_WLD as usize]))),
            ],
        ),
    ];
    let pick_sa = vec![
        bin(is_f0, BinaryOp::Eq, U8, cp(1), k(U8, 0)),
        cond(
            is_f0,
            vec![
                sptr(sp, ST_SA_WLR),
                Statement::Assign(plen, Rvalue::Operand(k(U32, kl[ST_SA_WLR as usize]))),
            ],
            vec![
                bin(is_f1, BinaryOp::Eq, U8, cp(1), k(U8, 1)),
                cond(
                    is_f1,
                    vec![
                        sptr(sp, ST_SA_WLD),
                        Statement::Assign(plen, Rvalue::Operand(k(U32, kl[ST_SA_WLD as usize]))),
                    ],
                    vec![
                        sptr(sp, ST_SA_INT),
                        Statement::Assign(plen, Rvalue::Operand(k(U32, kl[ST_SA_INT as usize]))),
                    ],
                ),
            ],
        ),
    ];
    let body = vec![
        bin(is_rs, BinaryOp::Eq, U8, cp(0), k(U8, 0)),
        cond(is_rs, pick_rs, pick_sa),
        copy_dyn(u, 3, sp, plen),
        poff_dyn(pa, 3, plen),
        copy(u, pa, 2, 20),
        bin(tot, BinaryOp::Add(Mode::Strict), U32, cp(plen), k(U32, 20)),
        Statement::Return(cp(tot)),
    ];
    fns.push(b.build(H_BUILD_MAP_KEY, "h_build_map_key", U32, body));

    // h_build_nonce_key(kind: u8, whitelister: ptr, account: ptr, dst: ptr) -> u32
    let mut b = FnB::new(vec![U8, PTR, PTR, PTR], None);
    let [sp, lp, pw, plp, pa] = b.ls(PTR);
    let [plen, o_lp, o_a, tot] = b.ls(U32);
    let is_rs = b.l(Ty::Bool);
    let u = b.l(Ty::Unit);
    let body = vec![
        bin(is_rs, BinaryOp::Eq, U8, cp(0), k(U8, 0)),
        cond(
            is_rs,
            vec![
                sptr(sp, ST_RS_NC),
                Statement::Assign(plen, Rvalue::Operand(k(U32, kl[ST_RS_NC as usize]))),
            ],
            vec![
                sptr(sp, ST_SA_NC),
                Statement::Assign(plen, Rvalue::Operand(k(U32, kl[ST_SA_NC as usize]))),
            ],
        ),
        copy_dyn(u, 3, sp, plen),
        poff_dyn(pw, 3, plen),
        copy(u, pw, 1, 20),
        bin(o_lp, BinaryOp::Add(Mode::Strict), U32, cp(plen), k(U32, 20)),
        poff_dyn(plp, 3, o_lp),
        sptr(lp, ST_LP20),
        copy(u, plp, lp, 4),
        bin(o_a, BinaryOp::Add(Mode::Strict), U32, cp(o_lp), k(U32, 4)),
        poff_dyn(pa, 3, o_a),
        copy(u, pa, 2, 20),
        bin(tot, BinaryOp::Add(Mode::Strict), U32, cp(o_a), k(U32, 20)),
        Statement::Return(cp(tot)),
    ];
    fns.push(b.build(H_BUILD_NONCE_KEY, "h_build_nonce_key", U32, body));

    // h_role_setter(kind: u8, out_addr: ptr) -> u8
    let mut b = FnB::new(vec![U8, PTR], None);
    let sp = b.l(PTR);
    let klen = b.l(U32);
    let is_rs = b.l(Ty::Bool);
    let st = b.l(U8);
    let body = vec![
        bin(is_rs, BinaryOp::Eq, U8, cp(0), k(U8, 0)),
        cond(
            is_rs,
            vec![
                sptr(sp, ST_RS_RS),
                Statement::Assign(klen, Rvalue::Operand(k(U32, kl[ST_RS_RS as usize]))),
            ],
            vec![
                sptr(sp, ST_SA_RS),
                Statement::Assign(klen, Rvalue::Operand(k(U32, kl[ST_SA_RS as usize]))),
            ],
        ),
        call(st, H_READ_CHK, &[cp(sp), cp(klen), cp(1), k(U32, 20)]),
        Statement::Return(cp(st)),
    ];
    fns.push(b.build(H_ROLE_SETTER, "h_role_setter", U8, body));

    // h_req_role_setter(kind: u8, caller: ptr) -> u8
    let mut b = FnB::new(vec![U8, PTR], Some(TY_WS_SM));
    let ws = b.l(PTR);
    let [z, ne, eq] = b.ls(Ty::Bool);
    let st = b.l(U8);
    let mut inn = vec![
        call(z, H_IS_ZERO, &[cp(1), k(U32, 20)]),
        bail(z, ERR_UNAUTHORIZED),
        call(st, H_ROLE_SETTER, &[cp(0), cp(ws)]),
    ];
    ret_err(&mut inn, st, ne);
    inn.extend([
        call(eq, H_BYTES_EQ, &[cp(1), cp(ws), k(U32, 20)]),
        cond(eq, Vec::new(), vec![ret8(ERR_UNAUTHORIZED)]),
        ret8(STATUS_OK),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_REQ_ROLE_SETTER, "h_req_role_setter", U8, body));

    // h_get_map_bool(kind: u8, ftag: u8, account: ptr, out_flag: ptr) -> u8
    let mut b = FnB::new(vec![U8, U8, PTR, PTR], Some(TY_WS_SM));
    let ws = b.l(PTR);
    let klen = b.l(U32);
    let st = b.l(U8);
    let inn = vec![
        call(klen, H_BUILD_MAP_KEY, &[cp(0), cp(1), cp(2), cp(ws)]),
        call(st, H_READ_BOOL, &[cp(ws), cp(klen), cp(3)]),
        Statement::Return(cp(st)),
    ];
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_GET_MAP_BOOL, "h_get_map_bool", U8, body));

    // h_req_whitelister(kind: u8, caller: ptr) -> u8
    let mut b = FnB::new(vec![U8, PTR], Some(TY_WS_SM));
    let ws = b.l(PTR);
    let [z, ne, is_f] = b.ls(Ty::Bool);
    let [st, fv] = b.ls(U8);
    let mut inn = vec![
        call(z, H_IS_ZERO, &[cp(1), k(U32, 20)]),
        bail(z, ERR_UNAUTHORIZED),
        call(st, H_GET_MAP_BOOL, &[cp(0), k(U8, 0), cp(1), cp(ws)]),
    ];
    ret_err(&mut inn, st, ne);
    inn.extend([
        ld8(fv, ws, k(U32, 0)),
        bin(is_f, BinaryOp::Eq, U8, cp(fv), k(U8, 0)),
        bail(is_f, ERR_UNAUTHORIZED),
        ret8(STATUS_OK),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_REQ_WHITELISTER, "h_req_whitelister", U8, body));

    // h_initialize(kind: u8, role_setter: ptr) -> u8
    let mut b = FnB::new(vec![U8, PTR], Some(TY_WS_SM));
    let [ws, p_init, p_rs, sp_i, sp_r] = b.ls(PTR);
    let [li, lr] = b.ls(U32);
    let [is_rs, ne, init_nz, rs_z] = b.ls(Ty::Bool);
    let [st, bi] = b.ls(U8);
    let w = b.l(U64);
    let mut inn = vec![
        poff(p_init, ws, 0),
        poff(p_rs, ws, 1),
        bin(is_rs, BinaryOp::Eq, U8, cp(0), k(U8, 0)),
        cond(
            is_rs,
            vec![
                sptr(sp_i, ST_RS_INIT),
                Statement::Assign(li, Rvalue::Operand(k(U32, kl[ST_RS_INIT as usize]))),
                sptr(sp_r, ST_RS_RS),
                Statement::Assign(lr, Rvalue::Operand(k(U32, kl[ST_RS_RS as usize]))),
            ],
            vec![
                sptr(sp_i, ST_SA_INIT),
                Statement::Assign(li, Rvalue::Operand(k(U32, kl[ST_SA_INIT as usize]))),
                sptr(sp_r, ST_SA_RS),
                Statement::Assign(lr, Rvalue::Operand(k(U32, kl[ST_SA_RS as usize]))),
            ],
        ),
        call(st, H_READ_BOOL, &[cp(sp_i), cp(li), cp(p_init)]),
    ];
    ret_err(&mut inn, st, ne);
    inn.extend([
        ld8(bi, p_init, k(U32, 0)),
        bin(init_nz, BinaryOp::Ne, U8, cp(bi), k(U8, 0)),
        bail(init_nz, ERR_UNAUTHORIZED),
        call(st, H_READ_CHK, &[cp(sp_r), cp(lr), cp(p_rs), k(U32, 20)]),
    ]);
    ret_err(&mut inn, st, ne);
    inn.extend([
        call(rs_z, H_IS_ZERO, &[cp(p_rs), k(U32, 20)]),
        cond(rs_z, Vec::new(), vec![ret8(ERR_UNAUTHORIZED)]),
        swr(w, sp_r, cp(lr), 1, 20),
        st8(p_init, k(U32, 0), k(U8, 1)),
        swr(w, sp_i, cp(li), p_init, 1),
        ret8(STATUS_OK),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_INITIALIZE, "h_initialize", U8, body));

    // h_set_role_setter(kind: u8, caller: ptr, new_rs: ptr) -> u8
    let mut b = FnB::new(vec![U8, PTR, PTR], None);
    let sp = b.l(PTR);
    let lr = b.l(U32);
    let [is_rs, ne] = b.ls(Ty::Bool);
    let st = b.l(U8);
    let w = b.l(U64);
    let mut body = vec![call(st, H_REQ_ROLE_SETTER, &[cp(0), cp(1)])];
    ret_err(&mut body, st, ne);
    body.extend([
        bin(is_rs, BinaryOp::Eq, U8, cp(0), k(U8, 0)),
        cond(
            is_rs,
            vec![
                sptr(sp, ST_RS_RS),
                Statement::Assign(lr, Rvalue::Operand(k(U32, kl[ST_RS_RS as usize]))),
            ],
            vec![
                sptr(sp, ST_SA_RS),
                Statement::Assign(lr, Rvalue::Operand(k(U32, kl[ST_SA_RS as usize]))),
            ],
        ),
        swr(w, sp, cp(lr), 2, 20),
        ret8(STATUS_OK),
    ]);
    fns.push(b.build(H_SET_ROLE_SETTER, "h_set_role_setter", U8, body));

    // h_set_is_whitelister(kind: u8, caller: ptr, account: ptr, flag_ptr: ptr) -> u8
    let mut b = FnB::new(vec![U8, PTR, PTR, PTR], Some(TY_WS_SM));
    let ws = b.l(PTR);
    let klen = b.l(U32);
    let ne = b.l(Ty::Bool);
    let st = b.l(U8);
    let w = b.l(U64);
    let mut inn = vec![call(st, H_REQ_ROLE_SETTER, &[cp(0), cp(1)])];
    ret_err(&mut inn, st, ne);
    inn.extend([
        call(klen, H_BUILD_MAP_KEY, &[cp(0), k(U8, 0), cp(2), cp(ws)]),
        swr(w, ws, cp(klen), 3, 1),
        ret8(STATUS_OK),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_SET_IS_WHITELISTER, "h_set_is_whitelister", U8, body));

    // h_set_is_whitelisted(kind: u8, whitelister: ptr, account: ptr, flag_ptr: ptr) -> u8
    let mut b = FnB::new(vec![U8, PTR, PTR, PTR], Some(TY_WS_SM));
    let ws = b.l(PTR);
    let klen = b.l(U32);
    let ne = b.l(Ty::Bool);
    let st = b.l(U8);
    let w = b.l(U64);
    let mut inn = vec![call(st, H_REQ_WHITELISTER, &[cp(0), cp(1)])];
    ret_err(&mut inn, st, ne);
    inn.extend([
        call(klen, H_BUILD_MAP_KEY, &[cp(0), k(U8, 1), cp(2), cp(ws)]),
        swr(w, ws, cp(klen), 3, 1),
        ret8(STATUS_OK),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_SET_IS_WHITELISTED, "h_set_is_whitelisted", U8, body));

    // h_set_is_intermediary(whitelister: ptr, intermediary: ptr, flag_ptr: ptr) -> u8
    let mut b = FnB::new(vec![PTR, PTR, PTR], Some(TY_WS_SM));
    let ws = b.l(PTR);
    let klen = b.l(U32);
    let ne = b.l(Ty::Bool);
    let st = b.l(U8);
    let w = b.l(U64);
    let mut inn = vec![call(st, H_REQ_WHITELISTER, &[k(U8, 1), cp(0)])];
    ret_err(&mut inn, st, ne);
    inn.extend([
        call(klen, H_BUILD_MAP_KEY, &[k(U8, 1), k(U8, 2), cp(1), cp(ws)]),
        swr(w, ws, cp(klen), 2, 1),
        ret8(STATUS_OK),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_SET_IS_INTERMEDIARY, "h_set_is_intermediary", U8, body));

    // h_get_nonce(kind: u8, whitelister: ptr, account: ptr, out32: ptr) -> u8
    let mut b = FnB::new(vec![U8, PTR, PTR, PTR], Some(TY_WS_SM));
    let ws = b.l(PTR);
    let klen = b.l(U32);
    let st = b.l(U8);
    let inn = vec![
        call(klen, H_BUILD_NONCE_KEY, &[cp(0), cp(1), cp(2), cp(ws)]),
        call(st, H_READ_CHK, &[cp(ws), cp(klen), cp(3), k(U32, 32)]),
        Statement::Return(cp(st)),
    ];
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_GET_NONCE, "h_get_nonce", U8, body));

    // h_set_with_sig(kind: u8, inp: ptr) -> u8
    // inp[222]: contract[0..20] | chain_id[20..52] | whitelister[52..72] | account[72..92]
    //           | flag[92] | deadline[93..125] | v[125] | r[126..158] | s[158..190] | now[190..222]
    let mut b = FnB::new(vec![U8, PTR], Some(TY_WS_SIG));
    let [ws, p_chain, p_wlr, p_acct, p_flag, p_dl, p_r, p_s, p_now, p_nk, p_cur, p_nxt, p_senc, p_denc, p_eip, p_ecin, p_ecout, p_key, p_wf, p_tmp, p_sp, p_rec] =
        b.ls(PTR);
    let [nklen, mklen] = b.ls(U32);
    let [expired, ne, add_ok, rec_z, rec_eq, ec_fail, not_wlr] = b.ls(Ty::Bool);
    let [st, bv, bf, wf_v] = b.ls(U8);
    let [u64_r, w] = b.ls(U64);
    let u = b.l(Ty::Unit);
    let mut inn = vec![
        // Input field pointers
        poff(p_chain, 1, 20),
        poff(p_wlr, 1, 52),
        poff(p_acct, 1, 72),
        poff(p_flag, 1, 92),
        poff(p_dl, 1, 93),
        poff(p_r, 1, 126),
        poff(p_s, 1, 158),
        poff(p_now, 1, 190),
        // Workspace slices
        poff(p_nk, ws, 0),
        poff(p_cur, ws, 96),
        poff(p_nxt, ws, 128),
        poff(p_senc, ws, 160),
        poff(p_denc, ws, 352),
        poff(p_eip, ws, 448),
        poff(p_ecin, ws, 514),
        poff(p_ecout, ws, 642),
        poff(p_key, ws, 674),
        poff(p_wf, ws, 754),
        // 1. Require deadline >= now
        call(expired, H_U256_LT, &[cp(p_dl), cp(p_now)]),
        bail(expired, ERR_DEADLINE_EXPIRED),
        // 2. Read current nonce & check next_nonce = current_nonce + 1
        call(
            nklen,
            H_BUILD_NONCE_KEY,
            &[cp(0), cp(p_wlr), cp(p_acct), cp(p_nk)],
        ),
        call(
            st,
            H_READ_CHK,
            &[cp(p_nk), cp(nklen), cp(p_cur), k(U32, 32)],
        ),
    ];
    ret_err(&mut inn, st, ne);
    inn.extend([
        sptr(p_sp, ST_ONE),
        call(add_ok, H_U256_ADD, &[cp(p_cur), cp(p_sp), cp(p_nxt)]),
        cond(add_ok, Vec::new(), vec![ret8(ERR_ARITH_OVERFLOW)]),
        // 3a. hashStruct = keccak256(abi.encode(SET_TYPEHASH, whitelister, account, flag, cur_nonce, deadline))
        zero(u, p_senc, 192),
        sptr(p_sp, ST_SET_PRE),
        kecc(u64_r, p_sp, kl[ST_SET_PRE as usize], p_senc),
        poff(p_tmp, p_senc, 44),
        copy(u, p_tmp, p_wlr, 20),
        poff(p_tmp, p_senc, 76),
        copy(u, p_tmp, p_acct, 20),
        ld8(bf, 1, k(U32, 92)),
        st8(p_senc, k(U32, 127), cp(bf)),
        poff(p_tmp, p_senc, 128),
        copy(u, p_tmp, p_cur, 32),
        poff(p_tmp, p_senc, 160),
        copy(u, p_tmp, p_dl, 32),
        poff(p_tmp, p_eip, 34),
        kecc(u64_r, p_senc, 192, p_tmp),
        // 3b. domainSeparator = keccak256(abi.encode(DOMAIN_TYPEHASH, chainId, contract))
        zero(u, p_denc, 96),
        sptr(p_sp, ST_DOM_PRE),
        kecc(u64_r, p_sp, kl[ST_DOM_PRE as usize], p_denc),
        poff(p_tmp, p_denc, 32),
        copy(u, p_tmp, p_chain, 32),
        poff(p_tmp, p_denc, 76),
        copy(u, p_tmp, 1, 20),
        poff(p_tmp, p_eip, 2),
        kecc(u64_r, p_denc, 96, p_tmp),
        // 3c. digest = keccak256("\x19\x01" || domain_sep || hash_struct) -> ec_in[0..32]
        st8(p_eip, k(U32, 0), k(U8, 0x19)),
        st8(p_eip, k(U32, 1), k(U8, 0x01)),
        kecc(u64_r, p_eip, 66, p_ecin),
        // 4. ecrecover(digest || v_word || r || s)
        poff(p_tmp, p_ecin, 32),
        zero(u, p_tmp, 31),
        ld8(bv, 1, k(U32, 125)),
        st8(p_ecin, k(U32, 63), cp(bv)),
        poff(p_tmp, p_ecin, 64),
        copy(u, p_tmp, p_r, 32),
        poff(p_tmp, p_ecin, 96),
        copy(u, p_tmp, p_s, 32),
        ecrec(u64_r, p_ecin, p_ecout),
        bin(ec_fail, BinaryOp::Eq, U64, cp(u64_r), k(U64, 0)),
        bail(ec_fail, ERR_INVALID_SIGNER),
        poff(p_rec, p_ecout, 12),
        call(rec_z, H_IS_ZERO, &[cp(p_rec), k(U32, 20)]),
        bail(rec_z, ERR_INVALID_SIGNER),
        call(rec_eq, H_BYTES_EQ, &[cp(p_rec), cp(p_wlr), k(U32, 20)]),
        cond(rec_eq, Vec::new(), vec![ret8(ERR_INVALID_SIGNER)]),
        call(st, H_GET_MAP_BOOL, &[cp(0), k(U8, 0), cp(p_rec), cp(p_wf)]),
    ]);
    ret_err(&mut inn, st, ne);
    inn.extend([
        ld8(wf_v, p_wf, k(U32, 0)),
        bin(not_wlr, BinaryOp::Eq, U8, cp(wf_v), k(U8, 0)),
        bail(not_wlr, ERR_INVALID_SIGNER),
        // 5. Commit incremented nonce (32B BE) and isWhitelisted[account] (1B)
        swr(w, p_nk, cp(nklen), p_nxt, 32),
        call(
            mklen,
            H_BUILD_MAP_KEY,
            &[cp(0), k(U8, 1), cp(p_acct), cp(p_key)],
        ),
        swr(w, p_key, cp(mklen), p_flag, 1),
        ret8(STATUS_OK),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_SET_WITH_SIG, "h_set_with_sig", U8, body));

    // h_can_send_assets(account: ptr, out_flag: ptr) -> u8
    let mut b = FnB::new(vec![PTR, PTR], Some(TY_WS_SM));
    let [ws, p_flag, p_pkey, p_pa, p_resp, p_init, sp] = b.ls(PTR);
    let [st, bv, pst] = b.ls(U8);
    let [ne, is_int, bad] = b.ls(Ty::Bool);
    let desc = b.l(U64);
    let u = b.l(Ty::Unit);
    let mut inn = vec![
        poff(p_flag, ws, 0),
        poff(p_pkey, ws, 1),
        poff(p_resp, ws, 32),
        call(st, H_GET_MAP_BOOL, &[k(U8, 1), k(U8, 2), cp(0), cp(p_flag)]),
    ];
    ret_err(&mut inn, st, ne);
    let mut int_arm = vec![
        sptr(sp, ST_PORT_PFX),
        copy(u, p_pkey, sp, 6),
        st8(p_pkey, k(U32, 6), k(U8, u64::from(PORT_INTERMEDIARY_INIT))),
        poff(p_pa, p_pkey, 7),
        copy(u, p_pa, 0, 20),
        srd(desc, p_pkey, k(U32, 27), p_resp, 21),
        bin(bad, BinaryOp::Ne, U64, cp(desc), k(U64, (1u64 << 63) | 21)),
        bail(bad, ERR_ADAPTER_FAILURE),
        ld8(pst, p_resp, k(U32, 0)),
    ];
    ret_err(&mut int_arm, pst, ne);
    int_arm.extend([
        poff(p_init, p_resp, 1),
        call(st, H_GET_MAP_BOOL, &[k(U8, 1), k(U8, 1), cp(p_init), cp(1)]),
        Statement::Return(cp(st)),
    ]);
    let dir_arm = vec![
        call(st, H_GET_MAP_BOOL, &[k(U8, 1), k(U8, 1), cp(0), cp(1)]),
        Statement::Return(cp(st)),
    ];
    inn.extend([
        ld8(bv, p_flag, k(U32, 0)),
        bin(is_int, BinaryOp::Ne, U8, cp(bv), k(U8, 0)),
        cond(is_int, int_arm, dir_arm),
        ret8(STATUS_OK),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_CAN_SEND_ASSETS, "h_can_send_assets", U8, body));

    // h_gate_can_rs(account: ptr, out_flag: ptr) -> u8
    // UNCONDITIONAL allow if gates::receive_shares_gate == ZERO_ADDR; else whitelist check.
    let mut b = FnB::new(vec![PTR, PTR], Some(TY_WS_SM));
    let [ws, sp] = b.ls(PTR);
    let [ne, is_z] = b.ls(Ty::Bool);
    let st = b.l(U8);
    let mut inn = vec![
        sptr(sp, ST_G_RS),
        call(
            st,
            H_READ_CHK,
            &[cp(sp), k(U32, kl[ST_G_RS as usize]), cp(ws), k(U32, 20)],
        ),
    ];
    ret_err(&mut inn, st, ne);
    inn.extend([
        call(is_z, H_IS_ZERO, &[cp(ws), k(U32, 20)]),
        cond(
            is_z,
            vec![st8(1, k(U32, 0), k(U8, 1)), ret8(STATUS_OK)],
            Vec::new(),
        ),
        call(st, H_GET_MAP_BOOL, &[k(U8, 0), k(U8, 1), cp(0), cp(1)]),
        Statement::Return(cp(st)),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_GATE_CAN_RS, "h_gate_can_rs", U8, body));

    // h_gate_can_sa(account: ptr, out_flag: ptr) -> u8
    // UNCONDITIONAL allow if gates::send_assets_gate == ZERO_ADDR; else whitelist check.
    let mut b = FnB::new(vec![PTR, PTR], Some(TY_WS_SM));
    let [ws, sp] = b.ls(PTR);
    let [ne, is_z] = b.ls(Ty::Bool);
    let st = b.l(U8);
    let mut inn = vec![
        sptr(sp, ST_G_SA),
        call(
            st,
            H_READ_CHK,
            &[cp(sp), k(U32, kl[ST_G_SA as usize]), cp(ws), k(U32, 20)],
        ),
    ];
    ret_err(&mut inn, st, ne);
    inn.extend([
        call(is_z, H_IS_ZERO, &[cp(ws), k(U32, 20)]),
        cond(
            is_z,
            vec![st8(1, k(U32, 0), k(U8, 1)), ret8(STATUS_OK)],
            Vec::new(),
        ),
        call(st, H_CAN_SEND_ASSETS, &[cp(0), cp(1)]),
        Statement::Return(cp(st)),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_GATE_CAN_SA, "h_gate_can_sa", U8, body));

    // h_gate_enter_alloc(inp: ptr) -> u8
    // inp[128]: caller[0..20] | on_behalf[20..40] | assets[40..72] | shares[72..104] | adapter[104..124] | selector[124..128]
    // Policy rejection strictly BEFORE adapter execution.
    let mut b = FnB::new(vec![PTR], Some(TY_WS_SM));
    let [ws, p_onb, p_assets, p_adp, p_sel, p_flag, p_pkey, p_tmp, p_resp, sp] = b.ls(PTR);
    let [st, bv, pst] = b.ls(U8);
    let [ne, denied, adp_z, bad] = b.ls(Ty::Bool);
    let desc = b.l(U64);
    let u = b.l(Ty::Unit);
    let mut inn = vec![
        poff(p_onb, 0, 20),
        poff(p_assets, 0, 40),
        poff(p_adp, 0, 104),
        poff(p_sel, 0, 124),
        poff(p_flag, ws, 0),
        poff(p_pkey, ws, 1),
        poff(p_resp, ws, 96),
        // 1. receiveSharesGate(on_behalf)
        call(st, H_GATE_CAN_RS, &[cp(p_onb), cp(p_flag)]),
    ];
    ret_err(&mut inn, st, ne);
    inn.extend([
        ld8(bv, p_flag, k(U32, 0)),
        bin(denied, BinaryOp::Eq, U8, cp(bv), k(U8, 0)),
        bail(denied, ERR_CANNOT_RECEIVE_SHARES),
        // 2. sendAssetsGate(caller)
        call(st, H_GATE_CAN_SA, &[cp(0), cp(p_flag)]),
    ]);
    ret_err(&mut inn, st, ne);
    inn.extend([
        ld8(bv, p_flag, k(U32, 0)),
        bin(denied, BinaryOp::Eq, U8, cp(bv), k(U8, 0)),
        bail(denied, ERR_CANNOT_SEND_ASSETS),
        // 3. Adapter allocation only after both gates allow (and adapter != ZERO_ADDR)
        call(adp_z, H_IS_ZERO, &[cp(p_adp), k(U32, 20)]),
        cond(adp_z, vec![ret8(STATUS_OK)], Vec::new()),
        sptr(sp, ST_PORT_PFX),
        copy(u, p_pkey, sp, 6),
        st8(p_pkey, k(U32, 6), k(U8, u64::from(PORT_ADAPTER_ALLOCATE))),
        poff(p_tmp, p_pkey, 7),
        copy(u, p_tmp, p_adp, 20),
        poff(p_tmp, p_pkey, 27),
        copy(u, p_tmp, p_assets, 32),
        poff(p_tmp, p_pkey, 59),
        copy(u, p_tmp, p_sel, 4),
        poff(p_tmp, p_pkey, 63),
        copy(u, p_tmp, 0, 20),
        srd(desc, p_pkey, k(U32, 83), p_resp, 1),
        bin(bad, BinaryOp::Ne, U64, cp(desc), k(U64, (1u64 << 63) | 1)),
        bail(bad, ERR_ADAPTER_FAILURE),
        ld8(pst, p_resp, k(U32, 0)),
        Statement::Return(cp(pst)),
    ]);
    let body = vec![
        Statement::WithStorage(ws, Ty::Term(0), inn),
        ret8(STATUS_OK),
    ];
    fns.push(b.build(H_GATE_ENTER_ALLOC, "h_gate_enter_alloc", U8, body));

    fns
}

// ============================================================================
// Root entrypoints (28 roots covering every whitelist_gates + gate API)
// ============================================================================

/// Builds a standard `(input_ptr: u32, input_len: u32) -> u64` entry point.
/// `emit_body` receives `(b, in_r, ws, st_local)` and populates `ws[0..ok_payload_len]`
/// while setting `st_local` to `0` on ok or error tag on failure.
/// If `bool_offset` is `Some(off)`, validates `in_r[off] <= 1` (else `UserAbort`).
fn build_root<F>(
    id: u64,
    name: &str,
    in_len: u64,
    ok_payload_len: u64,
    bool_offset: Option<u64>,
    emit_body: F,
) -> Function
where
    F: FnOnce(&mut FnB, u32, u32, u32) -> Vec<Statement>,
{
    let mut b = FnB::new(vec![U32, U32], Some(TY_WS_OUT));
    let [in_r, ws, in_p1] = b.ls(PTR);
    let [bad, ne, bbad] = b.ls(Ty::Bool);
    let [st, bval] = b.ls(U8);
    let [p64, desc] = b.ls(U64);
    let u = b.l(Ty::Unit);

    let mut inn = Vec::new();
    if let Some(off) = bool_offset {
        inn.extend([
            ld8(bval, in_r, k(U32, off)),
            bin(bbad, BinaryOp::Gt, U8, cp(bval), k(U8, 1)),
            cond(
                bbad,
                vec![Statement::Abort(AbortKind::UserAbort)],
                Vec::new(),
            ),
        ]);
    }
    inn.extend(emit_body(&mut b, in_r, ws, st));
    inn.extend([
        bin(ne, BinaryOp::Ne, U8, cp(st), k(U8, 0)),
        cond(
            ne,
            vec![
                st8(in_r, k(U32, 0), cp(st)),
                cast(p64, U32, U64, cp(0)),
                bin(desc, BinaryOp::BitOr, U64, cp(p64), k(U64, 1u64 << 32)),
                Statement::Return(cp(desc)),
            ],
            Vec::new(),
        ),
        st8(in_r, k(U32, 0), k(U8, u64::from(STATUS_OK))),
    ]);
    if ok_payload_len > 0 {
        inn.extend([poff(in_p1, in_r, 1), copy(u, in_p1, ws, ok_payload_len)]);
    }
    let out_len = 1 + ok_payload_len;
    inn.extend([
        cast(p64, U32, U64, cp(0)),
        bin(desc, BinaryOp::BitOr, U64, cp(p64), k(U64, out_len << 32)),
        Statement::Return(cp(desc)),
    ]);

    let raw = Place {
        pointer: k(PTR, 0),
        ty: U8,
        projections: vec![Projection::Further(cp(0))],
    };
    let body = vec![
        bin(bad, BinaryOp::Ne, U32, cp(1), k(U32, in_len)),
        cond(
            bad,
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        Statement::Assign(in_r, Rvalue::AddressOf(raw)),
        Statement::WithStorage(ws, Ty::Term(0), inn),
        Statement::Abort(AbortKind::UserAbort),
    ];
    b.build(id, name, U64, body)
}

fn build_roots(kl: &[u64]) -> Vec<Function> {
    let mut roots = Vec::new();
    let mut next_id = 1u64;
    let mut nid = || {
        let id = next_id;
        next_id += 1;
        id
    };

    // 0: c_erc4626_max_bounds(account[20]) -> status[1] || 4 * 32B zero BE
    roots.push(build_root(
        nid(),
        "c_erc4626_max_bounds",
        20,
        128,
        None,
        |b, _, ws, st| {
            let u = b.l(Ty::Unit);
            vec![
                zero(u, ws, 128),
                Statement::Assign(st, Rvalue::Operand(k(U8, 0))),
            ]
        },
    ));

    // 1: c_gate_can_receive_shares(account[20]) -> status[1] || bool[1]
    roots.push(build_root(
        nid(),
        "c_gate_can_receive_shares",
        20,
        1,
        None,
        |_, in_r, ws, st| vec![call(st, H_GATE_CAN_RS, &[cp(in_r), cp(ws)])],
    ));

    // 2: c_gate_can_send_assets(account[20]) -> status[1] || bool[1]
    roots.push(build_root(
        nid(),
        "c_gate_can_send_assets",
        20,
        1,
        None,
        |_, in_r, ws, st| vec![call(st, H_GATE_CAN_SA, &[cp(in_r), cp(ws)])],
    ));

    // 3: c_gate_enter_check_and_allocate(128B) -> status[1] || assets[32] || shares[32]
    roots.push(build_root(
        nid(),
        "c_gate_enter_check_and_allocate",
        128,
        64,
        None,
        |b, in_r, ws, st| {
            let p_as = b.l(PTR);
            let u = b.l(Ty::Unit);
            vec![
                poff(p_as, in_r, 40),
                copy(u, ws, p_as, 64),
                call(st, H_GATE_ENTER_ALLOC, &[cp(in_r)]),
            ]
        },
    ));

    // 4: c_gate_set_receive_shares_gate(gate[20]) -> status[1]
    roots.push(build_root(
        nid(),
        "c_gate_set_receive_shares_gate",
        20,
        0,
        None,
        |b, in_r, _, st| {
            let sp = b.l(PTR);
            let w = b.l(U64);
            vec![
                sptr(sp, ST_G_RS),
                swr(w, sp, k(U32, kl[ST_G_RS as usize]), in_r, 20),
                Statement::Assign(st, Rvalue::Operand(k(U8, 0))),
            ]
        },
    ));

    // 5: c_gate_set_send_assets_gate(gate[20]) -> status[1]
    roots.push(build_root(
        nid(),
        "c_gate_set_send_assets_gate",
        20,
        0,
        None,
        |b, in_r, _, st| {
            let sp = b.l(PTR);
            let w = b.l(U64);
            vec![
                sptr(sp, ST_G_SA),
                swr(w, sp, k(U32, kl[ST_G_SA as usize]), in_r, 20),
                Statement::Assign(st, Rvalue::Operand(k(U8, 0))),
            ]
        },
    ));

    // ReceiveShares (kind = 0) and SendAssets (kind = 1) explicit contract entrypoints
    for (kind, pfx) in [(0u8, "rs"), (1u8, "sa")] {
        if kind == 0 {
            // c_rs_can_receive_shares
            roots.push(build_root(
                nid(),
                "c_rs_can_receive_shares",
                20,
                1,
                None,
                |_, in_r, ws, st| {
                    vec![call(
                        st,
                        H_GET_MAP_BOOL,
                        &[k(U8, 0), k(U8, 1), cp(in_r), cp(ws)],
                    )]
                },
            ));
        } else {
            // c_sa_can_send_assets
            roots.push(build_root(
                nid(),
                "c_sa_can_send_assets",
                20,
                1,
                None,
                |_, in_r, ws, st| vec![call(st, H_CAN_SEND_ASSETS, &[cp(in_r), cp(ws)])],
            ));
        }

        // initialize(role_setter[20])
        roots.push(build_root(
            nid(),
            &format!("c_{pfx}_initialize"),
            20,
            0,
            None,
            move |_, in_r, _, st| vec![call(st, H_INITIALIZE, &[k(U8, u64::from(kind)), cp(in_r)])],
        ));

        if kind == 1 {
            // c_sa_is_intermediary(account[20]) -> status[1] || bool[1]
            roots.push(build_root(
                nid(),
                "c_sa_is_intermediary",
                20,
                1,
                None,
                |_, in_r, ws, st| {
                    vec![call(
                        st,
                        H_GET_MAP_BOOL,
                        &[k(U8, 1), k(U8, 2), cp(in_r), cp(ws)],
                    )]
                },
            ));
        }

        // is_whitelisted(account[20]) -> status[1] || bool[1]
        roots.push(build_root(
            nid(),
            &format!("c_{pfx}_is_whitelisted"),
            20,
            1,
            None,
            move |_, in_r, ws, st| {
                vec![call(
                    st,
                    H_GET_MAP_BOOL,
                    &[k(U8, u64::from(kind)), k(U8, 1), cp(in_r), cp(ws)],
                )]
            },
        ));

        // is_whitelister(account[20]) -> status[1] || bool[1]
        roots.push(build_root(
            nid(),
            &format!("c_{pfx}_is_whitelister"),
            20,
            1,
            None,
            move |_, in_r, ws, st| {
                vec![call(
                    st,
                    H_GET_MAP_BOOL,
                    &[k(U8, u64::from(kind)), k(U8, 0), cp(in_r), cp(ws)],
                )]
            },
        ));

        // nonce(whitelister[20] || account[20]) -> status[1] || nonce_be32[32]
        roots.push(build_root(
            nid(),
            &format!("c_{pfx}_nonce"),
            40,
            32,
            None,
            move |b, in_r, ws, st| {
                let p_a = b.l(PTR);
                vec![
                    poff(p_a, in_r, 20),
                    call(
                        st,
                        H_GET_NONCE,
                        &[k(U8, u64::from(kind)), cp(in_r), cp(p_a), cp(ws)],
                    ),
                ]
            },
        ));

        // role_setter() -> status[1] || addr[20]
        roots.push(build_root(
            nid(),
            &format!("c_{pfx}_role_setter"),
            0,
            20,
            None,
            move |_, _, ws, st| vec![call(st, H_ROLE_SETTER, &[k(U8, u64::from(kind)), cp(ws)])],
        ));

        if kind == 1 {
            // c_sa_set_is_intermediary(whitelister[20] || intermediary[20] || flag[1])
            roots.push(build_root(
                nid(),
                "c_sa_set_is_intermediary",
                41,
                0,
                Some(40),
                |b, in_r, _, st| {
                    let [p_i, p_f] = b.ls(PTR);
                    vec![
                        poff(p_i, in_r, 20),
                        poff(p_f, in_r, 40),
                        call(st, H_SET_IS_INTERMEDIARY, &[cp(in_r), cp(p_i), cp(p_f)]),
                    ]
                },
            ));
        }

        // set_is_whitelisted(whitelister[20] || account[20] || flag[1])
        roots.push(build_root(
            nid(),
            &format!("c_{pfx}_set_is_whitelisted"),
            41,
            0,
            Some(40),
            move |b, in_r, _, st| {
                let [p_a, p_f] = b.ls(PTR);
                vec![
                    poff(p_a, in_r, 20),
                    poff(p_f, in_r, 40),
                    call(
                        st,
                        H_SET_IS_WHITELISTED,
                        &[k(U8, u64::from(kind)), cp(in_r), cp(p_a), cp(p_f)],
                    ),
                ]
            },
        ));

        // set_is_whitelisted_with_sig(222B)
        roots.push(build_root(
            nid(),
            &format!("c_{pfx}_set_is_whitelisted_with_sig"),
            222,
            0,
            Some(92),
            move |_, in_r, _, st| {
                vec![call(
                    st,
                    H_SET_WITH_SIG,
                    &[k(U8, u64::from(kind)), cp(in_r)],
                )]
            },
        ));

        // set_is_whitelister(caller[20] || account[20] || flag[1])
        roots.push(build_root(
            nid(),
            &format!("c_{pfx}_set_is_whitelister"),
            41,
            0,
            Some(40),
            move |b, in_r, _, st| {
                let [p_a, p_f] = b.ls(PTR);
                vec![
                    poff(p_a, in_r, 20),
                    poff(p_f, in_r, 40),
                    call(
                        st,
                        H_SET_IS_WHITELISTER,
                        &[k(U8, u64::from(kind)), cp(in_r), cp(p_a), cp(p_f)],
                    ),
                ]
            },
        ));

        // set_role_setter(caller[20] || new_rs[20])
        roots.push(build_root(
            nid(),
            &format!("c_{pfx}_set_role_setter"),
            40,
            0,
            None,
            move |b, in_r, _, st| {
                let p_nr = b.l(PTR);
                vec![
                    poff(p_nr, in_r, 20),
                    call(
                        st,
                        H_SET_ROLE_SETTER,
                        &[k(U8, u64::from(kind)), cp(in_r), cp(p_nr)],
                    ),
                ]
            },
        ));
    }

    // Verify strict alphabetical order so indices 0..28 match FN_* constants exactly.
    assert_eq!(roots.len(), 28);
    for w in roots.windows(2) {
        assert!(
            w[0].name < w[1].name,
            "roots not alphabetical: {} vs {}",
            w[0].name,
            w[1].name
        );
    }
    roots
}

// ============================================================================
// Lowering, validation, bytecode inspection, and VM execution harness
// ============================================================================

struct LoweredSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    code_bytes: usize,
}

fn contains_syscall(code: &[u8], target_id: u16) -> bool {
    let op = Opcode::Syscall.to_u16().to_le_bytes();
    let id = target_id.to_le_bytes();
    let needle = [op[0], op[1], id[0], id[1]];
    code.windows(4).any(|w| w == needle)
}

fn build_lowered_slice() -> LoweredSlice {
    // Verify exact prefix splits against storage_codec before lowering.
    let rs_wlr_full = map_key(MODULE_RECEIVE_SHARES, "is_whitelister", &ALICE);
    let rs_wld_full = map_key(MODULE_RECEIVE_SHARES, "is_whitelisted", &ALICE);
    let rs_nc_full = pair_map_key(MODULE_RECEIVE_SHARES, "nonces", &ROLE_SETTER, &ALICE);
    let sa_wlr_full = map_key(MODULE_SEND_ASSETS, "is_whitelister", &ALICE);
    let sa_wld_full = map_key(MODULE_SEND_ASSETS, "is_whitelisted", &ALICE);
    let sa_int_full = map_key(MODULE_SEND_ASSETS, "is_intermediary", &ALICE);
    let sa_nc_full = pair_map_key(MODULE_SEND_ASSETS, "nonces", &ROLE_SETTER, &ALICE);
    assert_eq!(&rs_wlr_full[55..], &ALICE);
    assert_eq!(&rs_wld_full[55..], &ALICE);
    assert_eq!(&rs_nc_full[47..67], &ROLE_SETTER);
    assert_eq!(&rs_nc_full[67..71], &20u32.to_le_bytes());
    assert_eq!(&rs_nc_full[71..], &ALICE);
    assert_eq!(&sa_wlr_full[52..], &ALICE);
    assert_eq!(&sa_wld_full[52..], &ALICE);
    assert_eq!(&sa_int_full[53..], &ALICE);
    assert_eq!(&sa_nc_full[44..64], &ROLE_SETTER);
    assert_eq!(&sa_nc_full[64..68], &20u32.to_le_bytes());
    assert_eq!(&sa_nc_full[68..], &ALICE);

    let statics: Vec<(&str, Vec<u8>)> = vec![
        ("rs_init", scalar_key(MODULE_RECEIVE_SHARES, "initialized")),
        ("rs_rs", scalar_key(MODULE_RECEIVE_SHARES, "role_setter")),
        ("rs_wlr", rs_wlr_full[..55].to_vec()),
        ("rs_wld", rs_wld_full[..55].to_vec()),
        ("rs_nc", rs_nc_full[..47].to_vec()),
        ("sa_init", scalar_key(MODULE_SEND_ASSETS, "initialized")),
        ("sa_rs", scalar_key(MODULE_SEND_ASSETS, "role_setter")),
        ("sa_wlr", sa_wlr_full[..52].to_vec()),
        ("sa_wld", sa_wld_full[..52].to_vec()),
        ("sa_int", sa_int_full[..53].to_vec()),
        ("sa_nc", sa_nc_full[..44].to_vec()),
        ("g_rs", scalar_key(gates::MODULE, "receive_shares_gate")),
        ("g_sa", scalar_key(gates::MODULE, "send_assets_gate")),
        ("dom_pre", DOMAIN_TYPEHASH_PREIMAGE.as_bytes().to_vec()),
        (
            "set_pre",
            SET_IS_WHITELISTED_TYPEHASH_PREIMAGE.as_bytes().to_vec(),
        ),
        ("port_pfx", PORT_PFX.to_vec()),
        ("one", U256::ONE.to_be_bytes().to_vec()),
        ("lp20", 20u32.to_le_bytes().to_vec()),
    ];
    let kl: Vec<u64> = statics.iter().map(|(_, b)| b.len() as u64).collect();

    let mut declarations = vec![
        buf_decl(TY_WS_SM, "WsSm", 128),
        buf_decl(TY_WS_OUT, "WsOut", 144),
        buf_decl(TY_WS_SIG, "WsSig", 768),
    ];
    for (i, (name, bytes)) in statics.iter().enumerate() {
        declarations.extend(static_decls(
            TY_ST_BASE + i as u64,
            ST_BASE + i as u64,
            name,
            bytes,
        ));
    }

    let mut functions = build_roots(&kl);
    let root_ids: Vec<u64> = functions.iter().map(|f| f.id).collect();
    functions.extend(build_helpers(&kl));

    let prog = MirProgram {
        functions,
        declarations,
        roots: root_ids,
        target: TargetProfile::RATTLE_VM_V1,
    };
    let mut lowered = lower(&prog).expect("Morpho whitelist gates MIR lowers");
    assert_eq!(lowered.entry_points.len(), 28);

    let exports: [(u32, u32, bool); 28] = [
        (0x9001, FN_ERC4626_MAX_BOUNDS, true),
        (0x9002, FN_GATE_CAN_RECEIVE_SHARES, true),
        (0x9003, FN_GATE_CAN_SEND_ASSETS, true),
        (0x9004, FN_GATE_ENTER_CHECK_AND_ALLOCATE, false),
        (0x9005, FN_GATE_SET_RECEIVE_SHARES_GATE, false),
        (0x9006, FN_GATE_SET_SEND_ASSETS_GATE, false),
        (0x9010, FN_RS_CAN_RECEIVE_SHARES, true),
        (0x9011, FN_RS_INITIALIZE, false),
        (0x9012, FN_RS_IS_WHITELISTED, true),
        (0x9013, FN_RS_IS_WHITELISTER, true),
        (0x9014, FN_RS_NONCE, true),
        (0x9015, FN_RS_ROLE_SETTER, true),
        (0x9016, FN_RS_SET_IS_WHITELISTED, false),
        (0x9017, FN_RS_SET_IS_WHITELISTED_WITH_SIG, false),
        (0x9018, FN_RS_SET_IS_WHITELISTER, false),
        (0x9019, FN_RS_SET_ROLE_SETTER, false),
        (0x9020, FN_SA_CAN_SEND_ASSETS, true),
        (0x9021, FN_SA_INITIALIZE, false),
        (0x9022, FN_SA_IS_INTERMEDIARY, true),
        (0x9023, FN_SA_IS_WHITELISTED, true),
        (0x9024, FN_SA_IS_WHITELISTER, true),
        (0x9025, FN_SA_NONCE, true),
        (0x9026, FN_SA_ROLE_SETTER, true),
        (0x9027, FN_SA_SET_IS_INTERMEDIARY, false),
        (0x9028, FN_SA_SET_IS_WHITELISTED, false),
        (0x9029, FN_SA_SET_IS_WHITELISTED_WITH_SIG, false),
        (0x902A, FN_SA_SET_IS_WHITELISTER, false),
        (0x902B, FN_SA_SET_ROLE_SETTER, false),
    ];
    lowered.image.exports = exports
        .iter()
        .map(|&(selector_id, func_idx, is_view)| ExportEntry {
            selector_id,
            func_idx,
            flags: if is_view { EXPORT_FLAG_VIEW_V1 } else { 0 },
        })
        .collect();

    let code = lowered.image.code.clone();
    assert!(contains_syscall(&code, v1::STORAGE_READ as u16));
    assert!(contains_syscall(&code, v1::STORAGE_WRITE as u16));
    assert!(contains_syscall(&code, v1::KECCAK256 as u16));
    assert!(contains_syscall(&code, v1::ECRECOVER as u16));
    assert!(!contains_syscall(&code, v1::MULDIV256 as u16));

    let bytecode = lowered.encode();
    let val = vm_interp::validate_bytecode(&bytecode).expect("validate_bytecode");
    vm_interp::validate_bytecode_manifest_free(&bytecode).expect("validate_manifest_free");
    for (sel, fidx, is_view) in exports {
        assert_eq!(
            resolve_export_selector(val.exports(), sel, is_view)
                .unwrap()
                .func_idx,
            fidx
        );
        assert_eq!(
            resolve_export_selector(val.exports(), sel, !is_view),
            Err(HostCode::BadSelector)
        );
    }

    LoweredSlice {
        program_id: canonical_bytecode_hash(&bytecode).expect("canonical hash"),
        code_bytes: code.len(),
        bytecode,
    }
}

fn run_vm(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend<'_>>,
    entry: u32,
    input: &[u8],
    budget: Gas,
) -> Result<(Vec<u8>, Gas), (ErrorCode, Gas)> {
    let mem = DEFAULT_MEMORY_SIZE_BYTES_V1;
    let mut interp = Interpreter::new_with_entry(bytecode, mem, budget, entry, input)
        .map_err(|e| (e.code(), 0))?;
    interp.gas = GasMeter::new(budget);
    match interp.run(host, u64::MAX) {
        Ok(ExitReason::Return(d)) => {
            let out = copy_return_bytes_from_guest(d, &interp.memory)
                .map_err(|_| (ErrorCode::OutOfBounds, interp.gas.consumed()))?;
            Ok((out, interp.gas.consumed()))
        }
        Err(RunError::Trap(e)) => Err((e.code(), interp.gas.consumed())),
        Err(RunError::StepLimit) => Err((ErrorCode::OutOfGas, interp.gas.consumed())),
    }
}

// Wire decoders.
fn dec_unit(b: &[u8]) -> VaultResult<()> {
    if b[0] != STATUS_OK {
        assert_eq!(b.len(), 1);
        return Err(dec_err(b[0]));
    }
    assert_eq!(b.len(), 1);
    Ok(())
}

fn dec_bool(b: &[u8]) -> VaultResult<bool> {
    if b[0] != STATUS_OK {
        assert_eq!(b.len(), 1);
        return Err(dec_err(b[0]));
    }
    assert_eq!(b.len(), 2);
    assert!(b[1] <= 1);
    Ok(b[1] == 1)
}

fn dec_addr(b: &[u8]) -> VaultResult<Address> {
    if b[0] != STATUS_OK {
        assert_eq!(b.len(), 1);
        return Err(dec_err(b[0]));
    }
    assert_eq!(b.len(), 21);
    Ok(b[1..21].try_into().unwrap())
}

fn dec_u256(b: &[u8]) -> VaultResult<U256> {
    if b[0] != STATUS_OK {
        assert_eq!(b.len(), 1);
        return Err(dec_err(b[0]));
    }
    assert_eq!(b.len(), 33);
    Ok(U256::from_be_bytes(b[1..33].try_into().unwrap()))
}

fn dec_pair_u256(b: &[u8]) -> VaultResult<(U256, U256)> {
    if b[0] != STATUS_OK {
        assert_eq!(b.len(), 1);
        return Err(dec_err(b[0]));
    }
    assert_eq!(b.len(), 65);
    Ok((
        U256::from_be_bytes(b[1..33].try_into().unwrap()),
        U256::from_be_bytes(b[33..65].try_into().unwrap()),
    ))
}

fn dec_max_bounds(b: &[u8]) -> VaultResult<[U256; 4]> {
    if b[0] != STATUS_OK {
        assert_eq!(b.len(), 1);
        return Err(dec_err(b[0]));
    }
    assert_eq!(b.len(), 129);
    Ok([
        U256::from_be_bytes(b[1..33].try_into().unwrap()),
        U256::from_be_bytes(b[33..65].try_into().unwrap()),
        U256::from_be_bytes(b[65..97].try_into().unwrap()),
        U256::from_be_bytes(b[97..129].try_into().unwrap()),
    ])
}

// Wire encoders.
fn enc_addr2(a: Address, b: Address) -> [u8; 40] {
    let mut o = [0u8; 40];
    o[0..20].copy_from_slice(&a);
    o[20..40].copy_from_slice(&b);
    o
}

fn enc_addr2_bool(a: Address, b: Address, flag: bool) -> [u8; 41] {
    let mut o = [0u8; 41];
    o[0..20].copy_from_slice(&a);
    o[20..40].copy_from_slice(&b);
    o[40] = u8::from(flag);
    o
}

#[allow(clippy::too_many_arguments)]
fn enc_with_sig(
    contract: Address,
    chain_id: U256,
    whitelister: Address,
    account: Address,
    new_is_whitelisted: bool,
    deadline: U256,
    v: u8,
    r: Bytes32,
    s: Bytes32,
    now: U256,
) -> [u8; 222] {
    let mut o = [0u8; 222];
    o[0..20].copy_from_slice(&contract);
    o[20..52].copy_from_slice(&chain_id.to_be_bytes());
    o[52..72].copy_from_slice(&whitelister);
    o[72..92].copy_from_slice(&account);
    o[92] = u8::from(new_is_whitelisted);
    o[93..125].copy_from_slice(&deadline.to_be_bytes());
    o[125] = v;
    o[126..158].copy_from_slice(&r);
    o[158..190].copy_from_slice(&s);
    o[190..222].copy_from_slice(&now.to_be_bytes());
    o
}

fn enc_enter_alloc(
    caller: Address,
    on_behalf: Address,
    assets: U256,
    shares: U256,
    adapter: Address,
    selector: [u8; 4],
) -> [u8; 128] {
    let mut o = [0u8; 128];
    o[0..20].copy_from_slice(&caller);
    o[20..40].copy_from_slice(&on_behalf);
    o[40..72].copy_from_slice(&assets.to_be_bytes());
    o[72..104].copy_from_slice(&shares.to_be_bytes());
    o[104..124].copy_from_slice(&adapter);
    o[124..128].copy_from_slice(&selector);
    o
}

struct Harness<'s> {
    sl: &'s LoweredSlice,
    program_id: [u8; 32],
    kv: Rc<RefCell<KvState>>,
    oracle: MemoryStorage,
}

impl<'s> Harness<'s> {
    fn new(sl: &'s LoweredSlice) -> Self {
        Self::with_shared_kv(sl, sl.program_id, Rc::new(RefCell::new(KvState::default())))
    }

    fn with_shared_kv(
        sl: &'s LoweredSlice,
        program_id: [u8; 32],
        kv: Rc<RefCell<KvState>>,
    ) -> Self {
        Self {
            sl,
            program_id,
            kv,
            oracle: MemoryStorage::new(),
        }
    }

    fn sync_from_oracle(&self) {
        let pfx = [&[0x01][..], &self.program_id, b"mv2\x01"].concat();
        let mut st = self.kv.borrow_mut();
        st.entries.retain(|k, _| !k.starts_with(&pfx));
        for (k, v) in self.oracle.iter() {
            st.entries
                .insert(guest_storage_key(&self.program_id, k), v.clone());
        }
    }

    fn snap(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let pfx = [&[0x01][..], &self.program_id, b"mv2\x01"].concat();
        self.kv
            .borrow()
            .entries
            .iter()
            .filter(|(k, _)| k.starts_with(&pfx))
            .map(|(k, v)| (k[33..].to_vec(), v.clone()))
            .collect()
    }

    fn root(&self) -> [u8; 32] {
        storage_root(&self.snap())
    }

    fn assert_oracle_parity(&self) {
        let vm = self.snap();
        let or = oracle_map(&self.oracle);
        assert_eq!(
            storage_root(&vm),
            storage_root(&or),
            "storage_root mismatch"
        );
        assert_eq!(vm, or, "storage map mismatch");
    }

    fn host<'a>(
        &self,
        intermediaries: &'a MemoryIntermediaryPort,
        adapters: &'a RefCell<MockAdapterPort>,
        view: bool,
    ) -> NearHost<TestNearBackend<'a>> {
        NearHost::new(
            TestNearBackend {
                kv: self.kv.clone(),
                intermediaries,
                adapters,
            },
            self.program_id,
            view,
        )
    }

    fn call_mut(
        &self,
        entry: u32,
        input: &[u8],
        intermediaries: &MemoryIntermediaryPort,
        adapters: &RefCell<MockAdapterPort>,
    ) -> (Vec<u8>, Gas) {
        let root_before = self.root();
        let mut host = self.host(intermediaries, adapters, false);
        let (ret, gas) =
            run_vm(&self.sl.bytecode, &mut host, entry, input, VM_GAS_BUDGET).expect("vm return");
        if ret[0] == STATUS_OK {
            let mut cs = host.take_change_set(&ret);
            host.commit_storage_changes(&mut cs).expect("commit");
            host.finish_change_set(&cs);
        } else {
            assert_eq!(
                self.root(),
                root_before,
                "error must leave storage_root unchanged"
            );
        }
        (ret, gas)
    }

    fn call_view(
        &self,
        entry: u32,
        input: &[u8],
        intermediaries: &MemoryIntermediaryPort,
        adapters: &RefCell<MockAdapterPort>,
    ) -> (Vec<u8>, Gas) {
        let root_before = self.root();
        let mut host = self.host(intermediaries, adapters, true);
        let (ret, gas) =
            run_vm(&self.sl.bytecode, &mut host, entry, input, VM_GAS_BUDGET).expect("vm view");
        assert_eq!(
            self.root(),
            root_before,
            "view must leave storage_root unchanged"
        );
        (ret, gas)
    }
}

// ============================================================================
// End-to-end Morpho whitelist gates integration test suite
// ============================================================================

#[test]
fn noop_send_receive_policy_and_max_u256_baseline() {
    let sl = build_lowered_slice();
    let inter = MemoryIntermediaryPort::new();
    let adp = RefCell::new(MockAdapterPort::new());
    adp.borrow_mut()
        .configure_adapter(ADAPTER_ADDR, vec![], U256::ZERO, I256::ZERO)
        .unwrap();
    let mut h = Harness::new(&sl);

    // 1. ERC-4626 max_* baseline: canonical 32-byte BE zero words for any account.
    for acct in [ZERO_ADDR, ALICE, MAX_ADDR] {
        let (ret, _) = h.call_view(FN_ERC4626_MAX_BOUNDS, &acct, &inter, &adp);
        assert_eq!(ret.len(), 129);
        assert_eq!(&ret[1..33], &U256::ZERO.to_be_bytes());
        assert_eq!(&ret[33..65], &U256::ZERO.to_be_bytes());
        assert_eq!(&ret[65..97], &U256::ZERO.to_be_bytes());
        assert_eq!(&ret[97..129], &U256::ZERO.to_be_bytes());
        let bounds = dec_max_bounds(&ret).unwrap();
        assert_eq!(
            bounds,
            [
                erc4626::max_deposit(acct),
                erc4626::max_mint(acct),
                erc4626::max_withdraw(acct),
                erc4626::max_redeem(acct),
            ]
        );
    }

    // 2. Default no-op send/receive policy (gate addresses unset == ZERO_ADDR -> UNCONDITIONAL).
    let combined_oracle = WhitelistGatesPort::new(&h.oracle, &inter);
    for acct in [ZERO_ADDR, STRANGER, MAX_ADDR] {
        let (rs, _) = h.call_view(FN_GATE_CAN_RECEIVE_SHARES, &acct, &inter, &adp);
        let (sa, _) = h.call_view(FN_GATE_CAN_SEND_ASSETS, &acct, &inter, &adp);
        assert_eq!(dec_bool(&rs), Ok(true));
        assert_eq!(dec_bool(&sa), Ok(true));
        assert_eq!(
            gates::can_receive_shares(&h.oracle, &combined_oracle, acct),
            Ok(true)
        );
        assert_eq!(
            gates::can_send_assets(&h.oracle, &combined_oracle, acct),
            Ok(true)
        );
        assert_eq!(
            gates::can_receive_shares(&h.oracle, &AllowAllPredicate, acct),
            Ok(true)
        );
        assert_eq!(
            gates::can_send_assets(&h.oracle, &AllowAllPredicate, acct),
            Ok(true)
        );
    }
    assert_eq!(h.kv.borrow().intermediary_calls, 0);

    // 3. Max-U256 share/asset baseline flows through the executed UNCONDITIONAL policy
    //    into the adapter protocol in canonical 32-byte big-endian without truncation.
    let sel = erc4626::deposit_selector();
    let max_inp = enc_enter_alloc(STRANGER, MAX_ADDR, U256::MAX, U256::MAX, ADAPTER_ADDR, sel);
    let (ret, _) = h.call_mut(FN_GATE_ENTER_CHECK_AND_ALLOCATE, &max_inp, &inter, &adp);
    assert_eq!(ret.len(), 65);
    assert_eq!(&ret[1..33], &U256::MAX.to_be_bytes());
    assert_eq!(&ret[33..65], &U256::MAX.to_be_bytes());
    assert_eq!(dec_pair_u256(&ret), Ok((U256::MAX, U256::MAX)));
    assert_eq!(h.kv.borrow().adapter_allocate_calls, 1);
    assert_eq!(
        h.kv.borrow().last_adapter_call,
        Some((ADAPTER_ADDR, U256::MAX, sel, STRANGER))
    );

    // 4. Enabling a gate switches off no-op; clearing back to ZERO_ADDR restores UNCONDITIONAL.
    let (r, _) = h.call_mut(FN_GATE_SET_RECEIVE_SHARES_GATE, &GATE_RS_ADDR, &inter, &adp);
    assert_eq!(dec_unit(&r), Ok(()));
    gates::set_receive_shares_gate(&mut h.oracle, GATE_RS_ADDR).unwrap();
    h.assert_oracle_parity();

    let (denied, _) = h.call_view(FN_GATE_CAN_RECEIVE_SHARES, &STRANGER, &inter, &adp);
    assert_eq!(dec_bool(&denied), Ok(false));

    let (r, _) = h.call_mut(FN_GATE_SET_RECEIVE_SHARES_GATE, &ZERO_ADDR, &inter, &adp);
    assert_eq!(dec_unit(&r), Ok(()));
    gates::set_receive_shares_gate(&mut h.oracle, ZERO_ADDR).unwrap();
    h.assert_oracle_parity();

    let (restored, _) = h.call_view(FN_GATE_CAN_RECEIVE_SHARES, &STRANGER, &inter, &adp);
    assert_eq!(dec_bool(&restored), Ok(true));
}

#[test]
fn role_setter_whitelister_boundaries_and_direct_authorization() {
    let sl = build_lowered_slice();
    let inter = MemoryIntermediaryPort::new();
    let adp = RefCell::new(MockAdapterPort::new());

    let w1 = address_for_privkey(U256::from_u64(0xA11CE));
    let w2 = address_for_privkey(U256::from_u64(0xB0B));

    // Part A: Full role lifecycle on both ReceiveShares and SendAssets namespaces.
    for (kind, f_init, f_rs, f_set_rs, f_is_wlr, f_set_wlr, f_is_wld, f_set_wld, f_nonce) in [
        (
            WhitelistGateKind::ReceiveShares,
            FN_RS_INITIALIZE,
            FN_RS_ROLE_SETTER,
            FN_RS_SET_ROLE_SETTER,
            FN_RS_IS_WHITELISTER,
            FN_RS_SET_IS_WHITELISTER,
            FN_RS_IS_WHITELISTED,
            FN_RS_SET_IS_WHITELISTED,
            FN_RS_NONCE,
        ),
        (
            WhitelistGateKind::SendAssets,
            FN_SA_INITIALIZE,
            FN_SA_ROLE_SETTER,
            FN_SA_SET_ROLE_SETTER,
            FN_SA_IS_WHITELISTER,
            FN_SA_SET_IS_WHITELISTER,
            FN_SA_IS_WHITELISTED,
            FN_SA_SET_IS_WHITELISTED,
            FN_SA_NONCE,
        ),
    ] {
        let mut h = Harness::new(&sl);

        // Uninitialized defaults fail closed.
        assert_eq!(
            dec_addr(&h.call_view(f_rs, &[], &inter, &adp).0),
            whitelist_gates::role_setter(&h.oracle, kind)
        );
        assert_eq!(
            dec_bool(&h.call_view(f_is_wlr, &ROLE_SETTER, &inter, &adp).0),
            Ok(false)
        );
        assert_eq!(
            dec_bool(&h.call_view(f_is_wld, &ALICE, &inter, &adp).0),
            Ok(false)
        );
        assert_eq!(
            dec_u256(
                &h.call_view(f_nonce, &enc_addr2(ROLE_SETTER, ALICE), &inter, &adp)
                    .0
            ),
            Ok(U256::ZERO)
        );

        // ZERO_ADDR caller rejected before init.
        let r0 = h.root();
        assert_eq!(
            dec_unit(
                &h.call_mut(f_set_rs, &enc_addr2(ZERO_ADDR, STRANGER), &inter, &adp)
                    .0
            ),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_wlr,
                    &enc_addr2_bool(ZERO_ADDR, STRANGER, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(h.root(), r0);

        // One-shot initialize sets roleSetter without granting isWhitelister.
        assert_eq!(
            dec_unit(&h.call_mut(f_init, &ROLE_SETTER, &inter, &adp).0),
            Ok(())
        );
        whitelist_gates::initialize(&mut h.oracle, kind, ROLE_SETTER).unwrap();
        h.assert_oracle_parity();
        assert_eq!(
            dec_addr(&h.call_view(f_rs, &[], &inter, &adp).0),
            Ok(ROLE_SETTER)
        );
        assert_eq!(
            dec_bool(&h.call_view(f_is_wlr, &ROLE_SETTER, &inter, &adp).0),
            Ok(false)
        );

        // Re-initialization always fails without mutating storage_root.
        let r_init = h.root();
        for addr in [ROLE_SETTER_2, ROLE_SETTER, ZERO_ADDR] {
            assert_eq!(
                dec_unit(&h.call_mut(f_init, &addr, &inter, &adp).0),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                whitelist_gates::initialize(&mut h.oracle, kind, addr),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(h.root(), r_init);
        }

        // Stranger cannot appoint whitelisters; roleSetter cannot directly whitelist.
        assert_eq!(
            dec_unit(
                &h.call_mut(f_set_wlr, &enc_addr2_bool(STRANGER, w1, true), &inter, &adp)
                    .0
            ),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_wld,
                    &enc_addr2_bool(ROLE_SETTER, ALICE, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Err(VaultError::Unauthorized)
        );

        // roleSetter grants w1; w1 cannot manage whitelisters or rotate roleSetter.
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_wlr,
                    &enc_addr2_bool(ROLE_SETTER, w1, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Ok(())
        );
        whitelist_gates::set_is_whitelister(&mut h.oracle, kind, ROLE_SETTER, w1, true).unwrap();
        h.assert_oracle_parity();

        assert_eq!(
            dec_unit(
                &h.call_mut(f_set_wlr, &enc_addr2_bool(w1, w2, true), &inter, &adp)
                    .0
            ),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            dec_unit(&h.call_mut(f_set_rs, &enc_addr2(w1, w1), &inter, &adp).0),
            Err(VaultError::Unauthorized)
        );

        // No-op write and zero target mirror Solidity; ZERO_ADDR as caller still rejected.
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_wlr,
                    &enc_addr2_bool(ROLE_SETTER, w1, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Ok(())
        );
        whitelist_gates::set_is_whitelister(&mut h.oracle, kind, ROLE_SETTER, w1, true).unwrap();
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_wlr,
                    &enc_addr2_bool(ROLE_SETTER, ZERO_ADDR, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Ok(())
        );
        whitelist_gates::set_is_whitelister(&mut h.oracle, kind, ROLE_SETTER, ZERO_ADDR, true)
            .unwrap();
        h.assert_oracle_parity();
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_wld,
                    &enc_addr2_bool(ZERO_ADDR, ALICE, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Err(VaultError::Unauthorized)
        );

        // Rotate roleSetter -> ROLE_SETTER_2; old roleSetter loses authority.
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_rs,
                    &enc_addr2(ROLE_SETTER, ROLE_SETTER_2),
                    &inter,
                    &adp
                )
                .0
            ),
            Ok(())
        );
        whitelist_gates::set_role_setter(&mut h.oracle, kind, ROLE_SETTER, ROLE_SETTER_2).unwrap();
        h.assert_oracle_parity();

        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_wlr,
                    &enc_addr2_bool(ROLE_SETTER, w2, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_wlr,
                    &enc_addr2_bool(ROLE_SETTER_2, w2, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Ok(())
        );
        whitelist_gates::set_is_whitelister(&mut h.oracle, kind, ROLE_SETTER_2, w2, true).unwrap();
        h.assert_oracle_parity();

        // Direct whitelist mutations (including no-op & zero target) and revocation.
        for (caller, target, val) in [
            (w1, ALICE, true),
            (w1, ALICE, true), // no-op
            (w2, BOB, true),
            (w1, ZERO_ADDR, true),
        ] {
            assert_eq!(
                dec_unit(
                    &h.call_mut(
                        f_set_wld,
                        &enc_addr2_bool(caller, target, val),
                        &inter,
                        &adp
                    )
                    .0
                ),
                Ok(())
            );
            whitelist_gates::set_is_whitelisted(&mut h.oracle, kind, caller, target, val).unwrap();
            h.assert_oracle_parity();
        }
        assert_eq!(
            dec_bool(&h.call_view(f_is_wld, &ALICE, &inter, &adp).0),
            Ok(true)
        );
        assert_eq!(
            dec_bool(&h.call_view(f_is_wld, &ZERO_ADDR, &inter, &adp).0),
            Ok(true)
        );

        // Revoking w1 blocks w1 while w2 still mutates.
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    f_set_wlr,
                    &enc_addr2_bool(ROLE_SETTER_2, w1, false),
                    &inter,
                    &adp
                )
                .0
            ),
            Ok(())
        );
        whitelist_gates::set_is_whitelister(&mut h.oracle, kind, ROLE_SETTER_2, w1, false).unwrap();
        assert_eq!(
            dec_unit(
                &h.call_mut(f_set_wld, &enc_addr2_bool(w1, ALICE, false), &inter, &adp)
                    .0
            ),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            dec_unit(
                &h.call_mut(f_set_wld, &enc_addr2_bool(w2, ALICE, false), &inter, &adp)
                    .0
            ),
            Ok(())
        );
        whitelist_gates::set_is_whitelisted(&mut h.oracle, kind, w2, ALICE, false).unwrap();
        h.assert_oracle_parity();

        // Renouncing roleSetter to ZERO_ADDR locks admin setters and blocks re-init.
        assert_eq!(
            dec_unit(
                &h.call_mut(f_set_rs, &enc_addr2(ROLE_SETTER_2, ZERO_ADDR), &inter, &adp)
                    .0
            ),
            Ok(())
        );
        whitelist_gates::set_role_setter(&mut h.oracle, kind, ROLE_SETTER_2, ZERO_ADDR).unwrap();
        h.assert_oracle_parity();
        assert_eq!(
            dec_unit(
                &h.call_mut(f_set_rs, &enc_addr2(ZERO_ADDR, ROLE_SETTER), &inter, &adp)
                    .0
            ),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            dec_unit(&h.call_mut(f_init, &ROLE_SETTER, &inter, &adp).0),
            Err(VaultError::Unauthorized)
        );

        // Fresh gate initialized with ZERO_ADDR matches constructor(address(0)): permanently locked.
        let mut hz = Harness::new(&sl);
        assert_eq!(
            dec_unit(&hz.call_mut(f_init, &ZERO_ADDR, &inter, &adp).0),
            Ok(())
        );
        whitelist_gates::initialize(&mut hz.oracle, kind, ZERO_ADDR).unwrap();
        hz.assert_oracle_parity();
        assert_eq!(
            dec_unit(&hz.call_mut(f_init, &ROLE_SETTER, &inter, &adp).0),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            dec_unit(
                &hz.call_mut(f_set_rs, &enc_addr2(ZERO_ADDR, ROLE_SETTER), &inter, &adp)
                    .0
            ),
            Err(VaultError::Unauthorized)
        );
    }

    // Part B: Cross-namespace isolation in a shared VM store (checked via module_subroot).
    let mut h = Harness::new(&sl);
    assert_eq!(
        dec_unit(&h.call_mut(FN_RS_INITIALIZE, &ROLE_SETTER, &inter, &adp).0),
        Ok(())
    );
    whitelist_gates::receive_shares::initialize(&mut h.oracle, ROLE_SETTER).unwrap();
    let sa_sub_before = module_subroot(&h.snap(), MODULE_SEND_ASSETS);

    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTER,
                &enc_addr2_bool(ROLE_SETTER, w1, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelister(&mut h.oracle, ROLE_SETTER, w1, true)
        .unwrap();
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTED,
                &enc_addr2_bool(w1, ALICE, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelisted(&mut h.oracle, w1, ALICE, true).unwrap();
    assert_eq!(
        module_subroot(&h.snap(), MODULE_SEND_ASSETS),
        sa_sub_before,
        "receive_shares mutations must not touch send_assets namespace"
    );

    // w1 (receive_shares whitelister only) cannot mutate send_assets.
    assert_eq!(
        dec_unit(&h.call_mut(FN_SA_INITIALIZE, &ROLE_SETTER_2, &inter, &adp).0),
        Ok(())
    );
    whitelist_gates::send_assets::initialize(&mut h.oracle, ROLE_SETTER_2).unwrap();
    let rs_sub_before = module_subroot(&h.snap(), MODULE_RECEIVE_SHARES);
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_SA_SET_IS_WHITELISTED,
                &enc_addr2_bool(w1, ALICE, true),
                &inter,
                &adp
            )
            .0
        ),
        Err(VaultError::Unauthorized)
    );
    assert_eq!(
        dec_bool(&h.call_view(FN_SA_IS_WHITELISTED, &ALICE, &inter, &adp).0),
        Ok(false)
    );
    assert_eq!(
        dec_bool(
            &h.call_view(FN_RS_CAN_RECEIVE_SHARES, &ALICE, &inter, &adp)
                .0
        ),
        Ok(true)
    );
    assert_eq!(
        module_subroot(&h.snap(), MODULE_RECEIVE_SHARES),
        rs_sub_before,
        "send_assets operations must not touch receive_shares namespace"
    );
    h.assert_oracle_parity();
}

#[test]
fn eip712_signature_lifecycle_replay_deadline_and_domain_failures() {
    let sl = build_lowered_slice();
    let inter = MemoryIntermediaryPort::new();
    let adp = RefCell::new(MockAdapterPort::new());

    // Verify independent Ethereum vector with our pure-Rust secp256k1 signer.
    let w1_priv = U256::from_be_bytes([
        0x4c, 0x08, 0x83, 0xa6, 0x91, 0x02, 0x93, 0x7d, 0x62, 0x31, 0x47, 0x1b, 0x5d, 0xbb, 0x62,
        0x04, 0xfe, 0x51, 0x29, 0x61, 0x70, 0x82, 0x79, 0x2a, 0xe4, 0x68, 0xd0, 0x1a, 0x3f, 0x36,
        0x23, 0x18,
    ]);
    let w1 = address_for_privkey(w1_priv);
    assert_eq!(
        w1,
        [
            0x2c, 0x75, 0x36, 0xe3, 0x60, 0x5d, 0x9c, 0x16, 0xa7, 0xa3, 0xd7, 0xb1, 0x89, 0x8e,
            0x52, 0x93, 0x96, 0xa6, 0x5c, 0x23,
        ]
    );
    let w2_priv = U256::from_u64(0xB0B_CAFE);
    let w2 = address_for_privkey(w2_priv);
    let rogue_priv = U256::from_u64(0xDEAD_BEEF);
    let rogue = address_for_privkey(rogue_priv);

    let chain_id = U256::from_u64(1);
    let now = U256::from_u64(1_700_000_000);
    let deadline = U256::from_u64(1_700_086_400);

    // Part A: Success, nonce increment, replay rejection, malleable twin, independent whitelister
    // for BOTH ReceiveShares and SendAssets.
    for (kind, contract_addr, f_init, f_set_wlr, f_sig, f_is_wld, f_nonce) in [
        (
            WhitelistGateKind::ReceiveShares,
            GATE_RS_ADDR,
            FN_RS_INITIALIZE,
            FN_RS_SET_IS_WHITELISTER,
            FN_RS_SET_IS_WHITELISTED_WITH_SIG,
            FN_RS_IS_WHITELISTED,
            FN_RS_NONCE,
        ),
        (
            WhitelistGateKind::SendAssets,
            GATE_SA_ADDR,
            FN_SA_INITIALIZE,
            FN_SA_SET_IS_WHITELISTER,
            FN_SA_SET_IS_WHITELISTED_WITH_SIG,
            FN_SA_IS_WHITELISTED,
            FN_SA_NONCE,
        ),
    ] {
        let mut h = Harness::new(&sl);
        assert_eq!(
            dec_unit(&h.call_mut(f_init, &ROLE_SETTER, &inter, &adp).0),
            Ok(())
        );
        whitelist_gates::initialize(&mut h.oracle, kind, ROLE_SETTER).unwrap();
        for w in [w1, w2] {
            assert_eq!(
                dec_unit(
                    &h.call_mut(
                        f_set_wlr,
                        &enc_addr2_bool(ROLE_SETTER, w, true),
                        &inter,
                        &adp
                    )
                    .0
                ),
                Ok(())
            );
            whitelist_gates::set_is_whitelister(&mut h.oracle, kind, ROLE_SETTER, w, true).unwrap();
        }
        h.assert_oracle_parity();

        // Nonce 0 -> succeeds, increments nonce to 1, invokes exact 5 KECCAK256 + 1 ECRECOVER.
        let (v0, r0, s0) = sign_set_is_whitelisted(
            w1_priv,
            contract_addr,
            chain_id,
            w1,
            ALICE,
            true,
            U256::ZERO,
            deadline,
        );
        let k0 = h.kv.borrow().keccak_calls;
        let e0 = h.kv.borrow().ecrecover_calls;
        let inp0 = enc_with_sig(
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
        );
        assert_eq!(dec_unit(&h.call_mut(f_sig, &inp0, &inter, &adp).0), Ok(()));
        assert_eq!(h.kv.borrow().keccak_calls - k0, 5);
        assert_eq!(h.kv.borrow().ecrecover_calls - e0, 1);
        whitelist_gates::set_is_whitelisted_with_sig(
            &mut h.oracle,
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
        h.assert_oracle_parity();
        assert_eq!(
            dec_bool(&h.call_view(f_is_wld, &ALICE, &inter, &adp).0),
            Ok(true)
        );
        assert_eq!(
            dec_u256(&h.call_view(f_nonce, &enc_addr2(w1, ALICE), &inter, &adp).0),
            Ok(U256::ONE)
        );
        assert_eq!(
            dec_u256(&h.call_view(f_nonce, &enc_addr2(w2, ALICE), &inter, &adp).0),
            Ok(U256::ZERO)
        );

        // Exact replay fails with InvalidSigner and leaves storage_root unchanged.
        let r_after0 = h.root();
        assert_eq!(
            dec_unit(&h.call_mut(f_sig, &inp0, &inter, &adp).0),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(h.root(), r_after0);

        // Malleable twin (v=28, n-s) of spent nonce-0 also rejected.
        let (tv0, tr0, ts0) = malleable_twin(v0, r0, s0);
        let inp0_twin = enc_with_sig(
            contract_addr,
            chain_id,
            w1,
            ALICE,
            true,
            deadline,
            tv0,
            tr0,
            ts0,
            now,
        );
        assert_eq!(
            dec_unit(&h.call_mut(f_sig, &inp0_twin, &inter, &adp).0),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(h.root(), r_after0);

        // Independent whitelister w2 signs at nonce 0 with boundary deadline == now.
        let (vw2, rw2, sw2) = sign_set_is_whitelisted(
            w2_priv,
            contract_addr,
            chain_id,
            w2,
            ALICE,
            false,
            U256::ZERO,
            now,
        );
        let inp_w2 = enc_with_sig(
            contract_addr,
            chain_id,
            w2,
            ALICE,
            false,
            now,
            vw2,
            rw2,
            sw2,
            now,
        );
        assert_eq!(
            dec_unit(&h.call_mut(f_sig, &inp_w2, &inter, &adp).0),
            Ok(())
        );
        whitelist_gates::set_is_whitelisted_with_sig(
            &mut h.oracle,
            kind,
            contract_addr,
            chain_id,
            w2,
            ALICE,
            false,
            now,
            vw2,
            rw2,
            sw2,
            now,
        )
        .unwrap();
        h.assert_oracle_parity();

        // w1 signs at nonce 1 using malleable twin (v=28): accepted per Solidity ecrecover,
        // advances nonce to 2, and blocks the original v=27 twin.
        let (v1, r1, s1) = sign_set_is_whitelisted(
            w1_priv,
            contract_addr,
            chain_id,
            w1,
            ALICE,
            true,
            U256::ONE,
            U256::MAX,
        );
        let (tv1, tr1, ts1) = malleable_twin(v1, r1, s1);
        let inp1_twin = enc_with_sig(
            contract_addr,
            chain_id,
            w1,
            ALICE,
            true,
            U256::MAX,
            tv1,
            tr1,
            ts1,
            U256::MAX,
        );
        assert_eq!(
            dec_unit(&h.call_mut(f_sig, &inp1_twin, &inter, &adp).0),
            Ok(())
        );
        whitelist_gates::set_is_whitelisted_with_sig(
            &mut h.oracle,
            kind,
            contract_addr,
            chain_id,
            w1,
            ALICE,
            true,
            U256::MAX,
            tv1,
            tr1,
            ts1,
            U256::MAX,
        )
        .unwrap();
        h.assert_oracle_parity();
        let inp1_orig = enc_with_sig(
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
        );
        assert_eq!(
            dec_unit(&h.call_mut(f_sig, &inp1_orig, &inter, &adp).0),
            Err(VaultError::InvalidSigner)
        );
    }

    // Part B: Comprehensive failure matrix (deadline, tampering, domain, malformed ECDSA,
    // rogue/revoked/zero signer, and U256::MAX nonce overflow).
    let mut h = Harness::new(&sl);
    assert_eq!(
        dec_unit(&h.call_mut(FN_RS_INITIALIZE, &ROLE_SETTER, &inter, &adp).0),
        Ok(())
    );
    whitelist_gates::receive_shares::initialize(&mut h.oracle, ROLE_SETTER).unwrap();
    for w in [w1, w2] {
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    FN_RS_SET_IS_WHITELISTER,
                    &enc_addr2_bool(ROLE_SETTER, w, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Ok(())
        );
        whitelist_gates::receive_shares::set_is_whitelister(&mut h.oracle, ROLE_SETTER, w, true)
            .unwrap();
    }
    let clean_root = h.root();

    let (v, r, s) = sign_set_is_whitelisted(
        w1_priv,
        GATE_RS_ADDR,
        chain_id,
        w1,
        ALICE,
        true,
        U256::ZERO,
        deadline,
    );

    // 1. Expired deadline (fails BEFORE keccak/ecrecover).
    let k_before = h.kv.borrow().keccak_calls;
    let e_before = h.kv.borrow().ecrecover_calls;
    let exp_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_id,
        w1,
        ALICE,
        true,
        deadline,
        v,
        r,
        s,
        deadline.checked_add(U256::ONE).unwrap(),
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &exp_inp, &inter, &adp)
                .0
        ),
        Err(VaultError::PermitDeadlineExpired)
    );
    assert_eq!(h.kv.borrow().keccak_calls, k_before);
    assert_eq!(h.kv.borrow().ecrecover_calls, e_before);
    assert_eq!(h.root(), clean_root);

    // 2..8. Tampered fields, domain mismatches, and malformed ECDSA params.
    let invalid_cases = [
        enc_with_sig(
            GATE_RS_ADDR,
            chain_id,
            w1,
            BOB,
            true,
            deadline,
            v,
            r,
            s,
            now,
        ), // wrong account
        enc_with_sig(
            GATE_RS_ADDR,
            chain_id,
            w1,
            ALICE,
            false,
            deadline,
            v,
            r,
            s,
            now,
        ), // wrong flag
        enc_with_sig(
            GATE_RS_ADDR,
            chain_id,
            w1,
            ALICE,
            true,
            deadline.checked_add(U256::ONE).unwrap(),
            v,
            r,
            s,
            now,
        ), // wrong deadline
        enc_with_sig(
            GATE_RS_ADDR,
            chain_id,
            w2,
            ALICE,
            true,
            deadline,
            v,
            r,
            s,
            now,
        ), // wrong whitelister
        enc_with_sig(
            GATE_RS_ADDR,
            U256::from_u64(8453),
            w1,
            ALICE,
            true,
            deadline,
            v,
            r,
            s,
            now,
        ), // wrong chain_id
        enc_with_sig(
            GATE_SA_ADDR,
            chain_id,
            w1,
            ALICE,
            true,
            deadline,
            v,
            r,
            s,
            now,
        ), // wrong verifyingContract
        enc_with_sig(
            GATE_RS_ADDR,
            chain_id,
            w1,
            ALICE,
            true,
            deadline,
            26,
            r,
            s,
            now,
        ), // bad v=26
        enc_with_sig(
            GATE_RS_ADDR,
            chain_id,
            w1,
            ALICE,
            true,
            deadline,
            29,
            r,
            s,
            now,
        ), // bad v=29
        enc_with_sig(
            GATE_RS_ADDR,
            chain_id,
            w1,
            ALICE,
            true,
            deadline,
            0,
            r,
            s,
            now,
        ), // bad v=0
        enc_with_sig(
            GATE_RS_ADDR,
            chain_id,
            w1,
            ALICE,
            true,
            deadline,
            v,
            [0u8; 32],
            s,
            now,
        ), // r=0
        enc_with_sig(
            GATE_RS_ADDR,
            chain_id,
            w1,
            ALICE,
            true,
            deadline,
            v,
            r,
            [0u8; 32],
            now,
        ), // s=0
    ];
    for case in invalid_cases {
        assert_eq!(
            dec_unit(
                &h.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &case, &inter, &adp)
                    .0
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(h.root(), clean_root);
    }

    // 9. Valid signature from non-whitelister rogue key.
    let (vr, rr, sr) = sign_set_is_whitelisted(
        rogue_priv,
        GATE_RS_ADDR,
        chain_id,
        rogue,
        ALICE,
        true,
        U256::ZERO,
        deadline,
    );
    let rogue_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_id,
        rogue,
        ALICE,
        true,
        deadline,
        vr,
        rr,
        sr,
        now,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &rogue_inp, &inter, &adp)
                .0
        ),
        Err(VaultError::InvalidSigner)
    );
    assert_eq!(h.root(), clean_root);

    // 10. Revoked whitelister signature rejected.
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTER,
                &enc_addr2_bool(ROLE_SETTER, w1, false),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelister(&mut h.oracle, ROLE_SETTER, w1, false)
        .unwrap();
    let revoked_root = h.root();
    let w1_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_id,
        w1,
        ALICE,
        true,
        deadline,
        v,
        r,
        s,
        now,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &w1_inp, &inter, &adp)
                .0
        ),
        Err(VaultError::InvalidSigner)
    );
    assert_eq!(h.root(), revoked_root);
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTER,
                &enc_addr2_bool(ROLE_SETTER, w1, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelister(&mut h.oracle, ROLE_SETTER, w1, true)
        .unwrap();

    // 11. Zero whitelister rejected even if isWhitelister[0] == true AND ecrecover returns 0.
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTER,
                &enc_addr2_bool(ROLE_SETTER, ZERO_ADDR, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelister(
        &mut h.oracle,
        ROLE_SETTER,
        ZERO_ADDR,
        true,
    )
    .unwrap();
    let zero_root = h.root();
    h.kv.borrow_mut().force_zero_ecrecover = true;
    let zero_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_id,
        ZERO_ADDR,
        ALICE,
        true,
        deadline,
        v,
        r,
        s,
        now,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &zero_inp, &inter, &adp)
                .0
        ),
        Err(VaultError::InvalidSigner)
    );
    h.kv.borrow_mut().force_zero_ecrecover = false;
    assert_eq!(h.root(), zero_root);

    // 12. Nonce == U256::MAX overflows cleanly BEFORE precompiles without mutating storage_root.
    let nk = pair_map_key(MODULE_RECEIVE_SHARES, "nonces", &w1, &ALICE);
    put_bytes32(&mut h.oracle, &nk, U256::MAX.to_be_bytes()).unwrap();
    h.sync_from_oracle();
    let max_root = h.root();
    let (vm, rm, sm) = sign_set_is_whitelisted(
        w1_priv,
        GATE_RS_ADDR,
        chain_id,
        w1,
        ALICE,
        true,
        U256::MAX,
        deadline,
    );
    let k_before = h.kv.borrow().keccak_calls;
    let max_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_id,
        w1,
        ALICE,
        true,
        deadline,
        vm,
        rm,
        sm,
        now,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &max_inp, &inter, &adp)
                .0
        ),
        Err(VaultError::ArithmeticOverflow)
    );
    assert_eq!(
        whitelist_gates::receive_shares::set_is_whitelisted_with_sig(
            &mut h.oracle,
            GATE_RS_ADDR,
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
    assert_eq!(h.kv.borrow().keccak_calls, k_before);
    assert_eq!(h.root(), max_root);
    h.assert_oracle_parity();
}

#[test]
fn send_assets_intermediary_indirection_and_policy_before_adapter() {
    let sl = build_lowered_slice();
    let mut inter = MemoryIntermediaryPort::new();
    let adp = RefCell::new(MockAdapterPort::new());
    adp.borrow_mut()
        .configure_adapter(ADAPTER_ADDR, vec![], U256::ZERO, I256::ZERO)
        .unwrap();
    let mut h = Harness::new(&sl);

    let w_rs = address_for_privkey(U256::from_u64(0x501));
    let w_sa = address_for_privkey(U256::from_u64(0x502));

    // Initialize both gates and appoint distinct whitelisters.
    assert_eq!(
        dec_unit(&h.call_mut(FN_RS_INITIALIZE, &ROLE_SETTER, &inter, &adp).0),
        Ok(())
    );
    whitelist_gates::receive_shares::initialize(&mut h.oracle, ROLE_SETTER).unwrap();
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTER,
                &enc_addr2_bool(ROLE_SETTER, w_rs, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelister(&mut h.oracle, ROLE_SETTER, w_rs, true)
        .unwrap();

    assert_eq!(
        dec_unit(&h.call_mut(FN_SA_INITIALIZE, &ROLE_SETTER, &inter, &adp).0),
        Ok(())
    );
    whitelist_gates::send_assets::initialize(&mut h.oracle, ROLE_SETTER).unwrap();
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_SA_SET_IS_WHITELISTER,
                &enc_addr2_bool(ROLE_SETTER, w_sa, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::send_assets::set_is_whitelister(&mut h.oracle, ROLE_SETTER, w_sa, true)
        .unwrap();

    // Only send_assets whitelister may call set_is_intermediary.
    for unauthorized in [ROLE_SETTER, STRANGER, ZERO_ADDR, w_rs] {
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    FN_SA_SET_IS_INTERMEDIARY,
                    &enc_addr2_bool(unauthorized, INTERMEDIARY, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Err(VaultError::Unauthorized)
        );
    }

    // Direct account check NEVER invokes IntermediaryPort.
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_SA_SET_IS_WHITELISTED,
                &enc_addr2_bool(w_sa, ALICE, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::send_assets::set_is_whitelisted(&mut h.oracle, w_sa, ALICE, true).unwrap();
    assert_eq!(
        dec_bool(&h.call_view(FN_SA_CAN_SEND_ASSETS, &ALICE, &inter, &adp).0),
        Ok(true)
    );
    assert_eq!(
        dec_bool(&h.call_view(FN_SA_CAN_SEND_ASSETS, &BOB, &inter, &adp).0),
        Ok(false)
    );
    assert_eq!(
        whitelist_gates::send_assets::can_send_assets(&h.oracle, &NoIntermediaries, ALICE),
        Ok(true)
    );
    assert_eq!(h.kv.borrow().intermediary_calls, 0);

    // Register INTERMEDIARY with initiator ALICE -> allowed via ALICE's whitelist.
    inter.set_initiator(INTERMEDIARY, ALICE);
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_SA_SET_IS_INTERMEDIARY,
                &enc_addr2_bool(w_sa, INTERMEDIARY, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::send_assets::set_is_intermediary(&mut h.oracle, w_sa, INTERMEDIARY, true)
        .unwrap();
    assert_eq!(
        dec_bool(
            &h.call_view(FN_SA_IS_INTERMEDIARY, &INTERMEDIARY, &inter, &adp)
                .0
        ),
        Ok(true)
    );
    assert_eq!(
        dec_bool(
            &h.call_view(FN_SA_CAN_SEND_ASSETS, &INTERMEDIARY, &inter, &adp)
                .0
        ),
        Ok(true)
    );
    assert_eq!(h.kv.borrow().intermediary_calls, 1);

    // Whitelisting INTERMEDIARY itself is ignored while is_intermediary == true and initiator == BOB.
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_SA_SET_IS_WHITELISTED,
                &enc_addr2_bool(w_sa, INTERMEDIARY, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::send_assets::set_is_whitelisted(&mut h.oracle, w_sa, INTERMEDIARY, true)
        .unwrap();
    inter.set_initiator(INTERMEDIARY, BOB);
    assert_eq!(
        dec_bool(
            &h.call_view(FN_SA_CAN_SEND_ASSETS, &INTERMEDIARY, &inter, &adp)
                .0
        ),
        Ok(false)
    );
    assert_eq!(
        whitelist_gates::send_assets::can_send_assets(&h.oracle, &inter, INTERMEDIARY),
        Ok(false)
    );

    // Disabling is_intermediary falls back to INTERMEDIARY's own whitelist (zero port calls).
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_SA_SET_IS_INTERMEDIARY,
                &enc_addr2_bool(w_sa, INTERMEDIARY, false),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::send_assets::set_is_intermediary(&mut h.oracle, w_sa, INTERMEDIARY, false)
        .unwrap();
    let ic_before = h.kv.borrow().intermediary_calls;
    assert_eq!(
        dec_bool(
            &h.call_view(FN_SA_CAN_SEND_ASSETS, &INTERMEDIARY, &inter, &adp)
                .0
        ),
        Ok(true)
    );
    assert_eq!(h.kv.borrow().intermediary_calls, ic_before);

    // Single-hop rule: INTERMEDIARY -> INTERMEDIARY_2 -> ALICE checks INTERMEDIARY_2 directly
    // (exactly 1 IntermediaryPort call, never recurses to ALICE).
    for target in [INTERMEDIARY, INTERMEDIARY_2] {
        assert_eq!(
            dec_unit(
                &h.call_mut(
                    FN_SA_SET_IS_INTERMEDIARY,
                    &enc_addr2_bool(w_sa, target, true),
                    &inter,
                    &adp
                )
                .0
            ),
            Ok(())
        );
        whitelist_gates::send_assets::set_is_intermediary(&mut h.oracle, w_sa, target, true)
            .unwrap();
    }
    inter.set_initiator(INTERMEDIARY, INTERMEDIARY_2);
    inter.set_initiator(INTERMEDIARY_2, ALICE);
    let ic_before = h.kv.borrow().intermediary_calls;
    assert_eq!(
        dec_bool(
            &h.call_view(FN_SA_CAN_SEND_ASSETS, &INTERMEDIARY, &inter, &adp)
                .0
        ),
        Ok(false)
    );
    assert_eq!(h.kv.borrow().intermediary_calls, ic_before + 1);
    assert_eq!(
        whitelist_gates::send_assets::can_send_assets(&h.oracle, &inter, INTERMEDIARY),
        Ok(false)
    );

    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_SA_SET_IS_WHITELISTED,
                &enc_addr2_bool(w_sa, INTERMEDIARY_2, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::send_assets::set_is_whitelisted(&mut h.oracle, w_sa, INTERMEDIARY_2, true)
        .unwrap();
    assert_eq!(
        dec_bool(
            &h.call_view(FN_SA_CAN_SEND_ASSETS, &INTERMEDIARY, &inter, &adp)
                .0
        ),
        Ok(true)
    );

    // Reverting intermediary propagates AdapterFailure.
    inter.set_reverting(INTERMEDIARY, VaultError::AdapterFailure);
    assert_eq!(
        dec_bool(
            &h.call_view(FN_SA_CAN_SEND_ASSETS, &INTERMEDIARY, &inter, &adp)
                .0
        ),
        Err(VaultError::AdapterFailure)
    );
    assert_eq!(
        whitelist_gates::send_assets::can_send_assets(&h.oracle, &inter, INTERMEDIARY),
        Err(VaultError::AdapterFailure)
    );

    // Composition: enable both gates and prove policy rejection strictly BEFORE adapter execution.
    inter.set_initiator(INTERMEDIARY, ALICE);
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_GATE_SET_RECEIVE_SHARES_GATE, &GATE_RS_ADDR, &inter, &adp)
                .0
        ),
        Ok(())
    );
    gates::set_receive_shares_gate(&mut h.oracle, GATE_RS_ADDR).unwrap();
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_GATE_SET_SEND_ASSETS_GATE, &GATE_SA_ADDR, &inter, &adp)
                .0
        ),
        Ok(())
    );
    gates::set_send_assets_gate(&mut h.oracle, GATE_SA_ADDR).unwrap();
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTED,
                &enc_addr2_bool(w_rs, BOB, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelisted(&mut h.oracle, w_rs, BOB, true).unwrap();
    h.assert_oracle_parity();

    // Oracle check across all 3 Whitelist*Port adapters.
    let rs_port = WhitelistReceiveSharesPort::new(&h.oracle);
    let sa_port = WhitelistSendAssetsPort::new(&h.oracle, &inter);
    let combined = WhitelistGatesPort::new(&h.oracle, &inter);
    assert_eq!(
        gates::can_receive_shares(&h.oracle, &rs_port, BOB),
        Ok(true)
    );
    assert_eq!(
        gates::can_receive_shares(&h.oracle, &rs_port, ALICE),
        Ok(false)
    );
    assert_eq!(
        gates::can_send_assets(&h.oracle, &sa_port, INTERMEDIARY),
        Ok(true)
    );
    assert_eq!(
        gates::require_can_receive_shares(&h.oracle, &combined, ALICE),
        Err(VaultError::CannotReceiveShares)
    );
    assert_eq!(
        gates::require_can_send_assets(&h.oracle, &combined, BOB),
        Err(VaultError::CannotSendAssets)
    );

    let sel = erc4626::deposit_selector();
    let amt = limbs([0, 0x1111, 0x2222, 0x3333]);
    let sh = limbs([0, 0x4444, 0x5555, 0x6666]);

    // Case 1: receive_shares denies ALICE -> CannotReceiveShares BEFORE intermediary & adapter.
    let ic0 = h.kv.borrow().intermediary_calls;
    let ac0 = h.kv.borrow().adapter_allocate_calls;
    let deny_rs = enc_enter_alloc(INTERMEDIARY, ALICE, amt, sh, ADAPTER_ADDR, sel);
    assert_eq!(
        dec_pair_u256(
            &h.call_mut(FN_GATE_ENTER_CHECK_AND_ALLOCATE, &deny_rs, &inter, &adp)
                .0
        ),
        Err(VaultError::CannotReceiveShares)
    );
    assert_eq!(h.kv.borrow().intermediary_calls, ic0);
    assert_eq!(h.kv.borrow().adapter_allocate_calls, ac0);

    // Case 2: receive_shares allows BOB, send_assets denies STRANGER -> CannotSendAssets BEFORE adapter.
    let deny_sa = enc_enter_alloc(STRANGER, BOB, amt, sh, ADAPTER_ADDR, sel);
    assert_eq!(
        dec_pair_u256(
            &h.call_mut(FN_GATE_ENTER_CHECK_AND_ALLOCATE, &deny_sa, &inter, &adp)
                .0
        ),
        Err(VaultError::CannotSendAssets)
    );
    assert_eq!(h.kv.borrow().adapter_allocate_calls, ac0);

    // Case 3: Both policies pass via intermediary indirection -> adapter executes with exact U256 args.
    let allow_ind = enc_enter_alloc(INTERMEDIARY, BOB, amt, sh, ADAPTER_ADDR, sel);
    assert_eq!(
        dec_pair_u256(
            &h.call_mut(FN_GATE_ENTER_CHECK_AND_ALLOCATE, &allow_ind, &inter, &adp)
                .0
        ),
        Ok((amt, sh))
    );
    assert_eq!(h.kv.borrow().adapter_allocate_calls, ac0 + 1);
    assert_eq!(
        h.kv.borrow().last_adapter_call,
        Some((ADAPTER_ADDR, amt, sel, INTERMEDIARY))
    );

    // Case 4: Unconfigured adapter fails with AdapterFailure AFTER both policies pass.
    let bad_adp = enc_enter_alloc(INTERMEDIARY, BOB, amt, sh, [0xEE; 20], sel);
    assert_eq!(
        dec_pair_u256(
            &h.call_mut(FN_GATE_ENTER_CHECK_AND_ALLOCATE, &bad_adp, &inter, &adp)
                .0
        ),
        Err(VaultError::AdapterFailure)
    );
    assert_eq!(h.kv.borrow().adapter_allocate_calls, ac0 + 2);
}

#[test]
fn u256_values_indistinguishable_by_u64_fixture() {
    let sl = build_lowered_slice();
    let inter = MemoryIntermediaryPort::new();
    let adp = RefCell::new(MockAdapterPort::new());
    let mut h = Harness::new(&sl);

    let w_priv = limbs([
        0x1122_3344_5566_7788,
        0x99AA_BBCC_DDEE_FF01,
        0x0123_4567_89AB_CDEF,
        0xFEDC_BA98_7654_3210,
    ]);
    let w = address_for_privkey(w_priv);

    assert_eq!(
        dec_unit(&h.call_mut(FN_RS_INITIALIZE, &ROLE_SETTER, &inter, &adp).0),
        Ok(())
    );
    whitelist_gates::receive_shares::initialize(&mut h.oracle, ROLE_SETTER).unwrap();
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTER,
                &enc_addr2_bool(ROLE_SETTER, w, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelister(&mut h.oracle, ROLE_SETTER, w, true)
        .unwrap();

    // 1. Account distinction beyond 64 bits: identical low 8 bytes, differ only in byte 0.
    let acct_a: Address = [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE,
        0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    ];
    let acct_b: Address = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE,
        0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    ];
    assert_eq!(&acct_a[12..20], &acct_b[12..20]);

    // 2. Chain ID distinction beyond 64 bits: identical low 64 bits (1), different upper 192 bits.
    let chain_lo = limbs([0, 0, 0, 1]);
    let chain_hi = limbs([
        0xDEAD_BEEF_CAFE_BABE,
        0x1122_3344_5566_7788,
        0x99AA_BBCC_DDEE_FF00,
        1,
    ]);
    assert_eq!(
        &chain_lo.to_be_bytes()[24..32],
        &chain_hi.to_be_bytes()[24..32]
    );

    // 3. Nonce with low 64 bits == 0, upper limb non-zero (indistinguishable from 0 under u64).
    let nonce_zero_lo = limbs([0, 0, 1, 0]);
    let nk_a = pair_map_key(MODULE_RECEIVE_SHARES, "nonces", &w, &acct_a);
    put_bytes32(&mut h.oracle, &nk_a, nonce_zero_lo.to_be_bytes()).unwrap();
    h.sync_from_oracle();

    // Deadline & now with colliding low 64 bits.
    let now_same_lo = limbs([0xCAFE, 0, 0, 500]);
    let dl_hi = limbs([0xCAFE, 0, 1, 500]);

    // 3a. Signature signed for nonce=0 MUST fail against nonce_zero_lo.
    let (vz, rz, sz) = sign_set_is_whitelisted(
        w_priv,
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        true,
        U256::ZERO,
        dl_hi,
    );
    let bad_nonce_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        true,
        dl_hi,
        vz,
        rz,
        sz,
        now_same_lo,
    );
    let r_before = h.root();
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTED_WITH_SIG,
                &bad_nonce_inp,
                &inter,
                &adp
            )
            .0
        ),
        Err(VaultError::InvalidSigner)
    );
    assert_eq!(h.root(), r_before);

    // 3b. Valid signature for (chain_hi, acct_a, nonce_zero_lo, dl_hi).
    let (v_ok, r_ok, s_ok) = sign_set_is_whitelisted(
        w_priv,
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        true,
        nonce_zero_lo,
        dl_hi,
    );

    // Must fail on chain_lo (same low 64 bits!) and on acct_b (same low 64 bits!).
    let wrong_chain_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_lo,
        w,
        acct_a,
        true,
        dl_hi,
        v_ok,
        r_ok,
        s_ok,
        now_same_lo,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTED_WITH_SIG,
                &wrong_chain_inp,
                &inter,
                &adp
            )
            .0
        ),
        Err(VaultError::InvalidSigner)
    );
    let wrong_acct_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_b,
        true,
        dl_hi,
        v_ok,
        r_ok,
        s_ok,
        now_same_lo,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTED_WITH_SIG,
                &wrong_acct_inp,
                &inter,
                &adp
            )
            .0
        ),
        Err(VaultError::InvalidSigner)
    );
    assert_eq!(h.root(), r_before);

    // 4. Deadline check beyond 64 bits: deadline_lo (low=2000) < now_hi (low=1000, limb0=1).
    let now_hi = limbs([1, 0, 0, 1_000]);
    let dl_lo = limbs([0, 0, 0, 2_000]);
    let expired_u256_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        true,
        dl_lo,
        v_ok,
        r_ok,
        s_ok,
        now_hi,
    );
    let k_before = h.kv.borrow().keccak_calls;
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTED_WITH_SIG,
                &expired_u256_inp,
                &inter,
                &adp
            )
            .0
        ),
        Err(VaultError::PermitDeadlineExpired)
    );
    assert_eq!(h.kv.borrow().keccak_calls, k_before);

    // Now submit the valid full-width U256 call -> succeeds & stores canonical 32-byte BE nonce!
    let ok_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        true,
        dl_hi,
        v_ok,
        r_ok,
        s_ok,
        now_same_lo,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &ok_inp, &inter, &adp)
                .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelisted_with_sig(
        &mut h.oracle,
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        true,
        dl_hi,
        v_ok,
        r_ok,
        s_ok,
        now_same_lo,
    )
    .unwrap();
    h.assert_oracle_parity();

    let expected_next = limbs([0, 0, 1, 1]);
    assert_eq!(
        h.snap().get(&nk_a).map(Vec::as_slice),
        Some(expected_next.to_be_bytes().as_slice())
    );
    assert_eq!(
        dec_bool(
            &h.call_view(FN_RS_CAN_RECEIVE_SHARES, &acct_a, &inter, &adp)
                .0
        ),
        Ok(true)
    );
    assert_eq!(
        dec_bool(
            &h.call_view(FN_RS_CAN_RECEIVE_SHARES, &acct_b, &inter, &adp)
                .0
        ),
        Ok(false)
    );

    // 5. Nonce carry across 64-bit limb boundary + deadline == now == U256::MAX vs U256::MAX - 1.
    let nonce_carry = limbs([
        0x0102_0304_0506_0708,
        0x1112_1314_1516_1718,
        0x2122_2324_2526_2728,
        u64::MAX,
    ]);
    let nonce_after_carry = limbs([
        0x0102_0304_0506_0708,
        0x1112_1314_1516_1718,
        0x2122_2324_2526_2729,
        0,
    ]);
    put_bytes32(&mut h.oracle, &nk_a, nonce_carry.to_be_bytes()).unwrap();
    h.sync_from_oracle();

    // U256::MAX - 1 < U256::MAX -> PermitDeadlineExpired.
    let max_m1 = U256::MAX.checked_sub(U256::ONE).unwrap();
    let (vc, rc, sc) = sign_set_is_whitelisted(
        w_priv,
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        false,
        nonce_carry,
        U256::MAX,
    );
    let exp_max_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        false,
        max_m1,
        vc,
        rc,
        sc,
        U256::MAX,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_RS_SET_IS_WHITELISTED_WITH_SIG,
                &exp_max_inp,
                &inter,
                &adp
            )
            .0
        ),
        Err(VaultError::PermitDeadlineExpired)
    );

    let carry_inp = enc_with_sig(
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        false,
        U256::MAX,
        vc,
        rc,
        sc,
        U256::MAX,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &carry_inp, &inter, &adp)
                .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelisted_with_sig(
        &mut h.oracle,
        GATE_RS_ADDR,
        chain_hi,
        w,
        acct_a,
        false,
        U256::MAX,
        vc,
        rc,
        sc,
        U256::MAX,
    )
    .unwrap();
    h.assert_oracle_parity();
    assert_eq!(
        h.snap().get(&nk_a).map(Vec::as_slice),
        Some(nonce_after_carry.to_be_bytes().as_slice())
    );
    assert_eq!(
        dec_u256(
            &h.call_view(FN_RS_NONCE, &enc_addr2(w, acct_a), &inter, &adp)
                .0
        ),
        Ok(nonce_after_carry)
    );

    // 6. Symmetric SendAssets full-width U256 check with colliding-low-64-bit intermediary/initiator.
    assert_eq!(
        dec_unit(&h.call_mut(FN_SA_INITIALIZE, &ROLE_SETTER, &inter, &adp).0),
        Ok(())
    );
    whitelist_gates::send_assets::initialize(&mut h.oracle, ROLE_SETTER).unwrap();
    assert_eq!(
        dec_unit(
            &h.call_mut(
                FN_SA_SET_IS_WHITELISTER,
                &enc_addr2_bool(ROLE_SETTER, w, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::send_assets::set_is_whitelister(&mut h.oracle, ROLE_SETTER, w, true).unwrap();

    let nk_sa = pair_map_key(MODULE_SEND_ASSETS, "nonces", &w, &acct_a);
    put_bytes32(&mut h.oracle, &nk_sa, nonce_carry.to_be_bytes()).unwrap();
    h.sync_from_oracle();
    let (v_sa, r_sa, s_sa) = sign_set_is_whitelisted(
        w_priv,
        GATE_SA_ADDR,
        chain_hi,
        w,
        acct_a,
        true,
        nonce_carry,
        dl_hi,
    );
    let sa_inp = enc_with_sig(
        GATE_SA_ADDR,
        chain_hi,
        w,
        acct_a,
        true,
        dl_hi,
        v_sa,
        r_sa,
        s_sa,
        now_same_lo,
    );
    assert_eq!(
        dec_unit(
            &h.call_mut(FN_SA_SET_IS_WHITELISTED_WITH_SIG, &sa_inp, &inter, &adp)
                .0
        ),
        Ok(())
    );
    whitelist_gates::send_assets::set_is_whitelisted_with_sig(
        &mut h.oracle,
        GATE_SA_ADDR,
        chain_hi,
        w,
        acct_a,
        true,
        dl_hi,
        v_sa,
        r_sa,
        s_sa,
        now_same_lo,
    )
    .unwrap();
    h.assert_oracle_parity();
    assert_eq!(
        h.snap().get(&nk_sa).map(Vec::as_slice),
        Some(nonce_after_carry.to_be_bytes().as_slice())
    );
    assert_eq!(
        dec_bool(&h.call_view(FN_SA_CAN_SEND_ASSETS, &acct_a, &inter, &adp).0),
        Ok(true)
    );
    assert_eq!(
        dec_bool(&h.call_view(FN_SA_CAN_SEND_ASSETS, &acct_b, &inter, &adp).0),
        Ok(false)
    );
}

#[test]
fn isolated_execution_atomic_rollback_hostile_boundaries_and_gas() {
    let sl = build_lowered_slice();
    let inter = MemoryIntermediaryPort::new();
    let adp = RefCell::new(MockAdapterPort::new());

    // 1. Multi-program isolation on a single shared KvState (distinct program_ids).
    let shared_kv = Rc::new(RefCell::new(KvState::default()));
    let mut pid_b = sl.program_id;
    pid_b[0] ^= 0xFF;
    let mut ha = Harness::with_shared_kv(&sl, sl.program_id, shared_kv.clone());
    let mut hb = Harness::with_shared_kv(&sl, pid_b, shared_kv);

    let hb_root0 = hb.root();
    assert_eq!(
        dec_unit(&ha.call_mut(FN_RS_INITIALIZE, &ROLE_SETTER, &inter, &adp).0),
        Ok(())
    );
    whitelist_gates::receive_shares::initialize(&mut ha.oracle, ROLE_SETTER).unwrap();
    ha.assert_oracle_parity();
    assert_eq!(
        hb.root(),
        hb_root0,
        "mutating program A must not alter program B storage_root"
    );

    let ha_root1 = ha.root();
    assert_eq!(
        dec_unit(
            &hb.call_mut(FN_RS_INITIALIZE, &ROLE_SETTER_2, &inter, &adp)
                .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::initialize(&mut hb.oracle, ROLE_SETTER_2).unwrap();
    hb.assert_oracle_parity();
    assert_eq!(
        ha.root(),
        ha_root1,
        "mutating program B must not alter program A storage_root"
    );
    assert_ne!(ha.root(), hb.root());

    // 2. Host savepoint / rollback_to leaves committed storage_root unchanged.
    let w_priv = U256::from_u64(0x777);
    let w = address_for_privkey(w_priv);
    let root_before_sp = ha.root();
    {
        let mut host = ha.host(&inter, &adp, false);
        let mark = host.savepoint();
        let (ret, _) = run_vm(
            &sl.bytecode,
            &mut host,
            FN_RS_SET_IS_WHITELISTER,
            &enc_addr2_bool(ROLE_SETTER, w, true),
            VM_GAS_BUDGET,
        )
        .unwrap();
        assert_eq!(dec_unit(&ret), Ok(()));
        host.rollback_to(mark);
        let mut cs = host.take_change_set(&ret);
        assert!(cs.storage_changes.is_empty());
        host.commit_storage_changes(&mut cs).unwrap();
    }
    assert_eq!(ha.root(), root_before_sp);

    // 3. Corrupted storage fails closed without panicking (matches oracle).
    let mut hc = Harness::new(&sl);
    hc.oracle.put(
        &scalar_key(MODULE_RECEIVE_SHARES, "role_setter"),
        &[0xFF; 5],
    );
    hc.sync_from_oracle();
    assert_eq!(
        dec_addr(&hc.call_view(FN_RS_ROLE_SETTER, &[], &inter, &adp).0),
        Err(VaultError::StorageFailure)
    );
    assert_eq!(
        dec_unit(
            &hc.call_mut(
                FN_RS_SET_ROLE_SETTER,
                &enc_addr2(ROLE_SETTER, ROLE_SETTER_2),
                &inter,
                &adp
            )
            .0
        ),
        Err(VaultError::StorageFailure)
    );

    let mut hc2 = Harness::new(&sl);
    whitelist_gates::receive_shares::initialize(&mut hc2.oracle, ROLE_SETTER).unwrap();
    whitelist_gates::receive_shares::set_is_whitelister(&mut hc2.oracle, ROLE_SETTER, w, true)
        .unwrap();
    hc2.oracle.put(
        &pair_map_key(MODULE_RECEIVE_SHARES, "nonces", &w, &ALICE),
        &[0xAA; 7],
    );
    hc2.sync_from_oracle();
    assert_eq!(
        dec_u256(
            &hc2.call_view(FN_RS_NONCE, &enc_addr2(w, ALICE), &inter, &adp)
                .0
        ),
        Err(VaultError::StorageFailure)
    );
    let bad_n_inp = enc_with_sig(
        GATE_RS_ADDR,
        U256::ONE,
        w,
        ALICE,
        true,
        U256::from_u64(100),
        27,
        [1u8; 32],
        [1u8; 32],
        U256::ZERO,
    );
    assert_eq!(
        dec_unit(
            &hc2.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &bad_n_inp, &inter, &adp)
                .0
        ),
        Err(VaultError::StorageFailure)
    );

    let mut hc3 = Harness::new(&sl);
    hc3.oracle.put(
        &map_key(MODULE_SEND_ASSETS, "is_intermediary", &INTERMEDIARY),
        &[0x02],
    );
    hc3.sync_from_oracle();
    assert_eq!(
        dec_bool(
            &hc3.call_view(FN_SA_IS_INTERMEDIARY, &INTERMEDIARY, &inter, &adp)
                .0
        ),
        Err(VaultError::StorageFailure)
    );
    assert_eq!(
        dec_bool(
            &hc3.call_view(FN_SA_CAN_SEND_ASSETS, &INTERMEDIARY, &inter, &adp)
                .0
        ),
        Err(VaultError::StorageFailure)
    );

    // 4. Hostile VM/host boundaries: bad input len, non-canonical bool, ReadOnlyMode, OOG,
    //    and commit_storage_changes StorageFault — every case preserves storage_root.
    assert_eq!(
        dec_unit(
            &ha.call_mut(
                FN_RS_SET_IS_WHITELISTER,
                &enc_addr2_bool(ROLE_SETTER, w, true),
                &inter,
                &adp
            )
            .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelister(&mut ha.oracle, ROLE_SETTER, w, true)
        .unwrap();
    let stable_root = ha.root();

    let (v, r, s) = sign_set_is_whitelisted(
        w_priv,
        GATE_RS_ADDR,
        U256::ONE,
        w,
        ALICE,
        true,
        U256::ZERO,
        U256::from_u64(9_000),
    );
    let sig_inp = enc_with_sig(
        GATE_RS_ADDR,
        U256::ONE,
        w,
        ALICE,
        true,
        U256::from_u64(9_000),
        v,
        r,
        s,
        U256::from_u64(1_000),
    );

    let mut vh = ha.host(&inter, &adp, true);
    assert_eq!(
        run_vm(
            &sl.bytecode,
            &mut vh,
            FN_RS_INITIALIZE,
            &[0u8; 19],
            VM_GAS_BUDGET
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        run_vm(
            &sl.bytecode,
            &mut vh,
            FN_RS_SET_IS_WHITELISTED_WITH_SIG,
            &sig_inp[..221],
            VM_GAS_BUDGET
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    let mut bad_bool = enc_addr2_bool(w, ALICE, true);
    bad_bool[40] = 2;
    assert_eq!(
        run_vm(
            &sl.bytecode,
            &mut vh,
            FN_RS_SET_IS_WHITELISTED,
            &bad_bool,
            VM_GAS_BUDGET
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        run_vm(
            &sl.bytecode,
            &mut vh,
            FN_RS_SET_IS_WHITELISTED,
            &enc_addr2_bool(w, ALICE, true),
            VM_GAS_BUDGET
        )
        .unwrap_err()
        .0,
        ErrorCode::ReadOnlyMode
    );

    // OutOfGas mid-signature leaves storage_root untouched.
    let mut oog_host = ha.host(&inter, &adp, false);
    assert_eq!(
        run_vm(
            &sl.bytecode,
            &mut oog_host,
            FN_RS_SET_IS_WHITELISTED_WITH_SIG,
            &sig_inp,
            250_000
        )
        .unwrap_err()
        .0,
        ErrorCode::OutOfGas
    );
    assert_eq!(ha.root(), stable_root);

    // Storage commit fault rolls back cleanly without mutating storage_root.
    ha.kv.borrow_mut().fail_writes = true;
    let mut fh = ha.host(&inter, &adp, false);
    let (ret, sig_gas) = run_vm(
        &sl.bytecode,
        &mut fh,
        FN_RS_SET_IS_WHITELISTED_WITH_SIG,
        &sig_inp,
        VM_GAS_BUDGET,
    )
    .unwrap();
    assert_eq!(dec_unit(&ret), Ok(()));
    let mut cs = fh.take_change_set(&ret);
    assert_eq!(
        fh.commit_storage_changes(&mut cs),
        Err(ErrorCode::StorageFault)
    );
    ha.kv.borrow_mut().fail_writes = false;
    assert_eq!(ha.root(), stable_root);

    // Commit sig_inp cleanly so both `nonces[w][ALICE]` (32B BE) and `is_whitelisted[ALICE]` (1B)
    // are present in VM storage for cold-vs-warm GasMeter verification.
    assert_eq!(
        dec_unit(
            &ha.call_mut(FN_RS_SET_IS_WHITELISTED_WITH_SIG, &sig_inp, &inter, &adp)
                .0
        ),
        Ok(())
    );
    whitelist_gates::receive_shares::set_is_whitelisted_with_sig(
        &mut ha.oracle,
        GATE_RS_ADDR,
        U256::ONE,
        w,
        ALICE,
        true,
        U256::from_u64(9_000),
        v,
        r,
        s,
        U256::from_u64(1_000),
    )
    .unwrap();
    ha.assert_oracle_parity();

    // 5. Cold vs warm GasMeter measurement + exact precompile gas-v1 accounting.
    let mut sv = ha.host(&inter, &adp, true);
    let (cb, cold_v) = run_vm(
        &sl.bytecode,
        &mut sv,
        FN_RS_NONCE,
        &enc_addr2(w, ALICE),
        VM_GAS_BUDGET,
    )
    .unwrap();
    let (wb, warm_v) = run_vm(
        &sl.bytecode,
        &mut sv,
        FN_RS_NONCE,
        &enc_addr2(w, ALICE),
        VM_GAS_BUDGET,
    )
    .unwrap();
    assert_eq!(dec_u256(&cb), Ok(U256::ONE));
    assert_eq!(dec_u256(&wb), Ok(U256::ONE));
    assert!(warm_v < cold_v, "warm ({warm_v}) must be < cold ({cold_v})");

    let (cb2, cold_b) = run_vm(
        &sl.bytecode,
        &mut sv,
        FN_RS_CAN_RECEIVE_SHARES,
        &ALICE,
        VM_GAS_BUDGET,
    )
    .unwrap();
    let (wb2, warm_b) = run_vm(
        &sl.bytecode,
        &mut sv,
        FN_RS_CAN_RECEIVE_SHARES,
        &ALICE,
        VM_GAS_BUDGET,
    )
    .unwrap();
    assert_eq!(dec_bool(&cb2), Ok(true));
    assert_eq!(dec_bool(&wb2), Ok(true));
    assert!(warm_b < cold_b, "warm ({warm_b}) must be < cold ({cold_b})");

    let sched = GasSchedule::v1();
    let k_entry = sched.syscall(v1::KECCAK256).expect("keccak256 schedule");
    let e_entry = sched.syscall(v1::ECRECOVER).expect("ecrecover schedule");
    let expected_precompile_gas = {
        let k_cost = |in_len: u64| {
            sched.syscall_dispatch_base()
                + k_entry.base
                + k_entry.per_32b_input * words32(in_len)
                + k_entry.per_32b_output * words32(32)
        };
        let e_cost = sched.syscall_dispatch_base()
            + e_entry.base
            + e_entry.per_32b_input * words32(128)
            + e_entry.per_32b_output * words32(32);
        k_cost(SET_IS_WHITELISTED_TYPEHASH_PREIMAGE.len() as u64)
            + k_cost(192)
            + k_cost(DOMAIN_TYPEHASH_PREIMAGE.len() as u64)
            + k_cost(96)
            + k_cost(66)
            + e_cost
    };
    assert!(
        sig_gas > expected_precompile_gas,
        "sig_gas ({sig_gas}) must exceed precompile floor ({expected_precompile_gas})"
    );
    println!(
        "[morpho_whitelist_gates_u256] rvm_bytes={} code_bytes={} nonce_gas: cold={} warm={} delta={} sig_gas={} precompile_floor={}",
        sl.bytecode.len(),
        sl.code_bytes,
        cold_v,
        warm_v,
        cold_v - warm_v,
        sig_gas,
        expected_precompile_gas,
    );
}

#[path = "support/morpho_install.rs"]
mod morpho_install;

pub(crate) fn fixture() -> (Vec<u8>, usize) {
    (build_lowered_slice().bytecode, 28)
}

#[test]
fn independent_state_install_and_reload() {
    let (code, exports) = fixture();
    let manifest = morpho_install::manifest_for(&code, exports)
        .encode()
        .unwrap();
    morpho_install::round_trip(&code, &manifest, exports);
}
