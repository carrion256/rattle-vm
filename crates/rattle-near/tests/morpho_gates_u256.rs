//! End-to-end lowered MIR -> validated `.rvm` integration tests for the Morpho
//! Vault V2 gate-policy kernel (`rattle_morpho_v2::gates`) and the
//! `forceDeallocate` vault-self bypass (`rattle_morpho_v2::erc4626`).
//!
//! # Scope and trust-boundary note
//!
//! This suite constructs a real `rattle_mir_lower::mir::MirProgram` covering
//! every public entrypoint of `rattle_morpho_v2::gates` plus the paired exit
//! gate prelude executed by `rattle_morpho_v2::erc4626::{withdraw, redeem, force_deallocate}`:
//!
//! - Gate config views (`EXPORT_FLAG_VIEW_V1`):
//!   - `receive_shares_gate`
//!   - `send_shares_gate`
//!   - `receive_assets_gate`
//!   - `send_assets_gate`
//! - Gate config mutators:
//!   - `set_receive_shares_gate`
//!   - `set_send_shares_gate`
//!   - `set_receive_assets_gate`
//!   - `set_send_assets_gate`
//! - Predicate views (`EXPORT_FLAG_VIEW_V1`):
//!   - `can_receive_shares`
//!   - `can_send_shares`
//!   - `can_receive_assets` (with `account == vault` self-bypass before storage read/port call)
//!   - `can_send_assets`
//! - Enforcing views (`EXPORT_FLAG_VIEW_V1`) with exact `VaultError` status mapping:
//!   - `require_can_receive_shares`
//!   - `require_can_send_shares`
//!   - `require_can_receive_assets`
//!   - `require_can_send_assets`
//!   - `exit_gate_check` (`require_can_send_shares(owner)` then `require_can_receive_assets(vault, receiver)`)
//!
//! The program lowers directly through `rattle_mir_lower::lower` into an `.rvm`
//! container using direct `rattle_storage_read` and `rattle_storage_write`
//! syscalls over the exact `storage_codec::scalar_key("gates", ...)` keys,
//! validates via both `vm_interp::validate_bytecode` and
//! `vm_interp::validate_bytecode_manifest_free`, and executes through
//! `vm_interp::Interpreter` + `rattle_near::near_host::NearHost` + `GasMeter` +
//! a live host `GatePredicatePort`. Native `rattle_morpho_v2::gates` is used
//! solely as an independent behavioral and byte-for-byte storage oracle.
//!
//! Status note: this suite tests lowered execution parity against the native
//! reference only (unverified source, unverified runtime).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition,
};
use rattle_morpho_v2::gates::{self, AllowAllPredicate, GateKind, GatePredicatePort};
use rattle_morpho_v2::storage_codec::{scalar_key, MemoryStorage, VaultStorage};
use rattle_morpho_v2::types::{Address, VaultError, VaultResult};
use rattle_near::abi_wire::{
    canonical_bytecode_hash, copy_return_bytes_from_guest, resolve_export_selector,
};
use rattle_near::near_host::{NearHost, NearHostBackend};
use rattle_near::storage_keys::guest_storage_key;
use vm_exec_core::ExitReason;
use vm_gas::{words32, GasSchedule};
use vm_interp::abi::HostCode;
use vm_interp::{Interpreter, RunError, DEFAULT_MEMORY_SIZE_BYTES_V1};
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_VIEW_V1};
use vm_spec::limits::ResourceLimits;
use vm_spec::opcodes::Opcode;
use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;
use vm_types::{AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_VERSION_V1};

const VM_GAS_BUDGET: Gas = 2_000_000;

const ZERO_ADDRESS: Address = [0u8; 20];
const MAX_ADDRESS: Address = [0xFF; 20];
const VAULT: Address = [0xAA; 20];
const ALICE: Address = [0x01; 20];
const BOB: Address = [0x02; 20];
const ATTACKER: Address = [0xDE; 20];
const GATE_RS: Address = [0x11; 20];
const GATE_SS: Address = [0x22; 20];
const GATE_RA: Address = [0x33; 20];
const GATE_SA: Address = [0x44; 20];
const GATE_ALT: Address = [0x55; 20];

// Disjoint test-host bridge prefix for `GatePredicatePort` reads inside
// `TestNearBackend::storage_read` (`b"mgate\x01" || kind[1] || gate[20] || account[20]`).
// Disjoint from Morpho's `b"mv2\x01"` namespace so vault storage compares
// byte-for-byte against `MemoryStorage`.
const GATE_PORT_PREFIX: &[u8] = b"mgate\x01";
const GATE_PORT_KEY_LEN: usize = 6 + 1 + 20 + 20;

// Gate kind tags matching `GateKind`.
const KIND_RECEIVE_SHARES: u64 = 0;
const KIND_SEND_SHARES: u64 = 1;
const KIND_RECEIVE_ASSETS: u64 = 2;
const KIND_SEND_ASSETS: u64 = 3;

// Internal outcome codes returned by `h_can_gate` / `h_can_receive_assets`.
const OUTCOME_FALSE: u64 = 0;
const OUTCOME_TRUE: u64 = 1;
const OUTCOME_PORT_ERR: u64 = 2;
const OUTCOME_STORAGE_ERR: u64 = 3;

// Canonical wire status tags returned by lowered entrypoints.
const STATUS_OK: u8 = 0;
const ERR_CANNOT_RECEIVE_SHARES: u8 = 1;
const ERR_CANNOT_SEND_SHARES: u8 = 2;
const ERR_CANNOT_RECEIVE_ASSETS: u8 = 3;
const ERR_CANNOT_SEND_ASSETS: u8 = 4;
const ERR_ADAPTER_FAILURE: u8 = 5;
const ERR_STORAGE_FAILURE: u8 = 6;

// Root function indices assigned alphabetically by `rattle_mir_lower::lower`
// (`c_*` roots precede `h_*` helpers).
const FN_CAN_RECEIVE_ASSETS_IDX: u32 = 0;
const FN_CAN_RECEIVE_SHARES_IDX: u32 = 1;
const FN_CAN_SEND_ASSETS_IDX: u32 = 2;
const FN_CAN_SEND_SHARES_IDX: u32 = 3;
const FN_EXIT_GATE_CHECK_IDX: u32 = 4;
const FN_RECEIVE_ASSETS_GATE_IDX: u32 = 5;
const FN_RECEIVE_SHARES_GATE_IDX: u32 = 6;
const FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX: u32 = 7;
const FN_REQUIRE_CAN_RECEIVE_SHARES_IDX: u32 = 8;
const FN_REQUIRE_CAN_SEND_ASSETS_IDX: u32 = 9;
const FN_REQUIRE_CAN_SEND_SHARES_IDX: u32 = 10;
const FN_SEND_ASSETS_GATE_IDX: u32 = 11;
const FN_SEND_SHARES_GATE_IDX: u32 = 12;
const FN_SET_RECEIVE_ASSETS_GATE_IDX: u32 = 13;
const FN_SET_RECEIVE_SHARES_GATE_IDX: u32 = 14;
const FN_SET_SEND_ASSETS_GATE_IDX: u32 = 15;
const FN_SET_SEND_SHARES_GATE_IDX: u32 = 16;

// Export selectors.
const SEL_RECEIVE_SHARES_GATE: u32 = 0x7001;
const SEL_SEND_SHARES_GATE: u32 = 0x7002;
const SEL_RECEIVE_ASSETS_GATE: u32 = 0x7003;
const SEL_SEND_ASSETS_GATE: u32 = 0x7004;
const SEL_SET_RECEIVE_SHARES_GATE: u32 = 0x7005;
const SEL_SET_SEND_SHARES_GATE: u32 = 0x7006;
const SEL_SET_RECEIVE_ASSETS_GATE: u32 = 0x7007;
const SEL_SET_SEND_ASSETS_GATE: u32 = 0x7008;
const SEL_CAN_RECEIVE_SHARES: u32 = 0x7009;
const SEL_CAN_SEND_SHARES: u32 = 0x700A;
const SEL_CAN_RECEIVE_ASSETS: u32 = 0x700B;
const SEL_CAN_SEND_ASSETS: u32 = 0x700C;
const SEL_REQUIRE_CAN_RECEIVE_SHARES: u32 = 0x700D;
const SEL_REQUIRE_CAN_SEND_SHARES: u32 = 0x700E;
const SEL_REQUIRE_CAN_RECEIVE_ASSETS: u32 = 0x700F;
const SEL_REQUIRE_CAN_SEND_ASSETS: u32 = 0x7010;
const SEL_EXIT_GATE_CHECK: u32 = 0x7011;

// MIR function IDs: roots.
const ID_FN_RECEIVE_SHARES_GATE: u64 = 1;
const ID_FN_SEND_SHARES_GATE: u64 = 2;
const ID_FN_RECEIVE_ASSETS_GATE: u64 = 3;
const ID_FN_SEND_ASSETS_GATE: u64 = 4;
const ID_FN_SET_RECEIVE_SHARES_GATE: u64 = 5;
const ID_FN_SET_SEND_SHARES_GATE: u64 = 6;
const ID_FN_SET_RECEIVE_ASSETS_GATE: u64 = 7;
const ID_FN_SET_SEND_ASSETS_GATE: u64 = 8;
const ID_FN_CAN_RECEIVE_SHARES: u64 = 9;
const ID_FN_CAN_SEND_SHARES: u64 = 10;
const ID_FN_CAN_RECEIVE_ASSETS: u64 = 11;
const ID_FN_CAN_SEND_ASSETS: u64 = 12;
const ID_FN_REQUIRE_CAN_RECEIVE_SHARES: u64 = 13;
const ID_FN_REQUIRE_CAN_SEND_SHARES: u64 = 14;
const ID_FN_REQUIRE_CAN_RECEIVE_ASSETS: u64 = 15;
const ID_FN_REQUIRE_CAN_SEND_ASSETS: u64 = 16;
const ID_FN_EXIT_GATE_CHECK: u64 = 17;

// MIR function IDs: helpers.
const ID_FN_COPY_BYTES: u64 = 30;
const ID_FN_ADDR_IS_ZERO: u64 = 31;
const ID_FN_ADDR_EQ: u64 = 32;
const ID_FN_READ_ADDR_CHECKED: u64 = 33;
const ID_FN_WRITE_ADDR: u64 = 34;
const ID_FN_EVAL_GATE_PORT: u64 = 35;
const ID_FN_CAN_GATE: u64 = 36;
const ID_FN_CAN_RECEIVE_ASSETS_HELPER: u64 = 37;
const ID_FN_MAP_REQUIRE_OUTCOME: u64 = 38;

// MIR type declaration IDs.
const ID_TYPE_ADDR_BUF: u64 = 100;
const ID_TYPE_BYTE_BUF: u64 = 101;
const ID_TYPE_PORT_KEY_BUF: u64 = 102;

const ID_TYPE_STATIC_RS_KEY: u64 = 110;
const ID_TYPE_STATIC_SS_KEY: u64 = 111;
const ID_TYPE_STATIC_RA_KEY: u64 = 112;
const ID_TYPE_STATIC_SA_KEY: u64 = 113;
const ID_TYPE_STATIC_PORT_PFX: u64 = 114;

// MIR static declaration IDs.
const ID_STATIC_RS_KEY: u64 = 210;
const ID_STATIC_SS_KEY: u64 = 211;
const ID_STATIC_RA_KEY: u64 = 212;
const ID_STATIC_SA_KEY: u64 = 213;
const ID_STATIC_PORT_PFX: u64 = 214;

// Pinned deterministic `.rvm` and `gas-v1` measurements.
const PINNED_RVM_BYTES: usize = 13_308;
const PINNED_CODE_BYTES: usize = 6_499;
const PINNED_SET_GATE_GAS: Gas = 62_249;
const PINNED_GET_GATE_COLD_GAS: Gas = 57_629;
const PINNED_GET_GATE_WARM_GAS: Gas = 33_425;
const PINNED_CAN_ZERO_SKIP_COLD_GAS: Gas = 57_892;
const PINNED_CAN_ZERO_SKIP_WARM_GAS: Gas = 33_688;
const PINNED_CAN_SINGLE_COLD_GAS: Gas = 102_772;
const PINNED_CAN_SINGLE_WARM_GAS: Gas = 54_364;
const PINNED_CAN_RA_NON_VAULT_COLD_GAS: Gas = 103_093;
const PINNED_CAN_RA_NON_VAULT_WARM_GAS: Gas = 54_685;
const PINNED_CAN_RA_SELF_BYPASS_GAS: Gas = 17_729;
const PINNED_REQ_RS_COLD_GAS: Gas = 102_721;
const PINNED_REQ_RS_WARM_GAS: Gas = 54_313;
const PINNED_EXIT_FD_COLD_GAS: Gas = 106_723;
const PINNED_EXIT_FD_WARM_GAS: Gas = 58_315;
const PINNED_EXIT_NORM_COLD_GAS: Gas = 192_021;
const PINNED_EXIT_NORM_WARM_GAS: Gas = 95_205;

// ============================================================================
// Live host GatePredicatePort + deterministic NEAR backend
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedGateCall {
    kind: GateKind,
    gate: Address,
    account: Address,
}

#[derive(Clone)]
struct ConfigurableGatePort {
    default_response: VaultResult<bool>,
    overrides: BTreeMap<(u8, Address, Address), VaultResult<bool>>,
    calls: Rc<RefCell<Vec<RecordedGateCall>>>,
}

impl ConfigurableGatePort {
    fn new(default_response: VaultResult<bool>) -> Self {
        Self {
            default_response,
            overrides: BTreeMap::new(),
            calls: Rc::new(RefCell::new(Vec::new())),
        }
    }

    fn set_rule(
        &mut self,
        kind: GateKind,
        gate: Address,
        account: Address,
        res: VaultResult<bool>,
    ) {
        self.overrides
            .insert((kind_to_u8(kind), gate, account), res);
    }

    fn record_and_eval(
        &self,
        kind: GateKind,
        gate: Address,
        account: Address,
    ) -> VaultResult<bool> {
        self.calls.borrow_mut().push(RecordedGateCall {
            kind,
            gate,
            account,
        });
        self.overrides
            .get(&(kind_to_u8(kind), gate, account))
            .copied()
            .unwrap_or(self.default_response)
    }

    fn take_calls(&self) -> Vec<RecordedGateCall> {
        std::mem::take(&mut *self.calls.borrow_mut())
    }
}

impl GatePredicatePort for ConfigurableGatePort {
    fn can_receive_shares(&self, gate: Address, account: Address) -> VaultResult<bool> {
        self.record_and_eval(GateKind::ReceiveShares, gate, account)
    }

    fn can_send_shares(&self, gate: Address, account: Address) -> VaultResult<bool> {
        self.record_and_eval(GateKind::SendShares, gate, account)
    }

    fn can_receive_assets(&self, gate: Address, account: Address) -> VaultResult<bool> {
        self.record_and_eval(GateKind::ReceiveAssets, gate, account)
    }

    fn can_send_assets(&self, gate: Address, account: Address) -> VaultResult<bool> {
        self.record_and_eval(GateKind::SendAssets, gate, account)
    }
}

fn kind_to_u8(kind: GateKind) -> u8 {
    match kind {
        GateKind::ReceiveShares => KIND_RECEIVE_SHARES as u8,
        GateKind::SendShares => KIND_SEND_SHARES as u8,
        GateKind::ReceiveAssets => KIND_RECEIVE_ASSETS as u8,
        GateKind::SendAssets => KIND_SEND_ASSETS as u8,
    }
}

fn u8_to_kind(tag: u8) -> Option<GateKind> {
    match tag {
        0 => Some(GateKind::ReceiveShares),
        1 => Some(GateKind::SendShares),
        2 => Some(GateKind::ReceiveAssets),
        3 => Some(GateKind::SendAssets),
        _ => None,
    }
}

#[derive(Default, Clone, PartialEq, Eq, Debug)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    logs: Vec<Vec<u8>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
    morpho_storage_reads: u32,
    gate_port_reads: u32,
    fail_storage_writes: bool,
}

struct TestNearBackend<'p, P: GatePredicatePort + ?Sized> {
    kv: Rc<RefCell<KvState>>,
    port: &'p P,
}

impl<'p, P: GatePredicatePort + ?Sized> TestNearBackend<'p, P> {
    fn new(kv: Rc<RefCell<KvState>>, port: &'p P) -> Self {
        Self { kv, port }
    }
}

impl<P: GatePredicatePort + ?Sized> NearHostBackend for TestNearBackend<'_, P> {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        Ok(300_000_000_000_000)
    }

    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        // Guest keys are `0x01 || program_id[32] || guest_key[...]`.
        if key.len() == 33 + GATE_PORT_KEY_LEN && key[33..].starts_with(GATE_PORT_PREFIX) {
            self.kv.borrow_mut().gate_port_reads += 1;
            let body = &key[33 + GATE_PORT_PREFIX.len()..];
            let kind = u8_to_kind(body[0]).ok_or(ErrorCode::StorageFault)?;
            let gate: Address = body[1..21]
                .try_into()
                .map_err(|_| ErrorCode::StorageFault)?;
            let account: Address = body[21..41]
                .try_into()
                .map_err(|_| ErrorCode::StorageFault)?;
            let res = match kind {
                GateKind::ReceiveShares => self.port.can_receive_shares(gate, account),
                GateKind::SendShares => self.port.can_send_shares(gate, account),
                GateKind::ReceiveAssets => self.port.can_receive_assets(gate, account),
                GateKind::SendAssets => self.port.can_send_assets(gate, account),
            };
            let encoded = match res {
                Ok(false) => 0u8,
                Ok(true) => 1u8,
                Err(_) => 2u8,
            };
            return Ok(Some(vec![encoded]));
        }

        let mut state = self.kv.borrow_mut();
        state.morpho_storage_reads += 1;
        match state.entries.get(key) {
            None => Ok(None),
            Some(value) => {
                if value.len() as u64 > max_len {
                    return Err(ErrorCode::StorageFault);
                }
                Ok(Some(value.clone()))
            }
        }
    }

    fn storage_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), ErrorCode> {
        let mut state = self.kv.borrow_mut();
        if state.fail_storage_writes {
            return Err(ErrorCode::StorageFault);
        }
        state.entries.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
        let mut state = self.kv.borrow_mut();
        if state.fail_storage_writes {
            return Err(ErrorCode::StorageFault);
        }
        state.entries.remove(key);
        Ok(())
    }

    fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
        Ok(ReadContextV1 {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: AccountIdV1::from_bytes(b"curator.near").expect("curator"),
            signer_account_id: AccountIdV1::from_bytes(b"curator.near").expect("signer"),
            attached_deposit: 0,
            block_height: 1,
            block_timestamp: 1_700_000_000,
            block_index: 1,
            epoch_height: 1,
            random_seed: [0u8; 32],
            current_account_id: AccountIdV1::from_bytes(b"vault.near").expect("vault"),
            storage_usage: 0,
            account_balance: 0,
        })
    }

    fn log_utf8(&mut self, bytes: &[u8]) {
        self.kv.borrow_mut().logs.push(bytes.to_vec());
    }

    fn value_return(&mut self, bytes: &[u8]) {
        self.kv.borrow_mut().returned = Some(bytes.to_vec());
    }

    fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode {
        self.kv.borrow_mut().failure = Some(bytes.to_vec());
        ErrorCode::HostError
    }
}

struct NamespacedKvView {
    kv: Rc<RefCell<KvState>>,
    program_id: [u8; 32],
}

impl NamespacedKvView {
    fn new(kv: Rc<RefCell<KvState>>, program_id: [u8; 32]) -> Self {
        Self { kv, program_id }
    }

    fn snapshot_morpho_entries(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut prefix = Vec::with_capacity(37);
        prefix.push(0x01);
        prefix.extend_from_slice(&self.program_id);
        prefix.extend_from_slice(b"mv2\x01");
        let state = self.kv.borrow();
        let mut out = BTreeMap::new();
        for (k, v) in &state.entries {
            if k.starts_with(prefix.as_slice()) {
                out.insert(k[33..].to_vec(), v.clone());
            }
        }
        out
    }
}

impl VaultStorage for NamespacedKvView {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let prefixed = guest_storage_key(&self.program_id, key);
        self.kv.borrow().entries.get(&prefixed).cloned()
    }

    fn put(&mut self, key: &[u8], value: &[u8]) {
        let prefixed = guest_storage_key(&self.program_id, key);
        self.kv
            .borrow_mut()
            .entries
            .insert(prefixed, value.to_vec());
    }

    fn del(&mut self, key: &[u8]) {
        let prefixed = guest_storage_key(&self.program_id, key);
        self.kv.borrow_mut().entries.remove(&prefixed);
    }
}

fn memory_storage_map(store: &MemoryStorage) -> BTreeMap<Vec<u8>, Vec<u8>> {
    store.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

// ============================================================================
// Compact MIR builder helpers
// ============================================================================

struct FnBuilder {
    params: Vec<Ty>,
    vars: Vec<Ty>,
    terms: Vec<Term>,
}

impl FnBuilder {
    fn new(params: Vec<Ty>, terms: Vec<Term>) -> Self {
        Self {
            params,
            vars: Vec::new(),
            terms,
        }
    }

    fn local(&mut self, ty: Ty) -> u32 {
        let idx = (self.params.len() + self.vars.len()) as u32;
        self.vars.push(ty);
        idx
    }

    fn build(self, id: u64, name: &str, result: Ty, body: Vec<Statement>) -> Function {
        Function {
            id,
            name: name.to_string(),
            generics: Generics {
                parameter_count: 0,
                terms: self.terms,
            },
            parameters: self.params,
            result,
            variables: self.vars,
            entry: Entry::Start,
            body,
        }
    }
}

fn byte_buf_decl(id: u64, name: &str, len: usize) -> Declaration {
    Declaration {
        id,
        name: name.to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U8); len]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    }
}

fn bytes_static_decls(
    type_id: u64,
    static_id: u64,
    name: &str,
    bytes: &[u8],
) -> (Declaration, Declaration) {
    let ty_decl = byte_buf_decl(type_id, &format!("KeyTy_{name}"), bytes.len());
    let fields = bytes
        .iter()
        .map(|&b| Constant::Scalar(Ty::Int(IntTy::U8), u128::from(b)))
        .collect();
    let static_decl = Declaration {
        id: static_id,
        name: name.to_string(),
        kind: DeclarationKind::Static(Static {
            id: static_id,
            name: name.to_string(),
            terms: vec![Term::Named(type_id, Vec::new())],
            ty: Ty::Term(0),
            initial: Constant::Aggregate(Ty::Term(0), 0, fields),
            writable: false,
        }),
    };
    (ty_decl, static_decl)
}

fn place_u8_at(ptr_local: u32, offset: Operand) -> Place {
    Place {
        pointer: Operand::Copy(ptr_local),
        ty: Ty::Int(IntTy::U8),
        projections: vec![Projection::Further(offset)],
    }
}

fn raw_ptr_from_u32_stmt(dst_ref_local: u32, src_u32_local: u32) -> Statement {
    Statement::Assign(
        dst_ref_local,
        Rvalue::AddressOf(Place {
            pointer: Operand::Constant(Ty::RawPointer, 0),
            ty: Ty::Int(IntTy::U8),
            projections: vec![Projection::Further(Operand::Copy(src_u32_local))],
        }),
    )
}

fn call_fn(dst: u32, fn_id: u64, args: Vec<Operand>) -> Statement {
    Statement::Call(dst, FunctionRef::Function(fn_id, Vec::new()), args)
}

fn abort_if(cond_local: u32) -> Statement {
    Statement::Cond(
        Operand::Copy(cond_local),
        vec![Statement::Abort(AbortKind::UserAbort)],
        Vec::new(),
    )
}

fn require_len_stmts(len_local: u32, expected: u64, bad_len: u32) -> Vec<Statement> {
    vec![
        Statement::Assign(
            bad_len,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(len_local),
                Operand::Constant(Ty::Int(IntTy::U32), expected),
            ),
        ),
        abort_if(bad_len),
    ]
}

fn pack_descriptor_stmts(
    ptr_local: u32,
    len_local: u32,
    tmp_ptr64: u32,
    tmp_len64: u32,
    tmp_shifted: u32,
    tmp_desc: u32,
) -> Vec<Statement> {
    vec![
        Statement::Assign(
            tmp_ptr64,
            Rvalue::Cast(
                Ty::Int(IntTy::U32),
                Ty::Int(IntTy::U64),
                Operand::Copy(ptr_local),
            ),
        ),
        Statement::Assign(
            tmp_len64,
            Rvalue::Cast(
                Ty::Int(IntTy::U32),
                Ty::Int(IntTy::U64),
                Operand::Copy(len_local),
            ),
        ),
        Statement::Assign(
            tmp_shifted,
            Rvalue::Binary(
                BinaryOp::Shl(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(tmp_len64),
                Operand::Constant(Ty::Int(IntTy::U64), 32),
            ),
        ),
        Statement::Assign(
            tmp_desc,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(tmp_ptr64),
                Operand::Copy(tmp_shifted),
            ),
        ),
        Statement::Return(Operand::Copy(tmp_desc)),
    ]
}

fn pack_fixed_descriptor_stmts(
    ptr_local: u32,
    const_len: u64,
    tmp_ptr64: u32,
    tmp_desc: u32,
) -> Vec<Statement> {
    vec![
        Statement::Assign(
            tmp_ptr64,
            Rvalue::Cast(
                Ty::Int(IntTy::U32),
                Ty::Int(IntTy::U64),
                Operand::Copy(ptr_local),
            ),
        ),
        Statement::Assign(
            tmp_desc,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(tmp_ptr64),
                Operand::Constant(Ty::Int(IntTy::U64), const_len << 32),
            ),
        ),
        Statement::Return(Operand::Copy(tmp_desc)),
    ]
}

fn zero_addr_loop_stmts(ptr_local: u32, idx: u32, done: u32) -> Vec<Statement> {
    vec![
        Statement::Assign(
            idx,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                done,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(idx),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ),
            ),
            Statement::Cond(Operand::Copy(done), vec![Statement::Exit(1)], Vec::new()),
            Statement::Store(
                place_u8_at(ptr_local, Operand::Copy(idx)),
                Operand::Constant(Ty::Int(IntTy::U8), 0),
            ),
            Statement::Assign(
                idx,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(idx),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
        ])]),
    ]
}

// ============================================================================
// Lowered MIR helpers (9 helpers)
// ============================================================================

fn build_copy_bytes_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::RawPointer, Ty::Int(IntTy::U32)],
        Vec::new(),
    );
    let idx = b.local(Ty::Int(IntTy::U32));
    let done = b.local(Ty::Bool);
    let byte = b.local(Ty::Int(IntTy::U8));
    let body = vec![
        Statement::Assign(
            idx,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                done,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(idx),
                    Operand::Copy(2),
                ),
            ),
            Statement::Cond(Operand::Copy(done), vec![Statement::Exit(1)], Vec::new()),
            Statement::Assign(byte, Rvalue::Load(place_u8_at(0, Operand::Copy(idx)))),
            Statement::Store(place_u8_at(1, Operand::Copy(idx)), Operand::Copy(byte)),
            Statement::Assign(
                idx,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(idx),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
        ])]),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(ID_FN_COPY_BYTES, "h_copy_bytes", Ty::Unit, body)
}

fn build_addr_is_zero_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer], Vec::new());
    let idx = b.local(Ty::Int(IntTy::U32));
    let done = b.local(Ty::Bool);
    let byte = b.local(Ty::Int(IntTy::U8));
    let nz = b.local(Ty::Bool);
    let body = vec![
        Statement::Assign(
            idx,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                done,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(idx),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ),
            ),
            Statement::Cond(Operand::Copy(done), vec![Statement::Exit(1)], Vec::new()),
            Statement::Assign(byte, Rvalue::Load(place_u8_at(0, Operand::Copy(idx)))),
            Statement::Assign(
                nz,
                Rvalue::Binary(
                    BinaryOp::Ne,
                    Ty::Int(IntTy::U8),
                    Operand::Copy(byte),
                    Operand::Constant(Ty::Int(IntTy::U8), 0),
                ),
            ),
            Statement::Cond(
                Operand::Copy(nz),
                vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
                Vec::new(),
            ),
            Statement::Assign(
                idx,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(idx),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
        ])]),
        Statement::Return(Operand::Constant(Ty::Bool, 1)),
    ];
    b.build(ID_FN_ADDR_IS_ZERO, "h_addr_is_zero", Ty::Bool, body)
}

fn build_addr_eq_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, Ty::RawPointer], Vec::new());
    let idx = b.local(Ty::Int(IntTy::U32));
    let done = b.local(Ty::Bool);
    let ba = b.local(Ty::Int(IntTy::U8));
    let bb = b.local(Ty::Int(IntTy::U8));
    let ne = b.local(Ty::Bool);
    let body = vec![
        Statement::Assign(
            idx,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                done,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(idx),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ),
            ),
            Statement::Cond(Operand::Copy(done), vec![Statement::Exit(1)], Vec::new()),
            Statement::Assign(ba, Rvalue::Load(place_u8_at(0, Operand::Copy(idx)))),
            Statement::Assign(bb, Rvalue::Load(place_u8_at(1, Operand::Copy(idx)))),
            Statement::Assign(
                ne,
                Rvalue::Binary(
                    BinaryOp::Ne,
                    Ty::Int(IntTy::U8),
                    Operand::Copy(ba),
                    Operand::Copy(bb),
                ),
            ),
            Statement::Cond(
                Operand::Copy(ne),
                vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
                Vec::new(),
            ),
            Statement::Assign(
                idx,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(idx),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
        ])]),
        Statement::Return(Operand::Constant(Ty::Bool, 1)),
    ];
    b.build(ID_FN_ADDR_EQ, "h_addr_eq", Ty::Bool, body)
}

/// `fn h_read_addr_checked(key: RawPointer, key_len: u32, out: RawPointer) -> u8`
/// Absent -> zero 20 bytes & return `STATUS_OK (0)`.
/// Present & len == 20 -> write 20 bytes to `out` & return `STATUS_OK (0)`.
/// Present & len != 20 -> return `ERR_STORAGE_FAILURE (6)`.
fn build_read_addr_checked_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        Vec::new(),
    );
    let desc = b.local(Ty::Int(IntTy::U64));
    let is_absent = b.local(Ty::Bool);
    let bad_len = b.local(Ty::Bool);
    let idx = b.local(Ty::Int(IntTy::U32));
    let done = b.local(Ty::Bool);

    let mut zero_branch = zero_addr_loop_stmts(2, idx, done);
    zero_branch.push(Statement::Return(Operand::Constant(
        Ty::Int(IntTy::U8),
        u64::from(STATUS_OK),
    )));

    let body = vec![
        Statement::Assign(
            desc,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Copy(1),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ],
            ),
        ),
        Statement::Assign(
            is_absent,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(desc),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Cond(Operand::Copy(is_absent), zero_branch, Vec::new()),
        Statement::Assign(
            bad_len,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(desc),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 20),
            ),
        ),
        Statement::Cond(
            Operand::Copy(bad_len),
            vec![Statement::Return(Operand::Constant(
                Ty::Int(IntTy::U8),
                u64::from(ERR_STORAGE_FAILURE),
            ))],
            Vec::new(),
        ),
        Statement::Return(Operand::Constant(Ty::Int(IntTy::U8), u64::from(STATUS_OK))),
    ];
    b.build(
        ID_FN_READ_ADDR_CHECKED,
        "h_read_addr_checked",
        Ty::Int(IntTy::U8),
        body,
    )
}

/// `fn h_write_addr(key: RawPointer, key_len: u32, val: RawPointer)`
fn build_write_addr_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        Vec::new(),
    );
    let status = b.local(Ty::Int(IntTy::U64));
    let body = vec![
        Statement::Assign(
            status,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Copy(1),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ],
            ),
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(ID_FN_WRITE_ADDR, "h_write_addr", Ty::Unit, body)
}

/// `fn h_eval_gate_port(kind: u8, gate: RawPointer, account: RawPointer) -> u8`
/// Queries the live host `GatePredicatePort` via a disjoint `STORAGE_READ` key
/// `b"mgate\x01" || kind[1] || gate[20] || account[20]` (47 bytes).
/// Returns `OUTCOME_FALSE (0)`, `OUTCOME_TRUE (1)`, or `OUTCOME_PORT_ERR (2)`.
fn build_eval_gate_port_helper() -> Function {
    let pfx_len = GATE_PORT_PREFIX.len() as u64;
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U8), Ty::RawPointer, Ty::RawPointer],
        vec![
            Term::Named(ID_TYPE_PORT_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_BYTE_BUF, Vec::new()),
        ],
    );
    let key_buf = b.local(Ty::RawPointer);
    let out_buf = b.local(Ty::RawPointer);
    let pfx_ptr = b.local(Ty::RawPointer);
    let gate_dst = b.local(Ty::RawPointer);
    let acct_dst = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let desc = b.local(Ty::Int(IntTy::U64));
    let bad_len = b.local(Ty::Bool);
    let byte = b.local(Ty::Int(IntTy::U8));
    let is_err = b.local(Ty::Bool);

    let body = vec![
        Statement::WithStorage(
            key_buf,
            Ty::Term(0),
            vec![Statement::WithStorage(
                out_buf,
                Ty::Term(1),
                vec![
                    Statement::Assign(pfx_ptr, Rvalue::StaticPointer(ID_STATIC_PORT_PFX)),
                    call_fn(
                        unit,
                        ID_FN_COPY_BYTES,
                        vec![
                            Operand::Copy(pfx_ptr),
                            Operand::Copy(key_buf),
                            Operand::Constant(Ty::Int(IntTy::U32), pfx_len),
                        ],
                    ),
                    Statement::Store(
                        place_u8_at(key_buf, Operand::Constant(Ty::Int(IntTy::U32), pfx_len)),
                        Operand::Copy(0),
                    ),
                    Statement::Assign(
                        gate_dst,
                        Rvalue::AddressOf(place_u8_at(
                            key_buf,
                            Operand::Constant(Ty::Int(IntTy::U32), pfx_len + 1),
                        )),
                    ),
                    call_fn(
                        unit,
                        ID_FN_COPY_BYTES,
                        vec![
                            Operand::Copy(1),
                            Operand::Copy(gate_dst),
                            Operand::Constant(Ty::Int(IntTy::U32), 20),
                        ],
                    ),
                    Statement::Assign(
                        acct_dst,
                        Rvalue::AddressOf(place_u8_at(
                            key_buf,
                            Operand::Constant(Ty::Int(IntTy::U32), pfx_len + 21),
                        )),
                    ),
                    call_fn(
                        unit,
                        ID_FN_COPY_BYTES,
                        vec![
                            Operand::Copy(2),
                            Operand::Copy(acct_dst),
                            Operand::Constant(Ty::Int(IntTy::U32), 20),
                        ],
                    ),
                    Statement::Assign(
                        desc,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                            vec![
                                Operand::Copy(key_buf),
                                Operand::Constant(Ty::Int(IntTy::U32), GATE_PORT_KEY_LEN as u64),
                                Operand::Copy(out_buf),
                                Operand::Constant(Ty::Int(IntTy::U32), 1),
                            ],
                        ),
                    ),
                    Statement::Assign(
                        bad_len,
                        Rvalue::Binary(
                            BinaryOp::Ne,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(desc),
                            Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 1),
                        ),
                    ),
                    Statement::Cond(
                        Operand::Copy(bad_len),
                        vec![Statement::Return(Operand::Constant(
                            Ty::Int(IntTy::U8),
                            OUTCOME_PORT_ERR,
                        ))],
                        Vec::new(),
                    ),
                    Statement::Assign(
                        byte,
                        Rvalue::Load(place_u8_at(
                            out_buf,
                            Operand::Constant(Ty::Int(IntTy::U32), 0),
                        )),
                    ),
                    Statement::Assign(
                        is_err,
                        Rvalue::Binary(
                            BinaryOp::Gt,
                            Ty::Int(IntTy::U8),
                            Operand::Copy(byte),
                            Operand::Constant(Ty::Int(IntTy::U8), 1),
                        ),
                    ),
                    Statement::Cond(
                        Operand::Copy(is_err),
                        vec![Statement::Return(Operand::Constant(
                            Ty::Int(IntTy::U8),
                            OUTCOME_PORT_ERR,
                        ))],
                        Vec::new(),
                    ),
                    Statement::Return(Operand::Copy(byte)),
                ],
            )],
        ),
        Statement::Return(Operand::Constant(Ty::Int(IntTy::U8), OUTCOME_PORT_ERR)),
    ];
    b.build(
        ID_FN_EVAL_GATE_PORT,
        "h_eval_gate_port",
        Ty::Int(IntTy::U8),
        body,
    )
}

/// `fn h_can_gate(kind: u8, key: RawPointer, key_len: u32, account: RawPointer) -> u8`
/// Reads the configured gate address; corrupt -> `OUTCOME_STORAGE_ERR`;
/// zero -> `OUTCOME_TRUE` (without consulting port); else delegates to `h_eval_gate_port`.
fn build_can_gate_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![
            Ty::Int(IntTy::U8),
            Ty::RawPointer,
            Ty::Int(IntTy::U32),
            Ty::RawPointer,
        ],
        vec![Term::Named(ID_TYPE_ADDR_BUF, Vec::new())],
    );
    let gate_buf = b.local(Ty::RawPointer);
    let read_status = b.local(Ty::Int(IntTy::U8));
    let read_err = b.local(Ty::Bool);
    let is_zero = b.local(Ty::Bool);
    let outcome = b.local(Ty::Int(IntTy::U8));

    let body = vec![
        Statement::WithStorage(
            gate_buf,
            Ty::Term(0),
            vec![
                call_fn(
                    read_status,
                    ID_FN_READ_ADDR_CHECKED,
                    vec![Operand::Copy(1), Operand::Copy(2), Operand::Copy(gate_buf)],
                ),
                Statement::Assign(
                    read_err,
                    Rvalue::Binary(
                        BinaryOp::Ne,
                        Ty::Int(IntTy::U8),
                        Operand::Copy(read_status),
                        Operand::Constant(Ty::Int(IntTy::U8), u64::from(STATUS_OK)),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(read_err),
                    vec![Statement::Return(Operand::Constant(
                        Ty::Int(IntTy::U8),
                        OUTCOME_STORAGE_ERR,
                    ))],
                    Vec::new(),
                ),
                call_fn(is_zero, ID_FN_ADDR_IS_ZERO, vec![Operand::Copy(gate_buf)]),
                Statement::Cond(
                    Operand::Copy(is_zero),
                    vec![Statement::Return(Operand::Constant(
                        Ty::Int(IntTy::U8),
                        OUTCOME_TRUE,
                    ))],
                    Vec::new(),
                ),
                call_fn(
                    outcome,
                    ID_FN_EVAL_GATE_PORT,
                    vec![Operand::Copy(0), Operand::Copy(gate_buf), Operand::Copy(3)],
                ),
                Statement::Return(Operand::Copy(outcome)),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Int(IntTy::U8), OUTCOME_STORAGE_ERR)),
    ];
    b.build(ID_FN_CAN_GATE, "h_can_gate", Ty::Int(IntTy::U8), body)
}

/// `fn h_can_receive_assets(vault: RawPointer, account: RawPointer) -> u8`
/// Mirrors `VaultV2.canReceiveAssets(account)`: returns `OUTCOME_TRUE` immediately
/// when `account == vault` BEFORE reading storage or invoking the gate port.
fn build_can_receive_assets_helper(ra_key_len: u64) -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, Ty::RawPointer], Vec::new());
    let is_self = b.local(Ty::Bool);
    let key_ptr = b.local(Ty::RawPointer);
    let outcome = b.local(Ty::Int(IntTy::U8));

    let body = vec![
        call_fn(
            is_self,
            ID_FN_ADDR_EQ,
            vec![Operand::Copy(0), Operand::Copy(1)],
        ),
        Statement::Cond(
            Operand::Copy(is_self),
            vec![Statement::Return(Operand::Constant(
                Ty::Int(IntTy::U8),
                OUTCOME_TRUE,
            ))],
            Vec::new(),
        ),
        Statement::Assign(key_ptr, Rvalue::StaticPointer(ID_STATIC_RA_KEY)),
        call_fn(
            outcome,
            ID_FN_CAN_GATE,
            vec![
                Operand::Constant(Ty::Int(IntTy::U8), KIND_RECEIVE_ASSETS),
                Operand::Copy(key_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), ra_key_len),
                Operand::Copy(1),
            ],
        ),
        Statement::Return(Operand::Copy(outcome)),
    ];
    b.build(
        ID_FN_CAN_RECEIVE_ASSETS_HELPER,
        "h_can_receive_assets",
        Ty::Int(IntTy::U8),
        body,
    )
}

/// `fn h_map_require_outcome(outcome: u8, denied_err: u8) -> u8`
/// Maps `h_can_*` outcome to exact wire status byte (`STATUS_OK`, `denied_err`,
/// `ERR_ADAPTER_FAILURE`, or `ERR_STORAGE_FAILURE`).
fn build_map_require_outcome_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::Int(IntTy::U8), Ty::Int(IntTy::U8)], Vec::new());
    let is_true = b.local(Ty::Bool);
    let is_false = b.local(Ty::Bool);
    let is_port_err = b.local(Ty::Bool);

    let body = vec![
        Statement::Assign(
            is_true,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U8),
                Operand::Copy(0),
                Operand::Constant(Ty::Int(IntTy::U8), OUTCOME_TRUE),
            ),
        ),
        Statement::Cond(
            Operand::Copy(is_true),
            vec![Statement::Return(Operand::Constant(
                Ty::Int(IntTy::U8),
                u64::from(STATUS_OK),
            ))],
            Vec::new(),
        ),
        Statement::Assign(
            is_false,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U8),
                Operand::Copy(0),
                Operand::Constant(Ty::Int(IntTy::U8), OUTCOME_FALSE),
            ),
        ),
        Statement::Cond(
            Operand::Copy(is_false),
            vec![Statement::Return(Operand::Copy(1))],
            Vec::new(),
        ),
        Statement::Assign(
            is_port_err,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U8),
                Operand::Copy(0),
                Operand::Constant(Ty::Int(IntTy::U8), OUTCOME_PORT_ERR),
            ),
        ),
        Statement::Cond(
            Operand::Copy(is_port_err),
            vec![Statement::Return(Operand::Constant(
                Ty::Int(IntTy::U8),
                u64::from(ERR_ADAPTER_FAILURE),
            ))],
            Vec::new(),
        ),
        Statement::Return(Operand::Constant(
            Ty::Int(IntTy::U8),
            u64::from(ERR_STORAGE_FAILURE),
        )),
    ];
    b.build(
        ID_FN_MAP_REQUIRE_OUTCOME,
        "h_map_require_outcome",
        Ty::Int(IntTy::U8),
        body,
    )
}

// ============================================================================
// Lowered MIR root entrypoints (17 roots)
// ============================================================================

/// `fn c_*_gate(input_ptr: u32, input_len: u32) -> u64`
/// Expects 0 input bytes. Returns `[STATUS_OK, addr[20]]` (21B) or `[ERR_STORAGE_FAILURE]` (1B).
fn build_gate_getter_entry(fn_id: u64, name: &str, key_static_id: u64, key_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_ADDR_BUF, Vec::new())],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let key_ptr = b.local(Ty::RawPointer);
    let out_buf = b.local(Ty::RawPointer);
    let payload_dst = b.local(Ty::RawPointer);
    let status = b.local(Ty::Int(IntTy::U8));
    let is_ok = b.local(Ty::Bool);
    let ret_len = b.local(Ty::Int(IntTy::U32));
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let len64 = b.local(Ty::Int(IntTy::U64));
    let shifted = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 0, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::WithStorage(
            out_buf,
            Ty::Term(0),
            vec![
                Statement::Assign(key_ptr, Rvalue::StaticPointer(key_static_id)),
                call_fn(
                    status,
                    ID_FN_READ_ADDR_CHECKED,
                    vec![
                        Operand::Copy(key_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), key_len),
                        Operand::Copy(out_buf),
                    ],
                ),
                Statement::Store(
                    place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                    Operand::Copy(status),
                ),
                Statement::Assign(
                    is_ok,
                    Rvalue::Binary(
                        BinaryOp::Eq,
                        Ty::Int(IntTy::U8),
                        Operand::Copy(status),
                        Operand::Constant(Ty::Int(IntTy::U8), u64::from(STATUS_OK)),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(is_ok),
                    vec![
                        Statement::Assign(
                            payload_dst,
                            Rvalue::AddressOf(place_u8_at(
                                input_ref,
                                Operand::Constant(Ty::Int(IntTy::U32), 1),
                            )),
                        ),
                        call_fn(
                            unit,
                            ID_FN_COPY_BYTES,
                            vec![
                                Operand::Copy(out_buf),
                                Operand::Copy(payload_dst),
                                Operand::Constant(Ty::Int(IntTy::U32), 20),
                            ],
                        ),
                        Statement::Assign(
                            ret_len,
                            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 21)),
                        ),
                    ],
                    vec![Statement::Assign(
                        ret_len,
                        Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 1)),
                    )],
                ),
            ],
        ),
    ]);
    body.extend(pack_descriptor_stmts(
        0, ret_len, ptr64, len64, shifted, desc,
    ));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

/// `fn c_set_*_gate(input_ptr: u32, input_len: u32) -> u64`
/// Expects 20-byte `gate_addr` (including `[0u8; 20]` to clear/disable). Returns `[STATUS_OK]` (1B).
fn build_gate_setter_entry(fn_id: u64, name: &str, key_static_id: u64, key_len: u64) -> Function {
    let mut b = FnBuilder::new(vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)], Vec::new());
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let key_ptr = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 20, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(key_ptr, Rvalue::StaticPointer(key_static_id)),
        call_fn(
            unit,
            ID_FN_WRITE_ADDR,
            vec![
                Operand::Copy(key_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), key_len),
                Operand::Copy(input_ref),
            ],
        ),
        Statement::Store(
            place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), u64::from(STATUS_OK)),
        ),
    ]);
    body.extend(pack_fixed_descriptor_stmts(0, 1, ptr64, desc));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

fn encode_can_outcome_stmts(
    input_ref: u32,
    outcome: u32,
    is_bool: u32,
    is_port_err: u32,
    ret_len: u32,
) -> Vec<Statement> {
    vec![
        Statement::Assign(
            is_bool,
            Rvalue::Binary(
                BinaryOp::Le,
                Ty::Int(IntTy::U8),
                Operand::Copy(outcome),
                Operand::Constant(Ty::Int(IntTy::U8), 1),
            ),
        ),
        Statement::Cond(
            Operand::Copy(is_bool),
            vec![
                Statement::Store(
                    place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                    Operand::Constant(Ty::Int(IntTy::U8), u64::from(STATUS_OK)),
                ),
                Statement::Store(
                    place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 1)),
                    Operand::Copy(outcome),
                ),
                Statement::Assign(
                    ret_len,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 2)),
                ),
            ],
            vec![
                Statement::Assign(
                    is_port_err,
                    Rvalue::Binary(
                        BinaryOp::Eq,
                        Ty::Int(IntTy::U8),
                        Operand::Copy(outcome),
                        Operand::Constant(Ty::Int(IntTy::U8), OUTCOME_PORT_ERR),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(is_port_err),
                    vec![Statement::Store(
                        place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                        Operand::Constant(Ty::Int(IntTy::U8), u64::from(ERR_ADAPTER_FAILURE)),
                    )],
                    vec![Statement::Store(
                        place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                        Operand::Constant(Ty::Int(IntTy::U8), u64::from(ERR_STORAGE_FAILURE)),
                    )],
                ),
                Statement::Assign(
                    ret_len,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 1)),
                ),
            ],
        ),
    ]
}

/// `fn c_can_{receive_shares, send_shares, send_assets}(input_ptr: u32, input_len: u32) -> u64`
/// Expects 20-byte `account`. Returns `[STATUS_OK, bool]` (2B) or `[ERR_*]` (1B).
fn build_can_single_entry(
    fn_id: u64,
    name: &str,
    kind: u64,
    key_static_id: u64,
    key_len: u64,
) -> Function {
    let mut b = FnBuilder::new(vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)], Vec::new());
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let key_ptr = b.local(Ty::RawPointer);
    let outcome = b.local(Ty::Int(IntTy::U8));
    let is_bool = b.local(Ty::Bool);
    let is_port_err = b.local(Ty::Bool);
    let ret_len = b.local(Ty::Int(IntTy::U32));
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let len64 = b.local(Ty::Int(IntTy::U64));
    let shifted = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 20, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(key_ptr, Rvalue::StaticPointer(key_static_id)),
        call_fn(
            outcome,
            ID_FN_CAN_GATE,
            vec![
                Operand::Constant(Ty::Int(IntTy::U8), kind),
                Operand::Copy(key_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), key_len),
                Operand::Copy(input_ref),
            ],
        ),
    ]);
    body.extend(encode_can_outcome_stmts(
        input_ref,
        outcome,
        is_bool,
        is_port_err,
        ret_len,
    ));
    body.extend(pack_descriptor_stmts(
        0, ret_len, ptr64, len64, shifted, desc,
    ));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

/// `fn c_can_receive_assets(input_ptr: u32, input_len: u32) -> u64`
/// Expects 40 bytes: `vault[20] || account[20]`.
fn build_can_receive_assets_entry() -> Function {
    let mut b = FnBuilder::new(vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)], Vec::new());
    let bad_len = b.local(Ty::Bool);
    let vault_ref = b.local(Ty::RawPointer);
    let acct_ref = b.local(Ty::RawPointer);
    let outcome = b.local(Ty::Int(IntTy::U8));
    let is_bool = b.local(Ty::Bool);
    let is_port_err = b.local(Ty::Bool);
    let ret_len = b.local(Ty::Int(IntTy::U32));
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let len64 = b.local(Ty::Int(IntTy::U64));
    let shifted = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 40, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(vault_ref, 0),
        Statement::Assign(
            acct_ref,
            Rvalue::AddressOf(place_u8_at(
                vault_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            )),
        ),
        call_fn(
            outcome,
            ID_FN_CAN_RECEIVE_ASSETS_HELPER,
            vec![Operand::Copy(vault_ref), Operand::Copy(acct_ref)],
        ),
    ]);
    body.extend(encode_can_outcome_stmts(
        vault_ref,
        outcome,
        is_bool,
        is_port_err,
        ret_len,
    ));
    body.extend(pack_descriptor_stmts(
        0, ret_len, ptr64, len64, shifted, desc,
    ));
    b.build(
        ID_FN_CAN_RECEIVE_ASSETS,
        "c_can_receive_assets",
        Ty::Int(IntTy::U64),
        body,
    )
}

/// `fn c_require_can_{receive_shares, send_shares, send_assets}(input_ptr: u32, input_len: u32) -> u64`
/// Expects 20-byte `account`. Returns `[STATUS_OK]` or exact `[ERR_*]` (1B).
fn build_require_single_entry(
    fn_id: u64,
    name: &str,
    kind: u64,
    key_static_id: u64,
    key_len: u64,
    denied_err: u8,
) -> Function {
    let mut b = FnBuilder::new(vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)], Vec::new());
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let key_ptr = b.local(Ty::RawPointer);
    let outcome = b.local(Ty::Int(IntTy::U8));
    let status = b.local(Ty::Int(IntTy::U8));
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 20, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(key_ptr, Rvalue::StaticPointer(key_static_id)),
        call_fn(
            outcome,
            ID_FN_CAN_GATE,
            vec![
                Operand::Constant(Ty::Int(IntTy::U8), kind),
                Operand::Copy(key_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), key_len),
                Operand::Copy(input_ref),
            ],
        ),
        call_fn(
            status,
            ID_FN_MAP_REQUIRE_OUTCOME,
            vec![
                Operand::Copy(outcome),
                Operand::Constant(Ty::Int(IntTy::U8), u64::from(denied_err)),
            ],
        ),
        Statement::Store(
            place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Copy(status),
        ),
    ]);
    body.extend(pack_fixed_descriptor_stmts(0, 1, ptr64, desc));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

/// `fn c_require_can_receive_assets(input_ptr: u32, input_len: u32) -> u64`
/// Expects 40 bytes: `vault[20] || account[20]`.
fn build_require_receive_assets_entry() -> Function {
    let mut b = FnBuilder::new(vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)], Vec::new());
    let bad_len = b.local(Ty::Bool);
    let vault_ref = b.local(Ty::RawPointer);
    let acct_ref = b.local(Ty::RawPointer);
    let outcome = b.local(Ty::Int(IntTy::U8));
    let status = b.local(Ty::Int(IntTy::U8));
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 40, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(vault_ref, 0),
        Statement::Assign(
            acct_ref,
            Rvalue::AddressOf(place_u8_at(
                vault_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            )),
        ),
        call_fn(
            outcome,
            ID_FN_CAN_RECEIVE_ASSETS_HELPER,
            vec![Operand::Copy(vault_ref), Operand::Copy(acct_ref)],
        ),
        call_fn(
            status,
            ID_FN_MAP_REQUIRE_OUTCOME,
            vec![
                Operand::Copy(outcome),
                Operand::Constant(Ty::Int(IntTy::U8), u64::from(ERR_CANNOT_RECEIVE_ASSETS)),
            ],
        ),
        Statement::Store(
            place_u8_at(vault_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Copy(status),
        ),
    ]);
    body.extend(pack_fixed_descriptor_stmts(0, 1, ptr64, desc));
    b.build(
        ID_FN_REQUIRE_CAN_RECEIVE_ASSETS,
        "c_require_can_receive_assets",
        Ty::Int(IntTy::U64),
        body,
    )
}

/// `fn c_exit_gate_check(input_ptr: u32, input_len: u32) -> u64`
/// Mirrors the exact gate prelude in `erc4626::exit_staged` (reused by `withdraw`,
/// `redeem`, and `force_deallocate` where `receiver == vault`):
/// 1. `require_can_send_shares(owner)`
/// 2. `require_can_receive_assets(vault, receiver)` (bypasses `receiveAssetsGate` iff `receiver == vault`)
///
/// Expects 60 bytes: `vault[20] || receiver[20] || owner[20]`.
fn build_exit_gate_check_entry(ss_key_len: u64) -> Function {
    let mut b = FnBuilder::new(vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)], Vec::new());
    let bad_len = b.local(Ty::Bool);
    let vault_ref = b.local(Ty::RawPointer);
    let recv_ref = b.local(Ty::RawPointer);
    let owner_ref = b.local(Ty::RawPointer);
    let ss_key_ptr = b.local(Ty::RawPointer);
    let ss_outcome = b.local(Ty::Int(IntTy::U8));
    let ss_status = b.local(Ty::Int(IntTy::U8));
    let ss_ok = b.local(Ty::Bool);
    let ra_outcome = b.local(Ty::Int(IntTy::U8));
    let final_status = b.local(Ty::Int(IntTy::U8));
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 60, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(vault_ref, 0),
        Statement::Assign(
            recv_ref,
            Rvalue::AddressOf(place_u8_at(
                vault_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            )),
        ),
        Statement::Assign(
            owner_ref,
            Rvalue::AddressOf(place_u8_at(
                vault_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 40),
            )),
        ),
        Statement::Assign(ss_key_ptr, Rvalue::StaticPointer(ID_STATIC_SS_KEY)),
        call_fn(
            ss_outcome,
            ID_FN_CAN_GATE,
            vec![
                Operand::Constant(Ty::Int(IntTy::U8), KIND_SEND_SHARES),
                Operand::Copy(ss_key_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), ss_key_len),
                Operand::Copy(owner_ref),
            ],
        ),
        call_fn(
            ss_status,
            ID_FN_MAP_REQUIRE_OUTCOME,
            vec![
                Operand::Copy(ss_outcome),
                Operand::Constant(Ty::Int(IntTy::U8), u64::from(ERR_CANNOT_SEND_SHARES)),
            ],
        ),
        Statement::Assign(
            ss_ok,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U8),
                Operand::Copy(ss_status),
                Operand::Constant(Ty::Int(IntTy::U8), u64::from(STATUS_OK)),
            ),
        ),
        Statement::Cond(
            Operand::Copy(ss_ok),
            vec![
                call_fn(
                    ra_outcome,
                    ID_FN_CAN_RECEIVE_ASSETS_HELPER,
                    vec![Operand::Copy(vault_ref), Operand::Copy(recv_ref)],
                ),
                call_fn(
                    final_status,
                    ID_FN_MAP_REQUIRE_OUTCOME,
                    vec![
                        Operand::Copy(ra_outcome),
                        Operand::Constant(Ty::Int(IntTy::U8), u64::from(ERR_CANNOT_RECEIVE_ASSETS)),
                    ],
                ),
            ],
            vec![Statement::Assign(
                final_status,
                Rvalue::Operand(Operand::Copy(ss_status)),
            )],
        ),
        Statement::Store(
            place_u8_at(vault_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Copy(final_status),
        ),
    ]);
    body.extend(pack_fixed_descriptor_stmts(0, 1, ptr64, desc));
    b.build(
        ID_FN_EXIT_GATE_CHECK,
        "c_exit_gate_check",
        Ty::Int(IntTy::U64),
        body,
    )
}

// ============================================================================
// Program lowering, container validation, and execution helpers
// ============================================================================

struct LoweredGatesSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    function_count: usize,
    export_count: usize,
    code_bytes: usize,
    static_count: usize,
    rs_key_len: usize,
    ss_key_len: usize,
    ra_key_len: usize,
    sa_key_len: usize,
}

fn contains_syscall(code: &[u8], syscall_id: u16) -> bool {
    let pattern = [
        (Opcode::Syscall.to_u16() & 0xFF) as u8,
        (Opcode::Syscall.to_u16() >> 8) as u8,
        (syscall_id & 0xFF) as u8,
        (syscall_id >> 8) as u8,
    ];
    code.windows(4).any(|w| w == pattern)
}

fn build_lowered_gates_slice() -> LoweredGatesSlice {
    let k_rs = scalar_key(gates::MODULE, "receive_shares_gate");
    let k_ss = scalar_key(gates::MODULE, "send_shares_gate");
    let k_ra = scalar_key(gates::MODULE, "receive_assets_gate");
    let k_sa = scalar_key(gates::MODULE, "send_assets_gate");

    let (ty_rs, st_rs) =
        bytes_static_decls(ID_TYPE_STATIC_RS_KEY, ID_STATIC_RS_KEY, "k_rs_gate", &k_rs);
    let (ty_ss, st_ss) =
        bytes_static_decls(ID_TYPE_STATIC_SS_KEY, ID_STATIC_SS_KEY, "k_ss_gate", &k_ss);
    let (ty_ra, st_ra) =
        bytes_static_decls(ID_TYPE_STATIC_RA_KEY, ID_STATIC_RA_KEY, "k_ra_gate", &k_ra);
    let (ty_sa, st_sa) =
        bytes_static_decls(ID_TYPE_STATIC_SA_KEY, ID_STATIC_SA_KEY, "k_sa_gate", &k_sa);
    let (ty_pfx, st_pfx) = bytes_static_decls(
        ID_TYPE_STATIC_PORT_PFX,
        ID_STATIC_PORT_PFX,
        "pfx_gate_port",
        GATE_PORT_PREFIX,
    );

    let declarations = vec![
        byte_buf_decl(ID_TYPE_ADDR_BUF, "AddrBuf", 20),
        byte_buf_decl(ID_TYPE_BYTE_BUF, "ByteBuf", 1),
        byte_buf_decl(ID_TYPE_PORT_KEY_BUF, "PortKeyBuf", GATE_PORT_KEY_LEN),
        ty_rs,
        st_rs,
        ty_ss,
        st_ss,
        ty_ra,
        st_ra,
        ty_sa,
        st_sa,
        ty_pfx,
        st_pfx,
    ];

    let rs_len = k_rs.len() as u64;
    let ss_len = k_ss.len() as u64;
    let ra_len = k_ra.len() as u64;
    let sa_len = k_sa.len() as u64;

    let program = MirProgram {
        functions: vec![
            // 17 roots
            build_gate_getter_entry(
                ID_FN_RECEIVE_SHARES_GATE,
                "c_receive_shares_gate",
                ID_STATIC_RS_KEY,
                rs_len,
            ),
            build_gate_getter_entry(
                ID_FN_SEND_SHARES_GATE,
                "c_send_shares_gate",
                ID_STATIC_SS_KEY,
                ss_len,
            ),
            build_gate_getter_entry(
                ID_FN_RECEIVE_ASSETS_GATE,
                "c_receive_assets_gate",
                ID_STATIC_RA_KEY,
                ra_len,
            ),
            build_gate_getter_entry(
                ID_FN_SEND_ASSETS_GATE,
                "c_send_assets_gate",
                ID_STATIC_SA_KEY,
                sa_len,
            ),
            build_gate_setter_entry(
                ID_FN_SET_RECEIVE_SHARES_GATE,
                "c_set_receive_shares_gate",
                ID_STATIC_RS_KEY,
                rs_len,
            ),
            build_gate_setter_entry(
                ID_FN_SET_SEND_SHARES_GATE,
                "c_set_send_shares_gate",
                ID_STATIC_SS_KEY,
                ss_len,
            ),
            build_gate_setter_entry(
                ID_FN_SET_RECEIVE_ASSETS_GATE,
                "c_set_receive_assets_gate",
                ID_STATIC_RA_KEY,
                ra_len,
            ),
            build_gate_setter_entry(
                ID_FN_SET_SEND_ASSETS_GATE,
                "c_set_send_assets_gate",
                ID_STATIC_SA_KEY,
                sa_len,
            ),
            build_can_single_entry(
                ID_FN_CAN_RECEIVE_SHARES,
                "c_can_receive_shares",
                KIND_RECEIVE_SHARES,
                ID_STATIC_RS_KEY,
                rs_len,
            ),
            build_can_single_entry(
                ID_FN_CAN_SEND_SHARES,
                "c_can_send_shares",
                KIND_SEND_SHARES,
                ID_STATIC_SS_KEY,
                ss_len,
            ),
            build_can_receive_assets_entry(),
            build_can_single_entry(
                ID_FN_CAN_SEND_ASSETS,
                "c_can_send_assets",
                KIND_SEND_ASSETS,
                ID_STATIC_SA_KEY,
                sa_len,
            ),
            build_require_single_entry(
                ID_FN_REQUIRE_CAN_RECEIVE_SHARES,
                "c_require_can_receive_shares",
                KIND_RECEIVE_SHARES,
                ID_STATIC_RS_KEY,
                rs_len,
                ERR_CANNOT_RECEIVE_SHARES,
            ),
            build_require_single_entry(
                ID_FN_REQUIRE_CAN_SEND_SHARES,
                "c_require_can_send_shares",
                KIND_SEND_SHARES,
                ID_STATIC_SS_KEY,
                ss_len,
                ERR_CANNOT_SEND_SHARES,
            ),
            build_require_receive_assets_entry(),
            build_require_single_entry(
                ID_FN_REQUIRE_CAN_SEND_ASSETS,
                "c_require_can_send_assets",
                KIND_SEND_ASSETS,
                ID_STATIC_SA_KEY,
                sa_len,
                ERR_CANNOT_SEND_ASSETS,
            ),
            build_exit_gate_check_entry(ss_len),
            // 9 helpers
            build_copy_bytes_helper(),
            build_addr_is_zero_helper(),
            build_addr_eq_helper(),
            build_read_addr_checked_helper(),
            build_write_addr_helper(),
            build_eval_gate_port_helper(),
            build_can_gate_helper(),
            build_can_receive_assets_helper(ra_len),
            build_map_require_outcome_helper(),
        ],
        declarations,
        roots: vec![
            ID_FN_RECEIVE_SHARES_GATE,
            ID_FN_SEND_SHARES_GATE,
            ID_FN_RECEIVE_ASSETS_GATE,
            ID_FN_SEND_ASSETS_GATE,
            ID_FN_SET_RECEIVE_SHARES_GATE,
            ID_FN_SET_SEND_SHARES_GATE,
            ID_FN_SET_RECEIVE_ASSETS_GATE,
            ID_FN_SET_SEND_ASSETS_GATE,
            ID_FN_CAN_RECEIVE_SHARES,
            ID_FN_CAN_SEND_SHARES,
            ID_FN_CAN_RECEIVE_ASSETS,
            ID_FN_CAN_SEND_ASSETS,
            ID_FN_REQUIRE_CAN_RECEIVE_SHARES,
            ID_FN_REQUIRE_CAN_SEND_SHARES,
            ID_FN_REQUIRE_CAN_RECEIVE_ASSETS,
            ID_FN_REQUIRE_CAN_SEND_ASSETS,
            ID_FN_EXIT_GATE_CHECK,
        ],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("Morpho gates MIR lowers");
    assert_eq!(lowered.image.functions.len(), 26);
    assert_eq!(
        lowered.entry_points,
        vec![
            FN_CAN_RECEIVE_ASSETS_IDX,
            FN_CAN_RECEIVE_SHARES_IDX,
            FN_CAN_SEND_ASSETS_IDX,
            FN_CAN_SEND_SHARES_IDX,
            FN_EXIT_GATE_CHECK_IDX,
            FN_RECEIVE_ASSETS_GATE_IDX,
            FN_RECEIVE_SHARES_GATE_IDX,
            FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
            FN_REQUIRE_CAN_RECEIVE_SHARES_IDX,
            FN_REQUIRE_CAN_SEND_ASSETS_IDX,
            FN_REQUIRE_CAN_SEND_SHARES_IDX,
            FN_SEND_ASSETS_GATE_IDX,
            FN_SEND_SHARES_GATE_IDX,
            FN_SET_RECEIVE_ASSETS_GATE_IDX,
            FN_SET_RECEIVE_SHARES_GATE_IDX,
            FN_SET_SEND_ASSETS_GATE_IDX,
            FN_SET_SEND_SHARES_GATE_IDX,
        ]
    );

    assert!(contains_syscall(
        &lowered.image.code,
        v1::STORAGE_READ as u16
    ));
    assert!(contains_syscall(
        &lowered.image.code,
        v1::STORAGE_WRITE as u16
    ));
    assert!(!contains_syscall(&lowered.image.code, v1::EMIT_LOG as u16));
    assert!(!contains_syscall(&lowered.image.code, v1::MULDIV256 as u16));
    assert!(!contains_syscall(&lowered.image.code, v1::KECCAK256 as u16));
    assert!(!contains_syscall(
        &lowered.image.code,
        v1::STORAGE_REMOVE as u16
    ));

    let expected_exports = [
        (SEL_RECEIVE_SHARES_GATE, FN_RECEIVE_SHARES_GATE_IDX, true),
        (SEL_SEND_SHARES_GATE, FN_SEND_SHARES_GATE_IDX, true),
        (SEL_RECEIVE_ASSETS_GATE, FN_RECEIVE_ASSETS_GATE_IDX, true),
        (SEL_SEND_ASSETS_GATE, FN_SEND_ASSETS_GATE_IDX, true),
        (
            SEL_SET_RECEIVE_SHARES_GATE,
            FN_SET_RECEIVE_SHARES_GATE_IDX,
            false,
        ),
        (SEL_SET_SEND_SHARES_GATE, FN_SET_SEND_SHARES_GATE_IDX, false),
        (
            SEL_SET_RECEIVE_ASSETS_GATE,
            FN_SET_RECEIVE_ASSETS_GATE_IDX,
            false,
        ),
        (SEL_SET_SEND_ASSETS_GATE, FN_SET_SEND_ASSETS_GATE_IDX, false),
        (SEL_CAN_RECEIVE_SHARES, FN_CAN_RECEIVE_SHARES_IDX, true),
        (SEL_CAN_SEND_SHARES, FN_CAN_SEND_SHARES_IDX, true),
        (SEL_CAN_RECEIVE_ASSETS, FN_CAN_RECEIVE_ASSETS_IDX, true),
        (SEL_CAN_SEND_ASSETS, FN_CAN_SEND_ASSETS_IDX, true),
        (
            SEL_REQUIRE_CAN_RECEIVE_SHARES,
            FN_REQUIRE_CAN_RECEIVE_SHARES_IDX,
            true,
        ),
        (
            SEL_REQUIRE_CAN_SEND_SHARES,
            FN_REQUIRE_CAN_SEND_SHARES_IDX,
            true,
        ),
        (
            SEL_REQUIRE_CAN_RECEIVE_ASSETS,
            FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
            true,
        ),
        (
            SEL_REQUIRE_CAN_SEND_ASSETS,
            FN_REQUIRE_CAN_SEND_ASSETS_IDX,
            true,
        ),
        (SEL_EXIT_GATE_CHECK, FN_EXIT_GATE_CHECK_IDX, true),
    ];

    lowered.image.exports = expected_exports
        .iter()
        .map(|&(selector_id, func_idx, is_view)| ExportEntry {
            selector_id,
            func_idx,
            flags: if is_view { EXPORT_FLAG_VIEW_V1 } else { 0 },
        })
        .collect();

    let bytecode = lowered.encode();
    let validated = vm_interp::validate_bytecode(&bytecode)
        .expect("lowered gates .rvm must pass vm_interp::validate_bytecode");
    assert_eq!(validated.exports().len(), 17);
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered gates .rvm must pass vm_interp::validate_bytecode_manifest_free");

    for (sel, expected_fn, is_view) in expected_exports {
        let resolved = resolve_export_selector(validated.exports(), sel, is_view)
            .expect("selector must resolve in EXPORTS");
        assert_eq!(resolved.func_idx, expected_fn);
        assert_eq!(
            resolve_export_selector(validated.exports(), sel, !is_view),
            Err(HostCode::BadSelector),
            "selector {sel:#x} must reject opposite view_mode"
        );
    }
    assert_eq!(
        resolve_export_selector(validated.exports(), 0x7FFF, true),
        Err(HostCode::BadSelector)
    );
    assert_eq!(
        resolve_export_selector(validated.exports(), 0x7FFF, false),
        Err(HostCode::BadSelector)
    );

    let program_id = canonical_bytecode_hash(&bytecode).expect("canonical bytecode hash");
    LoweredGatesSlice {
        bytecode,
        program_id,
        function_count: lowered.image.functions.len(),
        export_count: lowered.image.exports.len(),
        code_bytes: lowered.image.code.len(),
        static_count: lowered.image.statics.len(),
        rs_key_len: k_rs.len(),
        ss_key_len: k_ss.len(),
        ra_key_len: k_ra.len(),
        sa_key_len: k_sa.len(),
    }
}

fn decode_err_tag(tag: u8) -> VaultError {
    match tag {
        ERR_CANNOT_RECEIVE_SHARES => VaultError::CannotReceiveShares,
        ERR_CANNOT_SEND_SHARES => VaultError::CannotSendShares,
        ERR_CANNOT_RECEIVE_ASSETS => VaultError::CannotReceiveAssets,
        ERR_CANNOT_SEND_ASSETS => VaultError::CannotSendAssets,
        ERR_ADAPTER_FAILURE => VaultError::AdapterFailure,
        ERR_STORAGE_FAILURE => VaultError::StorageFailure,
        other => panic!("unexpected wire error tag {other}"),
    }
}

fn decode_addr_result(bytes: &[u8]) -> VaultResult<Address> {
    assert!(!bytes.is_empty(), "empty wire envelope");
    if bytes[0] == STATUS_OK {
        let addr: Address = bytes[1..].try_into().expect("20-byte address payload");
        Ok(addr)
    } else {
        assert_eq!(bytes.len(), 1);
        Err(decode_err_tag(bytes[0]))
    }
}

fn decode_bool_result(bytes: &[u8]) -> VaultResult<bool> {
    assert!(!bytes.is_empty(), "empty wire envelope");
    if bytes[0] == STATUS_OK {
        assert_eq!(bytes.len(), 2);
        assert!(bytes[1] <= 1);
        Ok(bytes[1] == 1)
    } else {
        assert_eq!(bytes.len(), 1);
        Err(decode_err_tag(bytes[0]))
    }
}

fn decode_unit_result(bytes: &[u8]) -> VaultResult<()> {
    assert_eq!(bytes.len(), 1, "unit wire envelope must be 1 byte");
    if bytes[0] == STATUS_OK {
        Ok(())
    } else {
        Err(decode_err_tag(bytes[0]))
    }
}

fn encode_two_addrs(a: Address, b: Address) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..20].copy_from_slice(&a);
    out[20..].copy_from_slice(&b);
    out
}

fn encode_three_addrs(a: Address, b: Address, c: Address) -> [u8; 60] {
    let mut out = [0u8; 60];
    out[..20].copy_from_slice(&a);
    out[20..40].copy_from_slice(&b);
    out[40..].copy_from_slice(&c);
    out
}

fn run_vm_raw_entry<P: GatePredicatePort + ?Sized>(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend<'_, P>>,
    entry_fn: u32,
    raw_input: &[u8],
    budget: Gas,
) -> Result<(Vec<u8>, Gas), (ErrorCode, Gas)> {
    let mut interp = Interpreter::new_with_entry(
        bytecode,
        DEFAULT_MEMORY_SIZE_BYTES_V1,
        budget,
        entry_fn,
        raw_input,
    )
    .map_err(|err| (err.code(), 0))?;

    match interp.run(host, u64::MAX) {
        Ok(ExitReason::Return(descriptor)) => {
            let out_bytes = copy_return_bytes_from_guest(descriptor, &interp.memory)
                .map_err(|_| (ErrorCode::OutOfBounds, interp.gas.consumed()))?;
            Ok((out_bytes, interp.gas.consumed()))
        }
        Err(RunError::Trap(vm_err)) => Err((vm_err.code(), interp.gas.consumed())),
        Err(RunError::StepLimit) => Err((ErrorCode::OutOfGas, interp.gas.consumed())),
    }
}

fn exec_mutating_on_host<P: GatePredicatePort + ?Sized>(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend<'_, P>>,
    entry_fn: u32,
    raw_input: &[u8],
    budget: Gas,
) -> Result<(Vec<u8>, Gas), (ErrorCode, Gas)> {
    match run_vm_raw_entry(bytecode, host, entry_fn, raw_input, budget) {
        Ok((ret_bytes, gas_used)) => {
            let mut cs = host.take_change_set(&ret_bytes);
            if let Err(code) = host.commit_storage_changes(&mut cs) {
                host.finish_vm_failure(code);
                return Err((code, gas_used));
            }
            host.finish_change_set(&cs);
            Ok((ret_bytes, gas_used))
        }
        Err((code, gas_used)) => {
            host.finish_vm_failure(code);
            Err((code, gas_used))
        }
    }
}

fn tx_set_gate<P: GatePredicatePort + ?Sized>(
    slice: &LoweredGatesSlice,
    kv: &Rc<RefCell<KvState>>,
    port: &P,
    entry_fn: u32,
    raw_input: &[u8],
) -> Result<Gas, (ErrorCode, Gas)> {
    let mut host = NearHost::new(
        TestNearBackend::new(kv.clone(), port),
        slice.program_id,
        false,
    );
    let (ret, gas) = exec_mutating_on_host(
        &slice.bytecode,
        &mut host,
        entry_fn,
        raw_input,
        VM_GAS_BUDGET,
    )?;
    assert_eq!(decode_unit_result(&ret), Ok(()));
    Ok(gas)
}

fn tx_get_gate<P: GatePredicatePort + ?Sized>(
    slice: &LoweredGatesSlice,
    kv: &Rc<RefCell<KvState>>,
    port: &P,
    entry_fn: u32,
) -> (VaultResult<Address>, Gas) {
    let mut host = NearHost::new(
        TestNearBackend::new(kv.clone(), port),
        slice.program_id,
        true,
    );
    let (bytes, gas) = run_vm_raw_entry(&slice.bytecode, &mut host, entry_fn, &[], VM_GAS_BUDGET)
        .expect("getter view");
    (decode_addr_result(&bytes), gas)
}

fn tx_can<P: GatePredicatePort + ?Sized>(
    slice: &LoweredGatesSlice,
    kv: &Rc<RefCell<KvState>>,
    port: &P,
    entry_fn: u32,
    raw_input: &[u8],
) -> (VaultResult<bool>, Gas) {
    let mut host = NearHost::new(
        TestNearBackend::new(kv.clone(), port),
        slice.program_id,
        true,
    );
    let (bytes, gas) = run_vm_raw_entry(
        &slice.bytecode,
        &mut host,
        entry_fn,
        raw_input,
        VM_GAS_BUDGET,
    )
    .expect("can_* view");
    (decode_bool_result(&bytes), gas)
}

fn tx_require<P: GatePredicatePort + ?Sized>(
    slice: &LoweredGatesSlice,
    kv: &Rc<RefCell<KvState>>,
    port: &P,
    entry_fn: u32,
    raw_input: &[u8],
) -> (VaultResult<()>, Gas) {
    let mut host = NearHost::new(
        TestNearBackend::new(kv.clone(), port),
        slice.program_id,
        true,
    );
    let (bytes, gas) = run_vm_raw_entry(
        &slice.bytecode,
        &mut host,
        entry_fn,
        raw_input,
        VM_GAS_BUDGET,
    )
    .expect("require_* view");
    (decode_unit_result(&bytes), gas)
}

fn oracle_exit_gate_check<S: VaultStorage + ?Sized, P: GatePredicatePort + ?Sized>(
    storage: &S,
    port: &P,
    vault: Address,
    receiver: Address,
    owner: Address,
) -> VaultResult<()> {
    gates::require_can_send_shares(storage, port, owner)?;
    gates::require_can_receive_assets(storage, port, vault, receiver)
}

fn expected_storage_read_delta(key_lens: &[usize]) -> Gas {
    let schedule = GasSchedule::v1();
    let limits = ResourceLimits::default_limits();
    let out_words = words32(32 + limits.max_storage_value_bytes);
    let cold = schedule.storage_read(false);
    let warm = schedule.storage_read(true);
    key_lens
        .iter()
        .map(|&len| {
            let key_words = words32(len as u64);
            let cold_cost =
                cold.base + cold.per_32b_input * key_words + cold.per_32b_output * out_words;
            let warm_cost =
                warm.base + warm.per_32b_input * key_words + warm.per_32b_output * out_words;
            cold_cost - warm_cost
        })
        .sum()
}

fn assert_storage_parity(view: &NamespacedKvView, oracle: &MemoryStorage) {
    assert_eq!(
        view.snapshot_morpho_entries(),
        memory_storage_map(oracle),
        "lowered VM storage must match native gates oracle byte-for-byte"
    );
}

// ============================================================================
// Tests (5 focused tests covering validation, doors, bypass, corruption, gas)
// ============================================================================

#[test]
fn lowered_gates_container_validation_selectors_direct_exec_and_zero_gate_defaults() {
    let slice = build_lowered_gates_slice();
    eprintln!(
        "gates .rvm metrics: total_bytes={} code_bytes={} functions={} exports={} statics={} \
         key_lens(rs={},ss={},ra={},sa={},port={})",
        slice.bytecode.len(),
        slice.code_bytes,
        slice.function_count,
        slice.export_count,
        slice.static_count,
        slice.rs_key_len,
        slice.ss_key_len,
        slice.ra_key_len,
        slice.sa_key_len,
        GATE_PORT_KEY_LEN,
    );
    assert_eq!(slice.bytecode.len(), PINNED_RVM_BYTES);
    assert_eq!(slice.code_bytes, PINNED_CODE_BYTES);
    assert_eq!(slice.function_count, 26);
    assert_eq!(slice.export_count, 17);
    assert_eq!(slice.static_count, 5);

    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let oracle = MemoryStorage::new();
    let fail_port = ConfigurableGatePort::new(Err(VaultError::AdapterFailure));

    // Direct `.rvm` execution through `Interpreter::new_with_entry` + `NearHost` + `GasMeter`.
    {
        let mut host = NearHost::new(
            TestNearBackend::new(kv.clone(), &fail_port),
            slice.program_id,
            true,
        );
        let mut interp = Interpreter::new_with_entry(
            &slice.bytecode,
            DEFAULT_MEMORY_SIZE_BYTES_V1,
            VM_GAS_BUDGET,
            FN_RECEIVE_SHARES_GATE_IDX,
            &[],
        )
        .expect("direct interpreter init");
        let ExitReason::Return(desc) = interp.run(&mut host, u64::MAX).expect("direct getter run");
        let out = copy_return_bytes_from_guest(desc, &interp.memory).expect("return bytes");
        assert_eq!(decode_addr_result(&out), Ok(ZERO_ADDRESS));
        assert_eq!(
            interp.gas.consumed() + interp.gas.remaining(),
            VM_GAS_BUDGET
        );
        assert!(interp.gas.consumed() > 0);
    }

    // View-mode `NearHost` rejects all four mutating setters with `ReadOnlyMode` (503).
    for setter_fn in [
        FN_SET_RECEIVE_SHARES_GATE_IDX,
        FN_SET_SEND_SHARES_GATE_IDX,
        FN_SET_RECEIVE_ASSETS_GATE_IDX,
        FN_SET_SEND_ASSETS_GATE_IDX,
    ] {
        let mut view_host = NearHost::new(
            TestNearBackend::new(kv.clone(), &fail_port),
            slice.program_id,
            true,
        );
        let err = run_vm_raw_entry(
            &slice.bytecode,
            &mut view_host,
            setter_fn,
            &GATE_RS,
            VM_GAS_BUDGET,
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorCode::ReadOnlyMode);
    }
    assert_storage_parity(&view, &oracle);

    // Unset/zero gates default to ZERO_ADDRESS and allow all four doors without invoking port.
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_RECEIVE_SHARES_GATE_IDX).0,
        gates::receive_shares_gate(&oracle)
    );
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_SEND_SHARES_GATE_IDX).0,
        gates::send_shares_gate(&oracle)
    );
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_RECEIVE_ASSETS_GATE_IDX).0,
        gates::receive_assets_gate(&oracle)
    );
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_SEND_ASSETS_GATE_IDX).0,
        gates::send_assets_gate(&oracle)
    );

    for account in [ZERO_ADDRESS, ALICE, VAULT, MAX_ADDRESS] {
        assert_eq!(
            tx_can(&slice, &kv, &fail_port, FN_CAN_RECEIVE_SHARES_IDX, &account).0,
            gates::can_receive_shares(&oracle, &fail_port, account)
        );
        assert_eq!(
            tx_can(&slice, &kv, &fail_port, FN_CAN_SEND_SHARES_IDX, &account).0,
            gates::can_send_shares(&oracle, &fail_port, account)
        );
        assert_eq!(
            tx_can(
                &slice,
                &kv,
                &fail_port,
                FN_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, account)
            )
            .0,
            gates::can_receive_assets(&oracle, &fail_port, VAULT, account)
        );
        assert_eq!(
            tx_can(&slice, &kv, &fail_port, FN_CAN_SEND_ASSETS_IDX, &account).0,
            gates::can_send_assets(&oracle, &fail_port, account)
        );

        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &fail_port,
                FN_REQUIRE_CAN_RECEIVE_SHARES_IDX,
                &account
            )
            .0,
            gates::require_can_receive_shares(&oracle, &fail_port, account)
        );
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &fail_port,
                FN_REQUIRE_CAN_SEND_SHARES_IDX,
                &account
            )
            .0,
            gates::require_can_send_shares(&oracle, &fail_port, account)
        );
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &fail_port,
                FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, account)
            )
            .0,
            gates::require_can_receive_assets(&oracle, &fail_port, VAULT, account)
        );
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &fail_port,
                FN_REQUIRE_CAN_SEND_ASSETS_IDX,
                &account
            )
            .0,
            gates::require_can_send_assets(&oracle, &fail_port, account)
        );
    }

    assert!(fail_port.take_calls().is_empty());
    assert_eq!(kv.borrow().gate_port_reads, 0);
    assert!(oracle.is_empty());
    assert_storage_parity(&view, &oracle);
}

#[test]
fn gate_config_setters_isolation_zero_max_addresses_and_rollback_bounds() {
    let slice = build_lowered_gates_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();
    let fail_port = ConfigurableGatePort::new(Err(VaultError::AdapterFailure));

    // Set all four gates including MAX_ADDRESS (`[0xFF; 20]`).
    gates::set_receive_shares_gate(&mut oracle, GATE_RS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_RECEIVE_SHARES_GATE_IDX,
        &GATE_RS,
    )
    .unwrap();
    gates::set_send_shares_gate(&mut oracle, GATE_SS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_SEND_SHARES_GATE_IDX,
        &GATE_SS,
    )
    .unwrap();
    gates::set_receive_assets_gate(&mut oracle, GATE_RA).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_RECEIVE_ASSETS_GATE_IDX,
        &GATE_RA,
    )
    .unwrap();
    gates::set_send_assets_gate(&mut oracle, MAX_ADDRESS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_SEND_ASSETS_GATE_IDX,
        &MAX_ADDRESS,
    )
    .unwrap();

    assert_storage_parity(&view, &oracle);
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_RECEIVE_SHARES_GATE_IDX).0,
        Ok(GATE_RS)
    );
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_SEND_SHARES_GATE_IDX).0,
        Ok(GATE_SS)
    );
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_RECEIVE_ASSETS_GATE_IDX).0,
        Ok(GATE_RA)
    );
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_SEND_ASSETS_GATE_IDX).0,
        Ok(MAX_ADDRESS)
    );

    // Overwrite one gate and verify isolation across the other three.
    gates::set_receive_shares_gate(&mut oracle, GATE_ALT).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_RECEIVE_SHARES_GATE_IDX,
        &GATE_ALT,
    )
    .unwrap();
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_RECEIVE_SHARES_GATE_IDX).0,
        Ok(GATE_ALT)
    );
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_SEND_SHARES_GATE_IDX).0,
        Ok(GATE_SS)
    );
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_RECEIVE_ASSETS_GATE_IDX).0,
        Ok(GATE_RA)
    );
    assert_eq!(
        tx_get_gate(&slice, &kv, &fail_port, FN_SEND_ASSETS_GATE_IDX).0,
        Ok(MAX_ADDRESS)
    );
    assert_storage_parity(&view, &oracle);

    // Clear each gate back to ZERO_ADDRESS and confirm port is skipped again.
    gates::set_receive_shares_gate(&mut oracle, ZERO_ADDRESS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_RECEIVE_SHARES_GATE_IDX,
        &ZERO_ADDRESS,
    )
    .unwrap();
    assert_eq!(
        tx_can(&slice, &kv, &fail_port, FN_CAN_RECEIVE_SHARES_IDX, &ALICE).0,
        Ok(true)
    );

    gates::set_send_shares_gate(&mut oracle, ZERO_ADDRESS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_SEND_SHARES_GATE_IDX,
        &ZERO_ADDRESS,
    )
    .unwrap();
    assert_eq!(
        tx_can(&slice, &kv, &fail_port, FN_CAN_SEND_SHARES_IDX, &ALICE).0,
        Ok(true)
    );

    gates::set_receive_assets_gate(&mut oracle, ZERO_ADDRESS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_RECEIVE_ASSETS_GATE_IDX,
        &ZERO_ADDRESS,
    )
    .unwrap();
    assert_eq!(
        tx_can(
            &slice,
            &kv,
            &fail_port,
            FN_CAN_RECEIVE_ASSETS_IDX,
            &encode_two_addrs(VAULT, ALICE)
        )
        .0,
        Ok(true)
    );

    gates::set_send_assets_gate(&mut oracle, ZERO_ADDRESS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_SEND_ASSETS_GATE_IDX,
        &ZERO_ADDRESS,
    )
    .unwrap();
    assert_eq!(
        tx_can(&slice, &kv, &fail_port, FN_CAN_SEND_ASSETS_IDX, &ALICE).0,
        Ok(true)
    );
    assert!(fail_port.take_calls().is_empty());
    assert_storage_parity(&view, &oracle);

    // Malformed ABI input lengths trap with `UserAbort` without mutating storage.
    assert_eq!(
        tx_set_gate(
            &slice,
            &kv,
            &fail_port,
            FN_SET_RECEIVE_SHARES_GATE_IDX,
            &[0u8; 19]
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        tx_set_gate(
            &slice,
            &kv,
            &fail_port,
            FN_SET_SEND_ASSETS_GATE_IDX,
            &[0u8; 21]
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    for (entry_fn, bad_input) in [
        (FN_RECEIVE_SHARES_GATE_IDX, &[0u8; 1][..]),
        (FN_CAN_RECEIVE_SHARES_IDX, &[0u8; 19][..]),
        (FN_CAN_RECEIVE_ASSETS_IDX, &[0u8; 20][..]),
        (FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX, &[0u8; 41][..]),
        (FN_EXIT_GATE_CHECK_IDX, &[0u8; 40][..]),
    ] {
        let mut host = NearHost::new(
            TestNearBackend::new(kv.clone(), &fail_port),
            slice.program_id,
            true,
        );
        let err = run_vm_raw_entry(
            &slice.bytecode,
            &mut host,
            entry_fn,
            bad_input,
            VM_GAS_BUDGET,
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorCode::UserAbort);
    }

    // Out-of-gas and host storage-write failures roll back cleanly without mutating storage.
    let mut oog_host = NearHost::new(
        TestNearBackend::new(kv.clone(), &fail_port),
        slice.program_id,
        false,
    );
    let oog = exec_mutating_on_host(
        &slice.bytecode,
        &mut oog_host,
        FN_SET_RECEIVE_SHARES_GATE_IDX,
        &GATE_RS,
        1_000,
    )
    .unwrap_err();
    assert_eq!(oog.0, ErrorCode::OutOfGas);

    kv.borrow_mut().fail_storage_writes = true;
    let fault = tx_set_gate(
        &slice,
        &kv,
        &fail_port,
        FN_SET_RECEIVE_SHARES_GATE_IDX,
        &GATE_RS,
    )
    .unwrap_err();
    assert_eq!(fault.0, ErrorCode::StorageFault);
    kv.borrow_mut().fail_storage_writes = false;

    assert_storage_parity(&view, &oracle);
}

#[test]
fn all_four_doors_predicate_decisions_exact_vault_error_mapping_and_port_parity() {
    let slice = build_lowered_gates_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    // Configure all four doors (including MAX_ADDRESS for send_assets_gate).
    let allow_all = AllowAllPredicate;
    gates::set_receive_shares_gate(&mut oracle, GATE_RS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &allow_all,
        FN_SET_RECEIVE_SHARES_GATE_IDX,
        &GATE_RS,
    )
    .unwrap();
    gates::set_send_shares_gate(&mut oracle, GATE_SS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &allow_all,
        FN_SET_SEND_SHARES_GATE_IDX,
        &GATE_SS,
    )
    .unwrap();
    gates::set_receive_assets_gate(&mut oracle, GATE_RA).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &allow_all,
        FN_SET_RECEIVE_ASSETS_GATE_IDX,
        &GATE_RA,
    )
    .unwrap();
    gates::set_send_assets_gate(&mut oracle, MAX_ADDRESS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &allow_all,
        FN_SET_SEND_ASSETS_GATE_IDX,
        &MAX_ADDRESS,
    )
    .unwrap();
    assert_storage_parity(&view, &oracle);

    // 1. Uniform allow, deny, and port-error sweeps across accounts (including ZERO & MAX).
    for (response, expected_req_errs) in [
        (Ok(true), [Ok(()), Ok(()), Ok(()), Ok(())]),
        (
            Ok(false),
            [
                Err(VaultError::CannotReceiveShares),
                Err(VaultError::CannotSendShares),
                Err(VaultError::CannotReceiveAssets),
                Err(VaultError::CannotSendAssets),
            ],
        ),
        (
            Err(VaultError::AdapterFailure),
            [
                Err(VaultError::AdapterFailure),
                Err(VaultError::AdapterFailure),
                Err(VaultError::AdapterFailure),
                Err(VaultError::AdapterFailure),
            ],
        ),
    ] {
        for account in [ALICE, ZERO_ADDRESS, MAX_ADDRESS] {
            let vm_port = ConfigurableGatePort::new(response);
            let oracle_port = ConfigurableGatePort::new(response);

            assert_eq!(
                tx_can(&slice, &kv, &vm_port, FN_CAN_RECEIVE_SHARES_IDX, &account).0,
                gates::can_receive_shares(&oracle, &oracle_port, account)
            );
            assert_eq!(
                tx_can(&slice, &kv, &vm_port, FN_CAN_SEND_SHARES_IDX, &account).0,
                gates::can_send_shares(&oracle, &oracle_port, account)
            );
            assert_eq!(
                tx_can(
                    &slice,
                    &kv,
                    &vm_port,
                    FN_CAN_RECEIVE_ASSETS_IDX,
                    &encode_two_addrs(VAULT, account)
                )
                .0,
                gates::can_receive_assets(&oracle, &oracle_port, VAULT, account)
            );
            assert_eq!(
                tx_can(&slice, &kv, &vm_port, FN_CAN_SEND_ASSETS_IDX, &account).0,
                gates::can_send_assets(&oracle, &oracle_port, account)
            );

            // Verify exact 1-to-1 recorded port invocations.
            assert_eq!(vm_port.take_calls(), oracle_port.take_calls());

            // Verify `require_can_*` returns exact per-door VaultError variants.
            let r_rs = tx_require(
                &slice,
                &kv,
                &vm_port,
                FN_REQUIRE_CAN_RECEIVE_SHARES_IDX,
                &account,
            )
            .0;
            assert_eq!(r_rs, expected_req_errs[0]);
            assert_eq!(
                r_rs,
                gates::require_can_receive_shares(&oracle, &oracle_port, account)
            );

            let r_ss = tx_require(
                &slice,
                &kv,
                &vm_port,
                FN_REQUIRE_CAN_SEND_SHARES_IDX,
                &account,
            )
            .0;
            assert_eq!(r_ss, expected_req_errs[1]);
            assert_eq!(
                r_ss,
                gates::require_can_send_shares(&oracle, &oracle_port, account)
            );

            let r_ra = tx_require(
                &slice,
                &kv,
                &vm_port,
                FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, account),
            )
            .0;
            assert_eq!(r_ra, expected_req_errs[2]);
            assert_eq!(
                r_ra,
                gates::require_can_receive_assets(&oracle, &oracle_port, VAULT, account)
            );

            let r_sa = tx_require(
                &slice,
                &kv,
                &vm_port,
                FN_REQUIRE_CAN_SEND_ASSETS_IDX,
                &account,
            )
            .0;
            assert_eq!(r_sa, expected_req_errs[3]);
            assert_eq!(
                r_sa,
                gates::require_can_send_assets(&oracle, &oracle_port, account)
            );

            assert_eq!(vm_port.take_calls(), oracle_port.take_calls());
        }
    }

    // 2. Asymmetric per-door / per-account rules + `AllowAllPredicate` check.
    let mut vm_policy = ConfigurableGatePort::new(Ok(false));
    vm_policy.set_rule(GateKind::ReceiveShares, GATE_RS, ALICE, Ok(true));
    vm_policy.set_rule(GateKind::SendShares, GATE_SS, BOB, Ok(true));
    vm_policy.set_rule(
        GateKind::ReceiveAssets,
        GATE_RA,
        ALICE,
        Err(VaultError::AdapterFailure),
    );
    vm_policy.set_rule(GateKind::SendAssets, MAX_ADDRESS, MAX_ADDRESS, Ok(true));

    let mut oracle_policy = ConfigurableGatePort::new(Ok(false));
    oracle_policy.overrides = vm_policy.overrides.clone();

    for account in [ALICE, BOB, ATTACKER, MAX_ADDRESS] {
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &vm_policy,
                FN_REQUIRE_CAN_RECEIVE_SHARES_IDX,
                &account
            )
            .0,
            gates::require_can_receive_shares(&oracle, &oracle_policy, account)
        );
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &vm_policy,
                FN_REQUIRE_CAN_SEND_SHARES_IDX,
                &account
            )
            .0,
            gates::require_can_send_shares(&oracle, &oracle_policy, account)
        );
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &vm_policy,
                FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, account)
            )
            .0,
            gates::require_can_receive_assets(&oracle, &oracle_policy, VAULT, account)
        );
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &vm_policy,
                FN_REQUIRE_CAN_SEND_ASSETS_IDX,
                &account
            )
            .0,
            gates::require_can_send_assets(&oracle, &oracle_policy, account)
        );
    }
    assert_eq!(vm_policy.take_calls(), oracle_policy.take_calls());

    // `AllowAllPredicate` permits all four non-zero doors.
    assert_eq!(
        tx_require(
            &slice,
            &kv,
            &allow_all,
            FN_REQUIRE_CAN_RECEIVE_SHARES_IDX,
            &ALICE
        )
        .0,
        Ok(())
    );
    assert_eq!(
        tx_require(
            &slice,
            &kv,
            &allow_all,
            FN_REQUIRE_CAN_SEND_SHARES_IDX,
            &ALICE
        )
        .0,
        Ok(())
    );
    assert_eq!(
        tx_require(
            &slice,
            &kv,
            &allow_all,
            FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
            &encode_two_addrs(VAULT, ALICE)
        )
        .0,
        Ok(())
    );
    assert_eq!(
        tx_require(
            &slice,
            &kv,
            &allow_all,
            FN_REQUIRE_CAN_SEND_ASSETS_IDX,
            &ALICE
        )
        .0,
        Ok(())
    );
}

#[test]
fn force_deallocate_vault_self_bypass_hostile_non_vault_and_corrupt_storage() {
    let slice = build_lowered_gates_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    let allow_all = AllowAllPredicate;
    gates::set_receive_shares_gate(&mut oracle, GATE_RS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &allow_all,
        FN_SET_RECEIVE_SHARES_GATE_IDX,
        &GATE_RS,
    )
    .unwrap();
    gates::set_send_shares_gate(&mut oracle, GATE_SS).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &allow_all,
        FN_SET_SEND_SHARES_GATE_IDX,
        &GATE_SS,
    )
    .unwrap();
    gates::set_receive_assets_gate(&mut oracle, GATE_RA).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &allow_all,
        FN_SET_RECEIVE_ASSETS_GATE_IDX,
        &GATE_RA,
    )
    .unwrap();
    gates::set_send_assets_gate(&mut oracle, GATE_SA).unwrap();
    tx_set_gate(
        &slice,
        &kv,
        &allow_all,
        FN_SET_SEND_ASSETS_GATE_IDX,
        &GATE_SA,
    )
    .unwrap();

    // 1. Vault-as-receiver self bypass for `canReceiveAssets` / `require_can_receive_assets`:
    //    succeeds with ZERO storage reads and ZERO port calls even when port denies or errors.
    for port in [
        ConfigurableGatePort::new(Ok(false)),
        ConfigurableGatePort::new(Err(VaultError::AdapterFailure)),
    ] {
        for vault_addr in [VAULT, ZERO_ADDRESS, MAX_ADDRESS] {
            let reads_before = kv.borrow().morpho_storage_reads;
            let port_reads_before = kv.borrow().gate_port_reads;

            let vm_can = tx_can(
                &slice,
                &kv,
                &port,
                FN_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(vault_addr, vault_addr),
            )
            .0;
            let vm_req = tx_require(
                &slice,
                &kv,
                &port,
                FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(vault_addr, vault_addr),
            )
            .0;

            assert_eq!(vm_can, Ok(true));
            assert_eq!(vm_req, Ok(()));
            assert_eq!(
                vm_can,
                gates::can_receive_assets(&oracle, &port, vault_addr, vault_addr)
            );
            assert_eq!(
                vm_req,
                gates::require_can_receive_assets(&oracle, &port, vault_addr, vault_addr)
            );
            assert_eq!(kv.borrow().morpho_storage_reads, reads_before);
            assert_eq!(kv.borrow().gate_port_reads, port_reads_before);
            assert!(port.take_calls().is_empty());
        }
    }

    // 2. Hostile non-vault receiver (including 1-bit-flipped vault address!) remains gated.
    let mut vault_flipped = VAULT;
    vault_flipped[19] ^= 0x01;
    let deny_port = ConfigurableGatePort::new(Ok(false));
    for hostile_recv in [ATTACKER, vault_flipped, ZERO_ADDRESS, MAX_ADDRESS] {
        assert_eq!(
            tx_can(
                &slice,
                &kv,
                &deny_port,
                FN_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, hostile_recv)
            )
            .0,
            Ok(false)
        );
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &deny_port,
                FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, hostile_recv)
            )
            .0,
            Err(VaultError::CannotReceiveAssets)
        );
        assert_eq!(
            deny_port.take_calls(),
            vec![
                RecordedGateCall {
                    kind: GateKind::ReceiveAssets,
                    gate: GATE_RA,
                    account: hostile_recv,
                },
                RecordedGateCall {
                    kind: GateKind::ReceiveAssets,
                    gate: GATE_RA,
                    account: hostile_recv,
                },
            ]
        );
    }

    // 3. The other three doors do NOT exempt `VAULT` itself (matching `VaultV2.sol`).
    assert_eq!(
        tx_require(
            &slice,
            &kv,
            &deny_port,
            FN_REQUIRE_CAN_RECEIVE_SHARES_IDX,
            &VAULT
        )
        .0,
        Err(VaultError::CannotReceiveShares)
    );
    assert_eq!(
        tx_require(
            &slice,
            &kv,
            &deny_port,
            FN_REQUIRE_CAN_SEND_SHARES_IDX,
            &VAULT
        )
        .0,
        Err(VaultError::CannotSendShares)
    );
    assert_eq!(
        tx_require(
            &slice,
            &kv,
            &deny_port,
            FN_REQUIRE_CAN_SEND_ASSETS_IDX,
            &VAULT
        )
        .0,
        Err(VaultError::CannotSendAssets)
    );
    assert_eq!(deny_port.take_calls().len(), 3);

    // 4. `forceDeallocate` exit gate pair (`c_exit_gate_check` mirroring `erc4626::exit_staged`):
    //    `sendSharesGate(on_behalf)` stays enforced while `receiveAssetsGate` is bypassed
    //    iff `receiver == vault`.
    let mut fd_vm_port = ConfigurableGatePort::new(Ok(false));
    fd_vm_port.set_rule(GateKind::SendShares, GATE_SS, ALICE, Ok(true));
    // ReceiveAssets denies everyone (including ALICE and ATTACKER) — only `receiver == VAULT` bypasses.
    let mut fd_oracle_port = ConfigurableGatePort::new(Ok(false));
    fd_oracle_port.overrides = fd_vm_port.overrides.clone();

    // Valid forceDeallocate (`receiver == VAULT`, `on_behalf == ALICE` allowed by sendSharesGate).
    assert_eq!(
        tx_require(
            &slice,
            &kv,
            &fd_vm_port,
            FN_EXIT_GATE_CHECK_IDX,
            &encode_three_addrs(VAULT, VAULT, ALICE)
        )
        .0,
        Ok(())
    );
    assert_eq!(
        oracle_exit_gate_check(&oracle, &fd_oracle_port, VAULT, VAULT, ALICE),
        Ok(())
    );
    assert_eq!(fd_vm_port.take_calls(), fd_oracle_port.take_calls());

    // Blocked `on_behalf` (`BOB`) is still rejected by `sendSharesGate` even when `receiver == VAULT`.
    assert_eq!(
        tx_require(
            &slice,
            &kv,
            &fd_vm_port,
            FN_EXIT_GATE_CHECK_IDX,
            &encode_three_addrs(VAULT, VAULT, BOB)
        )
        .0,
        Err(VaultError::CannotSendShares)
    );
    assert_eq!(
        oracle_exit_gate_check(&oracle, &fd_oracle_port, VAULT, VAULT, BOB),
        Err(VaultError::CannotSendShares)
    );
    assert_eq!(fd_vm_port.take_calls(), fd_oracle_port.take_calls());

    // Hostile non-vault receiver (`ATTACKER` and `vault_flipped`) with allowed `on_behalf` (`ALICE`)
    // MUST remain gated and fail with `CannotReceiveAssets`.
    for hostile_recv in [ATTACKER, vault_flipped] {
        let vm_res = tx_require(
            &slice,
            &kv,
            &fd_vm_port,
            FN_EXIT_GATE_CHECK_IDX,
            &encode_three_addrs(VAULT, hostile_recv, ALICE),
        )
        .0;
        let oracle_res =
            oracle_exit_gate_check(&oracle, &fd_oracle_port, VAULT, hostile_recv, ALICE);
        assert_eq!(vm_res, Err(VaultError::CannotReceiveAssets));
        assert_eq!(vm_res, oracle_res);
        assert_eq!(fd_vm_port.take_calls(), fd_oracle_port.take_calls());
    }

    // 5. Corrupt gate storage (len != 20): getters/checks return `StorageFailure` with 0 port
    //    calls, EXCEPT `can_receive_assets(VAULT, VAULT)` which short-circuits before storage!
    let ra_key = scalar_key(gates::MODULE, "receive_assets_gate");
    for bad in [
        &[][..],
        &[0xAA; 3][..],
        &[0xFF; 19][..],
        &[0xEE; 21][..],
        &[0x11; 32][..],
    ] {
        oracle.put(&ra_key, bad);
        view.put(&ra_key, bad);

        let err_port = ConfigurableGatePort::new(Err(VaultError::AdapterFailure));
        assert_eq!(
            tx_get_gate(&slice, &kv, &err_port, FN_RECEIVE_ASSETS_GATE_IDX).0,
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            gates::receive_assets_gate(&oracle),
            Err(VaultError::StorageFailure)
        );

        // Self bypass short-circuits BEFORE reading corrupt `receive_assets_gate`!
        let reads_before = kv.borrow().morpho_storage_reads;
        assert_eq!(
            tx_can(
                &slice,
                &kv,
                &err_port,
                FN_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, VAULT)
            )
            .0,
            Ok(true)
        );
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &err_port,
                FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, VAULT)
            )
            .0,
            Ok(())
        );
        assert_eq!(
            gates::can_receive_assets(&oracle, &err_port, VAULT, VAULT),
            Ok(true)
        );
        assert_eq!(kv.borrow().morpho_storage_reads, reads_before);

        // Non-vault receiver reads corrupt storage and fails with `StorageFailure` (0 port calls).
        assert_eq!(
            tx_can(
                &slice,
                &kv,
                &err_port,
                FN_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, ATTACKER)
            )
            .0,
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_require(
                &slice,
                &kv,
                &err_port,
                FN_REQUIRE_CAN_RECEIVE_ASSETS_IDX,
                &encode_two_addrs(VAULT, ATTACKER)
            )
            .0,
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            gates::can_receive_assets(&oracle, &err_port, VAULT, ATTACKER),
            Err(VaultError::StorageFailure)
        );
        assert!(err_port.take_calls().is_empty());
    }

    // Corrupt all four slots and confirm every getter/can/require fails with `StorageFailure`
    // without invoking port.
    for field in [
        "receive_shares_gate",
        "send_shares_gate",
        "receive_assets_gate",
        "send_assets_gate",
    ] {
        let key = scalar_key(gates::MODULE, field);
        oracle.put(&key, &[0xFF; 19]);
        view.put(&key, &[0xFF; 19]);
    }
    let spy_port = ConfigurableGatePort::new(Ok(true));
    for (getter_fn, can_fn, req_fn, input) in [
        (
            FN_RECEIVE_SHARES_GATE_IDX,
            FN_CAN_RECEIVE_SHARES_IDX,
            FN_REQUIRE_CAN_RECEIVE_SHARES_IDX,
            ALICE.as_slice(),
        ),
        (
            FN_SEND_SHARES_GATE_IDX,
            FN_CAN_SEND_SHARES_IDX,
            FN_REQUIRE_CAN_SEND_SHARES_IDX,
            ALICE.as_slice(),
        ),
        (
            FN_SEND_ASSETS_GATE_IDX,
            FN_CAN_SEND_ASSETS_IDX,
            FN_REQUIRE_CAN_SEND_ASSETS_IDX,
            ALICE.as_slice(),
        ),
    ] {
        assert_eq!(
            tx_get_gate(&slice, &kv, &spy_port, getter_fn).0,
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_can(&slice, &kv, &spy_port, can_fn, input).0,
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_require(&slice, &kv, &spy_port, req_fn, input).0,
            Err(VaultError::StorageFailure)
        );
    }
    assert!(spy_port.take_calls().is_empty());
    assert_storage_parity(&view, &oracle);
}

#[test]
fn cold_vs_warm_gas_measurements_and_exact_deltas() {
    let slice = build_lowered_gates_slice();
    let allow_port = AllowAllPredicate;

    let seed_nonzero = |view: &mut NamespacedKvView| {
        gates::set_receive_shares_gate(view, GATE_RS).unwrap();
        gates::set_send_shares_gate(view, GATE_SS).unwrap();
        gates::set_receive_assets_gate(view, GATE_RA).unwrap();
        gates::set_send_assets_gate(view, GATE_SA).unwrap();
    };

    let seed_zero = |view: &mut NamespacedKvView| {
        gates::set_receive_shares_gate(view, ZERO_ADDRESS).unwrap();
        gates::set_send_shares_gate(view, ZERO_ADDRESS).unwrap();
        gates::set_receive_assets_gate(view, ZERO_ADDRESS).unwrap();
        gates::set_send_assets_gate(view, ZERO_ADDRESS).unwrap();
    };

    let measure_view = |seed_fn: &dyn Fn(&mut NamespacedKvView),
                        entry_fn: u32,
                        payload: &[u8],
                        warm_calls: &[(u32, Vec<u8>)]|
     -> (Gas, Gas) {
        let cold_kv = Rc::new(RefCell::new(KvState::default()));
        let mut cold_view = NamespacedKvView::new(cold_kv.clone(), slice.program_id);
        seed_fn(&mut cold_view);
        let mut cold_host = NearHost::new(
            TestNearBackend::new(cold_kv.clone(), &allow_port),
            slice.program_id,
            true,
        );
        let (_, cold_gas) = run_vm_raw_entry(
            &slice.bytecode,
            &mut cold_host,
            entry_fn,
            payload,
            VM_GAS_BUDGET,
        )
        .expect("cold view");

        let warm_kv = Rc::new(RefCell::new(KvState::default()));
        let mut warm_view = NamespacedKvView::new(warm_kv.clone(), slice.program_id);
        seed_fn(&mut warm_view);
        let mut warm_host = NearHost::new(
            TestNearBackend::new(warm_kv.clone(), &allow_port),
            slice.program_id,
            true,
        );
        for (w_fn, w_in) in warm_calls {
            run_vm_raw_entry(&slice.bytecode, &mut warm_host, *w_fn, w_in, VM_GAS_BUDGET)
                .expect("pre-warm view");
        }
        let (_, warm_gas) = run_vm_raw_entry(
            &slice.bytecode,
            &mut warm_host,
            entry_fn,
            payload,
            VM_GAS_BUDGET,
        )
        .expect("warm view");
        (cold_gas, warm_gas)
    };

    // Setters (fresh write gas).
    let set_rs_gas = {
        let kv = Rc::new(RefCell::new(KvState::default()));
        tx_set_gate(
            &slice,
            &kv,
            &allow_port,
            FN_SET_RECEIVE_SHARES_GATE_IDX,
            &GATE_RS,
        )
        .unwrap()
    };
    let set_ss_gas = {
        let kv = Rc::new(RefCell::new(KvState::default()));
        tx_set_gate(
            &slice,
            &kv,
            &allow_port,
            FN_SET_SEND_SHARES_GATE_IDX,
            &GATE_SS,
        )
        .unwrap()
    };
    let set_ra_gas = {
        let kv = Rc::new(RefCell::new(KvState::default()));
        tx_set_gate(
            &slice,
            &kv,
            &allow_port,
            FN_SET_RECEIVE_ASSETS_GATE_IDX,
            &GATE_RA,
        )
        .unwrap()
    };
    let set_sa_gas = {
        let kv = Rc::new(RefCell::new(KvState::default()));
        tx_set_gate(
            &slice,
            &kv,
            &allow_port,
            FN_SET_SEND_ASSETS_GATE_IDX,
            &GATE_SA,
        )
        .unwrap()
    };

    // Getters cold vs warm.
    let (get_rs_cold, get_rs_warm) = measure_view(
        &seed_nonzero,
        FN_RECEIVE_SHARES_GATE_IDX,
        &[],
        &[(FN_RECEIVE_SHARES_GATE_IDX, Vec::new())],
    );
    let (get_ss_cold, get_ss_warm) = measure_view(
        &seed_nonzero,
        FN_SEND_SHARES_GATE_IDX,
        &[],
        &[(FN_SEND_SHARES_GATE_IDX, Vec::new())],
    );
    let (get_ra_cold, get_ra_warm) = measure_view(
        &seed_nonzero,
        FN_RECEIVE_ASSETS_GATE_IDX,
        &[],
        &[(FN_RECEIVE_ASSETS_GATE_IDX, Vec::new())],
    );
    let (get_sa_cold, get_sa_warm) = measure_view(
        &seed_nonzero,
        FN_SEND_ASSETS_GATE_IDX,
        &[],
        &[(FN_SEND_ASSETS_GATE_IDX, Vec::new())],
    );

    // Zero-gate (skip port) `can_receive_shares` cold vs warm (1 storage read).
    let (can_rs_zero_cold, can_rs_zero_warm) = measure_view(
        &seed_zero,
        FN_CAN_RECEIVE_SHARES_IDX,
        &ALICE,
        &[(FN_RECEIVE_SHARES_GATE_IDX, Vec::new())],
    );

    // Non-zero gate `can_*` and `require_can_*`: cold vs full-warm (gate + port).
    let (can_rs_cold, can_rs_warm) = measure_view(
        &seed_nonzero,
        FN_CAN_RECEIVE_SHARES_IDX,
        &ALICE,
        &[(FN_CAN_RECEIVE_SHARES_IDX, ALICE.to_vec())],
    );
    let (can_ss_cold, can_ss_warm) = measure_view(
        &seed_nonzero,
        FN_CAN_SEND_SHARES_IDX,
        &ALICE,
        &[(FN_CAN_SEND_SHARES_IDX, ALICE.to_vec())],
    );
    let ra_non_vault = encode_two_addrs(VAULT, ALICE);
    let (can_ra_cold, can_ra_warm) = measure_view(
        &seed_nonzero,
        FN_CAN_RECEIVE_ASSETS_IDX,
        &ra_non_vault,
        &[(FN_CAN_RECEIVE_ASSETS_IDX, ra_non_vault.to_vec())],
    );
    let (can_sa_cold, can_sa_warm) = measure_view(
        &seed_nonzero,
        FN_CAN_SEND_ASSETS_IDX,
        &ALICE,
        &[(FN_CAN_SEND_ASSETS_IDX, ALICE.to_vec())],
    );

    let (req_rs_cold, req_rs_warm) = measure_view(
        &seed_nonzero,
        FN_REQUIRE_CAN_RECEIVE_SHARES_IDX,
        &ALICE,
        &[(FN_CAN_RECEIVE_SHARES_IDX, ALICE.to_vec())],
    );

    // Vault self bypass (`can_receive_assets(VAULT, VAULT)`): 0 storage reads -> cold == warm!
    let ra_self = encode_two_addrs(VAULT, VAULT);
    let (can_ra_self_cold, can_ra_self_warm) = measure_view(
        &seed_nonzero,
        FN_CAN_RECEIVE_ASSETS_IDX,
        &ra_self,
        &[(FN_CAN_RECEIVE_ASSETS_IDX, ra_self.to_vec())],
    );

    // `exit_gate_check`: forceDeallocate (`receiver == VAULT`, 2 reads) vs normal (`receiver != VAULT`, 4 reads).
    let fd_in = encode_three_addrs(VAULT, VAULT, ALICE);
    let normal_exit_in = encode_three_addrs(VAULT, BOB, ALICE);
    let (exit_fd_cold, exit_fd_warm) = measure_view(
        &seed_nonzero,
        FN_EXIT_GATE_CHECK_IDX,
        &fd_in,
        &[(FN_EXIT_GATE_CHECK_IDX, fd_in.to_vec())],
    );
    let (exit_norm_cold, exit_norm_warm) = measure_view(
        &seed_nonzero,
        FN_EXIT_GATE_CHECK_IDX,
        &normal_exit_in,
        &[(FN_EXIT_GATE_CHECK_IDX, normal_exit_in.to_vec())],
    );

    eprintln!(
        "gates gas-v1 measurements:\n  \
         set_receive_shares_gate:         gas={set_rs_gas}\n  \
         set_send_shares_gate:            gas={set_ss_gas}\n  \
         set_receive_assets_gate:         gas={set_ra_gas}\n  \
         set_send_assets_gate:            gas={set_sa_gas}\n  \
         receive_shares_gate:             cold={get_rs_cold} warm={get_rs_warm} delta={}\n  \
         send_shares_gate:                cold={get_ss_cold} warm={get_ss_warm} delta={}\n  \
         receive_assets_gate:             cold={get_ra_cold} warm={get_ra_warm} delta={}\n  \
         send_assets_gate:                cold={get_sa_cold} warm={get_sa_warm} delta={}\n  \
         can_receive_shares(zero-skip):   cold={can_rs_zero_cold} warm={can_rs_zero_warm} delta={}\n  \
         can_receive_shares(configured):  cold={can_rs_cold} warm={can_rs_warm} delta={}\n  \
         can_send_shares(configured):     cold={can_ss_cold} warm={can_ss_warm} delta={}\n  \
         can_receive_assets(non-vault):   cold={can_ra_cold} warm={can_ra_warm} delta={}\n  \
         can_receive_assets(vault-self):  cold={can_ra_self_cold} warm={can_ra_self_warm} delta={}\n  \
         can_send_assets(configured):     cold={can_sa_cold} warm={can_sa_warm} delta={}\n  \
         require_can_receive_shares:      cold={req_rs_cold} warm={req_rs_warm} delta={}\n  \
         exit_gate_check(forceDealloc):   cold={exit_fd_cold} warm={exit_fd_warm} delta={}\n  \
         exit_gate_check(normal-exit):    cold={exit_norm_cold} warm={exit_norm_warm} delta={}",
        get_rs_cold - get_rs_warm,
        get_ss_cold - get_ss_warm,
        get_ra_cold - get_ra_warm,
        get_sa_cold - get_sa_warm,
        can_rs_zero_cold - can_rs_zero_warm,
        can_rs_cold - can_rs_warm,
        can_ss_cold - can_ss_warm,
        can_ra_cold - can_ra_warm,
        can_ra_self_cold - can_ra_self_warm,
        can_sa_cold - can_sa_warm,
        req_rs_cold - req_rs_warm,
        exit_fd_cold - exit_fd_warm,
        exit_norm_cold - exit_norm_warm,
    );

    // Pin exact deterministic cold and warm gas totals.
    assert_eq!(set_rs_gas, PINNED_SET_GATE_GAS);
    assert_eq!(set_ss_gas, PINNED_SET_GATE_GAS);
    assert_eq!(set_ra_gas, PINNED_SET_GATE_GAS);
    assert_eq!(set_sa_gas, PINNED_SET_GATE_GAS);
    assert_eq!(get_rs_cold, PINNED_GET_GATE_COLD_GAS);
    assert_eq!(get_rs_warm, PINNED_GET_GATE_WARM_GAS);
    assert_eq!(get_ss_cold, PINNED_GET_GATE_COLD_GAS);
    assert_eq!(get_ss_warm, PINNED_GET_GATE_WARM_GAS);
    assert_eq!(get_ra_cold, PINNED_GET_GATE_COLD_GAS);
    assert_eq!(get_ra_warm, PINNED_GET_GATE_WARM_GAS);
    assert_eq!(get_sa_cold, PINNED_GET_GATE_COLD_GAS);
    assert_eq!(get_sa_warm, PINNED_GET_GATE_WARM_GAS);
    assert_eq!(can_rs_zero_cold, PINNED_CAN_ZERO_SKIP_COLD_GAS);
    assert_eq!(can_rs_zero_warm, PINNED_CAN_ZERO_SKIP_WARM_GAS);
    assert_eq!(can_rs_cold, PINNED_CAN_SINGLE_COLD_GAS);
    assert_eq!(can_rs_warm, PINNED_CAN_SINGLE_WARM_GAS);
    assert_eq!(can_ss_cold, PINNED_CAN_SINGLE_COLD_GAS);
    assert_eq!(can_ss_warm, PINNED_CAN_SINGLE_WARM_GAS);
    assert_eq!(can_ra_cold, PINNED_CAN_RA_NON_VAULT_COLD_GAS);
    assert_eq!(can_ra_warm, PINNED_CAN_RA_NON_VAULT_WARM_GAS);
    assert_eq!(can_ra_self_cold, PINNED_CAN_RA_SELF_BYPASS_GAS);
    assert_eq!(can_ra_self_warm, PINNED_CAN_RA_SELF_BYPASS_GAS);
    assert_eq!(can_sa_cold, PINNED_CAN_SINGLE_COLD_GAS);
    assert_eq!(can_sa_warm, PINNED_CAN_SINGLE_WARM_GAS);
    assert_eq!(req_rs_cold, PINNED_REQ_RS_COLD_GAS);
    assert_eq!(req_rs_warm, PINNED_REQ_RS_WARM_GAS);
    assert_eq!(exit_fd_cold, PINNED_EXIT_FD_COLD_GAS);
    assert_eq!(exit_fd_warm, PINNED_EXIT_FD_WARM_GAS);
    assert_eq!(exit_norm_cold, PINNED_EXIT_NORM_COLD_GAS);
    assert_eq!(exit_norm_warm, PINNED_EXIT_NORM_WARM_GAS);

    // Exact analytical `gas-v1` cold-vs-warm storage-read deltas.
    assert_eq!(
        get_rs_cold - get_rs_warm,
        expected_storage_read_delta(&[slice.rs_key_len])
    );
    assert_eq!(
        get_ss_cold - get_ss_warm,
        expected_storage_read_delta(&[slice.ss_key_len])
    );
    assert_eq!(
        get_ra_cold - get_ra_warm,
        expected_storage_read_delta(&[slice.ra_key_len])
    );
    assert_eq!(
        get_sa_cold - get_sa_warm,
        expected_storage_read_delta(&[slice.sa_key_len])
    );
    assert_eq!(
        can_rs_zero_cold - can_rs_zero_warm,
        expected_storage_read_delta(&[slice.rs_key_len])
    );
    assert_eq!(
        can_rs_cold - can_rs_warm,
        expected_storage_read_delta(&[slice.rs_key_len, GATE_PORT_KEY_LEN])
    );
    assert_eq!(
        can_ss_cold - can_ss_warm,
        expected_storage_read_delta(&[slice.ss_key_len, GATE_PORT_KEY_LEN])
    );
    assert_eq!(
        can_ra_cold - can_ra_warm,
        expected_storage_read_delta(&[slice.ra_key_len, GATE_PORT_KEY_LEN])
    );
    assert_eq!(
        can_sa_cold - can_sa_warm,
        expected_storage_read_delta(&[slice.sa_key_len, GATE_PORT_KEY_LEN])
    );
    assert_eq!(
        req_rs_cold - req_rs_warm,
        expected_storage_read_delta(&[slice.rs_key_len, GATE_PORT_KEY_LEN])
    );
    assert_eq!(can_ra_self_cold, can_ra_self_warm);
    assert_eq!(
        exit_fd_cold - exit_fd_warm,
        expected_storage_read_delta(&[slice.ss_key_len, GATE_PORT_KEY_LEN])
    );
    assert_eq!(
        exit_norm_cold - exit_norm_warm,
        expected_storage_read_delta(&[
            slice.ss_key_len,
            GATE_PORT_KEY_LEN,
            slice.ra_key_len,
            GATE_PORT_KEY_LEN
        ])
    );

    // Structural ordering checks proving real bypass / skip savings.
    assert!(can_ra_self_cold < can_rs_zero_cold);
    assert!(can_rs_zero_cold < can_rs_cold);
    assert!(exit_fd_cold < exit_norm_cold);
    assert!(exit_fd_warm < exit_norm_warm);
}
