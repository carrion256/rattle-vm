//! End-to-end lowered MIR -> validated `.rvm` integration tests for the Morpho
//! Vault V2 exact-calldata timelock kernel (`rattle_morpho_v2::timelock`).
//!
//! # Scope and trust-boundary note
//!
//! This suite constructs a real `rattle_mir_lower::mir::MirProgram` covering
//! every public API exposed by `rattle_morpho_v2::timelock`:
//!
//! - Views (`EXPORT_FLAG_VIEW_V1`):
//!   - `timelock`
//!   - `is_selector_timelocked`
//!   - `executable_at`
//!   - `is_pending`
//!   - `is_abdicated`
//! - Mutators:
//!   - `set_timelock`
//!   - `increase_timelock`
//!   - `decrease_timelock`
//!   - `submit`
//!   - `revoke`
//!   - `consume_for_execution`
//!   - `abdicate`
//!
//! The program lowers directly through `rattle_mir_lower::lower` into an `.rvm`
//! container using direct `rattle_storage_read`, `rattle_storage_write`,
//! `rattle_storage_remove`, and `rattle_keccak256` (ID 9) syscall bindings,
//! validates via both `vm_interp::validate_bytecode` and
//! `vm_interp::validate_bytecode_manifest_free`, and executes through
//! `vm_interp::Interpreter` + `rattle_near::near_host::NearHost` + `GasMeter`.
//! Native `rattle_morpho_v2::timelock` is used solely as an independent
//! behavioral and byte-for-byte storage oracle.
//!
//! Wire convention: all `U256` values in input/output buffers use 32-byte
//! little-endian encoding, matching `rattle_morpho_v2::timelock`'s on-chain
//! storage encoding (`U256::to_le_bytes` / `U256::from_le_bytes`).
//!
//! Role/timelock separation: `rattle_morpho_v2::timelock` owns no role state
//! (caller checks belong to the outer router); the validation suite explicitly
//! verifies that authority-namespace keys remain byte-for-byte untouched across
//! timelock mutations.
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
use rattle_morpho_v2::authority;
use rattle_morpho_v2::crypto::keccak256;
use rattle_morpho_v2::storage_codec::{
    action_key, map_key, put_address, scalar_key, MemoryStorage, VaultStorage,
};
use rattle_morpho_v2::timelock::{self, DECREASE_TIMELOCK_SELECTOR};
use rattle_morpho_v2::types::{VaultError, MAX_ACTION_BYTES};
use rattle_morpho_v2::u256::U256;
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

const VM_GAS_BUDGET: Gas = 4_000_000;

const SEL_SET_ALLOCATOR: [u8; 4] = [0xb1, 0x92, 0xa8, 0x4a];
const SEL_ADD_ADAPTER: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
const SEL_REMOVE_ADAPTER: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

// Root function indices assigned alphabetically by `rattle_mir_lower::lower`
// (`c_*` roots precede `h_*` helpers).
const FN_ABDICATE_IDX: u32 = 0;
const FN_CONSUME_FOR_EXECUTION_IDX: u32 = 1;
const FN_DECREASE_TIMELOCK_IDX: u32 = 2;
const FN_EXECUTABLE_AT_IDX: u32 = 3;
const FN_INCREASE_TIMELOCK_IDX: u32 = 4;
const FN_IS_ABDICATED_IDX: u32 = 5;
const FN_IS_PENDING_IDX: u32 = 6;
const FN_IS_SELECTOR_TIMELOCKED_IDX: u32 = 7;
const FN_REVOKE_IDX: u32 = 8;
const FN_SET_TIMELOCK_IDX: u32 = 9;
const FN_SUBMIT_IDX: u32 = 10;
const FN_TIMELOCK_IDX: u32 = 11;

// Export selectors.
const SEL_TIMELOCK: u32 = 0x6001;
const SEL_IS_SELECTOR_TIMELOCKED: u32 = 0x6002;
const SEL_EXECUTABLE_AT: u32 = 0x6003;
const SEL_IS_PENDING: u32 = 0x6004;
const SEL_IS_ABDICATED: u32 = 0x6005;
const SEL_SET_TIMELOCK: u32 = 0x6006;
const SEL_INCREASE_TIMELOCK: u32 = 0x6007;
const SEL_DECREASE_TIMELOCK: u32 = 0x6008;
const SEL_SUBMIT: u32 = 0x6009;
const SEL_REVOKE: u32 = 0x600A;
const SEL_CONSUME_FOR_EXECUTION: u32 = 0x600B;
const SEL_ABDICATE: u32 = 0x600C;

// MIR function IDs: roots.
const ID_FN_TIMELOCK: u64 = 1;
const ID_FN_IS_SELECTOR_TIMELOCKED: u64 = 2;
const ID_FN_EXECUTABLE_AT: u64 = 3;
const ID_FN_IS_PENDING: u64 = 4;
const ID_FN_IS_ABDICATED: u64 = 5;
const ID_FN_SET_TIMELOCK: u64 = 6;
const ID_FN_INCREASE_TIMELOCK: u64 = 7;
const ID_FN_DECREASE_TIMELOCK: u64 = 8;
const ID_FN_SUBMIT: u64 = 9;
const ID_FN_REVOKE: u64 = 10;
const ID_FN_CONSUME_FOR_EXECUTION: u64 = 11;
const ID_FN_ABDICATE: u64 = 12;

// MIR function IDs: helpers.
const ID_FN_COPY_BYTES: u64 = 20;
const ID_FN_BUILD_SEL_KEY: u64 = 21;
const ID_FN_BUILD_ACTION_KEY: u64 = 22;
const ID_FN_IS_DECREASE_SEL: u64 = 23;
const ID_FN_READ_U256_CHECKED: u64 = 24;
const ID_FN_READ_U256_OR_ZERO: u64 = 25;
const ID_FN_READ_PENDING_CHECKED: u64 = 26;
const ID_FN_WRITE_U256: u64 = 27;
const ID_FN_U256_IS_ZERO: u64 = 28;
const ID_FN_U256_LT: u64 = 29;
const ID_FN_U256_ADD_CHECKED: u64 = 30;
const ID_FN_READ_BOOL_CHECKED: u64 = 31;
const ID_FN_READ_BOOL_OR_FALSE: u64 = 32;

// MIR type declaration IDs.
const ID_TYPE_U256_SLOT: u64 = 100;
const ID_TYPE_BOOL_BUF: u64 = 101;
const ID_TYPE_SEL_KEY_BUF: u64 = 102;
const ID_TYPE_ACTION_KEY_BUF: u64 = 103;

const ID_TYPE_STATIC_TIMELOCK_PFX: u64 = 110;
const ID_TYPE_STATIC_ABDICATED_PFX: u64 = 111;
const ID_TYPE_STATIC_EXEC_AT_PFX: u64 = 112;

// MIR static declaration IDs.
const ID_STATIC_TIMELOCK_PFX: u64 = 210;
const ID_STATIC_ABDICATED_PFX: u64 = 211;
const ID_STATIC_EXEC_AT_PFX: u64 = 212;

// Pinned deterministic `.rvm` and `gas-v1` measurements.
const PINNED_RVM_BYTES: usize = 13_804;
const PINNED_CODE_BYTES: usize = 7_014;
const PINNED_TIMELOCK_COLD_GAS: Gas = 65_195;
const PINNED_TIMELOCK_WARM_GAS: Gas = 40_991;
const PINNED_IS_SEL_TL_COLD_GAS: Gas = 61_072;
const PINNED_IS_SEL_TL_WARM_GAS: Gas = 36_868;
const PINNED_EXEC_AT_36B_COLD_GAS: Gas = 66_635;
const PINNED_EXEC_AT_36B_WARM_GAS: Gas = 42_427;
const PINNED_IS_PENDING_36B_COLD_GAS: Gas = 61_979;
const PINNED_IS_PENDING_36B_WARM_GAS: Gas = 37_771;
const PINNED_IS_ABDICATED_COLD_GAS: Gas = 60_819;
const PINNED_IS_ABDICATED_WARM_GAS: Gas = 36_615;
const PINNED_SET_TIMELOCK_COLD_GAS: Gas = 73_327;
const PINNED_INC_TIMELOCK_COLD_GAS: Gas = 114_459;
const PINNED_INC_TIMELOCK_WARM_GAS: Gas = 90_255;
const PINNED_DEC_TIMELOCK_COLD_GAS: Gas = 114_459;
const PINNED_DEC_TIMELOCK_WARM_GAS: Gas = 90_255;
const PINNED_SUBMIT_36B_COLD_GAS: Gas = 162_994;
const PINNED_SUBMIT_36B_WARM_GAS: Gas = 138_790;
const PINNED_SUBMIT_DEC_68B_COLD_GAS: Gas = 163_295;
const PINNED_SUBMIT_DEC_68B_WARM_GAS: Gas = 139_091;
const PINNED_REVOKE_36B_COLD_GAS: Gas = 74_103;
const PINNED_REVOKE_36B_WARM_GAS: Gas = 49_895;
const PINNED_CONSUME_36B_COLD_GAS: Gas = 125_944;
const PINNED_CONSUME_36B_WARM_GAS: Gas = 101_736;
const PINNED_ABDICATE_COLD_GAS: Gas = 68_545;

// ============================================================================
// Deterministic NEAR backend and namespaced KV view
// ============================================================================

#[derive(Default, Clone, PartialEq, Eq, Debug)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    logs: Vec<Vec<u8>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
    storage_read_calls: u32,
    keccak_calls: u32,
    fail_storage_writes: bool,
}

struct TestNearBackend {
    kv: Rc<RefCell<KvState>>,
}

impl TestNearBackend {
    fn new(kv: Rc<RefCell<KvState>>) -> Self {
        Self { kv }
    }
}

impl NearHostBackend for TestNearBackend {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        Ok(300_000_000_000_000)
    }

    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        let mut state = self.kv.borrow_mut();
        state.storage_read_calls += 1;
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

    fn keccak256(&mut self, data: &[u8]) -> Result<[u8; 32], HostCode> {
        self.kv.borrow_mut().keccak_calls += 1;
        Ok(keccak256(data))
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
        let mut prefix = Vec::with_capacity(33);
        prefix.push(0x01);
        prefix.extend_from_slice(&self.program_id);
        let state = self.kv.borrow();
        let mut out = BTreeMap::new();
        for (k, v) in &state.entries {
            if let Some(stripped) = k.strip_prefix(prefix.as_slice()) {
                out.insert(stripped.to_vec(), v.clone());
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

fn u256_slot_decl(id: u64, name: &str) -> Declaration {
    Declaration {
        id,
        name: name.to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U64); 4]],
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

fn place_field(ptr_local: u32, term_idx: u32, field: u32) -> Place {
    Place {
        pointer: Operand::Copy(ptr_local),
        ty: Ty::Term(term_idx),
        projections: vec![Projection::Field(0, field)],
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

fn abort_unless(cond_local: u32) -> Statement {
    Statement::Cond(
        Operand::Copy(cond_local),
        Vec::new(),
        vec![Statement::Abort(AbortKind::UserAbort)],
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

// ============================================================================
// Lowered MIR helpers (13 helpers)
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

/// `fn h_build_sel_key(pfx: RawPointer, pfx_len: u32, sel: RawPointer, dst: RawPointer)`
fn build_sel_key_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![
            Ty::RawPointer,
            Ty::Int(IntTy::U32),
            Ty::RawPointer,
            Ty::RawPointer,
        ],
        Vec::new(),
    );
    let unit = b.local(Ty::Unit);
    let tail_ptr = b.local(Ty::RawPointer);
    let body = vec![
        call_fn(
            unit,
            ID_FN_COPY_BYTES,
            vec![Operand::Copy(0), Operand::Copy(3), Operand::Copy(1)],
        ),
        Statement::Assign(
            tail_ptr,
            Rvalue::AddressOf(place_u8_at(3, Operand::Copy(1))),
        ),
        call_fn(
            unit,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(2),
                Operand::Copy(tail_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), 4),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(ID_FN_BUILD_SEL_KEY, "h_build_sel_key", Ty::Unit, body)
}

/// `fn h_build_action_key(pfx: RawPointer, pfx_len: u32, action_ptr: RawPointer, action_len: u32, dst: RawPointer)`
/// Computes `pfx || keccak256(action_ptr[0..action_len])` using `rattle_keccak256` (syscall ID 9).
fn build_action_key_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![
            Ty::RawPointer,
            Ty::Int(IntTy::U32),
            Ty::RawPointer,
            Ty::Int(IntTy::U32),
            Ty::RawPointer,
        ],
        Vec::new(),
    );
    let unit = b.local(Ty::Unit);
    let digest_ptr = b.local(Ty::RawPointer);
    let status = b.local(Ty::Int(IntTy::U64));
    let body = vec![
        call_fn(
            unit,
            ID_FN_COPY_BYTES,
            vec![Operand::Copy(0), Operand::Copy(4), Operand::Copy(1)],
        ),
        Statement::Assign(
            digest_ptr,
            Rvalue::AddressOf(place_u8_at(4, Operand::Copy(1))),
        ),
        Statement::Assign(
            status,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_keccak256".to_vec()),
                vec![
                    Operand::Copy(2),
                    Operand::Copy(3),
                    Operand::Copy(digest_ptr),
                ],
            ),
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(ID_FN_BUILD_ACTION_KEY, "h_build_action_key", Ty::Unit, body)
}

/// `fn h_is_decrease_sel(sel_ptr: RawPointer) -> bool`
/// Checks whether `sel_ptr[0..4] == DECREASE_TIMELOCK_SELECTOR` (`[0x5c, 0x1a, 0x1a, 0x4f]`).
fn build_is_decrease_sel_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer], Vec::new());
    let byte = b.local(Ty::Int(IntTy::U8));
    let ne = b.local(Ty::Bool);
    let mut body = Vec::new();
    for (idx, &expected) in DECREASE_TIMELOCK_SELECTOR.iter().enumerate() {
        body.push(Statement::Assign(
            byte,
            Rvalue::Load(place_u8_at(
                0,
                Operand::Constant(Ty::Int(IntTy::U32), idx as u64),
            )),
        ));
        body.push(Statement::Assign(
            ne,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U8),
                Operand::Copy(byte),
                Operand::Constant(Ty::Int(IntTy::U8), u64::from(expected)),
            ),
        ));
        body.push(Statement::Cond(
            Operand::Copy(ne),
            vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
            Vec::new(),
        ));
    }
    body.push(Statement::Return(Operand::Constant(Ty::Bool, 1)));
    b.build(ID_FN_IS_DECREASE_SEL, "h_is_decrease_sel", Ty::Bool, body)
}

/// `fn h_read_u256_checked(key: RawPointer, key_len: u32, out: RawPointer)`
/// Little-endian 4-limb U256: absent -> zero; len != 32 -> `UserAbort`; len == 32 -> loaded in place.
fn build_read_u256_checked_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let desc = b.local(Ty::Int(IntTy::U64));
    let is_absent = b.local(Ty::Bool);
    let bad_len = b.local(Ty::Bool);
    let body = vec![
        Statement::Assign(
            desc,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Copy(1),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 32),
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
        Statement::Cond(
            Operand::Copy(is_absent),
            vec![
                Statement::Store(
                    place_field(2, 0, 0),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Store(
                    place_field(2, 0, 1),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Store(
                    place_field(2, 0, 2),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Store(
                    place_field(2, 0, 3),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Return(Operand::Constant(Ty::Unit, 0)),
            ],
            Vec::new(),
        ),
        Statement::Assign(
            bad_len,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(desc),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 32),
            ),
        ),
        abort_if(bad_len),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(
        ID_FN_READ_U256_CHECKED,
        "h_read_u256_checked",
        Ty::Unit,
        body,
    )
}

/// `fn h_read_u256_or_zero(key: RawPointer, key_len: u32, out: RawPointer)`
/// Infallible view helper: present with len == 32 -> LE limbs in `out`; absent or corrupt -> zero.
fn build_read_u256_or_zero_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let desc = b.local(Ty::Int(IntTy::U64));
    let not_valid = b.local(Ty::Bool);
    let body = vec![
        Statement::Assign(
            desc,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Copy(1),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 32),
                ],
            ),
        ),
        Statement::Assign(
            not_valid,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(desc),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 32),
            ),
        ),
        Statement::Cond(
            Operand::Copy(not_valid),
            vec![
                Statement::Store(
                    place_field(2, 0, 0),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Store(
                    place_field(2, 0, 1),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Store(
                    place_field(2, 0, 2),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Store(
                    place_field(2, 0, 3),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
            ],
            Vec::new(),
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(
        ID_FN_READ_U256_OR_ZERO,
        "h_read_u256_or_zero",
        Ty::Unit,
        body,
    )
}

/// `fn h_read_pending_checked(key: RawPointer, key_len: u32, out: RawPointer) -> bool`
/// Mirrors `read_pending_executable_at`: absent -> `false`; len != 32 -> `UserAbort`;
/// len == 32 -> writes LE limbs to `out` and returns `true`.
fn build_read_pending_checked_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        Vec::new(),
    );
    let desc = b.local(Ty::Int(IntTy::U64));
    let is_absent = b.local(Ty::Bool);
    let bad_len = b.local(Ty::Bool);
    let body = vec![
        Statement::Assign(
            desc,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Copy(1),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 32),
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
        Statement::Cond(
            Operand::Copy(is_absent),
            vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
            Vec::new(),
        ),
        Statement::Assign(
            bad_len,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(desc),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 32),
            ),
        ),
        abort_if(bad_len),
        Statement::Return(Operand::Constant(Ty::Bool, 1)),
    ];
    b.build(
        ID_FN_READ_PENDING_CHECKED,
        "h_read_pending_checked",
        Ty::Bool,
        body,
    )
}

/// `fn h_write_u256(key: RawPointer, key_len: u32, val: RawPointer)`
fn build_write_u256_helper() -> Function {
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
                    Operand::Constant(Ty::Int(IntTy::U32), 32),
                ],
            ),
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(ID_FN_WRITE_U256, "h_write_u256", Ty::Unit, body)
}

/// `fn h_u256_is_zero(a: RawPointer) -> bool`
fn build_u256_is_zero_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let l0 = b.local(Ty::Int(IntTy::U64));
    let l1 = b.local(Ty::Int(IntTy::U64));
    let l2 = b.local(Ty::Int(IntTy::U64));
    let l3 = b.local(Ty::Int(IntTy::U64));
    let o01 = b.local(Ty::Int(IntTy::U64));
    let o23 = b.local(Ty::Int(IntTy::U64));
    let all = b.local(Ty::Int(IntTy::U64));
    let res = b.local(Ty::Bool);
    let body = vec![
        Statement::Assign(l0, Rvalue::Load(place_field(0, 0, 0))),
        Statement::Assign(l1, Rvalue::Load(place_field(0, 0, 1))),
        Statement::Assign(l2, Rvalue::Load(place_field(0, 0, 2))),
        Statement::Assign(l3, Rvalue::Load(place_field(0, 0, 3))),
        Statement::Assign(
            o01,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(l0),
                Operand::Copy(l1),
            ),
        ),
        Statement::Assign(
            o23,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(l2),
                Operand::Copy(l3),
            ),
        ),
        Statement::Assign(
            all,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(o01),
                Operand::Copy(o23),
            ),
        ),
        Statement::Assign(
            res,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(all),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Return(Operand::Copy(res)),
    ];
    b.build(ID_FN_U256_IS_ZERO, "h_u256_is_zero", Ty::Bool, body)
}

/// `fn h_u256_lt(a: RawPointer, b: RawPointer) -> bool`
/// Little-endian 4-limb comparison: compares from MSW (`field 3`) down to LSW (`field 0`).
fn build_u256_lt_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let ai = b.local(Ty::Int(IntTy::U64));
    let bi = b.local(Ty::Int(IntTy::U64));
    let ne = b.local(Ty::Bool);
    let lt = b.local(Ty::Bool);
    let mut body = Vec::new();
    for k in [3u32, 2, 1] {
        body.push(Statement::Assign(ai, Rvalue::Load(place_field(0, 0, k))));
        body.push(Statement::Assign(bi, Rvalue::Load(place_field(1, 0, k))));
        body.push(Statement::Assign(
            ne,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(ai),
                Operand::Copy(bi),
            ),
        ));
        body.push(Statement::Cond(
            Operand::Copy(ne),
            vec![
                Statement::Assign(
                    lt,
                    Rvalue::Binary(
                        BinaryOp::Lt,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(ai),
                        Operand::Copy(bi),
                    ),
                ),
                Statement::Return(Operand::Copy(lt)),
            ],
            Vec::new(),
        ));
    }
    body.push(Statement::Assign(ai, Rvalue::Load(place_field(0, 0, 0))));
    body.push(Statement::Assign(bi, Rvalue::Load(place_field(1, 0, 0))));
    body.push(Statement::Assign(
        lt,
        Rvalue::Binary(
            BinaryOp::Lt,
            Ty::Int(IntTy::U64),
            Operand::Copy(ai),
            Operand::Copy(bi),
        ),
    ));
    body.push(Statement::Return(Operand::Copy(lt)));
    b.build(ID_FN_U256_LT, "h_u256_lt", Ty::Bool, body)
}

/// `fn h_u256_add_checked(a: RawPointer, b: RawPointer, out: RawPointer)`
/// Little-endian 4-limb unsigned 256-bit checked addition (`field 0` = LSW, `field 3` = MSW).
/// Traps with `ErrorCode::Overflow` (207) on 256-bit carry-out. Aliasing-safe.
fn build_u256_add_checked_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::RawPointer, Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let a = [
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
    ];
    let rhs = [
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
    ];
    let s = [
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
    ];
    let mut body = Vec::new();
    for k in 0..4 {
        body.push(Statement::Assign(
            a[k],
            Rvalue::Load(place_field(0, 0, k as u32)),
        ));
        body.push(Statement::Assign(
            rhs[k],
            Rvalue::Load(place_field(1, 0, k as u32)),
        ));
    }
    // Limb 0 (LSW)
    let c0_b = b.local(Ty::Bool);
    let mut carry = b.local(Ty::Int(IntTy::U64));
    body.push(Statement::Assign(
        s[0],
        Rvalue::Binary(
            BinaryOp::Add(Mode::Wrapping),
            Ty::Int(IntTy::U64),
            Operand::Copy(a[0]),
            Operand::Copy(rhs[0]),
        ),
    ));
    body.push(Statement::Assign(
        c0_b,
        Rvalue::Binary(
            BinaryOp::Lt,
            Ty::Int(IntTy::U64),
            Operand::Copy(s[0]),
            Operand::Copy(a[0]),
        ),
    ));
    body.push(Statement::Assign(
        carry,
        Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(c0_b)),
    ));
    // Limbs 1, 2, 3 (up to MSW)
    for k in [1usize, 2, 3] {
        let t = b.local(Ty::Int(IntTy::U64));
        let ca_b = b.local(Ty::Bool);
        let cb_b = b.local(Ty::Bool);
        body.push(Statement::Assign(
            t,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(a[k]),
                Operand::Copy(rhs[k]),
            ),
        ));
        body.push(Statement::Assign(
            ca_b,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(t),
                Operand::Copy(a[k]),
            ),
        ));
        body.push(Statement::Assign(
            s[k],
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(t),
                Operand::Copy(carry),
            ),
        ));
        body.push(Statement::Assign(
            cb_b,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(s[k]),
                Operand::Copy(t),
            ),
        ));
        if k < 3 {
            let ca = b.local(Ty::Int(IntTy::U64));
            let cb = b.local(Ty::Int(IntTy::U64));
            let next_carry = b.local(Ty::Int(IntTy::U64));
            body.push(Statement::Assign(
                ca,
                Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(ca_b)),
            ));
            body.push(Statement::Assign(
                cb,
                Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(cb_b)),
            ));
            body.push(Statement::Assign(
                next_carry,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(ca),
                    Operand::Copy(cb),
                ),
            ));
            carry = next_carry;
        } else {
            let ovf = b.local(Ty::Bool);
            let trap = b.local(Ty::Int(IntTy::U64));
            body.push(Statement::Assign(
                ovf,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Bool,
                    Operand::Copy(ca_b),
                    Operand::Copy(cb_b),
                ),
            ));
            body.push(Statement::Cond(
                Operand::Copy(ovf),
                vec![Statement::Assign(
                    trap,
                    Rvalue::Binary(
                        BinaryOp::Add(Mode::Strict),
                        Ty::Int(IntTy::U64),
                        Operand::Constant(Ty::Int(IntTy::U64), u64::MAX),
                        Operand::Constant(Ty::Int(IntTy::U64), 1),
                    ),
                )],
                Vec::new(),
            ));
        }
    }
    for (k, &sk) in s.iter().enumerate() {
        body.push(Statement::Store(
            place_field(2, 0, k as u32),
            Operand::Copy(sk),
        ));
    }
    body.push(Statement::Return(Operand::Constant(Ty::Unit, 0)));
    b.build(ID_FN_U256_ADD_CHECKED, "h_u256_add_checked", Ty::Unit, body)
}

/// `fn h_read_bool_checked(key: RawPointer, key_len: u32) -> bool`
fn build_read_bool_checked_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_BOOL_BUF, Vec::new())],
    );
    let res = b.local(Ty::Bool);
    let buf = b.local(Ty::RawPointer);
    let desc = b.local(Ty::Int(IntTy::U64));
    let is_absent = b.local(Ty::Bool);
    let bad_len = b.local(Ty::Bool);
    let byte = b.local(Ty::Int(IntTy::U8));
    let bad_byte = b.local(Ty::Bool);
    let body = vec![
        Statement::Assign(res, Rvalue::Operand(Operand::Constant(Ty::Bool, 0))),
        Statement::WithStorage(
            buf,
            Ty::Term(0),
            vec![
                Statement::Assign(
                    desc,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(buf),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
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
                Statement::Cond(
                    Operand::Copy(is_absent),
                    Vec::new(),
                    vec![
                        Statement::Assign(
                            bad_len,
                            Rvalue::Binary(
                                BinaryOp::Ne,
                                Ty::Int(IntTy::U64),
                                Operand::Copy(desc),
                                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 1),
                            ),
                        ),
                        abort_if(bad_len),
                        Statement::Assign(
                            byte,
                            Rvalue::Load(place_u8_at(
                                buf,
                                Operand::Constant(Ty::Int(IntTy::U32), 0),
                            )),
                        ),
                        Statement::Assign(
                            bad_byte,
                            Rvalue::Binary(
                                BinaryOp::Gt,
                                Ty::Int(IntTy::U8),
                                Operand::Copy(byte),
                                Operand::Constant(Ty::Int(IntTy::U8), 1),
                            ),
                        ),
                        abort_if(bad_byte),
                        Statement::Assign(
                            res,
                            Rvalue::Binary(
                                BinaryOp::Eq,
                                Ty::Int(IntTy::U8),
                                Operand::Copy(byte),
                                Operand::Constant(Ty::Int(IntTy::U8), 1),
                            ),
                        ),
                    ],
                ),
            ],
        ),
        Statement::Return(Operand::Copy(res)),
    ];
    b.build(
        ID_FN_READ_BOOL_CHECKED,
        "h_read_bool_checked",
        Ty::Bool,
        body,
    )
}

/// `fn h_read_bool_or_false(key: RawPointer, key_len: u32) -> bool`
fn build_read_bool_or_false_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_BOOL_BUF, Vec::new())],
    );
    let res = b.local(Ty::Bool);
    let buf = b.local(Ty::RawPointer);
    let desc = b.local(Ty::Int(IntTy::U64));
    let valid_len = b.local(Ty::Bool);
    let byte = b.local(Ty::Int(IntTy::U8));
    let body = vec![
        Statement::Assign(res, Rvalue::Operand(Operand::Constant(Ty::Bool, 0))),
        Statement::WithStorage(
            buf,
            Ty::Term(0),
            vec![
                Statement::Assign(
                    desc,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(buf),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
                        ],
                    ),
                ),
                Statement::Assign(
                    valid_len,
                    Rvalue::Binary(
                        BinaryOp::Eq,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(desc),
                        Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 1),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(valid_len),
                    vec![
                        Statement::Assign(
                            byte,
                            Rvalue::Load(place_u8_at(
                                buf,
                                Operand::Constant(Ty::Int(IntTy::U32), 0),
                            )),
                        ),
                        Statement::Assign(
                            res,
                            Rvalue::Binary(
                                BinaryOp::Eq,
                                Ty::Int(IntTy::U8),
                                Operand::Copy(byte),
                                Operand::Constant(Ty::Int(IntTy::U8), 1),
                            ),
                        ),
                    ],
                    Vec::new(),
                ),
            ],
        ),
        Statement::Return(Operand::Copy(res)),
    ];
    b.build(
        ID_FN_READ_BOOL_OR_FALSE,
        "h_read_bool_or_false",
        Ty::Bool,
        body,
    )
}

// ============================================================================
// Lowered MIR entrypoints (12 roots)
// ============================================================================

/// View `c_timelock(selector: [u8; 4]) -> U256 (32B LE)`
fn build_timelock_entry(tl_pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_SEL_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let pfx_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let out_slot = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 4, bad_len);
    body.push(raw_ptr_from_u32_stmt(input_ref, 0));
    body.push(Statement::WithStorage(
        key_buf,
        Ty::Term(0),
        vec![Statement::WithStorage(
            out_slot,
            Ty::Term(1),
            vec![
                Statement::Assign(pfx_ptr, Rvalue::StaticPointer(ID_STATIC_TIMELOCK_PFX)),
                call_fn(
                    unit,
                    ID_FN_BUILD_SEL_KEY,
                    vec![
                        Operand::Copy(pfx_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len),
                        Operand::Copy(input_ref),
                        Operand::Copy(key_buf),
                    ],
                ),
                call_fn(
                    unit,
                    ID_FN_READ_U256_OR_ZERO,
                    vec![
                        Operand::Copy(key_buf),
                        Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len + 4),
                        Operand::Copy(out_slot),
                    ],
                ),
                call_fn(
                    unit,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(out_slot),
                        Operand::Copy(input_ref),
                        Operand::Constant(Ty::Int(IntTy::U32), 32),
                    ],
                ),
            ],
        )],
    ));
    body.extend(pack_fixed_descriptor_stmts(0, 32, ptr64, desc));
    b.build(ID_FN_TIMELOCK, "c_timelock", Ty::Int(IntTy::U64), body)
}

/// View `c_is_selector_timelocked(selector: [u8; 4]) -> bool (1B)`
fn build_is_selector_timelocked_entry(tl_pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_SEL_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let is_dec = b.local(Ty::Bool);
    let pfx_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let out_slot = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let is_zero = b.local(Ty::Bool);
    let result = b.local(Ty::Bool);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 4, bad_len);
    body.push(raw_ptr_from_u32_stmt(input_ref, 0));
    body.push(call_fn(
        is_dec,
        ID_FN_IS_DECREASE_SEL,
        vec![Operand::Copy(input_ref)],
    ));
    body.push(Statement::Assign(
        result,
        Rvalue::Operand(Operand::Constant(Ty::Bool, 1)),
    ));
    body.push(Statement::Cond(
        Operand::Copy(is_dec),
        Vec::new(),
        vec![Statement::WithStorage(
            key_buf,
            Ty::Term(0),
            vec![Statement::WithStorage(
                out_slot,
                Ty::Term(1),
                vec![
                    Statement::Assign(pfx_ptr, Rvalue::StaticPointer(ID_STATIC_TIMELOCK_PFX)),
                    call_fn(
                        unit,
                        ID_FN_BUILD_SEL_KEY,
                        vec![
                            Operand::Copy(pfx_ptr),
                            Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len),
                            Operand::Copy(input_ref),
                            Operand::Copy(key_buf),
                        ],
                    ),
                    call_fn(
                        unit,
                        ID_FN_READ_U256_OR_ZERO,
                        vec![
                            Operand::Copy(key_buf),
                            Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len + 4),
                            Operand::Copy(out_slot),
                        ],
                    ),
                    call_fn(is_zero, ID_FN_U256_IS_ZERO, vec![Operand::Copy(out_slot)]),
                    Statement::Cond(
                        Operand::Copy(is_zero),
                        vec![Statement::Assign(
                            result,
                            Rvalue::Operand(Operand::Constant(Ty::Bool, 0)),
                        )],
                        Vec::new(),
                    ),
                ],
            )],
        )],
    ));
    body.push(Statement::Cond(
        Operand::Copy(result),
        vec![Statement::Store(
            place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), 1),
        )],
        vec![Statement::Store(
            place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), 0),
        )],
    ));
    body.extend(pack_fixed_descriptor_stmts(0, 1, ptr64, desc));
    b.build(
        ID_FN_IS_SELECTOR_TIMELOCKED,
        "c_is_selector_timelocked",
        Ty::Int(IntTy::U64),
        body,
    )
}

/// View `c_executable_at(action: &[u8]) -> U256 (32B LE)`
fn build_executable_at_entry(exec_pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_ACTION_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let input_ref = b.local(Ty::RawPointer);
    let pfx_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let out_slot = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = vec![
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::WithStorage(
            key_buf,
            Ty::Term(0),
            vec![Statement::WithStorage(
                out_slot,
                Ty::Term(1),
                vec![
                    Statement::Assign(pfx_ptr, Rvalue::StaticPointer(ID_STATIC_EXEC_AT_PFX)),
                    call_fn(
                        unit,
                        ID_FN_BUILD_ACTION_KEY,
                        vec![
                            Operand::Copy(pfx_ptr),
                            Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len),
                            Operand::Copy(input_ref),
                            Operand::Copy(1),
                            Operand::Copy(key_buf),
                        ],
                    ),
                    call_fn(
                        unit,
                        ID_FN_READ_U256_OR_ZERO,
                        vec![
                            Operand::Copy(key_buf),
                            Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len + 32),
                            Operand::Copy(out_slot),
                        ],
                    ),
                    call_fn(
                        unit,
                        ID_FN_COPY_BYTES,
                        vec![
                            Operand::Copy(out_slot),
                            Operand::Copy(input_ref),
                            Operand::Constant(Ty::Int(IntTy::U32), 32),
                        ],
                    ),
                ],
            )],
        ),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 32, ptr64, desc));
    b.build(
        ID_FN_EXECUTABLE_AT,
        "c_executable_at",
        Ty::Int(IntTy::U64),
        body,
    )
}

/// View `c_is_pending(action: &[u8]) -> bool (1B)`
fn build_is_pending_entry(exec_pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_ACTION_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let input_ref = b.local(Ty::RawPointer);
    let pfx_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let tmp_slot = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let read_desc = b.local(Ty::Int(IntTy::U64));
    let pending = b.local(Ty::Bool);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = vec![
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(pending, Rvalue::Operand(Operand::Constant(Ty::Bool, 0))),
        Statement::WithStorage(
            key_buf,
            Ty::Term(0),
            vec![Statement::WithStorage(
                tmp_slot,
                Ty::Term(1),
                vec![
                    Statement::Assign(pfx_ptr, Rvalue::StaticPointer(ID_STATIC_EXEC_AT_PFX)),
                    call_fn(
                        unit,
                        ID_FN_BUILD_ACTION_KEY,
                        vec![
                            Operand::Copy(pfx_ptr),
                            Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len),
                            Operand::Copy(input_ref),
                            Operand::Copy(1),
                            Operand::Copy(key_buf),
                        ],
                    ),
                    Statement::Assign(
                        read_desc,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                            vec![
                                Operand::Copy(key_buf),
                                Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len + 32),
                                Operand::Copy(tmp_slot),
                                Operand::Constant(Ty::Int(IntTy::U32), 32),
                            ],
                        ),
                    ),
                    Statement::Assign(
                        pending,
                        Rvalue::Binary(
                            BinaryOp::Eq,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(read_desc),
                            Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 32),
                        ),
                    ),
                ],
            )],
        ),
        Statement::Cond(
            Operand::Copy(pending),
            vec![Statement::Store(
                place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                Operand::Constant(Ty::Int(IntTy::U8), 1),
            )],
            vec![Statement::Store(
                place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                Operand::Constant(Ty::Int(IntTy::U8), 0),
            )],
        ),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 1, ptr64, desc));
    b.build(ID_FN_IS_PENDING, "c_is_pending", Ty::Int(IntTy::U64), body)
}

/// View `c_is_abdicated(selector: [u8; 4]) -> bool (1B)`
fn build_is_abdicated_entry(abd_pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_SEL_KEY_BUF, Vec::new())],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let pfx_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let flag = b.local(Ty::Bool);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 4, bad_len);
    body.push(raw_ptr_from_u32_stmt(input_ref, 0));
    body.push(Statement::WithStorage(
        key_buf,
        Ty::Term(0),
        vec![
            Statement::Assign(pfx_ptr, Rvalue::StaticPointer(ID_STATIC_ABDICATED_PFX)),
            call_fn(
                unit,
                ID_FN_BUILD_SEL_KEY,
                vec![
                    Operand::Copy(pfx_ptr),
                    Operand::Constant(Ty::Int(IntTy::U32), abd_pfx_len),
                    Operand::Copy(input_ref),
                    Operand::Copy(key_buf),
                ],
            ),
            call_fn(
                flag,
                ID_FN_READ_BOOL_OR_FALSE,
                vec![
                    Operand::Copy(key_buf),
                    Operand::Constant(Ty::Int(IntTy::U32), abd_pfx_len + 4),
                ],
            ),
        ],
    ));
    body.push(Statement::Cond(
        Operand::Copy(flag),
        vec![Statement::Store(
            place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), 1),
        )],
        vec![Statement::Store(
            place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), 0),
        )],
    ));
    body.extend(pack_fixed_descriptor_stmts(0, 1, ptr64, desc));
    b.build(
        ID_FN_IS_ABDICATED,
        "c_is_abdicated",
        Ty::Int(IntTy::U64),
        body,
    )
}

#[derive(Clone, Copy)]
enum TimelockUpdateMode {
    Set,
    Increase,
    Decrease,
}

/// Mutators `c_set_timelock` / `c_increase_timelock` / `c_decrease_timelock`:
/// input = `selector (4B) || duration (32B LE)` (36B).
fn build_timelock_update_entry(
    fn_id: u64,
    name: &str,
    tl_pfx_len: u64,
    mode: TimelockUpdateMode,
) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_SEL_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let dur_in_ptr = b.local(Ty::RawPointer);
    let is_dec = b.local(Ty::Bool);
    let pfx_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let new_slot = b.local(Ty::RawPointer);
    let cur_slot = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let bad_dir = b.local(Ty::Bool);

    let mut body = require_len_stmts(1, 36, bad_len);
    body.push(raw_ptr_from_u32_stmt(input_ref, 0));
    body.push(call_fn(
        is_dec,
        ID_FN_IS_DECREASE_SEL,
        vec![Operand::Copy(input_ref)],
    ));
    body.push(abort_if(is_dec));

    let mut inner = vec![
        Statement::Assign(
            dur_in_ptr,
            Rvalue::AddressOf(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 4),
            )),
        ),
        call_fn(
            unit,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(dur_in_ptr),
                Operand::Copy(new_slot),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ],
        ),
        Statement::Assign(pfx_ptr, Rvalue::StaticPointer(ID_STATIC_TIMELOCK_PFX)),
        call_fn(
            unit,
            ID_FN_BUILD_SEL_KEY,
            vec![
                Operand::Copy(pfx_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len),
                Operand::Copy(input_ref),
                Operand::Copy(key_buf),
            ],
        ),
    ];

    match mode {
        TimelockUpdateMode::Set => {}
        TimelockUpdateMode::Increase => {
            inner.push(call_fn(
                unit,
                ID_FN_READ_U256_CHECKED,
                vec![
                    Operand::Copy(key_buf),
                    Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len + 4),
                    Operand::Copy(cur_slot),
                ],
            ));
            // Reject if new_duration < current
            inner.push(call_fn(
                bad_dir,
                ID_FN_U256_LT,
                vec![Operand::Copy(new_slot), Operand::Copy(cur_slot)],
            ));
            inner.push(abort_if(bad_dir));
        }
        TimelockUpdateMode::Decrease => {
            inner.push(call_fn(
                unit,
                ID_FN_READ_U256_CHECKED,
                vec![
                    Operand::Copy(key_buf),
                    Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len + 4),
                    Operand::Copy(cur_slot),
                ],
            ));
            // Reject if current < new_duration (i.e. new_duration > current)
            inner.push(call_fn(
                bad_dir,
                ID_FN_U256_LT,
                vec![Operand::Copy(cur_slot), Operand::Copy(new_slot)],
            ));
            inner.push(abort_if(bad_dir));
        }
    }

    inner.push(call_fn(
        unit,
        ID_FN_WRITE_U256,
        vec![
            Operand::Copy(key_buf),
            Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len + 4),
            Operand::Copy(new_slot),
        ],
    ));

    body.push(Statement::WithStorage(
        key_buf,
        Ty::Term(0),
        vec![Statement::WithStorage(
            new_slot,
            Ty::Term(1),
            vec![Statement::WithStorage(cur_slot, Ty::Term(1), inner)],
        )],
    ));
    body.push(Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

/// Mutator `c_submit`: input = `now (32B LE) || action (4..=2048B)`.
fn build_submit_entry(tl_pfx_len: u64, exec_pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_ACTION_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_SEL_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let too_short_in = b.local(Ty::Bool);
    let action_len = b.local(Ty::Int(IntTy::U32));
    let action_too_big = b.local(Ty::Bool);
    let action_too_small = b.local(Ty::Bool);
    let dec_too_small = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let action_ptr = b.local(Ty::RawPointer);
    let is_dec = b.local(Ty::Bool);
    let dur_sel_ptr = b.local(Ty::RawPointer);
    let pfx_exec = b.local(Ty::RawPointer);
    let pfx_tl = b.local(Ty::RawPointer);
    let exec_key = b.local(Ty::RawPointer);
    let tl_key = b.local(Ty::RawPointer);
    let now_slot = b.local(Ty::RawPointer);
    let dur_slot = b.local(Ty::RawPointer);
    let exec_slot = b.local(Ty::RawPointer);
    let already_pending = b.local(Ty::Bool);
    let unit = b.local(Ty::Unit);

    let body = vec![
        // input_len >= 32
        Statement::Assign(
            too_short_in,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        abort_if(too_short_in),
        Statement::Assign(
            action_len,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        // action_len <= MAX_ACTION_BYTES && action_len >= 4
        Statement::Assign(
            action_too_big,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U32),
                Operand::Copy(action_len),
                Operand::Constant(Ty::Int(IntTy::U32), MAX_ACTION_BYTES as u64),
            ),
        ),
        abort_if(action_too_big),
        Statement::Assign(
            action_too_small,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U32),
                Operand::Copy(action_len),
                Operand::Constant(Ty::Int(IntTy::U32), 4),
            ),
        ),
        abort_if(action_too_small),
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(
            action_ptr,
            Rvalue::AddressOf(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            )),
        ),
        call_fn(
            is_dec,
            ID_FN_IS_DECREASE_SEL,
            vec![Operand::Copy(action_ptr)],
        ),
        Statement::Assign(dur_sel_ptr, Rvalue::Operand(Operand::Copy(action_ptr))),
        Statement::Cond(
            Operand::Copy(is_dec),
            vec![
                Statement::Assign(
                    dec_too_small,
                    Rvalue::Binary(
                        BinaryOp::Lt,
                        Ty::Int(IntTy::U32),
                        Operand::Copy(action_len),
                        Operand::Constant(Ty::Int(IntTy::U32), 8),
                    ),
                ),
                abort_if(dec_too_small),
                Statement::Assign(
                    dur_sel_ptr,
                    Rvalue::AddressOf(place_u8_at(
                        action_ptr,
                        Operand::Constant(Ty::Int(IntTy::U32), 4),
                    )),
                ),
            ],
            Vec::new(),
        ),
        Statement::WithStorage(
            exec_key,
            Ty::Term(0),
            vec![Statement::WithStorage(
                tl_key,
                Ty::Term(1),
                vec![Statement::WithStorage(
                    now_slot,
                    Ty::Term(2),
                    vec![Statement::WithStorage(
                        dur_slot,
                        Ty::Term(2),
                        vec![Statement::WithStorage(
                            exec_slot,
                            Ty::Term(2),
                            vec![
                                call_fn(
                                    unit,
                                    ID_FN_COPY_BYTES,
                                    vec![
                                        Operand::Copy(input_ref),
                                        Operand::Copy(now_slot),
                                        Operand::Constant(Ty::Int(IntTy::U32), 32),
                                    ],
                                ),
                                Statement::Assign(
                                    pfx_exec,
                                    Rvalue::StaticPointer(ID_STATIC_EXEC_AT_PFX),
                                ),
                                call_fn(
                                    unit,
                                    ID_FN_BUILD_ACTION_KEY,
                                    vec![
                                        Operand::Copy(pfx_exec),
                                        Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len),
                                        Operand::Copy(action_ptr),
                                        Operand::Copy(action_len),
                                        Operand::Copy(exec_key),
                                    ],
                                ),
                                call_fn(
                                    already_pending,
                                    ID_FN_READ_PENDING_CHECKED,
                                    vec![
                                        Operand::Copy(exec_key),
                                        Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len + 32),
                                        Operand::Copy(exec_slot),
                                    ],
                                ),
                                abort_if(already_pending),
                                Statement::Assign(
                                    pfx_tl,
                                    Rvalue::StaticPointer(ID_STATIC_TIMELOCK_PFX),
                                ),
                                call_fn(
                                    unit,
                                    ID_FN_BUILD_SEL_KEY,
                                    vec![
                                        Operand::Copy(pfx_tl),
                                        Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len),
                                        Operand::Copy(dur_sel_ptr),
                                        Operand::Copy(tl_key),
                                    ],
                                ),
                                call_fn(
                                    unit,
                                    ID_FN_READ_U256_CHECKED,
                                    vec![
                                        Operand::Copy(tl_key),
                                        Operand::Constant(Ty::Int(IntTy::U32), tl_pfx_len + 4),
                                        Operand::Copy(dur_slot),
                                    ],
                                ),
                                call_fn(
                                    unit,
                                    ID_FN_U256_ADD_CHECKED,
                                    vec![
                                        Operand::Copy(now_slot),
                                        Operand::Copy(dur_slot),
                                        Operand::Copy(exec_slot),
                                    ],
                                ),
                                call_fn(
                                    unit,
                                    ID_FN_WRITE_U256,
                                    vec![
                                        Operand::Copy(exec_key),
                                        Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len + 32),
                                        Operand::Copy(exec_slot),
                                    ],
                                ),
                            ],
                        )],
                    )],
                )],
            )],
        ),
        Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
    ];
    b.build(ID_FN_SUBMIT, "c_submit", Ty::Int(IntTy::U64), body)
}

/// Mutator `c_revoke`: input = `action (0..=2048B)`.
fn build_revoke_entry(exec_pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_ACTION_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let action_too_big = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let pfx_exec = b.local(Ty::RawPointer);
    let exec_key = b.local(Ty::RawPointer);
    let tmp_slot = b.local(Ty::RawPointer);
    let is_pending = b.local(Ty::Bool);
    let unit = b.local(Ty::Unit);
    let status = b.local(Ty::Int(IntTy::U64));

    let body = vec![
        Statement::Assign(
            action_too_big,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), MAX_ACTION_BYTES as u64),
            ),
        ),
        abort_if(action_too_big),
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::WithStorage(
            exec_key,
            Ty::Term(0),
            vec![Statement::WithStorage(
                tmp_slot,
                Ty::Term(1),
                vec![
                    Statement::Assign(pfx_exec, Rvalue::StaticPointer(ID_STATIC_EXEC_AT_PFX)),
                    call_fn(
                        unit,
                        ID_FN_BUILD_ACTION_KEY,
                        vec![
                            Operand::Copy(pfx_exec),
                            Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len),
                            Operand::Copy(input_ref),
                            Operand::Copy(1),
                            Operand::Copy(exec_key),
                        ],
                    ),
                    call_fn(
                        is_pending,
                        ID_FN_READ_PENDING_CHECKED,
                        vec![
                            Operand::Copy(exec_key),
                            Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len + 32),
                            Operand::Copy(tmp_slot),
                        ],
                    ),
                    abort_unless(is_pending),
                    Statement::Assign(
                        status,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_storage_remove".to_vec()),
                            vec![
                                Operand::Copy(exec_key),
                                Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len + 32),
                            ],
                        ),
                    ),
                ],
            )],
        ),
        Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
    ];
    b.build(ID_FN_REVOKE, "c_revoke", Ty::Int(IntTy::U64), body)
}

/// Mutator `c_consume_for_execution`: input = `now (32B LE) || action (4..=2048B)`.
/// Enforces exact `VaultV2.sol::timelocked()` check order:
/// 1. `4 <= action.len() <= MAX_ACTION_BYTES`
/// 2. pending exists (`DataNotTimelocked`)
/// 3. `now >= executable_at` (`TimelockNotExpired`)
/// 4. `!abdicated[action[0..4]]` (`Abdicated`)
/// 5. deletes pending key via `rattle_storage_remove`.
fn build_consume_for_execution_entry(exec_pfx_len: u64, abd_pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_ACTION_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_SEL_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let too_short_in = b.local(Ty::Bool);
    let action_len = b.local(Ty::Int(IntTy::U32));
    let action_too_big = b.local(Ty::Bool);
    let action_too_small = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let action_ptr = b.local(Ty::RawPointer);
    let pfx_exec = b.local(Ty::RawPointer);
    let pfx_abd = b.local(Ty::RawPointer);
    let exec_key = b.local(Ty::RawPointer);
    let abd_key = b.local(Ty::RawPointer);
    let now_slot = b.local(Ty::RawPointer);
    let exec_slot = b.local(Ty::RawPointer);
    let is_pending = b.local(Ty::Bool);
    let not_expired = b.local(Ty::Bool);
    let is_abd = b.local(Ty::Bool);
    let unit = b.local(Ty::Unit);
    let status = b.local(Ty::Int(IntTy::U64));

    let body = vec![
        Statement::Assign(
            too_short_in,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        abort_if(too_short_in),
        Statement::Assign(
            action_len,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        Statement::Assign(
            action_too_big,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U32),
                Operand::Copy(action_len),
                Operand::Constant(Ty::Int(IntTy::U32), MAX_ACTION_BYTES as u64),
            ),
        ),
        abort_if(action_too_big),
        Statement::Assign(
            action_too_small,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U32),
                Operand::Copy(action_len),
                Operand::Constant(Ty::Int(IntTy::U32), 4),
            ),
        ),
        abort_if(action_too_small),
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(
            action_ptr,
            Rvalue::AddressOf(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            )),
        ),
        Statement::WithStorage(
            exec_key,
            Ty::Term(0),
            vec![Statement::WithStorage(
                abd_key,
                Ty::Term(1),
                vec![Statement::WithStorage(
                    now_slot,
                    Ty::Term(2),
                    vec![Statement::WithStorage(
                        exec_slot,
                        Ty::Term(2),
                        vec![
                            call_fn(
                                unit,
                                ID_FN_COPY_BYTES,
                                vec![
                                    Operand::Copy(input_ref),
                                    Operand::Copy(now_slot),
                                    Operand::Constant(Ty::Int(IntTy::U32), 32),
                                ],
                            ),
                            Statement::Assign(
                                pfx_exec,
                                Rvalue::StaticPointer(ID_STATIC_EXEC_AT_PFX),
                            ),
                            call_fn(
                                unit,
                                ID_FN_BUILD_ACTION_KEY,
                                vec![
                                    Operand::Copy(pfx_exec),
                                    Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len),
                                    Operand::Copy(action_ptr),
                                    Operand::Copy(action_len),
                                    Operand::Copy(exec_key),
                                ],
                            ),
                            call_fn(
                                is_pending,
                                ID_FN_READ_PENDING_CHECKED,
                                vec![
                                    Operand::Copy(exec_key),
                                    Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len + 32),
                                    Operand::Copy(exec_slot),
                                ],
                            ),
                            abort_unless(is_pending),
                            // Reject if now < exec_at
                            call_fn(
                                not_expired,
                                ID_FN_U256_LT,
                                vec![Operand::Copy(now_slot), Operand::Copy(exec_slot)],
                            ),
                            abort_if(not_expired),
                            Statement::Assign(
                                pfx_abd,
                                Rvalue::StaticPointer(ID_STATIC_ABDICATED_PFX),
                            ),
                            call_fn(
                                unit,
                                ID_FN_BUILD_SEL_KEY,
                                vec![
                                    Operand::Copy(pfx_abd),
                                    Operand::Constant(Ty::Int(IntTy::U32), abd_pfx_len),
                                    Operand::Copy(action_ptr),
                                    Operand::Copy(abd_key),
                                ],
                            ),
                            call_fn(
                                is_abd,
                                ID_FN_READ_BOOL_CHECKED,
                                vec![
                                    Operand::Copy(abd_key),
                                    Operand::Constant(Ty::Int(IntTy::U32), abd_pfx_len + 4),
                                ],
                            ),
                            abort_if(is_abd),
                            Statement::Assign(
                                status,
                                Rvalue::Intrinsic(
                                    Intrinsic::SystemCall(b"rattle_storage_remove".to_vec()),
                                    vec![
                                        Operand::Copy(exec_key),
                                        Operand::Constant(Ty::Int(IntTy::U32), exec_pfx_len + 32),
                                    ],
                                ),
                            ),
                        ],
                    )],
                )],
            )],
        ),
        Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
    ];
    b.build(
        ID_FN_CONSUME_FOR_EXECUTION,
        "c_consume_for_execution",
        Ty::Int(IntTy::U64),
        body,
    )
}

/// Mutator `c_abdicate`: input = `selector (4B)`.
fn build_abdicate_entry(abd_pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_SEL_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_BOOL_BUF, Vec::new()),
        ],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let pfx_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let val_buf = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let status = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 4, bad_len);
    body.push(raw_ptr_from_u32_stmt(input_ref, 0));
    body.push(Statement::WithStorage(
        key_buf,
        Ty::Term(0),
        vec![Statement::WithStorage(
            val_buf,
            Ty::Term(1),
            vec![
                Statement::Assign(pfx_ptr, Rvalue::StaticPointer(ID_STATIC_ABDICATED_PFX)),
                call_fn(
                    unit,
                    ID_FN_BUILD_SEL_KEY,
                    vec![
                        Operand::Copy(pfx_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), abd_pfx_len),
                        Operand::Copy(input_ref),
                        Operand::Copy(key_buf),
                    ],
                ),
                Statement::Store(
                    place_u8_at(val_buf, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                    Operand::Constant(Ty::Int(IntTy::U8), 1),
                ),
                Statement::Assign(
                    status,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                        vec![
                            Operand::Copy(key_buf),
                            Operand::Constant(Ty::Int(IntTy::U32), abd_pfx_len + 4),
                            Operand::Copy(val_buf),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
                        ],
                    ),
                ),
            ],
        )],
    ));
    body.push(Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)));
    b.build(ID_FN_ABDICATE, "c_abdicate", Ty::Int(IntTy::U64), body)
}

// ============================================================================
// Lowering, validation, and runtime helpers
// ============================================================================

struct LoweredTimelockSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    function_count: usize,
    export_count: usize,
    code_bytes: usize,
    static_count: usize,
    timelock_key_len: usize,
    abdicated_key_len: usize,
    exec_at_key_len: usize,
}

fn sel_map_key_prefix(field: &str) -> Vec<u8> {
    let probe = map_key(timelock::MODULE, field, &[0u8; 4]);
    assert_eq!(&probe[probe.len() - 4..], &[0u8; 4]);
    probe[..probe.len() - 4].to_vec()
}

fn action_key_prefix(field: &str) -> Vec<u8> {
    let probe = action_key(timelock::MODULE, field, b"");
    assert_eq!(&probe[probe.len() - 32..], &keccak256(b""));
    probe[..probe.len() - 32].to_vec()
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

fn build_lowered_timelock_slice() -> LoweredTimelockSlice {
    let pfx_tl = sel_map_key_prefix("timelock");
    let pfx_abd = sel_map_key_prefix("abdicated");
    let pfx_exec = action_key_prefix("executable_at");

    let (ty_tl, st_tl) = bytes_static_decls(
        ID_TYPE_STATIC_TIMELOCK_PFX,
        ID_STATIC_TIMELOCK_PFX,
        "pfx_timelock",
        &pfx_tl,
    );
    let (ty_abd, st_abd) = bytes_static_decls(
        ID_TYPE_STATIC_ABDICATED_PFX,
        ID_STATIC_ABDICATED_PFX,
        "pfx_abdicated",
        &pfx_abd,
    );
    let (ty_exec, st_exec) = bytes_static_decls(
        ID_TYPE_STATIC_EXEC_AT_PFX,
        ID_STATIC_EXEC_AT_PFX,
        "pfx_executable_at",
        &pfx_exec,
    );

    let declarations = vec![
        u256_slot_decl(ID_TYPE_U256_SLOT, "U256Slot"),
        byte_buf_decl(ID_TYPE_BOOL_BUF, "BoolBuf", 1),
        byte_buf_decl(ID_TYPE_SEL_KEY_BUF, "SelKeyBuf", 48),
        byte_buf_decl(ID_TYPE_ACTION_KEY_BUF, "ActionKeyBuf", 80),
        ty_tl,
        st_tl,
        ty_abd,
        st_abd,
        ty_exec,
        st_exec,
    ];

    let tl_pfx_len = pfx_tl.len() as u64;
    let abd_pfx_len = pfx_abd.len() as u64;
    let exec_pfx_len = pfx_exec.len() as u64;

    let program = MirProgram {
        functions: vec![
            // 12 roots
            build_timelock_entry(tl_pfx_len),
            build_is_selector_timelocked_entry(tl_pfx_len),
            build_executable_at_entry(exec_pfx_len),
            build_is_pending_entry(exec_pfx_len),
            build_is_abdicated_entry(abd_pfx_len),
            build_timelock_update_entry(
                ID_FN_SET_TIMELOCK,
                "c_set_timelock",
                tl_pfx_len,
                TimelockUpdateMode::Set,
            ),
            build_timelock_update_entry(
                ID_FN_INCREASE_TIMELOCK,
                "c_increase_timelock",
                tl_pfx_len,
                TimelockUpdateMode::Increase,
            ),
            build_timelock_update_entry(
                ID_FN_DECREASE_TIMELOCK,
                "c_decrease_timelock",
                tl_pfx_len,
                TimelockUpdateMode::Decrease,
            ),
            build_submit_entry(tl_pfx_len, exec_pfx_len),
            build_revoke_entry(exec_pfx_len),
            build_consume_for_execution_entry(exec_pfx_len, abd_pfx_len),
            build_abdicate_entry(abd_pfx_len),
            // 13 helpers
            build_copy_bytes_helper(),
            build_sel_key_helper(),
            build_action_key_helper(),
            build_is_decrease_sel_helper(),
            build_read_u256_checked_helper(),
            build_read_u256_or_zero_helper(),
            build_read_pending_checked_helper(),
            build_write_u256_helper(),
            build_u256_is_zero_helper(),
            build_u256_lt_helper(),
            build_u256_add_checked_helper(),
            build_read_bool_checked_helper(),
            build_read_bool_or_false_helper(),
        ],
        declarations,
        roots: vec![
            ID_FN_TIMELOCK,
            ID_FN_IS_SELECTOR_TIMELOCKED,
            ID_FN_EXECUTABLE_AT,
            ID_FN_IS_PENDING,
            ID_FN_IS_ABDICATED,
            ID_FN_SET_TIMELOCK,
            ID_FN_INCREASE_TIMELOCK,
            ID_FN_DECREASE_TIMELOCK,
            ID_FN_SUBMIT,
            ID_FN_REVOKE,
            ID_FN_CONSUME_FOR_EXECUTION,
            ID_FN_ABDICATE,
        ],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("Morpho timelock MIR lowers");
    assert_eq!(lowered.image.functions.len(), 25);
    assert_eq!(
        lowered.entry_points,
        vec![
            FN_ABDICATE_IDX,
            FN_CONSUME_FOR_EXECUTION_IDX,
            FN_DECREASE_TIMELOCK_IDX,
            FN_EXECUTABLE_AT_IDX,
            FN_INCREASE_TIMELOCK_IDX,
            FN_IS_ABDICATED_IDX,
            FN_IS_PENDING_IDX,
            FN_IS_SELECTOR_TIMELOCKED_IDX,
            FN_REVOKE_IDX,
            FN_SET_TIMELOCK_IDX,
            FN_SUBMIT_IDX,
            FN_TIMELOCK_IDX,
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
    assert!(contains_syscall(
        &lowered.image.code,
        v1::STORAGE_REMOVE as u16
    ));
    assert!(contains_syscall(&lowered.image.code, v1::KECCAK256 as u16));
    assert!(!contains_syscall(&lowered.image.code, v1::EMIT_LOG as u16));
    assert!(!contains_syscall(&lowered.image.code, v1::MULDIV256 as u16));
    assert!(!contains_syscall(&lowered.image.code, v1::ECRECOVER as u16));

    lowered.image.exports = vec![
        ExportEntry {
            selector_id: SEL_TIMELOCK,
            func_idx: FN_TIMELOCK_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_IS_SELECTOR_TIMELOCKED,
            func_idx: FN_IS_SELECTOR_TIMELOCKED_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_EXECUTABLE_AT,
            func_idx: FN_EXECUTABLE_AT_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_IS_PENDING,
            func_idx: FN_IS_PENDING_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_IS_ABDICATED,
            func_idx: FN_IS_ABDICATED_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_SET_TIMELOCK,
            func_idx: FN_SET_TIMELOCK_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_INCREASE_TIMELOCK,
            func_idx: FN_INCREASE_TIMELOCK_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_DECREASE_TIMELOCK,
            func_idx: FN_DECREASE_TIMELOCK_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_SUBMIT,
            func_idx: FN_SUBMIT_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_REVOKE,
            func_idx: FN_REVOKE_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_CONSUME_FOR_EXECUTION,
            func_idx: FN_CONSUME_FOR_EXECUTION_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_ABDICATE,
            func_idx: FN_ABDICATE_IDX,
            flags: 0,
        },
    ];

    let bytecode = lowered.encode();
    let validated = vm_interp::validate_bytecode(&bytecode)
        .expect("lowered timelock .rvm must pass vm_interp::validate_bytecode");
    assert_eq!(validated.exports().len(), 12);
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered timelock .rvm must pass vm_interp::validate_bytecode_manifest_free");

    let expected_exports = [
        (SEL_TIMELOCK, FN_TIMELOCK_IDX, true),
        (
            SEL_IS_SELECTOR_TIMELOCKED,
            FN_IS_SELECTOR_TIMELOCKED_IDX,
            true,
        ),
        (SEL_EXECUTABLE_AT, FN_EXECUTABLE_AT_IDX, true),
        (SEL_IS_PENDING, FN_IS_PENDING_IDX, true),
        (SEL_IS_ABDICATED, FN_IS_ABDICATED_IDX, true),
        (SEL_SET_TIMELOCK, FN_SET_TIMELOCK_IDX, false),
        (SEL_INCREASE_TIMELOCK, FN_INCREASE_TIMELOCK_IDX, false),
        (SEL_DECREASE_TIMELOCK, FN_DECREASE_TIMELOCK_IDX, false),
        (SEL_SUBMIT, FN_SUBMIT_IDX, false),
        (SEL_REVOKE, FN_REVOKE_IDX, false),
        (
            SEL_CONSUME_FOR_EXECUTION,
            FN_CONSUME_FOR_EXECUTION_IDX,
            false,
        ),
        (SEL_ABDICATE, FN_ABDICATE_IDX, false),
    ];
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

    let program_id = canonical_bytecode_hash(&bytecode).expect("canonical bytecode hash");
    LoweredTimelockSlice {
        bytecode,
        program_id,
        function_count: lowered.image.functions.len(),
        export_count: lowered.image.exports.len(),
        code_bytes: lowered.image.code.len(),
        static_count: lowered.image.statics.len(),
        timelock_key_len: pfx_tl.len() + 4,
        abdicated_key_len: pfx_abd.len() + 4,
        exec_at_key_len: pfx_exec.len() + 32,
    }
}

fn encode_sel_u256(selector: [u8; 4], value: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&value.to_le_bytes());
    out
}

fn encode_now_action(now: U256, action: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + action.len());
    out.extend_from_slice(&now.to_le_bytes());
    out.extend_from_slice(action);
    out
}

fn encode_action(selector: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&selector);
    out.extend_from_slice(payload);
    out
}

fn encode_decrease_timelock_call(target_selector: [u8; 4], new_duration: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&DECREASE_TIMELOCK_SELECTOR);
    out.extend_from_slice(&target_selector);
    out.extend_from_slice(&[0u8; 28]);
    out.extend_from_slice(&new_duration.to_be_bytes());
    out
}

fn run_vm_raw_entry(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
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

fn exec_mutating_on_host(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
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

fn tx_mutate(
    slice: &LoweredTimelockSlice,
    kv: &Rc<RefCell<KvState>>,
    entry_fn: u32,
    raw_input: &[u8],
) -> Result<Gas, (ErrorCode, Gas)> {
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
    let (ret, gas) = exec_mutating_on_host(
        &slice.bytecode,
        &mut host,
        entry_fn,
        raw_input,
        VM_GAS_BUDGET,
    )?;
    assert!(ret.is_empty(), "mutating timelock calls return empty bytes");
    Ok(gas)
}

fn tx_view_u256(
    slice: &LoweredTimelockSlice,
    kv: &Rc<RefCell<KvState>>,
    entry_fn: u32,
    raw_input: &[u8],
) -> (U256, Gas) {
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
    let (bytes, gas) = run_vm_raw_entry(
        &slice.bytecode,
        &mut host,
        entry_fn,
        raw_input,
        VM_GAS_BUDGET,
    )
    .expect("u256 view");
    let raw: [u8; 32] = bytes.as_slice().try_into().expect("32-byte LE u256");
    (U256::from_le_bytes(raw), gas)
}

fn tx_view_bool(
    slice: &LoweredTimelockSlice,
    kv: &Rc<RefCell<KvState>>,
    entry_fn: u32,
    raw_input: &[u8],
) -> (bool, Gas) {
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
    let (bytes, gas) = run_vm_raw_entry(
        &slice.bytecode,
        &mut host,
        entry_fn,
        raw_input,
        VM_GAS_BUDGET,
    )
    .expect("bool view");
    assert_eq!(bytes.len(), 1);
    assert!(bytes[0] <= 1);
    (bytes[0] == 1, gas)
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
        "lowered VM storage must match native timelock oracle byte-for-byte"
    );
}

// ============================================================================
// Tests (5 focused, non-vacuous tests)
// ============================================================================

#[test]
fn lowered_timelock_container_validates_selectors_defaults_and_authority_isolation() {
    let slice = build_lowered_timelock_slice();
    eprintln!(
        "timelock .rvm metrics: total_bytes={} code_bytes={} functions={} exports={} statics={} key_lens=(tl={}, abd={}, exec={})",
        slice.bytecode.len(),
        slice.code_bytes,
        slice.function_count,
        slice.export_count,
        slice.static_count,
        slice.timelock_key_len,
        slice.abdicated_key_len,
        slice.exec_at_key_len,
    );
    assert_eq!(slice.bytecode.len(), PINNED_RVM_BYTES);
    assert_eq!(slice.code_bytes, PINNED_CODE_BYTES);
    assert_eq!(slice.function_count, 25);
    assert_eq!(slice.export_count, 12);
    assert_eq!(slice.static_count, 3);

    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    // Seed an authority-namespace entry to prove timelock mutations never touch authority keys.
    let auth_owner_key = scalar_key(authority::MODULE, "owner");
    let auth_owner = [0x42u8; 20];
    put_address(&mut view, &auth_owner_key, auth_owner).unwrap();
    put_address(&mut oracle, &auth_owner_key, auth_owner).unwrap();

    let action = encode_action(SEL_SET_ALLOCATOR, &[0x01; 64]);

    // Defaults match native oracle on fresh storage.
    let (tl_vm, _) = tx_view_u256(&slice, &kv, FN_TIMELOCK_IDX, &SEL_SET_ALLOCATOR);
    assert_eq!(tl_vm, timelock::timelock(&oracle, SEL_SET_ALLOCATOR));
    assert_eq!(tl_vm, U256::ZERO);

    let (tl_dec_vm, _) = tx_view_u256(&slice, &kv, FN_TIMELOCK_IDX, &DECREASE_TIMELOCK_SELECTOR);
    assert_eq!(
        tl_dec_vm,
        timelock::timelock(&oracle, DECREASE_TIMELOCK_SELECTOR)
    );
    assert_eq!(tl_dec_vm, U256::ZERO);

    let (sel_tl_vm, _) = tx_view_bool(
        &slice,
        &kv,
        FN_IS_SELECTOR_TIMELOCKED_IDX,
        &SEL_SET_ALLOCATOR,
    );
    assert_eq!(
        sel_tl_vm,
        timelock::is_selector_timelocked(&oracle, SEL_SET_ALLOCATOR)
    );
    assert!(!sel_tl_vm);

    let (dec_tl_vm, _) = tx_view_bool(
        &slice,
        &kv,
        FN_IS_SELECTOR_TIMELOCKED_IDX,
        &DECREASE_TIMELOCK_SELECTOR,
    );
    assert_eq!(
        dec_tl_vm,
        timelock::is_selector_timelocked(&oracle, DECREASE_TIMELOCK_SELECTOR)
    );
    assert!(dec_tl_vm);

    let (exec_vm, _) = tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &action);
    assert_eq!(exec_vm, timelock::executable_at(&oracle, &action));
    assert_eq!(exec_vm, U256::ZERO);

    let (pend_vm, _) = tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &action);
    assert_eq!(pend_vm, timelock::is_pending(&oracle, &action));
    assert!(!pend_vm);

    let (abd_vm, _) = tx_view_bool(&slice, &kv, FN_IS_ABDICATED_IDX, &SEL_SET_ALLOCATOR);
    assert_eq!(abd_vm, timelock::is_abdicated(&oracle, SEL_SET_ALLOCATOR));
    assert!(!abd_vm);

    // Execute mutators directly through Interpreter + NearHost and verify authority key is untouched.
    tx_mutate(
        &slice,
        &kv,
        FN_SET_TIMELOCK_IDX,
        &encode_sel_u256(SEL_SET_ALLOCATOR, U256::from_u64(3_600)),
    )
    .expect("set_timelock");
    timelock::set_timelock(&mut oracle, SEL_SET_ALLOCATOR, U256::from_u64(3_600)).unwrap();

    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(U256::from_u64(1_000), &action),
    )
    .expect("submit");
    timelock::submit(&mut oracle, &action, U256::from_u64(1_000)).unwrap();

    tx_mutate(&slice, &kv, FN_ABDICATE_IDX, &SEL_REMOVE_ADAPTER).expect("abdicate");
    timelock::abdicate(&mut oracle, SEL_REMOVE_ADAPTER).unwrap();

    assert_eq!(view.get(&auth_owner_key), Some(auth_owner.to_vec()));
    assert_storage_parity(&view, &oracle);
}

#[test]
fn happy_lifecycle_exact_calldata_isolation_padding_and_expiry_boundaries() {
    let slice = build_lowered_timelock_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    let action = encode_action(SEL_SET_ALLOCATOR, &[0x01; 64]);

    // Unsubmitted consume fails DataNotTimelocked.
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_CONSUME_FOR_EXECUTION_IDX,
            &encode_now_action(U256::from_u64(100), &action),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::consume_for_execution(&mut oracle, &action, U256::from_u64(100)),
        Err(VaultError::DataNotTimelocked)
    );

    // Configure 3600s timelock via increase_timelock (equal no-op, strictly smaller rejected).
    tx_mutate(
        &slice,
        &kv,
        FN_INCREASE_TIMELOCK_IDX,
        &encode_sel_u256(SEL_SET_ALLOCATOR, U256::from_u64(3_600)),
    )
    .expect("increase_timelock");
    timelock::increase_timelock(&mut oracle, SEL_SET_ALLOCATOR, U256::from_u64(3_600)).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_INCREASE_TIMELOCK_IDX,
        &encode_sel_u256(SEL_SET_ALLOCATOR, U256::from_u64(3_600)),
    )
    .expect("equal increase_timelock allowed");
    timelock::increase_timelock(&mut oracle, SEL_SET_ALLOCATOR, U256::from_u64(3_600)).unwrap();

    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_INCREASE_TIMELOCK_IDX,
            &encode_sel_u256(SEL_SET_ALLOCATOR, U256::from_u64(3_599)),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::increase_timelock(&mut oracle, SEL_SET_ALLOCATOR, U256::from_u64(3_599)),
        Err(VaultError::TimelockNotIncreasing)
    );
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_DECREASE_TIMELOCK_IDX,
            &encode_sel_u256(SEL_SET_ALLOCATOR, U256::from_u64(3_601)),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::decrease_timelock(&mut oracle, SEL_SET_ALLOCATOR, U256::from_u64(3_601)),
        Err(VaultError::TimelockNotDecreasing)
    );
    assert!(
        tx_view_bool(
            &slice,
            &kv,
            FN_IS_SELECTOR_TIMELOCKED_IDX,
            &SEL_SET_ALLOCATOR
        )
        .0
    );

    // Submit at t = 1000 -> executable_at = 4600.
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(U256::from_u64(1_000), &action),
    )
    .expect("submit");
    timelock::submit(&mut oracle, &action, U256::from_u64(1_000)).unwrap();
    assert!(tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &action).0);
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &action).0,
        U256::from_u64(4_600)
    );
    assert_storage_parity(&view, &oracle);

    // Duplicate submit rejected without moving executable_at.
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_SUBMIT_IDX,
            &encode_now_action(U256::from_u64(2_000), &action),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::submit(&mut oracle, &action, U256::from_u64(2_000)),
        Err(VaultError::DataAlreadyPending)
    );
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &action).0,
        U256::from_u64(4_600)
    );

    // Exact calldata isolation: 1-bit flip, extra trailing 0x00 padding, different selector.
    let mut bit_flipped = action.clone();
    bit_flipped[67] ^= 0x01;
    let mut extra_zero_pad = action.clone();
    extra_zero_pad.push(0x00);
    let diff_selector = encode_action(SEL_ADD_ADAPTER, &[0x01; 64]);
    for other in [&bit_flipped, &extra_zero_pad, &diff_selector] {
        assert!(!tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, other).0);
        assert_eq!(
            tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, other).0,
            U256::ZERO
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_CONSUME_FOR_EXECUTION_IDX,
                &encode_now_action(U256::from_u64(5_000), other),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::consume_for_execution(&mut oracle, other, U256::from_u64(5_000)),
            Err(VaultError::DataNotTimelocked)
        );
        assert_eq!(
            tx_mutate(&slice, &kv, FN_REVOKE_IDX, other).unwrap_err().0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::revoke(&mut oracle, other),
            Err(VaultError::DataNotTimelocked)
        );
    }

    // Expiry boundary: before (4599) fails, exact (4600) consumes, replay fails.
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_CONSUME_FOR_EXECUTION_IDX,
            &encode_now_action(U256::from_u64(4_599), &action),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::consume_for_execution(&mut oracle, &action, U256::from_u64(4_599)),
        Err(VaultError::TimelockNotExpired)
    );
    assert!(tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &action).0);

    tx_mutate(
        &slice,
        &kv,
        FN_CONSUME_FOR_EXECUTION_IDX,
        &encode_now_action(U256::from_u64(4_600), &action),
    )
    .expect("exact expiry consume");
    timelock::consume_for_execution(&mut oracle, &action, U256::from_u64(4_600)).unwrap();
    assert!(!tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &action).0);
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &action).0,
        U256::ZERO
    );
    assert_storage_parity(&view, &oracle);

    // Replay rejected immediately; re-submit and consume strictly after expiry succeeds.
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_CONSUME_FOR_EXECUTION_IDX,
            &encode_now_action(U256::from_u64(4_600), &action),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::consume_for_execution(&mut oracle, &action, U256::from_u64(4_600)),
        Err(VaultError::DataNotTimelocked)
    );

    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(U256::from_u64(5_000), &action),
    )
    .expect("resubmit");
    timelock::submit(&mut oracle, &action, U256::from_u64(5_000)).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_CONSUME_FOR_EXECUTION_IDX,
        &encode_now_action(U256::from_u64(10_000), &action),
    )
    .expect("after expiry consume");
    timelock::consume_for_execution(&mut oracle, &action, U256::from_u64(10_000)).unwrap();
    assert_storage_parity(&view, &oracle);

    // Zero duration with synthetic now == 0 tracks pending cleanly without sentinel clash.
    let zero_action = encode_action(SEL_ADD_ADAPTER, &[0x44; 16]);
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(U256::ZERO, &zero_action),
    )
    .expect("zero-now submit");
    timelock::submit(&mut oracle, &zero_action, U256::ZERO).unwrap();
    assert!(tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &zero_action).0);
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &zero_action).0,
        U256::ZERO
    );
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_SUBMIT_IDX,
            &encode_now_action(U256::ZERO, &zero_action),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::submit(&mut oracle, &zero_action, U256::ZERO),
        Err(VaultError::DataAlreadyPending)
    );
    tx_mutate(
        &slice,
        &kv,
        FN_CONSUME_FOR_EXECUTION_IDX,
        &encode_now_action(U256::ZERO, &zero_action),
    )
    .expect("zero-now consume");
    timelock::consume_for_execution(&mut oracle, &zero_action, U256::ZERO).unwrap();
    assert!(!tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &zero_action).0);

    // Action length boundaries: < 4 rejected on submit/consume; MAX_ACTION_BYTES accepted; +1 rejected.
    for short_len in 0..4 {
        let short = vec![0xAB; short_len];
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SUBMIT_IDX,
                &encode_now_action(U256::from_u64(1), &short),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::submit(&mut oracle, &short, U256::from_u64(1)),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_CONSUME_FOR_EXECUTION_IDX,
                &encode_now_action(U256::from_u64(1), &short),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::consume_for_execution(&mut oracle, &short, U256::from_u64(1)),
            Err(VaultError::InvalidInput)
        );
    }
    assert_eq!(
        tx_mutate(&slice, &kv, FN_REVOKE_IDX, &[]).unwrap_err().0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::revoke(&mut oracle, &[]),
        Err(VaultError::DataNotTimelocked)
    );

    let mut max_ok = vec![0x33; MAX_ACTION_BYTES];
    max_ok[0..4].copy_from_slice(&SEL_ADD_ADAPTER);
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(U256::from_u64(700), &max_ok),
    )
    .expect("MAX_ACTION_BYTES submit");
    timelock::submit(&mut oracle, &max_ok, U256::from_u64(700)).unwrap();
    assert!(tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &max_ok).0);
    tx_mutate(&slice, &kv, FN_REVOKE_IDX, &max_ok).expect("MAX_ACTION_BYTES revoke");
    timelock::revoke(&mut oracle, &max_ok).unwrap();

    let mut too_big = vec![0x33; MAX_ACTION_BYTES + 1];
    too_big[0..4].copy_from_slice(&SEL_ADD_ADAPTER);
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_SUBMIT_IDX,
            &encode_now_action(U256::from_u64(700), &too_big),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::submit(&mut oracle, &too_big, U256::from_u64(700)),
        Err(VaultError::InvalidInput)
    );
    assert_eq!(
        tx_mutate(&slice, &kv, FN_REVOKE_IDX, &too_big)
            .unwrap_err()
            .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::revoke(&mut oracle, &too_big),
        Err(VaultError::InvalidInput)
    );
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_CONSUME_FOR_EXECUTION_IDX,
            &encode_now_action(U256::from_u64(700), &too_big),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::consume_for_execution(&mut oracle, &too_big, U256::from_u64(700)),
        Err(VaultError::InvalidInput)
    );
    assert_storage_parity(&view, &oracle);
}

#[test]
fn decrease_timelock_target_selector_delay_revocation_and_abdication_order() {
    let slice = build_lowered_timelock_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    // DECREASE_TIMELOCK_SELECTOR rejected by set/increase/decrease_timelock.
    for (entry_fn, duration) in [
        (FN_SET_TIMELOCK_IDX, U256::from_u64(10)),
        (FN_INCREASE_TIMELOCK_IDX, U256::ZERO),
        (FN_DECREASE_TIMELOCK_IDX, U256::ZERO),
    ] {
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                entry_fn,
                &encode_sel_u256(DECREASE_TIMELOCK_SELECTOR, duration),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
    }
    assert_eq!(
        timelock::set_timelock(&mut oracle, DECREASE_TIMELOCK_SELECTOR, U256::from_u64(10)),
        Err(VaultError::AutomaticallyTimelocked)
    );
    assert_eq!(
        timelock::increase_timelock(&mut oracle, DECREASE_TIMELOCK_SELECTOR, U256::ZERO),
        Err(VaultError::AutomaticallyTimelocked)
    );
    assert_eq!(
        timelock::decrease_timelock(&mut oracle, DECREASE_TIMELOCK_SELECTOR, U256::ZERO),
        Err(VaultError::AutomaticallyTimelocked)
    );

    // Special decreaseTimelock rule: delay comes from target selector in action[4..8].
    let seven_days = U256::from_u64(7 * 86_400);
    let one_day = U256::from_u64(86_400);
    tx_mutate(
        &slice,
        &kv,
        FN_INCREASE_TIMELOCK_IDX,
        &encode_sel_u256(SEL_ADD_ADAPTER, seven_days),
    )
    .expect("set 7d");
    timelock::increase_timelock(&mut oracle, SEL_ADD_ADAPTER, seven_days).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_INCREASE_TIMELOCK_IDX,
        &encode_sel_u256(SEL_REMOVE_ADAPTER, one_day),
    )
    .expect("set 1d");
    timelock::increase_timelock(&mut oracle, SEL_REMOVE_ADAPTER, one_day).unwrap();

    // Short decreaseTimelock actions (4..7 bytes) rejected on submit.
    for extra in 0..4 {
        let mut short_dec = Vec::with_capacity(4 + extra);
        short_dec.extend_from_slice(&DECREASE_TIMELOCK_SELECTOR);
        short_dec.extend(std::iter::repeat_n(0x11, extra));
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SUBMIT_IDX,
                &encode_now_action(U256::from_u64(10_000), &short_dec),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::submit(&mut oracle, &short_dec, U256::from_u64(10_000)),
            Err(VaultError::InvalidInput)
        );
    }

    let now = U256::from_u64(10_000);
    let call_add = encode_decrease_timelock_call(SEL_ADD_ADAPTER, one_day);
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(now, &call_add),
    )
    .expect("submit decreaseTimelock");
    timelock::submit(&mut oracle, &call_add, now).unwrap();
    let expected_exec = now.checked_add(seven_days).unwrap();
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &call_add).0,
        expected_exec
    );

    // Fails after 1d and at 7d - 1s; succeeds at exactly 7d, then decreases timelock.
    for early in [
        now.checked_add(one_day).unwrap(),
        expected_exec.checked_sub(U256::ONE).unwrap(),
    ] {
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_CONSUME_FOR_EXECUTION_IDX,
                &encode_now_action(early, &call_add),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::consume_for_execution(&mut oracle, &call_add, early),
            Err(VaultError::TimelockNotExpired)
        );
    }
    tx_mutate(
        &slice,
        &kv,
        FN_CONSUME_FOR_EXECUTION_IDX,
        &encode_now_action(expected_exec, &call_add),
    )
    .expect("consume decreaseTimelock");
    timelock::consume_for_execution(&mut oracle, &call_add, expected_exec).unwrap();

    tx_mutate(
        &slice,
        &kv,
        FN_DECREASE_TIMELOCK_IDX,
        &encode_sel_u256(SEL_ADD_ADAPTER, one_day),
    )
    .expect("decrease_timelock");
    timelock::decrease_timelock(&mut oracle, SEL_ADD_ADAPTER, one_day).unwrap();
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_TIMELOCK_IDX, &SEL_ADD_ADAPTER).0,
        one_day
    );

    // Minimal 8-byte decreaseTimelock payload uses target selector's delay, and
    // increasing target's timelock later does not retroactively shift executable_at.
    let mut compact_dec = Vec::with_capacity(8);
    compact_dec.extend_from_slice(&DECREASE_TIMELOCK_SELECTOR);
    compact_dec.extend_from_slice(&SEL_REMOVE_ADAPTER);
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(now, &compact_dec),
    )
    .expect("compact 8B decreaseTimelock submit");
    timelock::submit(&mut oracle, &compact_dec, now).unwrap();
    let compact_exec = now.checked_add(one_day).unwrap();
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &compact_dec).0,
        compact_exec
    );
    tx_mutate(
        &slice,
        &kv,
        FN_INCREASE_TIMELOCK_IDX,
        &encode_sel_u256(SEL_REMOVE_ADAPTER, seven_days),
    )
    .expect("increase after submit");
    timelock::increase_timelock(&mut oracle, SEL_REMOVE_ADAPTER, seven_days).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_CONSUME_FOR_EXECUTION_IDX,
        &encode_now_action(compact_exec, &compact_dec),
    )
    .expect("consume compact at original executable_at");
    timelock::consume_for_execution(&mut oracle, &compact_dec, compact_exec).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_TIMELOCK_IDX,
        &encode_sel_u256(SEL_REMOVE_ADAPTER, one_day),
    )
    .expect("restore 1d");
    timelock::set_timelock(&mut oracle, SEL_REMOVE_ADAPTER, one_day).unwrap();

    // Self-targeting decreaseTimelock gets delay 0 (timelock[DECREASE_TIMELOCK_SELECTOR] == 0).
    let self_target = encode_decrease_timelock_call(DECREASE_TIMELOCK_SELECTOR, U256::ZERO);
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(now, &self_target),
    )
    .expect("self-target submit");
    timelock::submit(&mut oracle, &self_target, now).unwrap();
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &self_target).0,
        now
    );

    // Revocation removes pending entry, rejects double revoke, and allows re-submit.
    tx_mutate(&slice, &kv, FN_REVOKE_IDX, &self_target).expect("revoke");
    timelock::revoke(&mut oracle, &self_target).unwrap();
    assert!(!tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &self_target).0);
    assert_eq!(
        tx_mutate(&slice, &kv, FN_REVOKE_IDX, &self_target)
            .unwrap_err()
            .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::revoke(&mut oracle, &self_target),
        Err(VaultError::DataNotTimelocked)
    );
    assert_storage_parity(&view, &oracle);

    // Abdication: idempotent, submit still allowed, consume checks pending -> expiry -> abdicated.
    let abd_action = encode_action(SEL_SET_ALLOCATOR, &[0x22; 32]);
    tx_mutate(
        &slice,
        &kv,
        FN_SET_TIMELOCK_IDX,
        &encode_sel_u256(SEL_SET_ALLOCATOR, U256::from_u64(100)),
    )
    .expect("set 100s");
    timelock::set_timelock(&mut oracle, SEL_SET_ALLOCATOR, U256::from_u64(100)).unwrap();

    tx_mutate(&slice, &kv, FN_ABDICATE_IDX, &SEL_SET_ALLOCATOR).expect("abdicate");
    timelock::abdicate(&mut oracle, SEL_SET_ALLOCATOR).unwrap();
    tx_mutate(&slice, &kv, FN_ABDICATE_IDX, &SEL_SET_ALLOCATOR).expect("abdicate idempotent");
    timelock::abdicate(&mut oracle, SEL_SET_ALLOCATOR).unwrap();
    assert!(tx_view_bool(&slice, &kv, FN_IS_ABDICATED_IDX, &SEL_SET_ALLOCATOR).0);

    // Submit on abdicated selector succeeds; consume fails before and at expiry without clearing pending.
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(U256::from_u64(1_000), &abd_action),
    )
    .expect("submit abdicated selector");
    timelock::submit(&mut oracle, &abd_action, U256::from_u64(1_000)).unwrap();
    for t in [1_050u64, 1_100] {
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_CONSUME_FOR_EXECUTION_IDX,
                &encode_now_action(U256::from_u64(t), &abd_action),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        let expected_err = if t < 1_100 {
            VaultError::TimelockNotExpired
        } else {
            VaultError::Abdicated
        };
        assert_eq!(
            timelock::consume_for_execution(&mut oracle, &abd_action, U256::from_u64(t)),
            Err(expected_err)
        );
        assert!(tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &abd_action).0);
    }

    // Pending abdicated action can still be revoked.
    tx_mutate(&slice, &kv, FN_REVOKE_IDX, &abd_action).expect("revoke abdicated pending");
    timelock::revoke(&mut oracle, &abd_action).unwrap();
    assert!(!tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &abd_action).0);

    // Abdicating DECREASE_TIMELOCK_SELECTOR blocks its execution.
    let dec_call = encode_decrease_timelock_call(SEL_REMOVE_ADAPTER, U256::ZERO);
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(U256::from_u64(1_000), &dec_call),
    )
    .expect("submit dec_call");
    timelock::submit(&mut oracle, &dec_call, U256::from_u64(1_000)).unwrap();
    tx_mutate(&slice, &kv, FN_ABDICATE_IDX, &DECREASE_TIMELOCK_SELECTOR)
        .expect("abdicate decreaseTimelock");
    timelock::abdicate(&mut oracle, DECREASE_TIMELOCK_SELECTOR).unwrap();
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_CONSUME_FOR_EXECUTION_IDX,
            &encode_now_action(U256::from_u64(1_000 + 86_400), &dec_call),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::consume_for_execution(&mut oracle, &dec_call, U256::from_u64(1_000 + 86_400)),
        Err(VaultError::Abdicated)
    );
    assert_storage_parity(&view, &oracle);
}

#[test]
fn u256_checked_overflow_zero_max_boundaries_and_corrupt_storage_parity() {
    let slice = build_lowered_timelock_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    let action = encode_action(SEL_ADD_ADAPTER, &[0x77; 32]);

    // Multi-limb carry propagation across all 4 limbs: (2^192 - 1) + 1 == 2^192.
    let mut all_low_three = [0u8; 32];
    all_low_three[..24].fill(0xFF);
    let carry_base = U256::from_le_bytes(all_low_three);
    let mut pow_192_bytes = [0u8; 32];
    pow_192_bytes[24] = 1;
    let pow_192 = U256::from_le_bytes(pow_192_bytes);

    tx_mutate(
        &slice,
        &kv,
        FN_SET_TIMELOCK_IDX,
        &encode_sel_u256(SEL_ADD_ADAPTER, U256::ONE),
    )
    .expect("set 1");
    timelock::set_timelock(&mut oracle, SEL_ADD_ADAPTER, U256::ONE).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(carry_base, &action),
    )
    .expect("cross-limb carry submit");
    timelock::submit(&mut oracle, &action, carry_base).unwrap();
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &action).0,
        pow_192
    );
    assert_eq!(timelock::executable_at(&oracle, &action), pow_192);
    tx_mutate(
        &slice,
        &kv,
        FN_CONSUME_FOR_EXECUTION_IDX,
        &encode_now_action(pow_192, &action),
    )
    .expect("consume cross-limb carry");
    timelock::consume_for_execution(&mut oracle, &action, pow_192).unwrap();

    // U256::MAX duration overflows for any now >= 1 (ErrorCode::Overflow = 207) without mutating storage.
    tx_mutate(
        &slice,
        &kv,
        FN_SET_TIMELOCK_IDX,
        &encode_sel_u256(SEL_ADD_ADAPTER, U256::MAX),
    )
    .expect("set U256::MAX");
    timelock::set_timelock(&mut oracle, SEL_ADD_ADAPTER, U256::MAX).unwrap();
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_SUBMIT_IDX,
            &encode_now_action(U256::ONE, &action),
        )
        .unwrap_err()
        .0,
        ErrorCode::Overflow
    );
    assert_eq!(
        timelock::submit(&mut oracle, &action, U256::ONE),
        Err(VaultError::ArithmeticOverflow)
    );
    assert!(!tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &action).0);

    // Overflow also surfaces on decreaseTimelock targeting the maxed selector.
    let dec_call = encode_decrease_timelock_call(SEL_ADD_ADAPTER, U256::ZERO);
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_SUBMIT_IDX,
            &encode_now_action(U256::from_u64(42), &dec_call),
        )
        .unwrap_err()
        .0,
        ErrorCode::Overflow
    );
    assert_eq!(
        timelock::submit(&mut oracle, &dec_call, U256::from_u64(42)),
        Err(VaultError::ArithmeticOverflow)
    );
    assert!(!tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &dec_call).0);

    // Exact MAX boundary: (U256::MAX - 10) + 10 == U256::MAX succeeds; +1 overflows.
    let ten = U256::from_u64(10);
    let max_minus_10 = U256::MAX.checked_sub(ten).unwrap();
    let max_minus_9 = max_minus_10.checked_add(U256::ONE).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_TIMELOCK_IDX,
        &encode_sel_u256(SEL_ADD_ADAPTER, ten),
    )
    .expect("set 10");
    timelock::set_timelock(&mut oracle, SEL_ADD_ADAPTER, ten).unwrap();

    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_SUBMIT_IDX,
            &encode_now_action(max_minus_9, &action),
        )
        .unwrap_err()
        .0,
        ErrorCode::Overflow
    );
    assert_eq!(
        timelock::submit(&mut oracle, &action, max_minus_9),
        Err(VaultError::ArithmeticOverflow)
    );

    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(max_minus_10, &action),
    )
    .expect("exact U256::MAX submit");
    timelock::submit(&mut oracle, &action, max_minus_10).unwrap();
    assert_eq!(
        tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &action).0,
        U256::MAX
    );
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_CONSUME_FOR_EXECUTION_IDX,
            &encode_now_action(U256::MAX.checked_sub(U256::ONE).unwrap(), &action),
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        timelock::consume_for_execution(
            &mut oracle,
            &action,
            U256::MAX.checked_sub(U256::ONE).unwrap(),
        ),
        Err(VaultError::TimelockNotExpired)
    );
    tx_mutate(
        &slice,
        &kv,
        FN_CONSUME_FOR_EXECUTION_IDX,
        &encode_now_action(U256::MAX, &action),
    )
    .expect("consume at U256::MAX");
    timelock::consume_for_execution(&mut oracle, &action, U256::MAX).unwrap();
    assert_storage_parity(&view, &oracle);

    // Corrupt storage parity (both truncated and oversized raw entries).
    let tl_key = map_key(timelock::MODULE, "timelock", &SEL_ADD_ADAPTER);
    let exec_key = action_key(timelock::MODULE, "executable_at", &action);
    let abd_key = map_key(timelock::MODULE, "abdicated", &SEL_ADD_ADAPTER);

    for bad_u256 in [vec![0xFF; 7], vec![0xFF; 33]] {
        view.put(&tl_key, &bad_u256);
        oracle.put(&tl_key, &bad_u256);
        assert_eq!(
            tx_view_u256(&slice, &kv, FN_TIMELOCK_IDX, &SEL_ADD_ADAPTER).0,
            timelock::timelock(&oracle, SEL_ADD_ADAPTER)
        );
        assert_eq!(
            tx_view_bool(&slice, &kv, FN_IS_SELECTOR_TIMELOCKED_IDX, &SEL_ADD_ADAPTER).0,
            timelock::is_selector_timelocked(&oracle, SEL_ADD_ADAPTER)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SUBMIT_IDX,
                &encode_now_action(U256::from_u64(10), &action),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::submit(&mut oracle, &action, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_INCREASE_TIMELOCK_IDX,
                &encode_sel_u256(SEL_ADD_ADAPTER, U256::from_u64(10)),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::increase_timelock(&mut oracle, SEL_ADD_ADAPTER, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_DECREASE_TIMELOCK_IDX,
                &encode_sel_u256(SEL_ADD_ADAPTER, U256::ZERO),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::decrease_timelock(&mut oracle, SEL_ADD_ADAPTER, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_storage_parity(&view, &oracle);
    }
    view.del(&tl_key);
    oracle.del(&tl_key);

    for bad_exec in [vec![0xAA; 5], vec![0xAA; 33]] {
        view.put(&exec_key, &bad_exec);
        oracle.put(&exec_key, &bad_exec);
        assert_eq!(
            tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &action).0,
            timelock::is_pending(&oracle, &action)
        );
        assert_eq!(
            tx_view_u256(&slice, &kv, FN_EXECUTABLE_AT_IDX, &action).0,
            timelock::executable_at(&oracle, &action)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SUBMIT_IDX,
                &encode_now_action(U256::from_u64(10), &action),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::submit(&mut oracle, &action, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_mutate(&slice, &kv, FN_REVOKE_IDX, &action)
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::revoke(&mut oracle, &action),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_CONSUME_FOR_EXECUTION_IDX,
                &encode_now_action(U256::from_u64(10), &action),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::consume_for_execution(&mut oracle, &action, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        assert_storage_parity(&view, &oracle);
    }
    view.del(&exec_key);
    oracle.del(&exec_key);

    // Corrupt abdicated bool -> view returns false; consume fails closed without deleting pending.
    tx_mutate(
        &slice,
        &kv,
        FN_SUBMIT_IDX,
        &encode_now_action(U256::from_u64(10), &action),
    )
    .expect("submit before corrupt abdicated");
    timelock::submit(&mut oracle, &action, U256::from_u64(10)).unwrap();
    for bad_bool in [vec![0x02], vec![0x00, 0x01]] {
        view.put(&abd_key, &bad_bool);
        oracle.put(&abd_key, &bad_bool);
        assert!(!tx_view_bool(&slice, &kv, FN_IS_ABDICATED_IDX, &SEL_ADD_ADAPTER).0);
        assert!(!timelock::is_abdicated(&oracle, SEL_ADD_ADAPTER));
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_CONSUME_FOR_EXECUTION_IDX,
                &encode_now_action(U256::from_u64(10), &action),
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            timelock::consume_for_execution(&mut oracle, &action, U256::from_u64(10)),
            Err(VaultError::StorageFailure)
        );
        assert!(tx_view_bool(&slice, &kv, FN_IS_PENDING_IDX, &action).0);
        assert_storage_parity(&view, &oracle);
    }
}

#[test]
fn cold_vs_warm_gas_measurements_keccak_cost_and_exact_deltas() {
    let slice = build_lowered_timelock_slice();
    let action_36 = encode_action(SEL_ADD_ADAPTER, &[0x11; 32]);
    let action_pending = encode_action(SEL_SET_ALLOCATOR, &[0x22; 32]);
    let dec_action_68 = encode_decrease_timelock_call(SEL_ADD_ADAPTER, U256::from_u64(60));

    let seed = |view: &mut NamespacedKvView| {
        timelock::set_timelock(view, SEL_ADD_ADAPTER, U256::from_u64(3_600)).unwrap();
        timelock::set_timelock(view, SEL_SET_ALLOCATOR, U256::from_u64(600)).unwrap();
        timelock::submit(view, &action_pending, U256::from_u64(1_000)).unwrap();
        timelock::abdicate(view, SEL_REMOVE_ADAPTER).unwrap();
    };

    let measure_view =
        |entry_fn: u32, payload: &[u8], warm_views: &[(u32, Vec<u8>)]| -> (Gas, Gas, u32) {
            let cold_kv = Rc::new(RefCell::new(KvState::default()));
            let mut cold_view = NamespacedKvView::new(cold_kv.clone(), slice.program_id);
            seed(&mut cold_view);
            let mut cold_host = NearHost::new(
                TestNearBackend::new(cold_kv.clone()),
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
            let keccak_calls = cold_kv.borrow().keccak_calls;

            let warm_kv = Rc::new(RefCell::new(KvState::default()));
            let mut warm_view = NamespacedKvView::new(warm_kv.clone(), slice.program_id);
            seed(&mut warm_view);
            let mut warm_host = NearHost::new(
                TestNearBackend::new(warm_kv.clone()),
                slice.program_id,
                true,
            );
            for (v_fn, v_in) in warm_views {
                run_vm_raw_entry(&slice.bytecode, &mut warm_host, *v_fn, v_in, VM_GAS_BUDGET)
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
            (cold_gas, warm_gas, keccak_calls)
        };

    let measure_mut =
        |entry_fn: u32, payload: &[u8], warm_views: &[(u32, Vec<u8>)]| -> (Gas, Gas, u32) {
            let cold_kv = Rc::new(RefCell::new(KvState::default()));
            let mut cold_view = NamespacedKvView::new(cold_kv.clone(), slice.program_id);
            seed(&mut cold_view);
            let mut cold_host = NearHost::new(
                TestNearBackend::new(cold_kv.clone()),
                slice.program_id,
                false,
            );
            let (_, cold_gas) = exec_mutating_on_host(
                &slice.bytecode,
                &mut cold_host,
                entry_fn,
                payload,
                VM_GAS_BUDGET,
            )
            .expect("cold mut");
            let keccak_calls = cold_kv.borrow().keccak_calls;

            let warm_kv = Rc::new(RefCell::new(KvState::default()));
            let mut warm_view = NamespacedKvView::new(warm_kv.clone(), slice.program_id);
            seed(&mut warm_view);
            let mut warm_host = NearHost::new(
                TestNearBackend::new(warm_kv.clone()),
                slice.program_id,
                false,
            );
            for (v_fn, v_in) in warm_views {
                run_vm_raw_entry(&slice.bytecode, &mut warm_host, *v_fn, v_in, VM_GAS_BUDGET)
                    .expect("pre-warm view");
            }
            let (_, warm_gas) = exec_mutating_on_host(
                &slice.bytecode,
                &mut warm_host,
                entry_fn,
                payload,
                VM_GAS_BUDGET,
            )
            .expect("warm mut");
            assert_eq!(
                cold_view.snapshot_morpho_entries(),
                warm_view.snapshot_morpho_entries()
            );
            (cold_gas, warm_gas, keccak_calls)
        };

    let (tl_cold, tl_warm, tl_k) = measure_view(
        FN_TIMELOCK_IDX,
        &SEL_ADD_ADAPTER,
        &[(FN_TIMELOCK_IDX, SEL_ADD_ADAPTER.to_vec())],
    );
    let (is_tl_cold, is_tl_warm, is_tl_k) = measure_view(
        FN_IS_SELECTOR_TIMELOCKED_IDX,
        &SEL_ADD_ADAPTER,
        &[(FN_TIMELOCK_IDX, SEL_ADD_ADAPTER.to_vec())],
    );
    let (exec_cold, exec_warm, exec_k) = measure_view(
        FN_EXECUTABLE_AT_IDX,
        &action_pending,
        &[(FN_EXECUTABLE_AT_IDX, action_pending.clone())],
    );
    let (pend_cold, pend_warm, pend_k) = measure_view(
        FN_IS_PENDING_IDX,
        &action_pending,
        &[(FN_IS_PENDING_IDX, action_pending.clone())],
    );
    let (abd_cold, abd_warm, abd_k) = measure_view(
        FN_IS_ABDICATED_IDX,
        &SEL_REMOVE_ADAPTER,
        &[(FN_IS_ABDICATED_IDX, SEL_REMOVE_ADAPTER.to_vec())],
    );

    let (set_cold, _, set_k) = measure_mut(
        FN_SET_TIMELOCK_IDX,
        &encode_sel_u256(SEL_ADD_ADAPTER, U256::from_u64(7_200)),
        &[],
    );
    let (inc_cold, inc_warm, inc_k) = measure_mut(
        FN_INCREASE_TIMELOCK_IDX,
        &encode_sel_u256(SEL_ADD_ADAPTER, U256::from_u64(7_200)),
        &[(FN_TIMELOCK_IDX, SEL_ADD_ADAPTER.to_vec())],
    );
    let (dec_cold, dec_warm, dec_k) = measure_mut(
        FN_DECREASE_TIMELOCK_IDX,
        &encode_sel_u256(SEL_ADD_ADAPTER, U256::from_u64(1_800)),
        &[(FN_TIMELOCK_IDX, SEL_ADD_ADAPTER.to_vec())],
    );
    // Note: `submit` reads an absent exec_at key (not warmed by absent read) + present timelock key (warmed!).
    let (sub_cold, sub_warm, sub_k) = measure_mut(
        FN_SUBMIT_IDX,
        &encode_now_action(U256::from_u64(2_000), &action_36),
        &[(FN_TIMELOCK_IDX, SEL_ADD_ADAPTER.to_vec())],
    );
    let (sub_dec_cold, sub_dec_warm, sub_dec_k) = measure_mut(
        FN_SUBMIT_IDX,
        &encode_now_action(U256::from_u64(2_000), &dec_action_68),
        &[(FN_TIMELOCK_IDX, SEL_ADD_ADAPTER.to_vec())],
    );
    let (rev_cold, rev_warm, rev_k) = measure_mut(
        FN_REVOKE_IDX,
        &action_pending,
        &[(FN_EXECUTABLE_AT_IDX, action_pending.clone())],
    );
    // `consume_for_execution` reads present `exec_at` (warmed) + absent `abdicated` (not warmed by absent read).
    let (cons_cold, cons_warm, cons_k) = measure_mut(
        FN_CONSUME_FOR_EXECUTION_IDX,
        &encode_now_action(U256::from_u64(1_600), &action_pending),
        &[(FN_EXECUTABLE_AT_IDX, action_pending.clone())],
    );
    let (abd_mut_cold, _, abd_mut_k) = measure_mut(FN_ABDICATE_IDX, &SEL_ADD_ADAPTER, &[]);

    eprintln!(
        "timelock gas-v1 measurements:\n  \
         timelock:               cold={tl_cold} warm={tl_warm} delta={}\n  \
         is_selector_timelocked: cold={is_tl_cold} warm={is_tl_warm} delta={}\n  \
         executable_at(36B):     cold={exec_cold} warm={exec_warm} delta={}\n  \
         is_pending(36B):        cold={pend_cold} warm={pend_warm} delta={}\n  \
         is_abdicated:           cold={abd_cold} warm={abd_warm} delta={}\n  \
         set_timelock:           cold={set_cold}\n  \
         increase_timelock:      cold={inc_cold} warm={inc_warm} delta={}\n  \
         decrease_timelock:      cold={dec_cold} warm={dec_warm} delta={}\n  \
         submit(36B):            cold={sub_cold} warm={sub_warm} delta={}\n  \
         submit_decrease(68B):   cold={sub_dec_cold} warm={sub_dec_warm} delta={}\n  \
         revoke(36B):            cold={rev_cold} warm={rev_warm} delta={}\n  \
         consume(36B):           cold={cons_cold} warm={cons_warm} delta={}\n  \
         abdicate:               cold={abd_mut_cold}",
        tl_cold - tl_warm,
        is_tl_cold - is_tl_warm,
        exec_cold - exec_warm,
        pend_cold - pend_warm,
        abd_cold - abd_warm,
        inc_cold - inc_warm,
        dec_cold - dec_warm,
        sub_cold - sub_warm,
        sub_dec_cold - sub_dec_warm,
        rev_cold - rev_warm,
        cons_cold - cons_warm,
    );

    // Exact KECCAK256 syscall counts: 1 on action-keyed calls, 0 on selector-keyed calls.
    assert_eq!(
        (tl_k, is_tl_k, abd_k, set_k, inc_k, dec_k, abd_mut_k),
        (0, 0, 0, 0, 0, 0, 0)
    );
    assert_eq!(
        (exec_k, pend_k, sub_k, sub_dec_k, rev_k, cons_k),
        (1, 1, 1, 1, 1, 1)
    );

    // Pin exact deterministic cold and warm gas totals.
    assert_eq!(tl_cold, PINNED_TIMELOCK_COLD_GAS);
    assert_eq!(tl_warm, PINNED_TIMELOCK_WARM_GAS);
    assert_eq!(is_tl_cold, PINNED_IS_SEL_TL_COLD_GAS);
    assert_eq!(is_tl_warm, PINNED_IS_SEL_TL_WARM_GAS);
    assert_eq!(exec_cold, PINNED_EXEC_AT_36B_COLD_GAS);
    assert_eq!(exec_warm, PINNED_EXEC_AT_36B_WARM_GAS);
    assert_eq!(pend_cold, PINNED_IS_PENDING_36B_COLD_GAS);
    assert_eq!(pend_warm, PINNED_IS_PENDING_36B_WARM_GAS);
    assert_eq!(abd_cold, PINNED_IS_ABDICATED_COLD_GAS);
    assert_eq!(abd_warm, PINNED_IS_ABDICATED_WARM_GAS);
    assert_eq!(set_cold, PINNED_SET_TIMELOCK_COLD_GAS);
    assert_eq!(inc_cold, PINNED_INC_TIMELOCK_COLD_GAS);
    assert_eq!(inc_warm, PINNED_INC_TIMELOCK_WARM_GAS);
    assert_eq!(dec_cold, PINNED_DEC_TIMELOCK_COLD_GAS);
    assert_eq!(dec_warm, PINNED_DEC_TIMELOCK_WARM_GAS);
    assert_eq!(sub_cold, PINNED_SUBMIT_36B_COLD_GAS);
    assert_eq!(sub_warm, PINNED_SUBMIT_36B_WARM_GAS);
    assert_eq!(sub_dec_cold, PINNED_SUBMIT_DEC_68B_COLD_GAS);
    assert_eq!(sub_dec_warm, PINNED_SUBMIT_DEC_68B_WARM_GAS);
    assert_eq!(rev_cold, PINNED_REVOKE_36B_COLD_GAS);
    assert_eq!(rev_warm, PINNED_REVOKE_36B_WARM_GAS);
    assert_eq!(cons_cold, PINNED_CONSUME_36B_COLD_GAS);
    assert_eq!(cons_warm, PINNED_CONSUME_36B_WARM_GAS);
    assert_eq!(abd_mut_cold, PINNED_ABDICATE_COLD_GAS);

    // Cold-vs-warm deltas match compiled `gas-v1` `STORAGE_READ` schedule exactly.
    assert_eq!(
        tl_cold - tl_warm,
        expected_storage_read_delta(&[slice.timelock_key_len])
    );
    assert_eq!(
        is_tl_cold - is_tl_warm,
        expected_storage_read_delta(&[slice.timelock_key_len])
    );
    assert_eq!(
        exec_cold - exec_warm,
        expected_storage_read_delta(&[slice.exec_at_key_len])
    );
    assert_eq!(
        pend_cold - pend_warm,
        expected_storage_read_delta(&[slice.exec_at_key_len])
    );
    assert_eq!(
        abd_cold - abd_warm,
        expected_storage_read_delta(&[slice.abdicated_key_len])
    );
    assert_eq!(
        inc_cold - inc_warm,
        expected_storage_read_delta(&[slice.timelock_key_len])
    );
    assert_eq!(
        dec_cold - dec_warm,
        expected_storage_read_delta(&[slice.timelock_key_len])
    );
    assert_eq!(
        sub_cold - sub_warm,
        expected_storage_read_delta(&[slice.timelock_key_len])
    );
    assert_eq!(
        sub_dec_cold - sub_dec_warm,
        expected_storage_read_delta(&[slice.timelock_key_len])
    );
    assert_eq!(
        rev_cold - rev_warm,
        expected_storage_read_delta(&[slice.exec_at_key_len])
    );
    assert_eq!(
        cons_cold - cons_warm,
        expected_storage_read_delta(&[slice.exec_at_key_len])
    );

    // Structural gas ordering: larger action calldata pays more KECCAK256 input gas.
    assert!(sub_dec_cold > sub_cold);
    assert!(cons_cold > rev_cold);
    assert!(inc_cold > set_cold);
}
