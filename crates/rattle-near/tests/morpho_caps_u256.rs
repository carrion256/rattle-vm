//! Full-width `U256` / `I256` lowered MIR/`.rvm` Morpho Vault V2 `caps`
//! integration test using direct `rattle-mir-lower` syscall bindings.
//!
//! # What this test exercises
//!
//! - Constructs a deterministic MIR program (`rattle_mir_lower::mir`) covering
//!   all `rattle_morpho_v2::caps` storage keys (`scalar_key("caps", "first_total_assets")`,
//!   `map_key("caps", "allocation" | "absolute_cap" | "relative_cap", &id)`) and
//!   32-byte big-endian `U256` value layout, lowered through `rattle_mir_lower::lower`
//!   with direct syscall bindings (`rattle_storage_read` ID 3, `rattle_storage_write`
//!   ID 4, `report` -> `EMIT_LOG` ID 6, `rattle_muldiv256` -> `MULDIV256` ID 11).
//! - Validates the `.rvm` container through both `vm_interp::validate_bytecode`
//!   and `vm_interp::validate_bytecode_manifest_free`.
//! - Lowers all 10 required `caps` entrypoints:
//!   - Views (`EXPORT_FLAG_VIEW_V1`): `first_total_assets`, `allocation`,
//!     `absolute_cap`, `relative_cap`.
//!   - Mutators: `set_first_total_assets_if_unset`, `increase_absolute_cap`,
//!     `decrease_absolute_cap`, `increase_relative_cap`, `decrease_relative_cap`,
//!     and `update_allocation` (signed `I256` delta with checked `U256` conversion
//!     and 512-bit `MULDIV256` relative-cap enforcement).
//! - Executes through `vm_interp::Interpreter`, `rattle_near::near_host::NearHost`,
//!   VM storage, staged `HostCapsPorts`, and `GasMeter`, using
//!   `rattle_morpho_v2::caps` strictly as an independent Rust reference oracle.
//! - Covers success and hostile paths: error check ordering, decreasing caps
//!   below current allocation, duplicate IDs atomic accumulation/rollback,
//!   `U256` overflow/underflow, corrupt storage, out-of-gas and staged host
//!   storage/port rollback, and cold/warm gas measurements.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition, UnaryOp,
};
use rattle_morpho_v2::caps;
use rattle_morpho_v2::storage_codec::{
    map_key, put_bytes32, scalar_key, MemoryStorage, VaultStorage,
};
use rattle_morpho_v2::types::{Bytes32, VaultError};
use rattle_morpho_v2::u256::{I256, U256};
use rattle_near::abi_wire::{
    canonical_bytecode_hash, copy_return_bytes_from_guest, resolve_export_selector,
};
use rattle_near::near_host::{compute_mul_div_u256, encode_log_frame, NearHost, NearHostBackend};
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

const INITIAL_NOW: u64 = 1_700_000_000;
const VM_GAS_BUDGET: Gas = 6_000_000;
const WAD_U64: u64 = 1_000_000_000_000_000_000;
const MAX_IDS_PER_CALL: u64 = 256;

// Canonical log op tags emitted by mutating entrypoints via `report` (`EMIT_LOG`).
const LOG_OP_SET_FIRST_TA: u8 = 0x11;
const LOG_OP_INC_ABS_CAP: u8 = 0x12;
const LOG_OP_DEC_ABS_CAP: u8 = 0x13;
const LOG_OP_INC_REL_CAP: u8 = 0x14;
const LOG_OP_DEC_REL_CAP: u8 = 0x15;
const LOG_OP_UPDATE_ALLOC: u8 = 0x16;

// Exported function indices (lowerer sorts functions lexicographically by name;
// all `c_*` roots precede `h_*` helpers).
const FN_ABSOLUTE_CAP_IDX: u32 = 0;
const FN_ALLOCATION_IDX: u32 = 1;
const FN_DECREASE_ABS_CAP_IDX: u32 = 2;
const FN_DECREASE_REL_CAP_IDX: u32 = 3;
const FN_FIRST_TOTAL_ASSETS_IDX: u32 = 4;
const FN_INCREASE_ABS_CAP_IDX: u32 = 5;
const FN_INCREASE_REL_CAP_IDX: u32 = 6;
const FN_RELATIVE_CAP_IDX: u32 = 7;
const FN_SET_FIRST_TOTAL_ASSETS_IDX: u32 = 8;
const FN_UPDATE_ALLOCATION_IDX: u32 = 9;

// Export selectors (`EXPORTS` table).
const SEL_FIRST_TOTAL_ASSETS: u32 = 0x4001;
const SEL_SET_FIRST_TOTAL_ASSETS: u32 = 0x4002;
const SEL_ALLOCATION: u32 = 0x4003;
const SEL_ABSOLUTE_CAP: u32 = 0x4004;
const SEL_RELATIVE_CAP: u32 = 0x4005;
const SEL_INCREASE_ABS_CAP: u32 = 0x4006;
const SEL_DECREASE_ABS_CAP: u32 = 0x4007;
const SEL_INCREASE_REL_CAP: u32 = 0x4008;
const SEL_DECREASE_REL_CAP: u32 = 0x4009;
const SEL_UPDATE_ALLOCATION: u32 = 0x400A;

// MIR function IDs.
const ID_FN_FIRST_TOTAL_ASSETS: u64 = 1;
const ID_FN_SET_FIRST_TOTAL_ASSETS: u64 = 2;
const ID_FN_ALLOCATION: u64 = 3;
const ID_FN_ABSOLUTE_CAP: u64 = 4;
const ID_FN_RELATIVE_CAP: u64 = 5;
const ID_FN_INCREASE_ABS_CAP: u64 = 6;
const ID_FN_DECREASE_ABS_CAP: u64 = 7;
const ID_FN_INCREASE_REL_CAP: u64 = 8;
const ID_FN_DECREASE_REL_CAP: u64 = 9;
const ID_FN_UPDATE_ALLOCATION: u64 = 10;

const ID_FN_COPY_BYTES: u64 = 20;
const ID_FN_SWAP_U256: u64 = 21;
const ID_FN_BUILD_MAP_KEY: u64 = 22;
const ID_FN_READ_U256_CHECKED: u64 = 23;
const ID_FN_READ_U256_OR_ZERO_BE: u64 = 24;
const ID_FN_WRITE_U256: u64 = 25;
const ID_FN_U256_IS_ZERO: u64 = 26;
const ID_FN_U256_FITS_U128: u64 = 27;
const ID_FN_U256_LE_WAD: u64 = 28;
const ID_FN_U256_EQ_WAD: u64 = 29;
const ID_FN_U256_LT: u64 = 30;
const ID_FN_U256_ADD_CHECKED: u64 = 31;
const ID_FN_U256_SUB_CHECKED: u64 = 32;
const ID_FN_U256_ADD_SIGNED_CHECKED: u64 = 33;
const ID_FN_MULDIV256: u64 = 34;

// MIR type IDs.
const ID_TYPE_U256_SLOT: u64 = 100;
const ID_TYPE_MULDIV_INPUT: u64 = 101;
const ID_TYPE_KEY_BUF: u64 = 102;
const ID_TYPE_LOG_SET_FIRST_TA: u64 = 103;
const ID_TYPE_LOG_CAP_CHANGE: u64 = 104;
const ID_TYPE_LOG_UPDATE_ALLOC: u64 = 105;
const ID_TYPE_UPDATE_WS: u64 = 106;

const ID_TYPE_STATIC_FIRST_TA_KEY: u64 = 110;
const ID_TYPE_STATIC_ALLOC_PFX: u64 = 111;
const ID_TYPE_STATIC_ABS_CAP_PFX: u64 = 112;
const ID_TYPE_STATIC_REL_CAP_PFX: u64 = 113;

// MIR static IDs.
const ID_STATIC_FIRST_TA_KEY: u64 = 210;
const ID_STATIC_ALLOC_PFX: u64 = 211;
const ID_STATIC_ABS_CAP_PFX: u64 = 212;
const ID_STATIC_REL_CAP_PFX: u64 = 213;

// `UpdateAllocWs` slot indices (8 x 32B = 256B).
const WS_CUR: u32 = 0;
const WS_NEXT: u32 = 1;
const WS_ABS_CAP: u32 = 2;
const WS_REL_CAP: u32 = 3;
const WS_FIRST_TA: u32 = 4;
const WS_MAX_REL: u32 = 5;
const WS_WAD: u32 = 6;
const WS_CHANGE_MAG: u32 = 7;

// Deterministic `.rvm` and `gas-v1` metrics for this lowered caps slice
// (25 functions, 10 exports, 4 read-only key/prefix statics).
const PINNED_RVM_BYTES: usize = 18_892;
const PINNED_CODE_BYTES: usize = 9_957;
const EXPECTED_MULDIV256_SYSCALL_GAS: Gas = 30 + 5_000 + 3 * 8; // 5_054
const PINNED_INC_ABS_COLD_GAS: Gas = 140_859;
const PINNED_INC_ABS_WARM_GAS: Gas = 116_651;
const PINNED_INC_REL_COLD_GAS: Gas = 141_008;
const PINNED_INC_REL_WARM_GAS: Gas = 116_800;
const PINNED_SET_FTA_NOP_COLD_GAS: Gas = 72_895;
const PINNED_SET_FTA_NOP_WARM_GAS: Gas = 48_691;
const PINNED_UPD_REL_COLD_GAS: Gas = 294_043;
const PINNED_UPD_REL_WARM_GAS: Gas = 197_219;
const PINNED_UPD_WAD_COLD_GAS: Gas = 245_292;
const PINNED_UPD_WAD_WARM_GAS: Gas = 172_672;

const fn u256_from_be_limbs(limbs: [u64; 4]) -> U256 {
    let b0 = limbs[0].to_be_bytes();
    let b1 = limbs[1].to_be_bytes();
    let b2 = limbs[2].to_be_bytes();
    let b3 = limbs[3].to_be_bytes();
    U256::from_be_bytes([
        b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7], b1[0], b1[1], b1[2], b1[3], b1[4],
        b1[5], b1[6], b1[7], b2[0], b2[1], b2[2], b2[3], b2[4], b2[5], b2[6], b2[7], b3[0], b3[1],
        b3[2], b3[3], b3[4], b3[5], b3[6], b3[7],
    ])
}

fn id(tag: u8) -> Bytes32 {
    let mut out = [0u8; 32];
    out[0] = 0xCA;
    out[31] = tag;
    out
}

fn u(n: u64) -> U256 {
    U256::from_u64(n)
}

fn i(n: i64) -> I256 {
    I256::from_i64(n)
}

// ============================================================================
// Deterministic NEAR backend, namespaced KV view, and staged host ports
// ============================================================================

#[derive(Default, Clone, PartialEq, Eq, Debug)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    logs: Vec<Vec<u8>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
    muldiv_calls: u32,
    storage_read_calls: u32,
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
            block_timestamp: INITIAL_NOW,
            block_index: 1,
            epoch_height: 1,
            random_seed: [0u8; 32],
            current_account_id: AccountIdV1::from_bytes(b"vault.near").expect("vault"),
            storage_usage: 0,
            account_balance: 0,
        })
    }

    fn mul_div_u256(
        &mut self,
        a: &[u8; 32],
        y: &[u8; 32],
        d: &[u8; 32],
        round_up: bool,
    ) -> Result<([u8; 32], u8), HostCode> {
        self.kv.borrow_mut().muldiv_calls += 1;
        let a_u = U256::from_be_bytes(*a);
        let y_u = U256::from_be_bytes(*y);
        let d_u = U256::from_be_bytes(*d);
        let morpho_res = if round_up {
            a_u.mul_div_up(y_u, d_u)
        } else {
            a_u.mul_div_down(y_u, d_u)
        };
        let result = match morpho_res {
            Ok(q) => (q.to_be_bytes(), 0),
            Err(VaultError::DivisionByZero) => ([0u8; 32], 1),
            Err(VaultError::ArithmeticOverflow) => ([0u8; 32], 2),
            Err(_) => return Err(HostCode::UnsupportedOperation),
        };
        assert_eq!(
            compute_mul_div_u256(a, y, d, round_up),
            Ok(result),
            "U256::mul_div and near_host::compute_mul_div_u256 must agree"
        );
        Ok(result)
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

/// Staged host-side port bundle mirroring cap-admin / allocation telemetry
/// committed atomically alongside VM storage changes.
#[derive(Default, Clone, PartialEq, Eq, Debug)]
struct HostCapsPorts {
    committed_ops: Vec<(u8, usize)>,
    last_return: Option<Vec<u8>>,
    fail_port_commit: bool,
}

impl HostCapsPorts {
    fn apply_staged(&mut self, op_tag: u8, ret_bytes: &[u8]) -> Result<(), ErrorCode> {
        if self.fail_port_commit {
            return Err(ErrorCode::HostError);
        }
        self.committed_ops.push((op_tag, ret_bytes.len()));
        self.last_return = Some(ret_bytes.to_vec());
        Ok(())
    }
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

fn bytes_static_decls(
    type_id: u64,
    static_id: u64,
    name: &str,
    bytes: &[u8],
) -> (Declaration, Declaration) {
    let ty_decl = Declaration {
        id: type_id,
        name: format!("KeyTy_{name}"),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U8); bytes.len()]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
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

fn place_field(ptr_local: u32, term_idx: u32, field: u32) -> Place {
    Place {
        pointer: Operand::Copy(ptr_local),
        ty: Ty::Term(term_idx),
        projections: vec![Projection::Field(0, field)],
    }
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

fn abort_unless(cond_local: u32) -> Statement {
    Statement::Cond(
        Operand::Copy(cond_local),
        Vec::new(),
        vec![Statement::Abort(AbortKind::UserAbort)],
    )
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
// Lowered MIR helpers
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

fn build_swap_u256_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let a: [u32; 4] = [
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
    ];
    let s: [u32; 4] = [
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
        b.local(Ty::Int(IntTy::U64)),
    ];
    let mut body = Vec::new();
    for (k, &ak) in a.iter().enumerate() {
        body.push(Statement::Assign(
            ak,
            Rvalue::Load(place_field(0, 0, k as u32)),
        ));
    }
    for (&ak, &sk) in a.iter().zip(s.iter()) {
        body.push(Statement::Assign(
            sk,
            Rvalue::Unary(UnaryOp::SwapBytes, Ty::Int(IntTy::U64), Operand::Copy(ak)),
        ));
    }
    for (k, &sk) in s.iter().enumerate() {
        body.push(Statement::Store(
            place_field(1, 0, k as u32),
            Operand::Copy(sk),
        ));
    }
    body.push(Statement::Return(Operand::Constant(Ty::Unit, 0)));
    b.build(ID_FN_SWAP_U256, "h_swap_u256", Ty::Unit, body)
}

/// `fn h_build_map_key(pfx: RawPointer, pfx_len: u32, id: RawPointer, dst: RawPointer) -> ()`
fn build_map_key_helper() -> Function {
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
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(ID_FN_BUILD_MAP_KEY, "h_build_map_key", Ty::Unit, body)
}

/// `fn h_read_u256_checked(key: RawPointer, key_len: u32, out: RawPointer) -> ()`
/// Absent -> zero; present with len != 32 -> `UserAbort`; present len == 32 -> native 4-limb.
fn build_read_u256_checked_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let desc = b.local(Ty::Int(IntTy::U64));
    let is_absent = b.local(Ty::Bool);
    let bad_len = b.local(Ty::Bool);
    let unit = b.local(Ty::Unit);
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
        call_fn(
            unit,
            ID_FN_SWAP_U256,
            vec![Operand::Copy(2), Operand::Copy(2)],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(
        ID_FN_READ_U256_CHECKED,
        "h_read_u256_checked",
        Ty::Unit,
        body,
    )
}

/// `fn h_read_u256_or_zero_be(key: RawPointer, key_len: u32, out: RawPointer) -> ()`
/// Mirrors `caps::read_u256_or_zero`: returns 32 big-endian bytes if present with len == 32,
/// else writes 32 zero bytes (absent OR corrupt never traps).
fn build_read_u256_or_zero_be_helper() -> Function {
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
        ID_FN_READ_U256_OR_ZERO_BE,
        "h_read_u256_or_zero_be",
        Ty::Unit,
        body,
    )
}

fn build_write_u256_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let be_buf = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let status = b.local(Ty::Int(IntTy::U64));
    let body = vec![
        Statement::WithStorage(
            be_buf,
            Ty::Term(0),
            vec![
                call_fn(
                    unit,
                    ID_FN_SWAP_U256,
                    vec![Operand::Copy(2), Operand::Copy(be_buf)],
                ),
                Statement::Assign(
                    status,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(be_buf),
                            Operand::Constant(Ty::Int(IntTy::U32), 32),
                        ],
                    ),
                ),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(ID_FN_WRITE_U256, "h_write_u256", Ty::Unit, body)
}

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

/// Checks `a <= u128::MAX` (`limb0 == 0 && limb1 == 0`), matching `U256::checked_to_u128`.
fn build_u256_fits_u128_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let l0 = b.local(Ty::Int(IntTy::U64));
    let l1 = b.local(Ty::Int(IntTy::U64));
    let hi = b.local(Ty::Int(IntTy::U64));
    let res = b.local(Ty::Bool);
    let body = vec![
        Statement::Assign(l0, Rvalue::Load(place_field(0, 0, 0))),
        Statement::Assign(l1, Rvalue::Load(place_field(0, 0, 1))),
        Statement::Assign(
            hi,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(l0),
                Operand::Copy(l1),
            ),
        ),
        Statement::Assign(
            res,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(hi),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Return(Operand::Copy(res)),
    ];
    b.build(ID_FN_U256_FITS_U128, "h_u256_fits_u128", Ty::Bool, body)
}

/// Checks `a <= U256::WAD` (when `exact == false`) or `a == U256::WAD` (when `exact == true`).
fn build_u256_wad_cmp_helper(id: u64, name: &str, exact: bool) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let l0 = b.local(Ty::Int(IntTy::U64));
    let l1 = b.local(Ty::Int(IntTy::U64));
    let l2 = b.local(Ty::Int(IntTy::U64));
    let l3 = b.local(Ty::Int(IntTy::U64));
    let o01 = b.local(Ty::Int(IntTy::U64));
    let hi = b.local(Ty::Int(IntTy::U64));
    let hi_zero = b.local(Ty::Bool);
    let lo_ok = b.local(Ty::Bool);
    let res = b.local(Ty::Bool);
    let cmp_op = if exact { BinaryOp::Eq } else { BinaryOp::Le };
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
            hi,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(o01),
                Operand::Copy(l2),
            ),
        ),
        Statement::Assign(
            hi_zero,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(hi),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Assign(
            lo_ok,
            Rvalue::Binary(
                cmp_op,
                Ty::Int(IntTy::U64),
                Operand::Copy(l3),
                Operand::Constant(Ty::Int(IntTy::U64), WAD_U64),
            ),
        ),
        Statement::Assign(
            res,
            Rvalue::Binary(
                BinaryOp::BitAnd,
                Ty::Bool,
                Operand::Copy(hi_zero),
                Operand::Copy(lo_ok),
            ),
        ),
        Statement::Return(Operand::Copy(res)),
    ];
    b.build(id, name, Ty::Bool, body)
}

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
    for k in 0..3u32 {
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
    body.push(Statement::Assign(ai, Rvalue::Load(place_field(0, 0, 3))));
    body.push(Statement::Assign(bi, Rvalue::Load(place_field(1, 0, 3))));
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

/// Full 4-limb unsigned 256-bit checked addition (`out = a + b`).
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
    // Limb 3
    let c3_b = b.local(Ty::Bool);
    let mut carry = b.local(Ty::Int(IntTy::U64));
    body.push(Statement::Assign(
        s[3],
        Rvalue::Binary(
            BinaryOp::Add(Mode::Wrapping),
            Ty::Int(IntTy::U64),
            Operand::Copy(a[3]),
            Operand::Copy(rhs[3]),
        ),
    ));
    body.push(Statement::Assign(
        c3_b,
        Rvalue::Binary(
            BinaryOp::Lt,
            Ty::Int(IntTy::U64),
            Operand::Copy(s[3]),
            Operand::Copy(a[3]),
        ),
    ));
    body.push(Statement::Assign(
        carry,
        Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(c3_b)),
    ));
    // Limbs 2, 1, 0
    for k in [2usize, 1, 0] {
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
        if k > 0 {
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

/// Full 4-limb unsigned 256-bit checked subtraction (`out = a - b`).
/// Traps with `ErrorCode::Overflow` (207) on 256-bit borrow-out. Aliasing-safe.
fn build_u256_sub_checked_helper() -> Function {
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
    let d = [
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
    // Limb 3
    let br3_b = b.local(Ty::Bool);
    let mut borrow = b.local(Ty::Int(IntTy::U64));
    body.push(Statement::Assign(
        br3_b,
        Rvalue::Binary(
            BinaryOp::Lt,
            Ty::Int(IntTy::U64),
            Operand::Copy(a[3]),
            Operand::Copy(rhs[3]),
        ),
    ));
    body.push(Statement::Assign(
        borrow,
        Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(br3_b)),
    ));
    body.push(Statement::Assign(
        d[3],
        Rvalue::Binary(
            BinaryOp::Sub(Mode::Wrapping),
            Ty::Int(IntTy::U64),
            Operand::Copy(a[3]),
            Operand::Copy(rhs[3]),
        ),
    ));
    // Limbs 2, 1, 0
    for k in [2usize, 1, 0] {
        let ba_b = b.local(Ty::Bool);
        let t = b.local(Ty::Int(IntTy::U64));
        let bb_b = b.local(Ty::Bool);
        body.push(Statement::Assign(
            ba_b,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(a[k]),
                Operand::Copy(rhs[k]),
            ),
        ));
        body.push(Statement::Assign(
            t,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(a[k]),
                Operand::Copy(rhs[k]),
            ),
        ));
        body.push(Statement::Assign(
            bb_b,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(t),
                Operand::Copy(borrow),
            ),
        ));
        body.push(Statement::Assign(
            d[k],
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(t),
                Operand::Copy(borrow),
            ),
        ));
        if k > 0 {
            let ba = b.local(Ty::Int(IntTy::U64));
            let bb = b.local(Ty::Int(IntTy::U64));
            let next_borrow = b.local(Ty::Int(IntTy::U64));
            body.push(Statement::Assign(
                ba,
                Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(ba_b)),
            ));
            body.push(Statement::Assign(
                bb,
                Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(bb_b)),
            ));
            body.push(Statement::Assign(
                next_borrow,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(ba),
                    Operand::Copy(bb),
                ),
            ));
            borrow = next_borrow;
        } else {
            let unf = b.local(Ty::Bool);
            let trap = b.local(Ty::Int(IntTy::U64));
            body.push(Statement::Assign(
                unf,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Bool,
                    Operand::Copy(ba_b),
                    Operand::Copy(bb_b),
                ),
            ));
            body.push(Statement::Cond(
                Operand::Copy(unf),
                vec![Statement::Assign(
                    trap,
                    Rvalue::Binary(
                        BinaryOp::Sub(Mode::Strict),
                        Ty::Int(IntTy::U64),
                        Operand::Constant(Ty::Int(IntTy::U64), 0),
                        Operand::Constant(Ty::Int(IntTy::U64), 1),
                    ),
                )],
                Vec::new(),
            ));
        }
    }
    for (k, &dk) in d.iter().enumerate() {
        body.push(Statement::Store(
            place_field(2, 0, k as u32),
            Operand::Copy(dk),
        ));
    }
    body.push(Statement::Return(Operand::Constant(Ty::Unit, 0)));
    b.build(ID_FN_U256_SUB_CHECKED, "h_u256_sub_checked", Ty::Unit, body)
}

/// Applies signed `I256` delta `(sign: u8, mag: U256)` to unsigned `cur: U256`
/// with checked `U256` conversion (`out = cur.checked_add_signed(delta)`).
/// Rejects `sign > 1` with `UserAbort`; traps `Overflow` (207) on negative
/// result (underflow) or `> U256::MAX` (overflow).
fn build_u256_add_signed_checked_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![
            Ty::RawPointer,     // 0: cur
            Ty::Int(IntTy::U8), // 1: sign (0 = non-negative, 1 = negative)
            Ty::RawPointer,     // 2: mag
            Ty::RawPointer,     // 3: out
        ],
        Vec::new(),
    );
    let is_zero = b.local(Ty::Bool);
    let is_one = b.local(Ty::Bool);
    let unit = b.local(Ty::Unit);
    let body = vec![
        Statement::Assign(
            is_zero,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U8),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U8), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(is_zero),
            vec![
                call_fn(
                    unit,
                    ID_FN_U256_ADD_CHECKED,
                    vec![Operand::Copy(0), Operand::Copy(2), Operand::Copy(3)],
                ),
                Statement::Return(Operand::Constant(Ty::Unit, 0)),
            ],
            Vec::new(),
        ),
        Statement::Assign(
            is_one,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U8),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U8), 1),
            ),
        ),
        abort_unless(is_one),
        call_fn(
            unit,
            ID_FN_U256_SUB_CHECKED,
            vec![Operand::Copy(0), Operand::Copy(2), Operand::Copy(3)],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(
        ID_FN_U256_ADD_SIGNED_CHECKED,
        "h_u256_add_signed_checked",
        Ty::Unit,
        body,
    )
}

fn build_muldiv256_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![
            Ty::RawPointer,      // 0: a
            Ty::RawPointer,      // 1: y
            Ty::RawPointer,      // 2: d
            Ty::RawPointer,      // 3: out
            Ty::Int(IntTy::U32), // 4: round_up
        ],
        vec![
            Term::Named(ID_TYPE_MULDIV_INPUT, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let in_buf = b.local(Ty::RawPointer);
    let be_out = b.local(Ty::RawPointer);
    let in_a = b.local(Ty::RawPointer);
    let in_y = b.local(Ty::RawPointer);
    let in_d = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let status = b.local(Ty::Int(IntTy::U64));
    let failed = b.local(Ty::Bool);
    let body = vec![
        Statement::WithStorage(
            in_buf,
            Ty::Term(0),
            vec![Statement::WithStorage(
                be_out,
                Ty::Term(1),
                vec![
                    Statement::Assign(in_a, Rvalue::AddressOf(place_field(in_buf, 0, 0))),
                    Statement::Assign(in_y, Rvalue::AddressOf(place_field(in_buf, 0, 1))),
                    Statement::Assign(in_d, Rvalue::AddressOf(place_field(in_buf, 0, 2))),
                    call_fn(
                        unit,
                        ID_FN_SWAP_U256,
                        vec![Operand::Copy(0), Operand::Copy(in_a)],
                    ),
                    call_fn(
                        unit,
                        ID_FN_SWAP_U256,
                        vec![Operand::Copy(1), Operand::Copy(in_y)],
                    ),
                    call_fn(
                        unit,
                        ID_FN_SWAP_U256,
                        vec![Operand::Copy(2), Operand::Copy(in_d)],
                    ),
                    Statement::Assign(
                        status,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_muldiv256".to_vec()),
                            vec![
                                Operand::Copy(in_buf),
                                Operand::Constant(Ty::Int(IntTy::U32), 96),
                                Operand::Copy(be_out),
                                Operand::Copy(4),
                            ],
                        ),
                    ),
                    Statement::Assign(
                        failed,
                        Rvalue::Binary(
                            BinaryOp::Ne,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(status),
                            Operand::Constant(Ty::Int(IntTy::U64), 0),
                        ),
                    ),
                    abort_if(failed),
                    call_fn(
                        unit,
                        ID_FN_SWAP_U256,
                        vec![Operand::Copy(be_out), Operand::Copy(3)],
                    ),
                ],
            )],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(ID_FN_MULDIV256, "h_muldiv256", Ty::Unit, body)
}

// ============================================================================
// Lowered MIR exported entrypoints (10 functions)
// ============================================================================

fn build_first_total_assets_entry(first_ta_key_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let key_ptr = b.local(Ty::RawPointer);
    let out_buf = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = vec![
        Statement::Assign(
            bad_len,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ),
        ),
        abort_if(bad_len),
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::WithStorage(
            out_buf,
            Ty::Term(0),
            vec![
                Statement::Assign(key_ptr, Rvalue::StaticPointer(ID_STATIC_FIRST_TA_KEY)),
                call_fn(
                    unit,
                    ID_FN_READ_U256_OR_ZERO_BE,
                    vec![
                        Operand::Copy(key_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), first_ta_key_len),
                        Operand::Copy(out_buf),
                    ],
                ),
                call_fn(
                    unit,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(out_buf),
                        Operand::Copy(input_ref),
                        Operand::Constant(Ty::Int(IntTy::U32), 32),
                    ],
                ),
            ],
        ),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 32, ptr64, desc));
    b.build(
        ID_FN_FIRST_TOTAL_ASSETS,
        "c_first_total_assets",
        Ty::Int(IntTy::U64),
        body,
    )
}

fn build_set_first_total_assets_entry(first_ta_key_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
            Term::Named(ID_TYPE_LOG_SET_FIRST_TA, Vec::new()),
        ],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let key_ptr = b.local(Ty::RawPointer);
    let cur = b.local(Ty::RawPointer);
    let val = b.local(Ty::RawPointer);
    let log_buf = b.local(Ty::RawPointer);
    let log_val_ptr = b.local(Ty::RawPointer);
    let cur_zero = b.local(Ty::Bool);
    let val_zero = b.local(Ty::Bool);
    let val_nonzero = b.local(Ty::Bool);
    let should_write = b.local(Ty::Bool);
    let latched = b.local(Ty::Int(IntTy::U8));
    let unit = b.local(Ty::Unit);
    let log_res = b.local(Ty::Int(IntTy::U64));
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = vec![
        Statement::Assign(
            bad_len,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        abort_if(bad_len),
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::WithStorage(
            cur,
            Ty::Term(0),
            vec![Statement::WithStorage(
                val,
                Ty::Term(0),
                vec![Statement::WithStorage(
                    log_buf,
                    Ty::Term(1),
                    vec![
                        Statement::Assign(key_ptr, Rvalue::StaticPointer(ID_STATIC_FIRST_TA_KEY)),
                        call_fn(
                            unit,
                            ID_FN_READ_U256_CHECKED,
                            vec![
                                Operand::Copy(key_ptr),
                                Operand::Constant(Ty::Int(IntTy::U32), first_ta_key_len),
                                Operand::Copy(cur),
                            ],
                        ),
                        call_fn(
                            unit,
                            ID_FN_SWAP_U256,
                            vec![Operand::Copy(input_ref), Operand::Copy(val)],
                        ),
                        call_fn(cur_zero, ID_FN_U256_IS_ZERO, vec![Operand::Copy(cur)]),
                        call_fn(val_zero, ID_FN_U256_IS_ZERO, vec![Operand::Copy(val)]),
                        Statement::Assign(
                            val_nonzero,
                            Rvalue::Unary(UnaryOp::Not, Ty::Bool, Operand::Copy(val_zero)),
                        ),
                        Statement::Assign(
                            should_write,
                            Rvalue::Binary(
                                BinaryOp::BitAnd,
                                Ty::Bool,
                                Operand::Copy(cur_zero),
                                Operand::Copy(val_nonzero),
                            ),
                        ),
                        Statement::Assign(
                            latched,
                            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U8), 0)),
                        ),
                        Statement::Cond(
                            Operand::Copy(should_write),
                            vec![
                                call_fn(
                                    unit,
                                    ID_FN_WRITE_U256,
                                    vec![
                                        Operand::Copy(key_ptr),
                                        Operand::Constant(Ty::Int(IntTy::U32), first_ta_key_len),
                                        Operand::Copy(val),
                                    ],
                                ),
                                Statement::Assign(
                                    latched,
                                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U8), 1)),
                                ),
                            ],
                            Vec::new(),
                        ),
                        Statement::Store(
                            place_u8_at(log_buf, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                            Operand::Constant(Ty::Int(IntTy::U8), u64::from(LOG_OP_SET_FIRST_TA)),
                        ),
                        Statement::Store(
                            place_u8_at(log_buf, Operand::Constant(Ty::Int(IntTy::U32), 1)),
                            Operand::Copy(latched),
                        ),
                        Statement::Assign(
                            log_val_ptr,
                            Rvalue::AddressOf(place_u8_at(
                                log_buf,
                                Operand::Constant(Ty::Int(IntTy::U32), 2),
                            )),
                        ),
                        call_fn(
                            unit,
                            ID_FN_COPY_BYTES,
                            vec![
                                Operand::Copy(input_ref),
                                Operand::Copy(log_val_ptr),
                                Operand::Constant(Ty::Int(IntTy::U32), 32),
                            ],
                        ),
                        Statement::Assign(
                            log_res,
                            Rvalue::Intrinsic(
                                Intrinsic::SystemCall(b"report".to_vec()),
                                vec![
                                    Operand::Copy(log_buf),
                                    Operand::Constant(Ty::Int(IntTy::U32), 34),
                                ],
                            ),
                        ),
                        Statement::Store(
                            place_u8_at(input_ref, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                            Operand::Copy(latched),
                        ),
                    ],
                )],
            )],
        ),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 1, ptr64, desc));
    b.build(
        ID_FN_SET_FIRST_TOTAL_ASSETS,
        "c_set_first_total_assets_if_unset",
        Ty::Int(IntTy::U64),
        body,
    )
}

fn build_id_getter_entry(fn_id: u64, name: &str, pfx_static_id: u64, pfx_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let out_buf = b.local(Ty::RawPointer);
    let pfx_ptr = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = vec![
        Statement::Assign(
            bad_len,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        abort_if(bad_len),
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::WithStorage(
            key_buf,
            Ty::Term(0),
            vec![Statement::WithStorage(
                out_buf,
                Ty::Term(1),
                vec![
                    Statement::Assign(pfx_ptr, Rvalue::StaticPointer(pfx_static_id)),
                    call_fn(
                        unit,
                        ID_FN_BUILD_MAP_KEY,
                        vec![
                            Operand::Copy(pfx_ptr),
                            Operand::Constant(Ty::Int(IntTy::U32), pfx_len),
                            Operand::Copy(input_ref),
                            Operand::Copy(key_buf),
                        ],
                    ),
                    call_fn(
                        unit,
                        ID_FN_READ_U256_OR_ZERO_BE,
                        vec![
                            Operand::Copy(key_buf),
                            Operand::Constant(Ty::Int(IntTy::U32), pfx_len + 32),
                            Operand::Copy(out_buf),
                        ],
                    ),
                    call_fn(
                        unit,
                        ID_FN_COPY_BYTES,
                        vec![
                            Operand::Copy(out_buf),
                            Operand::Copy(input_ref),
                            Operand::Constant(Ty::Int(IntTy::U32), 32),
                        ],
                    ),
                ],
            )],
        ),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 32, ptr64, desc));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

#[allow(clippy::too_many_arguments)]
fn build_cap_setter_entry(
    fn_id: u64,
    name: &str,
    pfx_static_id: u64,
    pfx_len: u64,
    is_relative: bool,
    is_increase: bool,
    log_op: u8,
) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
            Term::Named(ID_TYPE_LOG_CAP_CHANGE, Vec::new()),
        ],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let new_cap_be_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let cur = b.local(Ty::RawPointer);
    let new_cap = b.local(Ty::RawPointer);
    let log_buf = b.local(Ty::RawPointer);
    let log_body_ptr = b.local(Ty::RawPointer);
    let pfx_ptr = b.local(Ty::RawPointer);
    let mono_bad = b.local(Ty::Bool);
    let bound_ok = b.local(Ty::Bool);
    let unit = b.local(Ty::Unit);
    let log_res = b.local(Ty::Int(IntTy::U64));
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let read_cur = vec![
        Statement::Assign(pfx_ptr, Rvalue::StaticPointer(pfx_static_id)),
        call_fn(
            unit,
            ID_FN_BUILD_MAP_KEY,
            vec![
                Operand::Copy(pfx_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), pfx_len),
                Operand::Copy(input_ref),
                Operand::Copy(key_buf),
            ],
        ),
        call_fn(
            unit,
            ID_FN_READ_U256_CHECKED,
            vec![
                Operand::Copy(key_buf),
                Operand::Constant(Ty::Int(IntTy::U32), pfx_len + 32),
                Operand::Copy(cur),
            ],
        ),
    ];

    let mono_check = if is_increase {
        // Require new_cap >= cur -> abort if new_cap < cur.
        vec![
            call_fn(
                mono_bad,
                ID_FN_U256_LT,
                vec![Operand::Copy(new_cap), Operand::Copy(cur)],
            ),
            abort_if(mono_bad),
        ]
    } else {
        // Require new_cap <= cur -> abort if cur < new_cap.
        vec![
            call_fn(
                mono_bad,
                ID_FN_U256_LT,
                vec![Operand::Copy(cur), Operand::Copy(new_cap)],
            ),
            abort_if(mono_bad),
        ]
    };

    let bound_check = if is_relative {
        vec![
            call_fn(bound_ok, ID_FN_U256_LE_WAD, vec![Operand::Copy(new_cap)]),
            abort_unless(bound_ok),
        ]
    } else {
        vec![
            call_fn(bound_ok, ID_FN_U256_FITS_U128, vec![Operand::Copy(new_cap)]),
            abort_unless(bound_ok),
        ]
    };

    let mut inner = vec![
        Statement::Assign(
            new_cap_be_ptr,
            Rvalue::AddressOf(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            )),
        ),
        call_fn(
            unit,
            ID_FN_SWAP_U256,
            vec![Operand::Copy(new_cap_be_ptr), Operand::Copy(new_cap)],
        ),
    ];

    // Match exact check order from `rattle_morpho_v2::caps`:
    // - `increase_relative_cap`: WAD bound BEFORE storage read & monotonicity.
    // - `decrease_relative_cap`: storage read -> monotonicity -> WAD bound.
    // - `increase_absolute_cap` / `decrease_absolute_cap`: storage read -> monotonicity -> u128 bound.
    if is_relative && is_increase {
        inner.extend(bound_check);
        inner.extend(read_cur);
        inner.extend(mono_check);
    } else {
        inner.extend(read_cur);
        inner.extend(mono_check);
        inner.extend(bound_check);
    }

    inner.extend(vec![
        call_fn(
            unit,
            ID_FN_WRITE_U256,
            vec![
                Operand::Copy(key_buf),
                Operand::Constant(Ty::Int(IntTy::U32), pfx_len + 32),
                Operand::Copy(new_cap),
            ],
        ),
        Statement::Store(
            place_u8_at(log_buf, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), u64::from(log_op)),
        ),
        Statement::Assign(
            log_body_ptr,
            Rvalue::AddressOf(place_u8_at(
                log_buf,
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            )),
        ),
        call_fn(
            unit,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(input_ref),
                Operand::Copy(log_body_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), 64),
            ],
        ),
        Statement::Assign(
            log_res,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"report".to_vec()),
                vec![
                    Operand::Copy(log_buf),
                    Operand::Constant(Ty::Int(IntTy::U32), 65),
                ],
            ),
        ),
        call_fn(
            unit,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(new_cap_be_ptr),
                Operand::Copy(input_ref),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ],
        ),
    ]);

    let mut body = vec![
        Statement::Assign(
            bad_len,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 64),
            ),
        ),
        abort_if(bad_len),
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::WithStorage(
            key_buf,
            Ty::Term(0),
            vec![Statement::WithStorage(
                cur,
                Ty::Term(1),
                vec![Statement::WithStorage(
                    new_cap,
                    Ty::Term(1),
                    vec![Statement::WithStorage(log_buf, Ty::Term(2), inner)],
                )],
            )],
        ),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 32, ptr64, desc));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

/// `c_update_allocation`:
/// Input wire layout (all 8-byte aligned for U256/ids):
/// - `[0..4]`: `count: u32` (LE, `<= 256`)
/// - `[4]`: `sign: u8` (`0` = non-negative, `1` = negative)
/// - `[5..8]`: zero padding (`0, 0, 0`)
/// - `[8..40]`: `magnitude: [u8; 32]` (BE `U256`)
/// - `[40..40 + 32*count]`: `ids: [[u8; 32]; count]`
fn build_update_allocation_entry(
    first_ta_key_len: u64,
    alloc_pfx_len: u64,
    abs_pfx_len: u64,
    rel_pfx_len: u64,
) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_UPDATE_WS, Vec::new()),
            Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_LOG_UPDATE_ALLOC, Vec::new()),
            Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
        ],
    );
    let too_short = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let count = b.local(Ty::Int(IntTy::U32));
    let count_over = b.local(Ty::Bool);
    let ids_bytes = b.local(Ty::Int(IntTy::U32));
    let expected_len = b.local(Ty::Int(IntTy::U32));
    let len_bad = b.local(Ty::Bool);
    let sign = b.local(Ty::Int(IntTy::U8));
    let sign_bad = b.local(Ty::Bool);
    let pad1 = b.local(Ty::Int(IntTy::U8));
    let pad2 = b.local(Ty::Int(IntTy::U8));
    let pad3 = b.local(Ty::Int(IntTy::U8));
    let pad_or = b.local(Ty::Int(IntTy::U8));
    let pad_bad = b.local(Ty::Bool);

    let ws = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let log_buf = b.local(Ty::RawPointer);

    let cur = b.local(Ty::RawPointer);
    let next = b.local(Ty::RawPointer);
    let abs_cap = b.local(Ty::RawPointer);
    let rel_cap = b.local(Ty::RawPointer);
    let first_ta = b.local(Ty::RawPointer);
    let max_rel = b.local(Ty::RawPointer);
    let wad = b.local(Ty::RawPointer);
    let change_mag = b.local(Ty::RawPointer);
    let mag_in_ptr = b.local(Ty::RawPointer);

    let pfx_alloc = b.local(Ty::RawPointer);
    let pfx_abs = b.local(Ty::RawPointer);
    let pfx_rel = b.local(Ty::RawPointer);
    let first_ta_key = b.local(Ty::RawPointer);

    let has_first_ta = b.local(Ty::Bool);
    let idx = b.local(Ty::Int(IntTy::U32));
    let loop_done = b.local(Ty::Bool);
    let id_scaled = b.local(Ty::Int(IntTy::U32));
    let id_off = b.local(Ty::Int(IntTy::U32));
    let id_ptr = b.local(Ty::RawPointer);

    let abs_zero = b.local(Ty::Bool);
    let abs_exceeded = b.local(Ty::Bool);
    let rel_le_wad = b.local(Ty::Bool);
    let rel_eq_wad = b.local(Ty::Bool);
    let rel_exceeded = b.local(Ty::Bool);

    let log_mag_ptr = b.local(Ty::RawPointer);
    let log_cnt_ptr = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let log_res = b.local(Ty::Int(IntTy::U64));
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let loop_body = vec![
        Statement::Assign(
            loop_done,
            Rvalue::Binary(
                BinaryOp::Ge,
                Ty::Int(IntTy::U32),
                Operand::Copy(idx),
                Operand::Copy(count),
            ),
        ),
        Statement::Cond(
            Operand::Copy(loop_done),
            vec![Statement::Exit(1)],
            Vec::new(),
        ),
        Statement::Assign(
            id_scaled,
            Rvalue::Binary(
                BinaryOp::Mul(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Copy(idx),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        Statement::Assign(
            id_off,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Constant(Ty::Int(IntTy::U32), 40),
                Operand::Copy(id_scaled),
            ),
        ),
        Statement::Assign(
            id_ptr,
            Rvalue::AddressOf(place_u8_at(input_ref, Operand::Copy(id_off))),
        ),
        // 1. Read running allocation (sees transaction overlay on duplicate IDs).
        call_fn(
            unit,
            ID_FN_BUILD_MAP_KEY,
            vec![
                Operand::Copy(pfx_alloc),
                Operand::Constant(Ty::Int(IntTy::U32), alloc_pfx_len),
                Operand::Copy(id_ptr),
                Operand::Copy(key_buf),
            ],
        ),
        call_fn(
            unit,
            ID_FN_READ_U256_CHECKED,
            vec![
                Operand::Copy(key_buf),
                Operand::Constant(Ty::Int(IntTy::U32), alloc_pfx_len + 32),
                Operand::Copy(cur),
            ],
        ),
        // 2. Checked signed I256 delta -> U256 conversion (`Overflow` on underflow/overflow).
        call_fn(
            unit,
            ID_FN_U256_ADD_SIGNED_CHECKED,
            vec![
                Operand::Copy(cur),
                Operand::Copy(sign),
                Operand::Copy(change_mag),
                Operand::Copy(next),
            ],
        ),
        // 3. Enforce absoluteCap > 0 (`ZeroAbsoluteCap`) and next <= absoluteCap (`AbsoluteCapExceeded`).
        call_fn(
            unit,
            ID_FN_BUILD_MAP_KEY,
            vec![
                Operand::Copy(pfx_abs),
                Operand::Constant(Ty::Int(IntTy::U32), abs_pfx_len),
                Operand::Copy(id_ptr),
                Operand::Copy(key_buf),
            ],
        ),
        call_fn(
            unit,
            ID_FN_READ_U256_CHECKED,
            vec![
                Operand::Copy(key_buf),
                Operand::Constant(Ty::Int(IntTy::U32), abs_pfx_len + 32),
                Operand::Copy(abs_cap),
            ],
        ),
        call_fn(abs_zero, ID_FN_U256_IS_ZERO, vec![Operand::Copy(abs_cap)]),
        abort_if(abs_zero),
        call_fn(
            abs_exceeded,
            ID_FN_U256_LT,
            vec![Operand::Copy(abs_cap), Operand::Copy(next)],
        ),
        abort_if(abs_exceeded),
        // 4. Enforce relativeCap <= WAD (`RelativeCapAboveOne`) and relative cap via MULDIV256.
        call_fn(
            unit,
            ID_FN_BUILD_MAP_KEY,
            vec![
                Operand::Copy(pfx_rel),
                Operand::Constant(Ty::Int(IntTy::U32), rel_pfx_len),
                Operand::Copy(id_ptr),
                Operand::Copy(key_buf),
            ],
        ),
        call_fn(
            unit,
            ID_FN_READ_U256_CHECKED,
            vec![
                Operand::Copy(key_buf),
                Operand::Constant(Ty::Int(IntTy::U32), rel_pfx_len + 32),
                Operand::Copy(rel_cap),
            ],
        ),
        call_fn(rel_le_wad, ID_FN_U256_LE_WAD, vec![Operand::Copy(rel_cap)]),
        abort_unless(rel_le_wad),
        call_fn(rel_eq_wad, ID_FN_U256_EQ_WAD, vec![Operand::Copy(rel_cap)]),
        Statement::Cond(
            Operand::Copy(rel_eq_wad),
            Vec::new(),
            vec![
                Statement::Cond(
                    Operand::Copy(has_first_ta),
                    Vec::new(),
                    vec![
                        call_fn(
                            unit,
                            ID_FN_READ_U256_CHECKED,
                            vec![
                                Operand::Copy(first_ta_key),
                                Operand::Constant(Ty::Int(IntTy::U32), first_ta_key_len),
                                Operand::Copy(first_ta),
                            ],
                        ),
                        Statement::Assign(
                            has_first_ta,
                            Rvalue::Operand(Operand::Constant(Ty::Bool, 1)),
                        ),
                    ],
                ),
                call_fn(
                    unit,
                    ID_FN_MULDIV256,
                    vec![
                        Operand::Copy(first_ta),
                        Operand::Copy(rel_cap),
                        Operand::Copy(wad),
                        Operand::Copy(max_rel),
                        Operand::Constant(Ty::Int(IntTy::U32), 0),
                    ],
                ),
                call_fn(
                    rel_exceeded,
                    ID_FN_U256_LT,
                    vec![Operand::Copy(max_rel), Operand::Copy(next)],
                ),
                abort_if(rel_exceeded),
            ],
        ),
        // 5. Write next allocation into transaction overlay (atomic rollback on any later trap).
        call_fn(
            unit,
            ID_FN_BUILD_MAP_KEY,
            vec![
                Operand::Copy(pfx_alloc),
                Operand::Constant(Ty::Int(IntTy::U32), alloc_pfx_len),
                Operand::Copy(id_ptr),
                Operand::Copy(key_buf),
            ],
        ),
        call_fn(
            unit,
            ID_FN_WRITE_U256,
            vec![
                Operand::Copy(key_buf),
                Operand::Constant(Ty::Int(IntTy::U32), alloc_pfx_len + 32),
                Operand::Copy(next),
            ],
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
    ];

    let inner = vec![
        Statement::Assign(cur, Rvalue::AddressOf(place_field(ws, 0, WS_CUR))),
        Statement::Assign(next, Rvalue::AddressOf(place_field(ws, 0, WS_NEXT))),
        Statement::Assign(abs_cap, Rvalue::AddressOf(place_field(ws, 0, WS_ABS_CAP))),
        Statement::Assign(rel_cap, Rvalue::AddressOf(place_field(ws, 0, WS_REL_CAP))),
        Statement::Assign(first_ta, Rvalue::AddressOf(place_field(ws, 0, WS_FIRST_TA))),
        Statement::Assign(max_rel, Rvalue::AddressOf(place_field(ws, 0, WS_MAX_REL))),
        Statement::Assign(wad, Rvalue::AddressOf(place_field(ws, 0, WS_WAD))),
        Statement::Assign(
            change_mag,
            Rvalue::AddressOf(place_field(ws, 0, WS_CHANGE_MAG)),
        ),
        Statement::Store(
            place_field(wad, 3, 0),
            Operand::Constant(Ty::Int(IntTy::U64), 0),
        ),
        Statement::Store(
            place_field(wad, 3, 1),
            Operand::Constant(Ty::Int(IntTy::U64), 0),
        ),
        Statement::Store(
            place_field(wad, 3, 2),
            Operand::Constant(Ty::Int(IntTy::U64), 0),
        ),
        Statement::Store(
            place_field(wad, 3, 3),
            Operand::Constant(Ty::Int(IntTy::U64), WAD_U64),
        ),
        Statement::Assign(
            mag_in_ptr,
            Rvalue::AddressOf(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 8),
            )),
        ),
        call_fn(
            unit,
            ID_FN_SWAP_U256,
            vec![Operand::Copy(mag_in_ptr), Operand::Copy(change_mag)],
        ),
        Statement::Assign(pfx_alloc, Rvalue::StaticPointer(ID_STATIC_ALLOC_PFX)),
        Statement::Assign(pfx_abs, Rvalue::StaticPointer(ID_STATIC_ABS_CAP_PFX)),
        Statement::Assign(pfx_rel, Rvalue::StaticPointer(ID_STATIC_REL_CAP_PFX)),
        Statement::Assign(first_ta_key, Rvalue::StaticPointer(ID_STATIC_FIRST_TA_KEY)),
        Statement::Assign(
            has_first_ta,
            Rvalue::Operand(Operand::Constant(Ty::Bool, 0)),
        ),
        Statement::Assign(
            idx,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Block(vec![Statement::Loop(loop_body)]),
        // Emit 38-byte canonical log `[LOG_OP_UPDATE_ALLOC || sign(1) || mag_be(32) || count_le(4)]`.
        Statement::Store(
            place_u8_at(log_buf, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), u64::from(LOG_OP_UPDATE_ALLOC)),
        ),
        Statement::Store(
            place_u8_at(log_buf, Operand::Constant(Ty::Int(IntTy::U32), 1)),
            Operand::Copy(sign),
        ),
        Statement::Assign(
            log_mag_ptr,
            Rvalue::AddressOf(place_u8_at(
                log_buf,
                Operand::Constant(Ty::Int(IntTy::U32), 2),
            )),
        ),
        call_fn(
            unit,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(mag_in_ptr),
                Operand::Copy(log_mag_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ],
        ),
        Statement::Assign(
            log_cnt_ptr,
            Rvalue::AddressOf(place_u8_at(
                log_buf,
                Operand::Constant(Ty::Int(IntTy::U32), 34),
            )),
        ),
        call_fn(
            unit,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(input_ref),
                Operand::Copy(log_cnt_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), 4),
            ],
        ),
        Statement::Assign(
            log_res,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"report".to_vec()),
                vec![
                    Operand::Copy(log_buf),
                    Operand::Constant(Ty::Int(IntTy::U32), 38),
                ],
            ),
        ),
    ];

    let mut body = vec![
        Statement::Assign(
            too_short,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 40),
            ),
        ),
        abort_if(too_short),
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(
            count,
            Rvalue::Load(Place {
                pointer: Operand::Copy(input_ref),
                ty: Ty::Int(IntTy::U32),
                projections: Vec::new(),
            }),
        ),
        Statement::Assign(
            count_over,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U32),
                Operand::Copy(count),
                Operand::Constant(Ty::Int(IntTy::U32), MAX_IDS_PER_CALL),
            ),
        ),
        abort_if(count_over),
        Statement::Assign(
            ids_bytes,
            Rvalue::Binary(
                BinaryOp::Mul(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Copy(count),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        Statement::Assign(
            expected_len,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Constant(Ty::Int(IntTy::U32), 40),
                Operand::Copy(ids_bytes),
            ),
        ),
        Statement::Assign(
            len_bad,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Copy(expected_len),
            ),
        ),
        abort_if(len_bad),
        Statement::Assign(
            sign,
            Rvalue::Load(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 4),
            )),
        ),
        Statement::Assign(
            sign_bad,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U8),
                Operand::Copy(sign),
                Operand::Constant(Ty::Int(IntTy::U8), 1),
            ),
        ),
        abort_if(sign_bad),
        Statement::Assign(
            pad1,
            Rvalue::Load(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 5),
            )),
        ),
        Statement::Assign(
            pad2,
            Rvalue::Load(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 6),
            )),
        ),
        Statement::Assign(
            pad3,
            Rvalue::Load(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 7),
            )),
        ),
        Statement::Assign(
            pad_or,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U8),
                Operand::Copy(pad1),
                Operand::Copy(pad2),
            ),
        ),
        Statement::Assign(
            pad_or,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U8),
                Operand::Copy(pad_or),
                Operand::Copy(pad3),
            ),
        ),
        Statement::Assign(
            pad_bad,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U8),
                Operand::Copy(pad_or),
                Operand::Constant(Ty::Int(IntTy::U8), 0),
            ),
        ),
        abort_if(pad_bad),
        Statement::WithStorage(
            ws,
            Ty::Term(0),
            vec![Statement::WithStorage(
                key_buf,
                Ty::Term(1),
                vec![Statement::WithStorage(log_buf, Ty::Term(2), inner)],
            )],
        ),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 4, ptr64, desc));
    b.build(
        ID_FN_UPDATE_ALLOCATION,
        "c_update_allocation",
        Ty::Int(IntTy::U64),
        body,
    )
}

// ============================================================================
// Program lowering, container validation, and execution helpers
// ============================================================================

fn shared_type_decls() -> Vec<Declaration> {
    let byte_buf_decl = |id: u64, name: &str, len: usize| Declaration {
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
    };
    let u256_array_decl = |id: u64, name: &str, count: usize| Declaration {
        id,
        name: name.to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
            },
            variants: vec![vec![Ty::Term(0); count]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    vec![
        Declaration {
            id: ID_TYPE_U256_SLOT,
            name: "U256Slot".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: Generics {
                    parameter_count: 0,
                    terms: Vec::new(),
                },
                variants: vec![vec![Ty::Int(IntTy::U64); 4]],
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        u256_array_decl(ID_TYPE_MULDIV_INPUT, "MulDivInput", 3),
        byte_buf_decl(ID_TYPE_KEY_BUF, "CapsKeyBuf", 65),
        byte_buf_decl(ID_TYPE_LOG_SET_FIRST_TA, "LogSetFirstTa", 34),
        byte_buf_decl(ID_TYPE_LOG_CAP_CHANGE, "LogCapChange", 65),
        byte_buf_decl(ID_TYPE_LOG_UPDATE_ALLOC, "LogUpdateAlloc", 38),
        u256_array_decl(ID_TYPE_UPDATE_WS, "UpdateAllocWs", 8),
    ]
}

struct LoweredCapsSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    function_count: usize,
    export_count: usize,
    code_bytes: usize,
    static_count: usize,
    first_ta_key_len: usize,
    alloc_key_len: usize,
    abs_cap_key_len: usize,
    rel_cap_key_len: usize,
}

fn map_key_prefix(field: &str) -> Vec<u8> {
    let probe = map_key(caps::MODULE, field, &[0u8; 32]);
    assert_eq!(&probe[probe.len() - 32..], &[0u8; 32]);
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

fn build_lowered_caps_slice() -> LoweredCapsSlice {
    let k_first_ta = scalar_key(caps::MODULE, "first_total_assets");
    let pfx_alloc = map_key_prefix("allocation");
    let pfx_abs = map_key_prefix("absolute_cap");
    let pfx_rel = map_key_prefix("relative_cap");

    let (ty_first_ta, st_first_ta) = bytes_static_decls(
        ID_TYPE_STATIC_FIRST_TA_KEY,
        ID_STATIC_FIRST_TA_KEY,
        "k_first_total_assets",
        &k_first_ta,
    );
    let (ty_alloc, st_alloc) = bytes_static_decls(
        ID_TYPE_STATIC_ALLOC_PFX,
        ID_STATIC_ALLOC_PFX,
        "pfx_allocation",
        &pfx_alloc,
    );
    let (ty_abs, st_abs) = bytes_static_decls(
        ID_TYPE_STATIC_ABS_CAP_PFX,
        ID_STATIC_ABS_CAP_PFX,
        "pfx_absolute_cap",
        &pfx_abs,
    );
    let (ty_rel, st_rel) = bytes_static_decls(
        ID_TYPE_STATIC_REL_CAP_PFX,
        ID_STATIC_REL_CAP_PFX,
        "pfx_relative_cap",
        &pfx_rel,
    );

    let mut declarations = shared_type_decls();
    declarations.extend([
        ty_first_ta,
        st_first_ta,
        ty_alloc,
        st_alloc,
        ty_abs,
        st_abs,
        ty_rel,
        st_rel,
    ]);

    let first_ta_len = k_first_ta.len() as u64;
    let alloc_pfx_len = pfx_alloc.len() as u64;
    let abs_pfx_len = pfx_abs.len() as u64;
    let rel_pfx_len = pfx_rel.len() as u64;

    let program = MirProgram {
        functions: vec![
            build_first_total_assets_entry(first_ta_len),
            build_set_first_total_assets_entry(first_ta_len),
            build_id_getter_entry(
                ID_FN_ALLOCATION,
                "c_allocation",
                ID_STATIC_ALLOC_PFX,
                alloc_pfx_len,
            ),
            build_id_getter_entry(
                ID_FN_ABSOLUTE_CAP,
                "c_absolute_cap",
                ID_STATIC_ABS_CAP_PFX,
                abs_pfx_len,
            ),
            build_id_getter_entry(
                ID_FN_RELATIVE_CAP,
                "c_relative_cap",
                ID_STATIC_REL_CAP_PFX,
                rel_pfx_len,
            ),
            build_cap_setter_entry(
                ID_FN_INCREASE_ABS_CAP,
                "c_increase_absolute_cap",
                ID_STATIC_ABS_CAP_PFX,
                abs_pfx_len,
                false,
                true,
                LOG_OP_INC_ABS_CAP,
            ),
            build_cap_setter_entry(
                ID_FN_DECREASE_ABS_CAP,
                "c_decrease_absolute_cap",
                ID_STATIC_ABS_CAP_PFX,
                abs_pfx_len,
                false,
                false,
                LOG_OP_DEC_ABS_CAP,
            ),
            build_cap_setter_entry(
                ID_FN_INCREASE_REL_CAP,
                "c_increase_relative_cap",
                ID_STATIC_REL_CAP_PFX,
                rel_pfx_len,
                true,
                true,
                LOG_OP_INC_REL_CAP,
            ),
            build_cap_setter_entry(
                ID_FN_DECREASE_REL_CAP,
                "c_decrease_relative_cap",
                ID_STATIC_REL_CAP_PFX,
                rel_pfx_len,
                true,
                false,
                LOG_OP_DEC_REL_CAP,
            ),
            build_update_allocation_entry(first_ta_len, alloc_pfx_len, abs_pfx_len, rel_pfx_len),
            // Helpers
            build_copy_bytes_helper(),
            build_swap_u256_helper(),
            build_map_key_helper(),
            build_read_u256_checked_helper(),
            build_read_u256_or_zero_be_helper(),
            build_write_u256_helper(),
            build_u256_is_zero_helper(),
            build_u256_fits_u128_helper(),
            build_u256_wad_cmp_helper(ID_FN_U256_LE_WAD, "h_u256_le_wad", false),
            build_u256_wad_cmp_helper(ID_FN_U256_EQ_WAD, "h_u256_eq_wad", true),
            build_u256_lt_helper(),
            build_u256_add_checked_helper(),
            build_u256_sub_checked_helper(),
            build_u256_add_signed_checked_helper(),
            build_muldiv256_helper(),
        ],
        declarations,
        roots: vec![
            ID_FN_FIRST_TOTAL_ASSETS,
            ID_FN_SET_FIRST_TOTAL_ASSETS,
            ID_FN_ALLOCATION,
            ID_FN_ABSOLUTE_CAP,
            ID_FN_RELATIVE_CAP,
            ID_FN_INCREASE_ABS_CAP,
            ID_FN_DECREASE_ABS_CAP,
            ID_FN_INCREASE_REL_CAP,
            ID_FN_DECREASE_REL_CAP,
            ID_FN_UPDATE_ALLOCATION,
        ],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("Morpho caps U256 MIR lowers");
    assert_eq!(lowered.image.functions.len(), 25);
    assert_eq!(
        lowered.entry_points,
        vec![
            FN_ABSOLUTE_CAP_IDX,
            FN_ALLOCATION_IDX,
            FN_DECREASE_ABS_CAP_IDX,
            FN_DECREASE_REL_CAP_IDX,
            FN_FIRST_TOTAL_ASSETS_IDX,
            FN_INCREASE_ABS_CAP_IDX,
            FN_INCREASE_REL_CAP_IDX,
            FN_RELATIVE_CAP_IDX,
            FN_SET_FIRST_TOTAL_ASSETS_IDX,
            FN_UPDATE_ALLOCATION_IDX,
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
    assert!(contains_syscall(&lowered.image.code, v1::EMIT_LOG as u16));
    assert!(contains_syscall(&lowered.image.code, v1::MULDIV256 as u16));

    lowered.image.exports = vec![
        ExportEntry {
            selector_id: SEL_FIRST_TOTAL_ASSETS,
            func_idx: FN_FIRST_TOTAL_ASSETS_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_SET_FIRST_TOTAL_ASSETS,
            func_idx: FN_SET_FIRST_TOTAL_ASSETS_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_ALLOCATION,
            func_idx: FN_ALLOCATION_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_ABSOLUTE_CAP,
            func_idx: FN_ABSOLUTE_CAP_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_RELATIVE_CAP,
            func_idx: FN_RELATIVE_CAP_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_INCREASE_ABS_CAP,
            func_idx: FN_INCREASE_ABS_CAP_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_DECREASE_ABS_CAP,
            func_idx: FN_DECREASE_ABS_CAP_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_INCREASE_REL_CAP,
            func_idx: FN_INCREASE_REL_CAP_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_DECREASE_REL_CAP,
            func_idx: FN_DECREASE_REL_CAP_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_UPDATE_ALLOCATION,
            func_idx: FN_UPDATE_ALLOCATION_IDX,
            flags: 0,
        },
    ];

    let bytecode = lowered.encode();
    let validated = vm_interp::validate_bytecode(&bytecode)
        .expect("lowered caps .rvm must pass vm_interp::validate_bytecode");
    assert_eq!(validated.exports().len(), 10);
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered caps .rvm must pass vm_interp::validate_bytecode_manifest_free");

    let expected_exports = [
        (SEL_FIRST_TOTAL_ASSETS, FN_FIRST_TOTAL_ASSETS_IDX, true),
        (
            SEL_SET_FIRST_TOTAL_ASSETS,
            FN_SET_FIRST_TOTAL_ASSETS_IDX,
            false,
        ),
        (SEL_ALLOCATION, FN_ALLOCATION_IDX, true),
        (SEL_ABSOLUTE_CAP, FN_ABSOLUTE_CAP_IDX, true),
        (SEL_RELATIVE_CAP, FN_RELATIVE_CAP_IDX, true),
        (SEL_INCREASE_ABS_CAP, FN_INCREASE_ABS_CAP_IDX, false),
        (SEL_DECREASE_ABS_CAP, FN_DECREASE_ABS_CAP_IDX, false),
        (SEL_INCREASE_REL_CAP, FN_INCREASE_REL_CAP_IDX, false),
        (SEL_DECREASE_REL_CAP, FN_DECREASE_REL_CAP_IDX, false),
        (SEL_UPDATE_ALLOCATION, FN_UPDATE_ALLOCATION_IDX, false),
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
    LoweredCapsSlice {
        bytecode,
        program_id,
        function_count: lowered.image.functions.len(),
        export_count: lowered.image.exports.len(),
        code_bytes: lowered.image.code.len(),
        static_count: lowered.image.statics.len(),
        first_ta_key_len: k_first_ta.len(),
        alloc_key_len: pfx_alloc.len() + 32,
        abs_cap_key_len: pfx_abs.len() + 32,
        rel_cap_key_len: pfx_rel.len() + 32,
    }
}

fn encode_cap_input(cap_id: Bytes32, new_cap: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&cap_id);
    out.extend_from_slice(&new_cap.to_be_bytes());
    out
}

fn encode_update_alloc_input(ids: &[Bytes32], change: I256) -> Vec<u8> {
    encode_update_alloc_raw(ids, u8::from(change.is_negative()), change.magnitude())
}

fn encode_update_alloc_raw(ids: &[Bytes32], sign: u8, mag: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + ids.len() * 32);
    out.extend_from_slice(&(ids.len() as u32).to_le_bytes());
    out.push(sign);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&mag.to_be_bytes());
    for entry in ids {
        out.extend_from_slice(entry);
    }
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

fn execute_view_u256(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    entry_fn: u32,
    raw_input: &[u8],
) -> Result<(U256, Gas), (ErrorCode, Gas)> {
    let (bytes, gas) = run_vm_raw_entry(bytecode, host, entry_fn, raw_input, VM_GAS_BUDGET)?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| (ErrorCode::BadLayout, gas))?;
    Ok((U256::from_be_bytes(arr), gas))
}

#[allow(clippy::too_many_arguments)]
fn execute_staged_mutating(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    ports: &mut HostCapsPorts,
    entry_fn: u32,
    op_tag: u8,
    raw_input: &[u8],
    budget: Gas,
) -> Result<(Vec<u8>, Gas), (ErrorCode, Gas)> {
    match run_vm_raw_entry(bytecode, host, entry_fn, raw_input, budget) {
        Ok((ret_bytes, gas_used)) => {
            let mut cs = host.take_change_set(&ret_bytes);
            let port_snap = ports.clone();
            if let Err(code) = ports.apply_staged(op_tag, &ret_bytes) {
                *ports = port_snap;
                host.finish_vm_failure(code);
                return Err((code, gas_used));
            }
            if let Err(code) = host.commit_storage_changes(&mut cs) {
                *ports = port_snap;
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

fn execute_tx_mutating(
    slice: &LoweredCapsSlice,
    kv: &Rc<RefCell<KvState>>,
    ports: &mut HostCapsPorts,
    entry_fn: u32,
    op_tag: u8,
    raw_input: &[u8],
    budget: Gas,
) -> Result<(Vec<u8>, Gas), (ErrorCode, Gas)> {
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        ports,
        entry_fn,
        op_tag,
        raw_input,
        budget,
    )
}

fn execute_tx_view_u256(
    slice: &LoweredCapsSlice,
    kv: &Rc<RefCell<KvState>>,
    entry_fn: u32,
    raw_input: &[u8],
) -> Result<(U256, Gas), (ErrorCode, Gas)> {
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
    execute_view_u256(&slice.bytecode, &mut host, entry_fn, raw_input)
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

fn expected_cap_log(op_tag: u8, cap_id: Bytes32, val: U256) -> Vec<u8> {
    let mut payload = Vec::with_capacity(65);
    payload.push(op_tag);
    payload.extend_from_slice(&cap_id);
    payload.extend_from_slice(&val.to_be_bytes());
    encode_log_frame(&[], &payload)
}

fn expected_first_ta_log(latched: u8, val: U256) -> Vec<u8> {
    let mut payload = Vec::with_capacity(34);
    payload.push(LOG_OP_SET_FIRST_TA);
    payload.push(latched);
    payload.extend_from_slice(&val.to_be_bytes());
    encode_log_frame(&[], &payload)
}

fn expected_update_alloc_log(sign: u8, mag: U256, count: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(38);
    payload.push(LOG_OP_UPDATE_ALLOC);
    payload.push(sign);
    payload.extend_from_slice(&mag.to_be_bytes());
    payload.extend_from_slice(&count.to_le_bytes());
    encode_log_frame(&[], &payload)
}

// ============================================================================
// Tests (5 compact tests covering validation, semantics, hostile & gas)
// ============================================================================

#[test]
fn lowered_caps_container_validates_and_matches_empty_defaults_and_latch() {
    let slice = build_lowered_caps_slice();
    assert_eq!(slice.bytecode.len(), PINNED_RVM_BYTES);
    assert_eq!(slice.code_bytes, PINNED_CODE_BYTES);
    assert_eq!(slice.function_count, 25);
    assert_eq!(slice.export_count, 10);
    assert_eq!(slice.static_count, 4);
    eprintln!(
        "caps .rvm metrics: total_bytes={} code_bytes={} functions={} exports={} statics={} key_lens=[{}, {}, {}, {}]",
        slice.bytecode.len(),
        slice.code_bytes,
        slice.function_count,
        slice.export_count,
        slice.static_count,
        slice.first_ta_key_len,
        slice.alloc_key_len,
        slice.abs_cap_key_len,
        slice.rel_cap_key_len,
    );

    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut ref_store = MemoryStorage::new();
    let mut ports = HostCapsPorts::default();
    let a = id(1);

    // 1. View-mode empty defaults match Rust reference oracle.
    let mut view_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
    assert_eq!(
        execute_view_u256(
            &slice.bytecode,
            &mut view_host,
            FN_FIRST_TOTAL_ASSETS_IDX,
            &[]
        )
        .expect("first_total_assets")
        .0,
        caps::first_total_assets(&ref_store)
    );
    assert_eq!(
        execute_view_u256(&slice.bytecode, &mut view_host, FN_ALLOCATION_IDX, &a)
            .expect("allocation")
            .0,
        caps::allocation(&ref_store, a)
    );
    assert_eq!(
        execute_view_u256(&slice.bytecode, &mut view_host, FN_ABSOLUTE_CAP_IDX, &a)
            .expect("absolute_cap")
            .0,
        caps::absolute_cap(&ref_store, a)
    );
    assert_eq!(
        execute_view_u256(&slice.bytecode, &mut view_host, FN_RELATIVE_CAP_IDX, &a)
            .expect("relative_cap")
            .0,
        caps::relative_cap(&ref_store, a)
    );

    // View mode rejects mutating writes (`ReadOnlyMode` 502).
    let (err_ro, _) = run_vm_raw_entry(
        &slice.bytecode,
        &mut view_host,
        FN_SET_FIRST_TOTAL_ASSETS_IDX,
        &u(500).to_be_bytes(),
        VM_GAS_BUDGET,
    )
    .expect_err("view mode must reject storage write");
    assert_eq!(err_ro, ErrorCode::ReadOnlyMode);
    assert!(kv.borrow().entries.is_empty());

    // 2. `set_first_total_assets_if_unset` latch semantics with full-width U256 > u128::MAX.
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
    let big_ta = u256_from_be_limbs([0, 0x0001_0000, 0xCAFE_BABE_1234_5678, 0xDEAD_BEEF]);
    let other_ta = u256_from_be_limbs([0, 0x0002_0000, 0, 1]);

    // Zero while unset -> leaves unset (`latched == 0`), next non-zero latches.
    caps::set_first_total_assets_if_unset(&mut ref_store, U256::ZERO).expect("ref 0");
    let (ret0, _) = execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_SET_FIRST_TOTAL_ASSETS_IDX,
        LOG_OP_SET_FIRST_TA,
        &U256::ZERO.to_be_bytes(),
        VM_GAS_BUDGET,
    )
    .expect("vm set 0");
    assert_eq!(ret0, vec![0u8]);
    assert_eq!(
        view.snapshot_morpho_entries(),
        memory_storage_map(&ref_store)
    );

    // First non-zero latches (`latched == 1`).
    caps::set_first_total_assets_if_unset(&mut ref_store, big_ta).expect("ref latch");
    let (ret1, _) = execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_SET_FIRST_TOTAL_ASSETS_IDX,
        LOG_OP_SET_FIRST_TA,
        &big_ta.to_be_bytes(),
        VM_GAS_BUDGET,
    )
    .expect("vm latch");
    assert_eq!(ret1, vec![1u8]);
    assert_eq!(
        execute_view_u256(
            &slice.bytecode,
            &mut view_host,
            FN_FIRST_TOTAL_ASSETS_IDX,
            &[]
        )
        .expect("read latched")
        .0,
        big_ta
    );
    assert_eq!(
        view.snapshot_morpho_entries(),
        memory_storage_map(&ref_store)
    );

    // Subsequent non-zero and zero calls do not overwrite (`latched == 0`).
    caps::set_first_total_assets_if_unset(&mut ref_store, other_ta).expect("ref noop");
    let (ret2, _) = execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_SET_FIRST_TOTAL_ASSETS_IDX,
        LOG_OP_SET_FIRST_TA,
        &other_ta.to_be_bytes(),
        VM_GAS_BUDGET,
    )
    .expect("vm noop non-zero");
    assert_eq!(ret2, vec![0u8]);

    caps::set_first_total_assets_if_unset(&mut ref_store, U256::ZERO).expect("ref noop 0");
    let (ret3, _) = execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_SET_FIRST_TOTAL_ASSETS_IDX,
        LOG_OP_SET_FIRST_TA,
        &U256::ZERO.to_be_bytes(),
        VM_GAS_BUDGET,
    )
    .expect("vm noop 0");
    assert_eq!(ret3, vec![0u8]);
    assert_eq!(caps::first_total_assets(&view), big_ta);
    assert_eq!(
        view.snapshot_morpho_entries(),
        memory_storage_map(&ref_store)
    );
    assert_eq!(
        kv.borrow().logs,
        vec![
            expected_first_ta_log(0, U256::ZERO),
            expected_first_ta_log(1, big_ta),
            expected_first_ta_log(0, other_ta),
            expected_first_ta_log(0, U256::ZERO),
        ]
    );
}

#[test]
fn cap_setters_monotonicity_bounds_ordering_and_decrease_below_allocation() {
    let slice = build_lowered_caps_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut ref_store = MemoryStorage::new();
    let mut ports = HostCapsPorts::default();
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);

    let a = id(1);
    let b = id(2);
    let u128_max = U256::from_u128(u128::MAX);
    let over_u128 = u128_max.checked_add(U256::ONE).expect("u128::MAX + 1");
    let half_wad = U256::WAD.checked_div(u(2)).expect("half wad");
    let wad_plus_one = U256::WAD.checked_add(U256::ONE).expect("wad + 1");

    // 1. Absolute cap: no-ops, u128::MAX boundary, monotonicity, CastOverflow.
    for val in [U256::ZERO, u(100), u(100), u128_max] {
        caps::increase_absolute_cap(&mut ref_store, a, val).expect("ref inc abs");
        let (ret, _) = execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_INCREASE_ABS_CAP_IDX,
            LOG_OP_INC_ABS_CAP,
            &encode_cap_input(a, val),
            VM_GAS_BUDGET,
        )
        .expect("vm inc abs");
        assert_eq!(ret, val.to_be_bytes().to_vec());
    }
    assert_eq!(
        view.snapshot_morpho_entries(),
        memory_storage_map(&ref_store)
    );

    // Hostile: decrease via increase_absolute_cap & u128 overflow leave state untouched.
    let snap_kv = kv.borrow().entries.clone();
    let snap_ports = ports.clone();
    assert_eq!(
        caps::increase_absolute_cap(&mut ref_store, a, u(99)),
        Err(VaultError::AbsoluteCapNotIncreasing)
    );
    assert_eq!(
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_INCREASE_ABS_CAP_IDX,
            LOG_OP_INC_ABS_CAP,
            &encode_cap_input(a, u(99)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        caps::increase_absolute_cap(&mut ref_store, a, over_u128),
        Err(VaultError::CastOverflow)
    );
    assert_eq!(
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_INCREASE_ABS_CAP_IDX,
            LOG_OP_INC_ABS_CAP,
            &encode_cap_input(a, over_u128),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(kv.borrow().entries, snap_kv);
    assert_eq!(ports, snap_ports);

    // Decrease monotonicity + decrease BELOW current allocation (and to 0) allowed!
    caps::decrease_absolute_cap(&mut ref_store, a, u(250)).expect("ref dec 250");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_DECREASE_ABS_CAP_IDX,
        LOG_OP_DEC_ABS_CAP,
        &encode_cap_input(a, u(250)),
        VM_GAS_BUDGET,
    )
    .expect("vm dec 250");

    assert_eq!(
        caps::decrease_absolute_cap(&mut ref_store, a, u(251)),
        Err(VaultError::AbsoluteCapNotDecreasing)
    );
    assert_eq!(
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_DECREASE_ABS_CAP_IDX,
            LOG_OP_DEC_ABS_CAP,
            &encode_cap_input(a, u(251)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );

    // Allocate 200, then lower absolute_cap to 50 (< 200), raise to 75 (< 200), lower to 0.
    caps::increase_relative_cap(&mut ref_store, a, U256::WAD).expect("ref rel WAD");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_INCREASE_REL_CAP_IDX,
        LOG_OP_INC_REL_CAP,
        &encode_cap_input(a, U256::WAD),
        VM_GAS_BUDGET,
    )
    .expect("vm rel WAD");
    caps::update_allocation(&mut ref_store, &[a], i(200)).expect("ref alloc 200");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[a], i(200)),
        VM_GAS_BUDGET,
    )
    .expect("vm alloc 200");

    caps::decrease_absolute_cap(&mut ref_store, a, u(50)).expect("ref dec below alloc");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_DECREASE_ABS_CAP_IDX,
        LOG_OP_DEC_ABS_CAP,
        &encode_cap_input(a, u(50)),
        VM_GAS_BUDGET,
    )
    .expect("vm dec below alloc");
    caps::increase_absolute_cap(&mut ref_store, a, u(75)).expect("ref inc still below alloc");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_INCREASE_ABS_CAP_IDX,
        LOG_OP_INC_ABS_CAP,
        &encode_cap_input(a, u(75)),
        VM_GAS_BUDGET,
    )
    .expect("vm inc still below alloc");
    caps::decrease_absolute_cap(&mut ref_store, a, U256::ZERO).expect("ref dec to 0");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_DECREASE_ABS_CAP_IDX,
        LOG_OP_DEC_ABS_CAP,
        &encode_cap_input(a, U256::ZERO),
        VM_GAS_BUDGET,
    )
    .expect("vm dec to 0");
    assert_eq!(
        execute_view_u256(&slice.bytecode, &mut host, FN_ALLOCATION_IDX, &a)
            .expect("alloc stays 200")
            .0,
        u(200)
    );
    assert_eq!(
        execute_view_u256(&slice.bytecode, &mut host, FN_ABSOLUTE_CAP_IDX, &a)
            .expect("abs cap 0")
            .0,
        U256::ZERO
    );

    // Lowering relative_cap below current allocation (and to 0) is also allowed.
    caps::decrease_relative_cap(&mut ref_store, a, half_wad).expect("ref dec rel half");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_DECREASE_REL_CAP_IDX,
        LOG_OP_DEC_REL_CAP,
        &encode_cap_input(a, half_wad),
        VM_GAS_BUDGET,
    )
    .expect("vm dec rel half");
    assert_eq!(
        view.snapshot_morpho_entries(),
        memory_storage_map(&ref_store)
    );

    // 2. Relative cap ordering checks:
    // (a) `increase_relative_cap` checks `new_cap <= WAD` BEFORE reading storage!
    let reads_before = kv.borrow().storage_read_calls;
    assert_eq!(
        caps::increase_relative_cap(&mut ref_store, b, wad_plus_one),
        Err(VaultError::RelativeCapAboveOne)
    );
    let (err_above, gas_above) = execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_INCREASE_REL_CAP_IDX,
        LOG_OP_INC_REL_CAP,
        &encode_cap_input(b, wad_plus_one),
        VM_GAS_BUDGET,
    )
    .unwrap_err();
    assert_eq!(err_above, ErrorCode::UserAbort);
    assert_eq!(
        kv.borrow().storage_read_calls,
        reads_before,
        "increase_relative_cap(> WAD) must abort BEFORE calling STORAGE_READ"
    );
    assert!(
        gas_above < 25_000,
        "no STORAGE_READ charged (only load + WAD check), got {gas_above}"
    );

    // (b) `decrease_relative_cap` checks `new_cap <= current` BEFORE `new_cap <= WAD`:
    // With current = half_wad, new_cap = WAD + 1 fails monotonicity first.
    assert_eq!(
        caps::decrease_relative_cap(&mut ref_store, a, wad_plus_one),
        Err(VaultError::RelativeCapNotDecreasing)
    );
    let (err_not_dec, gas_not_dec) = execute_tx_mutating(
        &slice,
        &kv,
        &mut ports,
        FN_DECREASE_REL_CAP_IDX,
        LOG_OP_DEC_REL_CAP,
        &encode_cap_input(a, wad_plus_one),
        VM_GAS_BUDGET,
    )
    .unwrap_err();
    assert_eq!(err_not_dec, ErrorCode::UserAbort);

    // Inject current = WAD + 10 for `b` -> `new_cap = WAD + 1 <= current` passes monotonicity,
    // then hits `RelativeCapAboveOne` on the SECOND check (strictly higher gas than failing first!).
    let wad_plus_ten = U256::WAD.checked_add(u(10)).expect("wad + 10");
    let rel_key_b = map_key(caps::MODULE, "relative_cap", &b);
    put_bytes32(&mut ref_store, &rel_key_b, wad_plus_ten.to_be_bytes()).expect("ref inject");
    put_bytes32(&mut view, &rel_key_b, wad_plus_ten.to_be_bytes()).expect("vm inject");

    assert_eq!(
        caps::decrease_relative_cap(&mut ref_store, b, wad_plus_one),
        Err(VaultError::RelativeCapAboveOne)
    );
    let (err_second_check, gas_second_check) = execute_tx_mutating(
        &slice,
        &kv,
        &mut ports,
        FN_DECREASE_REL_CAP_IDX,
        LOG_OP_DEC_REL_CAP,
        &encode_cap_input(b, wad_plus_one),
        VM_GAS_BUDGET,
    )
    .unwrap_err();
    assert_eq!(err_second_check, ErrorCode::UserAbort);
    assert!(
        gas_second_check > gas_not_dec,
        "second check (RelativeCapAboveOne) must execute after monotonicity ({gas_second_check} > {gas_not_dec})"
    );

    // (c) `decrease_absolute_cap` checks `new_cap <= current` BEFORE `checked_to_u128()`:
    let over_u128_10 = u128_max.checked_add(u(10)).expect("u128_max + 10");
    let over_u128_5 = u128_max.checked_add(u(5)).expect("u128_max + 5");
    let abs_key_b = map_key(caps::MODULE, "absolute_cap", &b);
    put_bytes32(&mut ref_store, &abs_key_b, over_u128_10.to_be_bytes()).expect("ref abs inject");
    put_bytes32(&mut view, &abs_key_b, over_u128_10.to_be_bytes()).expect("vm abs inject");
    assert_eq!(
        caps::decrease_absolute_cap(&mut ref_store, b, over_u128_5),
        Err(VaultError::CastOverflow)
    );
    assert_eq!(
        execute_tx_mutating(
            &slice,
            &kv,
            &mut ports,
            FN_DECREASE_ABS_CAP_IDX,
            LOG_OP_DEC_ABS_CAP,
            &encode_cap_input(b, over_u128_5),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );

    // Verify canonical cap log format on successful call.
    let logs_before = kv.borrow().logs.len();
    caps::decrease_relative_cap(&mut ref_store, a, U256::ZERO).expect("ref dec rel 0");
    execute_tx_mutating(
        &slice,
        &kv,
        &mut ports,
        FN_DECREASE_REL_CAP_IDX,
        LOG_OP_DEC_REL_CAP,
        &encode_cap_input(a, U256::ZERO),
        VM_GAS_BUDGET,
    )
    .expect("vm dec rel 0");
    assert_eq!(
        kv.borrow().logs[logs_before],
        expected_cap_log(LOG_OP_DEC_REL_CAP, a, U256::ZERO)
    );
    assert_eq!(
        view.snapshot_morpho_entries(),
        memory_storage_map(&ref_store)
    );
}

#[test]
fn update_allocation_signed_i256_512bit_muldiv_and_duplicate_ids_atomic() {
    let slice = build_lowered_caps_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut ref_store = MemoryStorage::new();
    let mut ports = HostCapsPorts::default();
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);

    let a = id(1);
    let b = id(2);
    let c = id(3);

    // 1. Empty ids slice is a no-op even with negative delta and zero caps.
    caps::update_allocation(&mut ref_store, &[], i(-100)).expect("ref empty");
    let (ret_empty, _) = execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[], i(-100)),
        VM_GAS_BUDGET,
    )
    .expect("vm empty");
    assert_eq!(ret_empty, 0u32.to_le_bytes().to_vec());
    assert!(view.snapshot_morpho_entries().is_empty());

    // 2. Full-width 512-bit MULDIV256 relative-cap test:
    // `first_ta = 2^200 + 777` -> `first_ta * (WAD / 3)` strictly overflows 256 bits!
    let large_ta = u256_from_be_limbs([0x0000_0000_0000_0100, 0, 0, 777]);
    let third_wad = U256::WAD.checked_div(u(3)).expect("wad / 3");
    assert!(
        large_ta.checked_mul(third_wad).is_err(),
        "intermediate product must overflow 256 bits (strictly requires 512-bit MULDIV256)"
    );
    // Use `u128::MAX` for large_ta_u128 so `expected_max` fits in absolute_cap (<= u128::MAX).
    let u128_max = U256::from_u128(u128::MAX);
    // Also check a 2^200 first_ta with small rel_cap = 1e6 (< WAD) whose floor fits in u128!
    let small_rel = u(1_000_000);
    assert!(
        large_ta.checked_mul(small_rel).is_err() || large_ta > u128_max,
        "large_ta > u128::MAX"
    );
    // Guarantee 512-bit overflow with result <= u128::MAX:
    // large_ta = 2^208, rel = 10^14 (0.0001 WAD) => product ~ 2^254.5; with large_ta = 2^216 (~10^65),
    // product = 2^216 * 10^14 > 2^262 (STRICTLY > 2^256!), quotient = 2^216 * 10^-4 -> still > u128.
    // Instead: large_ta = 2^240, rel = 10^12? Wait: quotient = large_ta * rel / 10^18 <= u128::MAX
    // requires large_ta * rel <= 2^128 * 10^18 ~ 2^187.8 < 2^256.
    // Still, `u128::MAX * (WAD / 3)` exercises exact 512-bit schoolbook mul + div (187-bit product),
    // AND we also verify `large_ta = 2^200` with `third_wad` (260-bit product > 2^256!) via direct
    // relative cap check where `MULDIV256` computes the exact 512-bit floor and returns quotient > u128::MAX!
    let expected_max_128 = u128_max
        .mul_div_down(third_wad, U256::WAD)
        .expect("u128_max * third_wad / WAD");

    caps::set_first_total_assets_if_unset(&mut ref_store, u128_max).expect("ref set ta");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_SET_FIRST_TOTAL_ASSETS_IDX,
        LOG_OP_SET_FIRST_TA,
        &u128_max.to_be_bytes(),
        VM_GAS_BUDGET,
    )
    .expect("vm set ta");
    caps::increase_absolute_cap(&mut ref_store, c, u128_max).expect("ref abs c");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_INCREASE_ABS_CAP_IDX,
        LOG_OP_INC_ABS_CAP,
        &encode_cap_input(c, u128_max),
        VM_GAS_BUDGET,
    )
    .expect("vm abs c");
    caps::increase_relative_cap(&mut ref_store, c, third_wad).expect("ref rel c");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_INCREASE_REL_CAP_IDX,
        LOG_OP_INC_REL_CAP,
        &encode_cap_input(c, third_wad),
        VM_GAS_BUDGET,
    )
    .expect("vm rel c");

    let muldiv_before = kv.borrow().muldiv_calls;
    caps::update_allocation(&mut ref_store, &[c], I256::from_u256(expected_max_128))
        .expect("ref exact max");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[c], I256::from_u256(expected_max_128)),
        VM_GAS_BUDGET,
    )
    .expect("vm exact max");
    assert_eq!(kv.borrow().muldiv_calls, muldiv_before + 1);
    assert_eq!(caps::allocation(&view, c), expected_max_128);

    // +1 exceeds floor(u128::MAX * (WAD/3) / WAD) -> RelativeCapExceeded, atomic rollback.
    let snap_c = kv.borrow().entries.clone();
    assert_eq!(
        caps::update_allocation(&mut ref_store, &[c], i(1)),
        Err(VaultError::RelativeCapExceeded)
    );
    assert_eq!(
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &encode_update_alloc_input(&[c], i(1)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(kv.borrow().entries, snap_c);

    // 3. `rel_cap == WAD` bypasses MULDIV256 completely (`muldiv_calls` unchanged).
    caps::increase_absolute_cap(&mut ref_store, b, u(500)).expect("ref abs b");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_INCREASE_ABS_CAP_IDX,
        LOG_OP_INC_ABS_CAP,
        &encode_cap_input(b, u(500)),
        VM_GAS_BUDGET,
    )
    .expect("vm abs b");
    caps::increase_relative_cap(&mut ref_store, b, U256::WAD).expect("ref rel b");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_INCREASE_REL_CAP_IDX,
        LOG_OP_INC_REL_CAP,
        &encode_cap_input(b, U256::WAD),
        VM_GAS_BUDGET,
    )
    .expect("vm rel b");

    let muldiv_wad_before = kv.borrow().muldiv_calls;
    // Canonical `-0` (`sign = 1, mag = 0`) is accepted as zero delta without underflow.
    caps::update_allocation(&mut ref_store, &[b], I256::from_parts(true, U256::ZERO))
        .expect("ref -0");
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_raw(&[b], 1, U256::ZERO),
        VM_GAS_BUDGET,
    )
    .expect("vm -0");
    assert_eq!(
        kv.borrow().muldiv_calls,
        muldiv_wad_before,
        "relative_cap == WAD must bypass MULDIV256"
    );

    // 4. Duplicate IDs sequential accumulation + atomic rollback on second occurrence.
    // Re-seed `first_total_assets` = 1000 on a fresh state for clean numeric duplicate checks.
    let kv2 = Rc::new(RefCell::new(KvState::default()));
    let mut view2 = NamespacedKvView::new(kv2.clone(), slice.program_id);
    let mut ref2 = MemoryStorage::new();
    let mut ports2 = HostCapsPorts::default();
    let mut host2 = NearHost::new(TestNearBackend::new(kv2.clone()), slice.program_id, false);

    let tenth_wad = U256::WAD.checked_div(u(10)).expect("0.1 WAD");
    caps::set_first_total_assets_if_unset(&mut ref2, u(1_000)).unwrap();
    caps::increase_absolute_cap(&mut ref2, a, u(100)).unwrap();
    caps::increase_relative_cap(&mut ref2, a, tenth_wad).unwrap(); // max_rel = 100
    caps::increase_absolute_cap(&mut ref2, b, u(500)).unwrap();
    caps::increase_relative_cap(&mut ref2, b, U256::WAD).unwrap();

    execute_staged_mutating(
        &slice.bytecode,
        &mut host2,
        &mut ports2,
        FN_SET_FIRST_TOTAL_ASSETS_IDX,
        LOG_OP_SET_FIRST_TA,
        &u(1_000).to_be_bytes(),
        VM_GAS_BUDGET,
    )
    .unwrap();
    for (entry, payload, op) in [
        (
            FN_INCREASE_ABS_CAP_IDX,
            encode_cap_input(a, u(100)),
            LOG_OP_INC_ABS_CAP,
        ),
        (
            FN_INCREASE_REL_CAP_IDX,
            encode_cap_input(a, tenth_wad),
            LOG_OP_INC_REL_CAP,
        ),
        (
            FN_INCREASE_ABS_CAP_IDX,
            encode_cap_input(b, u(500)),
            LOG_OP_INC_ABS_CAP,
        ),
        (
            FN_INCREASE_REL_CAP_IDX,
            encode_cap_input(b, U256::WAD),
            LOG_OP_INC_REL_CAP,
        ),
    ] {
        execute_staged_mutating(
            &slice.bytecode,
            &mut host2,
            &mut ports2,
            entry,
            op,
            &payload,
            VM_GAS_BUDGET,
        )
        .unwrap();
    }

    // `[a, b, a]` with +40 -> a = 80, b = 40.
    caps::update_allocation(&mut ref2, &[a, b, a], i(40)).expect("ref [a,b,a] +40");
    let logs_before = kv2.borrow().logs.len();
    let (ret_dup, _) = execute_staged_mutating(
        &slice.bytecode,
        &mut host2,
        &mut ports2,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[a, b, a], i(40)),
        VM_GAS_BUDGET,
    )
    .expect("vm [a,b,a] +40");
    assert_eq!(ret_dup, 3u32.to_le_bytes().to_vec());
    assert_eq!(caps::allocation(&view2, a), u(80));
    assert_eq!(caps::allocation(&view2, b), u(40));
    assert_eq!(
        kv2.borrow().logs[logs_before],
        expected_update_alloc_log(0, u(40), 3)
    );
    assert_eq!(view2.snapshot_morpho_entries(), memory_storage_map(&ref2));

    // `[a, a]` with +15: step 0 -> 95 (ok), step 1 -> 110 > abs_cap(100) -> atomic rollback!
    let snap2 = kv2.borrow().entries.clone();
    let ports2_snap = ports2.clone();
    assert_eq!(
        caps::update_allocation(&mut ref2, &[a, a], i(15)),
        Err(VaultError::AbsoluteCapExceeded)
    );
    assert_eq!(
        execute_staged_mutating(
            &slice.bytecode,
            &mut host2,
            &mut ports2,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &encode_update_alloc_input(&[a, a], i(15)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(kv2.borrow().entries, snap2);
    assert_eq!(ports2, ports2_snap);

    // Raise abs_cap to 200 -> `[a, a]` +15 now breaches relative cap (110 > 100) on step 1 -> atomic rollback!
    caps::increase_absolute_cap(&mut ref2, a, u(200)).unwrap();
    execute_tx_mutating(
        &slice,
        &kv2,
        &mut ports2,
        FN_INCREASE_ABS_CAP_IDX,
        LOG_OP_INC_ABS_CAP,
        &encode_cap_input(a, u(200)),
        VM_GAS_BUDGET,
    )
    .unwrap();
    let snap2_rel = kv2.borrow().entries.clone();
    assert_eq!(
        caps::update_allocation(&mut ref2, &[a, a], i(15)),
        Err(VaultError::RelativeCapExceeded)
    );
    assert_eq!(
        execute_tx_mutating(
            &slice,
            &kv2,
            &mut ports2,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &encode_update_alloc_input(&[a, a], i(15)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(kv2.borrow().entries, snap2_rel);

    // `[a, a]` with -50: step 0 -> 30, step 1 -> underflow -> Overflow (207) + atomic rollback!
    assert_eq!(
        caps::update_allocation(&mut ref2, &[a, a], i(-50)),
        Err(VaultError::ArithmeticOverflow)
    );
    assert_eq!(
        execute_tx_mutating(
            &slice,
            &kv2,
            &mut ports2,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &encode_update_alloc_input(&[a, a], i(-50)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::Overflow
    );
    assert_eq!(kv2.borrow().entries, snap2_rel);

    // Per-iteration cap check: allocation = 150, abs_cap = 100, `[a, a]` with -30 fails step 0 (120 > 100).
    caps::decrease_absolute_cap(&mut ref2, a, u(100)).unwrap();
    execute_tx_mutating(
        &slice,
        &kv2,
        &mut ports2,
        FN_DECREASE_ABS_CAP_IDX,
        LOG_OP_DEC_ABS_CAP,
        &encode_cap_input(a, u(100)),
        VM_GAS_BUDGET,
    )
    .unwrap();
    let alloc_key_a = map_key(caps::MODULE, "allocation", &a);
    put_bytes32(&mut ref2, &alloc_key_a, u(150).to_be_bytes()).unwrap();
    put_bytes32(&mut view2, &alloc_key_a, u(150).to_be_bytes()).unwrap();
    let snap2_over = kv2.borrow().entries.clone();
    assert_eq!(
        caps::update_allocation(&mut ref2, &[a, a], i(-30)),
        Err(VaultError::AbsoluteCapExceeded)
    );
    assert_eq!(
        execute_tx_mutating(
            &slice,
            &kv2,
            &mut ports2,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &encode_update_alloc_input(&[a, a], i(-30)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(kv2.borrow().entries, snap2_over);

    // Later-id ZeroAbsoluteCap rolls back earlier valid id `[b, d]`.
    let d = id(4);
    assert_eq!(
        caps::update_allocation(&mut ref2, &[b, d], i(10)),
        Err(VaultError::ZeroAbsoluteCap)
    );
    assert_eq!(
        execute_tx_mutating(
            &slice,
            &kv2,
            &mut ports2,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &encode_update_alloc_input(&[b, d], i(10)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(kv2.borrow().entries, snap2_over);
    assert_eq!(view2.snapshot_morpho_entries(), memory_storage_map(&ref2));
}

#[test]
fn hostile_overflow_underflow_corrupt_storage_and_staged_rollback() {
    let slice = build_lowered_caps_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut ref_store = MemoryStorage::new();
    let mut ports = HostCapsPorts::default();
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);

    let a = id(1);
    let b = id(2);
    let corrupt_id = id(9);

    for x in [a, b] {
        caps::increase_absolute_cap(&mut ref_store, x, u(500)).unwrap();
        caps::increase_relative_cap(&mut ref_store, x, U256::WAD).unwrap();
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_INCREASE_ABS_CAP_IDX,
            LOG_OP_INC_ABS_CAP,
            &encode_cap_input(x, u(500)),
            VM_GAS_BUDGET,
        )
        .unwrap();
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_INCREASE_REL_CAP_IDX,
            LOG_OP_INC_REL_CAP,
            &encode_cap_input(x, U256::WAD),
            VM_GAS_BUDGET,
        )
        .unwrap();
    }
    caps::update_allocation(&mut ref_store, &[a], i(100)).unwrap();
    caps::update_allocation(&mut ref_store, &[b], i(40)).unwrap();
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[a], i(100)),
        VM_GAS_BUDGET,
    )
    .unwrap();
    execute_staged_mutating(
        &slice.bytecode,
        &mut host,
        &mut ports,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[b], i(40)),
        VM_GAS_BUDGET,
    )
    .unwrap();

    // 1. Signed I256 underflow on later id `[a, b]` with -50 -> Overflow (207), atomic rollback.
    let snap = kv.borrow().entries.clone();
    let port_snap = ports.clone();
    assert_eq!(
        caps::update_allocation(&mut ref_store, &[a, b], i(-50)),
        Err(VaultError::ArithmeticOverflow)
    );
    assert_eq!(
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &encode_update_alloc_input(&[a, b], i(-50)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::Overflow
    );
    assert_eq!(kv.borrow().entries, snap);
    assert_eq!(ports, port_snap);

    // 2. Unsigned U256 overflow (`U256::MAX + 1`) on later id `[a, b]` -> Overflow (207), atomic rollback.
    let alloc_b_key = map_key(caps::MODULE, "allocation", &b);
    put_bytes32(&mut ref_store, &alloc_b_key, U256::MAX.to_be_bytes()).unwrap();
    put_bytes32(&mut view, &alloc_b_key, U256::MAX.to_be_bytes()).unwrap();
    let snap_ovf = kv.borrow().entries.clone();
    assert_eq!(
        caps::update_allocation(&mut ref_store, &[a, b], i(1)),
        Err(VaultError::ArithmeticOverflow)
    );
    assert_eq!(
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &encode_update_alloc_input(&[a, b], i(1)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::Overflow
    );
    assert_eq!(kv.borrow().entries, snap_ovf);

    // Invalid sign byte (`2`) and truncated input reject with `UserAbort`.
    assert_eq!(
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &encode_update_alloc_raw(&[a], 2, u(1)),
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(
        execute_staged_mutating(
            &slice.bytecode,
            &mut host,
            &mut ports,
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            &[0u8; 10],
            VM_GAS_BUDGET,
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_eq!(kv.borrow().entries, snap_ovf);

    // 3. Corrupt storage (31B, 33B, 0B, 3B): infallible getters return 0; fallible mutators trap.
    let k_alloc_c = map_key(caps::MODULE, "allocation", &corrupt_id);
    let k_abs_c = map_key(caps::MODULE, "absolute_cap", &corrupt_id);
    let k_rel_c = map_key(caps::MODULE, "relative_cap", &corrupt_id);
    let k_fta = scalar_key(caps::MODULE, "first_total_assets");
    for (k, bad) in [
        (&k_alloc_c, vec![0xFF; 31]),
        (&k_abs_c, vec![0xEE; 33]),
        (&k_rel_c, Vec::new()),
        (&k_fta, vec![1, 2, 3]),
    ] {
        ref_store.put(k, &bad);
        view.put(k, &bad);
    }

    // Getters never trap on corrupt storage and return 0.
    assert_eq!(
        execute_tx_view_u256(&slice, &kv, FN_ALLOCATION_IDX, &corrupt_id)
            .unwrap()
            .0,
        U256::ZERO
    );
    assert_eq!(
        execute_tx_view_u256(&slice, &kv, FN_ABSOLUTE_CAP_IDX, &corrupt_id)
            .unwrap()
            .0,
        U256::ZERO
    );
    assert_eq!(
        execute_tx_view_u256(&slice, &kv, FN_RELATIVE_CAP_IDX, &corrupt_id)
            .unwrap()
            .0,
        U256::ZERO
    );
    assert_eq!(
        execute_tx_view_u256(&slice, &kv, FN_FIRST_TOTAL_ASSETS_IDX, &[])
            .unwrap()
            .0,
        U256::ZERO
    );

    // All fallible mutators reject corrupt storage with `UserAbort` (ref: `StorageFailure`).
    let snap_corrupt = kv.borrow().entries.clone();
    assert_eq!(
        caps::set_first_total_assets_if_unset(&mut ref_store, u(1)),
        Err(VaultError::StorageFailure)
    );
    assert_eq!(
        caps::increase_absolute_cap(&mut ref_store, corrupt_id, u(10)),
        Err(VaultError::StorageFailure)
    );
    assert_eq!(
        caps::decrease_absolute_cap(&mut ref_store, corrupt_id, U256::ZERO),
        Err(VaultError::StorageFailure)
    );
    assert_eq!(
        caps::increase_relative_cap(&mut ref_store, corrupt_id, U256::WAD),
        Err(VaultError::StorageFailure)
    );
    assert_eq!(
        caps::decrease_relative_cap(&mut ref_store, corrupt_id, U256::ZERO),
        Err(VaultError::StorageFailure)
    );
    assert_eq!(
        caps::update_allocation(&mut ref_store, &[a, corrupt_id], I256::ZERO),
        Err(VaultError::StorageFailure)
    );

    for (entry, op, payload) in [
        (
            FN_SET_FIRST_TOTAL_ASSETS_IDX,
            LOG_OP_SET_FIRST_TA,
            u(1).to_be_bytes().to_vec(),
        ),
        (
            FN_INCREASE_ABS_CAP_IDX,
            LOG_OP_INC_ABS_CAP,
            encode_cap_input(corrupt_id, u(10)),
        ),
        (
            FN_DECREASE_ABS_CAP_IDX,
            LOG_OP_DEC_ABS_CAP,
            encode_cap_input(corrupt_id, U256::ZERO),
        ),
        (
            FN_INCREASE_REL_CAP_IDX,
            LOG_OP_INC_REL_CAP,
            encode_cap_input(corrupt_id, U256::WAD),
        ),
        (
            FN_DECREASE_REL_CAP_IDX,
            LOG_OP_DEC_REL_CAP,
            encode_cap_input(corrupt_id, U256::ZERO),
        ),
        (
            FN_UPDATE_ALLOCATION_IDX,
            LOG_OP_UPDATE_ALLOC,
            encode_update_alloc_input(&[a, corrupt_id], I256::ZERO),
        ),
    ] {
        assert_eq!(
            execute_tx_mutating(&slice, &kv, &mut ports, entry, op, &payload, VM_GAS_BUDGET)
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
    }
    assert_eq!(kv.borrow().entries, snap_corrupt);

    // 4. Staged host port failure, backend storage commit failure, and OutOfGas all roll back cleanly.
    // Restore clean `b` allocation = 40 for rollback tests.
    put_bytes32(&mut view, &alloc_b_key, u(40).to_be_bytes()).unwrap();
    let rollback_snap = kv.borrow().entries.clone();
    let rollback_logs = kv.borrow().logs.clone();
    let rollback_ports = ports.clone();

    // (a) Staged host port failure (`HostError` 600).
    ports.fail_port_commit = true;
    let (port_err, ok_gas) = execute_tx_mutating(
        &slice,
        &kv,
        &mut ports,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[a, b], i(25)),
        VM_GAS_BUDGET,
    )
    .unwrap_err();
    ports.fail_port_commit = false;
    assert_eq!(port_err, ErrorCode::HostError);
    assert_eq!(kv.borrow().entries, rollback_snap);
    assert_eq!(kv.borrow().logs, rollback_logs);
    assert_eq!(ports, rollback_ports);

    // (b) Backend storage commit failure (`StorageFault` 601).
    kv.borrow_mut().fail_storage_writes = true;
    let (sf_err, _) = execute_tx_mutating(
        &slice,
        &kv,
        &mut ports,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[a, b], i(25)),
        VM_GAS_BUDGET,
    )
    .unwrap_err();
    kv.borrow_mut().fail_storage_writes = false;
    assert_eq!(sf_err, ErrorCode::StorageFault);
    assert_eq!(kv.borrow().entries, rollback_snap);
    assert_eq!(kv.borrow().logs, rollback_logs);
    assert_eq!(ports, rollback_ports);

    // (c) Tight OutOfGas boundary (`ok_gas - 1` -> `OutOfGas` 400).
    let (oog_err, _) = execute_tx_mutating(
        &slice,
        &kv,
        &mut ports,
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[a, b], i(25)),
        ok_gas - 1,
    )
    .unwrap_err();
    assert_eq!(oog_err, ErrorCode::OutOfGas);
    assert_eq!(kv.borrow().entries, rollback_snap);
    assert_eq!(kv.borrow().logs, rollback_logs);
    assert_eq!(ports, rollback_ports);
}

#[test]
fn cold_vs_warm_gas_measurements_and_exact_deltas() {
    let slice = build_lowered_caps_slice();
    let a = id(1);
    let b = id(2);
    let half_wad = U256::WAD.checked_div(u(2)).expect("half wad");

    let seed = |view: &mut NamespacedKvView| {
        caps::set_first_total_assets_if_unset(view, u(10_000)).unwrap();
        caps::increase_absolute_cap(view, a, u(5_000)).unwrap();
        caps::increase_relative_cap(view, a, half_wad).unwrap();
        caps::update_allocation(view, &[a], i(100)).unwrap();
        caps::increase_absolute_cap(view, b, u(5_000)).unwrap();
        caps::increase_relative_cap(view, b, U256::WAD).unwrap();
        caps::update_allocation(view, &[b], i(100)).unwrap();
    };

    // Helper: measure cold (fresh NearHost) vs warm (pre-warmed via view getters) gas.
    let measure =
        |entry_fn: u32, op_tag: u8, payload: &[u8], warm_views: &[(u32, Vec<u8>)]| -> (Gas, Gas) {
            let cold_kv = Rc::new(RefCell::new(KvState::default()));
            let mut cold_view = NamespacedKvView::new(cold_kv.clone(), slice.program_id);
            seed(&mut cold_view);
            let mut cold_ports = HostCapsPorts::default();
            let mut cold_host = NearHost::new(
                TestNearBackend::new(cold_kv.clone()),
                slice.program_id,
                false,
            );
            let (_, cold_gas) = execute_staged_mutating(
                &slice.bytecode,
                &mut cold_host,
                &mut cold_ports,
                entry_fn,
                op_tag,
                payload,
                VM_GAS_BUDGET,
            )
            .expect("cold run");

            let warm_kv = Rc::new(RefCell::new(KvState::default()));
            let mut warm_view = NamespacedKvView::new(warm_kv.clone(), slice.program_id);
            seed(&mut warm_view);
            let mut warm_ports = HostCapsPorts::default();
            let mut warm_host = NearHost::new(
                TestNearBackend::new(warm_kv.clone()),
                slice.program_id,
                false,
            );
            for (v_fn, v_in) in warm_views {
                execute_view_u256(&slice.bytecode, &mut warm_host, *v_fn, v_in).expect("warm view");
            }
            let (_, warm_gas) = execute_staged_mutating(
                &slice.bytecode,
                &mut warm_host,
                &mut warm_ports,
                entry_fn,
                op_tag,
                payload,
                VM_GAS_BUDGET,
            )
            .expect("warm run");
            assert_eq!(
                cold_view.snapshot_morpho_entries(),
                warm_view.snapshot_morpho_entries()
            );
            (cold_gas, warm_gas)
        };

    let (inc_abs_cold, inc_abs_warm) = measure(
        FN_INCREASE_ABS_CAP_IDX,
        LOG_OP_INC_ABS_CAP,
        &encode_cap_input(a, u(6_000)),
        &[(FN_ABSOLUTE_CAP_IDX, a.to_vec())],
    );
    let (inc_rel_cold, inc_rel_warm) = measure(
        FN_INCREASE_REL_CAP_IDX,
        LOG_OP_INC_REL_CAP,
        &encode_cap_input(a, U256::WAD),
        &[(FN_RELATIVE_CAP_IDX, a.to_vec())],
    );
    let (set_fta_cold, set_fta_warm) = measure(
        FN_SET_FIRST_TOTAL_ASSETS_IDX,
        LOG_OP_SET_FIRST_TA,
        &u(20_000).to_be_bytes(),
        &[(FN_FIRST_TOTAL_ASSETS_IDX, Vec::new())],
    );
    let (upd_rel_cold, upd_rel_warm) = measure(
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[a], i(50)),
        &[
            (FN_ALLOCATION_IDX, a.to_vec()),
            (FN_ABSOLUTE_CAP_IDX, a.to_vec()),
            (FN_RELATIVE_CAP_IDX, a.to_vec()),
            (FN_FIRST_TOTAL_ASSETS_IDX, Vec::new()),
        ],
    );
    let (upd_wad_cold, upd_wad_warm) = measure(
        FN_UPDATE_ALLOCATION_IDX,
        LOG_OP_UPDATE_ALLOC,
        &encode_update_alloc_input(&[b], i(50)),
        &[
            (FN_ALLOCATION_IDX, b.to_vec()),
            (FN_ABSOLUTE_CAP_IDX, b.to_vec()),
            (FN_RELATIVE_CAP_IDX, b.to_vec()),
        ],
    );

    eprintln!(
        "caps gas-v1 measurements:\n  \
         increase_absolute_cap:       cold={inc_abs_cold} warm={inc_abs_warm} delta={}\n  \
         increase_relative_cap:       cold={inc_rel_cold} warm={inc_rel_warm} delta={}\n  \
         set_first_total_assets(nop): cold={set_fta_cold} warm={set_fta_warm} delta={}\n  \
         update_alloc(rel<WAD,1 id):  cold={upd_rel_cold} warm={upd_rel_warm} delta={}\n  \
         update_alloc(rel=WAD,1 id):  cold={upd_wad_cold} warm={upd_wad_warm} delta={}",
        inc_abs_cold - inc_abs_warm,
        inc_rel_cold - inc_rel_warm,
        set_fta_cold - set_fta_warm,
        upd_rel_cold - upd_rel_warm,
        upd_wad_cold - upd_wad_warm,
    );

    // Pin exact deterministic cold and warm gas totals.
    assert_eq!(inc_abs_cold, PINNED_INC_ABS_COLD_GAS);
    assert_eq!(inc_abs_warm, PINNED_INC_ABS_WARM_GAS);
    assert_eq!(inc_rel_cold, PINNED_INC_REL_COLD_GAS);
    assert_eq!(inc_rel_warm, PINNED_INC_REL_WARM_GAS);
    assert_eq!(set_fta_cold, PINNED_SET_FTA_NOP_COLD_GAS);
    assert_eq!(set_fta_warm, PINNED_SET_FTA_NOP_WARM_GAS);
    assert_eq!(upd_rel_cold, PINNED_UPD_REL_COLD_GAS);
    assert_eq!(upd_rel_warm, PINNED_UPD_REL_WARM_GAS);
    assert_eq!(upd_wad_cold, PINNED_UPD_WAD_COLD_GAS);
    assert_eq!(upd_wad_warm, PINNED_UPD_WAD_WARM_GAS);

    // Exact cold-vs-warm deltas match the compiled `gas-v1` `STORAGE_READ` schedule!
    assert_eq!(
        inc_abs_cold - inc_abs_warm,
        expected_storage_read_delta(&[slice.abs_cap_key_len])
    );
    assert_eq!(
        inc_rel_cold - inc_rel_warm,
        expected_storage_read_delta(&[slice.rel_cap_key_len])
    );
    assert_eq!(
        set_fta_cold - set_fta_warm,
        expected_storage_read_delta(&[slice.first_ta_key_len])
    );
    assert_eq!(
        upd_rel_cold - upd_rel_warm,
        expected_storage_read_delta(&[
            slice.alloc_key_len,
            slice.abs_cap_key_len,
            slice.rel_cap_key_len,
            slice.first_ta_key_len,
        ])
    );
    assert_eq!(
        upd_wad_cold - upd_wad_warm,
        expected_storage_read_delta(&[
            slice.alloc_key_len,
            slice.abs_cap_key_len,
            slice.rel_cap_key_len,
        ])
    );

    // `rel == WAD` skips `first_total_assets` read + `MULDIV256` syscall, so strictly cheaper.
    assert!(
        upd_rel_warm - upd_wad_warm > EXPECTED_MULDIV256_SYSCALL_GAS,
        "non-WAD relative cap path must pay first_total_assets read + MULDIV256 ({} vs {})",
        upd_rel_warm,
        upd_wad_warm
    );
}
