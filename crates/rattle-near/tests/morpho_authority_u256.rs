//! End-to-end lowered MIR -> validated `.rvm` integration tests for the Morpho
//! Vault V2 authority kernel (`rattle_morpho_v2::authority`).
//!
//! # Scope and trust-boundary note
//!
//! This suite constructs a real `rattle_mir_lower::mir::MirProgram` covering
//! every public API exposed by `rattle_morpho_v2::authority`:
//!
//! - Views (`EXPORT_FLAG_VIEW_V1`):
//!   - `owner`
//!   - `curator`
//!   - `is_sentinel`
//!   - `is_allocator`
//!   - `require_owner`
//!   - `require_curator_or_owner`
//!   - `require_allocator_or_curator_or_owner`
//!   - `require_sentinel_curator_or_owner`
//! - Mutators:
//!   - `initialize`
//!   - `set_owner`
//!   - `set_curator`
//!   - `set_is_sentinel`
//!   - `set_is_allocator`
//!
//! The program lowers directly through `rattle_mir_lower::lower` into an `.rvm`
//! container with direct `rattle_storage_read` / `rattle_storage_write` syscall
//! bindings, validates via both `vm_interp::validate_bytecode` and
//! `vm_interp::validate_bytecode_manifest_free`, and executes through
//! `vm_interp::Interpreter` + `rattle_near::near_host::NearHost` + `GasMeter`.
//! Native `rattle_morpho_v2::authority` is used solely as an independent
//! behavioral and byte-for-byte storage oracle.
//!
//! Note on timestamps / counters: `rattle_morpho_v2::authority` owns no
//! timestamp, timelock, nonce, or counter field (`N/A`); timelock scheduling
//! lives in the outer router.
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
use rattle_morpho_v2::storage_codec::{
    map_key, put_address, scalar_key, MemoryStorage, VaultStorage,
};
use rattle_morpho_v2::types::{Address, VaultError};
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
const OWNER: Address = [0x11; 20];
const OWNER_2: Address = [0x12; 20];
const CURATOR: Address = [0x21; 20];
const CURATOR_2: Address = [0x22; 20];
const SENTINEL: Address = [0x31; 20];
const SENTINEL_2: Address = [0x32; 20];
const ALLOCATOR: Address = [0x41; 20];
const ALLOCATOR_2: Address = [0x42; 20];
const STRANGER: Address = [0x99; 20];

// Root function indices assigned alphabetically by `rattle_mir_lower::lower`
// (`c_*` roots precede `h_*` helpers).
const FN_CURATOR_IDX: u32 = 0;
const FN_INITIALIZE_IDX: u32 = 1;
const FN_IS_ALLOCATOR_IDX: u32 = 2;
const FN_IS_SENTINEL_IDX: u32 = 3;
const FN_OWNER_IDX: u32 = 4;
const FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX: u32 = 5;
const FN_REQUIRE_CURATOR_OR_OWNER_IDX: u32 = 6;
const FN_REQUIRE_OWNER_IDX: u32 = 7;
const FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX: u32 = 8;
const FN_SET_CURATOR_IDX: u32 = 9;
const FN_SET_IS_ALLOCATOR_IDX: u32 = 10;
const FN_SET_IS_SENTINEL_IDX: u32 = 11;
const FN_SET_OWNER_IDX: u32 = 12;

// Export selectors.
const SEL_OWNER: u32 = 0x5001;
const SEL_CURATOR: u32 = 0x5002;
const SEL_IS_SENTINEL: u32 = 0x5003;
const SEL_IS_ALLOCATOR: u32 = 0x5004;
const SEL_INITIALIZE: u32 = 0x5005;
const SEL_SET_OWNER: u32 = 0x5006;
const SEL_SET_CURATOR: u32 = 0x5007;
const SEL_SET_IS_SENTINEL: u32 = 0x5008;
const SEL_SET_IS_ALLOCATOR: u32 = 0x5009;
const SEL_REQUIRE_OWNER: u32 = 0x500A;
const SEL_REQUIRE_CURATOR_OR_OWNER: u32 = 0x500B;
const SEL_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER: u32 = 0x500C;
const SEL_REQUIRE_SENTINEL_CURATOR_OR_OWNER: u32 = 0x500D;

// MIR function IDs: roots.
const ID_FN_OWNER: u64 = 1;
const ID_FN_CURATOR: u64 = 2;
const ID_FN_IS_SENTINEL: u64 = 3;
const ID_FN_IS_ALLOCATOR: u64 = 4;
const ID_FN_INITIALIZE: u64 = 5;
const ID_FN_SET_OWNER: u64 = 6;
const ID_FN_SET_CURATOR: u64 = 7;
const ID_FN_SET_IS_SENTINEL: u64 = 8;
const ID_FN_SET_IS_ALLOCATOR: u64 = 9;
const ID_FN_REQUIRE_OWNER: u64 = 10;
const ID_FN_REQUIRE_CURATOR_OR_OWNER: u64 = 11;
const ID_FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER: u64 = 12;
const ID_FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER: u64 = 13;

// MIR function IDs: helpers.
const ID_FN_COPY_BYTES: u64 = 20;
const ID_FN_BUILD_ADDR_MAP_KEY: u64 = 21;
const ID_FN_ADDR_IS_ZERO: u64 = 22;
const ID_FN_ADDR_EQ: u64 = 23;
const ID_FN_READ_ADDR_CHECKED: u64 = 24;
const ID_FN_READ_ADDR_OR_ZERO: u64 = 25;
const ID_FN_WRITE_ADDR: u64 = 26;
const ID_FN_READ_BOOL_CHECKED: u64 = 27;
const ID_FN_READ_BOOL_OR_FALSE: u64 = 28;
const ID_FN_WRITE_BOOL: u64 = 29;
const ID_FN_H_REQUIRE_OWNER: u64 = 30;
const ID_FN_H_REQUIRE_CURATOR: u64 = 31;

// MIR type declaration IDs.
const ID_TYPE_ADDR_BUF: u64 = 100;
const ID_TYPE_BOOL_BUF: u64 = 101;
const ID_TYPE_KEY_BUF: u64 = 102;

const ID_TYPE_STATIC_INIT_KEY: u64 = 110;
const ID_TYPE_STATIC_OWNER_KEY: u64 = 111;
const ID_TYPE_STATIC_CURATOR_KEY: u64 = 112;
const ID_TYPE_STATIC_SENTINEL_PFX: u64 = 113;
const ID_TYPE_STATIC_ALLOCATOR_PFX: u64 = 114;

// MIR static declaration IDs.
const ID_STATIC_INIT_KEY: u64 = 210;
const ID_STATIC_OWNER_KEY: u64 = 211;
const ID_STATIC_CURATOR_KEY: u64 = 212;
const ID_STATIC_SENTINEL_PFX: u64 = 213;
const ID_STATIC_ALLOCATOR_PFX: u64 = 214;

// Pinned deterministic `.rvm` and `gas-v1` measurements.
const PINNED_RVM_BYTES: usize = 12_128;
const PINNED_CODE_BYTES: usize = 5_637;
const PINNED_INIT_FRESH_COLD_GAS: Gas = 291_408;
const PINNED_OWNER_COLD_GAS: Gas = 56_237;
const PINNED_OWNER_WARM_GAS: Gas = 32_037;
const PINNED_CURATOR_COLD_GAS: Gas = 56_237;
const PINNED_CURATOR_WARM_GAS: Gas = 32_037;
const PINNED_IS_SENTINEL_COLD_GAS: Gas = 61_879;
const PINNED_IS_SENTINEL_WARM_GAS: Gas = 37_675;
const PINNED_IS_ALLOCATOR_COLD_GAS: Gas = 62_018;
const PINNED_IS_ALLOCATOR_WARM_GAS: Gas = 37_814;
const PINNED_SET_OWNER_COLD_GAS: Gas = 105_886;
const PINNED_SET_OWNER_WARM_GAS: Gas = 81_686;
const PINNED_SET_CURATOR_COLD_GAS: Gas = 105_886;
const PINNED_SET_CURATOR_WARM_GAS: Gas = 81_686;
const PINNED_SET_SENTINEL_COLD_GAS: Gas = 114_518;
const PINNED_SET_SENTINEL_WARM_GAS: Gas = 90_318;
const PINNED_SET_ALLOCATOR_COLD_GAS: Gas = 114_657;
const PINNED_SET_ALLOCATOR_WARM_GAS: Gas = 90_457;
const PINNED_REQ_OWNER_COLD_GAS: Gas = 57_307;
const PINNED_REQ_OWNER_WARM_GAS: Gas = 33_107;
const PINNED_REQ_CUR_OWN_COLD_GAS: Gas = 98_112;
const PINNED_REQ_CUR_OWN_WARM_GAS: Gas = 49_712;
const PINNED_REQ_ALLOC_COLD_GAS: Gas = 144_024;
const PINNED_REQ_ALLOC_WARM_GAS: Gas = 71_420;
const PINNED_REQ_SENT_COLD_GAS: Gas = 143_885;
const PINNED_REQ_SENT_WARM_GAS: Gas = 71_281;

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
            predecessor_account_id: AccountIdV1::from_bytes(b"owner.near").expect("owner"),
            signer_account_id: AccountIdV1::from_bytes(b"owner.near").expect("signer"),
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
// Lowered MIR helpers (12 helpers)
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

/// `fn h_build_addr_map_key(pfx: RawPointer, pfx_len: u32, addr: RawPointer, dst: RawPointer)`
fn build_addr_map_key_helper() -> Function {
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
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(
        ID_FN_BUILD_ADDR_MAP_KEY,
        "h_build_addr_map_key",
        Ty::Unit,
        body,
    )
}

/// `fn h_addr_is_zero(addr: RawPointer) -> bool`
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

/// `fn h_addr_eq(a: RawPointer, b: RawPointer) -> bool`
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

/// `fn h_read_addr_checked(key: RawPointer, key_len: u32, out: RawPointer)`
/// Absent -> zero 20 bytes; len != 20 -> `UserAbort`; len == 20 -> 20 bytes in `out`.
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
    zero_branch.push(Statement::Return(Operand::Constant(Ty::Unit, 0)));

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
        abort_if(bad_len),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(
        ID_FN_READ_ADDR_CHECKED,
        "h_read_addr_checked",
        Ty::Unit,
        body,
    )
}

/// `fn h_read_addr_or_zero(key: RawPointer, key_len: u32, out: RawPointer)`
/// Mirrors `get_address(...).unwrap_or(ZERO_ADDRESS)`: absent OR corrupt len != 20 -> zero bytes.
fn build_read_addr_or_zero_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        Vec::new(),
    );
    let desc = b.local(Ty::Int(IntTy::U64));
    let not_valid = b.local(Ty::Bool);
    let idx = b.local(Ty::Int(IntTy::U32));
    let done = b.local(Ty::Bool);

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
            not_valid,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(desc),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 20),
            ),
        ),
        Statement::Cond(
            Operand::Copy(not_valid),
            zero_addr_loop_stmts(2, idx, done),
            Vec::new(),
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(
        ID_FN_READ_ADDR_OR_ZERO,
        "h_read_addr_or_zero",
        Ty::Unit,
        body,
    )
}

/// `fn h_write_addr(key: RawPointer, key_len: u32, addr: RawPointer)`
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

/// `fn h_read_bool_checked(key: RawPointer, key_len: u32) -> bool`
/// Absent -> `false`; len != 1 or byte > 1 -> `UserAbort`; `[0]` -> `false`, `[1]` -> `true`.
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
/// Mirrors `get_bool(...).unwrap_or(false)`: absent, wrong length, or byte != 1 -> `false`.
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

/// `fn h_write_bool(key: RawPointer, key_len: u32, value: bool)`
fn build_write_bool_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::Bool],
        vec![Term::Named(ID_TYPE_BOOL_BUF, Vec::new())],
    );
    let buf = b.local(Ty::RawPointer);
    let status = b.local(Ty::Int(IntTy::U64));

    let body = vec![
        Statement::WithStorage(
            buf,
            Ty::Term(0),
            vec![
                Statement::Cond(
                    Operand::Copy(2),
                    vec![Statement::Store(
                        place_u8_at(buf, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                        Operand::Constant(Ty::Int(IntTy::U8), 1),
                    )],
                    vec![Statement::Store(
                        place_u8_at(buf, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                        Operand::Constant(Ty::Int(IntTy::U8), 0),
                    )],
                ),
                Statement::Assign(
                    status,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(buf),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
                        ],
                    ),
                ),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(ID_FN_WRITE_BOOL, "h_write_bool", Ty::Unit, body)
}

/// `fn h_require_role_scalar(caller: RawPointer)` for `owner` or `curator`.
fn build_require_scalar_role_helper(
    fn_id: u64,
    name: &str,
    key_static_id: u64,
    key_len: u64,
) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer],
        vec![Term::Named(ID_TYPE_ADDR_BUF, Vec::new())],
    );
    let is_zero = b.local(Ty::Bool);
    let key_ptr = b.local(Ty::RawPointer);
    let cur = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let eq = b.local(Ty::Bool);

    let body = vec![
        call_fn(is_zero, ID_FN_ADDR_IS_ZERO, vec![Operand::Copy(0)]),
        abort_if(is_zero),
        Statement::WithStorage(
            cur,
            Ty::Term(0),
            vec![
                Statement::Assign(key_ptr, Rvalue::StaticPointer(key_static_id)),
                call_fn(
                    unit,
                    ID_FN_READ_ADDR_CHECKED,
                    vec![
                        Operand::Copy(key_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), key_len),
                        Operand::Copy(cur),
                    ],
                ),
                call_fn(
                    eq,
                    ID_FN_ADDR_EQ,
                    vec![Operand::Copy(0), Operand::Copy(cur)],
                ),
                abort_unless(eq),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    b.build(fn_id, name, Ty::Unit, body)
}

// ============================================================================
// Lowered MIR entry points (13 root exports covering every authority API)
// ============================================================================

fn build_scalar_addr_getter_entry(
    fn_id: u64,
    name: &str,
    key_static_id: u64,
    key_len: u64,
) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_ADDR_BUF, Vec::new())],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let key_ptr = b.local(Ty::RawPointer);
    let out_buf = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 0, bad_len);
    body.push(raw_ptr_from_u32_stmt(input_ref, 0));
    body.push(Statement::WithStorage(
        out_buf,
        Ty::Term(0),
        vec![
            Statement::Assign(key_ptr, Rvalue::StaticPointer(key_static_id)),
            call_fn(
                unit,
                ID_FN_READ_ADDR_OR_ZERO,
                vec![
                    Operand::Copy(key_ptr),
                    Operand::Constant(Ty::Int(IntTy::U32), key_len),
                    Operand::Copy(out_buf),
                ],
            ),
            call_fn(
                unit,
                ID_FN_COPY_BYTES,
                vec![
                    Operand::Copy(out_buf),
                    Operand::Copy(input_ref),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ],
            ),
        ],
    ));
    body.extend(pack_fixed_descriptor_stmts(0, 20, ptr64, desc));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

fn build_map_bool_getter_entry(
    fn_id: u64,
    name: &str,
    pfx_static_id: u64,
    pfx_len: u64,
) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_KEY_BUF, Vec::new())],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let pfx_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let flag = b.local(Ty::Bool);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 20, bad_len);
    body.push(raw_ptr_from_u32_stmt(input_ref, 0));
    body.push(Statement::WithStorage(
        key_buf,
        Ty::Term(0),
        vec![
            Statement::Assign(pfx_ptr, Rvalue::StaticPointer(pfx_static_id)),
            call_fn(
                unit,
                ID_FN_BUILD_ADDR_MAP_KEY,
                vec![
                    Operand::Copy(pfx_ptr),
                    Operand::Constant(Ty::Int(IntTy::U32), pfx_len),
                    Operand::Copy(input_ref),
                    Operand::Copy(key_buf),
                ],
            ),
            call_fn(
                flag,
                ID_FN_READ_BOOL_OR_FALSE,
                vec![
                    Operand::Copy(key_buf),
                    Operand::Constant(Ty::Int(IntTy::U32), pfx_len + 20),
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
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

fn build_initialize_entry(init_key_len: u64, owner_key_len: u64, curator_key_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_ADDR_BUF, Vec::new())],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let curator_arg = b.local(Ty::RawPointer);
    let init_key = b.local(Ty::RawPointer);
    let owner_key = b.local(Ty::RawPointer);
    let curator_key = b.local(Ty::RawPointer);
    let tmp_addr = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let is_init = b.local(Ty::Bool);
    let zero_check = b.local(Ty::Bool);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    // Exact Rust `||` short-circuit order from `authority::initialize`:
    // 1. get_bool(init_key)? -> abort if true
    // 2. get_address(owner_key)? -> abort if != ZERO_ADDRESS
    // 3. get_address(curator_key)? -> abort if != ZERO_ADDRESS
    // 4. ensure(owner != ZERO_ADDRESS)
    // 5. ensure(curator != ZERO_ADDRESS)
    // 6. put_address(owner), put_address(curator), put_bool(initialized, true)
    let mut body = require_len_stmts(1, 40, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(
            curator_arg,
            Rvalue::AddressOf(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            )),
        ),
        Statement::Assign(init_key, Rvalue::StaticPointer(ID_STATIC_INIT_KEY)),
        Statement::Assign(owner_key, Rvalue::StaticPointer(ID_STATIC_OWNER_KEY)),
        Statement::Assign(curator_key, Rvalue::StaticPointer(ID_STATIC_CURATOR_KEY)),
        call_fn(
            is_init,
            ID_FN_READ_BOOL_CHECKED,
            vec![
                Operand::Copy(init_key),
                Operand::Constant(Ty::Int(IntTy::U32), init_key_len),
            ],
        ),
        abort_if(is_init),
        Statement::WithStorage(
            tmp_addr,
            Ty::Term(0),
            vec![
                call_fn(
                    unit,
                    ID_FN_READ_ADDR_CHECKED,
                    vec![
                        Operand::Copy(owner_key),
                        Operand::Constant(Ty::Int(IntTy::U32), owner_key_len),
                        Operand::Copy(tmp_addr),
                    ],
                ),
                call_fn(
                    zero_check,
                    ID_FN_ADDR_IS_ZERO,
                    vec![Operand::Copy(tmp_addr)],
                ),
                abort_unless(zero_check),
                call_fn(
                    unit,
                    ID_FN_READ_ADDR_CHECKED,
                    vec![
                        Operand::Copy(curator_key),
                        Operand::Constant(Ty::Int(IntTy::U32), curator_key_len),
                        Operand::Copy(tmp_addr),
                    ],
                ),
                call_fn(
                    zero_check,
                    ID_FN_ADDR_IS_ZERO,
                    vec![Operand::Copy(tmp_addr)],
                ),
                abort_unless(zero_check),
            ],
        ),
        call_fn(
            zero_check,
            ID_FN_ADDR_IS_ZERO,
            vec![Operand::Copy(input_ref)],
        ),
        abort_if(zero_check),
        call_fn(
            zero_check,
            ID_FN_ADDR_IS_ZERO,
            vec![Operand::Copy(curator_arg)],
        ),
        abort_if(zero_check),
        call_fn(
            unit,
            ID_FN_WRITE_ADDR,
            vec![
                Operand::Copy(owner_key),
                Operand::Constant(Ty::Int(IntTy::U32), owner_key_len),
                Operand::Copy(input_ref),
            ],
        ),
        call_fn(
            unit,
            ID_FN_WRITE_ADDR,
            vec![
                Operand::Copy(curator_key),
                Operand::Constant(Ty::Int(IntTy::U32), curator_key_len),
                Operand::Copy(curator_arg),
            ],
        ),
        call_fn(
            unit,
            ID_FN_WRITE_BOOL,
            vec![
                Operand::Copy(init_key),
                Operand::Constant(Ty::Int(IntTy::U32), init_key_len),
                Operand::Constant(Ty::Bool, 1),
            ],
        ),
    ]);
    body.extend(pack_fixed_descriptor_stmts(0, 0, ptr64, desc));
    b.build(ID_FN_INITIALIZE, "c_initialize", Ty::Int(IntTy::U64), body)
}

fn build_set_scalar_addr_entry(
    fn_id: u64,
    name: &str,
    target_key_static_id: u64,
    target_key_len: u64,
) -> Function {
    let mut b = FnBuilder::new(vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)], Vec::new());
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let new_addr = b.local(Ty::RawPointer);
    let key_ptr = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 40, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(
            new_addr,
            Rvalue::AddressOf(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            )),
        ),
        call_fn(unit, ID_FN_H_REQUIRE_OWNER, vec![Operand::Copy(input_ref)]),
        Statement::Assign(key_ptr, Rvalue::StaticPointer(target_key_static_id)),
        call_fn(
            unit,
            ID_FN_WRITE_ADDR,
            vec![
                Operand::Copy(key_ptr),
                Operand::Constant(Ty::Int(IntTy::U32), target_key_len),
                Operand::Copy(new_addr),
            ],
        ),
    ]);
    body.extend(pack_fixed_descriptor_stmts(0, 0, ptr64, desc));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

fn build_set_map_bool_entry(
    fn_id: u64,
    name: &str,
    require_fn_id: u64,
    pfx_static_id: u64,
    pfx_len: u64,
) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_KEY_BUF, Vec::new())],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let account = b.local(Ty::RawPointer);
    let val_byte = b.local(Ty::Int(IntTy::U8));
    let bad_val = b.local(Ty::Bool);
    let val_bool = b.local(Ty::Bool);
    let pfx_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 41, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(input_ref, 0),
        Statement::Assign(
            val_byte,
            Rvalue::Load(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 40),
            )),
        ),
        Statement::Assign(
            bad_val,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U8),
                Operand::Copy(val_byte),
                Operand::Constant(Ty::Int(IntTy::U8), 1),
            ),
        ),
        abort_if(bad_val),
        Statement::Assign(
            val_bool,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U8),
                Operand::Copy(val_byte),
                Operand::Constant(Ty::Int(IntTy::U8), 1),
            ),
        ),
        Statement::Assign(
            account,
            Rvalue::AddressOf(place_u8_at(
                input_ref,
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            )),
        ),
        call_fn(unit, require_fn_id, vec![Operand::Copy(input_ref)]),
        Statement::WithStorage(
            key_buf,
            Ty::Term(0),
            vec![
                Statement::Assign(pfx_ptr, Rvalue::StaticPointer(pfx_static_id)),
                call_fn(
                    unit,
                    ID_FN_BUILD_ADDR_MAP_KEY,
                    vec![
                        Operand::Copy(pfx_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), pfx_len),
                        Operand::Copy(account),
                        Operand::Copy(key_buf),
                    ],
                ),
                call_fn(
                    unit,
                    ID_FN_WRITE_BOOL,
                    vec![
                        Operand::Copy(key_buf),
                        Operand::Constant(Ty::Int(IntTy::U32), pfx_len + 20),
                        Operand::Copy(val_bool),
                    ],
                ),
            ],
        ),
    ]);
    body.extend(pack_fixed_descriptor_stmts(0, 0, ptr64, desc));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

fn build_require_owner_entry() -> Function {
    let mut b = FnBuilder::new(vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)], Vec::new());
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    let mut body = require_len_stmts(1, 20, bad_len);
    body.push(raw_ptr_from_u32_stmt(input_ref, 0));
    body.push(call_fn(
        unit,
        ID_FN_H_REQUIRE_OWNER,
        vec![Operand::Copy(input_ref)],
    ));
    body.extend(pack_fixed_descriptor_stmts(0, 0, ptr64, desc));
    b.build(
        ID_FN_REQUIRE_OWNER,
        "c_require_owner",
        Ty::Int(IntTy::U64),
        body,
    )
}

fn build_require_curator_or_owner_entry(curator_key_len: u64, owner_key_len: u64) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![Term::Named(ID_TYPE_ADDR_BUF, Vec::new())],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let is_zero = b.local(Ty::Bool);
    let key_ptr = b.local(Ty::RawPointer);
    let tmp_addr = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let is_cur = b.local(Ty::Bool);
    let is_own = b.local(Ty::Bool);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    // Matches `authority::require_curator_or_owner` unconditionally reading both
    // `curator` then `owner` before checking `is_cur || is_own`.
    let mut body = require_len_stmts(1, 20, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(input_ref, 0),
        call_fn(is_zero, ID_FN_ADDR_IS_ZERO, vec![Operand::Copy(input_ref)]),
        abort_if(is_zero),
        Statement::WithStorage(
            tmp_addr,
            Ty::Term(0),
            vec![
                Statement::Assign(key_ptr, Rvalue::StaticPointer(ID_STATIC_CURATOR_KEY)),
                call_fn(
                    unit,
                    ID_FN_READ_ADDR_CHECKED,
                    vec![
                        Operand::Copy(key_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), curator_key_len),
                        Operand::Copy(tmp_addr),
                    ],
                ),
                call_fn(
                    is_cur,
                    ID_FN_ADDR_EQ,
                    vec![Operand::Copy(input_ref), Operand::Copy(tmp_addr)],
                ),
                Statement::Assign(key_ptr, Rvalue::StaticPointer(ID_STATIC_OWNER_KEY)),
                call_fn(
                    unit,
                    ID_FN_READ_ADDR_CHECKED,
                    vec![
                        Operand::Copy(key_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), owner_key_len),
                        Operand::Copy(tmp_addr),
                    ],
                ),
                call_fn(
                    is_own,
                    ID_FN_ADDR_EQ,
                    vec![Operand::Copy(input_ref), Operand::Copy(tmp_addr)],
                ),
            ],
        ),
        Statement::Cond(
            Operand::Copy(is_cur),
            Vec::new(),
            vec![abort_unless(is_own)],
        ),
    ]);
    body.extend(pack_fixed_descriptor_stmts(0, 0, ptr64, desc));
    b.build(
        ID_FN_REQUIRE_CURATOR_OR_OWNER,
        "c_require_curator_or_owner",
        Ty::Int(IntTy::U64),
        body,
    )
}

fn build_require_map_or_curator_or_owner_entry(
    fn_id: u64,
    name: &str,
    pfx_static_id: u64,
    pfx_len: u64,
    curator_key_len: u64,
    owner_key_len: u64,
) -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        vec![
            Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
            Term::Named(ID_TYPE_ADDR_BUF, Vec::new()),
        ],
    );
    let bad_len = b.local(Ty::Bool);
    let input_ref = b.local(Ty::RawPointer);
    let is_zero = b.local(Ty::Bool);
    let key_ptr = b.local(Ty::RawPointer);
    let key_buf = b.local(Ty::RawPointer);
    let tmp_addr = b.local(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let is_role = b.local(Ty::Bool);
    let is_cur = b.local(Ty::Bool);
    let is_own = b.local(Ty::Bool);
    let ptr64 = b.local(Ty::Int(IntTy::U64));
    let desc = b.local(Ty::Int(IntTy::U64));

    // Matches `authority::require_{allocator,sentinel}_...` unconditionally
    // reading map slot, curator, and owner before checking the disjunction.
    let mut body = require_len_stmts(1, 20, bad_len);
    body.extend([
        raw_ptr_from_u32_stmt(input_ref, 0),
        call_fn(is_zero, ID_FN_ADDR_IS_ZERO, vec![Operand::Copy(input_ref)]),
        abort_if(is_zero),
        Statement::WithStorage(
            key_buf,
            Ty::Term(0),
            vec![
                Statement::Assign(key_ptr, Rvalue::StaticPointer(pfx_static_id)),
                call_fn(
                    unit,
                    ID_FN_BUILD_ADDR_MAP_KEY,
                    vec![
                        Operand::Copy(key_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), pfx_len),
                        Operand::Copy(input_ref),
                        Operand::Copy(key_buf),
                    ],
                ),
                call_fn(
                    is_role,
                    ID_FN_READ_BOOL_CHECKED,
                    vec![
                        Operand::Copy(key_buf),
                        Operand::Constant(Ty::Int(IntTy::U32), pfx_len + 20),
                    ],
                ),
            ],
        ),
        Statement::WithStorage(
            tmp_addr,
            Ty::Term(1),
            vec![
                Statement::Assign(key_ptr, Rvalue::StaticPointer(ID_STATIC_CURATOR_KEY)),
                call_fn(
                    unit,
                    ID_FN_READ_ADDR_CHECKED,
                    vec![
                        Operand::Copy(key_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), curator_key_len),
                        Operand::Copy(tmp_addr),
                    ],
                ),
                call_fn(
                    is_cur,
                    ID_FN_ADDR_EQ,
                    vec![Operand::Copy(input_ref), Operand::Copy(tmp_addr)],
                ),
                Statement::Assign(key_ptr, Rvalue::StaticPointer(ID_STATIC_OWNER_KEY)),
                call_fn(
                    unit,
                    ID_FN_READ_ADDR_CHECKED,
                    vec![
                        Operand::Copy(key_ptr),
                        Operand::Constant(Ty::Int(IntTy::U32), owner_key_len),
                        Operand::Copy(tmp_addr),
                    ],
                ),
                call_fn(
                    is_own,
                    ID_FN_ADDR_EQ,
                    vec![Operand::Copy(input_ref), Operand::Copy(tmp_addr)],
                ),
            ],
        ),
        Statement::Cond(
            Operand::Copy(is_role),
            Vec::new(),
            vec![Statement::Cond(
                Operand::Copy(is_cur),
                Vec::new(),
                vec![abort_unless(is_own)],
            )],
        ),
    ]);
    body.extend(pack_fixed_descriptor_stmts(0, 0, ptr64, desc));
    b.build(fn_id, name, Ty::Int(IntTy::U64), body)
}

// ============================================================================
// Program lowering, container validation, and execution helpers
// ============================================================================

struct LoweredAuthoritySlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    function_count: usize,
    export_count: usize,
    code_bytes: usize,
    static_count: usize,
    owner_key_len: usize,
    curator_key_len: usize,
    sentinel_key_len: usize,
    allocator_key_len: usize,
}

fn addr_map_key_prefix(field: &str) -> Vec<u8> {
    let probe = map_key(authority::MODULE, field, &[0u8; 20]);
    assert_eq!(&probe[probe.len() - 20..], &[0u8; 20]);
    probe[..probe.len() - 20].to_vec()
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

fn build_lowered_authority_slice() -> LoweredAuthoritySlice {
    let k_init = scalar_key(authority::MODULE, "initialized");
    let k_owner = scalar_key(authority::MODULE, "owner");
    let k_curator = scalar_key(authority::MODULE, "curator");
    let pfx_sentinel = addr_map_key_prefix("is_sentinel");
    let pfx_allocator = addr_map_key_prefix("is_allocator");

    let (ty_init, st_init) = bytes_static_decls(
        ID_TYPE_STATIC_INIT_KEY,
        ID_STATIC_INIT_KEY,
        "k_initialized",
        &k_init,
    );
    let (ty_owner, st_owner) = bytes_static_decls(
        ID_TYPE_STATIC_OWNER_KEY,
        ID_STATIC_OWNER_KEY,
        "k_owner",
        &k_owner,
    );
    let (ty_curator, st_curator) = bytes_static_decls(
        ID_TYPE_STATIC_CURATOR_KEY,
        ID_STATIC_CURATOR_KEY,
        "k_curator",
        &k_curator,
    );
    let (ty_sent, st_sent) = bytes_static_decls(
        ID_TYPE_STATIC_SENTINEL_PFX,
        ID_STATIC_SENTINEL_PFX,
        "pfx_is_sentinel",
        &pfx_sentinel,
    );
    let (ty_alloc, st_alloc) = bytes_static_decls(
        ID_TYPE_STATIC_ALLOCATOR_PFX,
        ID_STATIC_ALLOCATOR_PFX,
        "pfx_is_allocator",
        &pfx_allocator,
    );

    let declarations = vec![
        byte_buf_decl(ID_TYPE_ADDR_BUF, "AddrBuf", 20),
        byte_buf_decl(ID_TYPE_BOOL_BUF, "BoolBuf", 1),
        byte_buf_decl(ID_TYPE_KEY_BUF, "AuthKeyBuf", 64),
        ty_init,
        st_init,
        ty_owner,
        st_owner,
        ty_curator,
        st_curator,
        ty_sent,
        st_sent,
        ty_alloc,
        st_alloc,
    ];

    let init_len = k_init.len() as u64;
    let owner_len = k_owner.len() as u64;
    let curator_len = k_curator.len() as u64;
    let sent_pfx_len = pfx_sentinel.len() as u64;
    let alloc_pfx_len = pfx_allocator.len() as u64;

    let program = MirProgram {
        functions: vec![
            // 13 roots
            build_scalar_addr_getter_entry(ID_FN_OWNER, "c_owner", ID_STATIC_OWNER_KEY, owner_len),
            build_scalar_addr_getter_entry(
                ID_FN_CURATOR,
                "c_curator",
                ID_STATIC_CURATOR_KEY,
                curator_len,
            ),
            build_map_bool_getter_entry(
                ID_FN_IS_SENTINEL,
                "c_is_sentinel",
                ID_STATIC_SENTINEL_PFX,
                sent_pfx_len,
            ),
            build_map_bool_getter_entry(
                ID_FN_IS_ALLOCATOR,
                "c_is_allocator",
                ID_STATIC_ALLOCATOR_PFX,
                alloc_pfx_len,
            ),
            build_initialize_entry(init_len, owner_len, curator_len),
            build_set_scalar_addr_entry(
                ID_FN_SET_OWNER,
                "c_set_owner",
                ID_STATIC_OWNER_KEY,
                owner_len,
            ),
            build_set_scalar_addr_entry(
                ID_FN_SET_CURATOR,
                "c_set_curator",
                ID_STATIC_CURATOR_KEY,
                curator_len,
            ),
            build_set_map_bool_entry(
                ID_FN_SET_IS_SENTINEL,
                "c_set_is_sentinel",
                ID_FN_H_REQUIRE_OWNER,
                ID_STATIC_SENTINEL_PFX,
                sent_pfx_len,
            ),
            build_set_map_bool_entry(
                ID_FN_SET_IS_ALLOCATOR,
                "c_set_is_allocator",
                ID_FN_H_REQUIRE_CURATOR,
                ID_STATIC_ALLOCATOR_PFX,
                alloc_pfx_len,
            ),
            build_require_owner_entry(),
            build_require_curator_or_owner_entry(curator_len, owner_len),
            build_require_map_or_curator_or_owner_entry(
                ID_FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER,
                "c_require_allocator_or_curator_or_owner",
                ID_STATIC_ALLOCATOR_PFX,
                alloc_pfx_len,
                curator_len,
                owner_len,
            ),
            build_require_map_or_curator_or_owner_entry(
                ID_FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER,
                "c_require_sentinel_curator_or_owner",
                ID_STATIC_SENTINEL_PFX,
                sent_pfx_len,
                curator_len,
                owner_len,
            ),
            // 12 helpers
            build_copy_bytes_helper(),
            build_addr_map_key_helper(),
            build_addr_is_zero_helper(),
            build_addr_eq_helper(),
            build_read_addr_checked_helper(),
            build_read_addr_or_zero_helper(),
            build_write_addr_helper(),
            build_read_bool_checked_helper(),
            build_read_bool_or_false_helper(),
            build_write_bool_helper(),
            build_require_scalar_role_helper(
                ID_FN_H_REQUIRE_OWNER,
                "h_require_owner",
                ID_STATIC_OWNER_KEY,
                owner_len,
            ),
            build_require_scalar_role_helper(
                ID_FN_H_REQUIRE_CURATOR,
                "h_require_curator",
                ID_STATIC_CURATOR_KEY,
                curator_len,
            ),
        ],
        declarations,
        roots: vec![
            ID_FN_OWNER,
            ID_FN_CURATOR,
            ID_FN_IS_SENTINEL,
            ID_FN_IS_ALLOCATOR,
            ID_FN_INITIALIZE,
            ID_FN_SET_OWNER,
            ID_FN_SET_CURATOR,
            ID_FN_SET_IS_SENTINEL,
            ID_FN_SET_IS_ALLOCATOR,
            ID_FN_REQUIRE_OWNER,
            ID_FN_REQUIRE_CURATOR_OR_OWNER,
            ID_FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER,
            ID_FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER,
        ],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("Morpho authority MIR lowers");
    assert_eq!(lowered.image.functions.len(), 25);
    assert_eq!(
        lowered.entry_points,
        vec![
            FN_CURATOR_IDX,
            FN_INITIALIZE_IDX,
            FN_IS_ALLOCATOR_IDX,
            FN_IS_SENTINEL_IDX,
            FN_OWNER_IDX,
            FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX,
            FN_REQUIRE_CURATOR_OR_OWNER_IDX,
            FN_REQUIRE_OWNER_IDX,
            FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX,
            FN_SET_CURATOR_IDX,
            FN_SET_IS_ALLOCATOR_IDX,
            FN_SET_IS_SENTINEL_IDX,
            FN_SET_OWNER_IDX,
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

    lowered.image.exports = vec![
        ExportEntry {
            selector_id: SEL_OWNER,
            func_idx: FN_OWNER_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_CURATOR,
            func_idx: FN_CURATOR_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_IS_SENTINEL,
            func_idx: FN_IS_SENTINEL_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_IS_ALLOCATOR,
            func_idx: FN_IS_ALLOCATOR_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_INITIALIZE,
            func_idx: FN_INITIALIZE_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_SET_OWNER,
            func_idx: FN_SET_OWNER_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_SET_CURATOR,
            func_idx: FN_SET_CURATOR_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_SET_IS_SENTINEL,
            func_idx: FN_SET_IS_SENTINEL_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_SET_IS_ALLOCATOR,
            func_idx: FN_SET_IS_ALLOCATOR_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_REQUIRE_OWNER,
            func_idx: FN_REQUIRE_OWNER_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_REQUIRE_CURATOR_OR_OWNER,
            func_idx: FN_REQUIRE_CURATOR_OR_OWNER_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER,
            func_idx: FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_REQUIRE_SENTINEL_CURATOR_OR_OWNER,
            func_idx: FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
    ];

    let bytecode = lowered.encode();
    let validated = vm_interp::validate_bytecode(&bytecode)
        .expect("lowered authority .rvm must pass vm_interp::validate_bytecode");
    assert_eq!(validated.exports().len(), 13);
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered authority .rvm must pass vm_interp::validate_bytecode_manifest_free");

    let expected_exports = [
        (SEL_OWNER, FN_OWNER_IDX, true),
        (SEL_CURATOR, FN_CURATOR_IDX, true),
        (SEL_IS_SENTINEL, FN_IS_SENTINEL_IDX, true),
        (SEL_IS_ALLOCATOR, FN_IS_ALLOCATOR_IDX, true),
        (SEL_INITIALIZE, FN_INITIALIZE_IDX, false),
        (SEL_SET_OWNER, FN_SET_OWNER_IDX, false),
        (SEL_SET_CURATOR, FN_SET_CURATOR_IDX, false),
        (SEL_SET_IS_SENTINEL, FN_SET_IS_SENTINEL_IDX, false),
        (SEL_SET_IS_ALLOCATOR, FN_SET_IS_ALLOCATOR_IDX, false),
        (SEL_REQUIRE_OWNER, FN_REQUIRE_OWNER_IDX, true),
        (
            SEL_REQUIRE_CURATOR_OR_OWNER,
            FN_REQUIRE_CURATOR_OR_OWNER_IDX,
            true,
        ),
        (
            SEL_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER,
            FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX,
            true,
        ),
        (
            SEL_REQUIRE_SENTINEL_CURATOR_OR_OWNER,
            FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX,
            true,
        ),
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
    LoweredAuthoritySlice {
        bytecode,
        program_id,
        function_count: lowered.image.functions.len(),
        export_count: lowered.image.exports.len(),
        code_bytes: lowered.image.code.len(),
        static_count: lowered.image.statics.len(),
        owner_key_len: k_owner.len(),
        curator_key_len: k_curator.len(),
        sentinel_key_len: pfx_sentinel.len() + 20,
        allocator_key_len: pfx_allocator.len() + 20,
    }
}

fn encode_two_addrs(a: Address, b: Address) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&a);
    out.extend_from_slice(&b);
    out
}

fn encode_role_toggle(caller: Address, account: Address, value: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(41);
    out.extend_from_slice(&caller);
    out.extend_from_slice(&account);
    out.push(u8::from(value));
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
    slice: &LoweredAuthoritySlice,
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
    assert!(
        ret.is_empty(),
        "mutating authority calls return empty bytes"
    );
    Ok(gas)
}

fn tx_view_addr(
    slice: &LoweredAuthoritySlice,
    kv: &Rc<RefCell<KvState>>,
    entry_fn: u32,
) -> (Address, Gas) {
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
    let (bytes, gas) = run_vm_raw_entry(&slice.bytecode, &mut host, entry_fn, &[], VM_GAS_BUDGET)
        .expect("addr view");
    let addr: Address = bytes.as_slice().try_into().expect("20-byte address");
    (addr, gas)
}

fn tx_view_bool(
    slice: &LoweredAuthoritySlice,
    kv: &Rc<RefCell<KvState>>,
    entry_fn: u32,
    account: Address,
) -> (bool, Gas) {
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
    let (bytes, gas) = run_vm_raw_entry(
        &slice.bytecode,
        &mut host,
        entry_fn,
        &account,
        VM_GAS_BUDGET,
    )
    .expect("bool view");
    assert_eq!(bytes.len(), 1);
    assert!(bytes[0] <= 1);
    (bytes[0] == 1, gas)
}

fn tx_view_require(
    slice: &LoweredAuthoritySlice,
    kv: &Rc<RefCell<KvState>>,
    entry_fn: u32,
    caller: Address,
) -> Result<Gas, (ErrorCode, Gas)> {
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
    let (bytes, gas) =
        run_vm_raw_entry(&slice.bytecode, &mut host, entry_fn, &caller, VM_GAS_BUDGET)?;
    assert!(bytes.is_empty());
    Ok(gas)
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
        "lowered VM storage must match native authority oracle byte-for-byte"
    );
}

// ============================================================================
// Tests (5 focused tests covering validation, semantics, corruption, and gas)
// ============================================================================

#[test]
fn lowered_authority_container_validates_selectors_and_uninitialized_defaults() {
    let slice = build_lowered_authority_slice();
    eprintln!(
        "authority .rvm metrics: total_bytes={} code_bytes={} functions={} exports={} statics={} \
         key_lens(owner={},curator={},sentinel={},allocator={}) timestamp_counter=N/A",
        slice.bytecode.len(),
        slice.code_bytes,
        slice.function_count,
        slice.export_count,
        slice.static_count,
        slice.owner_key_len,
        slice.curator_key_len,
        slice.sentinel_key_len,
        slice.allocator_key_len,
    );
    assert_eq!(slice.bytecode.len(), PINNED_RVM_BYTES);
    assert_eq!(slice.code_bytes, PINNED_CODE_BYTES);
    assert_eq!(slice.function_count, 25);
    assert_eq!(slice.export_count, 13);
    assert_eq!(slice.static_count, 5);

    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    // Direct `.rvm` execution through `Interpreter::new_with_entry` + `NearHost` + `GasMeter`.
    {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
        let mut interp = Interpreter::new_with_entry(
            &slice.bytecode,
            DEFAULT_MEMORY_SIZE_BYTES_V1,
            VM_GAS_BUDGET,
            FN_OWNER_IDX,
            &[],
        )
        .expect("direct interpreter init");
        let ExitReason::Return(desc) = interp.run(&mut host, u64::MAX).expect("direct owner run");
        let out = copy_return_bytes_from_guest(desc, &interp.memory).expect("return bytes");
        assert_eq!(out, ZERO_ADDRESS);
        assert_eq!(
            interp.gas.consumed() + interp.gas.remaining(),
            VM_GAS_BUDGET
        );
        assert!(interp.gas.consumed() > 0);
    }

    // View-mode `NearHost` rejects mutating entry point (`initialize`) on `STORAGE_WRITE`.
    {
        let mut view_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
        let err = run_vm_raw_entry(
            &slice.bytecode,
            &mut view_host,
            FN_INITIALIZE_IDX,
            &encode_two_addrs(OWNER, CURATOR),
            VM_GAS_BUDGET,
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorCode::ReadOnlyMode);
        assert_storage_parity(&view, &oracle);
    }

    // Uninitialized defaults match native oracle.
    assert_eq!(
        tx_view_addr(&slice, &kv, FN_OWNER_IDX).0,
        authority::owner(&oracle)
    );
    assert_eq!(
        tx_view_addr(&slice, &kv, FN_CURATOR_IDX).0,
        authority::curator(&oracle)
    );
    for acc in [ZERO_ADDRESS, OWNER, CURATOR, SENTINEL, ALLOCATOR] {
        assert_eq!(
            tx_view_bool(&slice, &kv, FN_IS_SENTINEL_IDX, acc).0,
            authority::is_sentinel(&oracle, acc)
        );
        assert_eq!(
            tx_view_bool(&slice, &kv, FN_IS_ALLOCATOR_IDX, acc).0,
            authority::is_allocator(&oracle, acc)
        );
    }

    // Every role check and every setter fails closed on uninitialized storage,
    // including for `ZERO_ADDRESS`.
    for caller in [ZERO_ADDRESS, OWNER, CURATOR, STRANGER] {
        assert_eq!(
            authority::require_owner(&oracle, caller),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_view_require(&slice, &kv, FN_REQUIRE_OWNER_IDX, caller)
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::require_curator_or_owner(&oracle, caller),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_view_require(&slice, &kv, FN_REQUIRE_CURATOR_OR_OWNER_IDX, caller)
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::require_allocator_or_curator_or_owner(&oracle, caller),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_view_require(
                &slice,
                &kv,
                FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX,
                caller
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::require_sentinel_curator_or_owner(&oracle, caller),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_view_require(
                &slice,
                &kv,
                FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX,
                caller
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );

        assert_eq!(
            authority::set_owner(&mut oracle, caller, OWNER),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_OWNER_IDX,
                &encode_two_addrs(caller, OWNER)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::set_curator(&mut oracle, caller, CURATOR),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_CURATOR_IDX,
                &encode_two_addrs(caller, CURATOR)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::set_is_sentinel(&mut oracle, caller, SENTINEL, true),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_IS_SENTINEL_IDX,
                &encode_role_toggle(caller, SENTINEL, true)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::set_is_allocator(&mut oracle, caller, ALLOCATOR, true),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_IS_ALLOCATOR_IDX,
                &encode_role_toggle(caller, ALLOCATOR, true)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
    }

    assert!(oracle.is_empty());
    assert_storage_parity(&view, &oracle);
    assert!(kv.borrow().logs.is_empty());
}

#[test]
fn initialize_strict_one_shot_zero_address_revocation_and_corrupt_guards() {
    let slice = build_lowered_authority_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    // Zero-address arguments fail with ZeroAddress and leave storage empty.
    for (o, c) in [
        (ZERO_ADDRESS, CURATOR),
        (OWNER, ZERO_ADDRESS),
        (ZERO_ADDRESS, ZERO_ADDRESS),
    ] {
        assert_eq!(
            authority::initialize(&mut oracle, o, c),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            tx_mutate(&slice, &kv, FN_INITIALIZE_IDX, &encode_two_addrs(o, c))
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
        assert!(oracle.is_empty());
        assert_storage_parity(&view, &oracle);
    }

    // Valid first initialization succeeds and matches native storage byte-for-byte.
    authority::initialize(&mut oracle, OWNER, CURATOR).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_INITIALIZE_IDX,
        &encode_two_addrs(OWNER, CURATOR),
    )
    .unwrap();
    assert_eq!(tx_view_addr(&slice, &kv, FN_OWNER_IDX).0, OWNER);
    assert_eq!(tx_view_addr(&slice, &kv, FN_CURATOR_IDX).0, CURATOR);
    assert_storage_parity(&view, &oracle);

    // Repeat initialization with identical, distinct, or zero args all fail without mutation.
    for (o, c) in [
        (OWNER, CURATOR),
        (OWNER_2, CURATOR_2),
        (ZERO_ADDRESS, ZERO_ADDRESS),
    ] {
        assert_eq!(
            authority::initialize(&mut oracle, o, c),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(&slice, &kv, FN_INITIALIZE_IDX, &encode_two_addrs(o, c))
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
        assert_storage_parity(&view, &oracle);
    }

    // Strict one-shot holds even after revoking/clearing BOTH curator and owner to ZERO_ADDRESS.
    authority::set_curator(&mut oracle, OWNER, ZERO_ADDRESS).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_CURATOR_IDX,
        &encode_two_addrs(OWNER, ZERO_ADDRESS),
    )
    .unwrap();
    authority::set_owner(&mut oracle, OWNER, ZERO_ADDRESS).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_OWNER_IDX,
        &encode_two_addrs(OWNER, ZERO_ADDRESS),
    )
    .unwrap();
    assert_eq!(tx_view_addr(&slice, &kv, FN_OWNER_IDX).0, ZERO_ADDRESS);
    assert_eq!(tx_view_addr(&slice, &kv, FN_CURATOR_IDX).0, ZERO_ADDRESS);
    assert_storage_parity(&view, &oracle);

    assert_eq!(
        authority::initialize(&mut oracle, OWNER_2, CURATOR_2),
        Err(VaultError::Unauthorized)
    );
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_INITIALIZE_IDX,
            &encode_two_addrs(OWNER_2, CURATOR_2)
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_storage_parity(&view, &oracle);

    // Shared owner == curator is permitted on a fresh store.
    {
        let kv_shared = Rc::new(RefCell::new(KvState::default()));
        let view_shared = NamespacedKvView::new(kv_shared.clone(), slice.program_id);
        let mut oracle_shared = MemoryStorage::new();
        authority::initialize(&mut oracle_shared, OWNER, OWNER).unwrap();
        tx_mutate(
            &slice,
            &kv_shared,
            FN_INITIALIZE_IDX,
            &encode_two_addrs(OWNER, OWNER),
        )
        .unwrap();
        assert_eq!(tx_view_addr(&slice, &kv_shared, FN_OWNER_IDX).0, OWNER);
        assert_eq!(tx_view_addr(&slice, &kv_shared, FN_CURATOR_IDX).0, OWNER);
        assert_storage_parity(&view_shared, &oracle_shared);
    }

    // Pre-seeded raw `owner` OR `curator` (without `initialized` flag) blocks `initialize`.
    for (field, addr) in [("owner", OWNER), ("curator", CURATOR)] {
        let kv_pre = Rc::new(RefCell::new(KvState::default()));
        let mut view_pre = NamespacedKvView::new(kv_pre.clone(), slice.program_id);
        let mut oracle_pre = MemoryStorage::new();
        let key = scalar_key(authority::MODULE, field);
        put_address(&mut oracle_pre, &key, addr).unwrap();
        put_address(&mut view_pre, &key, addr).unwrap();

        assert_eq!(
            authority::initialize(&mut oracle_pre, OWNER_2, CURATOR_2),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv_pre,
                FN_INITIALIZE_IDX,
                &encode_two_addrs(OWNER_2, CURATOR_2)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_storage_parity(&view_pre, &oracle_pre);
    }

    // Corrupt `initialized`, `owner`, or `curator` blocks `initialize` cleanly without writes.
    for (field, bad_bytes) in [
        ("initialized", &[0x02u8][..]),
        ("initialized", &[][..]),
        ("initialized", &[0x00, 0x01][..]),
        ("owner", &[0xFF; 3][..]),
        ("curator", &[0xAA; 21][..]),
    ] {
        let kv_bad = Rc::new(RefCell::new(KvState::default()));
        let mut view_bad = NamespacedKvView::new(kv_bad.clone(), slice.program_id);
        let mut oracle_bad = MemoryStorage::new();
        let key = scalar_key(authority::MODULE, field);
        oracle_bad.put(&key, bad_bytes);
        view_bad.put(&key, bad_bytes);

        assert_eq!(
            authority::initialize(&mut oracle_bad, OWNER, CURATOR),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv_bad,
                FN_INITIALIZE_IDX,
                &encode_two_addrs(OWNER, CURATOR)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_storage_parity(&view_bad, &oracle_bad);
    }

    // When `initialized == true` and `owner` is corrupt, `initialize` short-circuits on
    // `initialized` and rejects without touching storage.
    {
        let kv_sc = Rc::new(RefCell::new(KvState::default()));
        let mut view_sc = NamespacedKvView::new(kv_sc.clone(), slice.program_id);
        let mut oracle_sc = MemoryStorage::new();
        authority::initialize(&mut oracle_sc, OWNER, CURATOR).unwrap();
        tx_mutate(
            &slice,
            &kv_sc,
            FN_INITIALIZE_IDX,
            &encode_two_addrs(OWNER, CURATOR),
        )
        .unwrap();
        let own_key = scalar_key(authority::MODULE, "owner");
        oracle_sc.put(&own_key, &[0xFF; 3]);
        view_sc.put(&own_key, &[0xFF; 3]);
        assert_eq!(
            authority::initialize(&mut oracle_sc, OWNER_2, CURATOR_2),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv_sc,
                FN_INITIALIZE_IDX,
                &encode_two_addrs(OWNER_2, CURATOR_2)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_storage_parity(&view_sc, &oracle_sc);
    }
}

#[test]
fn role_setters_permissions_zero_targets_revocation_and_isolation() {
    let slice = build_lowered_authority_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    authority::initialize(&mut oracle, OWNER, CURATOR).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_INITIALIZE_IDX,
        &encode_two_addrs(OWNER, CURATOR),
    )
    .unwrap();
    authority::set_is_sentinel(&mut oracle, OWNER, SENTINEL, true).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_SENTINEL_IDX,
        &encode_role_toggle(OWNER, SENTINEL, true),
    )
    .unwrap();
    authority::set_is_allocator(&mut oracle, CURATOR, ALLOCATOR, true).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_ALLOCATOR_IDX,
        &encode_role_toggle(CURATOR, ALLOCATOR, true),
    )
    .unwrap();
    assert_storage_parity(&view, &oracle);

    // Owner-only setters reject every non-owner role (curator, sentinel, allocator, stranger, zero).
    for bad in [CURATOR, SENTINEL, ALLOCATOR, STRANGER, ZERO_ADDRESS] {
        assert_eq!(
            authority::set_owner(&mut oracle, bad, OWNER_2),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_OWNER_IDX,
                &encode_two_addrs(bad, OWNER_2)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::set_curator(&mut oracle, bad, CURATOR_2),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_CURATOR_IDX,
                &encode_two_addrs(bad, CURATOR_2)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::set_is_sentinel(&mut oracle, bad, SENTINEL_2, true),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_IS_SENTINEL_IDX,
                &encode_role_toggle(bad, SENTINEL_2, true)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
    }

    // Curator-only setter rejects owner (when owner != curator), sentinel, allocator, stranger, zero.
    for bad in [OWNER, SENTINEL, ALLOCATOR, STRANGER, ZERO_ADDRESS] {
        assert_eq!(
            authority::set_is_allocator(&mut oracle, bad, ALLOCATOR_2, true),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_IS_ALLOCATOR_IDX,
                &encode_role_toggle(bad, ALLOCATOR_2, true)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
    }
    assert_storage_parity(&view, &oracle);

    // Zero-address targets are stored in sentinel/allocator maps (VaultV2.sol parity),
    // yet ZERO_ADDRESS caller remains rejected by role checks.
    authority::set_is_sentinel(&mut oracle, OWNER, ZERO_ADDRESS, true).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_SENTINEL_IDX,
        &encode_role_toggle(OWNER, ZERO_ADDRESS, true),
    )
    .unwrap();
    assert!(tx_view_bool(&slice, &kv, FN_IS_SENTINEL_IDX, ZERO_ADDRESS).0);
    assert_eq!(
        authority::require_sentinel_curator_or_owner(&oracle, ZERO_ADDRESS),
        Err(VaultError::Unauthorized)
    );
    assert_eq!(
        tx_view_require(
            &slice,
            &kv,
            FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX,
            ZERO_ADDRESS
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );

    authority::set_is_allocator(&mut oracle, CURATOR, ZERO_ADDRESS, true).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_ALLOCATOR_IDX,
        &encode_role_toggle(CURATOR, ZERO_ADDRESS, true),
    )
    .unwrap();
    assert!(tx_view_bool(&slice, &kv, FN_IS_ALLOCATOR_IDX, ZERO_ADDRESS).0);
    assert_eq!(
        authority::require_allocator_or_curator_or_owner(&oracle, ZERO_ADDRESS),
        Err(VaultError::Unauthorized)
    );
    assert_eq!(
        tx_view_require(
            &slice,
            &kv,
            FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX,
            ZERO_ADDRESS
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    assert_storage_parity(&view, &oracle);

    // Revoke zero-address sentinel/allocator and verify cross-role / cross-account isolation.
    authority::set_is_sentinel(&mut oracle, OWNER, ZERO_ADDRESS, false).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_SENTINEL_IDX,
        &encode_role_toggle(OWNER, ZERO_ADDRESS, false),
    )
    .unwrap();
    authority::set_is_allocator(&mut oracle, CURATOR, ZERO_ADDRESS, false).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_ALLOCATOR_IDX,
        &encode_role_toggle(CURATOR, ZERO_ADDRESS, false),
    )
    .unwrap();

    // Dual-role account: SENTINEL also gets allocator, then loses sentinel while keeping allocator.
    authority::set_is_allocator(&mut oracle, CURATOR, SENTINEL, true).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_ALLOCATOR_IDX,
        &encode_role_toggle(CURATOR, SENTINEL, true),
    )
    .unwrap();
    authority::set_is_sentinel(&mut oracle, OWNER, SENTINEL, false).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_SENTINEL_IDX,
        &encode_role_toggle(OWNER, SENTINEL, false),
    )
    .unwrap();
    assert!(!tx_view_bool(&slice, &kv, FN_IS_SENTINEL_IDX, SENTINEL).0);
    assert!(tx_view_bool(&slice, &kv, FN_IS_ALLOCATOR_IDX, SENTINEL).0);
    assert!(tx_view_bool(&slice, &kv, FN_IS_ALLOCATOR_IDX, ALLOCATOR).0);
    assert_storage_parity(&view, &oracle);

    // Curator rotation, clearing to ZERO_ADDRESS, and owner == curator shared authority.
    authority::set_curator(&mut oracle, OWNER, CURATOR_2).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_CURATOR_IDX,
        &encode_two_addrs(OWNER, CURATOR_2),
    )
    .unwrap();
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_SET_IS_ALLOCATOR_IDX,
            &encode_role_toggle(CURATOR, ALLOCATOR_2, true)
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    authority::set_is_allocator(&mut oracle, CURATOR_2, ALLOCATOR_2, true).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_ALLOCATOR_IDX,
        &encode_role_toggle(CURATOR_2, ALLOCATOR_2, true),
    )
    .unwrap();
    authority::set_curator(&mut oracle, OWNER, ZERO_ADDRESS).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_CURATOR_IDX,
        &encode_two_addrs(OWNER, ZERO_ADDRESS),
    )
    .unwrap();
    for bad in [ZERO_ADDRESS, CURATOR_2, OWNER] {
        assert_eq!(
            authority::set_is_allocator(&mut oracle, bad, ALLOCATOR_2, false),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_IS_ALLOCATOR_IDX,
                &encode_role_toggle(bad, ALLOCATOR_2, false)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
    }
    // Appoint owner as curator -> shared address can call both owner & curator setters.
    authority::set_curator(&mut oracle, OWNER, OWNER).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_CURATOR_IDX,
        &encode_two_addrs(OWNER, OWNER),
    )
    .unwrap();
    authority::set_is_allocator(&mut oracle, OWNER, ALLOCATOR_2, false).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_ALLOCATOR_IDX,
        &encode_role_toggle(OWNER, ALLOCATOR_2, false),
    )
    .unwrap();
    assert!(!tx_view_bool(&slice, &kv, FN_IS_ALLOCATOR_IDX, ALLOCATOR_2).0);
    assert_storage_parity(&view, &oracle);

    // Owner no-op self-transfer, rotation, and renunciation to ZERO_ADDRESS.
    authority::set_owner(&mut oracle, OWNER, OWNER).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_OWNER_IDX,
        &encode_two_addrs(OWNER, OWNER),
    )
    .unwrap();
    authority::set_owner(&mut oracle, OWNER, OWNER_2).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_OWNER_IDX,
        &encode_two_addrs(OWNER, OWNER_2),
    )
    .unwrap();
    assert_eq!(
        authority::set_owner(&mut oracle, OWNER, OWNER),
        Err(VaultError::Unauthorized)
    );
    assert_eq!(
        tx_mutate(
            &slice,
            &kv,
            FN_SET_OWNER_IDX,
            &encode_two_addrs(OWNER, OWNER)
        )
        .unwrap_err()
        .0,
        ErrorCode::UserAbort
    );
    authority::set_owner(&mut oracle, OWNER_2, ZERO_ADDRESS).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_OWNER_IDX,
        &encode_two_addrs(OWNER_2, ZERO_ADDRESS),
    )
    .unwrap();
    for bad in [ZERO_ADDRESS, OWNER_2, OWNER] {
        assert_eq!(
            authority::set_owner(&mut oracle, bad, STRANGER),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_OWNER_IDX,
                &encode_two_addrs(bad, STRANGER)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
    }
    assert_storage_parity(&view, &oracle);
    assert!(kv.borrow().logs.is_empty());
}

#[test]
fn role_check_helpers_permission_matrix_and_corrupted_storage_parity() {
    let slice = build_lowered_authority_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut oracle = MemoryStorage::new();

    authority::initialize(&mut oracle, OWNER, CURATOR).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_INITIALIZE_IDX,
        &encode_two_addrs(OWNER, CURATOR),
    )
    .unwrap();
    authority::set_is_sentinel(&mut oracle, OWNER, SENTINEL, true).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_SENTINEL_IDX,
        &encode_role_toggle(OWNER, SENTINEL, true),
    )
    .unwrap();
    authority::set_is_allocator(&mut oracle, CURATOR, ALLOCATOR, true).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_ALLOCATOR_IDX,
        &encode_role_toggle(CURATOR, ALLOCATOR, true),
    )
    .unwrap();

    let all_roles = [OWNER, CURATOR, SENTINEL, ALLOCATOR, STRANGER, ZERO_ADDRESS];
    let check_matrix = |oracle: &MemoryStorage, kv: &Rc<RefCell<KvState>>| {
        for &caller in &all_roles {
            assert_eq!(
                tx_view_require(&slice, kv, FN_REQUIRE_OWNER_IDX, caller).is_ok(),
                authority::require_owner(oracle, caller).is_ok()
            );
            assert_eq!(
                tx_view_require(&slice, kv, FN_REQUIRE_CURATOR_OR_OWNER_IDX, caller).is_ok(),
                authority::require_curator_or_owner(oracle, caller).is_ok()
            );
            assert_eq!(
                tx_view_require(
                    &slice,
                    kv,
                    FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX,
                    caller
                )
                .is_ok(),
                authority::require_allocator_or_curator_or_owner(oracle, caller).is_ok()
            );
            assert_eq!(
                tx_view_require(&slice, kv, FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX, caller)
                    .is_ok(),
                authority::require_sentinel_curator_or_owner(oracle, caller).is_ok()
            );
        }
    };

    // Full matrix before revocation.
    check_matrix(&oracle, &kv);
    assert!(tx_view_require(&slice, &kv, FN_REQUIRE_OWNER_IDX, OWNER).is_ok());
    assert!(tx_view_require(&slice, &kv, FN_REQUIRE_CURATOR_OR_OWNER_IDX, CURATOR).is_ok());
    assert!(tx_view_require(
        &slice,
        &kv,
        FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX,
        ALLOCATOR
    )
    .is_ok());
    assert!(tx_view_require(
        &slice,
        &kv,
        FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX,
        SENTINEL
    )
    .is_ok());

    // Revoking sentinel and allocator immediately revokes their helper authorization.
    authority::set_is_sentinel(&mut oracle, OWNER, SENTINEL, false).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_SENTINEL_IDX,
        &encode_role_toggle(OWNER, SENTINEL, false),
    )
    .unwrap();
    authority::set_is_allocator(&mut oracle, CURATOR, ALLOCATOR, false).unwrap();
    tx_mutate(
        &slice,
        &kv,
        FN_SET_IS_ALLOCATOR_IDX,
        &encode_role_toggle(CURATOR, ALLOCATOR, false),
    )
    .unwrap();
    check_matrix(&oracle, &kv);
    assert_storage_parity(&view, &oracle);

    // Corrupt `owner` bytes (short & oversize): getter returns ZERO_ADDRESS; all checked paths fail.
    let own_key = scalar_key(authority::MODULE, "owner");
    for bad in [&[][..], &[0xFF; 3][..], &[0xFF; 19][..], &[0xFF; 21][..]] {
        oracle.put(&own_key, bad);
        view.put(&own_key, bad);
        assert_eq!(
            tx_view_addr(&slice, &kv, FN_OWNER_IDX).0,
            authority::owner(&oracle)
        );
        assert_eq!(tx_view_addr(&slice, &kv, FN_OWNER_IDX).0, ZERO_ADDRESS);
        assert_eq!(
            authority::require_owner(&oracle, OWNER),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_view_require(&slice, &kv, FN_REQUIRE_OWNER_IDX, OWNER)
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
        // Even for valid CURATOR, `require_curator_or_owner` reads `owner` and fails closed.
        assert_eq!(
            authority::require_curator_or_owner(&oracle, CURATOR),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_view_require(&slice, &kv, FN_REQUIRE_CURATOR_OR_OWNER_IDX, CURATOR)
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::set_owner(&mut oracle, OWNER, OWNER_2),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv,
                FN_SET_OWNER_IDX,
                &encode_two_addrs(OWNER, OWNER_2)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
    }

    // Corrupt `curator` bytes: getter returns ZERO_ADDRESS; curator-checked paths fail closed.
    {
        let kv2 = Rc::new(RefCell::new(KvState::default()));
        let mut view2 = NamespacedKvView::new(kv2.clone(), slice.program_id);
        let mut oracle2 = MemoryStorage::new();
        authority::initialize(&mut oracle2, OWNER, CURATOR).unwrap();
        tx_mutate(
            &slice,
            &kv2,
            FN_INITIALIZE_IDX,
            &encode_two_addrs(OWNER, CURATOR),
        )
        .unwrap();
        let cur_key = scalar_key(authority::MODULE, "curator");
        oracle2.put(&cur_key, &[0xAA; 4]);
        view2.put(&cur_key, &[0xAA; 4]);

        assert_eq!(
            tx_view_addr(&slice, &kv2, FN_CURATOR_IDX).0,
            authority::curator(&oracle2)
        );
        assert_eq!(
            authority::set_is_allocator(&mut oracle2, CURATOR, ALLOCATOR, true),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_mutate(
                &slice,
                &kv2,
                FN_SET_IS_ALLOCATOR_IDX,
                &encode_role_toggle(CURATOR, ALLOCATOR, true)
            )
            .unwrap_err()
            .0,
            ErrorCode::UserAbort
        );
        assert_eq!(
            authority::require_curator_or_owner(&oracle2, OWNER),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            tx_view_require(&slice, &kv2, FN_REQUIRE_CURATOR_OR_OWNER_IDX, OWNER)
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
        assert_storage_parity(&view2, &oracle2);
    }

    // Corrupt `is_sentinel` and `is_allocator` bytes: getters return `false`; checked helpers fail.
    for (field, getter_fn, req_fn, target) in [
        (
            "is_sentinel",
            FN_IS_SENTINEL_IDX,
            FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX,
            SENTINEL,
        ),
        (
            "is_allocator",
            FN_IS_ALLOCATOR_IDX,
            FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX,
            ALLOCATOR,
        ),
    ] {
        let kv3 = Rc::new(RefCell::new(KvState::default()));
        let mut view3 = NamespacedKvView::new(kv3.clone(), slice.program_id);
        let mut oracle3 = MemoryStorage::new();
        authority::initialize(&mut oracle3, OWNER, CURATOR).unwrap();
        tx_mutate(
            &slice,
            &kv3,
            FN_INITIALIZE_IDX,
            &encode_two_addrs(OWNER, CURATOR),
        )
        .unwrap();
        let key = map_key(authority::MODULE, field, &target);

        for bad in [&[][..], &[0x02][..], &[0x09][..], &[0x00, 0x01][..]] {
            oracle3.put(&key, bad);
            view3.put(&key, bad);
            assert!(!tx_view_bool(&slice, &kv3, getter_fn, target).0);
            if field == "is_sentinel" {
                assert!(!authority::is_sentinel(&oracle3, target));
                assert_eq!(
                    authority::require_sentinel_curator_or_owner(&oracle3, target),
                    Err(VaultError::StorageFailure)
                );
            } else {
                assert!(!authority::is_allocator(&oracle3, target));
                assert_eq!(
                    authority::require_allocator_or_curator_or_owner(&oracle3, target),
                    Err(VaultError::StorageFailure)
                );
            }
            assert_eq!(
                tx_view_require(&slice, &kv3, req_fn, target).unwrap_err().0,
                ErrorCode::UserAbort
            );
        }
        assert_storage_parity(&view3, &oracle3);
    }

    // Hostile malformed ABI inputs, host storage-write failure rollback, and OutOfGas rollback.
    {
        let kv4 = Rc::new(RefCell::new(KvState::default()));
        let view4 = NamespacedKvView::new(kv4.clone(), slice.program_id);
        let mut oracle4 = MemoryStorage::new();
        authority::initialize(&mut oracle4, OWNER, CURATOR).unwrap();
        tx_mutate(
            &slice,
            &kv4,
            FN_INITIALIZE_IDX,
            &encode_two_addrs(OWNER, CURATOR),
        )
        .unwrap();

        // Wrong input lengths and non-boolean toggle byte (0x02).
        assert_eq!(
            tx_mutate(&slice, &kv4, FN_SET_OWNER_IDX, &[0u8; 39])
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );
        let mut bad_toggle = encode_role_toggle(OWNER, SENTINEL, true);
        bad_toggle[40] = 2;
        assert_eq!(
            tx_mutate(&slice, &kv4, FN_SET_IS_SENTINEL_IDX, &bad_toggle)
                .unwrap_err()
                .0,
            ErrorCode::UserAbort
        );

        // Out-of-gas aborts cleanly without mutating storage.
        let mut oog_host =
            NearHost::new(TestNearBackend::new(kv4.clone()), slice.program_id, false);
        let oog = exec_mutating_on_host(
            &slice.bytecode,
            &mut oog_host,
            FN_SET_OWNER_IDX,
            &encode_two_addrs(OWNER, OWNER_2),
            1_000,
        )
        .unwrap_err();
        assert_eq!(oog.0, ErrorCode::OutOfGas);

        // Host storage-write fault rolls back transaction atomically.
        kv4.borrow_mut().fail_storage_writes = true;
        let err = tx_mutate(
            &slice,
            &kv4,
            FN_SET_OWNER_IDX,
            &encode_two_addrs(OWNER, OWNER_2),
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorCode::StorageFault);
        kv4.borrow_mut().fail_storage_writes = false;

        assert_storage_parity(&view4, &oracle4);
    }
}

#[test]
fn cold_vs_warm_gas_measurements_and_exact_deltas() {
    let slice = build_lowered_authority_slice();

    // Cold `initialize` on fresh empty storage.
    let init_cold_gas = {
        let kv = Rc::new(RefCell::new(KvState::default()));
        tx_mutate(
            &slice,
            &kv,
            FN_INITIALIZE_IDX,
            &encode_two_addrs(OWNER, CURATOR),
        )
        .expect("cold initialize")
    };

    let seed = |view: &mut NamespacedKvView| {
        authority::initialize(view, OWNER, CURATOR).unwrap();
        authority::set_is_sentinel(view, OWNER, SENTINEL, true).unwrap();
        authority::set_is_allocator(view, CURATOR, ALLOCATOR, true).unwrap();
    };

    // Measure cold (fresh NearHost) vs warm (pre-warmed via view getters on same NearHost).
    let measure_mut =
        |entry_fn: u32, payload: &[u8], warm_views: &[(u32, Vec<u8>)]| -> (Gas, Gas) {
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
            .expect("cold mutating");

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
                    .expect("warm view");
            }
            let (_, warm_gas) = exec_mutating_on_host(
                &slice.bytecode,
                &mut warm_host,
                entry_fn,
                payload,
                VM_GAS_BUDGET,
            )
            .expect("warm mutating");
            assert_eq!(
                cold_view.snapshot_morpho_entries(),
                warm_view.snapshot_morpho_entries()
            );
            (cold_gas, warm_gas)
        };

    let measure_view =
        |entry_fn: u32, payload: &[u8], warm_views: &[(u32, Vec<u8>)]| -> (Gas, Gas) {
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
            (cold_gas, warm_gas)
        };

    let (owner_cold, owner_warm) = measure_view(FN_OWNER_IDX, &[], &[(FN_OWNER_IDX, Vec::new())]);
    let (curator_cold, curator_warm) =
        measure_view(FN_CURATOR_IDX, &[], &[(FN_CURATOR_IDX, Vec::new())]);
    let (is_sent_cold, is_sent_warm) = measure_view(
        FN_IS_SENTINEL_IDX,
        &SENTINEL,
        &[(FN_IS_SENTINEL_IDX, SENTINEL.to_vec())],
    );
    let (is_alloc_cold, is_alloc_warm) = measure_view(
        FN_IS_ALLOCATOR_IDX,
        &ALLOCATOR,
        &[(FN_IS_ALLOCATOR_IDX, ALLOCATOR.to_vec())],
    );

    let (set_owner_cold, set_owner_warm) = measure_mut(
        FN_SET_OWNER_IDX,
        &encode_two_addrs(OWNER, OWNER_2),
        &[(FN_OWNER_IDX, Vec::new())],
    );
    let (set_curator_cold, set_curator_warm) = measure_mut(
        FN_SET_CURATOR_IDX,
        &encode_two_addrs(OWNER, CURATOR_2),
        &[(FN_OWNER_IDX, Vec::new())],
    );
    let (set_sent_cold, set_sent_warm) = measure_mut(
        FN_SET_IS_SENTINEL_IDX,
        &encode_role_toggle(OWNER, SENTINEL_2, true),
        &[(FN_OWNER_IDX, Vec::new())],
    );
    let (set_alloc_cold, set_alloc_warm) = measure_mut(
        FN_SET_IS_ALLOCATOR_IDX,
        &encode_role_toggle(CURATOR, ALLOCATOR_2, true),
        &[(FN_CURATOR_IDX, Vec::new())],
    );

    let (req_owner_cold, req_owner_warm) =
        measure_view(FN_REQUIRE_OWNER_IDX, &OWNER, &[(FN_OWNER_IDX, Vec::new())]);
    let (req_cur_own_cold, req_cur_own_warm) = measure_view(
        FN_REQUIRE_CURATOR_OR_OWNER_IDX,
        &CURATOR,
        &[(FN_CURATOR_IDX, Vec::new()), (FN_OWNER_IDX, Vec::new())],
    );
    let (req_alloc_cold, req_alloc_warm) = measure_view(
        FN_REQUIRE_ALLOCATOR_OR_CURATOR_OR_OWNER_IDX,
        &ALLOCATOR,
        &[
            (FN_IS_ALLOCATOR_IDX, ALLOCATOR.to_vec()),
            (FN_CURATOR_IDX, Vec::new()),
            (FN_OWNER_IDX, Vec::new()),
        ],
    );
    let (req_sent_cold, req_sent_warm) = measure_view(
        FN_REQUIRE_SENTINEL_CURATOR_OR_OWNER_IDX,
        &SENTINEL,
        &[
            (FN_IS_SENTINEL_IDX, SENTINEL.to_vec()),
            (FN_CURATOR_IDX, Vec::new()),
            (FN_OWNER_IDX, Vec::new()),
        ],
    );

    eprintln!(
        "authority gas-v1 measurements:\n  \
         initialize(fresh):                        cold={init_cold_gas}\n  \
         owner:                                    cold={owner_cold} warm={owner_warm} delta={}\n  \
         curator:                                  cold={curator_cold} warm={curator_warm} delta={}\n  \
         is_sentinel:                              cold={is_sent_cold} warm={is_sent_warm} delta={}\n  \
         is_allocator:                             cold={is_alloc_cold} warm={is_alloc_warm} delta={}\n  \
         set_owner:                                cold={set_owner_cold} warm={set_owner_warm} delta={}\n  \
         set_curator:                              cold={set_curator_cold} warm={set_curator_warm} delta={}\n  \
         set_is_sentinel:                          cold={set_sent_cold} warm={set_sent_warm} delta={}\n  \
         set_is_allocator:                         cold={set_alloc_cold} warm={set_alloc_warm} delta={}\n  \
         require_owner:                            cold={req_owner_cold} warm={req_owner_warm} delta={}\n  \
         require_curator_or_owner:                 cold={req_cur_own_cold} warm={req_cur_own_warm} delta={}\n  \
         require_allocator_or_curator_or_owner:    cold={req_alloc_cold} warm={req_alloc_warm} delta={}\n  \
         require_sentinel_curator_or_owner:        cold={req_sent_cold} warm={req_sent_warm} delta={}",
        owner_cold - owner_warm,
        curator_cold - curator_warm,
        is_sent_cold - is_sent_warm,
        is_alloc_cold - is_alloc_warm,
        set_owner_cold - set_owner_warm,
        set_curator_cold - set_curator_warm,
        set_sent_cold - set_sent_warm,
        set_alloc_cold - set_alloc_warm,
        req_owner_cold - req_owner_warm,
        req_cur_own_cold - req_cur_own_warm,
        req_alloc_cold - req_alloc_warm,
        req_sent_cold - req_sent_warm,
    );

    // Pin exact deterministic cold and warm gas totals.
    assert_eq!(init_cold_gas, PINNED_INIT_FRESH_COLD_GAS);
    assert_eq!(owner_cold, PINNED_OWNER_COLD_GAS);
    assert_eq!(owner_warm, PINNED_OWNER_WARM_GAS);
    assert_eq!(curator_cold, PINNED_CURATOR_COLD_GAS);
    assert_eq!(curator_warm, PINNED_CURATOR_WARM_GAS);
    assert_eq!(is_sent_cold, PINNED_IS_SENTINEL_COLD_GAS);
    assert_eq!(is_sent_warm, PINNED_IS_SENTINEL_WARM_GAS);
    assert_eq!(is_alloc_cold, PINNED_IS_ALLOCATOR_COLD_GAS);
    assert_eq!(is_alloc_warm, PINNED_IS_ALLOCATOR_WARM_GAS);
    assert_eq!(set_owner_cold, PINNED_SET_OWNER_COLD_GAS);
    assert_eq!(set_owner_warm, PINNED_SET_OWNER_WARM_GAS);
    assert_eq!(set_curator_cold, PINNED_SET_CURATOR_COLD_GAS);
    assert_eq!(set_curator_warm, PINNED_SET_CURATOR_WARM_GAS);
    assert_eq!(set_sent_cold, PINNED_SET_SENTINEL_COLD_GAS);
    assert_eq!(set_sent_warm, PINNED_SET_SENTINEL_WARM_GAS);
    assert_eq!(set_alloc_cold, PINNED_SET_ALLOCATOR_COLD_GAS);
    assert_eq!(set_alloc_warm, PINNED_SET_ALLOCATOR_WARM_GAS);
    assert_eq!(req_owner_cold, PINNED_REQ_OWNER_COLD_GAS);
    assert_eq!(req_owner_warm, PINNED_REQ_OWNER_WARM_GAS);
    assert_eq!(req_cur_own_cold, PINNED_REQ_CUR_OWN_COLD_GAS);
    assert_eq!(req_cur_own_warm, PINNED_REQ_CUR_OWN_WARM_GAS);
    assert_eq!(req_alloc_cold, PINNED_REQ_ALLOC_COLD_GAS);
    assert_eq!(req_alloc_warm, PINNED_REQ_ALLOC_WARM_GAS);
    assert_eq!(req_sent_cold, PINNED_REQ_SENT_COLD_GAS);
    assert_eq!(req_sent_warm, PINNED_REQ_SENT_WARM_GAS);

    // Every cold-vs-warm delta must match the compiled `gas-v1` `STORAGE_READ` schedule exactly.
    assert_eq!(
        owner_cold - owner_warm,
        expected_storage_read_delta(&[slice.owner_key_len])
    );
    assert_eq!(
        curator_cold - curator_warm,
        expected_storage_read_delta(&[slice.curator_key_len])
    );
    assert_eq!(
        is_sent_cold - is_sent_warm,
        expected_storage_read_delta(&[slice.sentinel_key_len])
    );
    assert_eq!(
        is_alloc_cold - is_alloc_warm,
        expected_storage_read_delta(&[slice.allocator_key_len])
    );
    assert_eq!(
        set_owner_cold - set_owner_warm,
        expected_storage_read_delta(&[slice.owner_key_len])
    );
    assert_eq!(
        set_curator_cold - set_curator_warm,
        expected_storage_read_delta(&[slice.owner_key_len])
    );
    assert_eq!(
        set_sent_cold - set_sent_warm,
        expected_storage_read_delta(&[slice.owner_key_len])
    );
    assert_eq!(
        set_alloc_cold - set_alloc_warm,
        expected_storage_read_delta(&[slice.curator_key_len])
    );
    assert_eq!(
        req_owner_cold - req_owner_warm,
        expected_storage_read_delta(&[slice.owner_key_len])
    );
    assert_eq!(
        req_cur_own_cold - req_cur_own_warm,
        expected_storage_read_delta(&[slice.curator_key_len, slice.owner_key_len])
    );
    assert_eq!(
        req_alloc_cold - req_alloc_warm,
        expected_storage_read_delta(&[
            slice.allocator_key_len,
            slice.curator_key_len,
            slice.owner_key_len
        ])
    );
    assert_eq!(
        req_sent_cold - req_sent_warm,
        expected_storage_read_delta(&[
            slice.sentinel_key_len,
            slice.curator_key_len,
            slice.owner_key_len
        ])
    );

    // Structural ordering checks: multi-read role helpers cost strictly more than single-read.
    assert!(init_cold_gas > set_owner_cold);
    assert!(req_alloc_cold > req_cur_own_cold);
    assert!(req_sent_cold > req_cur_own_cold);
    assert!(req_cur_own_cold > req_owner_cold);
}
