//! End-to-end lowered MIR -> validated `.rvm` differential fixture for the
//! Morpho Vault V2 ERC-20 share-token kernel (`rattle_morpho_v2::share_token`,
//! `crates/rattle-morpho-v2/src/share_token.rs` lines 108-402).
//!
//! # Scope and trust-boundary note
//!
//! Constructs a `rattle_mir_lower::mir::MirProgram` covering every public
//! entrypoint of `rattle_morpho_v2::share_token`:
//!
//! - Views (`EXPORT_FLAG_VIEW_V1`):
//!   - `name`, `symbol`, `decimals`, `total_supply`, `balance_of`,
//!     `allowance`, `nonce`
//! - Mutators:
//!   - `initialize`, `set_name`, `set_symbol`, `approve`, `set_allowance`,
//!     `transfer`, `transfer_from`, `create_shares`, `delete_shares`,
//!     `next_nonce`, `consume_nonce`
//!
//! The program lowers through `rattle_mir_lower::lower` into an `.rvm`
//! container using direct `rattle_storage_read` / `rattle_storage_write`
//! syscalls and exact full-width 256-bit big-endian arithmetic (never
//! narrowed to `u64`), validates via both `vm_interp::validate_bytecode` and
//! `vm_interp::validate_bytecode_manifest_free`, and executes through
//! `vm_interp::Interpreter` + `rattle_near::near_host::NearHost` + `GasMeter`.
//! Native `rattle_morpho_v2::share_token` serves solely as an independent
//! behavioral and byte-for-byte storage oracle.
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
use rattle_morpho_v2::share_token;
use rattle_morpho_v2::share_token as native_shares;
use rattle_morpho_v2::storage_codec::{
    map_key, pair_map_key, scalar_key, MemoryStorage, VaultStorage,
};
use rattle_morpho_v2::types::{Address, Bytes32, VaultError, VaultResult, MAX_ACTION_BYTES};
use rattle_morpho_v2::u256::U256;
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
use vm_spec::limits::ResourceLimits;
use vm_spec::ErrorCode;
use vm_types::{AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_VERSION_V1};

const VM_GAS_BUDGET: Gas = 4_000_000;
const MAX_META_LEN: u64 = MAX_ACTION_BYTES as u64;

const ZERO_ADDR: Address = [0u8; 20];
const ALICE: Address = [0x11; 20];
const BOB: Address = [0x22; 20];
const CAROL: Address = [0x33; 20];
const SPENDER: Address = [0x44; 20];

// Wire status tags returned by lowered entrypoints.
const STATUS_OK: u8 = 0;
const ERR_INVALID_INPUT: u8 = 1;
const ERR_ZERO_ADDRESS: u8 = 2;
const ERR_INSUFFICIENT_BALANCE: u8 = 3;
const ERR_INSUFFICIENT_ALLOWANCE: u8 = 4;
const ERR_ARITHMETIC_OVERFLOW: u8 = 5;
const ERR_STORAGE_FAILURE: u8 = 6;

// Alphabetically assigned root indices (`c_*` roots precede `h_*` helpers).
const FN_ALLOWANCE: u32 = 0;
const FN_APPROVE: u32 = 1;
const FN_BALANCE_OF: u32 = 2;
const FN_CONSUME_NONCE: u32 = 3;
const FN_CREATE_SHARES: u32 = 4;
const FN_DECIMALS: u32 = 5;
const FN_DELETE_SHARES: u32 = 6;
const FN_INITIALIZE: u32 = 7;
const FN_NAME: u32 = 8;
const FN_NEXT_NONCE: u32 = 9;
const FN_NONCE: u32 = 10;
const FN_SET_ALLOWANCE: u32 = 11;
const FN_SET_NAME: u32 = 12;
const FN_SET_SYMBOL: u32 = 13;
const FN_SYMBOL: u32 = 14;
const FN_TOTAL_SUPPLY: u32 = 15;
const FN_TRANSFER: u32 = 16;
const FN_TRANSFER_FROM: u32 = 17;

// Export selectors.
const SEL_NAME: u32 = 0x7001;
const SEL_SYMBOL: u32 = 0x7002;
const SEL_DECIMALS: u32 = 0x7003;
const SEL_TOTAL_SUPPLY: u32 = 0x7004;
const SEL_BALANCE_OF: u32 = 0x7005;
const SEL_ALLOWANCE: u32 = 0x7006;
const SEL_NONCE: u32 = 0x7007;
const SEL_INITIALIZE: u32 = 0x7008;
const SEL_SET_NAME: u32 = 0x7009;
const SEL_SET_SYMBOL: u32 = 0x700A;
const SEL_APPROVE: u32 = 0x700B;
const SEL_SET_ALLOWANCE: u32 = 0x700C;
const SEL_TRANSFER: u32 = 0x700D;
const SEL_TRANSFER_FROM: u32 = 0x700E;
const SEL_CREATE_SHARES: u32 = 0x700F;
const SEL_DELETE_SHARES: u32 = 0x7010;
const SEL_NEXT_NONCE: u32 = 0x7011;
const SEL_CONSUME_NONCE: u32 = 0x7012;

// MIR root function IDs (1..=18).
const ID_NAME: u64 = 1;
const ID_SYMBOL: u64 = 2;
const ID_DECIMALS: u64 = 3;
const ID_TOTAL_SUPPLY: u64 = 4;
const ID_BALANCE_OF: u64 = 5;
const ID_ALLOWANCE: u64 = 6;
const ID_NONCE: u64 = 7;
const ID_INITIALIZE: u64 = 8;
const ID_SET_NAME: u64 = 9;
const ID_SET_SYMBOL: u64 = 10;
const ID_APPROVE: u64 = 11;
const ID_SET_ALLOWANCE: u64 = 12;
const ID_TRANSFER: u64 = 13;
const ID_TRANSFER_FROM: u64 = 14;
const ID_CREATE_SHARES: u64 = 15;
const ID_DELETE_SHARES: u64 = 16;
const ID_NEXT_NONCE: u64 = 17;
const ID_CONSUME_NONCE: u64 = 18;

// MIR helper function IDs.
const H_ZERO: u64 = 30;
const H_COPY: u64 = 31;
const H_IS_ZERO: u64 = 32;
const H_BYTES_EQ: u64 = 33;
const H_READ_LE_U32: u64 = 34;
const H_BUILD_MAP_KEY: u64 = 35;
const H_BUILD_PAIR_KEY: u64 = 36;
const H_U256_IS_MAX: u64 = 37;
const H_U256_ADD: u64 = 38;
const H_U256_SUB: u64 = 39;
const H_U256_INC: u64 = 40;
const H_READ_U256_OR_ZERO: u64 = 41;
const H_READ_U256_CHECKED: u64 = 42;
const H_WRITE: u64 = 43;
const H_SET_ALLOWANCE: u64 = 44;
const H_NEXT_NONCE: u64 = 45;

// MIR type and static declaration IDs.
const TY_BUF_32: u64 = 100;
const TY_BUF_64: u64 = 101;
const TY_BUF_96: u64 = 102;
const TY_KEY_BASE: u64 = 110;
const ST_KEY_BASE: u64 = 210;

const ST_K_NAME: u64 = ST_KEY_BASE;
const ST_K_SYMBOL: u64 = ST_KEY_BASE + 1;
const ST_K_DECIMALS: u64 = ST_KEY_BASE + 2;
const ST_K_TOTAL_SUPPLY: u64 = ST_KEY_BASE + 3;
const ST_PFX_BALANCE: u64 = ST_KEY_BASE + 4;
const ST_PFX_ALLOWANCE: u64 = ST_KEY_BASE + 5;
const ST_PFX_NONCES: u64 = ST_KEY_BASE + 6;

const U8: Ty = Ty::Int(IntTy::U8);
const U32: Ty = Ty::Int(IntTy::U32);
const U64: Ty = Ty::Int(IntTy::U64);

// ============================================================================
// Deterministic NEAR test backend and namespaced KV view
// ============================================================================

#[derive(Default, Clone, Debug, PartialEq, Eq)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    logs: Vec<Vec<u8>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
    storage_write_calls: u32,
    fail_storage_writes: bool,
}

struct TestNearBackend {
    kv: Rc<RefCell<KvState>>,
}

impl NearHostBackend for TestNearBackend {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn keccak256(&mut self, data: &[u8]) -> Result<[u8; 32], HostCode> {
        Ok(rattle_morpho_v2::crypto::keccak256(data))
    }

    fn ecrecover(&mut self, digest: &Bytes32, v: u8, r: &Bytes32, s: &Bytes32) -> Result<Option<Address>, HostCode> {
        Ok(rattle_morpho_v2::crypto::ecrecover(digest, v, r, s))
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        Ok(300_000_000_000_000)
    }

    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        match self.kv.borrow().entries.get(key) {
            None => Ok(None),
            Some(v) if v.len() as u64 > max_len => Err(ErrorCode::StorageFault),
            Some(v) => Ok(Some(v.clone())),
        }
    }

    fn storage_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), ErrorCode> {
        let mut st = self.kv.borrow_mut();
        st.storage_write_calls += 1;
        if st.fail_storage_writes {
            return Err(ErrorCode::StorageFault);
        }
        st.entries.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
        let mut st = self.kv.borrow_mut();
        if st.fail_storage_writes {
            return Err(ErrorCode::StorageFault);
        }
        st.entries.remove(key);
        Ok(())
    }

    fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
        let acct = |b: &[u8]| AccountIdV1::from_bytes(b).expect("acct");
        Ok(ReadContextV1 {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: acct(b"caller.near"),
            signer_account_id: acct(b"caller.near"),
            attached_deposit: 0,
            block_height: 1,
            block_timestamp: 1_700_000_000,
            block_index: 1,
            epoch_height: 1,
            random_seed: [0u8; 32],
            current_account_id: acct(b"vault.near"),
            storage_usage: 0,
            account_balance: 0,
        })
    }

    fn mul_div_u256(
        &mut self,
        a: &Bytes32,
        y: &Bytes32,
        d: &Bytes32,
        round_up: bool,
    ) -> Result<(Bytes32, u8), HostCode> {
        rattle_near::near_host::compute_mul_div_u256(a, y, d, round_up)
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
    fn snapshot_morpho(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut pfx = vec![0x01];
        pfx.extend_from_slice(&self.program_id);
        let st = self.kv.borrow();
        st.entries
            .iter()
            .filter_map(|(k, v)| {
                k.strip_prefix(pfx.as_slice())
                    .map(|s| (s.to_vec(), v.clone()))
            })
            .collect()
    }
}

impl VaultStorage for NamespacedKvView {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let k = guest_storage_key(&self.program_id, key);
        self.kv.borrow().entries.get(&k).cloned()
    }

    fn put(&mut self, key: &[u8], value: &[u8]) {
        let k = guest_storage_key(&self.program_id, key);
        self.kv.borrow_mut().entries.insert(k, value.to_vec());
    }

    fn del(&mut self, key: &[u8]) {
        let k = guest_storage_key(&self.program_id, key);
        self.kv.borrow_mut().entries.remove(&k);
    }
}

fn oracle_map(store: &MemoryStorage) -> BTreeMap<Vec<u8>, Vec<u8>> {
    store.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

// ============================================================================
// Compact MIR builder helpers
// ============================================================================

fn cp(l: u32) -> Operand {
    Operand::Copy(l)
}
fn c8(v: u64) -> Operand {
    Operand::Constant(U8, v)
}
fn c32(v: u64) -> Operand {
    Operand::Constant(U32, v)
}
fn c64(v: u64) -> Operand {
    Operand::Constant(U64, v)
}
fn unit_ret() -> Statement {
    Statement::Return(Operand::Constant(Ty::Unit, 0))
}
fn set(dst: u32, v: Operand) -> Statement {
    Statement::Assign(dst, Rvalue::Operand(v))
}
fn bin(dst: u32, op: BinaryOp, ty: Ty, a: Operand, b: Operand) -> Statement {
    Statement::Assign(dst, Rvalue::Binary(op, ty, a, b))
}
fn cast(dst: u32, from: Ty, to: Ty, v: Operand) -> Statement {
    Statement::Assign(dst, Rvalue::Cast(from, to, v))
}
fn call(dst: u32, id: u64, args: Vec<Operand>) -> Statement {
    Statement::Call(dst, FunctionRef::Function(id, Vec::new()), args)
}
fn sys(dst: u32, name: &[u8], args: Vec<Operand>) -> Statement {
    Statement::Assign(
        dst,
        Rvalue::Intrinsic(Intrinsic::SystemCall(name.to_vec()), args),
    )
}
fn cond(c: u32, t: Vec<Statement>, e: Vec<Statement>) -> Statement {
    Statement::Cond(cp(c), t, e)
}
fn u8_at(ptr: u32, off: Operand) -> Place {
    Place {
        pointer: cp(ptr),
        ty: U8,
        projections: vec![Projection::Further(off)],
    }
}
fn raw_ptr(dst: u32, src: u32) -> Statement {
    let p = Place {
        pointer: Operand::Constant(Ty::RawPointer, 0),
        ty: U8,
        projections: vec![Projection::Further(cp(src))],
    };
    Statement::Assign(dst, Rvalue::AddressOf(p))
}
fn ptr_off(dst: u32, base: u32, off: u64) -> Statement {
    Statement::Assign(dst, Rvalue::AddressOf(u8_at(base, c32(off))))
}
fn ptr_off_op(dst: u32, base: u32, off: Operand) -> Statement {
    Statement::Assign(dst, Rvalue::AddressOf(u8_at(base, off)))
}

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
    fn locals<const N: usize>(&mut self, ty: Ty) -> [u32; N] {
        std::array::from_fn(|_| self.local(ty))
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

fn word_buf_decl(id: u64, name: &str, u64_count: usize) -> Declaration {
    Declaration {
        id,
        name: name.to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![U64; u64_count]],
            repr: Repr::default(),
            hides_niche: false,
        }),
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
            variants: vec![vec![U8; len]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    }
}

fn bytes_static_decls(tid: u64, sid: u64, name: &str, bytes: &[u8]) -> (Declaration, Declaration) {
    let ty_d = byte_buf_decl(tid, &format!("KeyTy_{name}"), bytes.len());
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
    (
        ty_d,
        Declaration {
            id: sid,
            name: name.to_string(),
            kind: DeclarationKind::Static(st),
        },
    )
}

fn loop_u32(idx: u32, done: u32, limit: Operand, mut inner: Vec<Statement>) -> Vec<Statement> {
    let mut body = vec![
        bin(done, BinaryOp::Ge, U32, cp(idx), limit),
        cond(done, vec![Statement::Exit(1)], Vec::new()),
    ];
    body.append(&mut inner);
    body.push(bin(idx, BinaryOp::Add(Mode::Strict), U32, cp(idx), c32(1)));
    vec![
        set(idx, c32(0)),
        Statement::Block(vec![Statement::Loop(body)]),
    ]
}

fn require_len(len_l: u32, expected: u64, bad: u32) -> Vec<Statement> {
    vec![
        bin(bad, BinaryOp::Ne, U32, cp(len_l), c32(expected)),
        cond(
            bad,
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
    ]
}

fn pack_desc(ptr: u32, len: u64, p64: u32, desc: u32) -> Vec<Statement> {
    vec![
        cast(p64, U32, U64, cp(ptr)),
        bin(desc, BinaryOp::BitOr, U64, cp(p64), c64(len << 32)),
        Statement::Return(cp(desc)),
    ]
}

fn ret_status(ptr_u32: u32, ptr_ref: u32, st: u8, p64: u32, desc: u32) -> Vec<Statement> {
    let mut out = vec![Statement::Store(u8_at(ptr_ref, c32(0)), c8(u64::from(st)))];
    out.extend(pack_desc(ptr_u32, 1, p64, desc));
    out
}

// ============================================================================
// MIR helper functions (`h_*`)
// ============================================================================

fn build_zero_bytes_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U32], Vec::new());
    let (idx, done) = (b.local(U32), b.local(Ty::Bool));
    let mut body = loop_u32(
        idx,
        done,
        cp(1),
        vec![Statement::Store(u8_at(0, cp(idx)), c8(0))],
    );
    body.push(unit_ret());
    b.build(H_ZERO, "h_zero_bytes", Ty::Unit, body)
}

fn build_copy_bytes_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, Ty::RawPointer, U32], Vec::new());
    let (idx, done, byte) = (b.local(U32), b.local(Ty::Bool), b.local(U8));
    let inner = vec![
        Statement::Assign(byte, Rvalue::Load(u8_at(0, cp(idx)))),
        Statement::Store(u8_at(1, cp(idx)), cp(byte)),
    ];
    let mut body = loop_u32(idx, done, cp(2), inner);
    body.push(unit_ret());
    b.build(H_COPY, "h_copy_bytes", Ty::Unit, body)
}

fn build_bytes_is_zero_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U32], Vec::new());
    let (idx, byte) = (b.local(U32), b.local(U8));
    let [done, nz] = b.locals(Ty::Bool);
    let inner = vec![
        Statement::Assign(byte, Rvalue::Load(u8_at(0, cp(idx)))),
        bin(nz, BinaryOp::Ne, U8, cp(byte), c8(0)),
        cond(
            nz,
            vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
            Vec::new(),
        ),
    ];
    let mut body = loop_u32(idx, done, cp(1), inner);
    body.push(Statement::Return(Operand::Constant(Ty::Bool, 1)));
    b.build(H_IS_ZERO, "h_bytes_is_zero", Ty::Bool, body)
}

fn build_bytes_eq_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, Ty::RawPointer, U32], Vec::new());
    let idx = b.local(U32);
    let [ba, bb] = b.locals(U8);
    let [done, ne] = b.locals(Ty::Bool);
    let inner = vec![
        Statement::Assign(ba, Rvalue::Load(u8_at(0, cp(idx)))),
        Statement::Assign(bb, Rvalue::Load(u8_at(1, cp(idx)))),
        bin(ne, BinaryOp::Ne, U8, cp(ba), cp(bb)),
        cond(
            ne,
            vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
            Vec::new(),
        ),
    ];
    let mut body = loop_u32(idx, done, cp(2), inner);
    body.push(Statement::Return(Operand::Constant(Ty::Bool, 1)));
    b.build(H_BYTES_EQ, "h_bytes_eq", Ty::Bool, body)
}

fn build_read_le_u32_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer], Vec::new());
    let [b0, b1, b2, b3] = b.locals(U8);
    let [w0, w1, w2, w3, s1, s2, s3, o1, o2, out] = b.locals(U32);
    let body = vec![
        Statement::Assign(b0, Rvalue::Load(u8_at(0, c32(0)))),
        Statement::Assign(b1, Rvalue::Load(u8_at(0, c32(1)))),
        Statement::Assign(b2, Rvalue::Load(u8_at(0, c32(2)))),
        Statement::Assign(b3, Rvalue::Load(u8_at(0, c32(3)))),
        cast(w0, U8, U32, cp(b0)),
        cast(w1, U8, U32, cp(b1)),
        cast(w2, U8, U32, cp(b2)),
        cast(w3, U8, U32, cp(b3)),
        bin(s1, BinaryOp::Shl(Mode::Strict), U32, cp(w1), c32(8)),
        bin(s2, BinaryOp::Shl(Mode::Strict), U32, cp(w2), c32(16)),
        bin(s3, BinaryOp::Shl(Mode::Strict), U32, cp(w3), c32(24)),
        bin(o1, BinaryOp::BitOr, U32, cp(w0), cp(s1)),
        bin(o2, BinaryOp::BitOr, U32, cp(o1), cp(s2)),
        bin(out, BinaryOp::BitOr, U32, cp(o2), cp(s3)),
        Statement::Return(cp(out)),
    ];
    b.build(H_READ_LE_U32, "h_read_le_u32", U32, body)
}

fn build_map_key_helper() -> Function {
    // (pfx, pfx_len, addr, dst)
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, U32, Ty::RawPointer, Ty::RawPointer],
        Vec::new(),
    );
    let (unit, tail) = (b.local(Ty::Unit), b.local(Ty::RawPointer));
    let body = vec![
        call(unit, H_COPY, vec![cp(0), cp(3), cp(1)]),
        ptr_off_op(tail, 3, cp(1)),
        call(unit, H_COPY, vec![cp(2), cp(tail), c32(20)]),
        unit_ret(),
    ];
    b.build(H_BUILD_MAP_KEY, "h_build_map_key", Ty::Unit, body)
}

fn build_pair_map_key_helper() -> Function {
    // (pfx, pfx_len, owner, spender, dst)
    let mut b = FnBuilder::new(
        vec![
            Ty::RawPointer,
            U32,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
        ],
        Vec::new(),
    );
    let unit = b.local(Ty::Unit);
    let [p1, p2, p3] = b.locals(Ty::RawPointer);
    let [off2, off3] = b.locals(U32);
    let body = vec![
        call(unit, H_COPY, vec![cp(0), cp(4), cp(1)]),
        ptr_off_op(p1, 4, cp(1)),
        call(unit, H_COPY, vec![cp(2), cp(p1), c32(20)]),
        bin(off2, BinaryOp::Add(Mode::Strict), U32, cp(1), c32(20)),
        ptr_off_op(p2, 4, cp(off2)),
        Statement::Store(u8_at(p2, c32(0)), c8(20)),
        Statement::Store(u8_at(p2, c32(1)), c8(0)),
        Statement::Store(u8_at(p2, c32(2)), c8(0)),
        Statement::Store(u8_at(p2, c32(3)), c8(0)),
        bin(off3, BinaryOp::Add(Mode::Strict), U32, cp(off2), c32(4)),
        ptr_off_op(p3, 4, cp(off3)),
        call(unit, H_COPY, vec![cp(3), cp(p3), c32(20)]),
        unit_ret(),
    ];
    b.build(H_BUILD_PAIR_KEY, "h_build_pair_key", Ty::Unit, body)
}

fn build_u256_is_max_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer], Vec::new());
    let (idx, byte) = (b.local(U32), b.local(U8));
    let [done, ne] = b.locals(Ty::Bool);
    let inner = vec![
        Statement::Assign(byte, Rvalue::Load(u8_at(0, cp(idx)))),
        bin(ne, BinaryOp::Ne, U8, cp(byte), c8(0xFF)),
        cond(
            ne,
            vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
            Vec::new(),
        ),
    ];
    let mut body = loop_u32(idx, done, c32(32), inner);
    body.push(Statement::Return(Operand::Constant(Ty::Bool, 1)));
    b.build(H_U256_IS_MAX, "h_u256_is_max", Ty::Bool, body)
}

/// Full-width 256-bit big-endian checked addition (`out = a + b`); safe for `out == a`.
fn build_u256_checked_add_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::RawPointer, Ty::RawPointer],
        Vec::new(),
    );
    let [k, idx, carry, wa, wb, s0, sum, lo32] = b.locals(U32);
    let [ba, bb, lo8] = b.locals(U8);
    let [done, ok] = b.locals(Ty::Bool);
    let inner = vec![
        bin(idx, BinaryOp::Sub(Mode::Strict), U32, c32(31), cp(k)),
        Statement::Assign(ba, Rvalue::Load(u8_at(0, cp(idx)))),
        Statement::Assign(bb, Rvalue::Load(u8_at(1, cp(idx)))),
        cast(wa, U8, U32, cp(ba)),
        cast(wb, U8, U32, cp(bb)),
        bin(s0, BinaryOp::Add(Mode::Strict), U32, cp(wa), cp(wb)),
        bin(sum, BinaryOp::Add(Mode::Strict), U32, cp(s0), cp(carry)),
        bin(lo32, BinaryOp::BitAnd, U32, cp(sum), c32(0xFF)),
        cast(lo8, U32, U8, cp(lo32)),
        Statement::Store(u8_at(2, cp(idx)), cp(lo8)),
        bin(carry, BinaryOp::Shr(Mode::Strict), U32, cp(sum), c32(8)),
    ];
    let mut body = vec![set(carry, c32(0))];
    body.extend(loop_u32(k, done, c32(32), inner));
    body.push(bin(ok, BinaryOp::Eq, U32, cp(carry), c32(0)));
    body.push(Statement::Return(cp(ok)));
    b.build(H_U256_ADD, "h_u256_checked_add", Ty::Bool, body)
}

/// Full-width 256-bit big-endian checked subtraction (`out = a - b`); safe for `out == a`.
fn build_u256_checked_sub_helper() -> Function {
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::RawPointer, Ty::RawPointer],
        Vec::new(),
    );
    let [k, idx, borrow, wa, wb, need, wa256, diff] = b.locals(U32);
    let [ba, bb, d8] = b.locals(U8);
    let [done, under, ok] = b.locals(Ty::Bool);
    let under_arm = vec![
        bin(wa256, BinaryOp::Add(Mode::Strict), U32, cp(wa), c32(256)),
        bin(diff, BinaryOp::Sub(Mode::Strict), U32, cp(wa256), cp(need)),
        set(borrow, c32(1)),
    ];
    let ok_arm = vec![
        bin(diff, BinaryOp::Sub(Mode::Strict), U32, cp(wa), cp(need)),
        set(borrow, c32(0)),
    ];
    let inner = vec![
        bin(idx, BinaryOp::Sub(Mode::Strict), U32, c32(31), cp(k)),
        Statement::Assign(ba, Rvalue::Load(u8_at(0, cp(idx)))),
        Statement::Assign(bb, Rvalue::Load(u8_at(1, cp(idx)))),
        cast(wa, U8, U32, cp(ba)),
        cast(wb, U8, U32, cp(bb)),
        bin(need, BinaryOp::Add(Mode::Strict), U32, cp(wb), cp(borrow)),
        bin(under, BinaryOp::Lt, U32, cp(wa), cp(need)),
        cond(under, under_arm, ok_arm),
        cast(d8, U32, U8, cp(diff)),
        Statement::Store(u8_at(2, cp(idx)), cp(d8)),
    ];
    let mut body = vec![set(borrow, c32(0))];
    body.extend(loop_u32(k, done, c32(32), inner));
    body.push(bin(ok, BinaryOp::Eq, U32, cp(borrow), c32(0)));
    body.push(Statement::Return(cp(ok)));
    b.build(H_U256_SUB, "h_u256_checked_sub", Ty::Bool, body)
}

/// Full-width 256-bit big-endian checked increment (`out = a + 1`).
fn build_u256_checked_inc_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, Ty::RawPointer], Vec::new());
    let [k, idx, carry, wa, sum, lo32] = b.locals(U32);
    let [ba, lo8] = b.locals(U8);
    let [done, ok] = b.locals(Ty::Bool);
    let inner = vec![
        bin(idx, BinaryOp::Sub(Mode::Strict), U32, c32(31), cp(k)),
        Statement::Assign(ba, Rvalue::Load(u8_at(0, cp(idx)))),
        cast(wa, U8, U32, cp(ba)),
        bin(sum, BinaryOp::Add(Mode::Strict), U32, cp(wa), cp(carry)),
        bin(lo32, BinaryOp::BitAnd, U32, cp(sum), c32(0xFF)),
        cast(lo8, U32, U8, cp(lo32)),
        Statement::Store(u8_at(1, cp(idx)), cp(lo8)),
        bin(carry, BinaryOp::Shr(Mode::Strict), U32, cp(sum), c32(8)),
    ];
    let mut body = vec![set(carry, c32(1))];
    body.extend(loop_u32(k, done, c32(32), inner));
    body.push(bin(ok, BinaryOp::Eq, U32, cp(carry), c32(0)));
    body.push(Statement::Return(cp(ok)));
    b.build(H_U256_INC, "h_u256_checked_inc", Ty::Bool, body)
}

fn build_read_u256_or_zero_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U32, Ty::RawPointer], Vec::new());
    let desc = b.local(U64);
    let (bad, unit) = (b.local(Ty::Bool), b.local(Ty::Unit));
    let body = vec![
        sys(
            desc,
            b"rattle_storage_read",
            vec![cp(0), cp(1), cp(2), c32(32)],
        ),
        bin(bad, BinaryOp::Ne, U64, cp(desc), c64((1u64 << 63) | 32)),
        cond(
            bad,
            vec![call(unit, H_ZERO, vec![cp(2), c32(32)])],
            Vec::new(),
        ),
        unit_ret(),
    ];
    b.build(H_READ_U256_OR_ZERO, "h_read_u256_or_zero", Ty::Unit, body)
}

fn build_read_u256_checked_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U32, Ty::RawPointer], Vec::new());
    let desc = b.local(U64);
    let [absent, bad] = b.locals(Ty::Bool);
    let unit = b.local(Ty::Unit);
    let ok_ret = Statement::Return(c8(u64::from(STATUS_OK)));
    let abs_arm = vec![call(unit, H_ZERO, vec![cp(2), c32(32)]), ok_ret.clone()];
    let err_arm = vec![Statement::Return(c8(u64::from(ERR_STORAGE_FAILURE)))];
    let body = vec![
        sys(
            desc,
            b"rattle_storage_read",
            vec![cp(0), cp(1), cp(2), c32(32)],
        ),
        bin(absent, BinaryOp::Eq, U64, cp(desc), c64(0)),
        cond(absent, abs_arm, Vec::new()),
        bin(bad, BinaryOp::Ne, U64, cp(desc), c64((1u64 << 63) | 32)),
        cond(bad, err_arm, Vec::new()),
        ok_ret,
    ];
    b.build(H_READ_U256_CHECKED, "h_read_u256_checked", U8, body)
}

fn build_write_bytes_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U32, Ty::RawPointer, U32], Vec::new());
    let st = b.local(U64);
    let body = vec![
        sys(
            st,
            b"rattle_storage_write",
            vec![cp(0), cp(1), cp(2), cp(3)],
        ),
        unit_ret(),
    ];
    b.build(H_WRITE, "h_write_bytes", Ty::Unit, body)
}

fn build_set_allowance_helper(pfx_allow_len: u64) -> Function {
    let allow_klen = pfx_allow_len + 44;
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(TY_BUF_96, Vec::new())]);
    let [bad, owner_z] = b.locals(Ty::Bool);
    let [in_ref, spender_p, shares_p, pfx_p, key_buf] = b.locals(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let [p64, desc] = b.locals(U64);
    let zero_arm = ret_status(0, in_ref, ERR_ZERO_ADDRESS, p64, desc);
    let inner = vec![
        Statement::Assign(pfx_p, Rvalue::StaticPointer(ST_PFX_ALLOWANCE)),
        ptr_off(spender_p, in_ref, 20),
        ptr_off(shares_p, in_ref, 40),
        call(
            unit,
            H_BUILD_PAIR_KEY,
            vec![
                cp(pfx_p),
                c32(pfx_allow_len),
                cp(in_ref),
                cp(spender_p),
                cp(key_buf),
            ],
        ),
        call(
            unit,
            H_WRITE,
            vec![cp(key_buf), c32(allow_klen), cp(shares_p), c32(32)],
        ),
    ];
    let mut body = require_len(1, 72, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        call(owner_z, H_IS_ZERO, vec![cp(in_ref), c32(20)]),
        cond(owner_z, zero_arm, Vec::new()),
        Statement::WithStorage(key_buf, Ty::Term(0), inner),
    ]);
    body.extend(ret_status(0, in_ref, STATUS_OK, p64, desc));
    b.build(H_SET_ALLOWANCE, "h_set_allowance", U64, body)
}

fn build_next_nonce_helper(pfx_nonce_len: u64) -> Function {
    let nonce_klen = pfx_nonce_len + 20;
    let mut b = FnBuilder::new(
        vec![U32, U32],
        vec![
            Term::Named(TY_BUF_64, Vec::new()),
            Term::Named(TY_BUF_32, Vec::new()),
        ],
    );
    let [bad, owner_z, r_err, inc_ok] = b.locals(Ty::Bool);
    let [in_ref, pfx_p, key_buf, cur_buf, inc_buf, dst] = b.locals(Ty::RawPointer);
    let (r_st, unit) = (b.local(U8), b.local(Ty::Unit));
    let [p64, desc] = b.locals(U64);
    let zero_arm = ret_status(0, in_ref, ERR_ZERO_ADDRESS, p64, desc);
    let sf_arm = ret_status(0, in_ref, ERR_STORAGE_FAILURE, p64, desc);
    let ovf_arm = ret_status(0, in_ref, ERR_ARITHMETIC_OVERFLOW, p64, desc);

    let inner_inc = vec![
        Statement::Assign(pfx_p, Rvalue::StaticPointer(ST_PFX_NONCES)),
        call(
            unit,
            H_BUILD_MAP_KEY,
            vec![cp(pfx_p), c32(pfx_nonce_len), cp(in_ref), cp(key_buf)],
        ),
        call(
            r_st,
            H_READ_U256_CHECKED,
            vec![cp(key_buf), c32(nonce_klen), cp(cur_buf)],
        ),
        bin(r_err, BinaryOp::Ne, U8, cp(r_st), c8(u64::from(STATUS_OK))),
        cond(r_err, sf_arm, Vec::new()),
        call(inc_ok, H_U256_INC, vec![cp(cur_buf), cp(inc_buf)]),
        cond(inc_ok, Vec::new(), ovf_arm),
        call(
            unit,
            H_WRITE,
            vec![cp(key_buf), c32(nonce_klen), cp(inc_buf), c32(32)],
        ),
        Statement::Store(u8_at(in_ref, c32(0)), c8(u64::from(STATUS_OK))),
        ptr_off(dst, in_ref, 1),
        call(unit, H_COPY, vec![cp(cur_buf), cp(dst), c32(32)]),
    ];
    let inner_cur = vec![Statement::WithStorage(inc_buf, Ty::Term(1), inner_inc)];
    let inner_key = vec![Statement::WithStorage(cur_buf, Ty::Term(1), inner_cur)];

    let mut body = require_len(1, 20, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        call(owner_z, H_IS_ZERO, vec![cp(in_ref), c32(20)]),
        cond(owner_z, zero_arm, Vec::new()),
        Statement::WithStorage(key_buf, Ty::Term(0), inner_key),
    ]);
    body.extend(pack_desc(0, 33, p64, desc));
    b.build(H_NEXT_NONCE, "h_next_nonce", U64, body)
}

// ============================================================================
// MIR root entrypoints (`c_*`, 18 functions)
// ============================================================================

fn build_meta_getter(id: u64, name: &str, key_st: u64, klen: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [bad, found, too_big] = b.locals(Ty::Bool);
    let [in_ref, key_p, dst] = b.locals(Ty::RawPointer);
    let [rdesc, alen, total, sh, p64, desc] = b.locals(U64);
    let mut body = require_len(1, 0, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        Statement::Store(u8_at(in_ref, c32(0)), c8(u64::from(STATUS_OK))),
        Statement::Assign(key_p, Rvalue::StaticPointer(key_st)),
        ptr_off(dst, in_ref, 1),
        sys(
            rdesc,
            b"rattle_storage_read",
            vec![cp(key_p), c32(klen), cp(dst), c32(MAX_META_LEN)],
        ),
        bin(found, BinaryOp::Ge, U64, cp(rdesc), c64(1u64 << 63)),
        bin(alen, BinaryOp::BitAnd, U64, cp(rdesc), c64(0xFFFF_FFFF)),
        cond(found, Vec::new(), vec![set(alen, c64(0))]),
        bin(too_big, BinaryOp::Gt, U64, cp(alen), c64(MAX_META_LEN)),
        cond(too_big, vec![set(alen, c64(0))], Vec::new()),
        bin(total, BinaryOp::Add(Mode::Strict), U64, cp(alen), c64(1)),
        bin(sh, BinaryOp::Shl(Mode::Strict), U64, cp(total), c64(32)),
        cast(p64, U32, U64, cp(0)),
        bin(desc, BinaryOp::BitOr, U64, cp(p64), cp(sh)),
        Statement::Return(cp(desc)),
    ]);
    b.build(id, name, U64, body)
}

fn build_decimals_getter(klen: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [bad, not_one] = b.locals(Ty::Bool);
    let [in_ref, key_p, dst] = b.locals(Ty::RawPointer);
    let [rdesc, p64, desc] = b.locals(U64);
    let mut body = require_len(1, 0, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        Statement::Store(u8_at(in_ref, c32(0)), c8(u64::from(STATUS_OK))),
        Statement::Assign(key_p, Rvalue::StaticPointer(ST_K_DECIMALS)),
        ptr_off(dst, in_ref, 1),
        sys(
            rdesc,
            b"rattle_storage_read",
            vec![cp(key_p), c32(klen), cp(dst), c32(1)],
        ),
        bin(not_one, BinaryOp::Ne, U64, cp(rdesc), c64((1u64 << 63) | 1)),
        cond(
            not_one,
            vec![Statement::Store(u8_at(in_ref, c32(1)), c8(0))],
            Vec::new(),
        ),
    ]);
    body.extend(pack_desc(0, 2, p64, desc));
    b.build(ID_DECIMALS, "c_decimals", U64, body)
}

fn build_total_supply_getter(klen: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let (bad, unit) = (b.local(Ty::Bool), b.local(Ty::Unit));
    let [in_ref, key_p, dst] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let mut body = require_len(1, 0, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        Statement::Store(u8_at(in_ref, c32(0)), c8(u64::from(STATUS_OK))),
        Statement::Assign(key_p, Rvalue::StaticPointer(ST_K_TOTAL_SUPPLY)),
        ptr_off(dst, in_ref, 1),
        call(
            unit,
            H_READ_U256_OR_ZERO,
            vec![cp(key_p), c32(klen), cp(dst)],
        ),
    ]);
    body.extend(pack_desc(0, 33, p64, desc));
    b.build(ID_TOTAL_SUPPLY, "c_total_supply", U64, body)
}

fn build_addr_u256_getter(id: u64, name: &str, pfx_st: u64, pfx_len: u64) -> Function {
    let full_klen = pfx_len + 20;
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(TY_BUF_64, Vec::new())]);
    let (bad, unit) = (b.local(Ty::Bool), b.local(Ty::Unit));
    let [in_ref, pfx_p, key_buf, dst] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let inner = vec![
        Statement::Assign(pfx_p, Rvalue::StaticPointer(pfx_st)),
        call(
            unit,
            H_BUILD_MAP_KEY,
            vec![cp(pfx_p), c32(pfx_len), cp(in_ref), cp(key_buf)],
        ),
        Statement::Store(u8_at(in_ref, c32(0)), c8(u64::from(STATUS_OK))),
        ptr_off(dst, in_ref, 1),
        call(
            unit,
            H_READ_U256_OR_ZERO,
            vec![cp(key_buf), c32(full_klen), cp(dst)],
        ),
    ];
    let mut body = require_len(1, 20, bad);
    body.push(raw_ptr(in_ref, 0));
    body.push(Statement::WithStorage(key_buf, Ty::Term(0), inner));
    body.extend(pack_desc(0, 33, p64, desc));
    b.build(id, name, U64, body)
}

fn build_allowance_getter(pfx_len: u64) -> Function {
    let full_klen = pfx_len + 44;
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(TY_BUF_96, Vec::new())]);
    let (bad, unit) = (b.local(Ty::Bool), b.local(Ty::Unit));
    let [in_ref, spender_p, pfx_p, key_buf, dst] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let inner = vec![
        Statement::Assign(pfx_p, Rvalue::StaticPointer(ST_PFX_ALLOWANCE)),
        ptr_off(spender_p, in_ref, 20),
        call(
            unit,
            H_BUILD_PAIR_KEY,
            vec![
                cp(pfx_p),
                c32(pfx_len),
                cp(in_ref),
                cp(spender_p),
                cp(key_buf),
            ],
        ),
        Statement::Store(u8_at(in_ref, c32(0)), c8(u64::from(STATUS_OK))),
        ptr_off(dst, in_ref, 1),
        call(
            unit,
            H_READ_U256_OR_ZERO,
            vec![cp(key_buf), c32(full_klen), cp(dst)],
        ),
    ];
    let mut body = require_len(1, 40, bad);
    body.push(raw_ptr(in_ref, 0));
    body.push(Statement::WithStorage(key_buf, Ty::Term(0), inner));
    body.extend(pack_desc(0, 33, p64, desc));
    b.build(ID_ALLOWANCE, "c_allowance", U64, body)
}

fn build_initialize_entry(k_name: u64, k_sym: u64, k_dec: u64, k_sup: u64) -> Function {
    // Wire: name_len(u32 LE) || name || sym_len(u32 LE) || sym || decimals(u8) || supply(32B BE)
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [b_lt4, b_no_n, b_lt4b, b_no_s, b_rem, n_z, n_hi, s_z, s_hi] = b.locals(Ty::Bool);
    let [nlen, rem0, rem1, slen_off, slen, rem2, rem3, sym_off, dec_off, sup_off] = b.locals(U32);
    let [in_ref, slen_p, name_p, sym_p, dec_p, sup_p, kp] = b.locals(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let [p64, desc] = b.locals(U64);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let inv = ret_status(0, in_ref, ERR_INVALID_INPUT, p64, desc);

    let mut body = vec![
        bin(b_lt4, BinaryOp::Lt, U32, cp(1), c32(4)),
        cond(b_lt4, abort.clone(), Vec::new()),
        raw_ptr(in_ref, 0),
        call(nlen, H_READ_LE_U32, vec![cp(in_ref)]),
        bin(rem0, BinaryOp::Sub(Mode::Strict), U32, cp(1), c32(4)),
        bin(b_no_n, BinaryOp::Gt, U32, cp(nlen), cp(rem0)),
        cond(b_no_n, abort.clone(), Vec::new()),
        bin(rem1, BinaryOp::Sub(Mode::Strict), U32, cp(rem0), cp(nlen)),
        bin(b_lt4b, BinaryOp::Lt, U32, cp(rem1), c32(4)),
        cond(b_lt4b, abort.clone(), Vec::new()),
        bin(slen_off, BinaryOp::Add(Mode::Strict), U32, c32(4), cp(nlen)),
        ptr_off_op(slen_p, in_ref, cp(slen_off)),
        call(slen, H_READ_LE_U32, vec![cp(slen_p)]),
        bin(rem2, BinaryOp::Sub(Mode::Strict), U32, cp(rem1), c32(4)),
        bin(b_no_s, BinaryOp::Gt, U32, cp(slen), cp(rem2)),
        cond(b_no_s, abort.clone(), Vec::new()),
        bin(rem3, BinaryOp::Sub(Mode::Strict), U32, cp(rem2), cp(slen)),
        bin(b_rem, BinaryOp::Ne, U32, cp(rem3), c32(33)),
        cond(b_rem, abort, Vec::new()),
        // Validate metadata bounds before any storage write.
        bin(n_z, BinaryOp::Eq, U32, cp(nlen), c32(0)),
        cond(n_z, inv.clone(), Vec::new()),
        bin(n_hi, BinaryOp::Gt, U32, cp(nlen), c32(MAX_META_LEN)),
        cond(n_hi, inv.clone(), Vec::new()),
        bin(s_z, BinaryOp::Eq, U32, cp(slen), c32(0)),
        cond(s_z, inv.clone(), Vec::new()),
        bin(s_hi, BinaryOp::Gt, U32, cp(slen), c32(MAX_META_LEN)),
        cond(s_hi, inv, Vec::new()),
        // Write name, symbol, decimals, total_supply.
        ptr_off(name_p, in_ref, 4),
        bin(
            sym_off,
            BinaryOp::Add(Mode::Strict),
            U32,
            cp(slen_off),
            c32(4),
        ),
        ptr_off_op(sym_p, in_ref, cp(sym_off)),
        bin(
            dec_off,
            BinaryOp::Add(Mode::Strict),
            U32,
            cp(sym_off),
            cp(slen),
        ),
        ptr_off_op(dec_p, in_ref, cp(dec_off)),
        bin(
            sup_off,
            BinaryOp::Add(Mode::Strict),
            U32,
            cp(dec_off),
            c32(1),
        ),
        ptr_off_op(sup_p, in_ref, cp(sup_off)),
        Statement::Assign(kp, Rvalue::StaticPointer(ST_K_NAME)),
        call(
            unit,
            H_WRITE,
            vec![cp(kp), c32(k_name), cp(name_p), cp(nlen)],
        ),
        Statement::Assign(kp, Rvalue::StaticPointer(ST_K_SYMBOL)),
        call(unit, H_WRITE, vec![cp(kp), c32(k_sym), cp(sym_p), cp(slen)]),
        Statement::Assign(kp, Rvalue::StaticPointer(ST_K_DECIMALS)),
        call(unit, H_WRITE, vec![cp(kp), c32(k_dec), cp(dec_p), c32(1)]),
        Statement::Assign(kp, Rvalue::StaticPointer(ST_K_TOTAL_SUPPLY)),
        call(unit, H_WRITE, vec![cp(kp), c32(k_sup), cp(sup_p), c32(32)]),
    ];
    body.extend(ret_status(0, in_ref, STATUS_OK, p64, desc));
    b.build(ID_INITIALIZE, "c_initialize", U64, body)
}

fn build_meta_setter(id: u64, name: &str, key_st: u64, klen: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [is_z, is_hi] = b.locals(Ty::Bool);
    let [in_ref, kp] = b.locals(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let [p64, desc] = b.locals(U64);
    let inv = ret_status(0, in_ref, ERR_INVALID_INPUT, p64, desc);
    let mut body = vec![
        raw_ptr(in_ref, 0),
        bin(is_z, BinaryOp::Eq, U32, cp(1), c32(0)),
        cond(is_z, inv.clone(), Vec::new()),
        bin(is_hi, BinaryOp::Gt, U32, cp(1), c32(MAX_META_LEN)),
        cond(is_hi, inv, Vec::new()),
        Statement::Assign(kp, Rvalue::StaticPointer(key_st)),
        call(unit, H_WRITE, vec![cp(kp), c32(klen), cp(in_ref), cp(1)]),
    ];
    body.extend(ret_status(0, in_ref, STATUS_OK, p64, desc));
    b.build(id, name, U64, body)
}

fn build_delegate_entry(id: u64, name: &str, helper_id: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let out = b.local(U64);
    let body = vec![
        call(out, helper_id, vec![cp(0), cp(1)]),
        Statement::Return(cp(out)),
    ];
    b.build(id, name, U64, body)
}

const H_TRANSFER_SHARES: u64 = 46;

// Both wire formats share the checked debit, self-transfer and credit paths.
fn build_share_move(pfx_bal_len: u64) -> Function {
    let bal_klen = pfx_bal_len + 20;
    let mut b = FnBuilder::new(
        vec![Ty::RawPointer, Ty::RawPointer, Ty::RawPointer],
        vec![
            Term::Named(TY_BUF_64, vec![]),
            Term::Named(TY_BUF_32, vec![]),
        ],
    );
    let (from_p, to_p, shares_p) = (0, 1, 2);
    let [r_err, sub_ok, same_ft, add_ok] = b.locals(Ty::Bool);
    let [pfx_p, fk, tk, fb, tb] = b.locals(Ty::RawPointer);
    let (r_st, unit) = (b.local(U8), b.local(Ty::Unit));
    let result = |st: u8| vec![Statement::Return(c8(u64::from(st)))];
    let sf_arm = result(ERR_STORAGE_FAILURE);
    let ins_bal = result(ERR_INSUFFICIENT_BALANCE);
    let ovf_arm = result(ERR_ARITHMETIC_OVERFLOW);
    let ok_arm = result(STATUS_OK);

    let mut inner_tb = vec![
        Statement::Assign(pfx_p, Rvalue::StaticPointer(ST_PFX_BALANCE)),
        call(
            unit,
            H_BUILD_MAP_KEY,
            vec![cp(pfx_p), c32(pfx_bal_len), cp(from_p), cp(fk)],
        ),
        call(
            r_st,
            H_READ_U256_CHECKED,
            vec![cp(fk), c32(bal_klen), cp(fb)],
        ),
        bin(r_err, BinaryOp::Ne, U8, cp(r_st), c8(u64::from(STATUS_OK))),
        cond(r_err, sf_arm.clone(), Vec::new()),
        call(sub_ok, H_U256_SUB, vec![cp(fb), cp(shares_p), cp(fb)]),
        cond(sub_ok, Vec::new(), ins_bal),
        call(same_ft, H_BYTES_EQ, vec![cp(from_p), cp(to_p), c32(20)]),
        cond(same_ft, ok_arm.clone(), Vec::new()),
        call(
            unit,
            H_BUILD_MAP_KEY,
            vec![cp(pfx_p), c32(pfx_bal_len), cp(to_p), cp(tk)],
        ),
        call(
            r_st,
            H_READ_U256_CHECKED,
            vec![cp(tk), c32(bal_klen), cp(tb)],
        ),
        bin(r_err, BinaryOp::Ne, U8, cp(r_st), c8(u64::from(STATUS_OK))),
        cond(r_err, sf_arm, Vec::new()),
        call(add_ok, H_U256_ADD, vec![cp(tb), cp(shares_p), cp(tb)]),
        cond(add_ok, Vec::new(), ovf_arm),
        call(unit, H_WRITE, vec![cp(fk), c32(bal_klen), cp(fb), c32(32)]),
        call(unit, H_WRITE, vec![cp(tk), c32(bal_klen), cp(tb), c32(32)]),
    ];
    inner_tb.extend(ok_arm);
    let inner_fb = vec![Statement::WithStorage(tb, Ty::Term(1), inner_tb)];
    let inner_tk = vec![Statement::WithStorage(fb, Ty::Term(1), inner_fb)];
    let inner_fk = vec![Statement::WithStorage(tk, Ty::Term(0), inner_tk)];

    b.build(
        H_TRANSFER_SHARES,
        "h_transfer_shares",
        U8,
        vec![Statement::WithStorage(fk, Ty::Term(0), inner_fk)],
    )
}

// Legacy packed input: from[20] || to[20] || amount[32].
fn build_transfer_entry() -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], vec![]);
    let [from, to, amount] = b.locals(Ty::RawPointer);
    let [ptr, desc] = b.locals(U64);
    let invalid = b.local(Ty::Bool);
    let status = b.local(U8);
    let mut body = require_len(1, 72, invalid);
    body.extend([
        raw_ptr(from, 0),
        ptr_off(to, from, 20),
        ptr_off(amount, from, 40),
    ]);
    for account in [from, to] {
        body.push(call(invalid, H_IS_ZERO, vec![cp(account), c32(20)]));
        body.push(cond(
            invalid,
            ret_status(0, from, ERR_ZERO_ADDRESS, ptr, desc),
            vec![],
        ));
    }
    body.extend([
        call(
            status,
            H_TRANSFER_SHARES,
            vec![cp(from), cp(to), cp(amount)],
        ),
        Statement::Store(u8_at(from, c32(0)), cp(status)),
    ]);
    body.extend(pack_desc(0, 1, ptr, desc));
    b.build(ID_TRANSFER, "c_transfer", U64, body)
}

fn build_transfer_from_entry(pfx_bal_len: u64, pfx_allow_len: u64) -> Function {
    // Wire: caller[20] || from[20] || to[20] || shares[32] (92B)
    let bal_klen = pfx_bal_len + 20;
    let allow_klen = pfx_allow_len + 44;
    let mut b = FnBuilder::new(
        vec![U32, U32],
        vec![
            Term::Named(TY_BUF_96, Vec::new()),
            Term::Named(TY_BUF_64, Vec::new()),
            Term::Named(TY_BUF_32, Vec::new()),
        ],
    );
    let [bad, z_c, z_f, z_t, self_spend, is_max, has_allow_wr, r_err, sub_ok, same_ft, add_ok] =
        b.locals(Ty::Bool);
    let [in_ref, from_p, to_p, shares_p, pfx_a, pfx_b, ak, fk, tk, ab, fb, tb] =
        b.locals(Ty::RawPointer);
    let (r_st, unit) = (b.local(U8), b.local(Ty::Unit));
    let [p64, desc] = b.locals(U64);

    let zero_arm = ret_status(0, in_ref, ERR_ZERO_ADDRESS, p64, desc);
    let sf_arm = ret_status(0, in_ref, ERR_STORAGE_FAILURE, p64, desc);
    let ins_allow = ret_status(0, in_ref, ERR_INSUFFICIENT_ALLOWANCE, p64, desc);
    let ins_bal = ret_status(0, in_ref, ERR_INSUFFICIENT_BALANCE, p64, desc);
    let ovf_arm = ret_status(0, in_ref, ERR_ARITHMETIC_OVERFLOW, p64, desc);

    let finite_allow_arm = vec![
        call(sub_ok, H_U256_SUB, vec![cp(ab), cp(shares_p), cp(ab)]),
        cond(sub_ok, Vec::new(), ins_allow),
        set(has_allow_wr, Operand::Constant(Ty::Bool, 1)),
    ];
    let check_allow_arm = vec![
        Statement::Assign(pfx_a, Rvalue::StaticPointer(ST_PFX_ALLOWANCE)),
        call(
            unit,
            H_BUILD_PAIR_KEY,
            vec![
                cp(pfx_a),
                c32(pfx_allow_len),
                cp(from_p),
                cp(in_ref),
                cp(ak),
            ],
        ),
        call(
            r_st,
            H_READ_U256_CHECKED,
            vec![cp(ak), c32(allow_klen), cp(ab)],
        ),
        bin(r_err, BinaryOp::Ne, U8, cp(r_st), c8(u64::from(STATUS_OK))),
        cond(r_err, sf_arm.clone(), Vec::new()),
        call(is_max, H_U256_IS_MAX, vec![cp(ab)]),
        cond(is_max, Vec::new(), finite_allow_arm),
    ];

    let check_to_arm = vec![
        call(
            unit,
            H_BUILD_MAP_KEY,
            vec![cp(pfx_b), c32(pfx_bal_len), cp(to_p), cp(tk)],
        ),
        call(
            r_st,
            H_READ_U256_CHECKED,
            vec![cp(tk), c32(bal_klen), cp(tb)],
        ),
        bin(r_err, BinaryOp::Ne, U8, cp(r_st), c8(u64::from(STATUS_OK))),
        cond(r_err, sf_arm.clone(), Vec::new()),
        call(add_ok, H_U256_ADD, vec![cp(tb), cp(shares_p), cp(tb)]),
        cond(add_ok, Vec::new(), ovf_arm),
    ];

    let write_balances_arm = vec![
        call(unit, H_WRITE, vec![cp(fk), c32(bal_klen), cp(fb), c32(32)]),
        call(unit, H_WRITE, vec![cp(tk), c32(bal_klen), cp(tb), c32(32)]),
    ];

    let inner_tb = vec![
        set(has_allow_wr, Operand::Constant(Ty::Bool, 0)),
        call(
            self_spend,
            H_BYTES_EQ,
            vec![cp(in_ref), cp(from_p), c32(20)],
        ),
        cond(self_spend, Vec::new(), check_allow_arm),
        // Read and check `from` balance.
        Statement::Assign(pfx_b, Rvalue::StaticPointer(ST_PFX_BALANCE)),
        call(
            unit,
            H_BUILD_MAP_KEY,
            vec![cp(pfx_b), c32(pfx_bal_len), cp(from_p), cp(fk)],
        ),
        call(
            r_st,
            H_READ_U256_CHECKED,
            vec![cp(fk), c32(bal_klen), cp(fb)],
        ),
        bin(r_err, BinaryOp::Ne, U8, cp(r_st), c8(u64::from(STATUS_OK))),
        cond(r_err, sf_arm, Vec::new()),
        call(sub_ok, H_U256_SUB, vec![cp(fb), cp(shares_p), cp(fb)]),
        cond(sub_ok, Vec::new(), ins_bal),
        // Check `to` balance when `from != to`.
        call(same_ft, H_BYTES_EQ, vec![cp(from_p), cp(to_p), c32(20)]),
        cond(same_ft, Vec::new(), check_to_arm),
        // Commit writes only after every check passed.
        cond(
            has_allow_wr,
            vec![call(
                unit,
                H_WRITE,
                vec![cp(ak), c32(allow_klen), cp(ab), c32(32)],
            )],
            Vec::new(),
        ),
        cond(same_ft, Vec::new(), write_balances_arm),
    ];

    let inner_fb = vec![Statement::WithStorage(tb, Ty::Term(2), inner_tb)];
    let inner_ab = vec![Statement::WithStorage(fb, Ty::Term(2), inner_fb)];
    let inner_tk = vec![Statement::WithStorage(ab, Ty::Term(2), inner_ab)];
    let inner_fk = vec![Statement::WithStorage(tk, Ty::Term(1), inner_tk)];
    let inner_ak = vec![Statement::WithStorage(fk, Ty::Term(1), inner_fk)];

    let mut body = require_len(1, 92, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        ptr_off(from_p, in_ref, 20),
        ptr_off(to_p, in_ref, 40),
        ptr_off(shares_p, in_ref, 60),
        call(z_c, H_IS_ZERO, vec![cp(in_ref), c32(20)]),
        cond(z_c, zero_arm.clone(), Vec::new()),
        call(z_f, H_IS_ZERO, vec![cp(from_p), c32(20)]),
        cond(z_f, zero_arm.clone(), Vec::new()),
        call(z_t, H_IS_ZERO, vec![cp(to_p), c32(20)]),
        cond(z_t, zero_arm, Vec::new()),
        Statement::WithStorage(ak, Ty::Term(0), inner_ak),
    ]);
    body.extend(ret_status(0, in_ref, STATUS_OK, p64, desc));
    b.build(ID_TRANSFER_FROM, "c_transfer_from", U64, body)
}

fn build_supply_delta_entry(
    id: u64,
    name: &str,
    is_mint: bool,
    pfx_bal_len: u64,
    k_sup_len: u64,
) -> Function {
    // Wire: account[20] || shares[32] (52B)
    let bal_klen = pfx_bal_len + 20;
    let mut b = FnBuilder::new(
        vec![U32, U32],
        vec![
            Term::Named(TY_BUF_64, Vec::new()),
            Term::Named(TY_BUF_32, Vec::new()),
        ],
    );
    let [bad, addr_z, r_err, ok_bal, ok_sup] = b.locals(Ty::Bool);
    let [in_ref, shares_p, pfx_p, sup_k, bal_k, bal_buf, sup_buf] = b.locals(Ty::RawPointer);
    let (r_st, unit) = (b.local(U8), b.local(Ty::Unit));
    let [p64, desc] = b.locals(U64);

    let zero_arm = ret_status(0, in_ref, ERR_ZERO_ADDRESS, p64, desc);
    let sf_arm = ret_status(0, in_ref, ERR_STORAGE_FAILURE, p64, desc);
    let bal_err = ret_status(
        0,
        in_ref,
        if is_mint {
            ERR_ARITHMETIC_OVERFLOW
        } else {
            ERR_INSUFFICIENT_BALANCE
        },
        p64,
        desc,
    );
    let sup_err = ret_status(0, in_ref, ERR_ARITHMETIC_OVERFLOW, p64, desc);
    let op_helper = if is_mint { H_U256_ADD } else { H_U256_SUB };

    let inner_sup = vec![
        Statement::Assign(pfx_p, Rvalue::StaticPointer(ST_PFX_BALANCE)),
        call(
            unit,
            H_BUILD_MAP_KEY,
            vec![cp(pfx_p), c32(pfx_bal_len), cp(in_ref), cp(bal_k)],
        ),
        call(
            r_st,
            H_READ_U256_CHECKED,
            vec![cp(bal_k), c32(bal_klen), cp(bal_buf)],
        ),
        bin(r_err, BinaryOp::Ne, U8, cp(r_st), c8(u64::from(STATUS_OK))),
        cond(r_err, sf_arm.clone(), Vec::new()),
        Statement::Assign(sup_k, Rvalue::StaticPointer(ST_K_TOTAL_SUPPLY)),
        call(
            r_st,
            H_READ_U256_CHECKED,
            vec![cp(sup_k), c32(k_sup_len), cp(sup_buf)],
        ),
        bin(r_err, BinaryOp::Ne, U8, cp(r_st), c8(u64::from(STATUS_OK))),
        cond(r_err, sf_arm, Vec::new()),
        call(
            ok_bal,
            op_helper,
            vec![cp(bal_buf), cp(shares_p), cp(bal_buf)],
        ),
        cond(ok_bal, Vec::new(), bal_err),
        call(
            ok_sup,
            op_helper,
            vec![cp(sup_buf), cp(shares_p), cp(sup_buf)],
        ),
        cond(ok_sup, Vec::new(), sup_err),
        call(
            unit,
            H_WRITE,
            vec![cp(bal_k), c32(bal_klen), cp(bal_buf), c32(32)],
        ),
        call(
            unit,
            H_WRITE,
            vec![cp(sup_k), c32(k_sup_len), cp(sup_buf), c32(32)],
        ),
    ];
    let inner_bal = vec![Statement::WithStorage(sup_buf, Ty::Term(1), inner_sup)];
    let inner_k = vec![Statement::WithStorage(bal_buf, Ty::Term(1), inner_bal)];

    let mut body = require_len(1, 52, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        ptr_off(shares_p, in_ref, 20),
        call(addr_z, H_IS_ZERO, vec![cp(in_ref), c32(20)]),
        cond(addr_z, zero_arm, Vec::new()),
        Statement::WithStorage(bal_k, Ty::Term(0), inner_k),
    ]);
    body.extend(ret_status(0, in_ref, STATUS_OK, p64, desc));
    b.build(id, name, U64, body)
}

// ============================================================================
// Lowering, validation, and VM execution harness
// ============================================================================

struct LoweredShareTokenSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    code_bytes: usize,
    function_count: usize,
    export_count: usize,
    static_count: usize,
    total_supply_klen: usize,
    balance_klen: usize,
    allowance_klen: usize,
    nonce_klen: usize,
}

fn build_lowered_share_token_slice() -> LoweredShareTokenSlice {
    let k_name = scalar_key(share_token::MODULE, "name");
    let k_symbol = scalar_key(share_token::MODULE, "symbol");
    let k_decimals = scalar_key(share_token::MODULE, "decimals");
    let k_total_supply = scalar_key(share_token::MODULE, "total_supply");

    let sample_bal = map_key(share_token::MODULE, "balance_of", &ALICE);
    let pfx_bal = sample_bal[..sample_bal.len() - 20].to_vec();
    let sample_nonce = map_key(share_token::MODULE, "nonces", &ALICE);
    let pfx_nonce = sample_nonce[..sample_nonce.len() - 20].to_vec();
    let sample_allow = pair_map_key(share_token::MODULE, "allowance", &ALICE, &BOB);
    let pfx_allow = sample_allow[..sample_allow.len() - 44].to_vec();

    // Verify prefix layouts match `storage_codec` byte-for-byte.
    let mut check_allow = pfx_allow.clone();
    check_allow.extend_from_slice(&ALICE);
    check_allow.extend_from_slice(&20u32.to_le_bytes());
    check_allow.extend_from_slice(&BOB);
    assert_eq!(check_allow, sample_allow);
    assert!(sample_bal.len() <= 64);
    assert!(sample_nonce.len() <= 64);
    assert!(sample_allow.len() <= 96);

    let mut declarations = vec![
        word_buf_decl(TY_BUF_32, "Buf32", 4),
        word_buf_decl(TY_BUF_64, "Buf64", 8),
        word_buf_decl(TY_BUF_96, "Buf96", 12),
    ];
    let static_specs: [(&str, &[u8]); 7] = [
        ("k_name", &k_name),
        ("k_symbol", &k_symbol),
        ("k_decimals", &k_decimals),
        ("k_total_supply", &k_total_supply),
        ("pfx_balance", &pfx_bal),
        ("pfx_allowance", &pfx_allow),
        ("pfx_nonces", &pfx_nonce),
    ];
    for (i, (label, bytes)) in static_specs.iter().enumerate() {
        let (t, s) =
            bytes_static_decls(TY_KEY_BASE + i as u64, ST_KEY_BASE + i as u64, label, bytes);
        declarations.extend([t, s]);
    }

    let pfx_bal_len = pfx_bal.len() as u64;
    let pfx_allow_len = pfx_allow.len() as u64;
    let pfx_nonce_len = pfx_nonce.len() as u64;

    let program = MirProgram {
        functions: vec![
            // 18 roots
            build_meta_getter(ID_NAME, "c_name", ST_K_NAME, k_name.len() as u64),
            build_meta_getter(ID_SYMBOL, "c_symbol", ST_K_SYMBOL, k_symbol.len() as u64),
            build_decimals_getter(k_decimals.len() as u64),
            build_total_supply_getter(k_total_supply.len() as u64),
            build_addr_u256_getter(ID_BALANCE_OF, "c_balance_of", ST_PFX_BALANCE, pfx_bal_len),
            build_allowance_getter(pfx_allow_len),
            build_addr_u256_getter(ID_NONCE, "c_nonce", ST_PFX_NONCES, pfx_nonce_len),
            build_initialize_entry(
                k_name.len() as u64,
                k_symbol.len() as u64,
                k_decimals.len() as u64,
                k_total_supply.len() as u64,
            ),
            build_meta_setter(ID_SET_NAME, "c_set_name", ST_K_NAME, k_name.len() as u64),
            build_meta_setter(
                ID_SET_SYMBOL,
                "c_set_symbol",
                ST_K_SYMBOL,
                k_symbol.len() as u64,
            ),
            build_delegate_entry(ID_APPROVE, "c_approve", H_SET_ALLOWANCE),
            build_delegate_entry(ID_SET_ALLOWANCE, "c_set_allowance", H_SET_ALLOWANCE),
            build_transfer_entry(),
            build_share_move(pfx_bal_len),
            build_transfer_from_entry(pfx_bal_len, pfx_allow_len),
            build_supply_delta_entry(
                ID_CREATE_SHARES,
                "c_create_shares",
                true,
                pfx_bal_len,
                k_total_supply.len() as u64,
            ),
            build_supply_delta_entry(
                ID_DELETE_SHARES,
                "c_delete_shares",
                false,
                pfx_bal_len,
                k_total_supply.len() as u64,
            ),
            build_delegate_entry(ID_NEXT_NONCE, "c_next_nonce", H_NEXT_NONCE),
            build_delegate_entry(ID_CONSUME_NONCE, "c_consume_nonce", H_NEXT_NONCE),
            // Remaining helpers
            build_zero_bytes_helper(),
            build_copy_bytes_helper(),
            build_bytes_is_zero_helper(),
            build_bytes_eq_helper(),
            build_read_le_u32_helper(),
            build_map_key_helper(),
            build_pair_map_key_helper(),
            build_u256_is_max_helper(),
            build_u256_checked_add_helper(),
            build_u256_checked_sub_helper(),
            build_u256_checked_inc_helper(),
            build_read_u256_or_zero_helper(),
            build_read_u256_checked_helper(),
            build_write_bytes_helper(),
            build_set_allowance_helper(pfx_allow_len),
            build_next_nonce_helper(pfx_nonce_len),
        ],
        declarations,
        roots: (1..=18).collect(),
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("Morpho share_token MIR lowers");
    assert_eq!(lowered.entry_points, (0..18).collect::<Vec<u32>>());

    let exports = [
        (SEL_NAME, FN_NAME, true),
        (SEL_SYMBOL, FN_SYMBOL, true),
        (SEL_DECIMALS, FN_DECIMALS, true),
        (SEL_TOTAL_SUPPLY, FN_TOTAL_SUPPLY, true),
        (SEL_BALANCE_OF, FN_BALANCE_OF, true),
        (SEL_ALLOWANCE, FN_ALLOWANCE, true),
        (SEL_NONCE, FN_NONCE, true),
        (SEL_INITIALIZE, FN_INITIALIZE, false),
        (SEL_SET_NAME, FN_SET_NAME, false),
        (SEL_SET_SYMBOL, FN_SET_SYMBOL, false),
        (SEL_APPROVE, FN_APPROVE, false),
        (SEL_SET_ALLOWANCE, FN_SET_ALLOWANCE, false),
        (SEL_TRANSFER, FN_TRANSFER, false),
        (SEL_TRANSFER_FROM, FN_TRANSFER_FROM, false),
        (SEL_CREATE_SHARES, FN_CREATE_SHARES, false),
        (SEL_DELETE_SHARES, FN_DELETE_SHARES, false),
        (SEL_NEXT_NONCE, FN_NEXT_NONCE, false),
        (SEL_CONSUME_NONCE, FN_CONSUME_NONCE, false),
    ];
    lowered.image.exports = exports
        .iter()
        .map(|&(selector_id, func_idx, is_view)| ExportEntry {
            selector_id,
            func_idx,
            flags: if is_view { EXPORT_FLAG_VIEW_V1 } else { 0 },
        })
        .collect();

    let bytecode = lowered.encode();
    let validated = vm_interp::validate_bytecode(&bytecode)
        .expect("share_token .rvm must pass vm_interp::validate_bytecode");
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("share_token .rvm must pass vm_interp::validate_bytecode_manifest_free");
    assert_eq!(validated.exports().len(), 18);

    for (sel, fidx, is_view) in exports {
        let got = resolve_export_selector(validated.exports(), sel, is_view)
            .expect("selector must resolve in EXPORTS");
        assert_eq!(got.func_idx, fidx);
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
    LoweredShareTokenSlice {
        bytecode,
        program_id,
        code_bytes: lowered.image.code.len(),
        function_count: lowered.image.functions.len(),
        export_count: lowered.image.exports.len(),
        static_count: lowered.image.statics.len(),
        total_supply_klen: k_total_supply.len(),
        balance_klen: sample_bal.len(),
        allowance_klen: sample_allow.len(),
        nonce_klen: sample_nonce.len(),
    }
}

fn decode_wire(b: &[u8]) -> VaultResult<&[u8]> {
    assert!(!b.is_empty(), "wire payload must include status tag");
    if b[0] == STATUS_OK {
        return Ok(&b[1..]);
    }
    assert_eq!(b.len(), 1, "error wire payload must be 1 byte");
    Err(match b[0] {
        ERR_INVALID_INPUT => VaultError::InvalidInput,
        ERR_ZERO_ADDRESS => VaultError::ZeroAddress,
        ERR_INSUFFICIENT_BALANCE => VaultError::InsufficientBalance,
        ERR_INSUFFICIENT_ALLOWANCE => VaultError::InsufficientAllowance,
        ERR_ARITHMETIC_OVERFLOW => VaultError::ArithmeticOverflow,
        ERR_STORAGE_FAILURE => VaultError::StorageFailure,
        other => panic!("unexpected wire error tag {other}"),
    })
}

fn decode_u256_be(b: &[u8]) -> VaultResult<U256> {
    let raw: [u8; 32] = decode_wire(b)?
        .try_into()
        .expect("explicit 32-byte BE U256 output");
    Ok(U256::from_be_bytes(raw))
}

fn enc_initialize(name: &[u8], symbol: &[u8], decimals: u8, supply: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + name.len() + 4 + symbol.len() + 33);
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&(symbol.len() as u32).to_le_bytes());
    out.extend_from_slice(symbol);
    out.push(decimals);
    out.extend_from_slice(&supply.to_be_bytes());
    out
}

fn enc_pair(a: Address, b: Address) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&a);
    out.extend_from_slice(&b);
    out
}

fn enc_addr_u256(a: Address, v: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(&a);
    out.extend_from_slice(&v.to_be_bytes());
    out
}

fn enc_pair_u256(a: Address, b: Address, v: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(72);
    out.extend_from_slice(&a);
    out.extend_from_slice(&b);
    out.extend_from_slice(&v.to_be_bytes());
    out
}

fn enc_transfer_from(caller: Address, from: Address, to: Address, v: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(92);
    out.extend_from_slice(&caller);
    out.extend_from_slice(&from);
    out.extend_from_slice(&to);
    out.extend_from_slice(&v.to_be_bytes());
    out
}

fn run_vm(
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
    .map_err(|e| (e.code(), 0))?;
    match interp.run(host, u64::MAX) {
        Ok(ExitReason::Return(desc)) => {
            let meter: &GasMeter = &interp.gas;
            assert_eq!(meter.consumed() + meter.remaining(), budget);
            let out = copy_return_bytes_from_guest(desc, &interp.memory)
                .map_err(|_| (ErrorCode::OutOfBounds, meter.consumed()))?;
            Ok((out, meter.consumed()))
        }
        Err(RunError::Trap(e)) => Err((e.code(), interp.gas.consumed())),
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
    match run_vm(bytecode, host, entry_fn, raw_input, budget) {
        Ok((ret, gas)) => {
            if ret[0] == STATUS_OK {
                let mut cs = host.take_change_set(&ret);
                if let Err(code) = host.commit_storage_changes(&mut cs) {
                    host.finish_vm_failure(code);
                    return Err((code, gas));
                }
                host.finish_change_set(&cs);
            } else {
                // Logical revert: ensure no uncommitted mutations are applied.
                let cs = host.take_change_set(&ret);
                assert!(
                    cs.storage_changes.is_empty(),
                    "logical failure must not stage storage writes"
                );
            }
            Ok((ret, gas))
        }
        Err((code, gas)) => {
            host.finish_vm_failure(code);
            Err((code, gas))
        }
    }
}

struct Harness {
    slice: LoweredShareTokenSlice,
    kv: Rc<RefCell<KvState>>,
    view: NamespacedKvView,
}

impl Harness {
    fn new(slice: LoweredShareTokenSlice) -> Self {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let view = NamespacedKvView {
            kv: kv.clone(),
            program_id: slice.program_id,
        };
        Self { slice, kv, view }
    }

    fn host(&self, view_mode: bool) -> NearHost<TestNearBackend> {
        NearHost::new(
            TestNearBackend {
                kv: self.kv.clone(),
            },
            self.slice.program_id,
            view_mode,
        )
    }

    fn view_raw(&self, f: u32, input: &[u8]) -> Result<(Vec<u8>, Gas), (ErrorCode, Gas)> {
        let mut h = self.host(true);
        run_vm(&self.slice.bytecode, &mut h, f, input, VM_GAS_BUDGET)
    }

    fn get_name(&self) -> Vec<u8> {
        let (b, _) = self.view_raw(FN_NAME, &[]).unwrap();
        decode_wire(&b).unwrap().to_vec()
    }

    fn get_symbol(&self) -> Vec<u8> {
        let (b, _) = self.view_raw(FN_SYMBOL, &[]).unwrap();
        decode_wire(&b).unwrap().to_vec()
    }

    fn get_decimals(&self) -> u8 {
        let (b, _) = self.view_raw(FN_DECIMALS, &[]).unwrap();
        let p = decode_wire(&b).unwrap();
        assert_eq!(p.len(), 1);
        p[0]
    }

    fn get_total_supply(&self) -> U256 {
        let (b, _) = self.view_raw(FN_TOTAL_SUPPLY, &[]).unwrap();
        decode_u256_be(&b).unwrap()
    }

    fn get_balance_of(&self, a: Address) -> U256 {
        let (b, _) = self.view_raw(FN_BALANCE_OF, &a).unwrap();
        decode_u256_be(&b).unwrap()
    }

    fn get_allowance(&self, owner: Address, spender: Address) -> U256 {
        let (b, _) = self
            .view_raw(FN_ALLOWANCE, &enc_pair(owner, spender))
            .unwrap();
        decode_u256_be(&b).unwrap()
    }

    fn get_nonce(&self, owner: Address) -> U256 {
        let (b, _) = self.view_raw(FN_NONCE, &owner).unwrap();
        decode_u256_be(&b).unwrap()
    }

    fn call_unit(&self, f: u32, input: &[u8]) -> VaultResult<()> {
        let mut h = self.host(false);
        let (ret, _) =
            exec_mutating_on_host(&self.slice.bytecode, &mut h, f, input, VM_GAS_BUDGET).unwrap();
        decode_wire(&ret).map(|p| assert!(p.is_empty()))
    }

    fn call_u256(&self, f: u32, input: &[u8]) -> VaultResult<U256> {
        let mut h = self.host(false);
        let (ret, _) =
            exec_mutating_on_host(&self.slice.bytecode, &mut h, f, input, VM_GAS_BUDGET).unwrap();
        decode_u256_be(&ret)
    }

    fn assert_storage_parity(&self, oracle: &MemoryStorage) {
        assert_eq!(
            self.view.snapshot_morpho(),
            oracle_map(oracle),
            "VM storage must match native share_token oracle byte-for-byte"
        );
    }

    fn assert_all_getters_match(&self, oracle: &MemoryStorage, addrs: &[Address]) {
        assert_eq!(self.get_name(), share_token::name(oracle));
        assert_eq!(self.get_symbol(), share_token::symbol(oracle));
        assert_eq!(self.get_decimals(), share_token::decimals(oracle));
        let supply_check = share_token::total_supply;
        assert_eq!(self.get_total_supply(), supply_check(oracle));
        for &a in addrs {
            assert_eq!(self.get_balance_of(a), share_token::balance_of(oracle, a));
            assert_eq!(self.get_nonce(a), share_token::nonce(oracle, a));
            for &b in addrs {
                assert_eq!(
                    self.get_allowance(a, b),
                    share_token::allowance(oracle, a, b)
                );
            }
        }
    }
}

fn expected_read_delta(key_lens: &[usize]) -> Gas {
    let sched = GasSchedule::v1();
    let limits = ResourceLimits::default_limits();
    let ow = words32(32 + limits.max_storage_value_bytes);
    let (cold, warm) = (sched.storage_read(false), sched.storage_read(true));
    key_lens
        .iter()
        .map(|&len| {
            let kw = words32(len as u64);
            (cold.base + cold.per_32b_input * kw + cold.per_32b_output * ow)
                - (warm.base + warm.per_32b_input * kw + warm.per_32b_output * ow)
        })
        .sum()
}

/// Constructs an explicit full-width 256-bit value spanning all 4 64-bit limbs.
fn u256_limbs(l0: u64, l1: u64, l2: u64, l3: u64) -> U256 {
    let mut raw = [0u8; 32];
    raw[0..8].copy_from_slice(&l0.to_be_bytes());
    raw[8..16].copy_from_slice(&l1.to_be_bytes());
    raw[16..24].copy_from_slice(&l2.to_be_bytes());
    raw[24..32].copy_from_slice(&l3.to_be_bytes());
    U256::from_be_bytes(raw)
}

// ============================================================================
// Differential tests
// ============================================================================

#[test]
fn share_token_metadata_init_and_getters_parity() {
    let h = Harness::new(build_lowered_share_token_slice());
    let mut oracle = MemoryStorage::new();
    let addrs = [ALICE, BOB, SPENDER];

    // 1. Uninitialized defaults.
    h.assert_all_getters_match(&oracle, &addrs);
    h.assert_storage_parity(&oracle);

    // 2. Hostile initialize inputs (empty or > MAX_ACTION_BYTES) reject atomically before writes.
    let over_max = "X".repeat(MAX_ACTION_BYTES + 1);
    for (n, s) in [
        ("", "mvUSDC"),
        ("Morpho", ""),
        (over_max.as_str(), "mvUSDC"),
        ("Morpho", over_max.as_str()),
    ] {
        let vm_res = h.call_unit(
            FN_INITIALIZE,
            &enc_initialize(n.as_bytes(), s.as_bytes(), 18, U256::from_u64(42)),
        );
        let or_res = share_token::initialize(&mut oracle, n, s, 18, U256::from_u64(42));
        assert_eq!(vm_res, Err(VaultError::InvalidInput));
        assert_eq!(vm_res, or_res);
        h.assert_storage_parity(&oracle);
    }

    // 3. Valid initialize with full-width 256-bit initial supply (all 4 limbs non-zero).
    let init_supply = u256_limbs(
        0x0123_4567_89AB_CDEF,
        0xFEDC_BA98_7654_3210,
        0xCAFE_BABE_DEAD_BEEF,
        0x0000_0000_FFFF_FFFF,
    );
    assert_eq!(
        h.call_unit(
            FN_INITIALIZE,
            &enc_initialize(b"Morpho Vault V2 Shares", b"mvV2", 18, init_supply)
        ),
        share_token::initialize(
            &mut oracle,
            "Morpho Vault V2 Shares",
            "mvV2",
            18,
            init_supply
        )
    );
    assert_eq!(h.get_total_supply(), init_supply);
    h.assert_all_getters_match(&oracle, &addrs);
    h.assert_storage_parity(&oracle);

    // 4. set_name / set_symbol: exact boundary lengths (1 and MAX_ACTION_BYTES) and invalid bounds.
    let max_name = "N".repeat(MAX_ACTION_BYTES);
    let max_sym = "S".repeat(MAX_ACTION_BYTES);
    assert_eq!(
        h.call_unit(FN_SET_NAME, b""),
        share_token::set_name(&mut oracle, "")
    );
    assert_eq!(
        h.call_unit(FN_SET_NAME, over_max.as_bytes()),
        share_token::set_name(&mut oracle, &over_max)
    );
    assert_eq!(
        h.call_unit(FN_SET_SYMBOL, b""),
        share_token::set_symbol(&mut oracle, "")
    );
    assert_eq!(
        h.call_unit(FN_SET_SYMBOL, over_max.as_bytes()),
        share_token::set_symbol(&mut oracle, &over_max)
    );
    assert_eq!(
        h.call_unit(FN_SET_NAME, max_name.as_bytes()),
        share_token::set_name(&mut oracle, &max_name)
    );
    assert_eq!(
        h.call_unit(FN_SET_SYMBOL, max_sym.as_bytes()),
        share_token::set_symbol(&mut oracle, &max_sym)
    );
    assert_eq!(h.get_name(), max_name.as_bytes());
    assert_eq!(h.get_symbol(), max_sym.as_bytes());
    h.assert_storage_parity(&oracle);

    assert_eq!(
        h.call_unit(FN_SET_NAME, b"A"),
        share_token::set_name(&mut oracle, "A")
    );
    assert_eq!(
        h.call_unit(FN_SET_SYMBOL, b"B"),
        share_token::set_symbol(&mut oracle, "B")
    );
    // Multi-byte UTF-8 metadata and boundary decimals (0, 6, 255).
    for (dec, name, sym) in [
        (0u8, "Morpho € Vault", "mv€"),
        (6u8, "USDC Vault", "mvUSDC"),
        (255u8, "MaxDec", "MD"),
    ] {
        assert_eq!(
            h.call_unit(
                FN_INITIALIZE,
                &enc_initialize(name.as_bytes(), sym.as_bytes(), dec, init_supply)
            ),
            share_token::initialize(&mut oracle, name, sym, dec, init_supply)
        );
        assert_eq!(h.get_decimals(), dec);
        h.assert_all_getters_match(&oracle, &addrs);
        h.assert_storage_parity(&oracle);
    }
}

#[test]
fn share_token_mint_burn_transfer_allowance_and_full_u256_extremes() {
    let h = Harness::new(build_lowered_share_token_slice());
    let mut oracle = MemoryStorage::new();
    let addrs = [ALICE, BOB, CAROL, SPENDER, ZERO_ADDR];

    // Full-width U256 values exercising carries/borrows across every 64-bit limb boundary.
    let big_a = u256_limbs(
        0x7FFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFE,
    );
    let cross_carry = u256_limbs(0, 0, 0, 5);
    let big_b = u256_limbs(
        0x4000_0000_0000_0000,
        0x0000_0000_0000_0001,
        0x8000_0000_0000_0000,
        0x0000_0000_0000_0003,
    );

    // Mint full-width shares and cross-limb addition.
    assert_eq!(
        h.call_unit(FN_CREATE_SHARES, &enc_addr_u256(ALICE, big_a)),
        share_token::create_shares(&mut oracle, ALICE, big_a)
    );
    assert_eq!(
        h.call_unit(FN_CREATE_SHARES, &enc_addr_u256(ALICE, cross_carry)),
        share_token::create_shares(&mut oracle, ALICE, cross_carry)
    );
    let alice_expected = big_a.checked_add(cross_carry).unwrap();
    assert_eq!(h.get_balance_of(ALICE), alice_expected);
    assert_eq!(h.get_total_supply(), alice_expected);
    h.assert_storage_parity(&oracle);

    // Zero mint / zero burn are valid no-op value updates.
    assert_eq!(
        h.call_unit(FN_CREATE_SHARES, &enc_addr_u256(BOB, U256::ZERO)),
        share_token::create_shares(&mut oracle, BOB, U256::ZERO)
    );
    assert_eq!(
        h.call_unit(FN_DELETE_SHARES, &enc_addr_u256(BOB, U256::ZERO)),
        share_token::delete_shares(&mut oracle, BOB, U256::ZERO)
    );
    h.assert_storage_parity(&oracle);

    // Direct transfer: finite full-width, zero transfer, self-transfer (within and above balance).
    assert_eq!(
        h.call_unit(FN_TRANSFER, &enc_pair_u256(ALICE, BOB, big_b)),
        share_token::transfer(&mut oracle, ALICE, BOB, big_b)
    );
    assert_eq!(
        h.call_unit(FN_TRANSFER, &enc_pair_u256(ALICE, BOB, U256::ZERO)),
        share_token::transfer(&mut oracle, ALICE, BOB, U256::ZERO)
    );
    assert_eq!(
        h.call_unit(FN_TRANSFER, &enc_pair_u256(BOB, BOB, big_b)),
        share_token::transfer(&mut oracle, BOB, BOB, big_b)
    );
    // Self-transfer on unset CAROL with 0 shares must NOT materialize a storage slot.
    assert_eq!(
        h.call_unit(FN_TRANSFER, &enc_pair_u256(CAROL, CAROL, U256::ZERO)),
        share_token::transfer(&mut oracle, CAROL, CAROL, U256::ZERO)
    );
    // Self-transfer exceeding balance fails with InsufficientBalance.
    let too_much = big_b.checked_add(U256::ONE).unwrap();
    assert_eq!(
        h.call_unit(FN_TRANSFER, &enc_pair_u256(BOB, BOB, too_much)),
        share_token::transfer(&mut oracle, BOB, BOB, too_much)
    );
    h.assert_all_getters_match(&oracle, &addrs);
    h.assert_storage_parity(&oracle);

    // Approve & set_allowance (including zero spender allowed by Morpho Vault V2, and U256::MAX).
    assert_eq!(
        h.call_unit(FN_APPROVE, &enc_pair_u256(ALICE, ZERO_ADDR, U256::ONE)),
        share_token::approve(&mut oracle, ALICE, ZERO_ADDR, U256::ONE)
    );
    let finite_allow = u256_limbs(0x1000_0000_0000_0000, 0, 0, 0x0000_0000_0000_0010);
    assert_eq!(
        h.call_unit(FN_APPROVE, &enc_pair_u256(ALICE, SPENDER, finite_allow)),
        share_token::approve(&mut oracle, ALICE, SPENDER, finite_allow)
    );
    let spend_part = u256_limbs(
        0x0FFF_FFFF_FFFF_FFFF,
        u64::MAX,
        u64::MAX,
        0xFFFF_FFFF_FFFF_FFFF,
    );
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, ALICE, CAROL, spend_part)
        ),
        share_token::transfer_from(&mut oracle, SPENDER, ALICE, CAROL, spend_part)
    );
    // Exact finite allowance remainder (cross-limb borrow check): 0x11.
    assert_eq!(h.get_allowance(ALICE, SPENDER), U256::from_u64(0x11));

    // Self-transfer_from by finite spender STILL decrements allowance while leaving balances unchanged!
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, ALICE, ALICE, U256::from_u64(7))
        ),
        share_token::transfer_from(&mut oracle, SPENDER, ALICE, ALICE, U256::from_u64(7))
    );
    assert_eq!(h.get_allowance(ALICE, SPENDER), U256::from_u64(0x0A));

    // Self-spend (`caller == from`) bypasses allowance even when allowance == 0.
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(CAROL, CAROL, BOB, U256::from_u64(123))
        ),
        share_token::transfer_from(&mut oracle, CAROL, CAROL, BOB, U256::from_u64(123))
    );

    // Infinite allowance (`U256::MAX`) via `set_allowance` is never decremented (including self-transfer & zero).
    assert_eq!(
        h.call_unit(FN_SET_ALLOWANCE, &enc_pair_u256(BOB, SPENDER, U256::MAX)),
        share_token::set_allowance(&mut oracle, BOB, SPENDER, U256::MAX)
    );
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, BOB, BOB, U256::from_u64(5))
        ),
        share_token::transfer_from(&mut oracle, SPENDER, BOB, BOB, U256::from_u64(5))
    );
    assert_eq!(h.get_allowance(BOB, SPENDER), U256::MAX);
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, BOB, CAROL, U256::ZERO)
        ),
        share_token::transfer_from(&mut oracle, SPENDER, BOB, CAROL, U256::ZERO)
    );
    assert_eq!(h.get_allowance(BOB, SPENDER), U256::MAX);
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, BOB, CAROL, big_b)
        ),
        share_token::transfer_from(&mut oracle, SPENDER, BOB, CAROL, big_b)
    );
    assert_eq!(h.get_allowance(BOB, SPENDER), U256::MAX);

    // Exact finite allowance drain to zero, zero-value transfer_from, then 1-wei spend fails.
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, ALICE, CAROL, U256::ZERO)
        ),
        share_token::transfer_from(&mut oracle, SPENDER, ALICE, CAROL, U256::ZERO)
    );
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, ALICE, CAROL, U256::from_u64(0x0A))
        ),
        share_token::transfer_from(&mut oracle, SPENDER, ALICE, CAROL, U256::from_u64(0x0A))
    );
    assert_eq!(h.get_allowance(ALICE, SPENDER), U256::ZERO);
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, ALICE, CAROL, U256::ONE)
        ),
        share_token::transfer_from(&mut oracle, SPENDER, ALICE, CAROL, U256::ONE)
    );
    // Overwrite infinite allowance back to zero via `approve`.
    assert_eq!(
        h.call_unit(FN_APPROVE, &enc_pair_u256(BOB, SPENDER, U256::ZERO)),
        share_token::approve(&mut oracle, BOB, SPENDER, U256::ZERO)
    );
    assert_eq!(h.get_allowance(BOB, SPENDER), U256::ZERO);

    // Delete (burn) shares with cross-limb borrow.
    assert_eq!(
        h.call_unit(FN_DELETE_SHARES, &enc_addr_u256(CAROL, spend_part)),
        share_token::delete_shares(&mut oracle, CAROL, spend_part)
    );
    h.assert_all_getters_match(&oracle, &addrs);
    h.assert_storage_parity(&oracle);

    // Exact U256::MAX mint ceiling & full burn back to zero (explicit 32-byte BE output decoding).
    let h_max = Harness::new(build_lowered_share_token_slice());
    let mut oracle_max = MemoryStorage::new();
    let max_minus_1 = U256::MAX.checked_sub(U256::ONE).unwrap();
    assert_eq!(
        h_max.call_unit(FN_CREATE_SHARES, &enc_addr_u256(ALICE, max_minus_1)),
        share_token::create_shares(&mut oracle_max, ALICE, max_minus_1)
    );
    assert_eq!(
        h_max.call_unit(FN_CREATE_SHARES, &enc_addr_u256(ALICE, U256::ONE)),
        share_token::create_shares(&mut oracle_max, ALICE, U256::ONE)
    );
    let (raw_bal, _) = h_max.view_raw(FN_BALANCE_OF, &ALICE).unwrap();
    assert_eq!(decode_wire(&raw_bal).unwrap(), &[0xFFu8; 32]);
    assert_eq!(h_max.get_total_supply(), U256::MAX);
    // +1 past U256::MAX fails atomically.
    assert_eq!(
        h_max.call_unit(FN_CREATE_SHARES, &enc_addr_u256(ALICE, U256::ONE)),
        share_token::create_shares(&mut oracle_max, ALICE, U256::ONE)
    );
    // Burn entire U256::MAX back to exact U256::ZERO.
    assert_eq!(
        h_max.call_unit(FN_DELETE_SHARES, &enc_addr_u256(ALICE, U256::MAX)),
        share_token::delete_shares(&mut oracle_max, ALICE, U256::MAX)
    );
    assert_eq!(h_max.get_balance_of(ALICE), U256::ZERO);
    assert_eq!(h_max.get_total_supply(), U256::ZERO);
    h_max.assert_storage_parity(&oracle_max);
}

#[test]
fn share_token_nonces_and_u256_max_overflow_parity() {
    let mut h = Harness::new(build_lowered_share_token_slice());
    let mut oracle = MemoryStorage::new();

    // Sequential next_nonce & consume_nonce starting from 0.
    assert_eq!(h.get_nonce(ALICE), U256::ZERO);
    assert_eq!(
        h.call_u256(FN_NEXT_NONCE, &ALICE),
        share_token::next_nonce(&mut oracle, ALICE)
    );
    assert_eq!(
        h.call_u256(FN_CONSUME_NONCE, &ALICE),
        share_token::consume_nonce(&mut oracle, ALICE)
    );
    assert_eq!(h.get_nonce(ALICE), U256::from_u64(2));
    h.assert_storage_parity(&oracle);

    // Cross-limb carry: seed `0x00..00 || 0xFF..FF || 0xFF..FF || 0xFF..FF` -> increments limb 0!
    let k_nonce_bob = map_key(share_token::MODULE, "nonces", &BOB);
    let pre_carry = u256_limbs(0, u64::MAX, u64::MAX, u64::MAX);
    h.view.put(&k_nonce_bob, &pre_carry.to_be_bytes());
    oracle.put(&k_nonce_bob, &pre_carry.to_be_bytes());

    let vm_old = h.call_u256(FN_NEXT_NONCE, &BOB);
    let or_old = share_token::next_nonce(&mut oracle, BOB);
    assert_eq!(vm_old, Ok(pre_carry));
    assert_eq!(vm_old, or_old);
    assert_eq!(h.get_nonce(BOB), u256_limbs(1, 0, 0, 0));
    h.assert_storage_parity(&oracle);

    // Extreme U256::MAX nonce: both next_nonce and consume_nonce overflow atomically without mutating storage.
    let k_nonce_carol = map_key(share_token::MODULE, "nonces", &CAROL);
    h.view.put(&k_nonce_carol, &U256::MAX.to_be_bytes());
    oracle.put(&k_nonce_carol, &U256::MAX.to_be_bytes());

    assert_eq!(
        h.call_u256(FN_NEXT_NONCE, &CAROL),
        share_token::next_nonce(&mut oracle, CAROL)
    );
    assert_eq!(
        h.call_u256(FN_CONSUME_NONCE, &CAROL),
        share_token::consume_nonce(&mut oracle, CAROL)
    );
    assert_eq!(h.get_nonce(CAROL), U256::MAX);
    h.assert_storage_parity(&oracle);

    // Zero-address owner rejected.
    assert_eq!(
        h.call_u256(FN_NEXT_NONCE, &ZERO_ADDR),
        share_token::next_nonce(&mut oracle, ZERO_ADDR)
    );
    assert_eq!(
        h.call_u256(FN_CONSUME_NONCE, &ZERO_ADDR),
        share_token::consume_nonce(&mut oracle, ZERO_ADDR)
    );
    h.assert_storage_parity(&oracle);
}

#[test]
fn share_token_hostile_zero_addr_overflow_underflow_and_atomic_rollback() {
    let mut h = Harness::new(build_lowered_share_token_slice());
    let mut oracle = MemoryStorage::new();

    // Seed ALICE with `U256::MAX - 10`, BOB with `20`, total_supply = `U256::MAX - 5`
    // (deliberately near U256::MAX to trigger independent balance and supply overflow paths).
    let k_bal_a = map_key(share_token::MODULE, "balance_of", &ALICE);
    let k_bal_b = map_key(share_token::MODULE, "balance_of", &BOB);
    let k_sup = scalar_key(share_token::MODULE, "total_supply");
    let near_max = U256::MAX.checked_sub(U256::from_u64(10)).unwrap();
    let sup_near_max = U256::MAX.checked_sub(U256::from_u64(5)).unwrap();
    for (k, v) in [
        (&k_bal_a, near_max),
        (&k_bal_b, U256::from_u64(20)),
        (&k_sup, sup_near_max),
    ] {
        h.view.put(k, &v.to_be_bytes());
        oracle.put(k, &v.to_be_bytes());
    }
    assert_eq!(
        h.call_unit(FN_APPROVE, &enc_pair_u256(BOB, SPENDER, U256::from_u64(15))),
        share_token::approve(&mut oracle, BOB, SPENDER, U256::from_u64(15))
    );
    h.assert_storage_parity(&oracle);

    // 1. Hostile zero addresses across every mutator.
    assert_eq!(
        h.call_unit(FN_APPROVE, &enc_pair_u256(ZERO_ADDR, SPENDER, U256::ONE)),
        share_token::approve(&mut oracle, ZERO_ADDR, SPENDER, U256::ONE)
    );
    assert_eq!(
        h.call_unit(
            FN_SET_ALLOWANCE,
            &enc_pair_u256(ZERO_ADDR, SPENDER, U256::ONE)
        ),
        share_token::set_allowance(&mut oracle, ZERO_ADDR, SPENDER, U256::ONE)
    );
    assert_eq!(
        h.call_unit(FN_TRANSFER, &enc_pair_u256(ZERO_ADDR, BOB, U256::ONE)),
        share_token::transfer(&mut oracle, ZERO_ADDR, BOB, U256::ONE)
    );
    assert_eq!(
        h.call_unit(FN_TRANSFER, &enc_pair_u256(BOB, ZERO_ADDR, U256::ONE)),
        share_token::transfer(&mut oracle, BOB, ZERO_ADDR, U256::ONE)
    );
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(ZERO_ADDR, BOB, CAROL, U256::ONE)
        ),
        share_token::transfer_from(&mut oracle, ZERO_ADDR, BOB, CAROL, U256::ONE)
    );
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, ZERO_ADDR, CAROL, U256::ONE)
        ),
        share_token::transfer_from(&mut oracle, SPENDER, ZERO_ADDR, CAROL, U256::ONE)
    );
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, BOB, ZERO_ADDR, U256::ONE)
        ),
        share_token::transfer_from(&mut oracle, SPENDER, BOB, ZERO_ADDR, U256::ONE)
    );
    assert_eq!(
        h.call_unit(FN_CREATE_SHARES, &enc_addr_u256(ZERO_ADDR, U256::ONE)),
        share_token::create_shares(&mut oracle, ZERO_ADDR, U256::ONE)
    );
    assert_eq!(
        h.call_unit(FN_DELETE_SHARES, &enc_addr_u256(ZERO_ADDR, U256::ONE)),
        share_token::delete_shares(&mut oracle, ZERO_ADDR, U256::ONE)
    );

    // 2. Insufficient allowance, insufficient balance, and recipient overflow rollback in transfer_from.
    //    Allowance = 15, BOB balance = 20, ALICE balance = U256::MAX - 10.
    // 2a. Allowance insufficient (16 > 15):
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, BOB, CAROL, U256::from_u64(16))
        ),
        share_token::transfer_from(&mut oracle, SPENDER, BOB, CAROL, U256::from_u64(16))
    );
    // 2b. Allowance sufficient (15), recipient ALICE overflows (near_max + 11 > U256::MAX):
    //     MUST NOT decrement SPENDER's allowance or BOB's balance!
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, BOB, ALICE, U256::from_u64(11))
        ),
        share_token::transfer_from(&mut oracle, SPENDER, BOB, ALICE, U256::from_u64(11))
    );
    assert_eq!(h.get_allowance(BOB, SPENDER), U256::from_u64(15));
    assert_eq!(h.get_balance_of(BOB), U256::from_u64(20));

    // 2c. Direct transfer recipient overflow: BOB -> ALICE by 11 leaves both untouched.
    assert_eq!(
        h.call_unit(FN_TRANSFER, &enc_pair_u256(BOB, ALICE, U256::from_u64(11))),
        share_token::transfer(&mut oracle, BOB, ALICE, U256::from_u64(11))
    );
    // 2d. Direct transfer insufficient balance: BOB -> CAROL by 21.
    assert_eq!(
        h.call_unit(FN_TRANSFER, &enc_pair_u256(BOB, CAROL, U256::from_u64(21))),
        share_token::transfer(&mut oracle, BOB, CAROL, U256::from_u64(21))
    );
    // 2e. transfer_from insufficient balance when allowance >= shares:
    assert_eq!(
        h.call_unit(FN_APPROVE, &enc_pair_u256(BOB, SPENDER, U256::from_u64(50))),
        share_token::approve(&mut oracle, BOB, SPENDER, U256::from_u64(50))
    );
    assert_eq!(
        h.call_unit(
            FN_TRANSFER_FROM,
            &enc_transfer_from(SPENDER, BOB, CAROL, U256::from_u64(25))
        ),
        share_token::transfer_from(&mut oracle, SPENDER, BOB, CAROL, U256::from_u64(25))
    );
    assert_eq!(h.get_allowance(BOB, SPENDER), U256::from_u64(50));

    // 3. create_shares overflow:
    //    3a. balance fits (20 + 6 = 26) but total_supply overflows (U256::MAX - 5 + 6):
    //        MUST leave both BOB's balance and total_supply unchanged.
    assert_eq!(
        h.call_unit(FN_CREATE_SHARES, &enc_addr_u256(BOB, U256::from_u64(6))),
        share_token::create_shares(&mut oracle, BOB, U256::from_u64(6))
    );
    //    3b. balance itself overflows (U256::MAX - 10 + 11):
    assert_eq!(
        h.call_unit(FN_CREATE_SHARES, &enc_addr_u256(ALICE, U256::from_u64(11))),
        share_token::create_shares(&mut oracle, ALICE, U256::from_u64(11))
    );

    // 4. delete_shares underflow:
    //    4a. balance insufficient (21 > 20) -> InsufficientBalance.
    assert_eq!(
        h.call_unit(FN_DELETE_SHARES, &enc_addr_u256(BOB, U256::from_u64(21))),
        share_token::delete_shares(&mut oracle, BOB, U256::from_u64(21))
    );
    //    4b. balance sufficient (20 >= 10) while total_supply < 10 -> ArithmeticOverflow without mutating balance!
    h.view.put(&k_sup, &U256::from_u64(5).to_be_bytes());
    oracle.put(&k_sup, &U256::from_u64(5).to_be_bytes());
    let vm_del = h.call_unit(FN_DELETE_SHARES, &enc_addr_u256(BOB, U256::from_u64(10)));
    let or_del = share_token::delete_shares(&mut oracle, BOB, U256::from_u64(10));
    assert_eq!(vm_del, Err(VaultError::ArithmeticOverflow));
    assert_eq!(vm_del, or_del);
    assert_eq!(h.get_balance_of(BOB), U256::from_u64(20));
    assert_eq!(h.get_total_supply(), U256::from_u64(5));
    h.assert_storage_parity(&oracle);

    // 5. Mid-execution OutOfGas rollback on multi-write `initialize` (4 writes):
    //    Measure exact full initialize gas first on an isolated copy, then run with half budget
    //    so early writes stage into NearHost::pending_changes before trapping OutOfGas.
    let before_entries = h.kv.borrow().entries.clone();
    let init_payload = enc_initialize(b"RollbackVault", b"RBV", 18, U256::from_u64(999));
    let full_init_gas = {
        let probe_h = Harness::new(build_lowered_share_token_slice());
        let mut ph = probe_h.host(false);
        exec_mutating_on_host(
            &probe_h.slice.bytecode,
            &mut ph,
            FN_INITIALIZE,
            &init_payload,
            VM_GAS_BUDGET,
        )
        .unwrap()
        .1
    };
    {
        h.kv.borrow_mut().returned = None;
        h.kv.borrow_mut().failure = None;
        h.kv.borrow_mut().logs.clear();
        let mut oog_host = h.host(false);
        let oog = exec_mutating_on_host(
            &h.slice.bytecode,
            &mut oog_host,
            FN_INITIALIZE,
            &init_payload,
            full_init_gas / 2,
        )
        .unwrap_err();
        assert_eq!(oog.0, ErrorCode::OutOfGas);
        // Staged writes discarded; no value_return; no logs; canonical RVM-ERR 400 failure recorded.
        assert_eq!(h.kv.borrow().entries, before_entries);
        assert!(h.kv.borrow().returned.is_none());
        assert!(h.kv.borrow().logs.is_empty());
        assert_eq!(
            h.kv.borrow().failure.as_deref(),
            Some(b"RVM-ERR 400".as_slice())
        );
        // Drain change set to verify NearHost cleared all staged changes on finish_vm_failure.
        let cs = oog_host.take_change_set(&[]);
        assert!(cs.storage_changes.is_empty());
        assert!(cs.logs.is_empty());
    }

    // 5b. Mid-execution OutOfGas on 3-write `transfer_from` (allowance + from + to):
    //     run with `full_gas - 20_000` so early `STORAGE_WRITE` stages allowance before OOG fires,
    //     confirming allowance and both balances roll back atomically.
    let xf_payload = enc_transfer_from(SPENDER, BOB, CAROL, U256::from_u64(5));
    let full_xf_gas = {
        let probe_h = Harness::new(build_lowered_share_token_slice());
        probe_h.kv.borrow_mut().entries = before_entries.clone();
        let mut ph = probe_h.host(false);
        exec_mutating_on_host(
            &probe_h.slice.bytecode,
            &mut ph,
            FN_TRANSFER_FROM,
            &xf_payload,
            VM_GAS_BUDGET,
        )
        .unwrap()
        .1
    };
    {
        h.kv.borrow_mut().returned = None;
        h.kv.borrow_mut().failure = None;
        let mut oog_host = h.host(false);
        let oog = exec_mutating_on_host(
            &h.slice.bytecode,
            &mut oog_host,
            FN_TRANSFER_FROM,
            &xf_payload,
            full_xf_gas - 20_000,
        )
        .unwrap_err();
        assert_eq!(oog.0, ErrorCode::OutOfGas);
        assert_eq!(h.kv.borrow().entries, before_entries);
        assert!(h.kv.borrow().returned.is_none());
        assert_eq!(
            h.kv.borrow().failure.as_deref(),
            Some(b"RVM-ERR 400".as_slice())
        );
        assert!(oog_host.take_change_set(&[]).storage_changes.is_empty());
    }

    // 6. Host StorageFault on commit rolls back staged effects cleanly.
    {
        h.kv.borrow_mut().returned = None;
        h.kv.borrow_mut().failure = None;
        h.kv.borrow_mut().logs.clear();
        h.kv.borrow_mut().fail_storage_writes = true;
        let mut fail_host = h.host(false);
        let err = exec_mutating_on_host(
            &h.slice.bytecode,
            &mut fail_host,
            FN_SET_NAME,
            b"ShouldNotCommit",
            VM_GAS_BUDGET,
        )
        .unwrap_err();
        h.kv.borrow_mut().fail_storage_writes = false;
        assert_eq!(err.0, ErrorCode::StorageFault);
        assert_eq!(h.kv.borrow().entries, before_entries);
        assert!(h.kv.borrow().returned.is_none());
        assert!(h.kv.borrow().logs.is_empty());
        assert_eq!(
            h.kv.borrow().failure.as_deref(),
            Some(b"RVM-ERR 601".as_slice())
        );
    }

    // 7. NearHost savepoint/rollback_to discards staged multi-write changes atomically.
    {
        let mut sp_host = h.host(false);
        let mark = sp_host.savepoint();
        let (ret, _) = run_vm(
            &h.slice.bytecode,
            &mut sp_host,
            FN_INITIALIZE,
            &init_payload,
            VM_GAS_BUDGET,
        )
        .unwrap();
        assert_eq!(ret, vec![STATUS_OK]);
        sp_host.rollback_to(mark);
        let cs = sp_host.take_change_set(&[]);
        assert!(cs.storage_changes.is_empty());
        assert!(cs.logs.is_empty());
        assert_eq!(h.kv.borrow().entries, before_entries);
    }

    h.assert_storage_parity(&oracle);
}

#[test]
fn share_token_view_mode_malformed_inputs_and_corrupt_storage_parity() {
    let mut h = Harness::new(build_lowered_share_token_slice());
    let mut oracle = MemoryStorage::new();

    assert_eq!(
        h.call_unit(
            FN_INITIALIZE,
            &enc_initialize(b"Morpho", b"MRPH", 18, U256::from_u64(100))
        ),
        share_token::initialize(&mut oracle, "Morpho", "MRPH", 18, U256::from_u64(100))
    );
    assert_eq!(
        h.call_unit(FN_CREATE_SHARES, &enc_addr_u256(ALICE, U256::from_u64(50))),
        share_token::create_shares(&mut oracle, ALICE, U256::from_u64(50))
    );

    // 1. View-mode NearHost rejects every mutating entrypoint on STORAGE_WRITE with ReadOnlyMode.
    let mut_cases: &[(u32, Vec<u8>)] = &[
        (
            FN_INITIALIZE,
            enc_initialize(b"X", b"Y", 6, U256::from_u64(1)),
        ),
        (FN_SET_NAME, b"NewName".to_vec()),
        (FN_SET_SYMBOL, b"NEW".to_vec()),
        (FN_APPROVE, enc_pair_u256(ALICE, SPENDER, U256::ONE)),
        (FN_SET_ALLOWANCE, enc_pair_u256(ALICE, SPENDER, U256::ONE)),
        (FN_TRANSFER, enc_pair_u256(ALICE, BOB, U256::ONE)),
        (
            FN_TRANSFER_FROM,
            enc_transfer_from(ALICE, ALICE, BOB, U256::ONE),
        ),
        (FN_CREATE_SHARES, enc_addr_u256(ALICE, U256::ONE)),
        (FN_DELETE_SHARES, enc_addr_u256(ALICE, U256::ONE)),
        (FN_NEXT_NONCE, ALICE.to_vec()),
        (FN_CONSUME_NONCE, ALICE.to_vec()),
    ];
    for (func, payload) in mut_cases {
        let err = h.view_raw(*func, payload).unwrap_err();
        assert_eq!(err.0, ErrorCode::ReadOnlyMode, "fn {func} in view mode");
    }
    h.assert_storage_parity(&oracle);

    // 2. Malformed ABI inputs trap UserAbort without touching storage.
    let mut init_trailing = enc_initialize(b"A", b"B", 18, U256::ZERO);
    init_trailing.push(0xFF);
    let mut init_bad_nlen = vec![0u8; 40];
    init_bad_nlen[0..4].copy_from_slice(&100u32.to_le_bytes());
    let malformed: &[(u32, &[u8])] = &[
        (FN_NAME, &[0x01]),
        (FN_SYMBOL, &[0x01]),
        (FN_DECIMALS, &[0x01]),
        (FN_TOTAL_SUPPLY, &[0x01]),
        (FN_BALANCE_OF, &[0u8; 19]),
        (FN_ALLOWANCE, &[0u8; 39]),
        (FN_NONCE, &[0u8; 21]),
        (FN_INITIALIZE, &[0u8; 3]),
        (FN_INITIALIZE, &init_trailing),
        (FN_INITIALIZE, &init_bad_nlen),
        (FN_APPROVE, &[0u8; 71]),
        (FN_SET_ALLOWANCE, &[0u8; 73]),
        (FN_TRANSFER, &[0u8; 71]),
        (FN_TRANSFER_FROM, &[0u8; 91]),
        (FN_CREATE_SHARES, &[0u8; 51]),
        (FN_DELETE_SHARES, &[0u8; 53]),
        (FN_NEXT_NONCE, &[0u8; 19]),
        (FN_CONSUME_NONCE, &[0u8; 21]),
    ];
    for &(func, bad_in) in malformed {
        let mut host = h.host(false);
        let err = exec_mutating_on_host(&h.slice.bytecode, &mut host, func, bad_in, VM_GAS_BUDGET)
            .unwrap_err();
        assert_eq!(err.0, ErrorCode::UserAbort, "malformed input for fn {func}");
    }
    h.assert_storage_parity(&oracle);

    // 3. Corrupt storage slots: infallible getters default cleanly; checked mutators return StorageFailure.
    let k_dec = scalar_key(share_token::MODULE, "decimals");
    for bad_dec in [&[][..], &[18u8, 19u8][..]] {
        h.view.put(&k_dec, bad_dec);
        oracle.put(&k_dec, bad_dec);
        assert_eq!(h.get_decimals(), 0);
        assert_eq!(h.get_decimals(), share_token::decimals(&oracle));
    }

    let k_bal_b = map_key(share_token::MODULE, "balance_of", &BOB);
    let k_allow_ab = pair_map_key(share_token::MODULE, "allowance", &ALICE, &SPENDER);
    let k_nonce_b = map_key(share_token::MODULE, "nonces", &BOB);
    for (bad_len, fill) in [(31usize, 0xAAu8), (33usize, 0xBBu8)] {
        let corrupt = vec![fill; bad_len];
        for k in [&k_bal_b, &k_allow_ab, &k_nonce_b] {
            h.view.put(k, &corrupt);
            oracle.put(k, &corrupt);
        }
        assert_eq!(h.get_balance_of(BOB), U256::ZERO);
        assert_eq!(h.get_balance_of(BOB), share_token::balance_of(&oracle, BOB));
        assert_eq!(h.get_allowance(ALICE, SPENDER), U256::ZERO);
        assert_eq!(
            h.get_allowance(ALICE, SPENDER),
            share_token::allowance(&oracle, ALICE, SPENDER)
        );
        assert_eq!(h.get_nonce(BOB), U256::ZERO);
        assert_eq!(h.get_nonce(BOB), share_token::nonce(&oracle, BOB));

        assert_eq!(
            h.call_unit(FN_TRANSFER, &enc_pair_u256(ALICE, BOB, U256::ONE)),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            share_token::transfer(&mut oracle, ALICE, BOB, U256::ONE),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            h.call_unit(
                FN_TRANSFER_FROM,
                &enc_transfer_from(SPENDER, ALICE, CAROL, U256::ONE)
            ),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            share_token::transfer_from(&mut oracle, SPENDER, ALICE, CAROL, U256::ONE),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            h.call_u256(FN_NEXT_NONCE, &BOB),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            share_token::next_nonce(&mut oracle, BOB),
            Err(VaultError::StorageFailure)
        );
    }
    h.assert_storage_parity(&oracle);
}

#[test]
fn share_token_cold_vs_warm_gas_metrics() {
    let slice = build_lowered_share_token_slice();

    let seed = |view: &mut NamespacedKvView| {
        share_token::initialize(view, "Morpho Vault", "mvV2", 18, U256::from_u64(1_000_000))
            .unwrap();
        share_token::create_shares(view, ALICE, U256::from_u64(500_000)).unwrap();
        share_token::create_shares(view, BOB, U256::from_u64(200_000)).unwrap();
        share_token::approve(view, ALICE, SPENDER, U256::from_u64(100_000)).unwrap();
        share_token::next_nonce(view, ALICE).unwrap();
    };

    let init_cold = {
        let h = Harness::new(build_lowered_share_token_slice());
        let mut host = h.host(false);
        exec_mutating_on_host(
            &h.slice.bytecode,
            &mut host,
            FN_INITIALIZE,
            &enc_initialize(b"Morpho Vault", b"mvV2", 18, U256::from_u64(1_000_000)),
            VM_GAS_BUDGET,
        )
        .expect("cold initialize")
        .1
    };

    let measure_view = |entry_fn: u32, payload: &[u8]| -> (Gas, Gas) {
        let h = Harness::new(build_lowered_share_token_slice());
        let mut view = NamespacedKvView {
            kv: h.kv.clone(),
            program_id: h.slice.program_id,
        };
        seed(&mut view);
        let mut host = h.host(true);
        let (_, cold) = run_vm(
            &h.slice.bytecode,
            &mut host,
            entry_fn,
            payload,
            VM_GAS_BUDGET,
        )
        .expect("cold view");
        let (_, warm) = run_vm(
            &h.slice.bytecode,
            &mut host,
            entry_fn,
            payload,
            VM_GAS_BUDGET,
        )
        .expect("warm view");
        (cold, warm)
    };

    let measure_mut = |entry_fn: u32, payload: &[u8], prewarm: &[(u32, Vec<u8>)]| -> (Gas, Gas) {
        let cold_h = Harness::new(build_lowered_share_token_slice());
        let mut cold_v = NamespacedKvView {
            kv: cold_h.kv.clone(),
            program_id: cold_h.slice.program_id,
        };
        seed(&mut cold_v);
        let mut ch = cold_h.host(false);
        let (cb, cold) = exec_mutating_on_host(
            &cold_h.slice.bytecode,
            &mut ch,
            entry_fn,
            payload,
            VM_GAS_BUDGET,
        )
        .expect("cold mut");
        assert_eq!(cb[0], STATUS_OK);

        let warm_h = Harness::new(build_lowered_share_token_slice());
        let mut warm_v = NamespacedKvView {
            kv: warm_h.kv.clone(),
            program_id: warm_h.slice.program_id,
        };
        seed(&mut warm_v);
        let mut wh = warm_h.host(false);
        for (vf, vi) in prewarm {
            run_vm(&warm_h.slice.bytecode, &mut wh, *vf, vi, VM_GAS_BUDGET).expect("prewarm");
        }
        let (wb, warm) = exec_mutating_on_host(
            &warm_h.slice.bytecode,
            &mut wh,
            entry_fn,
            payload,
            VM_GAS_BUDGET,
        )
        .expect("warm mut");
        assert_eq!(wb, cb);
        assert_eq!(cold_v.snapshot_morpho(), warm_v.snapshot_morpho());
        (cold, warm)
    };

    let (ts_cold, ts_warm) = measure_view(FN_TOTAL_SUPPLY, &[]);
    let (bal_cold, bal_warm) = measure_view(FN_BALANCE_OF, &ALICE);
    let (allow_cold, allow_warm) = measure_view(FN_ALLOWANCE, &enc_pair(ALICE, SPENDER));
    let (nonce_cold, nonce_warm) = measure_view(FN_NONCE, &ALICE);

    let (xfer_cold, xfer_warm) = measure_mut(
        FN_TRANSFER,
        &enc_pair_u256(ALICE, BOB, U256::from_u64(1_000)),
        &[
            (FN_BALANCE_OF, ALICE.to_vec()),
            (FN_BALANCE_OF, BOB.to_vec()),
        ],
    );
    let (xf_cold, xf_warm) = measure_mut(
        FN_TRANSFER_FROM,
        &enc_transfer_from(SPENDER, ALICE, BOB, U256::from_u64(1_000)),
        &[
            (FN_ALLOWANCE, enc_pair(ALICE, SPENDER)),
            (FN_BALANCE_OF, ALICE.to_vec()),
            (FN_BALANCE_OF, BOB.to_vec()),
        ],
    );
    let (mint_cold, mint_warm) = measure_mut(
        FN_CREATE_SHARES,
        &enc_addr_u256(ALICE, U256::from_u64(500)),
        &[
            (FN_BALANCE_OF, ALICE.to_vec()),
            (FN_TOTAL_SUPPLY, Vec::new()),
        ],
    );
    let (burn_cold, burn_warm) = measure_mut(
        FN_DELETE_SHARES,
        &enc_addr_u256(ALICE, U256::from_u64(500)),
        &[
            (FN_BALANCE_OF, ALICE.to_vec()),
            (FN_TOTAL_SUPPLY, Vec::new()),
        ],
    );
    let (nn_cold, nn_warm) = measure_mut(FN_NEXT_NONCE, &ALICE, &[(FN_NONCE, ALICE.to_vec())]);
    let (cn_cold, cn_warm) = measure_mut(FN_CONSUME_NONCE, &ALICE, &[(FN_NONCE, ALICE.to_vec())]);

    assert_eq!(
        ts_cold - ts_warm,
        expected_read_delta(&[slice.total_supply_klen])
    );
    assert_eq!(
        bal_cold - bal_warm,
        expected_read_delta(&[slice.balance_klen])
    );
    assert_eq!(
        allow_cold - allow_warm,
        expected_read_delta(&[slice.allowance_klen])
    );
    assert_eq!(
        nonce_cold - nonce_warm,
        expected_read_delta(&[slice.nonce_klen])
    );
    assert_eq!(
        xfer_cold - xfer_warm,
        expected_read_delta(&[slice.balance_klen, slice.balance_klen])
    );
    assert_eq!(
        xf_cold - xf_warm,
        expected_read_delta(&[slice.allowance_klen, slice.balance_klen, slice.balance_klen])
    );
    assert_eq!(
        mint_cold - mint_warm,
        expected_read_delta(&[slice.balance_klen, slice.total_supply_klen])
    );
    assert_eq!(
        burn_cold - burn_warm,
        expected_read_delta(&[slice.balance_klen, slice.total_supply_klen])
    );
    assert_eq!(nn_cold - nn_warm, expected_read_delta(&[slice.nonce_klen]));
    assert_eq!(cn_cold - cn_warm, expected_read_delta(&[slice.nonce_klen]));

    println!(
        "[morpho_share_token_u256] rvm_bytes={} code_bytes={} fns={} exports={} statics={} \
         initialize(cold={}) total_supply(cold={},warm={}) balance_of(cold={},warm={}) \
         allowance(cold={},warm={}) nonce(cold={},warm={}) transfer(cold={},warm={}) \
         transfer_from(cold={},warm={}) create_shares(cold={},warm={}) \
         delete_shares(cold={},warm={}) next_nonce(cold={},warm={}) consume_nonce(cold={},warm={})",
        slice.bytecode.len(),
        slice.code_bytes,
        slice.function_count,
        slice.export_count,
        slice.static_count,
        init_cold,
        ts_cold,
        ts_warm,
        bal_cold,
        bal_warm,
        allow_cold,
        allow_warm,
        nonce_cold,
        nonce_warm,
        xfer_cold,
        xfer_warm,
        xf_cold,
        xf_warm,
        mint_cold,
        mint_warm,
        burn_cold,
        burn_warm,
        nn_cold,
        nn_warm,
        cn_cold,
        cn_warm,
    );
}

// ---------------------------------------------------------------------------
// Router vertical slice 1: canonical selector dispatch + ABI-encoded output
// (maxDeposit(address) -> 0).  No storage/logs; multicall/rollback/reset are
// deliberately left to the next slice.
// ---------------------------------------------------------------------------
const ST_ROUTER_SEL: u64 = 900;
const TY_ROUTER_SEL: u64 = 880;

struct RouterSlice {
    bytecode: Vec<u8>,
    selector: u32,
}

fn build_router_max_deposit_root() -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [bad, eq] = b.locals(Ty::Bool);
    let [in_ref, sel_p] = b.locals(Ty::RawPointer);
    let [addr_p, zero_p] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let idx = b.local(U32);
    let done = b.local(Ty::Bool);
    let mut body = require_len(1, 36, bad);
    body.push(raw_ptr(in_ref, 0));
    body.push(Statement::Assign(
        sel_p,
        Rvalue::StaticPointer(ST_ROUTER_SEL),
    ));
    body.push(call(eq, H_BYTES_EQ, vec![cp(in_ref), cp(sel_p), c32(4)]));
    body.push(cond(
        eq,
        Vec::new(),
        vec![Statement::Abort(AbortKind::UserAbort)],
    ));
    // Canonical ABI address encoding: high 12 padding bytes must be zero.
    body.push(ptr_off(addr_p, in_ref, 4));
    body.push(Statement::Assign(
        zero_p,
        Rvalue::StaticPointer(980),
    ));
    body.push(call(
        eq,
        H_BYTES_EQ,
        vec![cp(addr_p), cp(zero_p), c32(12)],
    ));
    body.push(cond(
        eq,
        Vec::new(),
        vec![Statement::Abort(AbortKind::UserAbort)],
    ));
    body.extend(loop_u32(
        idx,
        done,
        c32(32),
        vec![Statement::Store(u8_at(in_ref, cp(idx)), c8(0))],
    ));
    body.extend(pack_desc(0, 32, p64, desc));
    b.build(1, "c_router_max_deposit", U64, body)
}

fn build_router_slice(sel: [u8; 4]) -> RouterSlice {
    let (ty, st) = bytes_static_decls(TY_ROUTER_SEL, ST_ROUTER_SEL, "router_sel", &sel);
    let (zty, zst) = bytes_static_decls(940, 980, "router_zero12", &[0u8; 12]);
    let declarations = vec![ty, st, zty, zst];
    let functions = vec![build_router_max_deposit_root(), build_bytes_eq_helper()];
    let prog = MirProgram {
        functions,
        declarations,
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let mut lowered = lower(&prog).expect("router maxDeposit slice lowers");
    let selector = u32::from_be_bytes(sel);
    lowered.image.exports = vec![ExportEntry {
        selector_id: selector,
        func_idx: 0,
        flags: EXPORT_FLAG_VIEW_V1,
    }];
    let bytecode = lowered.encode();
    let valid = vm_interp::validate_bytecode(&bytecode).expect("router slice validates");
    let resolved = resolve_export_selector(valid.exports(), selector, true)
        .expect("selector resolves in view mode");
    assert_eq!(resolved.func_idx, 0);
    assert_eq!(
        resolve_export_selector(valid.exports(), selector, false),
        Err(HostCode::BadSelector)
    );
    assert_eq!(
        resolve_export_selector(valid.exports(), 0x7FFF_FFFF, true),
        Err(HostCode::BadSelector)
    );
    RouterSlice { bytecode, selector }
}

#[test]
fn router_first_slice_max_deposit_selector_dispatch_and_encoded_output() {
    let hash = rattle_morpho_v2::crypto::keccak256(b"maxDeposit(address)");
    let sel: [u8; 4] = hash[..4].try_into().expect("selector");
    let slice = build_router_slice(sel);

    let mut input = vec![0u8; 36];
    input[..4].copy_from_slice(&sel);
    input[4..16].fill(0);
    input[16..].fill(0x11);
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut host = NearHost::new(
        TestNearBackend {
            kv: kv.clone(),
        },
        [0u8; 32],
        false,
    );
    let (out, gas) = run_vm(
        &slice.bytecode,
        &mut host,
        0,
        &input,
        VM_GAS_BUDGET,
    )
    .expect("maxDeposit dispatch succeeds");
    assert_eq!(out, vec![0u8; 32], "encoded ABI uint256 zero");
    assert!(gas > 0);
    assert!(host.take_change_set(&out).logs.is_empty());

    // Hostile: wrong canonical selector must abort before output.
    let bad_sel = rattle_morpho_v2::crypto::keccak256(b"maxWithdraw(address)");
    let mut bad_input = input.clone();
    bad_input[..4].copy_from_slice(&bad_sel[..4]);
    let mut host_bad = NearHost::new(
        TestNearBackend {
            kv: kv.clone(),
        },
        [0u8; 32],
        false,
    );
    let err = run_vm(&slice.bytecode, &mut host_bad, 0, &bad_input, VM_GAS_BUDGET)
        .expect_err("wrong selector aborts");
    assert_eq!(err.0, ErrorCode::UserAbort);

    // Hostile: non-canonical calldata length aborts.
    let mut host_len = NearHost::new(
        TestNearBackend {
            kv: kv.clone(),
        },
        [0u8; 32],
        false,
    );
    let err = run_vm(&slice.bytecode, &mut host_len, 0, &input[..20], VM_GAS_BUDGET)
        .expect_err("short calldata aborts");
    assert_eq!(err.0, ErrorCode::UserAbort);
}

// ---------------------------------------------------------------------------
// Router vertical slice 2: canonical multicall(bytes[]) request encoding.
// Supports empty bytes[] (no-op returning empty output) and one nested
// maxDeposit(address) call; wrong nested selector aborts. Multicall depth and
// rollback/reset remain intentionally out of scope.
// ---------------------------------------------------------------------------
const H_CHECK_WORD: u64 = 34;
const ST_MC_SEL: u64 = 910;
const ST_MAX_SEL: u64 = 911;
const TY_MC_SEL: u64 = 890;

fn build_check_word_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U8], Vec::new());
    let idx = b.local(U32);
    let done = b.local(Ty::Bool);
    let v = b.local(U8);
    let ok = b.local(Ty::Bool);
    let mut inn = vec![];
    inn.push(Statement::Assign(v, Rvalue::Load(u8_at(0, cp(idx)))));
    inn.push(bin(ok, BinaryOp::Ne, U8, cp(v), c8(0)));
    inn.push(cond(ok, vec![Statement::Return(Operand::Constant(Ty::Bool, 0))], vec![]));
    let mut body = loop_u32(idx, done, c32(31), inn);
    body.push(Statement::Assign(v, Rvalue::Load(u8_at(0, c32(31)))));
    body.push(bin(ok, BinaryOp::Eq, U8, cp(v), cp(1)));
    body.push(Statement::Return(cp(ok)));
    b.build(H_CHECK_WORD, "h_check_word", Ty::Bool, body)
}

fn build_router_multicall_root() -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [eq_sel, ok, eq68, eq196] = b.locals(Ty::Bool);
    let [in_ref, p_mc, p_max, p_word, p_sel] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let idx = b.local(U32);
    let done = b.local(Ty::Bool);

    let mut body = vec![];
    body.push(raw_ptr(in_ref, 0));
    body.push(Statement::Assign(p_mc, Rvalue::StaticPointer(ST_MC_SEL)));
    body.push(Statement::Assign(p_max, Rvalue::StaticPointer(ST_MAX_SEL)));
    body.push(call(eq_sel, H_BYTES_EQ, vec![cp(in_ref), cp(p_mc), c32(4)]));
    body.push(cond(eq_sel, vec![], vec![Statement::Abort(AbortKind::UserAbort)]));
    body.push(bin(eq68, BinaryOp::Eq, U32, cp(1), c32(68)));
    body.push(bin(eq196, BinaryOp::Eq, U32, cp(1), c32(196)));

    let mut empty = vec![];
    empty.push(ptr_off(p_word, in_ref, 4));
    empty.push(call(ok, H_CHECK_WORD, vec![cp(p_word), c8(32)]));
    empty.push(cond(ok, vec![], vec![Statement::Abort(AbortKind::UserAbort)]));
    empty.push(ptr_off(p_word, in_ref, 36));
    empty.push(call(ok, H_CHECK_WORD, vec![cp(p_word), c8(0)]));
    empty.push(cond(ok, vec![], vec![Statement::Abort(AbortKind::UserAbort)]));
    empty.extend(pack_desc(0, 0, p64, desc));
    empty.push(Statement::Return(cp(desc)));

    let mut one = vec![];
    one.push(ptr_off(p_word, in_ref, 4));
    one.push(call(ok, H_CHECK_WORD, vec![cp(p_word), c8(32)]));
    one.push(cond(ok, vec![], vec![Statement::Abort(AbortKind::UserAbort)]));
    one.push(ptr_off(p_word, in_ref, 36));
    one.push(call(ok, H_CHECK_WORD, vec![cp(p_word), c8(1)]));
    one.push(cond(ok, vec![], vec![Statement::Abort(AbortKind::UserAbort)]));
    one.push(ptr_off(p_word, in_ref, 68));
    one.push(call(ok, H_CHECK_WORD, vec![cp(p_word), c8(64)]));
    one.push(cond(ok, vec![], vec![Statement::Abort(AbortKind::UserAbort)]));
    one.push(ptr_off(p_word, in_ref, 100));
    one.push(call(ok, H_CHECK_WORD, vec![cp(p_word), c8(36)]));
    one.push(cond(ok, vec![], vec![Statement::Abort(AbortKind::UserAbort)]));
    one.push(ptr_off(p_sel, in_ref, 132));
    one.push(call(ok, H_BYTES_EQ, vec![cp(p_sel), cp(p_max), c32(4)]));
    one.push(cond(ok, vec![], vec![Statement::Abort(AbortKind::UserAbort)]));
    one.extend(loop_u32(
        idx,
        done,
        c32(32),
        vec![Statement::Store(u8_at(in_ref, cp(idx)), c8(0))],
    ));
    one.extend(pack_desc(0, 32, p64, desc));
    one.push(Statement::Return(cp(desc)));

    body.push(cond(
        eq68,
        empty,
        vec![cond(eq196, one, vec![Statement::Abort(AbortKind::UserAbort)])],
    ));
    b.build(1, "c_router_multicall", U64, body)
}

fn build_router_multicall_slice(mc_sel: [u8; 4], max_sel: [u8; 4]) -> RouterSlice {
    let (ty1, st1) = bytes_static_decls(TY_MC_SEL, ST_MC_SEL, "mc_sel", &mc_sel);
    let (ty2, st2) = bytes_static_decls(TY_MC_SEL + 1, ST_MAX_SEL, "max_sel", &max_sel);
    let declarations = vec![ty1, st1, ty2, st2];
    let functions = vec![
        build_router_multicall_root(),
        build_bytes_eq_helper(),
        build_check_word_helper(),
    ];
    let prog = MirProgram {
        functions,
        declarations,
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let mut lowered = lower(&prog).expect("router multicall slice lowers");
    let selector = u32::from_be_bytes(mc_sel);
    lowered.image.exports = vec![ExportEntry {
        selector_id: selector,
        func_idx: 0,
        flags: 0,
    }];
    let bytecode = lowered.encode();
    let valid = vm_interp::validate_bytecode(&bytecode).expect("multicall slice validates");
    assert_eq!(
        resolve_export_selector(valid.exports(), selector, false)
            .expect("multicall selector resolves")
            .func_idx,
        0
    );
    assert_eq!(
        resolve_export_selector(valid.exports(), selector, true),
        Err(HostCode::BadSelector)
    );
    RouterSlice { bytecode, selector }
}

fn put_word(input: &mut [u8], off: usize, last: u8) {
    input[off..off + 31].fill(0);
    input[off + 31] = last;
}

#[test]
fn router_second_slice_canonical_multicall_empty_and_one_nested_max_deposit() {
    let mc_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"multicall(bytes[])")[..4]
        .try_into()
        .expect("multicall selector");
    let max_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxDeposit(address)")[..4]
        .try_into()
        .expect("maxDeposit selector");
    let slice = build_router_multicall_slice(mc_sel, max_sel);

    // Empty bytes[] canonical encoding: selector + offset(32) + length(0).
    let mut empty = vec![0u8; 68];
    empty[..4].copy_from_slice(&mc_sel);
    put_word(&mut empty, 4, 32);
    put_word(&mut empty, 36, 0);
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut host = NearHost::new(
        TestNearBackend { kv: kv.clone() },
        [0u8; 32],
        false,
    );
    let (out, gas) = run_vm(&slice.bytecode, &mut host, 0, &empty, VM_GAS_BUDGET)
        .expect("empty multicall succeeds");
    assert_eq!(out, Vec::<u8>::new(), "empty no-op returns empty bytes");
    assert!(gas > 0);
    assert!(host.take_change_set(&out).logs.is_empty());

    // One nested maxDeposit(address): canonical bytes[] encoding.
    let mut one = vec![0u8; 196];
    one[..4].copy_from_slice(&mc_sel);
    put_word(&mut one, 4, 32);
    put_word(&mut one, 36, 1);
    put_word(&mut one, 68, 64);
    put_word(&mut one, 100, 36);
    one[132..136].copy_from_slice(&max_sel);
    one[136..168].fill(0x22);
    let mut host_one = NearHost::new(
        TestNearBackend { kv: kv.clone() },
        [0u8; 32],
        false,
    );
    let (out_one, gas_one) = run_vm(&slice.bytecode, &mut host_one, 0, &one, VM_GAS_BUDGET)
        .expect("one nested maxDeposit succeeds");
    assert_eq!(out_one, vec![0u8; 32], "nested output encoded zero");
    assert!(gas_one > 0);
    assert!(host_one.take_change_set(&out_one).logs.is_empty());

    // Wrong nested selector aborts the multicall.
    let ow_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxWithdraw(address)")[..4]
        .try_into()
        .expect("maxWithdraw selector");
    let mut bad = one.clone();
    bad[132..136].copy_from_slice(&ow_sel);
    let mut host_bad = NearHost::new(
        TestNearBackend { kv: kv.clone() },
        [0u8; 32],
        false,
    );
    let err = run_vm(&slice.bytecode, &mut host_bad, 0, &bad, VM_GAS_BUDGET)
        .expect_err("wrong nested selector aborts");
    assert_eq!(err.0, ErrorCode::UserAbort);
}

// ---------------------------------------------------------------------------
// Rollback isolation: a multicall whose first nested call writes VM storage
// and whose second nested call reverts. NearHost must keep the buffered write
// invisible and leave no partial output behind.
// ---------------------------------------------------------------------------

const ROUTER_MC_SEL_TY: u64 = 9100;
const ROUTER_MC_SEL_ST: u64 = 9200;
const ROUTER_APPROVE_SEL_TY: u64 = 9101;
const ROUTER_APPROVE_SEL_ST: u64 = 9201;
const ROUTER_WRONG_SEL_TY: u64 = 9102;
const ROUTER_WRONG_SEL_ST: u64 = 9202;
const ROUTER_ROLLBACK_KEY_TY: u64 = 9103;
const ROUTER_ROLLBACK_KEY_ST: u64 = 9203;
const ROUTER_ROLLBACK_VAL_TY: u64 = 9104;
const ROUTER_ROLLBACK_VAL_ST: u64 = 9204;
fn build_router_multicall_rollback_root() -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [ok, bad] = b.locals(Ty::Bool);
    let [in_ref, p_mc, p_approve, p_wrong, p_key, p_val, p_word, _p64, desc] =
        b.locals(Ty::RawPointer);
    let [wres] = b.locals(U64);

    let mut body = vec![raw_ptr(in_ref, 0)];
    body.push(Statement::Assign(p_mc, Rvalue::StaticPointer(ROUTER_MC_SEL_ST)));
    body.push(Statement::Assign(p_approve, Rvalue::StaticPointer(ROUTER_APPROVE_SEL_ST)));
    body.push(Statement::Assign(p_wrong, Rvalue::StaticPointer(ROUTER_WRONG_SEL_ST)));
    body.push(Statement::Assign(p_key, Rvalue::StaticPointer(ROUTER_ROLLBACK_KEY_ST)));
    body.push(Statement::Assign(p_val, Rvalue::StaticPointer(ROUTER_ROLLBACK_VAL_ST)));

    body.push(call(ok, H_BYTES_EQ, vec![cp(in_ref), cp(p_mc), c32(4)]));
    body.push(cond(ok, Vec::new(), vec![Statement::Abort(AbortKind::UserAbort)]));
    body.push(bin(bad, BinaryOp::Ne, U32, cp(1), c32(356)));
    body.push(cond(bad, vec![Statement::Abort(AbortKind::UserAbort)], Vec::new()));

    for (off, last) in [
        (4, 32),
        (36, 2),
        (68, 64),
        (100, 192),
        (132, 68),
        (260, 36),
    ] {
        body.push(ptr_off(p_word, in_ref, off));
        body.push(call(ok, H_CHECK_WORD, vec![cp(p_word), c8(last)]));
        body.push(cond(ok, Vec::new(), vec![Statement::Abort(AbortKind::UserAbort)]));
    }
    body.push(ptr_off(p_word, in_ref, 164));
    body.push(call(ok, H_BYTES_EQ, vec![cp(p_word), cp(p_approve), c32(4)]));
    body.push(cond(ok, Vec::new(), vec![Statement::Abort(AbortKind::UserAbort)]));
    body.push(ptr_off(p_word, in_ref, 292));
    body.push(call(ok, H_BYTES_EQ, vec![cp(p_word), cp(p_wrong), c32(4)]));
    body.push(cond(ok, Vec::new(), vec![Statement::Abort(AbortKind::UserAbort)]));

    let key_len = scalar_key("share_token", "total_supply").len() as u64;
    body.push(Statement::Assign(
        wres,
        Rvalue::Intrinsic(
            Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
            vec![cp(p_key), c32(key_len), cp(p_val), c32(32)],
        ),
    ));
    body.push(bin(bad, BinaryOp::Ne, U64, cp(wres), c64(0)));
    body.push(cond(bad, vec![Statement::Abort(AbortKind::UserAbort)], Vec::new()));
    body.push(Statement::Abort(AbortKind::UserAbort));
    body.push(Statement::Return(cp(desc)));
    b.build(1, "c_router_multicall_rollback", U64, body)
}

fn build_router_multicall_rollback_slice(
    mc_sel: [u8; 4],
    approve_sel: [u8; 4],
    wrong_sel: [u8; 4],
) -> RouterSlice {
    let key = scalar_key("share_token", "total_supply");
    let val = U256::from_u64(0x1234).to_be_bytes();
    let mut declarations = Vec::new();
    for (tid, sid, name, bytes) in [
        (ROUTER_MC_SEL_TY, ROUTER_MC_SEL_ST, "mc_sel", &mc_sel[..]),
        (ROUTER_APPROVE_SEL_TY, ROUTER_APPROVE_SEL_ST, "approve_sel", &approve_sel[..]),
        (ROUTER_WRONG_SEL_TY, ROUTER_WRONG_SEL_ST, "wrong_sel", &wrong_sel[..]),
        (ROUTER_ROLLBACK_KEY_TY, ROUTER_ROLLBACK_KEY_ST, "rollback_key", &key[..]),
        (ROUTER_ROLLBACK_VAL_TY, ROUTER_ROLLBACK_VAL_ST, "rollback_val", &val[..]),
    ] {
        let (a, c) = bytes_static_decls(tid, sid, name, bytes);
        declarations.push(a);
        declarations.push(c);
    }
    let functions = vec![
        build_router_multicall_rollback_root(),
        build_bytes_eq_helper(),
        build_check_word_helper(),
    ];
    let prog = MirProgram {
        functions,
        declarations,
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let mut lowered = lower(&prog).expect("router rollback slice lowers");
    let selector = u32::from_be_bytes(mc_sel);
    lowered.image.exports = vec![ExportEntry {
        selector_id: selector,
        func_idx: 0,
        flags: 0,
    }];
    let bytecode = lowered.encode();
    let valid = vm_interp::validate_bytecode(&bytecode).expect("router rollback validates");
    assert_eq!(
        resolve_export_selector(valid.exports(), selector, false)
            .expect("selector resolves")
            .func_idx,
        0
    );
    RouterSlice { bytecode, selector }
}

#[test]
fn multicall_late_revert_rolls_back_first_nested_write_and_suppresses_output() {
    use rattle_morpho_v2::abi::{encode_call, AbiArg};
    let mc_hash = rattle_morpho_v2::crypto::keccak256(b"multicall(bytes[])");
    let mc_sel: [u8; 4] = mc_hash[..4].try_into().expect("mc selector");
    let ap_hash = rattle_morpho_v2::crypto::keccak256(b"approve(address,uint256)");
    let ap_sel: [u8; 4] = ap_hash[..4].try_into().expect("approve selector");
    let bad_hash = rattle_morpho_v2::crypto::keccak256(b"maxWithdraw(address)");
    let bad_sel: [u8; 4] = bad_hash[..4].try_into().expect("wrong selector");
    let slice = build_router_multicall_rollback_slice(mc_sel, ap_sel, bad_sel);

    let first = encode_call(
        "approve(address,uint256)",
        &[
            AbiArg::Address([0x22; 20]),
            AbiArg::Uint(U256::from_u64(5)),
        ],
    )
    .expect("approve call");
    let second = encode_call("maxWithdraw(address)", &[AbiArg::Address([0x33; 20])])
        .expect("wrong call");
    let calldata = encode_call(
        "multicall(bytes[])",
        &[AbiArg::BytesArray(vec![first, second])],
    )
    .expect("multicall call");
    assert_eq!(calldata.len(), 356);

    let key = scalar_key("share_token", "total_supply");
    let old_value = vec![0x55; 32];
    let kv = Rc::new(RefCell::new(KvState::default()));
    kv.borrow_mut().entries.insert(key.clone(), old_value.clone());
    let snapshot = kv.borrow().entries.clone();
    let logs_before = kv.borrow().logs.clone();
    let returned_before = kv.borrow().returned.clone();
    let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0u8; 32], false);
    let err = run_vm(&slice.bytecode, &mut host, 0, &calldata, VM_GAS_BUDGET)
        .expect_err("second nested call must revert");
    assert_eq!(err.0, ErrorCode::UserAbort);
    host.finish_vm_failure(err.0);
    assert_eq!(kv.borrow().entries, snapshot, "no partial storage write survives");
    assert_eq!(kv.borrow().logs, logs_before, "no logs survive");
    assert_eq!(kv.borrow().returned, returned_before, "no partial output survives");
    assert!(host.take_change_set(&[]).storage_changes.is_empty());
}

// ---------------------------------------------------------------------------
// Router vertical slice 4: deferred nested-multicall depth bound
// ---------------------------------------------------------------------------
const TY_DEPTH_MC: u64 = 930;
const TY_DEPTH_LEAF: u64 = 931;
const ST_DEPTH_MC: u64 = 970;
const ST_DEPTH_LEAF: u64 = 971;
const H_DEPTH_DISPATCH: u64 = 37;
const H_LAST_WORD_U32: u64 = 38;

fn build_router_last_word_u32_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer], Vec::new());
    let [b0, b1, b2, b3] = b.locals(U8);
    let [t0, t1, t2, t3] = b.locals(U32);
    let body = vec![
        Statement::Assign(b0, Rvalue::Load(u8_at(0, c32(28)))),
        Statement::Assign(b1, Rvalue::Load(u8_at(0, c32(29)))),
        Statement::Assign(b2, Rvalue::Load(u8_at(0, c32(30)))),
        Statement::Assign(b3, Rvalue::Load(u8_at(0, c32(31)))),
        cast(t0, U8, U32, cp(b0)),
        cast(t1, U8, U32, cp(b1)),
        cast(t2, U8, U32, cp(b2)),
        cast(t3, U8, U32, cp(b3)),
        bin(t0, BinaryOp::Shl(Mode::Strict), U32, cp(t0), c32(24)),
        bin(t1, BinaryOp::Shl(Mode::Strict), U32, cp(t1), c32(16)),
        bin(t2, BinaryOp::Shl(Mode::Strict), U32, cp(t2), c32(8)),
        bin(t0, BinaryOp::BitOr, U32, cp(t0), cp(t1)),
        bin(t2, BinaryOp::BitOr, U32, cp(t2), cp(t3)),
        bin(t0, BinaryOp::BitOr, U32, cp(t0), cp(t2)),
        Statement::Return(cp(t0)),
    ];
    b.build(H_LAST_WORD_U32, "h_router_last_word_u32", U32, body)
}

fn build_router_depth_dispatch_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U32, U32], Vec::new());
    let [ok, sel_mc_e, sel_leaf_e, bad] = b.locals(Ty::Bool);
    let [p_word, p_child, p_mc_sel, p_leaf_sel] = b.locals(Ty::RawPointer);
    let [inner_len, next_depth, child_status] = b.locals(U32);

    let mut body = vec![
        Statement::Assign(p_mc_sel, Rvalue::StaticPointer(ST_DEPTH_MC)),
        Statement::Assign(p_leaf_sel, Rvalue::StaticPointer(ST_DEPTH_LEAF)),
        call(
            sel_mc_e,
            H_BYTES_EQ,
            vec![cp(0), cp(p_mc_sel), c32(4)],
        ),
        call(
            sel_leaf_e,
            H_BYTES_EQ,
            vec![cp(0), cp(p_leaf_sel), c32(4)],
        ),
        // Leaf maxDeposit(address) expects exactly 36 bytes; status 0.
        cond(
            sel_leaf_e,
            vec![
                bin(bad, BinaryOp::Ne, U32, cp(1), c32(36)),
                cond(
                    bad,
                    vec![Statement::Return(c32(2))],
                    Vec::new(),
                ),
                Statement::Return(c32(0)),
            ],
            Vec::new(),
        ),
    ];

    // Multicall: canonical one-element bytes[] layout; reject depth >= 8.
    let mut mc = vec![
        bin(bad, BinaryOp::Ge, U32, cp(2), c32(8)),
        cond(bad, vec![Statement::Return(c32(1))], Vec::new()),
    ];
    for (off, last) in [(4u64, 32u8), (36, 1), (68, 32)] {
        mc.push(ptr_off(p_word, 0, off));
        mc.push(call(ok, H_CHECK_WORD, vec![cp(p_word), c8(last as u64)]));
        mc.push(cond(
            ok,
            Vec::new(),
            vec![Statement::Return(c32(2))],
        ));
    }
    mc.extend([
        ptr_off(p_word, 0, 100),
        call(inner_len, H_LAST_WORD_U32, vec![cp(p_word)]),
        ptr_off(p_child, 0, 132),
        bin(next_depth, BinaryOp::Add(Mode::Strict), U32, cp(2), c32(1)),
        call(
            child_status,
            H_DEPTH_DISPATCH,
            vec![cp(p_child), cp(inner_len), cp(next_depth)],
        ),
        Statement::Return(cp(child_status)),
    ]);
    body.push(cond(sel_mc_e, mc, Vec::new()));
    body.push(Statement::Return(c32(2)));
    b.build(H_DEPTH_DISPATCH, "h_router_depth_dispatch", U32, body)
}

fn build_router_depth_root() -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let in_ref = b.local(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let status = b.local(U32);
    let byte = b.local(U8);
    let mut body = vec![
        raw_ptr(in_ref, 0),
        call(
            status,
            H_DEPTH_DISPATCH,
            vec![cp(in_ref), cp(1), c32(0)],
        ),
        cast(byte, U32, U8, cp(status)),
        Statement::Store(u8_at(in_ref, c32(0)), cp(byte)),
    ];
    body.extend(pack_desc(0, 1, p64, desc));
    b.build(1, "c_router_depth_dispatch", U64, body)
}

fn build_router_depth_slice(mc_sel: [u8; 4], leaf_sel: [u8; 4]) -> RouterSlice {
    let (ty1, st1) = bytes_static_decls(TY_DEPTH_MC, ST_DEPTH_MC, "depth_mc_sel", &mc_sel);
    let (ty2, st2) = bytes_static_decls(TY_DEPTH_LEAF, ST_DEPTH_LEAF, "depth_leaf_sel", &leaf_sel);
    let prog = MirProgram {
        functions: vec![
            build_router_depth_root(),
            build_bytes_eq_helper(),
            build_check_word_helper(),
            build_router_last_word_u32_helper(),
            build_router_depth_dispatch_helper(),
        ],
        declarations: vec![ty1, st1, ty2, st2],
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let mut lowered = lower(&prog).expect("router depth slice lowers");
    let selector = u32::from_be_bytes(mc_sel);
    lowered.image.exports = vec![ExportEntry {
        selector_id: selector,
        func_idx: 0,
        flags: 0,
    }];
    let bytecode = lowered.encode();
    let valid = vm_interp::validate_bytecode(&bytecode).expect("depth slice validates");
    assert_eq!(
        resolve_export_selector(valid.exports(), selector, false)
            .expect("depth selector resolves")
            .func_idx,
        0
    );
    assert_eq!(
        resolve_export_selector(valid.exports(), selector, true),
        Err(HostCode::BadSelector)
    );
    RouterSlice { bytecode, selector }
}

#[test]
fn router_depth_bound_nested_multicall_rejects_cleanly_and_control_dispatches() {
    use rattle_morpho_v2::abi::{encode_call, AbiArg};
    let mc_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"multicall(bytes[])")[..4]
        .try_into()
        .expect("mc selector");
    let leaf_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxDeposit(address)")[..4]
        .try_into()
        .expect("leaf selector");
    let slice = build_router_depth_slice(mc_sel, leaf_sel);
    let leaf = encode_call("maxDeposit(address)", &[AbiArg::Address([0x44; 20])])
        .expect("leaf call");

    let mut within = leaf.clone();
    for _ in 0..rattle_morpho_v2::router::MAX_MULTICALL_DEPTH {
        within = encode_call(
            "multicall(bytes[])",
            &[AbiArg::BytesArray(vec![within])],
        )
        .expect("nested within limit");
    }
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0u8; 32], false);
    let (out, gas) = run_vm(&slice.bytecode, &mut host, 0, &within, 5_000_000)
        .expect("within-limit nesting dispatches");
    assert_eq!(out, vec![0]);
    assert!(gas > 0);

    let mut too_deep = leaf;
    for _ in 0..=rattle_morpho_v2::router::MAX_MULTICALL_DEPTH {
        too_deep = encode_call(
            "multicall(bytes[])",
            &[AbiArg::BytesArray(vec![too_deep])],
        )
        .expect("nested over limit");
    }
    let kv2 = Rc::new(RefCell::new(KvState::default()));
    let mut host2 = NearHost::new(TestNearBackend { kv: kv2.clone() }, [0u8; 32], false);
    let (out2, gas2) = run_vm(&slice.bytecode, &mut host2, 0, &too_deep, 5_000_000)
        .expect("depth rejection returns clean status");
    assert_eq!(out2, vec![1]);
    assert!(gas2 > 0);
    assert!(kv2.borrow().entries.is_empty());
    assert!(kv2.borrow().logs.is_empty());
    assert!(kv2.borrow().returned.is_none());
}

#[test]
fn router_first_slice_malformed_calldata_rejected_without_effects() {
    let sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxDeposit(address)")[..4]
        .try_into()
        .expect("selector");
    let slice = build_router_slice(sel);
    let valid = rattle_morpho_v2::abi::encode_call(
        "maxDeposit(address)",
        &[rattle_morpho_v2::abi::AbiArg::Address([0x11; 20])],
    )
    .expect("canonical request");

    let mut three = sel.to_vec();
    three.truncate(3);
    let unknown = vec![0xde, 0xad, 0xbe, 0xef];
    let mut unaligned = valid;
    unaligned.push(0x00);
    let cases: [(&str, Vec<u8>); 4] = [
        ("empty", Vec::new()),
        ("three_byte", three),
        ("unknown_selector", unknown),
        ("five_byte_unaligned", unaligned),
    ];

    let rejected = ErrorCode::UserAbort;
    for (label, input) in cases {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let kv_before = kv.borrow().clone();
        assert!(kv.borrow().entries.is_empty());
        let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0u8; 32], false);
        let err = run_vm(&slice.bytecode, &mut host, 0, &input, VM_GAS_BUDGET)
            .expect_err("malformed calldata must be rejected");
        assert_eq!(err.0, rejected, "{label}: expected clean UserAbort");
        host.finish_vm_failure(err.0);
        assert_eq!(kv.borrow().entries, kv_before.entries, "{label}: storage unchanged");
        assert_eq!(kv.borrow().logs, kv_before.logs, "{label}: logs unchanged");
        assert_eq!(kv.borrow().returned, kv_before.returned, "{label}: output unchanged");
        let cs = host.take_change_set(&[]);
        assert!(cs.storage_changes.is_empty(), "{label}: no pending storage effects");
        assert!(cs.logs.is_empty(), "{label}: no pending logs");
        assert!(cs.returned.is_empty(), "{label}: no partial output");
    }
}

#[test]
fn router_first_slice_rejects_noncanonical_address_padding_and_accepts_canonical_control() {
    let sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxDeposit(address)")[..4]
        .try_into()
        .expect("selector");
    let slice = build_router_slice(sel);
    let canonical = rattle_morpho_v2::abi::encode_call(
        "maxDeposit(address)",
        &[rattle_morpho_v2::abi::AbiArg::Address([0x11; 20])],
    )
    .expect("canonical control");
    assert_eq!(canonical.len(), 36);
    assert_eq!(&canonical[4..16], &[0u8; 12]);

    // Control: canonical address returns ABI-encoded 32 zero bytes.
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0u8; 32], false);
    let (out, gas) = run_vm(&slice.bytecode, &mut host, 0, &canonical, VM_GAS_BUDGET)
        .expect("canonical address dispatches");
    assert_eq!(out, vec![0u8; 32]);
    assert_eq!(gas, 8494);
    assert!(kv.borrow().entries.is_empty());
    assert!(kv.borrow().logs.is_empty());
    assert!(kv.borrow().returned.is_none());

    // Hostile: each non-zero high padding byte rejects before output/state/log effects.
    for offset in [4usize, 9, 15] {
        let mut bad = canonical.clone();
        bad[offset] = 0x01;
        let kv_bad = Rc::new(RefCell::new(KvState::default()));
        let before = kv_bad.borrow().clone();
        let mut host_bad =
            NearHost::new(TestNearBackend { kv: kv_bad.clone() }, [0u8; 32], false);
        let err = run_vm(&slice.bytecode, &mut host_bad, 0, &bad, VM_GAS_BUDGET)
            .expect_err("noncanonical address padding must abort");
        assert_eq!(err.0, ErrorCode::UserAbort);
        host_bad.finish_vm_failure(err.0);
        assert_eq!(kv_bad.borrow().entries, before.entries);
        assert_eq!(kv_bad.borrow().logs, before.logs);
        assert_eq!(kv_bad.borrow().returned, before.returned);
        let cs = host_bad.take_change_set(&[]);
        assert!(cs.storage_changes.is_empty());
        assert!(cs.logs.is_empty());
        assert!(cs.returned.is_empty());
    }
}

// ---------------------------------------------------------------------------
// Router parity slice: sibling maxMint(address) selector, canonical address
// padding, and native ABI-zero oracle comparison.
// ---------------------------------------------------------------------------
const TY_ROUTER_DEP_SEL2: u64 = 941;
const ST_ROUTER_DEP_SEL2: u64 = 981;
const TY_ROUTER_MINT_SEL: u64 = 942;
const ST_ROUTER_MINT_SEL: u64 = 982;
const TY_ROUTER_ZERO12B: u64 = 943;
const ST_ROUTER_ZERO12B: u64 = 983;

fn build_router_deposit_mint_root() -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [ok_dep, ok_mint, eq, bad] = b.locals(Ty::Bool);
    let [in_ref, p_dep, p_mint, addr_p, zero_p] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let idx = b.local(U32);
    let done = b.local(Ty::Bool);

    let mut body = require_len(1, 36, bad);
    body.push(raw_ptr(in_ref, 0));
    body.push(Statement::Assign(p_dep, Rvalue::StaticPointer(ST_ROUTER_DEP_SEL2)));
    body.push(Statement::Assign(p_mint, Rvalue::StaticPointer(ST_ROUTER_MINT_SEL)));
    body.push(call(ok_dep, H_BYTES_EQ, vec![cp(in_ref), cp(p_dep), c32(4)]));
    body.push(call(ok_mint, H_BYTES_EQ, vec![cp(in_ref), cp(p_mint), c32(4)]));
    body.push(cond(
        ok_dep,
        Vec::new(),
        vec![cond(
            ok_mint,
            Vec::new(),
            vec![Statement::Abort(AbortKind::UserAbort)],
        )],
    ));
    body.push(ptr_off(addr_p, in_ref, 4));
    body.push(Statement::Assign(zero_p, Rvalue::StaticPointer(ST_ROUTER_ZERO12B)));
    body.push(call(eq, H_BYTES_EQ, vec![cp(addr_p), cp(zero_p), c32(12)]));
    body.push(cond(eq, Vec::new(), vec![Statement::Abort(AbortKind::UserAbort)]));
    body.extend(loop_u32(
        idx,
        done,
        c32(32),
        vec![Statement::Store(u8_at(in_ref, cp(idx)), c8(0))],
    ));
    body.extend(pack_desc(0, 32, p64, desc));
    b.build(1, "c_router_deposit_mint", U64, body)
}

fn build_router_deposit_mint_slice(dep_sel: [u8; 4], mint_sel: [u8; 4]) -> RouterSlice {
    let mut declarations = Vec::new();
    for (tid, sid, name, bytes) in [
        (TY_ROUTER_DEP_SEL2, ST_ROUTER_DEP_SEL2, "dep_sel2", &dep_sel[..]),
        (TY_ROUTER_MINT_SEL, ST_ROUTER_MINT_SEL, "mint_sel", &mint_sel[..]),
        (TY_ROUTER_ZERO12B, ST_ROUTER_ZERO12B, "zero12b", &[0u8; 12][..]),
    ] {
        let (a, c) = bytes_static_decls(tid, sid, name, bytes);
        declarations.push(a);
        declarations.push(c);
    }
    let functions = vec![build_router_deposit_mint_root(), build_bytes_eq_helper()];
    let prog = MirProgram {
        functions,
        declarations,
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let mut lowered = lower(&prog).expect("router deposit/mint slice lowers");
    let selector = u32::from_be_bytes(mint_sel);
    lowered.image.exports = vec![ExportEntry {
        selector_id: selector,
        func_idx: 0,
        flags: EXPORT_FLAG_VIEW_V1,
    }];
    let bytecode = lowered.encode();
    let valid = vm_interp::validate_bytecode(&bytecode).expect("deposit/mint slice validates");
    assert_eq!(
        resolve_export_selector(valid.exports(), selector, true)
            .expect("selector resolves")
            .func_idx,
        0
    );
    RouterSlice { bytecode, selector }
}

#[test]
fn router_max_mint_sibling_dispatches_canonically_and_rejects_bad_padding() {
    use rattle_morpho_v2::abi::{encode_arguments, encode_call, AbiArg};
    use rattle_morpho_v2::erc4626;
    let dep_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxDeposit(address)")[..4]
        .try_into()
        .expect("maxDeposit selector");
    let mint_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxMint(address)")[..4]
        .try_into()
        .expect("maxMint selector");
    let slice = build_router_deposit_mint_slice(dep_sel, mint_sel);
    let addr = [0x22u8; 20];

    let native_mint = encode_arguments(&[AbiArg::Uint(erc4626::max_mint(addr))])
        .expect("native maxMint output");
    assert_eq!(native_mint, vec![0u8; 32]);

    let mint_call = encode_call("maxMint(address)", &[AbiArg::Address(addr)]).expect("maxMint calldata");
    assert_eq!(mint_call.len(), 36);
    assert_eq!(&mint_call[4..16], &[0u8; 12]);
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0u8; 32], false);
    let (out, gas) = run_vm(&slice.bytecode, &mut host, 0, &mint_call, VM_GAS_BUDGET)
        .expect("canonical maxMint dispatches");
    assert_eq!(out, native_mint, "matches native maxMint ABI zero output");
    assert!(gas > 0);
    assert!(kv.borrow().entries.is_empty());
    assert!(kv.borrow().logs.is_empty());
    assert!(kv.borrow().returned.is_none());

    // Existing sibling maxDeposit still dispatches through the same lowered program.
    let dep_call = encode_call("maxDeposit(address)", &[AbiArg::Address(addr)]).expect("maxDeposit calldata");
    let kv_dep = Rc::new(RefCell::new(KvState::default()));
    let mut host_dep = NearHost::new(TestNearBackend { kv: kv_dep.clone() }, [0u8; 32], false);
    let (out_dep, gas_dep) = run_vm(&slice.bytecode, &mut host_dep, 0, &dep_call, VM_GAS_BUDGET)
        .expect("canonical maxDeposit dispatches");
    assert_eq!(out_dep, vec![0u8; 32]);
    assert!(gas_dep > 0);

    // Hostile: nonzero high padding bytes reject both selectors cleanly.
    for (label, base) in [("maxMint", mint_call), ("maxDeposit", dep_call)] {
        for offset in [4usize, 9, 15] {
            let mut bad = base.clone();
            bad[offset] = 0x01;
            let kv_bad = Rc::new(RefCell::new(KvState::default()));
            let before = kv_bad.borrow().clone();
            let mut host_bad =
                NearHost::new(TestNearBackend { kv: kv_bad.clone() }, [0u8; 32], false);
            let err = run_vm(&slice.bytecode, &mut host_bad, 0, &bad, VM_GAS_BUDGET)
                .expect_err("noncanonical address padding must abort");
            assert_eq!(err.0, ErrorCode::UserAbort, "{label} offset {offset}");
            host_bad.finish_vm_failure(err.0);
            assert_eq!(kv_bad.borrow().entries, before.entries);
            assert_eq!(kv_bad.borrow().logs, before.logs);
            assert_eq!(kv_bad.borrow().returned, before.returned);
            let cs = host_bad.take_change_set(&[]);
            assert!(cs.storage_changes.is_empty());
            assert!(cs.logs.is_empty());
            assert!(cs.returned.is_empty());
        }
    }
}

// ---------------------------------------------------------------------------
// Router parity slice: maxWithdraw(address) and maxRedeem(address) beside
// maxDeposit/maxMint, all exported from one lowered program with canonical
// address padding and native zero-output oracle checks.
// ---------------------------------------------------------------------------
const TY_ROUTER_MAX4_DEP: u64 = 944;
const ST_ROUTER_MAX4_DEP: u64 = 984;
const TY_ROUTER_MAX4_MINT: u64 = 945;
const ST_ROUTER_MAX4_MINT: u64 = 985;
const TY_ROUTER_MAX4_WD: u64 = 946;
const ST_ROUTER_MAX4_WD: u64 = 986;
const TY_ROUTER_MAX4_RD: u64 = 947;
const ST_ROUTER_MAX4_RD: u64 = 987;
const TY_ROUTER_MAX4_ZERO12: u64 = 948;
const ST_ROUTER_MAX4_ZERO12: u64 = 988;

fn build_router_max4_root() -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [ok_dep, ok_mint, ok_wd, ok_rd, eq, bad] = b.locals(Ty::Bool);
    let [in_ref, p_dep, p_mint, p_wd, p_rd, addr_p, zero_p] =
        b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let idx = b.local(U32);
    let done = b.local(Ty::Bool);

    let mut body = require_len(1, 36, bad);
    body.push(raw_ptr(in_ref, 0));
    for (p, sid) in [
        (p_dep, ST_ROUTER_MAX4_DEP),
        (p_mint, ST_ROUTER_MAX4_MINT),
        (p_wd, ST_ROUTER_MAX4_WD),
        (p_rd, ST_ROUTER_MAX4_RD),
    ] {
        body.push(Statement::Assign(p, Rvalue::StaticPointer(sid)));
    }
    for (ok, p) in [
        (ok_dep, p_dep),
        (ok_mint, p_mint),
        (ok_wd, p_wd),
        (ok_rd, p_rd),
    ] {
        body.push(call(ok, H_BYTES_EQ, vec![cp(in_ref), cp(p), c32(4)]));
    }
    body.push(cond(
        ok_dep,
        Vec::new(),
        vec![cond(
            ok_mint,
            Vec::new(),
            vec![cond(
                ok_wd,
                Vec::new(),
                vec![cond(
                    ok_rd,
                    Vec::new(),
                    vec![Statement::Abort(AbortKind::UserAbort)],
                )],
            )],
        )],
    ));
    body.push(ptr_off(addr_p, in_ref, 4));
    body.push(Statement::Assign(zero_p, Rvalue::StaticPointer(ST_ROUTER_MAX4_ZERO12)));
    body.push(call(eq, H_BYTES_EQ, vec![cp(addr_p), cp(zero_p), c32(12)]));
    body.push(cond(eq, Vec::new(), vec![Statement::Abort(AbortKind::UserAbort)]));
    body.extend(loop_u32(
        idx,
        done,
        c32(32),
        vec![Statement::Store(u8_at(in_ref, cp(idx)), c8(0))],
    ));
    body.extend(pack_desc(0, 32, p64, desc));
    b.build(1, "c_router_max4", U64, body)
}

fn build_router_max4_slice(
    dep_sel: [u8; 4],
    mint_sel: [u8; 4],
    wd_sel: [u8; 4],
    rd_sel: [u8; 4],
) -> RouterSlice {
    let mut declarations = Vec::new();
    for (tid, sid, name, bytes) in [
        (TY_ROUTER_MAX4_DEP, ST_ROUTER_MAX4_DEP, "max4_dep", &dep_sel[..]),
        (TY_ROUTER_MAX4_MINT, ST_ROUTER_MAX4_MINT, "max4_mint", &mint_sel[..]),
        (TY_ROUTER_MAX4_WD, ST_ROUTER_MAX4_WD, "max4_wd", &wd_sel[..]),
        (TY_ROUTER_MAX4_RD, ST_ROUTER_MAX4_RD, "max4_rd", &rd_sel[..]),
        (TY_ROUTER_MAX4_ZERO12, ST_ROUTER_MAX4_ZERO12, "max4_zero12", &[0u8; 12][..]),
    ] {
        let (a, c) = bytes_static_decls(tid, sid, name, bytes);
        declarations.push(a);
        declarations.push(c);
    }
    let functions = vec![build_router_max4_root(), build_bytes_eq_helper()];
    let prog = MirProgram {
        functions,
        declarations,
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let mut lowered = lower(&prog).expect("router max4 slice lowers");
    lowered.image.exports = [dep_sel, mint_sel, wd_sel, rd_sel]
        .into_iter()
        .map(|sel| ExportEntry {
            selector_id: u32::from_be_bytes(sel),
            func_idx: 0,
            flags: EXPORT_FLAG_VIEW_V1,
        })
        .collect();
    let bytecode = lowered.encode();
    let valid = vm_interp::validate_bytecode(&bytecode).expect("max4 slice validates");
    for sel in [dep_sel, mint_sel, wd_sel, rd_sel] {
        assert_eq!(
            resolve_export_selector(valid.exports(), u32::from_be_bytes(sel), true)
                .expect("selector resolves")
                .func_idx,
            0
        );
    }
    RouterSlice {
        bytecode,
        selector: u32::from_be_bytes(wd_sel),
    }
}

#[test]
fn router_max_withdraw_and_redeem_dispatch_with_hostile_rejection() {
    use rattle_morpho_v2::abi::{encode_arguments, encode_call, AbiArg};
    use rattle_morpho_v2::erc4626;
    let dep_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxDeposit(address)")[..4]
        .try_into()
        .expect("maxDeposit selector");
    let mint_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxMint(address)")[..4]
        .try_into()
        .expect("maxMint selector");
    let wd_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxWithdraw(address)")[..4]
        .try_into()
        .expect("maxWithdraw selector");
    let rd_sel: [u8; 4] = rattle_morpho_v2::crypto::keccak256(b"maxRedeem(address)")[..4]
        .try_into()
        .expect("maxRedeem selector");
    let slice = build_router_max4_slice(dep_sel, mint_sel, wd_sel, rd_sel);
    let addr = [0x33u8; 20];

    let native_wd = encode_arguments(&[AbiArg::Uint(erc4626::max_withdraw(addr))])
        .expect("native maxWithdraw output");
    let native_rd = encode_arguments(&[AbiArg::Uint(erc4626::max_redeem(addr))])
        .expect("native maxRedeem output");
    assert_eq!(native_wd, vec![0u8; 32]);
    assert_eq!(native_rd, vec![0u8; 32]);

    let wd_call = encode_call("maxWithdraw(address)", &[AbiArg::Address(addr)])
        .expect("maxWithdraw calldata");
    let rd_call = encode_call("maxRedeem(address)", &[AbiArg::Address(addr)])
        .expect("maxRedeem calldata");
    assert_eq!(wd_call.len(), 36);
    assert_eq!(rd_call.len(), 36);

    for (label, call, native) in [
        ("maxWithdraw", wd_call.clone(), native_wd.clone()),
        ("maxRedeem", rd_call.clone(), native_rd.clone()),
    ] {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0u8; 32], false);
        let (out, gas) = run_vm(&slice.bytecode, &mut host, 0, &call, VM_GAS_BUDGET)
            .unwrap_or_else(|e| panic!("{label} canonical dispatch failed: {e:?}"));
        assert_eq!(out, native, "{label}: native zero word output");
        assert!(gas > 0);
        assert!(kv.borrow().entries.is_empty());
        assert!(kv.borrow().logs.is_empty());
        assert!(kv.borrow().returned.is_none());
    }

    let hostile_cases = [
        ("truncated", wd_call[..35].to_vec()),
        ("bad_padding_first", {
            let mut v = wd_call.clone();
            v[4] = 0x01;
            v
        }),
        ("bad_padding_last", {
            let mut v = rd_call.clone();
            v[15] = 0x01;
            v
        }),
        ("wrong_selector", {
            let mut v = wd_call.clone();
            v[..4].copy_from_slice(&rattle_morpho_v2::crypto::keccak256(b"owner()")[..4]);
            v
        }),
    ];
    for (label, call) in hostile_cases {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let before = kv.borrow().clone();
        let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0u8; 32], false);
        let err = run_vm(&slice.bytecode, &mut host, 0, &call, VM_GAS_BUDGET)
            .expect_err("hostile max input must abort");
        assert_eq!(err.0, ErrorCode::UserAbort, "{label}");
        host.finish_vm_failure(err.0);
        assert_eq!(kv.borrow().entries, before.entries, "{label}: storage unchanged");
        assert_eq!(kv.borrow().logs, before.logs, "{label}: logs unchanged");
        assert_eq!(kv.borrow().returned, before.returned, "{label}: return unchanged");
        let cs = host.take_change_set(&[]);
        assert!(cs.storage_changes.is_empty());
        assert!(cs.logs.is_empty());
        assert!(cs.returned.is_empty());
    }
}

// Router preview slice: a latched, 18-decimal vault has no pending fees
// and one virtual share. Read both totals from the same snapshot as native.
const PREVIEW_DEPOSIT: &str = "previewDeposit(uint256)";
const PREVIEW_MINT: &str = "previewMint(uint256)";
const PREVIEW_WITHDRAW: &str = "previewWithdraw(uint256)";
const PREVIEW_REDEEM: &str = "previewRedeem(uint256)";
const CONVERT_TO_SHARES: &str = "convertToShares(uint256)";
const CONVERT_TO_ASSETS: &str = "convertToAssets(uint256)";

const DEPOSIT_CALL: &str = "deposit(uint256,address)";
const MINT_CALL: &str = "mint(uint256,address)";
const WITHDRAW_CALL: &str = "withdraw(uint256,address,address)";
const REDEEM_CALL: &str = "redeem(uint256,address,address)";
const ST_PREVIEW_WITHDRAW: u64 = 994;
const ST_PREVIEW_REDEEM: u64 = 995;
const ST_PREVIEW_DEPOSIT: u64 = 990;
const ST_PREVIEW_MINT: u64 = 991;
const ST_ASSETS: u64 = 992;
const ST_SUPPLY: u64 = 993;

// Same latched vault and timestamp as the previews, with ALICE as caller.
fn build_vault_mutation(
    exit: bool,
    declarations: &mut Vec<Declaration>,
    assets_len: u64,
    supply_len: u64,
) -> Function {
    use rattle_morpho_v2::{abi::selector, crypto::keccak256};
    let (first, second, assets_call, shares_call, preview_assets, preview_shares, event) = if exit {
        (
            1030,
            1031,
            WITHDRAW_CALL,
            REDEEM_CALL,
            ST_PREVIEW_WITHDRAW,
            ST_PREVIEW_REDEEM,
            "Withdraw(address,address,address,uint256,uint256)",
        )
    } else {
        (
            1020,
            1021,
            DEPOSIT_CALL,
            MINT_CALL,
            ST_PREVIEW_DEPOSIT,
            ST_PREVIEW_MINT,
            "Deposit(address,address,uint256,uint256)",
        )
    };
    let topics_id = first + 2;
    let work = first + 3;
    let balance_key = map_key(share_token::MODULE, "balance_of", &ALICE);
    let prefix = &balance_key[..balance_key.len() - 20];
    assert!(balance_key.len() <= 64);
    let mut topics = if exit { 4u32 } else { 3u32 }.to_le_bytes().to_vec();
    topics.extend(32u32.to_le_bytes());
    topics.extend(keccak256(event.as_bytes()));
    topics.extend(32u32.to_le_bytes());
    topics.extend([0; 12]);
    topics.extend(ALICE);
    topics.extend(32u32.to_le_bytes());
    let mut add_static = |id, name: &str, bytes: &[u8]| {
        let (ty, st) = bytes_static_decls(id + 50, id, name, bytes);
        declarations.extend([ty, st]);
    };
    add_static(first, assets_call, &selector(assets_call));
    add_static(second, shares_call, &selector(shares_call));
    add_static(topics_id, event, &topics);
    if !exit {
        add_static(ST_PFX_BALANCE, "balance", prefix);
    }
    // assets || shares || key (96) || accumulator || up to four framed topics
    declarations.push(word_buf_decl(
        work,
        if exit {
            "ExitWorkspace"
        } else {
            "EnterWorkspace"
        },
        43,
    ));
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(work, vec![])]);
    let [input, ptr, receiver, word, buf, shares, key, acc, log, src, dst] =
        b.locals(Ty::RawPointer);
    let [bad, ok, by_assets] = b.locals(Ty::Bool);
    let unit = b.local(Ty::Unit);
    let status = b.local(U8);
    let [rc, desc] = b.locals(U64);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let mut body = require_len(1, if exit { 100 } else { 68 }, bad);
    body.extend([
        raw_ptr(input, 0),
        ptr_off(word, input, 36),
        call(ok, H_IS_ZERO, vec![cp(word), c32(12)]),
        cond(ok, vec![], abort.clone()),
        ptr_off(receiver, input, 48),
        call(bad, H_IS_ZERO, vec![cp(receiver), c32(20)]),
        cond(bad, abort.clone(), vec![]),
    ]);
    let owner = if exit {
        let owner = b.local(Ty::RawPointer);
        body.extend([
            ptr_off(ptr, input, 68),
            call(ok, H_IS_ZERO, vec![cp(ptr), c32(12)]),
            cond(ok, vec![], abort.clone()),
            ptr_off(owner, input, 80),
            call(bad, H_IS_ZERO, vec![cp(owner), c32(20)]),
            cond(bad, abort.clone(), vec![]),
        ]);
        owner
    } else {
        receiver
    };
    body.extend([
        Statement::Assign(ptr, Rvalue::StaticPointer(first)),
        call(by_assets, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
    ]);
    // Save the requested word before the preview overwrites the input with its result.
    let mut inner = vec![
        ptr_off(shares, buf, 32),
        ptr_off(key, buf, 64),
        ptr_off(acc, buf, 160),
        ptr_off(log, buf, 192),
        cond(
            by_assets,
            vec![
                Statement::Assign(ptr, Rvalue::StaticPointer(preview_assets)),
                set(src, cp(buf)),
                set(dst, cp(shares)),
            ],
            vec![
                Statement::Assign(ptr, Rvalue::StaticPointer(second)),
                call(ok, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
                cond(ok, vec![], abort.clone()),
                Statement::Assign(ptr, Rvalue::StaticPointer(preview_shares)),
                set(src, cp(shares)),
                set(dst, cp(buf)),
            ],
        ),
        call(unit, H_COPY, vec![cp(ptr), cp(input), c32(4)]),
        ptr_off(ptr, input, 4),
        call(unit, H_COPY, vec![cp(ptr), cp(src), c32(32)]),
        call(desc, 1, vec![cp(0), c32(36)]),
        call(unit, H_COPY, vec![cp(input), cp(dst), c32(32)]),
    ];
    if exit {
        let caller = b.local(Ty::RawPointer);
        let allowance = pair_map_key(share_token::MODULE, "allowance", &BOB, &ALICE);
        assert!(allowance.len() <= 96);
        let prefix_len = allowance.len() - 44;
        let len = c32(allowance.len() as u64);
        for (id, name, bytes) in [
            (ST_CALLER, "caller", ALICE.as_slice()),
            (ST_PFX_ALLOWANCE, "allowance", &allowance[..prefix_len]),
        ] {
            let (ty, st) = bytes_static_decls(id + 50, id, name, bytes);
            declarations.extend([ty, st]);
        }
        let spend = vec![
            call(ok, H_U256_SUB, vec![cp(acc), cp(shares), cp(acc)]),
            cond(ok, vec![], abort.clone()),
            call(unit, H_WRITE, vec![cp(key), len.clone(), cp(acc), c32(32)]),
        ];
        let delegated = vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(ST_PFX_ALLOWANCE)),
            call(
                unit,
                H_BUILD_PAIR_KEY,
                vec![
                    cp(ptr),
                    c32(prefix_len as u64),
                    cp(owner),
                    cp(caller),
                    cp(key),
                ],
            ),
            call(status, H_READ_U256_CHECKED, vec![cp(key), len, cp(acc)]),
            bin(bad, BinaryOp::Ne, U8, cp(status), c8(0)),
            cond(bad, abort.clone(), vec![]),
            call(ok, H_U256_IS_MAX, vec![cp(acc)]),
            cond(ok, vec![], spend),
        ];
        inner.extend([
            Statement::Assign(caller, Rvalue::StaticPointer(ST_CALLER)),
            call(ok, H_BYTES_EQ, vec![cp(owner), cp(caller), c32(20)]),
            cond(ok, vec![], delegated),
        ]);
    }
    inner.extend([
        Statement::Assign(ptr, Rvalue::StaticPointer(ST_PFX_BALANCE)),
        call(
            unit,
            H_BUILD_MAP_KEY,
            vec![cp(ptr), c32(prefix.len() as u64), cp(owner), cp(key)],
        ),
    ]);
    let delta_op = if exit { H_U256_SUB } else { H_U256_ADD };
    for (slot, len, delta) in [
        (None, balance_key.len() as u64, shares),
        (Some(ST_SUPPLY), supply_len, shares),
        (Some(ST_ASSETS), assets_len, buf),
    ] {
        if let Some(id) = slot {
            inner.push(Statement::Assign(key, Rvalue::StaticPointer(id)));
        }
        inner.extend([
            call(
                status,
                H_READ_U256_CHECKED,
                vec![cp(key), c32(len), cp(acc)],
            ),
            bin(bad, BinaryOp::Ne, U8, cp(status), c8(0)),
            cond(bad, abort.clone(), vec![]),
            call(ok, delta_op, vec![cp(acc), cp(delta), cp(acc)]),
            cond(ok, vec![], abort.clone()),
        ]);
        if slot == Some(ST_ASSETS) {
            // The native vault caps total assets at u128.
            inner.extend([
                call(ok, H_IS_ZERO, vec![cp(acc), c32(16)]),
                cond(ok, vec![], abort.clone()),
            ]);
        }
        inner.push(call(
            unit,
            H_WRITE,
            vec![cp(key), c32(len), cp(acc), c32(32)],
        ));
    }
    let prefix_len = topics.len() as u64;
    inner.extend([
        Statement::Assign(ptr, Rvalue::StaticPointer(topics_id)),
        call(unit, H_COPY, vec![cp(ptr), cp(log), c32(prefix_len)]),
        ptr_off(ptr, log, prefix_len),
        call(unit, H_COPY, vec![cp(word), cp(ptr), c32(32)]),
    ]);
    let mut topics_len = prefix_len + 32;
    if exit {
        inner.extend([
            ptr_off(ptr, log, topics_len),
            call(unit, H_ZERO, vec![cp(ptr), c32(4)]),
            Statement::Store(u8_at(ptr, c32(0)), c8(32)),
            ptr_off(ptr, log, topics_len + 4),
            ptr_off(src, input, 68),
            call(unit, H_COPY, vec![cp(src), cp(ptr), c32(32)]),
        ]);
        topics_len += 36;
    }
    inner.push(sys(
        rc,
        b"rattle_emit_log",
        vec![cp(log), c32(topics_len), cp(buf), c32(64)],
    ));
    body.push(Statement::WithStorage(buf, Ty::Term(0), inner));
    body.push(Statement::Return(cp(desc)));
    if exit {
        b.build(3, "c_vault_exit", U64, body)
    } else {
        b.build(2, "c_vault_enter", U64, body)
    }
}

const ASSET_CALL: &str = "asset()";
const TOTAL_ASSETS_CALL: &str = "totalAssets()";
const VIRTUAL_SHARES_CALL: &str = "virtualShares()";
const FIRST_TOTAL_CALL: &str = "firstTotalAssets()";
const STORED_TOTAL_CALL: &str = "_totalAssets()";
const LAST_UPDATE_CALL: &str = "lastUpdate()";
const MAX_RATE_CALL: &str = "maxRate()";
const ACCOUNTING_VIEWS: [&str; 8] = [
    "performanceFee()",
    "performanceFeeRecipient()",
    "managementFee()",
    "managementFeeRecipient()",
    FIRST_TOTAL_CALL,
    STORED_TOTAL_CALL,
    LAST_UPDATE_CALL,
    MAX_RATE_CALL,
];
const AT_CALL: &str = "adapters(uint256)";
const LEN_CALL: &str = "adaptersLength()";
const MEMBER_CALL: &str = "isAdapter(address)";
const ADAPTER_VIEWS: [&str; 3] = [AT_CALL, LEN_CALL, MEMBER_CALL];
const CAP_COMMANDS: [(&str, &str); 4] = [
    (
        "increaseAbsoluteCap(bytes,uint256)",
        "IncreaseAbsoluteCap(bytes32,bytes,uint256)",
    ),
    (
        "decreaseAbsoluteCap(bytes,uint256)",
        "DecreaseAbsoluteCap(address,bytes32,bytes,uint256)",
    ),
    (
        "increaseRelativeCap(bytes,uint256)",
        "IncreaseRelativeCap(bytes32,bytes,uint256)",
    ),
    (
        "decreaseRelativeCap(bytes,uint256)",
        "DecreaseRelativeCap(address,bytes32,bytes,uint256)",
    ),
];
const CAP_VIEWS: [&str; 3] = [
    "allocation(bytes32)",
    "absoluteCap(bytes32)",
    "relativeCap(bytes32)",
];
const REGISTRY_CALL: &str = "adapterRegistry()";
const SENTINEL_CALL: &str = "isSentinel(address)";
const ALLOCATOR_CALL: &str = "isAllocator(address)";
const REGISTRY_ROLE_VIEWS: [&str; 3] = [REGISTRY_CALL, SENTINEL_CALL, ALLOCATOR_CALL];
const OWNER_CALL: &str = "owner()";
const CURATOR_CALL: &str = "curator()";
const RECEIVE_GATE_CALL: &str = "receiveSharesGate()";
const SEND_GATE_CALL: &str = "sendSharesGate()";
const AUTHORITY_VIEWS: [&str; 2] = [OWNER_CALL, CURATOR_CALL];
const SHARE_GATE_VIEWS: [&str; 2] = [RECEIVE_GATE_CALL, SEND_GATE_CALL];
const RECEIVE_ASSETS_CALL: &str = "receiveAssetsGate()";
const SEND_ASSETS_CALL: &str = "sendAssetsGate()";
const ASSET_GATE_VIEWS: [&str; 2] = [RECEIVE_ASSETS_CALL, SEND_ASSETS_CALL];
const ST_SEND_GATE: u64 = 1052;
const ST_RECEIVE_GATE: u64 = 1053;

fn share_gate_keys() -> [Vec<u8>; 2] {
    use rattle_morpho_v2::gates;
    [
        scalar_key(gates::MODULE, "send_shares_gate"),
        scalar_key(gates::MODULE, "receive_shares_gate"),
    ]
}

fn address_view(b: &mut FnBuilder, input: u32, id: u64, len: u64) -> Vec<Statement> {
    let [ptr, dst] = b.locals(Ty::RawPointer);
    let rc = b.local(U64);
    let bad = b.local(Ty::Bool);
    let unit = b.local(Ty::Unit);
    vec![
        Statement::Assign(ptr, Rvalue::StaticPointer(id)),
        ptr_off(dst, input, 12),
        sys(
            rc,
            b"rattle_storage_read",
            vec![cp(ptr), c32(len), cp(dst), c32(20)],
        ),
        bin(bad, BinaryOp::Ne, U64, cp(rc), c64((1u64 << 63) | 20)),
        // Native address views return zero for absent keys.
        cond(
            bad,
            vec![call(unit, H_ZERO, vec![cp(dst), c32(20)])],
            vec![],
        ),
        call(unit, H_ZERO, vec![cp(input), c32(12)]),
    ]
}

const DELAY_CALL: &str = "timelock(bytes4)";
const ABDICATED_CALL: &str = "abdicated(bytes4)";
const EXEC_AT_CALL: &str = "executableAt(bytes)";
const TIME_VIEWS: [&str; 3] = [DELAY_CALL, ABDICATED_CALL, EXEC_AT_CALL];

fn action_bytes(
    b: &mut FnBuilder,
    input: u32,
    src: u32,
    len: u32,
    pad: u32,
    head: u32,
    minimum: u64,
) -> Vec<Statement> {
    let ptr = b.local(Ty::RawPointer);
    let byte = b.local(U8);
    let ok = b.local(Ty::Bool);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let mut body = Vec::new();
    let [offset, end, tmp] = b.locals(U32);
    // ABI size cap fits two bytes. Reject high bits before offset arithmetic.
    let read_size = |out| {
        vec![
            call(ok, H_IS_ZERO, vec![cp(src), c32(30)]),
            cond(ok, vec![], abort.clone()),
            Statement::Assign(byte, Rvalue::Load(u8_at(src, c32(30)))),
            cast(out, U8, U32, cp(byte)),
            bin(out, BinaryOp::Shl(Mode::Strict), U32, cp(out), c32(8)),
            Statement::Assign(byte, Rvalue::Load(u8_at(src, c32(31)))),
            cast(tmp, U8, U32, cp(byte)),
            bin(out, BinaryOp::BitOr, U32, cp(out), cp(tmp)),
        ]
    };
    body.extend(read_size(offset));
    body.extend([
        bin(ok, BinaryOp::Ge, U32, cp(offset), c32(minimum)),
        cond(ok, vec![], abort.clone()),
        bin(tmp, BinaryOp::BitAnd, U32, cp(offset), c32(31)),
        bin(ok, BinaryOp::Eq, U32, cp(tmp), c32(0)),
        cond(ok, vec![], abort.clone()),
        bin(end, BinaryOp::Add(Mode::Strict), U32, cp(offset), c32(36)),
        bin(ok, BinaryOp::Le, U32, cp(end), cp(1)),
        cond(ok, vec![], abort.clone()),
        ptr_off(src, input, 4),
        ptr_off_op(src, src, cp(offset)),
    ]);
    body.extend(read_size(len));
    body.extend([
        ptr_off_op(src, input, cp(end)),
        bin(end, BinaryOp::Add(Mode::Strict), U32, cp(end), cp(len)),
        bin(ok, BinaryOp::Le, U32, cp(end), cp(1)),
        cond(ok, vec![], abort.clone()),
        // Word-aligned calldata guarantees enough room for the remaining padding.
        bin(tmp, BinaryOp::Sub(Mode::Strict), U32, cp(1), cp(end)),
        bin(pad, BinaryOp::BitAnd, U32, cp(tmp), c32(31)),
        ptr_off_op(ptr, input, cp(end)),
        call(ok, H_IS_ZERO, vec![cp(ptr), cp(pad)]),
        cond(ok, vec![], abort.clone()),
        bin(head, BinaryOp::Add(Mode::Strict), U32, cp(offset), c32(4)),
    ]);
    body
}
fn time_view(
    b: &mut FnBuilder,
    input: u32,
    key: u32,
    id: u64,
    prefix: u64,
    sig: &str,
) -> Vec<Statement> {
    let [ptr, src, dst] = b.locals(Ty::RawPointer);
    let unit = b.local(Ty::Unit);
    let ok = b.local(Ty::Bool);
    let rc = b.local(U64);
    let byte = b.local(U8);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let mut body = vec![
        Statement::Assign(ptr, Rvalue::StaticPointer(id)),
        call(unit, H_COPY, vec![cp(ptr), cp(key), c32(prefix)]),
        ptr_off(dst, key, prefix),
        ptr_off(src, input, 4),
    ];
    let dynamic = sig == EXEC_AT_CALL;
    if dynamic {
        let [len, pad, head] = b.locals(U32);
        body.extend(action_bytes(b, input, src, len, pad, head, 32));
        body.push(sys(
            rc,
            b"rattle_keccak256",
            vec![cp(src), cp(len), cp(dst)],
        ));
    } else {
        body.extend([
            ptr_off(ptr, input, 8),
            call(ok, H_IS_ZERO, vec![cp(ptr), c32(28)]),
            cond(ok, vec![], abort),
            call(unit, H_COPY, vec![cp(src), cp(dst), c32(4)]),
        ]);
    }
    let size = c32(prefix + if dynamic { 32 } else { 4 });
    if sig == ABDICATED_CALL {
        body.extend([
            call(unit, H_ZERO, vec![cp(input), c32(32)]),
            ptr_off(ptr, input, 31),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(key), size, cp(ptr), c32(1)],
            ),
            Statement::Assign(byte, Rvalue::Load(u8_at(ptr, c32(0)))),
            bin(ok, BinaryOp::Eq, U8, cp(byte), c8(1)),
            cond(
                ok,
                vec![],
                vec![Statement::Store(u8_at(ptr, c32(0)), c8(0))],
            ),
        ]);
    } else {
        body.push(call(
            unit,
            H_READ_U256_OR_ZERO,
            vec![cp(key), size, cp(input)],
        ));
        // Timelock storage uses little-endian words; the ABI needs big-endian.
        for i in 0..32 {
            body.push(Statement::Assign(byte, Rvalue::Load(u8_at(input, c32(i)))));
            body.push(Statement::Store(u8_at(key, c32(31 - i)), cp(byte)));
        }
        body.push(call(unit, H_COPY, vec![cp(key), cp(input), c32(32)]));
    }
    vec![Statement::WithStorage(key, Ty::Term(0), body)]
}

const PREDICATES: [&str; 4] = [
    "canSendShares(address)",
    "canReceiveShares(address)",
    "canSendAssets(address)",
    "canReceiveAssets(address)",
];
const VAULT_ADDRESS: u64 = 1600;

fn gate_view(
    b: &mut FnBuilder,
    input: u32,
    key: u64,
    len: usize,
    receive_assets: bool,
) -> Vec<Statement> {
    let [ptr, account, gate] = b.locals(Ty::RawPointer);
    let [ok, allowed] = b.locals(Ty::Bool);
    let rc = b.local(U64);
    let unit = b.local(Ty::Unit);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let mut body = vec![
        ptr_off(ptr, input, 4),
        call(ok, H_IS_ZERO, vec![cp(ptr), c32(12)]),
        cond(ok, vec![], abort.clone()),
        ptr_off(account, input, 16),
        set(allowed, Operand::Constant(Ty::Bool, 1)),
    ];
    let read = vec![
        Statement::Assign(ptr, Rvalue::StaticPointer(key)),
        sys(
            rc,
            b"rattle_storage_read",
            vec![cp(ptr), c32(len as u64), cp(gate), c32(20)],
        ),
        bin(ok, BinaryOp::Eq, U64, cp(rc), c64(0)),
        cond(
            ok,
            vec![],
            vec![
                bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 20)),
                cond(ok, vec![], abort),
                call(ok, H_IS_ZERO, vec![cp(gate), c32(20)]),
                cond(
                    ok,
                    vec![],
                    vec![call(
                        allowed,
                        H_BYTES_EQ,
                        vec![cp(gate), cp(account), c32(20)],
                    )],
                ),
            ],
        ),
    ];
    let check = Statement::WithStorage(gate, Ty::Term(0), read);
    if receive_assets {
        body.extend([
            Statement::Assign(ptr, Rvalue::StaticPointer(VAULT_ADDRESS)),
            call(ok, H_BYTES_EQ, vec![cp(ptr), cp(account), c32(20)]),
            cond(ok, vec![], vec![check]),
        ]);
    } else {
        body.push(check);
    }
    body.extend([
        call(unit, H_ZERO, vec![cp(input), c32(32)]),
        cond(
            allowed,
            vec![Statement::Store(u8_at(input, c32(31)), c8(1))],
            vec![],
        ),
    ]);
    body
}

fn build_asset_views(declarations: &mut Vec<Declaration>, total_len: u64) -> Function {
    use rattle_morpho_v2::{abi::selector, authority, erc4626, gates};
    use rattle_morpho_v2::{adapter, storage_codec::array_key};
    const LENGTH: u64 = 1093;
    const SLOT: u64 = 1094;
    const MEMBER: u64 = 1095;
    let length = scalar_key(adapter::MODULE, "adapters_len");
    let slot = array_key(adapter::MODULE, "adapters", 0);
    let member = map_key(adapter::MODULE, "is_adapter", &ZERO_ADDR);
    let prefix_len = slot.len() as u64 - 8;
    assert!(slot.len() <= 64);
    const ASSET: u64 = 1040;
    const TOTAL: u64 = 1041;
    const ADDRESS: u64 = 1042;
    const VIRTUAL: u64 = 1043;
    const SHARES_KEY: u64 = 1044;
    const OWNER: u64 = 1045;
    const CURATOR: u64 = 1046;
    const OWNER_KEY: u64 = 1047;
    const CURATOR_KEY: u64 = 1048;
    const RECEIVE_GATE: u64 = 1071;
    const SEND_GATE: u64 = 1072;
    const RECEIVE_ASSETS: u64 = 1073;
    const SEND_ASSETS: u64 = 1074;
    const RECEIVE_ASSETS_KEY: u64 = 1075;
    const SEND_ASSETS_KEY: u64 = 1076;
    const FIRST_KEY: u64 = 1086;
    const UPDATE_KEY: u64 = 1087;
    const RATE_KEY: u64 = 1091;
    let rate = scalar_key(rattle_morpho_v2::fees::MODULE, "max_rate");
    let first = scalar_key(rattle_morpho_v2::caps::MODULE, "first_total_assets");
    let update = scalar_key(rattle_morpho_v2::fees::MODULE, "last_update");
    const REGISTRY_KEY: u64 = 1080;
    const SENTINEL_PREFIX: u64 = 1081;
    const ALLOCATOR_PREFIX: u64 = 1082;
    let registry = scalar_key(rattle_morpho_v2::adapter::MODULE, "adapter_registry");
    let prefix = |field| {
        let mut key = map_key(authority::MODULE, field, &ZERO_ADDR);
        key.truncate(key.len() - 20);
        key
    };
    let sentinel = prefix("is_sentinel");
    let allocator = prefix("is_allocator");
    let receive_assets = scalar_key(gates::MODULE, "receive_assets_gate");
    let send_assets = scalar_key(gates::MODULE, "send_assets_gate");
    let [send, receive] = share_gate_keys();
    let owner = scalar_key(authority::MODULE, "owner");
    let curator = scalar_key(authority::MODULE, "curator");
    let shares_key = scalar_key(erc4626::MODULE, "virtual_shares");
    let key = scalar_key(erc4626::MODULE, "asset");
    for (id, name, bytes) in [
        (ADDRESS, "asset_address", key.as_slice()),
        (FIRST_KEY, "first_total_assets", first.as_slice()),
        (UPDATE_KEY, "last_update", update.as_slice()),
        (RATE_KEY, "max_rate", rate.as_slice()),
        (LENGTH, "length", length.as_slice()),
        (SLOT, "slot", &slot[..slot.len() - 8]),
        (MEMBER, "member", &member[..member.len() - 20]),
        (REGISTRY_KEY, "registry", registry.as_slice()),
        (SENTINEL_PREFIX, "sentinel", sentinel.as_slice()),
        (ALLOCATOR_PREFIX, "allocator", allocator.as_slice()),
        (OWNER_KEY, "owner", owner.as_slice()),
        (CURATOR_KEY, "curator", curator.as_slice()),
        (
            RECEIVE_ASSETS_KEY,
            "receive_assets",
            receive_assets.as_slice(),
        ),
        (SEND_ASSETS_KEY, "send_assets", send_assets.as_slice()),
        (SHARES_KEY, "virtual_shares", shares_key.as_slice()),
    ] {
        let (ty, st) = bytes_static_decls(id + 50, id, name, bytes);
        declarations.extend([ty, st]);
    }

    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(TY_BUF_96, vec![])]);
    let [input, ptr, account, role_key] = b.locals(Ty::RawPointer);
    let [bad, matched] = b.locals(Ty::Bool);
    let [rc, desc] = b.locals(U64);
    let status = b.local(U8);
    let unit = b.local(Ty::Unit);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let low_bits = b.local(U32);
    let mut body = vec![
        bin(bad, BinaryOp::Lt, U32, cp(1), c32(4)),
        cond(bad, abort.clone(), vec![]),
    ];
    // shortcut: latched vault or empty state; add live accrual for adapter fixtures.
    let total = vec![
        Statement::Assign(ptr, Rvalue::StaticPointer(ST_ASSETS)),
        call(
            status,
            H_READ_U256_CHECKED,
            vec![cp(ptr), c32(total_len), cp(input)],
        ),
        bin(bad, BinaryOp::Ne, U8, cp(status), c8(0)),
        cond(bad, abort.clone(), vec![]),
    ];
    let word = |id, len| {
        vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(id)),
            call(
                unit,
                H_READ_U256_OR_ZERO,
                vec![cp(ptr), c32(len), cp(input)],
            ),
        ]
    };
    // Reverse each stored little-endian u64 into the low eight ABI bytes.
    let u64_word = |key, len| {
        let mut handler = vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(key)),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(ptr), c32(len), cp(input), c32(8)],
            ),
            bin(matched, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 8)),
        ];
        let mut encode = Vec::new();
        for i in 0..8 {
            encode.push(Statement::Assign(
                status,
                Rvalue::Load(u8_at(input, c32(i))),
            ));
            encode.push(Statement::Store(u8_at(input, c32(31 - i)), cp(status)));
        }
        encode.push(call(unit, H_ZERO, vec![cp(input), c32(24)]));
        handler.push(cond(
            matched,
            encode,
            vec![call(unit, H_ZERO, vec![cp(input), c32(32)])],
        ));
        handler
    };
    let role = |id, len: u64| {
        vec![
            ptr_off(ptr, input, 4),
            call(matched, H_IS_ZERO, vec![cp(ptr), c32(12)]),
            cond(
                matched,
                vec![],
                vec![Statement::Abort(AbortKind::UserAbort)],
            ),
            ptr_off(account, input, 16),
            Statement::Assign(ptr, Rvalue::StaticPointer(id)),
            Statement::WithStorage(
                role_key,
                Ty::Term(0),
                vec![
                    call(
                        unit,
                        H_BUILD_MAP_KEY,
                        vec![cp(ptr), c32(len), cp(account), cp(role_key)],
                    ),
                    call(unit, H_ZERO, vec![cp(input), c32(32)]),
                    ptr_off(ptr, input, 31),
                    sys(
                        rc,
                        b"rattle_storage_read",
                        vec![cp(role_key), c32(len + 20), cp(ptr), c32(1)],
                    ),
                    Statement::Assign(status, Rvalue::Load(u8_at(ptr, c32(0)))),
                    bin(bad, BinaryOp::Ne, U8, cp(status), c8(1)),
                    cond(
                        bad,
                        vec![Statement::Store(u8_at(ptr, c32(0)), c8(0))],
                        vec![],
                    ),
                ],
            ),
        ]
    };
    // Compare all 256 bits before using the low eight bytes as the array suffix.
    let length_word = u64_word(LENGTH, length.len() as u64);
    let mut indexed = vec![
        ptr_off(ptr, input, 4),
        call(unit, H_COPY, vec![cp(ptr), cp(role_key), c32(32)]),
    ];
    indexed.extend(length_word.clone());
    indexed.extend([
        ptr_off(account, role_key, 32),
        call(
            matched,
            H_U256_SUB,
            vec![cp(role_key), cp(input), cp(account)],
        ),
        cond(matched, abort.clone(), vec![]),
        // Stage the suffix outside the key: the forward copy would overlap.
        ptr_off(ptr, role_key, 24),
        call(unit, H_COPY, vec![cp(ptr), cp(input), c32(8)]),
        set(ptr, cp(input)),
        ptr_off(account, role_key, prefix_len),
        call(unit, H_COPY, vec![cp(ptr), cp(account), c32(8)]),
        Statement::Assign(ptr, Rvalue::StaticPointer(SLOT)),
        call(unit, H_COPY, vec![cp(ptr), cp(role_key), c32(prefix_len)]),
        call(unit, H_ZERO, vec![cp(input), c32(32)]),
        ptr_off(ptr, input, 12),
        sys(
            rc,
            b"rattle_storage_read",
            vec![cp(role_key), c32(prefix_len + 8), cp(ptr), c32(20)],
        ),
    ]);
    let cap_handlers = ["allocation", "absolute_cap", "relative_cap"].map(|field| {
        let mut prefix = map_key(rattle_morpho_v2::caps::MODULE, field, &[0; 32]);
        let len = prefix.len() as u64;
        assert!(len <= 96);
        prefix.truncate(prefix.len() - 32);
        let id = 1200 + declarations.len() as u64;
        let (ty, st) = bytes_static_decls(id + 1, id, field, &prefix);
        declarations.extend([ty, st]);
        let lookup = vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(id)),
            call(unit, H_COPY, vec![cp(ptr), cp(role_key), c32(len - 32)]),
            ptr_off(ptr, role_key, len - 32),
            ptr_off(account, input, 4),
            call(unit, H_COPY, vec![cp(account), cp(ptr), c32(32)]),
            call(
                unit,
                H_READ_U256_OR_ZERO,
                vec![cp(role_key), c32(len), cp(input)],
            ),
        ];
        vec![Statement::WithStorage(role_key, Ty::Term(0), lookup)]
    });
    use rattle_morpho_v2::{storage_codec::action_key, timelock::MODULE};
    let time_keys = [
        map_key(MODULE, "timelock", &[0; 4]),
        map_key(MODULE, "abdicated", &[0; 4]),
        action_key(MODULE, "executable_at", &[]),
    ];
    let times = TIME_VIEWS
        .into_iter()
        .zip(time_keys)
        .enumerate()
        .map(|(i, (sig, key))| {
            let id = 1500 + i as u64;
            let prefix = &key[..key.len() - if sig == EXEC_AT_CALL { 32 } else { 4 }];
            let (ty, st) = bytes_static_decls(id + 10, id, sig, prefix);
            declarations.extend([ty, st]);
            (
                id + 20,
                sig,
                time_view(&mut b, input, role_key, id, prefix.len() as u64, sig),
            )
        })
        .collect::<Vec<_>>();
    let (ty, st) = bytes_static_decls(1650, VAULT_ADDRESS, "vault", &SPENDER);
    declarations.extend([ty, st]);
    let predicates = [
        (ST_SEND_GATE, send.len()),
        (ST_RECEIVE_GATE, receive.len()),
        (SEND_ASSETS_KEY, send_assets.len()),
        (RECEIVE_ASSETS_KEY, receive_assets.len()),
    ]
    .into_iter()
    .zip(PREDICATES)
    .enumerate()
    .map(|(i, ((key, len), sig))| {
        (
            1601 + i as u64,
            sig,
            gate_view(&mut b, input, key, len, key == RECEIVE_ASSETS_KEY),
        )
    })
    .collect::<Vec<_>>();
    let mut dispatch = abort;
    let mut address = |id, len| address_view(&mut b, input, id, len);
    let fields = [
        "performance_fee",
        "performance_fee_recipient",
        "management_fee",
        "management_fee_recipient",
    ];
    let mut fees = Vec::new();
    for (i, field) in fields.into_iter().enumerate() {
        let key = scalar_key(rattle_morpho_v2::fees::MODULE, field);
        let id = 1400 + i as u64;
        let (ty, st) = bytes_static_decls(id + 50, id, field, &key);
        declarations.extend([ty, st]);
        let len = key.len() as u64;
        let handler = if field.ends_with("_recipient") {
            address(id, len)
        } else {
            word(id, len)
        };
        fees.push((id + 10, ACCOUNTING_VIEWS[i], handler));
    }
    for (id, signature, handler) in [
        (1096, LEN_CALL, length_word),
        (1097, MEMBER_CALL, role(MEMBER, member.len() as u64 - 20)),
        (
            1098,
            AT_CALL,
            vec![Statement::WithStorage(role_key, Ty::Term(0), indexed)],
        ),
        (TOTAL, TOTAL_ASSETS_CALL, total),
        (
            VIRTUAL,
            VIRTUAL_SHARES_CALL,
            word(SHARES_KEY, shares_key.len() as u64),
        ),
        (1088, FIRST_TOTAL_CALL, word(FIRST_KEY, first.len() as u64)),
        (1089, STORED_TOTAL_CALL, word(ST_ASSETS, total_len)),
        (
            1090,
            LAST_UPDATE_CALL,
            u64_word(UPDATE_KEY, update.len() as u64),
        ),
        (1092, MAX_RATE_CALL, u64_word(RATE_KEY, rate.len() as u64)),
        (ASSET, ASSET_CALL, address(ADDRESS, key.len() as u64)),
        (
            1083,
            REGISTRY_CALL,
            address(REGISTRY_KEY, registry.len() as u64),
        ),
        (
            1084,
            SENTINEL_CALL,
            role(SENTINEL_PREFIX, sentinel.len() as u64),
        ),
        (
            1085,
            ALLOCATOR_CALL,
            role(ALLOCATOR_PREFIX, allocator.len() as u64),
        ),
        (OWNER, OWNER_CALL, address(OWNER_KEY, owner.len() as u64)),
        (
            CURATOR,
            CURATOR_CALL,
            address(CURATOR_KEY, curator.len() as u64),
        ),
        (
            RECEIVE_GATE,
            RECEIVE_GATE_CALL,
            address(ST_RECEIVE_GATE, receive.len() as u64),
        ),
        (
            SEND_GATE,
            SEND_GATE_CALL,
            address(ST_SEND_GATE, send.len() as u64),
        ),
        (
            RECEIVE_ASSETS,
            RECEIVE_ASSETS_CALL,
            address(RECEIVE_ASSETS_KEY, receive_assets.len() as u64),
        ),
        (
            SEND_ASSETS,
            SEND_ASSETS_CALL,
            address(SEND_ASSETS_KEY, send_assets.len() as u64),
        ),
    ]
    .into_iter()
    .chain(
        (1200..)
            .zip(CAP_VIEWS)
            .zip(cap_handlers)
            .map(|((id, sig), handler)| (id, sig, handler)),
    )
    .chain(predicates)
    .chain(times)
    .chain(fees)
    {
        let (ty, st) = bytes_static_decls(id + 50, id, signature, &selector(signature));
        declarations.extend([ty, st]);
        let mut branch = if matches!(
            signature,
            ASSET_CALL | TOTAL_ASSETS_CALL | VIRTUAL_SHARES_CALL
        ) {
            require_len(1, 4, bad)
        } else {
            abi_view_length(signature, bad, low_bits)
        };
        branch.extend(handler);
        dispatch = vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(id)),
            call(matched, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
            cond(matched, branch, dispatch),
        ];
    }
    body.push(raw_ptr(input, 0));
    body.extend(dispatch);
    body.extend(pack_desc(0, 32, rc, desc));
    b.build(4, "c_vault_views", U64, body)
}

const ST_CALLER: u64 = 1034;
const TRANSFER_CALL: &str = "transfer(address,uint256)";
const APPROVE_CALL: &str = "approve(address,uint256)";
const TRANSFER_FROM_CALL: &str = "transferFrom(address,address,uint256)";
const TRANSFER_EVENT: &str = "Transfer(address,address,uint256)";
const APPROVAL_EVENT: &str = "Approval(address,address,uint256)";
const SPEND_EVENT: &str = "AllowanceUpdatedByTransferFrom(address,address,uint256)";

fn share_gate_checks(b: &mut FnBuilder, buf: u32, gates: [(u64, usize, u32); 2]) -> Vec<Statement> {
    let ptr = b.local(Ty::RawPointer);
    let rc = b.local(U64);
    let [bad, ok] = b.locals(Ty::Bool);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let mut inner = Vec::new();
    // A configured fixture gate admits only its namesake account.
    for (key, len, account) in gates {
        inner.extend([
            Statement::Assign(ptr, Rvalue::StaticPointer(key)),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(ptr), c32(len as u64), cp(buf), c32(20)],
            ),
            bin(bad, BinaryOp::Ne, U64, cp(rc), c64(0)),
            cond(
                bad,
                vec![
                    bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1u64 << 63) | 20)),
                    cond(ok, vec![], abort.clone()),
                    call(ok, H_IS_ZERO, vec![cp(buf), c32(20)]),
                    cond(
                        ok,
                        vec![],
                        vec![
                            call(ok, H_BYTES_EQ, vec![cp(buf), cp(account), c32(20)]),
                            cond(ok, vec![], abort.clone()),
                        ],
                    ),
                ],
                vec![],
            ),
        ]);
    }

    inner
}

fn build_router_transfer(declarations: &mut Vec<Declaration>) -> [Function; 3] {
    use rattle_morpho_v2::{abi::selector, crypto::keccak256};
    const SELECTOR: u64 = 1050;
    const TOPICS: u64 = 1051;
    const WORK: u64 = 1054;
    const APPROVAL: u64 = 1055;
    const SPEND: u64 = 1056;
    let [send, receive] = share_gate_keys();
    let mut add = |id, name: &str, bytes: &[u8]| {
        let (ty, st) = bytes_static_decls(id + 50, id, name, bytes);
        declarations.extend([ty, st]);
    };
    add(ST_SEND_GATE, "send_gate", &send);
    add(ST_RECEIVE_GATE, "receive_gate", &receive);
    for (id, event) in [
        (TOPICS, TRANSFER_EVENT),
        (APPROVAL, APPROVAL_EVENT),
        (SPEND, SPEND_EVENT),
    ] {
        let mut topics = 3u32.to_le_bytes().to_vec();
        topics.extend(32u32.to_le_bytes());
        topics.extend(keccak256(event.as_bytes()));
        for _ in 0..2 {
            topics.extend(32u32.to_le_bytes());
            topics.extend([0; 32]);
        }
        add(id, event, &topics);
    }
    let routes = [
        (5, "c_xfer", SELECTOR, TRANSFER_CALL),
        (6, "c_xfer_approve", 1057, APPROVE_CALL),
        (7, "c_xfer_from", 1058, TRANSFER_FROM_CALL),
    ];
    for (_, _, id, signature) in routes {
        add(id, signature, &selector(signature));
    }
    declarations.extend([
        word_buf_decl(TY_BUF_32, "Buf32", 4),
        word_buf_decl(TY_BUF_64, "Buf64", 8),
        // Topics (112), allowance key (96), remaining allowance (32).
        word_buf_decl(WORK, "ShareWork", 30),
    ]);
    let key_len = pair_map_key(native_shares::MODULE, "allowance", &BOB, &ALICE).len() as u64;
    assert!(key_len <= 96);
    routes.map(|(id, name, selector_id, signature)| {
        let approve = signature == APPROVE_CALL;
        let delegated = signature == TRANSFER_FROM_CALL;
        let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(WORK, vec![])]);
        let [input, ptr, word, to, amount, caller, buf, owner, key, remaining] =
            b.locals(Ty::RawPointer);
        let [ok, bad, update] = b.locals(Ty::Bool);
        let [rc, desc] = b.locals(U64);
        let unit = b.local(Ty::Unit);
        let status = b.local(U8);
        let abort = vec![Statement::Abort(AbortKind::UserAbort)];
        let end = if delegated { 100 } else { 68 };
        let mut body = require_len(1, end, bad);
        body.extend([
            raw_ptr(input, 0),
            Statement::Assign(ptr, Rvalue::StaticPointer(selector_id)),
            call(ok, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
            cond(ok, vec![], abort.clone()),
            ptr_off(amount, input, end - 32),
            Statement::Assign(caller, Rvalue::StaticPointer(ST_CALLER)),
            set(owner, cp(caller)),
        ]);
        for (offset, account) in [(4, owner), (end - 64, to)] {
            if account == owner && !delegated {
                continue;
            }
            body.extend([
                ptr_off(word, input, offset),
                call(ok, H_IS_ZERO, vec![cp(word), c32(12)]),
                cond(ok, vec![], abort.clone()),
                ptr_off(account, input, offset + 12),
            ]);
            // Native approve permits a zero spender, unlike transfer endpoints.
            if !approve {
                body.extend([
                    call(bad, H_IS_ZERO, vec![cp(account), c32(20)]),
                    cond(bad, abort.clone(), vec![]),
                ]);
            }
        }
        let mut inner = Vec::new();
        if !approve {
            inner.extend(share_gate_checks(
                &mut b,
                buf,
                [
                    (ST_SEND_GATE, send.len(), owner),
                    (ST_RECEIVE_GATE, receive.len(), to),
                ],
            ));
        }
        let emit = |event, second, value| {
            vec![
                Statement::Assign(ptr, Rvalue::StaticPointer(event)),
                call(unit, H_COPY, vec![cp(ptr), cp(buf), c32(112)]),
                ptr_off(ptr, buf, 56),
                call(unit, H_COPY, vec![cp(owner), cp(ptr), c32(20)]),
                ptr_off(ptr, buf, 92),
                call(unit, H_COPY, vec![cp(second), cp(ptr), c32(20)]),
                sys(
                    rc,
                    b"rattle_emit_log",
                    vec![cp(buf), c32(112), cp(value), c32(32)],
                ),
            ]
        };
        let allowance_key = |spender| {
            vec![
                ptr_off(key, buf, 112),
                Statement::Assign(ptr, Rvalue::StaticPointer(ST_PFX_ALLOWANCE)),
                call(
                    unit,
                    H_BUILD_PAIR_KEY,
                    vec![cp(ptr), c32(key_len - 44), cp(owner), cp(spender), cp(key)],
                ),
            ]
        };
        let write = |value| {
            call(
                unit,
                H_WRITE,
                vec![cp(key), c32(key_len), cp(value), c32(32)],
            )
        };
        if approve {
            inner.extend(allowance_key(to));
            inner.push(write(amount));
            inner.extend(emit(APPROVAL, to, amount));
        } else {
            if delegated {
                let mut check = allowance_key(caller);
                check.extend([
                    ptr_off(remaining, buf, 208),
                    call(
                        status,
                        H_READ_U256_CHECKED,
                        vec![cp(key), c32(key_len), cp(remaining)],
                    ),
                    bin(bad, BinaryOp::Ne, U8, cp(status), c8(u64::from(STATUS_OK))),
                    cond(bad, abort.clone(), vec![]),
                    call(ok, H_U256_IS_MAX, vec![cp(remaining)]),
                    cond(
                        ok,
                        vec![],
                        vec![
                            call(
                                ok,
                                H_U256_SUB,
                                vec![cp(remaining), cp(amount), cp(remaining)],
                            ),
                            cond(ok, vec![], abort.clone()),
                            set(update, Operand::Constant(Ty::Bool, 1)),
                        ],
                    ),
                ]);
                inner.extend([
                    set(update, Operand::Constant(Ty::Bool, 0)),
                    call(ok, H_BYTES_EQ, vec![cp(owner), cp(caller), c32(20)]),
                    cond(ok, vec![], check),
                ]);
            }
            inner.extend([
                call(
                    status,
                    H_TRANSFER_SHARES,
                    vec![cp(owner), cp(to), cp(amount)],
                ),
                bin(bad, BinaryOp::Ne, U8, cp(status), c8(u64::from(STATUS_OK))),
                cond(bad, abort, vec![]),
            ]);
            // Defer the debit and its event until both balance checks pass.
            if delegated {
                let mut spend = vec![write(remaining)];
                spend.extend(emit(SPEND, caller, remaining));
                inner.push(cond(update, spend, vec![]));
            }
            inner.extend(emit(TOPICS, to, amount));
        }
        body.extend([
            Statement::WithStorage(buf, Ty::Term(0), inner),
            call(unit, H_ZERO, vec![cp(input), c32(31)]),
            Statement::Store(u8_at(input, c32(31)), c8(1)),
        ]);
        body.extend(pack_desc(0, 32, rc, desc));
        b.build(id, name, U64, body)
    })
}

const NAME_CALL: &str = "name()";
const SYMBOL_CALL: &str = "symbol()";
const DECIMALS_CALL: &str = "decimals()";
const SUPPLY_CALL: &str = "totalSupply()";
const BALANCE_CALL: &str = "balanceOf(address)";
const ALLOWANCE_CALL: &str = "allowance(address,address)";
const NONCES_CALL: &str = "nonces(address)";
const DOMAIN_CALL: &str = "DOMAIN_SEPARATOR()";
const PERMIT_VIEWS: [&str; 3] = [ALLOWANCE_CALL, NONCES_CALL, DOMAIN_CALL];
const PENALTY_CALL: &str = "forceDeallocatePenalty(address)";
const LIQUIDITY_CALL: &str = "liquidityAdapter()";
const DATA_CALL: &str = "liquidityData()";
const LIQUIDITY_VIEWS: [&str; 3] = [PENALTY_CALL, LIQUIDITY_CALL, DATA_CALL];
const SHARE_VIEWS: [&str; 11] = [
    NAME_CALL,
    SYMBOL_CALL,
    DECIMALS_CALL,
    SUPPLY_CALL,
    BALANCE_CALL,
    ALLOWANCE_CALL,
    NONCES_CALL,
    DOMAIN_CALL,
    PENALTY_CALL,
    LIQUIDITY_CALL,
    DATA_CALL,
];

// AbiReader permits unused whole words, but never truncated or unaligned arguments.
fn abi_view_length(signature: &str, bad: u32, low_bits: u32) -> Vec<Statement> {
    let min = match signature {
        ALLOWANCE_CALL | SET_SENTINEL | SET_NAME | SET_SYMBOL | SUBMIT | REVOKE => 68,
        SET_OWNER | SET_CURATOR | ADD_ADAPTER | REMOVE_ADAPTER | SET_REGISTRY | SET_MAX_RATE => 36,
        sig if GATE_SETTERS.iter().any(|g| g.0 == sig) => 36,
        SET_ALLOC | SET_PENALTY | INC_TIME | DEC_TIME => 68,
        sig if FEE_EDITS.iter().any(|f| f.0 == sig) => 36,
        ABDICATE => 36,
        SET_LIQ => 100,
        sig if CAP_COMMANDS.iter().any(|c| c.0 == sig) => 100,
        ACCRUE | ACCRUE_VIEW | LEN_CALL | LIQUIDITY_CALL | DATA_CALL => 4,
        PENALTY_CALL => 36,
        sig if PREDICATES.contains(&sig) => 36,
        sig if CAP_VIEWS.contains(&sig) || TIME_VIEWS.contains(&sig) => 36,
        AT_CALL | MEMBER_CALL | NONCES_CALL | SENTINEL_CALL | ALLOCATOR_CALL => 36,
        REGISTRY_CALL => 4,
        sig if ACCOUNTING_VIEWS.contains(&sig) => 4,
        DOMAIN_CALL | OWNER_CALL | CURATOR_CALL | RECEIVE_GATE_CALL | SEND_GATE_CALL
        | RECEIVE_ASSETS_CALL | SEND_ASSETS_CALL => 4,
        _ => unreachable!(),
    };
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    vec![
        bin(bad, BinaryOp::Lt, U32, cp(1), c32(min)),
        cond(bad, abort.clone(), vec![]),
        bin(
            bad,
            BinaryOp::Gt,
            U32,
            cp(1),
            c32(rattle_morpho_v2::types::MAX_ABI_BYTES as u64),
        ),
        cond(bad, abort.clone(), vec![]),
        bin(low_bits, BinaryOp::BitAnd, U32, cp(1), c32(31)),
        bin(bad, BinaryOp::Ne, U32, cp(low_bits), c32(4)),
        cond(bad, abort, vec![]),
    ]
}

fn build_share_views(declarations: &mut Vec<Declaration>, supply_len: u64) -> Function {
    use rattle_morpho_v2::adapter;
    use rattle_morpho_v2::{abi::selector, erc4626};
    const VAULT_DECIMALS: u64 = 1060;
    const PENALTY: u64 = 1311;
    const LIQUIDITY: u64 = 1312;
    const DATA: u64 = 1313;
    let mut add = |id, name: &str, bytes: &[u8]| {
        let (ty, st) = bytes_static_decls(id + 50, id, name, bytes);
        declarations.extend([ty, st]);
        bytes.len() as u64
    };
    let name = add(
        ST_K_NAME,
        "name",
        &scalar_key(native_shares::MODULE, "name"),
    );
    let symbol = add(
        ST_K_SYMBOL,
        "symbol",
        &scalar_key(native_shares::MODULE, "symbol"),
    );
    let decimals = add(
        ST_K_DECIMALS,
        "decimals",
        &scalar_key(native_shares::MODULE, "decimals"),
    );
    let vault_decimals = add(
        VAULT_DECIMALS,
        "vault_decimals",
        &scalar_key(erc4626::MODULE, "decimals"),
    );

    let penalty = map_key(adapter::MODULE, "force_deallocate_penalty", &ZERO_ADDR);
    let penalty_prefix = add(PENALTY, "penalty", &penalty[..penalty.len() - 20]);
    let liquidity = add(
        LIQUIDITY,
        "liquidity_adapter",
        &scalar_key(adapter::MODULE, "liquidity_adapter"),
    );
    let data = add(
        DATA,
        "liquidity_data",
        &scalar_key(adapter::MODULE, "liquidity_data"),
    );
    let nonce_key = map_key(native_shares::MODULE, "nonces", &ALICE);
    let nonce_prefix = add(ST_PFX_NONCES, "nonces", &nonce_key[..nonce_key.len() - 20]);
    let allowance_len = pair_map_key(native_shares::MODULE, "allowance", &ALICE, &BOB).len() as u64;
    // Mirror native_dispatch's chain ID and verifying contract, not its digest.
    const DOMAIN_INPUT: u64 = 1070;
    let mut domain = rattle_morpho_v2::permit::DOMAIN_TYPEHASH.to_vec();
    domain.extend(U256::ONE.to_be_bytes());
    domain.extend([0; 12]);
    domain.extend(SPENDER);
    add(DOMAIN_INPUT, "domain_input", &domain);
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(TY_BUF_96, vec![])]);
    let [input, ptr, dst, account, spender, key] = b.locals(Ty::RawPointer);
    let low_bits = b.local(U32);
    let [bad, matched] = b.locals(Ty::Bool);
    let [rc, desc, len, tmp] = b.locals(U64);
    let [byte, precision] = b.locals(U8);
    let unit = b.local(Ty::Unit);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];

    // ABI bytes: offset, length, then zero-padded data. MAX_META_LEN fits two bytes.
    let metadata = |id, klen| {
        vec![
            call(unit, H_ZERO, vec![cp(input), c32(64 + MAX_META_LEN)]),
            Statement::Store(u8_at(input, c32(31)), c8(32)),
            Statement::Assign(ptr, Rvalue::StaticPointer(id)),
            ptr_off(dst, input, 64),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(ptr), c32(klen), cp(dst), c32(MAX_META_LEN)],
            ),
            bin(len, BinaryOp::BitAnd, U64, cp(rc), c64(0xffff_ffff)),
            bin(tmp, BinaryOp::Shr(Mode::Strict), U64, cp(len), c64(8)),
            cast(byte, U64, U8, cp(tmp)),
            Statement::Store(u8_at(input, c32(62)), cp(byte)),
            bin(tmp, BinaryOp::BitAnd, U64, cp(len), c64(255)),
            cast(byte, U64, U8, cp(tmp)),
            Statement::Store(u8_at(input, c32(63)), cp(byte)),
            bin(tmp, BinaryOp::Add(Mode::Strict), U64, cp(len), c64(64 + 31)),
            bin(tmp, BinaryOp::BitAnd, U64, cp(tmp), c64(!31)),
            bin(desc, BinaryOp::Shl(Mode::Strict), U64, cp(tmp), c64(32)),
            cast(tmp, U32, U64, cp(0)),
            bin(desc, BinaryOp::BitOr, U64, cp(desc), cp(tmp)),
            Statement::Return(cp(desc)),
        ]
    };
    let read_decimal = |id, klen| {
        vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(id)),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(ptr), c32(klen), cp(dst), c32(1)],
            ),
            bin(bad, BinaryOp::Ne, U64, cp(rc), c64((1 << 63) | 1)),
            cond(
                bad,
                vec![Statement::Store(u8_at(dst, c32(0)), c8(0))],
                vec![],
            ),
        ]
    };
    let mut decimal_word = vec![
        call(unit, H_ZERO, vec![cp(input), c32(32)]),
        ptr_off(dst, input, 31),
    ];
    decimal_word.extend(read_decimal(VAULT_DECIMALS, vault_decimals));
    decimal_word.extend([
        Statement::Assign(precision, Rvalue::Load(u8_at(dst, c32(0)))),
        bin(bad, BinaryOp::Eq, U8, cp(precision), c8(0)),
        cond(bad, read_decimal(ST_K_DECIMALS, decimals), vec![]),
    ]);
    let supply = vec![
        Statement::Assign(ptr, Rvalue::StaticPointer(ST_SUPPLY)),
        call(
            unit,
            H_READ_U256_OR_ZERO,
            vec![cp(ptr), c32(supply_len), cp(input)],
        ),
    ];
    let address = |offset, out| {
        [
            ptr_off(ptr, input, offset),
            call(matched, H_IS_ZERO, vec![cp(ptr), c32(12)]),
            cond(matched, vec![], abort.clone()),
            ptr_off(out, input, offset + 12),
        ]
    };
    let lookup = |prefix, prefix_len, pair| {
        let mut args = vec![cp(ptr), c32(prefix_len), cp(account)];
        let mut handler = address(4, account).to_vec();
        let (helper, suffix) = if pair {
            handler.extend(address(36, spender));
            args.push(cp(spender));
            (H_BUILD_PAIR_KEY, 44)
        } else {
            (H_BUILD_MAP_KEY, 20)
        };
        args.push(cp(key));
        handler.extend([
            Statement::Assign(ptr, Rvalue::StaticPointer(prefix)),
            Statement::WithStorage(
                key,
                Ty::Term(0),
                vec![
                    call(unit, helper, args),
                    call(
                        unit,
                        H_READ_U256_OR_ZERO,
                        vec![cp(key), c32(prefix_len + suffix), cp(input)],
                    ),
                ],
            ),
        ]);
        handler
    };
    let balance_prefix = map_key(native_shares::MODULE, "balance_of", &ALICE).len() as u64 - 20;
    let handlers = [
        metadata(ST_K_NAME, name),
        metadata(ST_K_SYMBOL, symbol),
        decimal_word,
        supply,
        lookup(ST_PFX_BALANCE, balance_prefix, false),
        lookup(ST_PFX_ALLOWANCE, allowance_len - 44, true),
        lookup(ST_PFX_NONCES, nonce_prefix, false),
        vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(DOMAIN_INPUT)),
            sys(rc, b"rattle_keccak256", vec![cp(ptr), c32(96), cp(input)]),
        ],
        lookup(PENALTY, penalty_prefix, false),
        address_view(&mut b, input, LIQUIDITY, liquidity),
        metadata(DATA, data),
    ];
    let mut dispatch = abort.clone();
    for (i, (signature, handler)) in SHARE_VIEWS.into_iter().zip(handlers).enumerate() {
        let id = 1300 + i as u64;
        add(id, signature, &selector(signature));
        let mut branch =
            if PERMIT_VIEWS.contains(&signature) || LIQUIDITY_VIEWS.contains(&signature) {
                abi_view_length(signature, bad, low_bits)
            } else {
                require_len(1, if signature == BALANCE_CALL { 36 } else { 4 }, bad)
            };
        branch.extend(handler);
        dispatch = vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(id)),
            call(matched, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
            cond(matched, branch, dispatch),
        ];
    }
    let mut body = vec![
        bin(bad, BinaryOp::Lt, U32, cp(1), c32(4)),
        cond(bad, abort, vec![]),
        raw_ptr(input, 0),
    ];
    body.extend(dispatch);
    body.extend(pack_desc(0, 32, rc, desc));
    declarations.push(word_buf_decl(TY_BUF_96, "ViewKey", 12));
    b.build(8, "c_y_share_views", U64, body)
}

const ACCRUE: &str = "accrueInterest()";
const ACCRUE_VIEW: &str = "accrueInterestView()";

// shortcut: idle 18-decimal vault with open gates; reject active adapters and gates
// until the router fixture supplies their external ports.
fn build_accrual_view(declarations: &mut Vec<Declaration>, now: u64, balance: U256) -> Function {
    use rattle_morpho_v2::{abi::selector, adapter, caps, fees, gates};
    const WORK: u64 = 1800;
    declarations.push(word_buf_decl(WORK, "Accrual", 64));
    let mut add = |id, name: &str, data: &[u8]| {
        let (ty, st) = bytes_static_decls(id + 100, id, name, data);
        declarations.extend([ty, st]);
        data.len() as u64
    };
    add(1801, ACCRUE_VIEW, &selector(ACCRUE_VIEW));
    add(1802, "clock", &U256::from_u64(now).to_be_bytes());
    add(1803, "idle", &balance.to_be_bytes());
    add(1804, "wad", &U256::WAD.to_be_bytes());
    add(1805, "one", &U256::ONE.to_be_bytes());
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(WORK, vec![])]);
    let [input, buf, key, x, y, z, assets, supply, elapsed, rate, pf, mf, interest, net, one, wad, idle, clock, tmp] =
        b.locals(Ty::RawPointer);
    let [ok, bad] = b.locals(Ty::Bool);
    let [rc, desc] = b.locals(U64);
    let byte = b.local(U8);
    let unit = b.local(Ty::Unit);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let low = b.local(U32);
    let mut body = abi_view_length(ACCRUE_VIEW, bad, low);
    body.extend([
        raw_ptr(input, 0),
        Statement::Assign(key, Rvalue::StaticPointer(1801)),
        call(ok, H_BYTES_EQ, vec![cp(input), cp(key), c32(4)]),
        cond(ok, vec![], abort.clone()),
    ]);
    let mut inner = vec![
        call(unit, H_ZERO, vec![cp(buf), c32(512)]),
        Statement::Assign(clock, Rvalue::StaticPointer(1802)),
        Statement::Assign(idle, Rvalue::StaticPointer(1803)),
        Statement::Assign(wad, Rvalue::StaticPointer(1804)),
        Statement::Assign(one, Rvalue::StaticPointer(1805)),
    ];
    for (i, p) in [
        x, y, z, assets, supply, elapsed, rate, pf, mf, interest, net, tmp,
    ]
    .into_iter()
    .enumerate()
    {
        inner.push(ptr_off(p, buf, 32 * i as u64));
    }
    let mut read = |id, module, field, dst, n| {
        let len = add(id, field, &scalar_key(module, field));
        vec![
            Statement::Assign(key, Rvalue::StaticPointer(id)),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(key), c32(len), cp(dst), c32(n)],
            ),
            bin(bad, BinaryOp::Ne, U64, cp(rc), c64(0)),
            cond(
                bad,
                vec![
                    bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | n)),
                    cond(ok, vec![], abort.clone()),
                ],
                vec![],
            ),
        ]
    };
    let copy = |src, dst| call(unit, H_COPY, vec![cp(src), cp(dst), c32(32)]);
    let checked = |op, a, b, d| {
        [
            call(ok, op, vec![cp(a), cp(b), cp(d)]),
            cond(ok, vec![], abort.clone()),
        ]
    };
    let mul = |a, b, d, out| {
        [
            copy(a, x),
            copy(b, y),
            copy(d, z),
            sys(
                rc,
                b"rattle_muldiv256",
                vec![cp(buf), c32(96), cp(out), c32(0)],
            ),
            bin(bad, BinaryOp::Ne, U64, cp(rc), c64(0)),
            cond(bad, abort.clone(), vec![]),
        ]
    };
    inner.extend(read(1810, fees::MODULE, "total_assets", assets, 32));
    inner.extend(read(1811, caps::MODULE, "first_total_assets", tmp, 32));
    inner.push(call(ok, H_IS_ZERO, vec![cp(tmp), c32(32)]));
    let mut live = Vec::new();
    for (id, module, field, n) in [
        (1812, adapter::MODULE, "adapters_len", 8),
        (1813, gates::MODULE, "receive_shares_gate", 20),
    ] {
        live.extend(read(id, module, field, x, n));
        live.extend([
            call(ok, H_IS_ZERO, vec![cp(x), c32(n)]),
            cond(ok, vec![], abort.clone()),
        ]);
    }
    for (id, field, dst) in [(1814, "last_update", elapsed), (1815, "max_rate", rate)] {
        live.push(call(unit, H_ZERO, vec![cp(x), c32(8)]));
        live.extend(read(id, fees::MODULE, field, x, 8));
        for i in 0..8 {
            live.extend([
                Statement::Assign(byte, Rvalue::Load(u8_at(x, c32(i)))),
                Statement::Store(u8_at(dst, c32(31 - i)), cp(byte)),
            ]);
        }
    }
    live.extend(read(1816, fees::MODULE, "performance_fee", pf, 32));
    live.extend(read(1817, fees::MODULE, "management_fee", mf, 32));
    live.extend(read(
        1818,
        native_shares::MODULE,
        "total_supply",
        supply,
        32,
    ));
    live.extend(checked(H_U256_SUB, clock, elapsed, elapsed));
    live.extend(mul(assets, elapsed, one, tmp));
    live.extend(mul(tmp, rate, wad, interest));
    live.extend(checked(H_U256_ADD, assets, interest, net));
    // Clip gains, recognize losses, and charge performance fees only on gains.
    live.extend([
        call(ok, H_U256_SUB, vec![cp(net), cp(idle), cp(tmp)]),
        cond(ok, vec![copy(idle, net)], vec![]),
        call(ok, H_U256_SUB, vec![cp(net), cp(assets), cp(interest)]),
        cond(
            ok,
            vec![],
            vec![call(unit, H_ZERO, vec![cp(interest), c32(32)])],
        ),
        copy(net, assets),
    ]);
    live.extend(mul(interest, pf, wad, pf));
    live.extend(mul(assets, elapsed, one, tmp));
    live.extend(mul(tmp, mf, wad, mf));
    for fee in [pf, mf] {
        live.extend(checked(H_U256_SUB, net, fee, net));
    }
    for value in [net, supply] {
        live.extend(checked(H_U256_ADD, value, one, value));
    }
    for fee in [pf, mf] {
        live.extend(mul(fee, supply, net, fee));
    }
    inner.push(cond(ok, live, vec![]));
    inner.extend([
        copy(assets, input),
        ptr_off(tmp, input, 32),
        copy(pf, tmp),
        ptr_off(tmp, input, 64),
        copy(mf, tmp),
    ]);
    body.push(Statement::WithStorage(buf, Ty::Term(0), inner));
    body.extend(pack_desc(0, 96, rc, desc));
    b.build(9, "c_z_accrue_view", U64, body)
}

fn build_accrue_command(declarations: &mut Vec<Declaration>, now: u64) -> Function {
    use rattle_morpho_v2::{abi::selector, caps, crypto::keccak256, fees};
    let mut topics = 1u32.to_le_bytes().to_vec();
    topics.extend(32u32.to_le_bytes());
    topics.extend(keccak256(
        b"AccrueInterest(uint256,uint256,uint256,uint256)",
    ));
    let total = scalar_key(fees::MODULE, "total_assets");
    let first = scalar_key(caps::MODULE, "first_total_assets");
    let update = scalar_key(fees::MODULE, "last_update");
    let supply = scalar_key(native_shares::MODULE, "total_supply");
    let balance = map_key(native_shares::MODULE, "balance_of", &ZERO_ADDR);
    let mut next = 4100;
    let mut add = |bytes: &[u8]| {
        next += 1;
        let (ty, st) = bytes_static_decls(next + 100, next, "accrue", bytes);
        declarations.extend([ty, st]);
        next
    };
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(1800, vec![])]);
    let [input, buf, key, ptr, fee, recipient, bal_key, amount, sum] = b.locals(Ty::RawPointer);
    let [bad, ok] = b.locals(Ty::Bool);
    let low = b.local(U32);
    let rc = b.local(U64);
    let unit = b.local(Ty::Unit);
    let status = b.local(U8);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let require = || cond(ok, vec![], abort.clone());
    let sp = |dst, id| Statement::Assign(dst, Rvalue::StaticPointer(id));
    let write = |k, n, value, size| {
        call(
            unit,
            H_WRITE,
            vec![cp(k), c32(n as u64), cp(value), c32(size)],
        )
    };
    let read = |k, n, dst| {
        [
            call(
                status,
                H_READ_U256_CHECKED,
                vec![cp(k), c32(n as u64), cp(dst)],
            ),
            bin(ok, BinaryOp::Eq, U8, cp(status), c8(0)),
            require(),
        ]
    };
    let mut body = abi_view_length(ACCRUE, bad, low);
    body.extend([
        raw_ptr(input, 0),
        sp(ptr, add(&selector(ACCRUE))),
        call(ok, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
        require(),
        // Reuse the view's three return words as the tail of the event.
        sp(ptr, 1801),
        call(unit, H_COPY, vec![cp(ptr), cp(input), c32(4)]),
        call(rc, 9, vec![cp(0), c32(4)]),
    ]);
    let mut v = vec![
        ptr_off(recipient, buf, 128),
        ptr_off(bal_key, buf, 160),
        ptr_off(amount, buf, 256),
        ptr_off(sum, buf, 288),
        sp(key, add(&total)),
    ];
    v.extend(read(key, total.len(), buf));
    v.extend([
        ptr_off(ptr, buf, 32),
        call(unit, H_COPY, vec![cp(input), cp(ptr), c32(96)]),
        write(key, total.len(), input, 32),
        sp(key, add(&first)),
    ]);
    v.extend(read(key, first.len(), amount));
    v.extend([
        call(ok, H_IS_ZERO, vec![cp(amount), c32(32)]),
        cond(
            ok,
            vec![
                call(ok, H_IS_ZERO, vec![cp(input), c32(32)]),
                cond(ok, vec![], vec![write(key, first.len(), input, 32)]),
            ],
            vec![],
        ),
    ]);
    let supply_id = add(&supply);
    for (offset, field) in [
        (32, "performance_fee_recipient"),
        (64, "management_fee_recipient"),
    ] {
        let address = scalar_key(fees::MODULE, field);
        let mut mint = vec![
            sp(key, add(&address)),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(key), c32(address.len() as u64), cp(recipient), c32(20)],
            ),
            bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 20)),
            require(),
            call(ok, H_IS_ZERO, vec![cp(recipient), c32(20)]),
            cond(ok, abort.clone(), vec![]),
            sp(ptr, ST_PFX_BALANCE),
            call(
                unit,
                H_BUILD_MAP_KEY,
                vec![
                    cp(ptr),
                    c32(balance.len() as u64 - 20),
                    cp(recipient),
                    cp(bal_key),
                ],
            ),
            sp(key, supply_id),
        ];
        for (k, n) in [(bal_key, balance.len()), (key, supply.len())] {
            mint.extend(read(k, n, amount));
            mint.extend([
                call(ok, H_U256_ADD, vec![cp(amount), cp(fee), cp(sum)]),
                require(),
                write(k, n, sum, 32),
            ]);
        }
        v.extend([
            ptr_off(fee, input, offset),
            call(ok, H_IS_ZERO, vec![cp(fee), c32(32)]),
            cond(ok, vec![], mint),
        ]);
    }
    v.extend([
        sp(key, add(&update)),
        sp(ptr, add(&now.to_le_bytes())),
        write(key, update.len(), ptr, 8),
        sp(ptr, add(&topics)),
        sys(
            rc,
            b"rattle_emit_log",
            vec![cp(ptr), c32(40), cp(buf), c32(128)],
        ),
    ]);
    body.extend([
        Statement::WithStorage(buf, Ty::Term(0), v),
        Statement::Return(c64(0)),
    ]);
    b.build(123, "c_zzzzzzz_accrue", U64, body)
}

fn build_preview_router() -> Vec<u8> {
    router_at(0, U256::ZERO)
}

const SET_OWNER: &str = "setOwner(address)";
const SET_CURATOR: &str = "setCurator(address)";
const SET_SENTINEL: &str = "setIsSentinel(address,bool)";
const SETTERS: [(&str, &str); 3] = [
    (SET_OWNER, "SetOwner(address)"),
    (SET_CURATOR, "SetCurator(address)"),
    (SET_SENTINEL, "SetIsSentinel(address,bool)"),
];

fn build_setters(declarations: &mut Vec<Declaration>) -> [Function; 3] {
    use rattle_morpho_v2::{abi::selector, authority, crypto::keccak256};
    const WORK: u64 = 2000;
    declarations.push(word_buf_decl(WORK, "Authority", 10));
    let owner = scalar_key(authority::MODULE, "owner");
    let routes = [
        (10, "c_zz_owner", owner.clone()),
        (11, "c_zz_role", scalar_key(authority::MODULE, "curator")),
        (
            12,
            "c_zz_sentinel",
            map_key(authority::MODULE, "is_sentinel", &ZERO_ADDR),
        ),
    ];
    routes.map(|(id, name, key)| {
        let (sig, event) = SETTERS[(id - 10) as usize];
        let sentinel = sig == SET_SENTINEL;
        let mut topics = 2u32.to_le_bytes().to_vec();
        topics.extend(32u32.to_le_bytes());
        topics.extend(keccak256(event.as_bytes()));
        topics.extend(32u32.to_le_bytes());
        let base = 2000 + id * 4;
        for (i, bytes) in [
            selector(sig).as_slice(),
            owner.as_slice(),
            key.as_slice(),
            topics.as_slice(),
        ]
        .into_iter()
        .enumerate()
        {
            let sid = base + i as u64;
            let (ty, st) = bytes_static_decls(sid + 100, sid, name, bytes);
            declarations.extend([ty, st]);
        }
        let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(WORK, vec![])]);
        let [input, buf, ptr, account, word, value, caller, data] = b.locals(Ty::RawPointer);
        let [ok, bad] = b.locals(Ty::Bool);
        let low = b.local(U32);
        let unit = b.local(Ty::Unit);
        let rc = b.local(U64);
        let byte = b.local(U8);
        let abort = vec![Statement::Abort(AbortKind::UserAbort)];
        let mut body = abi_view_length(sig, bad, low);
        body.extend([
            raw_ptr(input, 0),
            Statement::Assign(ptr, Rvalue::StaticPointer(base)),
            call(ok, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
            cond(ok, vec![], abort.clone()),
            ptr_off(word, input, 4),
            call(ok, H_IS_ZERO, vec![cp(word), c32(12)]),
            cond(ok, vec![], abort.clone()),
            ptr_off(account, input, 16),
        ]);
        if sentinel {
            body.extend([
                ptr_off(data, input, 36),
                call(ok, H_IS_ZERO, vec![cp(data), c32(31)]),
                cond(ok, vec![], abort.clone()),
                ptr_off(value, input, 67),
                Statement::Assign(byte, Rvalue::Load(u8_at(value, c32(0)))),
                bin(bad, BinaryOp::Gt, U8, cp(byte), c8(1)),
                cond(bad, abort.clone(), vec![]),
            ]);
        } else {
            body.extend([set(data, cp(input)), set(value, cp(account))]);
        }
        let mut inner = vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(base + 1)),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(ptr), c32(owner.len() as u64), cp(buf), c32(20)],
            ),
            bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 20)),
            cond(ok, vec![], abort.clone()),
            Statement::Assign(caller, Rvalue::StaticPointer(ST_CALLER)),
            call(ok, H_BYTES_EQ, vec![cp(buf), cp(caller), c32(20)]),
            cond(ok, vec![], abort),
            Statement::Assign(ptr, Rvalue::StaticPointer(base + 2)),
        ];
        let len = key.len() as u64;
        if sentinel {
            assert!(len <= 80);
            inner.extend([
                call(unit, H_COPY, vec![cp(ptr), cp(buf), c32(len - 20)]),
                ptr_off(ptr, buf, len - 20),
                call(unit, H_COPY, vec![cp(account), cp(ptr), c32(20)]),
                set(ptr, cp(buf)),
            ]);
        }
        inner.extend([
            call(
                unit,
                H_WRITE,
                vec![
                    cp(ptr),
                    c32(len),
                    cp(value),
                    c32(if sentinel { 1 } else { 20 }),
                ],
            ),
            Statement::Assign(ptr, Rvalue::StaticPointer(base + 3)),
            call(unit, H_COPY, vec![cp(ptr), cp(buf), c32(44)]),
            ptr_off(ptr, buf, 44),
            call(unit, H_COPY, vec![cp(word), cp(ptr), c32(32)]),
            sys(
                rc,
                b"rattle_emit_log",
                vec![
                    cp(buf),
                    c32(76),
                    cp(data),
                    c32(if sentinel { 32 } else { 0 }),
                ],
            ),
        ]);
        body.push(Statement::WithStorage(buf, Ty::Term(0), inner));
        body.push(Statement::Return(c64(0)));
        b.build(id, name, U64, body)
    })
}

const SET_NAME: &str = "setName(string)";
const SET_SYMBOL: &str = "setSymbol(string)";
const META_SETTERS: [(&str, &str); 2] = [
    (SET_NAME, "SetName(string)"),
    (SET_SYMBOL, "SetSymbol(string)"),
];

// Rows 1–3 count continuations; 4–7 restrict the second byte after E0, ED, F0 and F4.
fn utf8_transitions() -> Vec<u8> {
    let mut table = vec![0xff; 8 * 256];
    table[..128].fill(0);
    table[0xc2..=0xdf].fill(1);
    table[0xe0..=0xef].fill(2);
    table[0xf0..=0xf4].fill(3);
    for (lead, row) in [(0xe0, 4), (0xed, 5), (0xf0, 6), (0xf4, 7)] {
        table[lead] = row;
    }
    for (row, lo, hi, next) in [
        (1, 128, 191, 0),
        (2, 128, 191, 1),
        (3, 128, 191, 2),
        (4, 160, 191, 1),
        (5, 128, 159, 1),
        (6, 144, 191, 2),
        (7, 128, 143, 2),
    ] {
        table[row * 256 + lo..=row * 256 + hi].fill(next);
    }
    table
}

fn build_metadata_calls(declarations: &mut Vec<Declaration>) -> [Function; 2] {
    use rattle_morpho_v2::{abi::selector, authority, crypto::keccak256};
    const TABLE: u64 = 2200;
    const WORK: u64 = 2201;
    let owner = scalar_key(authority::MODULE, "owner");
    // Keep each static within the lowerer's 1024-field limit.
    let transitions = utf8_transitions();
    let (ty, st) = bytes_static_decls(2300, TABLE, "utf8", &transitions[..1024]);
    let (hi, special) = bytes_static_decls(2301, TABLE + 2, "special", &transitions[1024..]);
    declarations.extend([ty, st, hi, special, word_buf_decl(WORK, "Metadata", 3)]);
    [
        (13, "c_zzz_name", ST_K_NAME, "name"),
        (14, "c_zzz_symbol", ST_K_SYMBOL, "symbol"),
    ]
    .map(|(id, name, key, field)| {
        let (sig, event) = META_SETTERS[(id - 13) as usize];
        let base = TABLE + id * 3;
        let mut topics = 1u32.to_le_bytes().to_vec();
        topics.extend(32u32.to_le_bytes());
        topics.extend(keccak256(event.as_bytes()));
        for (i, bytes) in [
            selector(sig).as_slice(),
            owner.as_slice(),
            topics.as_slice(),
        ]
        .into_iter()
        .enumerate()
        {
            let sid = base + i as u64;
            let (ty, st) = bytes_static_decls(sid + 100, sid, name, bytes);
            declarations.extend([ty, st]);
        }
        let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(WORK, vec![])]);
        let [input, args, ptr, buf, tail, payload, table] = b.locals(Ty::RawPointer);
        let [ok, bad, done] = b.locals(Ty::Bool);
        let [off, len, n, idx, state, low, padded, end] = b.locals(U32);
        let byte = b.local(U8);
        let unit = b.local(Ty::Unit);
        let rc = b.local(U64);
        let abort = vec![Statement::Abort(AbortKind::UserAbort)];
        let fail = || cond(bad, abort.clone(), vec![]);
        let require = || cond(ok, vec![], abort.clone());
        let mut body = abi_view_length(sig, bad, low);
        body.extend([
            raw_ptr(input, 0),
            Statement::Assign(ptr, Rvalue::StaticPointer(base)),
            call(ok, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
            require(),
            ptr_off(args, input, 4),
        ]);
        // MAX_ABI_BYTES bounds both words below 2^16.
        let read_word = |src, dst| {
            [
                call(ok, H_IS_ZERO, vec![cp(src), c32(30)]),
                require(),
                Statement::Assign(byte, Rvalue::Load(u8_at(src, c32(30)))),
                cast(dst, U8, U32, cp(byte)),
                bin(dst, BinaryOp::Shl(Mode::Strict), U32, cp(dst), c32(8)),
                Statement::Assign(byte, Rvalue::Load(u8_at(src, c32(31)))),
                cast(low, U8, U32, cp(byte)),
                bin(dst, BinaryOp::BitOr, U32, cp(dst), cp(low)),
            ]
        };
        body.extend(read_word(args, off));
        body.extend([
            bin(bad, BinaryOp::Lt, U32, cp(off), c32(32)),
            fail(),
            bin(low, BinaryOp::BitAnd, U32, cp(off), c32(31)),
            bin(bad, BinaryOp::Ne, U32, cp(low), c32(0)),
            fail(),
            bin(end, BinaryOp::Add(Mode::Strict), U32, cp(off), c32(36)),
            bin(bad, BinaryOp::Gt, U32, cp(end), cp(1)),
            fail(),
            ptr_off_op(tail, args, cp(off)),
        ]);
        body.extend(read_word(tail, len));
        body.extend([
            bin(bad, BinaryOp::Eq, U32, cp(len), c32(0)),
            fail(),
            bin(bad, BinaryOp::Gt, U32, cp(len), c32(MAX_META_LEN)),
            fail(),
            bin(n, BinaryOp::Add(Mode::Strict), U32, cp(len), c32(31)),
            bin(padded, BinaryOp::BitAnd, U32, cp(n), c32(0xffe0)),
            bin(end, BinaryOp::Add(Mode::Strict), U32, cp(end), cp(padded)),
            bin(bad, BinaryOp::Gt, U32, cp(end), cp(1)),
            fail(),
            ptr_off(payload, tail, 32),
            ptr_off_op(ptr, payload, cp(len)),
            bin(n, BinaryOp::Sub(Mode::Strict), U32, cp(padded), cp(len)),
            call(ok, H_IS_ZERO, vec![cp(ptr), cp(n)]),
            require(),
            Statement::WithStorage(
                buf,
                Ty::Term(0),
                vec![
                    Statement::Assign(ptr, Rvalue::StaticPointer(base + 1)),
                    sys(
                        rc,
                        b"rattle_storage_read",
                        vec![cp(ptr), c32(owner.len() as u64), cp(buf), c32(20)],
                    ),
                    bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 20)),
                    require(),
                    Statement::Assign(ptr, Rvalue::StaticPointer(ST_CALLER)),
                    call(ok, H_BYTES_EQ, vec![cp(buf), cp(ptr), c32(20)]),
                    require(),
                ],
            ),
            Statement::Assign(table, Rvalue::StaticPointer(TABLE)),
            set(state, c32(0)),
        ]);
        body.extend(loop_u32(
            idx,
            done,
            cp(len),
            vec![
                Statement::Assign(byte, Rvalue::Load(u8_at(payload, cp(idx)))),
                cast(low, U8, U32, cp(byte)),
                bin(n, BinaryOp::Shl(Mode::Strict), U32, cp(state), c32(8)),
                bin(n, BinaryOp::BitOr, U32, cp(n), cp(low)),
                bin(bad, BinaryOp::Ge, U32, cp(n), c32(1024)),
                cond(
                    bad,
                    vec![
                        Statement::Assign(ptr, Rvalue::StaticPointer(TABLE + 2)),
                        bin(n, BinaryOp::Sub(Mode::Strict), U32, cp(n), c32(1024)),
                        Statement::Assign(byte, Rvalue::Load(u8_at(ptr, cp(n)))),
                    ],
                    vec![Statement::Assign(byte, Rvalue::Load(u8_at(table, cp(n))))],
                ),
                bin(bad, BinaryOp::Eq, U8, cp(byte), c8(255)),
                fail(),
                cast(state, U8, U32, cp(byte)),
            ],
        ));
        let klen = scalar_key(native_shares::MODULE, field).len() as u64;
        body.extend([
            bin(bad, BinaryOp::Ne, U32, cp(state), c32(0)),
            fail(),
            Statement::Assign(ptr, Rvalue::StaticPointer(key)),
            call(
                unit,
                H_WRITE,
                vec![cp(ptr), c32(klen), cp(payload), cp(len)],
            ),
        ]);
        // Repack the event in place: omit any gap before the tail and trailing words.
        body.extend([
            ptr_off(ptr, args, 32),
            Statement::Store(u8_at(args, c32(30)), c8(0)),
            Statement::Store(u8_at(args, c32(31)), c8(32)),
            bin(n, BinaryOp::Add(Mode::Strict), U32, cp(padded), c32(32)),
            bin(bad, BinaryOp::Ne, U32, cp(off), c32(32)),
            cond(
                bad,
                vec![call(unit, H_COPY, vec![cp(tail), cp(ptr), cp(n)])],
                vec![],
            ),
            bin(n, BinaryOp::Add(Mode::Strict), U32, cp(n), c32(32)),
            Statement::Assign(ptr, Rvalue::StaticPointer(base + 2)),
            sys(
                rc,
                b"rattle_emit_log",
                vec![cp(ptr), c32(40), cp(args), cp(n)],
            ),
            Statement::Return(c64(0)),
        ]);
        b.build(id, name, U64, body)
    })
}

const SUBMIT: &str = "submit(bytes)";
const REVOKE: &str = "revoke(bytes)";
const TIME_COMMANDS: [(&str, &str); 2] = [
    (SUBMIT, "Submit(bytes4,bytes,uint256)"),
    (REVOKE, "Revoke(address,bytes4,bytes)"),
];

fn build_time_commands(declarations: &mut Vec<Declaration>) -> [Function; 2] {
    use rattle_morpho_v2::{
        abi::selector, authority, crypto::keccak256, storage_codec::action_key, timelock,
    };
    const WORK: u64 = 2500;
    declarations.push(word_buf_decl(
        WORK,
        "Timelock",
        (MAX_ACTION_BYTES + 384) / 8,
    ));
    let curator = scalar_key(authority::MODULE, "curator");
    let sentinel = map_key(authority::MODULE, "is_sentinel", &ALICE);
    let pending = action_key(timelock::MODULE, "executable_at", &[]);
    let delay = map_key(timelock::MODULE, "timelock", &[0; 4]);
    let mut add = |id, name: &str, data: &[u8]| {
        let (ty, st) = bytes_static_decls(id + 100, id, name, data);
        declarations.extend([ty, st]);
    };
    add(2501, "sentinelCaller", &sentinel);
    add(2502, "decrease", &timelock::DECREASE_TIMELOCK_SELECTOR);
    [(15, "c_zzzz_submit"), (16, "c_zzzz_withdraw_pending")].map(|(id, name)| {
        let (sig, event) = TIME_COMMANDS[(id - 15) as usize];
        let submit = sig == SUBMIT;
        let mut topics = (if submit { 2u32 } else { 3u32 }).to_le_bytes().to_vec();
        for word in std::iter::once(keccak256(event.as_bytes()))
            .chain((!submit).then(|| {
                let mut addr = [0; 32];
                addr[12..].copy_from_slice(&ALICE);
                addr
            }))
            .chain([[0; 32]])
        {
            topics.extend(32u32.to_le_bytes());
            topics.extend(word);
        }
        add(2510 + id, name, &selector(sig));
        add(2520 + id, event, &topics);
        let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(WORK, vec![])]);
        let [input, buf, key, ptr, src, tail, tmp, word, data, clock] = b.locals(Ty::RawPointer);
        let [bad, ok] = b.locals(Ty::Bool);
        let [low, len, pad, size] = b.locals(U32);
        let rc = b.local(U64);
        let byte = b.local(U8);
        let unit = b.local(Ty::Unit);
        let abort = vec![Statement::Abort(AbortKind::UserAbort)];
        let require = || cond(ok, vec![], abort.clone());
        let static_ptr = |dst, id| Statement::Assign(dst, Rvalue::StaticPointer(id));
        let copy = |a, d, n| call(unit, H_COPY, vec![cp(a), cp(d), c32(n)]);
        let mut body = abi_view_length(sig, bad, low);
        body.extend([
            raw_ptr(input, 0),
            static_ptr(ptr, 2510 + id),
            call(ok, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
            require(),
            ptr_off(src, input, 4),
        ]);
        body.extend(action_bytes(&mut b, input, src, len, pad, low, 32));
        body.extend([
            bin(ok, BinaryOp::Le, U32, cp(len), c32(MAX_ACTION_BYTES as u64)),
            require(),
            bin(ok, BinaryOp::Ge, U32, cp(len), c32(4)),
            require(),
        ]);
        // ALICE supplies the fixed nonzero caller throughout the router fixture.
        let mut inner = vec![
            ptr_off(key, buf, 112),
            ptr_off(tmp, buf, 192),
            ptr_off(word, buf, 224),
            ptr_off(data, buf, 256),
            static_ptr(ptr, 1048),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(ptr), c32(curator.len() as u64), cp(tmp), c32(20)],
            ),
            bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 20)),
            cond(
                ok,
                vec![
                    static_ptr(ptr, ST_CALLER),
                    call(ok, H_BYTES_EQ, vec![cp(tmp), cp(ptr), c32(20)]),
                ],
                vec![],
            ),
        ];
        if !submit {
            inner.push(cond(
                ok,
                vec![],
                vec![
                    static_ptr(ptr, 2501),
                    sys(
                        rc,
                        b"rattle_storage_read",
                        vec![cp(ptr), c32(sentinel.len() as u64), cp(tmp), c32(1)],
                    ),
                    bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 1)),
                    require(),
                    Statement::Assign(byte, Rvalue::Load(u8_at(tmp, c32(0)))),
                    bin(ok, BinaryOp::Eq, U8, cp(byte), c8(1)),
                ],
            ));
        }
        let k = pending.len() as u64;
        inner.extend([
            require(),
            static_ptr(ptr, 1502),
            copy(ptr, key, k - 32),
            ptr_off(tail, key, k - 32),
            sys(rc, b"rattle_keccak256", vec![cp(src), cp(len), cp(tail)]),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(key), c32(k), cp(tmp), c32(32)],
            ),
            bin(
                ok,
                BinaryOp::Eq,
                U64,
                cp(rc),
                c64(if submit { 0 } else { (1 << 63) | 32 }),
            ),
            require(),
        ]);
        let head = if submit { 64 } else { 32 };
        inner.extend([
            call(unit, H_ZERO, vec![cp(data), c32(head)]),
            Statement::Store(u8_at(data, c32(31)), c8(head)),
        ]);
        if submit {
            let d = delay.len() as u64;
            let reverse = |a, z| {
                (0..32).flat_map(move |i| {
                    [
                        Statement::Assign(byte, Rvalue::Load(u8_at(a, c32(i)))),
                        Statement::Store(u8_at(z, c32(31 - i)), cp(byte)),
                    ]
                })
            };
            inner.extend([
                static_ptr(ptr, 1500),
                copy(ptr, buf, d - 4),
                ptr_off(tail, buf, d - 4),
                static_ptr(ptr, 2502),
                call(ok, H_BYTES_EQ, vec![cp(src), cp(ptr), c32(4)]),
                cond(
                    ok,
                    vec![
                        bin(ok, BinaryOp::Ge, U32, cp(len), c32(8)),
                        require(),
                        ptr_off(ptr, src, 4),
                        copy(ptr, tail, 4),
                    ],
                    vec![copy(src, tail, 4)],
                ),
                call(byte, H_READ_U256_CHECKED, vec![cp(buf), c32(d), cp(tmp)]),
                bin(ok, BinaryOp::Eq, U8, cp(byte), c8(0)),
                require(),
            ]);
            inner.extend(reverse(tmp, word));
            inner.extend([
                static_ptr(clock, 1802),
                ptr_off(ptr, data, 32),
                call(ok, H_U256_ADD, vec![cp(clock), cp(word), cp(ptr)]),
                require(),
            ]);
            inner.extend(reverse(ptr, tmp));
            inner.push(call(unit, H_WRITE, vec![cp(key), c32(k), cp(tmp), c32(32)]));
        } else {
            inner.push(sys(rc, b"rattle_storage_remove", vec![cp(key), c32(k)]));
        }
        // Copy only the length word and padded action, excluding ABI gaps and trailing words.
        let t = topics.len() as u64;
        inner.extend([
            static_ptr(ptr, 2520 + id),
            copy(ptr, buf, t),
            ptr_off(ptr, buf, t - 32),
            copy(src, ptr, 4),
            bin(size, BinaryOp::Add(Mode::Strict), U32, cp(len), cp(pad)),
            bin(size, BinaryOp::Add(Mode::Strict), U32, cp(size), c32(32)),
            ptr_off_op(ptr, input, cp(low)),
            ptr_off(tail, data, head),
            call(unit, H_COPY, vec![cp(ptr), cp(tail), cp(size)]),
            bin(size, BinaryOp::Add(Mode::Strict), U32, cp(size), c32(head)),
            sys(
                rc,
                b"rattle_emit_log",
                vec![cp(buf), c32(t), cp(data), cp(size)],
            ),
        ]);
        body.push(Statement::WithStorage(buf, Ty::Term(0), inner));
        body.push(Statement::Return(c64(0)));
        b.build(id, name, U64, body)
    })
}

const SET_REGISTRY: &str = "setAdapterRegistry(address)";
const REGISTRY_EVENT: &str = "SetAdapterRegistry(address)";
const SET_ALLOC: &str = "setIsAllocator(address,bool)";
const ADD_ADAPTER: &str = "addAdapter(address)";
const REMOVE_ADAPTER: &str = "removeAdapter(address)";
const SET_LIQ: &str = "setLiquidityAdapterAndData(address,bytes)";
const GATE_SETTERS: [(&str, &str, &str); 4] = [
    (
        "setReceiveSharesGate(address)",
        "SetReceiveSharesGate(address)",
        "receive_shares_gate",
    ),
    (
        "setSendSharesGate(address)",
        "SetSendSharesGate(address)",
        "send_shares_gate",
    ),
    (
        "setReceiveAssetsGate(address)",
        "SetReceiveAssetsGate(address)",
        "receive_assets_gate",
    ),
    (
        "setSendAssetsGate(address)",
        "SetSendAssetsGate(address)",
        "send_assets_gate",
    ),
];
const SET_PENALTY: &str = "setForceDeallocatePenalty(address,uint256)";
const SET_MAX_RATE: &str = "setMaxRate(uint256)";
const CONFIG: [(&str, &str); 6] = [
    (SET_MAX_RATE, "SetMaxRate(uint256)"),
    (SET_PENALTY, "SetForceDeallocatePenalty(address,uint256)"),
    (SET_ALLOC, "SetIsAllocator(address,bool)"),
    (ADD_ADAPTER, "AddAdapter(address)"),
    (REMOVE_ADAPTER, "RemoveAdapter(address)"),
    (SET_LIQ, "SetLiquidityAdapterAndData(address,address,bytes)"),
];

const INC_TIME: &str = "increaseTimelock(bytes4,uint256)";
const DEC_TIME: &str = "decreaseTimelock(bytes4,uint256)";
const ABDICATE: &str = "abdicate(bytes4)";
const FEE_EDITS: [(&str, &str); 4] = [
    ("setPerformanceFee(uint256)", "SetPerformanceFee(uint256)"),
    (
        "setPerformanceFeeRecipient(address)",
        "SetPerformanceFeeRecipient(address)",
    ),
    ("setManagementFee(uint256)", "SetManagementFee(uint256)"),
    (
        "setManagementFeeRecipient(address)",
        "SetManagementFeeRecipient(address)",
    ),
];

const TIME_EDITS: [(&str, &str); 3] = [
    (INC_TIME, "IncreaseTimelock(bytes4,uint256)"),
    (DEC_TIME, "DecreaseTimelock(bytes4,uint256)"),
    (ABDICATE, "Abdicate(bytes4)"),
];

fn build_config(declarations: &mut Vec<Declaration>, now: u64) -> Vec<Function> {
    use rattle_morpho_v2::{
        abi::selector,
        adapter, authority,
        crypto::keccak256,
        storage_codec::{action_key, array_key},
        timelock,
        types::MAX_ADAPTERS,
    };
    const WORK: u64 = 3000;
    declarations.push(word_buf_decl(WORK, "Config", (MAX_ACTION_BYTES + 640) / 8));
    let mut next = 3010;
    let mut add = |data: &[u8]| {
        next += 1;
        let (ty, st) = bytes_static_decls(next + 200, next, "config", data);
        declarations.extend([ty, st]);
        next
    };
    let topics = |sig: &str, count: u32| {
        let mut v = count.to_le_bytes().to_vec();
        for i in 0..count {
            v.extend(32u32.to_le_bytes());
            v.extend(if i == 0 {
                keccak256(sig.as_bytes())
            } else {
                [0; 32]
            });
        }
        v
    };
    let pending = action_key(timelock::MODULE, "executable_at", &[]);
    let clock = add(&U256::from_u64(now).to_be_bytes());
    let mut index = 0;
    let commands = CONFIG
        .into_iter()
        .chain(TIME_EDITS)
        .chain(FEE_EDITS)
        .chain(CAP_COMMANDS)
        .map(|(sig, event)| (sig, event, None))
        .chain(GATE_SETTERS.map(|(sig, event, key)| (sig, event, Some(key))))
        .chain([(SET_REGISTRY, REGISTRY_EVENT, Some("adapter_registry"))]);
    let functions = commands.map(|(sig, event, gate)| {
        // Keep command IDs clear of the helper range starting at 30.
        let id = 100 + index;
        index += 1;
        let liq = sig == SET_LIQ;
        let cap = CAP_COMMANDS.iter().any(|c| c.0 == sig);
        let decrease = cap && sig.starts_with("decrease");
        let duration_key = map_key(timelock::MODULE, "timelock", &[0; 4]);
        let duration = matches!(sig, INC_TIME | DEC_TIME);
        let bytes4 = duration || sig == ABDICATE;
        let fee = FEE_EDITS.iter().position(|f| f.0 == sig);
        let max_rate = sig == SET_MAX_RATE;
        let rate = max_rate || matches!(fee, Some(0 | 2));
        let fee_fields = [
            "performance_fee",
            "performance_fee_recipient",
            "management_fee",
            "management_fee_recipient",
        ];
        let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(WORK, vec![])]);
        let [input, account, buf, key, ptr, tmp, word, slot, addr, count, data, src] =
            b.locals(Ty::RawPointer);
        let [ok, bad, done] = b.locals(Ty::Bool);
        let [low, len, pad, size, i, n, last] = b.locals(U32);
        let byte = b.local(U8);
        let unit = b.local(Ty::Unit);
        let rc = b.local(U64);
        let abort = vec![Statement::Abort(AbortKind::UserAbort)];
        let require = || cond(ok, vec![], abort.clone());
        let sp = |p, id| Statement::Assign(p, Rvalue::StaticPointer(id));
        let copy = |a, d, l| call(unit, H_COPY, vec![cp(a), cp(d), c32(l)]);
        let write = |p, l, v, s| call(unit, H_WRITE, vec![cp(p), c32(l), cp(v), c32(s)]);
        let read = |p, l, v, s| {
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(p), c32(l), cp(v), c32(s)],
            )
        };
        let remove = |p, l| sys(rc, b"rattle_storage_remove", vec![cp(p), c32(l)]);
        let emit = |l, d, s| sys(rc, b"rattle_emit_log", vec![cp(buf), c32(l), cp(d), s]);
        let reverse = |from, to| {
            (0..32).flat_map(move |j| {
                [
                    Statement::Assign(byte, Rvalue::Load(u8_at(from, c32(j)))),
                    Statement::Store(u8_at(to, c32(31 - j)), cp(byte)),
                ]
            })
        };
        let sel = selector(sig);
        let mut body = abi_view_length(sig, bad, low);
        body.extend([
            raw_ptr(input, 0),
            sp(ptr, add(&sel)),
            call(ok, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
            require(),
            ptr_off(ptr, input, if bytes4 { 8 } else { 4 }),
            call(
                ok,
                H_IS_ZERO,
                vec![
                    cp(ptr),
                    c32(if rate || cap {
                        0
                    } else if bytes4 {
                        28
                    } else {
                        12
                    }),
                ],
            ),
            require(),
            ptr_off(account, input, if bytes4 || rate { 4 } else { 16 }),
        ]);
        let mut v = vec![
            ptr_off(key, buf, 160),
            // The pending key exceeds 64 bytes; keep its digest intact until removal.
            ptr_off(tmp, buf, 352),
            ptr_off(word, buf, 256),
            ptr_off(slot, buf, 288),
            // Reuse the expired deadline word, not the scan buffer.
            ptr_off(addr, buf, 256),
            ptr_off(count, buf, 376),
            ptr_off(data, buf, 464),
        ];
        let mut frame = topics(
            event,
            if decrease {
                3
            } else if rate {
                1
            } else if liq {
                4
            } else {
                2
            },
        );
        let cap_head = b.local(U32);
        let cap_key = b.local(Ty::RawPointer);
        let digest = b.local(Ty::RawPointer);
        let mut cap_len = 0;
        if cap {
            use rattle_morpho_v2::caps;
            let relative = sig.contains("Relative");
            let field = if relative {
                "relative_cap"
            } else {
                "absolute_cap"
            };
            let template = map_key(caps::MODULE, field, &[0; 32]);
            cap_len = template.len() as u64;
            assert!(cap_len <= 80);
            v.push(ptr_off(src, input, 4));
            v.extend(action_bytes(&mut b, input, src, len, pad, cap_head, 64));
            if decrease {
                frame[56..76].copy_from_slice(&ALICE);
                let curator = scalar_key(authority::MODULE, "curator");
                let sentinel = map_key(authority::MODULE, "is_sentinel", &ALICE);
                v.extend([
                    sp(ptr, add(&curator)),
                    call(unit, H_ZERO, vec![cp(tmp), c32(20)]),
                    read(ptr, curator.len() as u64, tmp, 20),
                    sp(ptr, ST_CALLER),
                    call(ok, H_BYTES_EQ, vec![cp(tmp), cp(ptr), c32(20)]),
                    cond(
                        ok,
                        vec![],
                        vec![
                            sp(ptr, add(&sentinel)),
                            read(ptr, sentinel.len() as u64, tmp, 1),
                            bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 1)),
                            require(),
                            Statement::Assign(byte, Rvalue::Load(u8_at(tmp, c32(0)))),
                            bin(ok, BinaryOp::Eq, U8, cp(byte), c8(1)),
                            require(),
                        ],
                    ),
                ]);
            }
            // Keep the market key live across the Accept event.
            v.extend([
                ptr_off(cap_key, buf, 384),
                sp(ptr, add(&template)),
                copy(ptr, cap_key, cap_len),
                ptr_off(digest, cap_key, cap_len - 32),
                sys(rc, b"rattle_keccak256", vec![cp(src), cp(len), cp(digest)]),
                ptr_off(account, input, 36),
                call(
                    byte,
                    H_READ_U256_CHECKED,
                    vec![cp(cap_key), c32(cap_len), cp(word)],
                ),
                bin(ok, BinaryOp::Eq, U8, cp(byte), c8(0)),
                require(),
            ]);
            let (hi, lo) = if decrease {
                (word, account)
            } else {
                (account, word)
            };
            v.extend([
                call(ok, H_U256_SUB, vec![cp(hi), cp(lo), cp(tmp)]),
                require(),
            ]);
            if !relative {
                v.extend([call(ok, H_IS_ZERO, vec![cp(account), c32(16)]), require()]);
            } else {
                v.extend([
                    sp(ptr, add(&U256::WAD.to_be_bytes())),
                    call(ok, H_U256_SUB, vec![cp(ptr), cp(account), cp(tmp)]),
                    require(),
                ]);
            }
        }
        if liq || max_rate {
            let role = map_key(authority::MODULE, "is_allocator", &ALICE);
            v.extend([
                sp(ptr, add(&role)),
                read(ptr, role.len() as u64, tmp, 1),
                bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 1)),
                require(),
                Statement::Assign(byte, Rvalue::Load(u8_at(tmp, c32(0)))),
                bin(ok, BinaryOp::Eq, U8, cp(byte), c8(1)),
                require(),
            ]);
        }
        if max_rate {
            let limit = rattle_morpho_v2::fees::MAX_MAX_RATE;
            v.extend([
                sp(ptr, add(&limit.to_be_bytes())),
                call(ok, H_U256_SUB, vec![cp(ptr), cp(account), cp(tmp)]),
                require(),
            ]);
        } else if liq {
            frame[56..76].copy_from_slice(&ALICE);
            let a = scalar_key(adapter::MODULE, "liquidity_adapter");
            let d = scalar_key(adapter::MODULE, "liquidity_data");
            v.push(ptr_off(src, input, 36));
            v.extend(action_bytes(&mut b, input, src, len, pad, low, 64));
            v.extend([
                bin(ok, BinaryOp::Le, U32, cp(len), c32(MAX_ACTION_BYTES as u64)),
                require(),
                sp(ptr, add(&a)),
                write(ptr, a.len() as u64, account, 20),
                sp(ptr, add(&d)),
                call(
                    unit,
                    H_WRITE,
                    vec![cp(ptr), c32(d.len() as u64), cp(src), cp(len)],
                ),
            ]);
        } else if !decrease {
            let k = pending.len() as u64;
            let abd = map_key(timelock::MODULE, "abdicated", &sel);
            if sig == SET_PENALTY {
                let max = adapter::MAX_FORCE_DEALLOCATE_PENALTY.to_be_bytes();
                v.extend([
                    ptr_off(src, input, 36),
                    sp(ptr, add(&max)),
                    call(ok, H_U256_SUB, vec![cp(ptr), cp(src), cp(tmp)]),
                    require(),
                ]);
            }
            if sig == SET_REGISTRY {
                // Native dispatch supplies an empty registry, so no existing adapter qualifies.
                let length = scalar_key(adapter::MODULE, "adapters_len");
                v.extend([
                    call(ok, H_IS_ZERO, vec![cp(account), c32(20)]),
                    cond(
                        ok,
                        vec![],
                        vec![
                            sp(ptr, add(&length)),
                            call(unit, H_ZERO, vec![cp(tmp), c32(8)]),
                            read(ptr, length.len() as u64, tmp, 8),
                            call(ok, H_IS_ZERO, vec![cp(tmp), c32(8)]),
                            require(),
                        ],
                    ),
                ]);
            }
            let mut accept = topics("Accept(bytes4,bytes)", 2);
            accept[44..48].copy_from_slice(&sel);
            v.extend([
                bin(ok, BinaryOp::Le, U32, cp(1), c32(MAX_ACTION_BYTES as u64)),
                require(),
                sp(ptr, add(&pending)),
                copy(ptr, key, k),
                ptr_off(ptr, key, k - 32),
                sys(rc, b"rattle_keccak256", vec![cp(input), cp(1), cp(ptr)]),
                read(key, k, tmp, 32),
                bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 32)),
                require(),
            ]);
            v.extend(reverse(tmp, word));
            v.extend([
                sp(ptr, clock),
                call(ok, H_U256_SUB, vec![cp(ptr), cp(word), cp(tmp)]),
                require(),
                sp(ptr, add(&abd)),
                Statement::Store(u8_at(tmp, c32(0)), c8(0)),
                read(ptr, abd.len() as u64, tmp, 1),
                call(ok, H_IS_ZERO, vec![cp(tmp), c32(1)]),
                require(),
            ]);
            // Validate before staging consumption so failed guards leave the queue intact.
            if let Some(i) = fee {
                use rattle_morpho_v2::fees;
                let other = if rate { 20 } else { 32 };
                let paired = scalar_key(fees::MODULE, fee_fields[i ^ 1]);
                if rate {
                    let max = if i == 0 {
                        fees::MAX_PERFORMANCE_FEE
                    } else {
                        fees::MAX_MANAGEMENT_FEE
                    };
                    v.extend([
                        sp(ptr, add(&max.to_be_bytes())),
                        call(ok, H_U256_SUB, vec![cp(ptr), cp(account), cp(tmp)]),
                        require(),
                    ]);
                }
                v.extend([
                    sp(ptr, add(&paired)),
                    call(unit, H_ZERO, vec![cp(tmp), c32(other)]),
                    read(ptr, paired.len() as u64, tmp, other),
                ]);
                v.extend([
                    call(
                        ok,
                        H_IS_ZERO,
                        vec![cp(account), c32(if rate { 32 } else { 20 })],
                    ),
                    bin(
                        bad,
                        BinaryOp::Eq,
                        Ty::Bool,
                        cp(ok),
                        Operand::Constant(Ty::Bool, u64::from(!rate)),
                    ),
                    cond(
                        bad,
                        vec![
                            call(ok, H_IS_ZERO, vec![cp(tmp), c32(other)]),
                            cond(
                                ok,
                                if rate { abort.clone() } else { vec![] },
                                if rate { vec![] } else { abort.clone() },
                            ),
                        ],
                        vec![],
                    ),
                ]);
            }
            // Reuse the view's input buffer for accrual only after encoding Accept.
            // Check direction before staging removal or Accept.
            if duration {
                let size = duration_key.len() as u64;
                v.extend([
                    sp(ptr, add(&timelock::DECREASE_TIMELOCK_SELECTOR)),
                    call(ok, H_BYTES_EQ, vec![cp(account), cp(ptr), c32(4)]),
                    cond(ok, abort.clone(), vec![]),
                    sp(ptr, add(&duration_key)),
                    copy(ptr, slot, size),
                    ptr_off(ptr, slot, size - 4),
                    copy(account, ptr, 4),
                    call(
                        byte,
                        H_READ_U256_CHECKED,
                        vec![cp(slot), c32(size), cp(tmp)],
                    ),
                    bin(ok, BinaryOp::Eq, U8, cp(byte), c8(0)),
                    require(),
                    ptr_off(src, input, 36),
                ]);
                v.extend(reverse(tmp, word));
                let (hi, lo) = if sig == INC_TIME {
                    (src, word)
                } else {
                    (word, src)
                };
                v.extend([
                    call(ok, H_U256_SUB, vec![cp(hi), cp(lo), cp(tmp)]),
                    require(),
                ]);
            }
            v.extend([
                remove(key, k),
                // Calldata carries four selector bytes beyond an integral number of words.
                sp(ptr, add(&accept)),
                copy(ptr, buf, 76),
                bin(size, BinaryOp::Add(Mode::Strict), U32, cp(1), c32(92)),
                call(unit, H_ZERO, vec![cp(data), cp(size)]),
                Statement::Store(u8_at(data, c32(31)), c8(32)),
                bin(low, BinaryOp::Shr(Mode::Strict), U32, cp(1), c32(8)),
                cast(byte, U32, U8, cp(low)),
                Statement::Store(u8_at(data, c32(62)), cp(byte)),
                bin(low, BinaryOp::BitAnd, U32, cp(1), c32(255)),
                cast(byte, U32, U8, cp(low)),
                Statement::Store(u8_at(data, c32(63)), cp(byte)),
                ptr_off(ptr, data, 64),
                call(unit, H_COPY, vec![cp(input), cp(ptr), cp(1)]),
                emit(76, data, cp(size)),
            ]);
            if let Some(field) = gate {
                let module = if sig == SET_REGISTRY {
                    adapter::MODULE
                } else {
                    rattle_morpho_v2::gates::MODULE
                };
                let gate_key = scalar_key(module, field);
                v.extend([
                    sp(ptr, add(&gate_key)),
                    write(ptr, gate_key.len() as u64, account, 20),
                ]);
            }
        }
        if fee.is_some() || max_rate {
            use rattle_morpho_v2::{caps, fees};
            let total = scalar_key(fees::MODULE, "total_assets");
            let first = scalar_key(caps::MODULE, "first_total_assets");
            let update = scalar_key(fees::MODULE, "last_update");
            let field = scalar_key(fees::MODULE, fee.map_or("max_rate", |i| fee_fields[i]));
            let accrued = topics("AccrueInterest(uint256,uint256,uint256,uint256)", 1);
            let width = if rate { 32 } else { 20 };
            // Preserve the argument while the accrual view returns three words over calldata.
            v.extend([
                copy(account, slot, width),
                sp(ptr, 1801),
                copy(ptr, input, 4),
                call(rc, 9, vec![cp(0), c32(4)]),
                ptr_off(ptr, input, 32),
                // shortcut: reject nonzero mints until this fixture routes share creation.
                call(ok, H_IS_ZERO, vec![cp(ptr), c32(64)]),
                require(),
                sp(ptr, add(&total)),
                call(
                    unit,
                    H_READ_U256_OR_ZERO,
                    vec![cp(ptr), c32(total.len() as u64), cp(data)],
                ),
                write(ptr, total.len() as u64, input, 32),
                ptr_off(ptr, data, 32),
                copy(input, ptr, 96),
                sp(ptr, add(&first)),
                call(
                    unit,
                    H_READ_U256_OR_ZERO,
                    vec![cp(ptr), c32(first.len() as u64), cp(tmp)],
                ),
                call(ok, H_IS_ZERO, vec![cp(tmp), c32(32)]),
                cond(
                    ok,
                    vec![
                        call(ok, H_IS_ZERO, vec![cp(input), c32(32)]),
                        cond(ok, vec![], vec![write(ptr, first.len() as u64, input, 32)]),
                    ],
                    vec![],
                ),
                sp(ptr, add(&update)),
                sp(word, add(&now.to_le_bytes())),
                write(ptr, update.len() as u64, word, 8),
                sp(ptr, add(&accrued)),
                copy(ptr, buf, 40),
                emit(40, data, c32(128)),
                sp(ptr, add(&field)),
            ]);
            if max_rate {
                // Store the bounded u64 little-endian; retain the ABI word for the event.
                v.extend(reverse(slot, tmp));
                v.push(write(ptr, field.len() as u64, tmp, 8));
            } else {
                v.push(write(ptr, field.len() as u64, slot, width));
            }
            v.push(copy(slot, account, width));
        } else if bytes4 {
            if duration {
                v.extend(reverse(src, tmp));
                v.push(write(slot, duration_key.len() as u64, tmp, 32));
            } else {
                let target = map_key(timelock::MODULE, "abdicated", &[0; 4]);
                let k = target.len() as u64;
                v.extend([
                    sp(ptr, add(&target)),
                    copy(ptr, key, k),
                    ptr_off(ptr, key, k - 4),
                    copy(account, ptr, 4),
                    Statement::Store(u8_at(tmp, c32(0)), c8(1)),
                    write(key, k, tmp, 1),
                ]);
            }
        } else if !liq && !cap && gate.is_none() {
            let flag = if sig == SET_PENALTY {
                map_key(adapter::MODULE, "force_deallocate_penalty", &ZERO_ADDR)
            } else if sig == SET_ALLOC {
                map_key(authority::MODULE, "is_allocator", &ZERO_ADDR)
            } else {
                map_key(adapter::MODULE, "is_adapter", &ZERO_ADDR)
            };
            let f = flag.len() as u64;
            v.extend([
                sp(ptr, add(&flag)),
                copy(ptr, key, f),
                ptr_off(ptr, key, f - 20),
                copy(account, ptr, 20),
            ]);
            if sig == SET_PENALTY {
                v.push(write(key, f, src, 32));
            } else if sig == SET_ALLOC {
                v.extend([
                    ptr_off(src, input, 36),
                    call(ok, H_IS_ZERO, vec![cp(src), c32(31)]),
                    require(),
                    Statement::Assign(byte, Rvalue::Load(u8_at(src, c32(31)))),
                    bin(ok, BinaryOp::Le, U8, cp(byte), c8(1)),
                    require(),
                    ptr_off(ptr, input, 67),
                    write(key, f, ptr, 1),
                ]);
            } else {
                let adding = sig == ADD_ADAPTER;
                let length = scalar_key(adapter::MODULE, "adapters_len");
                let l = length.len() as u64;
                let lk = add(&length);
                let array = array_key(adapter::MODULE, "adapters", 0);
                let s = array.len() as u64;
                if adding {
                    // Native dispatch supplies an empty registry.
                    let reg = scalar_key(adapter::MODULE, "adapter_registry");
                    v.extend([
                        sp(ptr, add(&reg)),
                        call(unit, H_ZERO, vec![cp(tmp), c32(20)]),
                        read(ptr, reg.len() as u64, tmp, 20),
                        call(ok, H_IS_ZERO, vec![cp(tmp), c32(20)]),
                        require(),
                    ]);
                }
                v.extend([
                    Statement::Store(u8_at(tmp, c32(0)), c8(0)),
                    read(key, f, tmp, 1),
                    Statement::Assign(byte, Rvalue::Load(u8_at(tmp, c32(0)))),
                    bin(ok, BinaryOp::Eq, U8, cp(byte), c8(u64::from(!adding))),
                ]);
                // MAX_ADAPTERS fits one byte. Length uses LE; array indices use BE.
                let mut change = vec![
                    sp(ptr, lk),
                    call(unit, H_ZERO, vec![cp(count), c32(8)]),
                    read(ptr, l, count, 8),
                    ptr_off(ptr, count, 1),
                    call(ok, H_IS_ZERO, vec![cp(ptr), c32(7)]),
                    require(),
                    Statement::Assign(byte, Rvalue::Load(u8_at(count, c32(0)))),
                    cast(n, U8, U32, cp(byte)),
                    bin(ok, BinaryOp::Le, U32, cp(n), c32(MAX_ADAPTERS as u64)),
                    require(),
                    sp(ptr, add(&array)),
                    copy(ptr, slot, s),
                ];
                let select = |idx| {
                    [
                        cast(byte, U32, U8, cp(idx)),
                        Statement::Store(u8_at(slot, c32(s - 1)), cp(byte)),
                    ]
                };
                if adding {
                    change.extend([
                        bin(ok, BinaryOp::Lt, U32, cp(n), c32(MAX_ADAPTERS as u64)),
                        require(),
                    ]);
                    change.extend(select(n));
                    change.extend([
                        write(slot, s, account, 20),
                        bin(last, BinaryOp::Add(Mode::Strict), U32, cp(n), c32(1)),
                    ]);
                } else {
                    change.extend([
                        bin(ok, BinaryOp::Gt, U32, cp(n), c32(0)),
                        require(),
                        bin(last, BinaryOp::Sub(Mode::Strict), U32, cp(n), c32(1)),
                    ]);
                    change.extend(select(last));
                    change.extend([
                        read(slot, s, addr, 20),
                        bin(ok, BinaryOp::Eq, U64, cp(rc), c64((1 << 63) | 20)),
                        require(),
                    ]);
                    let mut scan = select(i).to_vec();
                    scan.extend([
                        read(slot, s, tmp, 20),
                        call(ok, H_BYTES_EQ, vec![cp(tmp), cp(account), c32(20)]),
                        cond(ok, vec![Statement::Exit(1)], vec![]),
                    ]);
                    change.extend(loop_u32(i, done, cp(n), scan));
                    change.extend([
                        bin(ok, BinaryOp::Lt, U32, cp(i), cp(n)),
                        require(),
                        bin(ok, BinaryOp::Ne, U32, cp(i), cp(last)),
                        cond(ok, vec![write(slot, s, addr, 20)], vec![]),
                    ]);
                    change.extend(select(last));
                    change.push(remove(slot, s));
                }
                change.extend([
                    cast(byte, U32, U8, cp(last)),
                    Statement::Store(u8_at(count, c32(0)), cp(byte)),
                    sp(ptr, lk),
                    write(ptr, l, count, 8),
                    Statement::Store(u8_at(tmp, c32(0)), c8(u64::from(adding))),
                    write(key, f, tmp, 1),
                ]);
                v.push(cond(ok, change, vec![]));
            }
        }
        let width = frame.len() as u64;
        if cap {
            // Repack the dynamic tail over calldata, excluding gaps and trailing words.
            v.extend([
                write(cap_key, cap_len, account, 32),
                sp(ptr, add(&frame)),
                copy(ptr, buf, width),
                ptr_off(ptr, buf, width - 32),
                copy(digest, ptr, 32),
                ptr_off(data, input, 4),
                ptr_off(ptr, input, 68),
                ptr_off_op(src, input, cp(cap_head)),
                bin(size, BinaryOp::Add(Mode::Strict), U32, cp(len), cp(pad)),
                bin(size, BinaryOp::Add(Mode::Strict), U32, cp(size), c32(32)),
                call(unit, H_COPY, vec![cp(src), cp(ptr), cp(size)]),
                call(unit, H_ZERO, vec![cp(data), c32(32)]),
                Statement::Store(u8_at(data, c32(31)), c8(64)),
                bin(size, BinaryOp::Add(Mode::Strict), U32, cp(size), c32(64)),
                emit(width, data, cp(size)),
            ]);
            body.extend([
                Statement::WithStorage(buf, Ty::Term(0), v),
                Statement::Return(c64(0)),
            ]);
            return b.build(id, &format!("c_zzzzz_config_{id}"), U64, body);
        }
        v.extend([
            sp(ptr, add(&frame)),
            copy(ptr, buf, width),
            ptr_off(
                ptr,
                buf,
                if bytes4 {
                    44
                } else if liq {
                    92
                } else {
                    56
                },
            ),
            copy(
                account,
                ptr,
                if rate {
                    0
                } else if bytes4 {
                    4
                } else {
                    20
                },
            ),
        ]);
        if liq {
            v.extend([
                ptr_off(ptr, buf, 116),
                sys(rc, b"rattle_keccak256", vec![cp(src), cp(len), cp(ptr)]),
            ]);
        }
        if rate {
            v.push(emit(width, account, c32(32)));
        } else if matches!(sig, SET_ALLOC | SET_PENALTY) || duration {
            v.push(emit(width, src, c32(32)));
        } else {
            v.push(emit(width, input, c32(0)));
        }
        body.push(Statement::WithStorage(buf, Ty::Term(0), v));
        body.push(Statement::Return(c64(0)));
        b.build(id, &format!("c_zzzzz_config_{id}"), U64, body)
    });
    functions.collect()
}

#[path = "support/permit_signing.rs"]
mod permit_signing;
const PERMIT_CALL: &str = "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)";

// Permit wire tags match morpho_permit_u256; malformed ABI uses router InvalidInput.
const EXPIRED: u8 = 2;
const INVALID_SIGNER: u8 = 3;

fn build_router_permit(declarations: &mut Vec<Declaration>, now: u64) -> Function {
    use rattle_morpho_v2::{abi::selector, crypto::keccak256, permit};
    const WORK: u64 = 4000;
    declarations.push(word_buf_decl(WORK, "Permit", 96));
    let nonce = map_key(native_shares::MODULE, "nonces", &ZERO_ADDR);
    let allowance = pair_map_key(native_shares::MODULE, "allowance", &ZERO_ADDR, &ZERO_ADDR);
    let nl = nonce.len() as u64;
    let al = allowance.len() as u64;
    let mut topics = 3u32.to_le_bytes().to_vec();
    for topic in [
        keccak256(b"Permit(address,address,uint256,uint256,uint256)"),
        [0; 32],
        [0; 32],
    ] {
        topics.extend(32u32.to_le_bytes());
        topics.extend(topic);
    }
    let mut add = |id, name, bytes: &[u8]| {
        let (ty, st) = bytes_static_decls(id + 100, id, name, bytes);
        declarations.extend([ty, st]);
    };
    add(4001, "permit", &selector(PERMIT_CALL));
    add(4002, "timestamp", &U256::from_u64(now).to_be_bytes());
    add(4003, "permit_type", &permit::PERMIT_TYPEHASH);
    add(4004, "permit_nonce", &nonce[..nonce.len() - 20]);
    add(4005, "permit_allowance", &allowance[..allowance.len() - 44]);
    add(4006, "permit_event", &topics);
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(WORK, vec![])]);
    let [input, owner, spender, value, deadline, sig, ws, nk, ak, current, next, ptr, payload, ec, rec] =
        b.locals(Ty::RawPointer);
    let ok = b.local(Ty::Bool);
    let [rc, desc] = b.locals(U64);
    let unit = b.local(Ty::Unit);
    let status = b.local(U8);
    let low = b.local(U32);
    let fail = |tag| ret_status(0, input, tag, rc, desc);
    let require = |tag| cond(ok, vec![], fail(tag));
    let sp = |id| Statement::Assign(ptr, Rvalue::StaticPointer(id));
    let copy = |from, to, len| call(unit, H_COPY, vec![cp(from), cp(to), c32(len)]);
    let hash = |from, len, to| sys(rc, b"rattle_keccak256", vec![cp(from), c32(len), cp(to)]);
    let mut body = vec![
        raw_ptr(input, 0),
        bin(ok, BinaryOp::Ge, U32, cp(1), c32(228)),
        require(ERR_INVALID_INPUT),
        bin(
            ok,
            BinaryOp::Le,
            U32,
            cp(1),
            c32(rattle_morpho_v2::types::MAX_ABI_BYTES as u64),
        ),
        require(ERR_INVALID_INPUT),
        bin(low, BinaryOp::BitAnd, U32, cp(1), c32(31)),
        bin(ok, BinaryOp::Eq, U32, cp(low), c32(4)),
        require(ERR_INVALID_INPUT),
        sp(4001),
        call(ok, H_BYTES_EQ, vec![cp(ptr), cp(input), c32(4)]),
        require(ERR_INVALID_INPUT),
    ];
    for (off, n) in [(4, 12), (36, 12), (132, 31)] {
        body.extend([
            ptr_off(ptr, input, off),
            call(ok, H_IS_ZERO, vec![cp(ptr), c32(n)]),
            require(ERR_INVALID_INPUT),
        ]);
    }
    body.extend([
        ptr_off(owner, input, 16),
        ptr_off(spender, input, 48),
        ptr_off(value, input, 68),
        ptr_off(deadline, input, 100),
        ptr_off(sig, input, 132),
    ]);
    let mut inner = vec![
        ptr_off(nk, ws, 192),
        ptr_off(ak, ws, 288),
        ptr_off(current, ws, 128),
        ptr_off(next, ws, 384),
        ptr_off(payload, ws, 416),
        ptr_off(ec, ws, 512),
        ptr_off(rec, ws, 640),
        sp(4002),
        call(ok, H_U256_SUB, vec![cp(deadline), cp(ptr), cp(next)]),
        require(EXPIRED),
        call(ok, H_IS_ZERO, vec![cp(owner), c32(20)]),
        cond(ok, fail(INVALID_SIGNER), vec![]),
        sp(4004),
        call(
            unit,
            H_BUILD_MAP_KEY,
            vec![cp(ptr), c32(nl - 20), cp(owner), cp(nk)],
        ),
        call(
            status,
            H_READ_U256_CHECKED,
            vec![cp(nk), c32(nl), cp(current)],
        ),
        bin(ok, BinaryOp::Eq, U8, cp(status), c8(0)),
        require(8),
        call(ok, H_U256_INC, vec![cp(current), cp(next)]),
        require(4),
        // typehash || owner || spender || value || current nonce || deadline
        sp(4003),
        copy(ptr, ws, 32),
        ptr_off(ptr, input, 4),
        ptr_off(payload, ws, 32),
        copy(ptr, payload, 96),
        ptr_off(ptr, ws, 160),
        copy(deadline, ptr, 32),
        ptr_off(payload, ws, 416),
        ptr_off(ptr, payload, 34),
        hash(ws, 192, ptr),
        Statement::Store(u8_at(payload, c32(0)), c8(25)),
        Statement::Store(u8_at(payload, c32(1)), c8(1)),
        sp(1070),
        ptr_off(rec, payload, 2),
        hash(ptr, 96, rec),
        hash(payload, 66, ec),
        ptr_off(ptr, ec, 32),
        copy(sig, ptr, 96),
        ptr_off(rec, ws, 640),
        sys(rc, b"rattle_ecrecover", vec![cp(ec), c32(128), cp(rec)]),
        ptr_off(ptr, rec, 12),
        call(ok, H_BYTES_EQ, vec![cp(ptr), cp(owner), c32(20)]),
        require(INVALID_SIGNER),
        // Delay both writes until all signature checks pass.
        sp(4005),
        call(
            unit,
            H_BUILD_PAIR_KEY,
            vec![cp(ptr), c32(al - 44), cp(owner), cp(spender), cp(ak)],
        ),
        call(unit, H_WRITE, vec![cp(nk), c32(nl), cp(next), c32(32)]),
        call(unit, H_WRITE, vec![cp(ak), c32(al), cp(value), c32(32)]),
        copy(value, payload, 32),
        ptr_off(ptr, payload, 32),
        copy(current, ptr, 32),
        ptr_off(ptr, payload, 64),
        copy(deadline, ptr, 32),
    ];
    for (id, n) in [(1055, 32), (4006, 96)] {
        inner.extend([
            sp(id),
            copy(ptr, ws, 112),
            ptr_off(ptr, ws, 56),
            copy(owner, ptr, 20),
            ptr_off(ptr, ws, 92),
            copy(spender, ptr, 20),
            sys(
                rc,
                b"rattle_emit_log",
                vec![cp(ws), c32(112), cp(payload), c32(n)],
            ),
        ]);
    }
    body.push(Statement::WithStorage(ws, Ty::Term(0), inner));
    body.extend(fail(STATUS_OK));
    b.build(122, "c_zzzzzz_permit", U64, body)
}

const FORCE_FX: &str = "forceDeallocate(address,bytes,uint256,address)";
const ALLOCATE: &str = "allocate(address,bytes,uint256)";
const DEALLOCATE: &str = "deallocate(address,bytes,uint256)";
const FX_ALLOWANCE: &[u8] = b"fx:allowance";
const FX_ID: Bytes32 = [0x45; 32];
const FX_BALANCE: &[u8] = b"fx:balance";
const FX_TRANSFER: &[u8] = b"fx:transfer";

// shortcut: one fixed-response FX adapter and a latched vault, expand for multi-market calls.
fn build_fx(declarations: &mut Vec<Declaration>, sig: &str, now: u64) -> Function {
    use rattle_morpho_v2::{abi::selector, adapter, authority, caps, crypto::keccak256};
    let force = sig == FORCE_FX;
    let exit = sig != ALLOCATE;
    let mut id = if force {
        5700
    } else if exit {
        5400
    } else {
        5100
    };
    let mut add = |bytes: &[u8]| {
        id += 1;
        let (t, s) = bytes_static_decls(id + 100, id, "fx", bytes);
        declarations.extend([t, s]);
        id
    };
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(1800, vec![])]);
    let [input, buf, key, ptr, src, amount, next, rel, wad, request, event] =
        b.locals(Ty::RawPointer);
    let [len, pad, head] = b.locals(U32);
    let ok = b.local(Ty::Bool);
    let rc = b.local(U64);
    let unit = b.local(Ty::Unit);
    let check = || cond(ok, vec![], vec![Statement::Abort(AbortKind::UserAbort)]);
    let sp = |p, id| Statement::Assign(p, Rvalue::StaticPointer(id));
    let copy = |a, d, n| call(unit, H_COPY, vec![cp(a), cp(d), c32(n)]);
    let read = |k: &[u8], id, d| {
        [
            sp(key, id),
            call(
                unit,
                H_READ_U256_OR_ZERO,
                vec![cp(key), c32(k.len() as u64), cp(d)],
            ),
        ]
    };
    let ge = |a, z| [call(ok, H_U256_SUB, vec![cp(a), cp(z), cp(event)]), check()];
    let mut body = vec![
        raw_ptr(input, 0),
        bin(
            ok,
            BinaryOp::Ge,
            U32,
            cp(1),
            c32(if force { 164 } else { 132 }),
        ),
        check(),
        bin(pad, BinaryOp::BitAnd, U32, cp(1), c32(31)),
        bin(ok, BinaryOp::Eq, U32, cp(pad), c32(4)),
        check(),
    ];
    let mut prefix = selector(sig).to_vec();
    prefix.extend([0; 12]);
    prefix.extend(BOB);
    body.extend([
        sp(ptr, add(&prefix)),
        call(ok, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(36)]),
        check(),
        ptr_off(src, input, 36),
    ]);
    if force {
        let mut owner = [0; 32];
        owner[12..].copy_from_slice(&ALICE);
        body.extend([
            ptr_off(ptr, input, 100),
            sp(key, add(&owner)),
            call(ok, H_BYTES_EQ, vec![cp(ptr), cp(key), c32(32)]),
            check(),
        ]);
    }
    body.extend(action_bytes(
        &mut b,
        input,
        src,
        len,
        pad,
        head,
        if force { 128 } else { 96 },
    ));
    let mut v = vec![
        bin(ok, BinaryOp::Le, U32, cp(len), c32(128)),
        check(),
        ptr_off(amount, input, 68),
        ptr_off(next, buf, 96),
        ptr_off(rel, buf, 32),
        ptr_off(wad, buf, 64),
        ptr_off(request, buf, 320),
        ptr_off(event, buf, 128),
    ];
    let mut flag = |k: Vec<u8>| {
        vec![
            Statement::Store(u8_at(buf, c32(0)), c8(0)),
            sp(key, add(&k)),
            sys(
                rc,
                b"rattle_storage_read",
                vec![cp(key), c32(k.len() as u64), cp(buf), c32(1)],
            ),
            sp(ptr, add(&[1])),
            call(ok, H_BYTES_EQ, vec![cp(buf), cp(ptr), c32(1)]),
        ]
    };
    if !force {
        v.extend(flag(map_key(authority::MODULE, "is_allocator", &ALICE)));
        if exit {
            v.push(cond(
                ok,
                vec![],
                flag(map_key(authority::MODULE, "is_sentinel", &ALICE)),
            ));
        }
        v.push(check());
    }
    v.extend(flag(map_key(adapter::MODULE, "is_adapter", &BOB)));
    v.push(check());
    if !exit {
        let first = scalar_key(caps::MODULE, "first_total_assets");
        v.extend(read(&first, add(&first), buf));
        v.extend([
            call(ok, H_IS_ZERO, vec![cp(buf), c32(32)]),
            cond(ok, vec![Statement::Abort(AbortKind::UserAbort)], vec![]),
        ]);
    } else {
        v.extend(read(FX_ALLOWANCE, add(FX_ALLOWANCE), event));
        v.extend(ge(event, amount));
    }
    v.extend(read(FX_BALANCE, add(FX_BALANCE), event));
    v.extend(ge(event, amount));
    let allocation = map_key(caps::MODULE, "allocation", &FX_ID);
    let absolute = map_key(caps::MODULE, "absolute_cap", &FX_ID);
    let relative = map_key(caps::MODULE, "relative_cap", &FX_ID);
    let delta = add(&U256::from_u64(50).to_be_bytes());
    v.extend(read(&allocation, add(&allocation), next));
    v.extend([
        sp(ptr, delta),
        call(
            ok,
            if exit { H_U256_SUB } else { H_U256_ADD },
            vec![cp(next), cp(ptr), cp(next)],
        ),
        check(),
    ]);
    if !exit {
        v.extend(read(&absolute, add(&absolute), rel));
        v.extend(ge(rel, next));
        v.extend(read(&relative, add(&relative), rel));
        v.extend([sp(ptr, add(&U256::WAD.to_be_bytes())), copy(ptr, wad, 32)]);
        v.extend(ge(wad, rel));
        v.extend([
            call(ok, H_BYTES_EQ, vec![cp(rel), cp(wad), c32(32)]),
            cond(
                ok,
                vec![],
                vec![
                    sys(
                        rc,
                        b"rattle_muldiv256",
                        vec![cp(buf), c32(96), cp(rel), c32(0)],
                    ),
                    bin(ok, BinaryOp::Eq, U64, cp(rc), c64(0)),
                    check(),
                    call(ok, H_U256_SUB, vec![cp(rel), cp(next), cp(event)]),
                    check(),
                ],
            ),
        ]);
    }
    // Preserve adapter request across accrual, which overwrites calldata.
    v.extend([
        ptr_off(ptr, input, 16),
        copy(ptr, request, 20),
        ptr_off(ptr, request, 20),
        copy(amount, ptr, 32),
        ptr_off(ptr, request, 52),
        call(unit, H_COPY, vec![cp(src), cp(ptr), cp(len)]),
    ]);
    if !exit {
        v.extend([
            sp(ptr, add(&selector(ACCRUE))),
            copy(ptr, input, 4),
            call(rc, 123, vec![cp(0), c32(4)]),
        ]);
    }
    if force {
        use rattle_morpho_v2::fees;
        // shortcut: latched, open-gate vault, self-burn only until delegated exits.
        let [penalty, shares, total, supply, balance] = b.locals(Ty::RawPointer);
        for (i, d) in [penalty, shares, total, supply, balance]
            .into_iter()
            .enumerate()
        {
            v.push(ptr_off(d, event, i as u64 * 32));
        }
        let ta = scalar_key(fees::MODULE, "total_assets");
        let ts = scalar_key(native_shares::MODULE, "total_supply");
        let bal = map_key(native_shares::MODULE, "balance_of", &ALICE);
        let rate = map_key(adapter::MODULE, "force_deallocate_penalty", &BOB);
        let first = scalar_key(caps::MODULE, "first_total_assets");
        v.extend(read(&first, add(&first), buf));
        v.extend([
            call(ok, H_IS_ZERO, vec![cp(buf), c32(32)]),
            cond(ok, vec![Statement::Abort(AbortKind::UserAbort)], vec![]),
        ]);
        for (k, d) in [(&ta, total), (&ts, supply), (&bal, balance), (&rate, rel)] {
            v.extend(read(k, add(k), d));
        }
        let ceil = |dst| {
            [
                sys(
                    rc,
                    b"rattle_muldiv256",
                    vec![cp(buf), c32(96), cp(dst), c32(1)],
                ),
                bin(ok, BinaryOp::Eq, U64, cp(rc), c64(0)),
                check(),
            ]
        };
        v.extend([
            copy(amount, buf, 32),
            sp(ptr, add(&U256::WAD.to_be_bytes())),
            copy(ptr, wad, 32),
        ]);
        v.extend(ceil(penalty));
        v.push(copy(penalty, buf, 32));
        for (a, d) in [(supply, rel), (total, wad)] {
            v.extend([call(ok, H_U256_INC, vec![cp(a), cp(d)]), check()]);
        }
        v.extend(ceil(shares));
        for (a, z) in [(balance, shares), (supply, shares), (total, penalty)] {
            v.extend([call(ok, H_U256_SUB, vec![cp(a), cp(z), cp(a)]), check()]);
        }
        let update = scalar_key(fees::MODULE, "last_update");
        v.push(sp(ptr, add(&now.to_le_bytes())));
        for (k, d, n) in [
            (&ta, total, 32),
            (&ts, supply, 32),
            (&bal, balance, 32),
            (&update, ptr, 8),
        ] {
            v.extend([
                sp(key, add(k)),
                call(
                    unit,
                    H_WRITE,
                    vec![cp(key), c32(k.len() as u64), cp(d), c32(n)],
                ),
            ]);
        }
        v.extend([
            copy(shares, input, 32),
            ptr_off(ptr, event, 96),
            copy(penalty, ptr, 32),
        ]);
    }
    v.extend([
        sp(key, add(&allocation)),
        call(
            unit,
            H_WRITE,
            vec![cp(key), c32(allocation.len() as u64), cp(next), c32(32)],
        ),
        sp(key, add(FX_TRANSFER)),
        bin(len, BinaryOp::Add(Mode::Strict), U32, cp(len), c32(52)),
        call(
            unit,
            H_WRITE,
            vec![cp(key), c32(FX_TRANSFER.len() as u64), cp(request), cp(len)],
        ),
    ]);
    let mut topics = 3u32.to_le_bytes().to_vec();
    for topic in [
        if force {
            keccak256(b"ForceDeallocate(address,address,uint256,address,bytes32[],uint256)")
        } else if exit {
            keccak256(b"Deallocate(address,address,uint256,bytes32[],int256)")
        } else {
            keccak256(b"Allocate(address,address,uint256,bytes32[],int256)")
        },
        {
            let mut w = [0; 32];
            w[12..].copy_from_slice(&ALICE);
            w
        },
        {
            let mut w = [0; 32];
            w[12..].copy_from_slice(if force { &ALICE } else { &BOB });
            w
        },
    ] {
        topics.extend(32u32.to_le_bytes());
        topics.extend(topic);
    }
    if force {
        let mut adapter_word = [0; 32];
        adapter_word[12..].copy_from_slice(&BOB);
        for (off, bytes) in [
            (0, adapter_word),
            (64, U256::from_u64(128).to_be_bytes()),
            (128, U256::ONE.to_be_bytes()),
            (160, FX_ID),
        ] {
            v.extend([
                ptr_off(ptr, event, off),
                sp(key, add(&bytes)),
                copy(key, ptr, 32),
            ]);
        }
        v.extend([
            ptr_off(ptr, event, 32),
            copy(amount, ptr, 32),
            sp(ptr, add(&topics)),
            sys(
                rc,
                b"rattle_emit_log",
                vec![cp(ptr), c32(112), cp(event), c32(192)],
            ),
        ]);
        body.push(Statement::WithStorage(buf, Ty::Term(0), v));
        let desc = b.local(U64);
        body.extend(pack_desc(0, 32, rc, desc));
        return b.build(126, "c_zzzzzzzz_force", U64, body);
    }
    let tail = [
        U256::from_u64(96).to_be_bytes(),
        if exit {
            U256::MAX.checked_sub(U256::from_u64(49)).unwrap()
        } else {
            U256::from_u64(50)
        }
        .to_be_bytes(),
        U256::ONE.to_be_bytes(),
        FX_ID,
    ]
    .concat();
    v.extend([
        sp(ptr, add(&topics)),
        copy(ptr, buf, 112),
        ptr_off(ptr, request, 20),
        copy(ptr, event, 32),
        ptr_off(ptr, event, 32),
        sp(key, add(&tail)),
        copy(key, ptr, 128),
        sys(
            rc,
            b"rattle_emit_log",
            vec![cp(buf), c32(112), cp(event), c32(160)],
        ),
    ]);
    body.extend([
        Statement::WithStorage(buf, Ty::Term(0), v),
        Statement::Return(c64(0)),
    ]);
    if exit {
        b.build(125, "c_zzzzzzzz_deallocate", U64, body)
    } else {
        b.build(124, "c_zzzzzzzz_allocate", U64, body)
    }
}

const BATCH_CALL: &str = "multicall(bytes[])";

// Canonical and non-canonical EVM bytes[] framing matching AbiReader::read_bytes_array.
// PERMIT_CALL (MIR id 122) is composed here with any nonzero wire status converted to UserAbort.
// Excluded unsafe routes (deferred):
// - ALLOCATE / DEALLOCATE / FORCE_FX (MIR ids 124..=126): rely on external host FX_TRANSFER/FX_BALANCE/FX_ALLOWANCE side effects.
// - BATCH_CALL (MIR id 127): nested multicall requires recursion depth tracking (MAX_MULTICALL_DEPTH).
fn build_mutating_batch(declarations: &mut Vec<Declaration>) -> Function {
    use rattle_morpho_v2::{abi::selector, types::MAX_ABI_BYTES};
    let mut b = FnBuilder::new(vec![U32, U32], vec![]);
    let [input, src, ptr, expected, scratch] = b.locals(Ty::RawPointer);
    let [
        array_off,
        body_start,
        count,
        heads_len,
        i,
        head,
        offset,
        len,
        padded,
        pad,
        arg,
        end,
        total_payload,
        scratch_addr,
        tmp,
    ] = b.locals(U32);
    let [ok, done] = b.locals(Ty::Bool);
    let byte = b.local(U8);
    let unit = b.local(Ty::Unit);
    let ignored = b.local(U64);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let check = || cond(ok, vec![], abort.clone());
    // ABI size cap fits two bytes. Reject high bits before offset arithmetic.
    let read_size = |out| {
        vec![
            call(ok, H_IS_ZERO, vec![cp(src), c32(30)]),
            cond(ok, vec![], abort.clone()),
            Statement::Assign(byte, Rvalue::Load(u8_at(src, c32(30)))),
            cast(out, U8, U32, cp(byte)),
            bin(out, BinaryOp::Shl(Mode::Strict), U32, cp(out), c32(8)),
            Statement::Assign(byte, Rvalue::Load(u8_at(src, c32(31)))),
            cast(tmp, U8, U32, cp(byte)),
            bin(out, BinaryOp::BitOr, U32, cp(out), cp(tmp)),
        ]
    };
    let plus = |dst, a, z| bin(dst, BinaryOp::Add(Mode::Strict), U32, cp(a), z);
    let mut add_static = |id: u64, name: &str, bytes: &[u8]| {
        let (ty, st) = bytes_static_decls(id + 100, id, name, bytes);
        declarations.extend([ty, st]);
    };
    add_static(6200, "batch", &selector(BATCH_CALL));
    let mut body = vec![
        raw_ptr(input, 0),
        bin(ok, BinaryOp::Ge, U32, cp(1), c32(68)),
        check(),
        bin(ok, BinaryOp::Le, U32, cp(1), c32(MAX_ABI_BYTES as u64)),
        check(),
        bin(tmp, BinaryOp::BitAnd, U32, cp(1), c32(31)),
        bin(ok, BinaryOp::Eq, U32, cp(tmp), c32(4)),
        check(),
        Statement::Assign(expected, Rvalue::StaticPointer(6200)),
        call(ok, H_BYTES_EQ, vec![cp(input), cp(expected), c32(4)]),
        check(),
        ptr_off(src, input, 4),
    ];
    body.extend(read_size(array_off));
    body.extend([
        bin(ok, BinaryOp::Ge, U32, cp(array_off), c32(32)),
        check(),
        bin(tmp, BinaryOp::BitAnd, U32, cp(array_off), c32(31)),
        bin(ok, BinaryOp::Eq, U32, cp(tmp), c32(0)),
        check(),
        plus(body_start, array_off, c32(36)),
        bin(ok, BinaryOp::Le, U32, cp(body_start), cp(1)),
        check(),
        plus(tmp, array_off, c32(4)),
        ptr_off_op(src, input, cp(tmp)),
    ]);
    body.extend(read_size(count));
    body.extend([
        bin(heads_len, BinaryOp::Shl(Mode::Strict), U32, cp(count), c32(5)),
        plus(tmp, body_start, cp(heads_len)),
        bin(ok, BinaryOp::Le, U32, cp(tmp), cp(1)),
        check(),
        set(head, cp(body_start)),
        set(total_payload, c32(0)),
    ]);
    // Validate all bytes[] elements before executing any sub-call (AbiReader parity).
    let mut validate = vec![ptr_off_op(src, input, cp(head)), plus(head, head, c32(32))];
    validate.extend(read_size(offset));
    validate.extend([
        bin(ok, BinaryOp::Ge, U32, cp(offset), cp(heads_len)),
        check(),
        bin(tmp, BinaryOp::BitAnd, U32, cp(offset), c32(31)),
        bin(ok, BinaryOp::Eq, U32, cp(tmp), c32(0)),
        check(),
        plus(arg, body_start, cp(offset)),
        ptr_off_op(src, input, cp(arg)),
        plus(arg, arg, c32(32)),
        bin(ok, BinaryOp::Le, U32, cp(arg), cp(1)),
        check(),
    ]);
    validate.extend(read_size(len));
    validate.extend([
        bin(ok, BinaryOp::Le, U32, cp(len), c32(MAX_ABI_BYTES as u64)),
        check(),
        plus(padded, len, c32(31)),
        bin(padded, BinaryOp::BitAnd, U32, cp(padded), c32(0xffff_ffe0)),
        bin(pad, BinaryOp::Sub(Mode::Strict), U32, cp(padded), cp(len)),
        plus(end, arg, cp(len)),
        plus(tmp, arg, cp(padded)),
        bin(ok, BinaryOp::Le, U32, cp(tmp), cp(1)),
        check(),
        ptr_off_op(ptr, input, cp(end)),
        call(ok, H_IS_ZERO, vec![cp(ptr), cp(pad)]),
        check(),
        plus(total_payload, total_payload, cp(len)),
        bin(
            ok,
            BinaryOp::Le,
            U32,
            cp(total_payload),
            c32(MAX_ABI_BYTES as u64),
        ),
        check(),
    ]);
    body.extend(loop_u32(i, done, cp(count), validate));
    // Stage each sub-call past the batch buffer in guest heap so callees that overwrite
    // up to 96 bytes at input (accrual, fees, maxRate, caps, metadata) never clobber later calls.
    body.extend([
        plus(tmp, 1, c32(28)),
        plus(scratch_addr, 0, cp(tmp)),
        ptr_off_op(scratch, input, cp(tmp)),
        set(head, cp(body_start)),
    ]);
    let mut step = vec![ptr_off_op(src, input, cp(head)), plus(head, head, c32(32))];
    step.extend(read_size(offset));
    step.extend([
        plus(arg, body_start, cp(offset)),
        ptr_off_op(src, input, cp(arg)),
    ]);
    step.extend(read_size(len));
    step.extend([
        bin(ok, BinaryOp::Ge, U32, cp(len), c32(4)),
        check(),
        plus(arg, arg, c32(32)),
        ptr_off_op(src, input, cp(arg)),
        call(unit, H_COPY, vec![cp(src), cp(scratch), cp(len)]),
    ]);
    let invoke = |callee| call(ignored, callee, vec![cp(scratch_addr), cp(len)]);
    let mut dispatch = abort.clone();
    for (id, sig, size, callee) in [
        (6201, APPROVE_CALL, 68, 6),
        (6202, DEPOSIT_CALL, 68, 2),
        (6203, WITHDRAW_CALL, 100, 3),
        (6204, MINT_CALL, 68, 2),
        (6205, REDEEM_CALL, 100, 3),
        (6206, TRANSFER_CALL, 68, 5),
        (6208, TRANSFER_FROM_CALL, 100, 7),
    ] {
        add_static(id, "batch", &selector(sig));
        let mut run = vec![bin(ok, BinaryOp::Eq, U32, cp(len), c32(size)), check()];
        if sig == TRANSFER_CALL {
            // Only the batch adapter interprets MAX. Resolve after all preceding writes.
            let balance = map_key(native_shares::MODULE, "balance_of", &ALICE);
            add_static(6207, "adapter_balance", &balance);
            run.extend([
                ptr_off(src, scratch, 4),
                call(ok, H_IS_ZERO, vec![cp(src), c32(12)]),
                check(),
                ptr_off(src, scratch, 36),
                call(ok, H_U256_IS_MAX, vec![cp(src)]),
                cond(
                    ok,
                    vec![
                        Statement::Assign(expected, Rvalue::StaticPointer(6207)),
                        call(
                            byte,
                            H_READ_U256_CHECKED,
                            vec![cp(expected), c32(balance.len() as u64), cp(src)],
                        ),
                        bin(ok, BinaryOp::Eq, U8, cp(byte), c8(0)),
                        check(),
                        call(ok, H_IS_ZERO, vec![cp(src), c32(32)]),
                        cond(ok, vec![], vec![invoke(callee)]),
                    ],
                    vec![invoke(callee)],
                ),
            ]);
        } else {
            run.push(invoke(callee));
        }
        dispatch = vec![
            Statement::Assign(expected, Rvalue::StaticPointer(id)),
            call(ok, H_BYTES_EQ, vec![cp(scratch), cp(expected), c32(4)]),
            cond(ok, run, dispatch),
        ];
    }
    let dynamic_routes = SETTERS
        .into_iter()
        .map(|(sig, _)| sig)
        .chain(META_SETTERS.into_iter().map(|(sig, _)| sig))
        .chain(TIME_COMMANDS.into_iter().map(|(sig, _)| sig))
        .zip(10u64..=16)
        .chain(
            CONFIG
                .into_iter()
                .chain(TIME_EDITS)
                .chain(FEE_EDITS)
                .chain(CAP_COMMANDS)
                .map(|(sig, _)| sig)
                .chain(GATE_SETTERS.into_iter().map(|(sig, _, _)| sig))
                .chain([SET_REGISTRY])
                .zip(100u64..=121),
        )
        .chain([(PERMIT_CALL, 122u64), (ACCRUE, 123u64)]);
    for (id, (sig, callee)) in (6209u64..).zip(dynamic_routes) {
        add_static(id, "batch", &selector(sig));
        let mut run = vec![invoke(callee)];
        if callee == 122 {
            // Permit returns a 1-byte wire status tag at scratch[0] instead of trapping.
            run.extend([
                Statement::Assign(byte, Rvalue::Load(u8_at(scratch, c32(0)))),
                bin(ok, BinaryOp::Eq, U8, cp(byte), c8(u64::from(STATUS_OK))),
                check(),
            ]);
        }
        dispatch = vec![
            Statement::Assign(expected, Rvalue::StaticPointer(id)),
            call(ok, H_BYTES_EQ, vec![cp(scratch), cp(expected), c32(4)]),
            cond(ok, run, dispatch),
        ];
    }
    step.extend(dispatch);
    body.extend(loop_u32(i, done, cp(count), step));
    body.push(Statement::Return(c64(0)));
    b.build(127, "c_zzzzzzzzz_batch", U64, body)
}

fn router_at(now: u64, balance: U256) -> Vec<u8> {
    let mut setter_decls = Vec::new();
    let [owner, curator, sentinel] = build_setters(&mut setter_decls);
    use rattle_morpho_v2::{abi::selector, fees};
    const SCRATCH: u64 = 950;

    // Selector, static ID, assets-to-shares direction, round up.
    let routes = [
        (PREVIEW_DEPOSIT, ST_PREVIEW_DEPOSIT, true, false),
        (PREVIEW_MINT, ST_PREVIEW_MINT, false, true),
        (PREVIEW_WITHDRAW, ST_PREVIEW_WITHDRAW, true, true),
        (PREVIEW_REDEEM, ST_PREVIEW_REDEEM, false, false),
        (CONVERT_TO_SHARES, 996, true, false),
        (CONVERT_TO_ASSETS, 997, false, false),
    ];
    let assets = scalar_key(fees::MODULE, "total_assets");
    let supply = scalar_key(share_token::MODULE, "total_supply");
    let mut declarations = vec![word_buf_decl(SCRATCH, "muldiv_input", 12)];
    for (id, name, bytes) in [
        (ST_ASSETS, "assets", assets.as_slice()),
        (ST_SUPPLY, "supply", supply.as_slice()),
    ] {
        let (ty, st) = bytes_static_decls(id + 10, id, name, bytes);
        declarations.extend([ty, st]);
    }

    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(SCRATCH, vec![])]);
    let [input, ptr, buf, shares_p, assets_p] = b.locals(Ty::RawPointer);
    let [bad, ok, to_shares] = b.locals(Ty::Bool);
    let round_up = b.local(U32);
    let unit = b.local(Ty::Unit);
    let status = b.local(U8);
    let [rc, desc] = b.locals(U64);
    let abort = vec![Statement::Abort(AbortKind::UserAbort)];
    let mut body = require_len(1, 36, bad);
    body.push(raw_ptr(input, 0));
    let mut dispatch = abort.clone();
    for (signature, id, shares, ceil) in routes.into_iter().rev() {
        let (ty, st) = bytes_static_decls(id + 10, id, signature, &selector(signature));
        declarations.extend([ty, st]);
        dispatch = vec![
            Statement::Assign(ptr, Rvalue::StaticPointer(id)),
            call(ok, H_BYTES_EQ, vec![cp(input), cp(ptr), c32(4)]),
            cond(
                ok,
                vec![
                    set(to_shares, Operand::Constant(Ty::Bool, u64::from(shares))),
                    set(round_up, c32(u64::from(ceil))),
                ],
                dispatch,
            ),
        ];
    }
    body.extend(dispatch);

    // MULDIV256 consumes amount || multiplier || divisor, all big-endian.
    let mut inner = vec![
        ptr_off(ptr, input, 4),
        call(unit, H_COPY, vec![cp(ptr), cp(buf), c32(32)]),
        cond(
            to_shares,
            vec![ptr_off(shares_p, buf, 32), ptr_off(assets_p, buf, 64)],
            vec![ptr_off(assets_p, buf, 32), ptr_off(shares_p, buf, 64)],
        ),
    ];
    for (key, len, dst) in [
        (ST_SUPPLY, supply.len(), shares_p),
        (ST_ASSETS, assets.len(), assets_p),
    ] {
        inner.extend([
            Statement::Assign(ptr, Rvalue::StaticPointer(key)),
            call(
                status,
                H_READ_U256_CHECKED,
                vec![cp(ptr), c32(len as u64), cp(dst)],
            ),
            bin(bad, BinaryOp::Ne, U8, cp(status), c8(0)),
            cond(bad, abort.clone(), vec![]),
            call(ok, H_U256_INC, vec![cp(dst), cp(dst)]),
            cond(ok, vec![], abort.clone()),
        ]);
    }
    inner.extend([
        sys(
            rc,
            b"rattle_muldiv256",
            vec![cp(buf), c32(96), cp(input), cp(round_up)],
        ),
        bin(bad, BinaryOp::Ne, U64, cp(rc), c64(0)),
        cond(bad, abort, vec![]),
    ]);
    body.push(Statement::WithStorage(buf, Ty::Term(0), inner));
    body.extend(pack_desc(0, 32, rc, desc));
    declarations.extend(setter_decls);
    let [transfer, approve, transfer_from] = build_router_transfer(&mut declarations);
    let asset_views = build_asset_views(&mut declarations, assets.len() as u64);
    let [set_name, set_symbol] = build_metadata_calls(&mut declarations);
    let config = build_config(&mut declarations, now);
    let [submit, revoke] = build_time_commands(&mut declarations);
    let mut program = MirProgram {
        functions: vec![
            b.build(1, "c_preview", U64, body),
            asset_views,
            transfer,
            approve,
            transfer_from,
            build_share_views(&mut declarations, supply.len() as u64),
            build_accrual_view(&mut declarations, now, balance),
            build_router_permit(&mut declarations, now),
            build_accrue_command(&mut declarations, now),
            build_fx(&mut declarations, ALLOCATE, now),
            build_fx(&mut declarations, DEALLOCATE, now),
            build_fx(&mut declarations, FORCE_FX, now),
            build_mutating_batch(&mut declarations),
            owner,
            curator,
            sentinel,
            set_name,
            set_symbol,
            submit,
            revoke,
            build_share_move(
                (map_key(native_shares::MODULE, "balance_of", &ALICE).len() - 20) as u64,
            ),
            build_vault_mutation(
                false,
                &mut declarations,
                assets.len() as u64,
                supply.len() as u64,
            ),
            build_vault_mutation(
                true,
                &mut declarations,
                assets.len() as u64,
                supply.len() as u64,
            ),
            build_pair_map_key_helper(),
            build_u256_is_max_helper(),
            build_u256_checked_sub_helper(),
            build_map_key_helper(),
            build_u256_checked_add_helper(),
            build_write_bytes_helper(),
            build_bytes_is_zero_helper(),
            build_bytes_eq_helper(),
            build_copy_bytes_helper(),
            build_read_u256_or_zero_helper(),
            build_read_u256_checked_helper(),
            build_u256_checked_inc_helper(),
            build_zero_bytes_helper(),
        ]
        .into_iter()
        .chain(config)
        .collect(),
        declarations,
        roots: Vec::new(),
        target: TargetProfile::RATTLE_VM_V1,
    };

    // Bind selectors to MIR item IDs, never to positions in the lowered function table.
    let mut bindings = Vec::new();
    let mut bind = |signature: &str, target: u64, view: bool| {
        bindings.push((u32::from_be_bytes(selector(signature)), target, view));
    };
    for (signature, ..) in routes {
        bind(signature, 1, true);
    }
    for ((sig, _), target) in SETTERS
        .into_iter()
        .chain(META_SETTERS)
        .chain(TIME_COMMANDS)
        .chain(CONFIG)
        .chain(TIME_EDITS)
        .chain(FEE_EDITS)
        .chain(CAP_COMMANDS)
        .chain(GATE_SETTERS.map(|(sig, event, _)| (sig, event)))
        .chain([
            (SET_REGISTRY, REGISTRY_EVENT),
            (PERMIT_CALL, "Permit"),
            (ACCRUE, "AccrueInterest"),
            (ALLOCATE, "Allocate"),
            (DEALLOCATE, "Deallocate"),
            (FORCE_FX, "ForceDeallocate"),
            (BATCH_CALL, "Multicall"),
        ])
        .zip((10..=16).chain(100..128))
    {
        bind(sig, target, false);
    }
    bind(ACCRUE_VIEW, 9, true);
    for signature in SHARE_VIEWS {
        bind(signature, 8, true);
    }
    for (signature, target) in [TRANSFER_CALL, APPROVE_CALL, TRANSFER_FROM_CALL]
        .into_iter()
        .zip(5..=7)
    {
        bind(signature, target, false);
    }
    for signature in [ASSET_CALL, TOTAL_ASSETS_CALL, VIRTUAL_SHARES_CALL]
        .into_iter()
        .chain(AUTHORITY_VIEWS)
        .chain(SHARE_GATE_VIEWS)
        .chain(ASSET_GATE_VIEWS)
        .chain(REGISTRY_ROLE_VIEWS)
        .chain(PREDICATES)
        .chain(ADAPTER_VIEWS)
        .chain(CAP_VIEWS)
        .chain(TIME_VIEWS)
        .chain(ACCOUNTING_VIEWS)
    {
        bind(signature, 4, true);
    }
    for (target, signatures) in [
        (2, [DEPOSIT_CALL, MINT_CALL]),
        (3, [WITHDRAW_CALL, REDEEM_CALL]),
    ] {
        for signature in signatures {
            bind(signature, target, false);
        }
    }

    // Shared handlers need distinct exported roots: the manifest forbids aliases.
    bindings.sort_by_key(|binding| binding.0);
    let mut exports = Vec::new();
    for (index, (selector, target, view)) in (0u32..).zip(bindings) {
        let mut wrapper = FnBuilder::new(vec![U32, U32], vec![]);
        let result = wrapper.local(U64);
        let body = vec![
            call(result, target, vec![cp(0), cp(1)]),
            Statement::Return(cp(result)),
        ];
        let id = 10_000 + u64::from(index);
        program.functions.push(wrapper.build(id, "route", U64, body));
        program.roots.push(id);
        exports.push((selector, index, view));
    }
    morpho_exports::lower(program, &exports).encode()
}

#[test]
fn router_preview_deposit_and_mint_match_native_without_effects() {
    check_previews([PREVIEW_DEPOSIT, PREVIEW_MINT]);
}

#[test]
fn router_preview_withdraw_and_redeem_match_native_without_effects() {
    check_previews([PREVIEW_WITHDRAW, PREVIEW_REDEEM]);
}

#[test]
fn router_convert_to_shares_and_assets_match_native_without_effects() {
    check_previews([CONVERT_TO_SHARES, CONVERT_TO_ASSETS]);
}

fn check_previews(signatures: [&str; 2]) {
    use rattle_morpho_v2::{
        abi::{encode_call, selector, AbiArg},
        caps, erc4626, fees,
        gates::AllowAllPredicate,
        mock_adapter::MockAdapterPort,
        ports::MemoryAssetPort,
    };

    let code = build_preview_router();
    let valid = vm_interp::validate_bytecode(&code).expect("validate preview router");
    let mut asset = MemoryAssetPort::new(18);
    let adapters = MockAdapterPort::new();
    for (assets, supply) in [(4, 2), (255, 511)] {
        let mut store = MemoryStorage::new();
        let total = U256::from_u64(assets);
        fees::set_total_assets(&mut store, total).unwrap();
        caps::set_first_total_assets_if_unset(&mut store, total).unwrap();
        share_token::create_shares(&mut store, ALICE, U256::from_u64(supply)).unwrap();
        let snapshot = KvState {
            entries: store
                .iter()
                .map(|(k, v)| (guest_storage_key(&[0; 32], k), v.clone()))
                .collect(),
            ..KvState::default()
        };
        for signature in signatures {
            let preview = match signature {
                PREVIEW_DEPOSIT => erc4626::preview_deposit,
                PREVIEW_MINT => erc4626::preview_mint,
                PREVIEW_WITHDRAW => erc4626::preview_withdraw,
                PREVIEW_REDEEM => erc4626::preview_redeem,
                CONVERT_TO_SHARES => erc4626::convert_to_shares,
                CONVERT_TO_ASSETS => erc4626::convert_to_assets,
                _ => unreachable!("unknown preview"),
            };
            let id = u32::from_be_bytes(selector(signature));
            let entry = resolve_export_selector(valid.exports(), id, true).unwrap();
            assert_eq!(entry.flags, EXPORT_FLAG_VIEW_V1);
            let run = |data: &[u8]| {
                let kv = Rc::new(RefCell::new(snapshot.clone()));
                let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0; 32], true);
                let result = run_vm(&code, &mut host, entry.func_idx, data, VM_GAS_BUDGET);
                // Inspect pending effects before failure cleanup can discard them.
                let changes = host.take_change_set(&[]);
                assert!(changes.storage_changes.is_empty());
                assert!(changes.logs.is_empty());
                assert!(changes.returned.is_empty());
                assert_eq!(*kv.borrow(), snapshot);
                result
            };
            for amount in [
                U256::ZERO,
                U256::ONE,
                U256::from_u64(5),
                u256_limbs(7, 0, 0, 1),
            ] {
                let expected = preview(
                    &store,
                    &mut asset,
                    &adapters,
                    &AllowAllPredicate,
                    ALICE,
                    0,
                    amount,
                )
                .expect("native preview");
                let data = encode_call(signature, &[AbiArg::Uint(amount)]).unwrap();
                let (out, gas) = run(&data).expect("dispatch preview");
                assert_eq!(out, expected.to_be_bytes(), "{signature}({amount:?})");
                assert!(gas > 0);
            }

            let canonical = encode_call(signature, &[AbiArg::Uint(U256::ONE)]).unwrap();
            let mut unknown = canonical.clone();
            unknown[..4].copy_from_slice(&selector("transfer(uint256)"));
            let mut extra = canonical.clone();
            extra.push(0);
            for data in [
                &canonical[..0],
                &canonical[..3],
                &canonical[..4],
                &canonical[..35],
                &extra,
                &unknown,
            ] {
                let (code, _) = run(data).expect_err("invalid calldata must not return a word");
                assert_eq!(code, ErrorCode::UserAbort, "{signature}: {data:?}");
            }
        }
    }
}

mod share_transfer {
    use super::vault_entry::native_dispatch;
    use super::*;
    use rattle_morpho_v2::{
        abi::{encode_call, selector, AbiArg},
        gates,
        ports::MemoryAssetPort,
    };
    use rattle_near::near_host::encode_log_frame;

    fn deposit_withdraw(fail: bool) {
        run_batch(false, fail);
    }
    #[test]
    fn router_multicall_three_mutations() {
        run_batch(true, false);
    }
    #[test]
    fn router_multicall_third_call_reverts_both() {
        run_batch(true, true);
    }
    fn run_batch(approve: bool, fail: bool) {
        run_vault_batch(approve, fail, DEPOSIT_CALL, WITHDRAW_CALL);
    }

    #[test]
    fn router_multicall_mint_then_redeem() {
        run_vault_batch(false, false, MINT_CALL, REDEEM_CALL);
    }

    #[test]
    fn router_multicall_late_redeem_reverts_mint() {
        run_vault_batch(false, true, MINT_CALL, REDEEM_CALL);
    }

    fn run_vault_batch(approve: bool, fail: bool, enter: &str, exit: &str) {
        use rattle_morpho_v2::{caps, fees, ports::AssetPort};
        let u = U256::from_u64;
        let code = build_preview_router();
        let entry = entry_for(&code, BATCH_CALL);
        // With virtual offsets, (5 + 1) / (2 + 1) costs two assets per share.
        let (initial, cost, payout) = if enter == MINT_CALL {
            (u(5), u(14), u(8))
        } else {
            (u(2), u(7), u(4))
        };
        let entry_call =
            encode_call(enter, &[AbiArg::Uint(u(7)), AbiArg::Address(ALICE)]).unwrap();
        let exit_call = encode_call(
            exit,
            &[
                AbiArg::Uint(u(if fail { 8 } else { 4 })),
                AbiArg::Address(CAROL),
                AbiArg::Address(ALICE),
            ],
        )
        .unwrap();
        let mut calls = vec![];
        if approve {
            calls.push(share_call(APPROVE_CALL, &[BOB], u(11)));
        }
        calls.extend([entry_call, exit_call.clone()]);
        let data = encode_call(BATCH_CALL, &[AbiArg::BytesArray(calls)]).unwrap();
        let mut store = MemoryStorage::new();
        fees::set_last_update(&mut store, 0).unwrap();
        fees::set_total_assets(&mut store, initial).unwrap();
        caps::set_first_total_assets_if_unset(&mut store, initial).unwrap();
        native_shares::create_shares(&mut store, BOB, u(2)).unwrap();
        let mut tokens = MemoryAssetPort::new(18);
        tokens.mint(SPENDER, initial).unwrap();
        tokens.mint(ALICE, cost).unwrap();
        tokens.set_allowance(ALICE, SPENDER, cost);
        let (view, mut host) = transfer_host(&store);
        let mut oracle = store.clone();
        let mut assets = tokens.clone();
        let expected = native_dispatch(&mut oracle, &mut assets, &data);
        let result = run_vm(&code, &mut host, entry, &data, VM_GAS_BUDGET);
        // Stage external transfers until all calls succeed.
        let mut staged = tokens.clone();
        staged.transfer_from(SPENDER, ALICE, SPENDER, cost).unwrap();
        if fail {
            assert_eq!(expected.unwrap_err(), VaultError::InsufficientBalance);
            assert_eq!(oracle, store);
            assert_eq!(assets, staged);
            let trap = result.unwrap_err().0;
            assert_eq!(trap, ErrorCode::UserAbort);
            let (_, mut probe) = transfer_host(&store);
            assert_eq!(
                run_vm(&code, &mut probe, entry, &data, VM_GAS_BUDGET)
                    .unwrap_err()
                    .0,
                trap
            );
            let partial = probe.take_change_set(&[]);
            assert_eq!(partial.logs.len(), 1 + usize::from(approve));
            assert_eq!(partial.storage_changes.len(), 3 + usize::from(approve));
            assert_ne!(staged, tokens);
            drop(staged);
            host.finish_vm_failure(trap);
            let pending = host.take_change_set(&[]);
            assert!(pending.storage_changes.is_empty());
            assert!(pending.logs.is_empty());
            assert!(pending.returned.is_empty());
            assert_eq!(view.snapshot_morpho(), oracle_map(&store));
            assert!(view.kv.borrow().logs.is_empty());
            assert_eq!(tokens.raw_balance(SPENDER), initial);
            assert_eq!(tokens.raw_balance(CAROL), U256::ZERO);
            assert_eq!(tokens.raw_balance(ALICE), cost);
            assert_eq!(tokens.allowance(ALICE, SPENDER), cost);
            return;
        }
        let out = result.unwrap().0;
        let expected = expected.unwrap();
        assert_eq!(out, expected.output);
        let mut changes = host.take_change_set(&out);
        assert_eq!(expected.events.len(), 2 + usize::from(approve));
        assert_eq!(changes.logs.len(), 2 + usize::from(approve));
        let mut frames = Vec::new();
        for (log, ev) in changes.logs.iter().zip(expected.events) {
            let mut topics = ((1 + ev.topics.len()) as u32).to_le_bytes().to_vec();
            for topic in std::iter::once(ev.topic0).chain(ev.topics) {
                topics.extend(32u32.to_le_bytes());
                topics.extend(topic);
            }
            assert_eq!(log.topics, topics);
            assert_eq!(log.data, ev.data);
            frames.push(encode_log_frame(&topics, &ev.data));
        }
        staged
            .transfer(
                SPENDER,
                exit_call[48..68].try_into().unwrap(),
                rattle_morpho_v2::abi::decode_uint256(
                    &changes.logs[usize::from(approve) + 1].data,
                    0,
                )
                .unwrap(),
            )
            .unwrap();
        host.commit_storage_changes(&mut changes).unwrap();
        host.finish_change_set(&changes);
        assert_eq!(staged, assets);
        if approve {
            assert_eq!(native_shares::allowance(&view, ALICE, BOB), u(11));
        }
        let remaining = initial.checked_add(cost).unwrap().checked_sub(payout).unwrap();
        assert_eq!(staged.raw_balance(CAROL), payout);
        assert_eq!(staged.raw_balance(SPENDER), remaining);
        assert_eq!(native_shares::balance_of(&view, ALICE), u(3));
        assert_eq!(native_shares::total_supply(&view), u(5));
        assert_eq!(fees::total_assets(&view), remaining);
        assert_eq!(view.snapshot_morpho(), oracle_map(&oracle));
        assert_eq!(view.kv.borrow().logs, frames);
        assert_eq!(view.kv.borrow().returned.as_ref(), Some(&out));
    }
    #[test]
    fn router_multicall_deposit_then_withdraw() {
        deposit_withdraw(false);
    }
    #[test]
    fn router_multicall_late_withdraw_reverts_deposit() {
        deposit_withdraw(true);
    }

    fn assert_multicall_rollback(
        code: &[u8],
        entry: u32,
        store: &MemoryStorage,
        calls: Vec<Vec<u8>>,
        expected_err: VaultError,
        staged_effects: (usize, &[&str]),
    ) {
        let (staged_writes, staged_events) = staged_effects;
        let data = encode_call(BATCH_CALL, &[AbiArg::BytesArray(calls)]).unwrap();
        let mut oracle = store.clone();
        let mut tokens = MemoryAssetPort::new(18);
        let native_err = native_dispatch(&mut oracle, &mut tokens, &data).unwrap_err();
        assert_eq!(native_err, expected_err);
        assert_eq!(oracle, *store);
        assert_eq!(tokens, MemoryAssetPort::new(18));

        // Probe run proves earlier calls staged writes and logs before the abort.
        let (_, mut probe) = transfer_host(store);
        let probe_trap = run_vm(code, &mut probe, entry, &data, VM_GAS_BUDGET)
            .unwrap_err()
            .0;
        assert_eq!(probe_trap, ErrorCode::UserAbort);
        let staged = probe.take_change_set(&[]);
        assert_eq!(staged.storage_changes.len(), staged_writes);
        assert_eq!(staged.logs.len(), staged_events.len());
        for (log, sig) in staged.logs.iter().zip(staged_events) {
            assert_eq!(log.topics.len(), 112);
            assert_eq!(
                &log.topics[8..40],
                rattle_morpho_v2::crypto::keccak256(sig.as_bytes()).as_slice(),
            );
        }

        // Failure cleanup discards all staged effects without touching host KV.
        let (view, mut host) = transfer_host(store);
        let before = view.kv.borrow().clone();
        let trap = run_vm(code, &mut host, entry, &data, VM_GAS_BUDGET)
            .unwrap_err()
            .0;
        assert_eq!(trap, ErrorCode::UserAbort);
        host.finish_vm_failure(trap);
        let pending = host.take_change_set(&[]);
        assert!(pending.storage_changes.is_empty());
        assert!(pending.logs.is_empty());
        assert!(pending.returned.is_empty());
        assert_eq!(view.snapshot_morpho(), oracle_map(store));
        let mut failed = before;
        failed.failure = Some(b"RVM-ERR 204".to_vec());
        assert_eq!(*view.kv.borrow(), failed);
    }

    #[test]
    fn router_multicall_transfer_from_insufficient_allowance_reverts_staged_effects() {
        let code = build_preview_router();
        let entry = entry_for(&code, BATCH_CALL);
        let u = U256::from_u64;

        // First transferFrom consumes staged allowance from 4 to 1; second fails on
        // allowance even though BOB still holds 2 shares.
        let mut store = MemoryStorage::new();
        native_shares::create_shares(&mut store, BOB, u(5)).unwrap();
        native_shares::approve(&mut store, BOB, ALICE, u(4)).unwrap();
        assert_multicall_rollback(
            &code,
            entry,
            &store,
            vec![
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], u(3)),
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], u(2)),
            ],
            VaultError::InsufficientAllowance,
            (3, &[SPEND_EVENT, TRANSFER_EVENT]),
        );

        // When both allowance and balance are short, native transferFrom rejects
        // allowance first and rolls back the earlier approve write and log.
        let mut both_short = MemoryStorage::new();
        native_shares::create_shares(&mut both_short, BOB, u(1)).unwrap();
        native_shares::approve(&mut both_short, BOB, ALICE, u(1)).unwrap();
        assert_multicall_rollback(
            &code,
            entry,
            &both_short,
            vec![
                share_call(APPROVE_CALL, &[BOB], u(9)),
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], u(2)),
            ],
            VaultError::InsufficientAllowance,
            (1, &[APPROVAL_EVENT]),
        );
    }

    #[test]
    fn router_multicall_transfer_from_insufficient_balance_reverts_staged_effects() {
        let code = build_preview_router();
        let entry = entry_for(&code, BATCH_CALL);
        let u = U256::from_u64;

        // First transferFrom leaves BOB with 2 shares and 7 remaining allowance;
        // second passes allowance and fails on staged balance.
        let mut store = MemoryStorage::new();
        native_shares::create_shares(&mut store, BOB, u(5)).unwrap();
        native_shares::approve(&mut store, BOB, ALICE, u(10)).unwrap();
        assert_multicall_rollback(
            &code,
            entry,
            &store,
            vec![
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], u(3)),
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], u(4)),
            ],
            VaultError::InsufficientBalance,
            (3, &[SPEND_EVENT, TRANSFER_EVENT]),
        );

        // Infinite allowance bypasses allowance debit; balance shortfall still
        // reverts the earlier staged approve write and log.
        let mut infinite = MemoryStorage::new();
        native_shares::create_shares(&mut infinite, BOB, u(5)).unwrap();
        native_shares::approve(&mut infinite, BOB, ALICE, U256::MAX).unwrap();
        assert_multicall_rollback(
            &code,
            entry,
            &infinite,
            vec![
                share_call(APPROVE_CALL, &[CAROL], u(7)),
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], u(6)),
            ],
            VaultError::InsufficientBalance,
            (1, &[APPROVAL_EVENT]),
        );
    }

    #[test]
    fn router_multicall_late_failure_rolls_back_successful_transfer_from() {
        let code = build_preview_router();
        let entry = entry_for(&code, BATCH_CALL);
        let u = U256::from_u64;

        let mut store = MemoryStorage::new();
        native_shares::create_shares(&mut store, BOB, u(5)).unwrap();
        native_shares::approve(&mut store, BOB, ALICE, u(4)).unwrap();

        // transferFrom credits ALICE, transfer spends those staged shares to CAROL,
        // and a late zero-address transfer rolls back all four staged writes and three logs.
        assert_multicall_rollback(
            &code,
            entry,
            &store,
            vec![
                share_call(TRANSFER_FROM_CALL, &[BOB, ALICE], u(3)),
                share_call(TRANSFER_CALL, &[CAROL], u(2)),
                share_call(TRANSFER_CALL, &[ZERO_ADDR], U256::ONE),
            ],
            VaultError::ZeroAddress,
            (4, &[SPEND_EVENT, TRANSFER_EVENT, TRANSFER_EVENT]),
        );

        // An unknown selector after a successful transferFrom fails with InvalidInput
        // and discards the staged transferFrom writes and logs.
        assert_multicall_rollback(
            &code,
            entry,
            &store,
            vec![
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], u(3)),
                encode_call("unsupported()", &[]).unwrap(),
            ],
            VaultError::InvalidInput,
            (3, &[SPEND_EVENT, TRANSFER_EVENT]),
        );

        // Recipient balance overflow on a later transferFrom fails with
        // ArithmeticOverflow and reverts the earlier successful transferFrom.
        let mut overflow = store.clone();
        overflow.put(
            &map_key(native_shares::MODULE, "balance_of", &CAROL),
            &U256::MAX.to_be_bytes(),
        );
        assert_multicall_rollback(
            &code,
            entry,
            &overflow,
            vec![
                share_call(TRANSFER_FROM_CALL, &[BOB, ALICE], u(3)),
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], U256::ONE),
            ],
            VaultError::ArithmeticOverflow,
            (3, &[SPEND_EVENT, TRANSFER_EVENT]),
        );
    }

    fn time_call(sig: &str, action: &[u8]) -> Vec<u8> {
        encode_call(sig, &[AbiArg::Bytes(action.to_vec())]).unwrap()
    }

    fn check_batch_rollback(
        code: &[u8],
        store: &MemoryStorage,
        calls: Vec<Vec<u8>>,
        reason: VaultError,
        staged_writes: usize,
        staged_logs: usize,
    ) {
        let data = encode_call(BATCH_CALL, &[AbiArg::BytesArray(calls)]).unwrap();
        let entry = entry_for(code, BATCH_CALL);
        let mut oracle = store.clone();
        let err = native_dispatch(&mut oracle, &mut MemoryAssetPort::new(18), &data).unwrap_err();
        assert_eq!(err, reason);
        assert_eq!(&oracle, store);

        let (view, mut host) = transfer_host(store);
        let before = view.kv.borrow().clone();
        let (trap, _) = run_vm(code, &mut host, entry, &data, VM_GAS_BUDGET).unwrap_err();
        assert_eq!(trap, ErrorCode::UserAbort);

        // Second run proves earlier sub-calls staged writes and logs before the late abort.
        let (_, mut probe) = transfer_host(store);
        assert_eq!(
            run_vm(code, &mut probe, entry, &data, VM_GAS_BUDGET)
                .unwrap_err()
                .0,
            trap
        );
        let staged = probe.take_change_set(&[]);
        assert_eq!(staged.storage_changes.len(), staged_writes);
        assert_eq!(staged.logs.len(), staged_logs);

        host.finish_vm_failure(trap);
        let pending = host.take_change_set(&[]);
        assert!(pending.storage_changes.is_empty());
        assert!(pending.logs.is_empty());
        assert!(pending.returned.is_empty());
        assert_eq!(view.snapshot_morpho(), oracle_map(store));
        let mut failed = before;
        failed.failure = Some(b"RVM-ERR 204".to_vec());
        assert_eq!(*view.kv.borrow(), failed);
    }

    #[test]
    fn router_multicall_submit_then_revoke() {
        use rattle_morpho_v2::{authority, timelock};
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        timelock::set_timelock(&mut store, selector(SET_ALLOC), u256_limbs(42, 1, 0, 0)).unwrap();
        timelock::set_timelock(&mut store, selector(CAP_COMMANDS[0].0), U256::from_u64(99))
            .unwrap();
        let set_alloc =
            encode_call(SET_ALLOC, &[AbiArg::Address(CAROL), AbiArg::Bool(true)]).unwrap();
        let market: Vec<u8> = (0..47u8).collect();
        let inc_abs = encode_call(
            CAP_COMMANDS[0].0,
            &[AbiArg::Bytes(market), AbiArg::Uint(u256_limbs(0, 0, 1, 9))],
        )
        .unwrap();
        let data = encode_call(
            BATCH_CALL,
            &[AbiArg::BytesArray(vec![
                time_call(SUBMIT, &set_alloc),
                time_call(REVOKE, &set_alloc),
                time_call(SUBMIT, &inc_abs),
                time_call(REVOKE, &inc_abs),
            ])],
        )
        .unwrap();
        config_success(&code, &mut store, BATCH_CALL, &data);
        assert!(!timelock::is_pending(&store, &set_alloc));
        assert!(!timelock::is_pending(&store, &inc_abs));
        assert_eq!(timelock::executable_at(&store, &set_alloc), U256::ZERO);
        assert_eq!(timelock::executable_at(&store, &inc_abs), U256::ZERO);
    }

    #[test]
    fn router_multicall_submit_revoke_late_rollback() {
        use rattle_morpho_v2::{authority, timelock};
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        let existing = encode_call(ADD_ADAPTER, &[AbiArg::Address(BOB)]).unwrap();
        timelock::submit(&mut store, &existing, U256::ZERO).unwrap();
        let fresh = encode_call(SET_ALLOC, &[AbiArg::Address(CAROL), AbiArg::Bool(true)]).unwrap();
        timelock::set_timelock(&mut store, selector(SET_ALLOC), U256::from_u64(7)).unwrap();
        check_batch_rollback(
            &code,
            &store,
            vec![
                time_call(SUBMIT, &fresh),
                time_call(REVOKE, &existing),
                time_call(REVOKE, &fresh),
                time_call(REVOKE, &fresh),
            ],
            VaultError::DataNotTimelocked,
            2,
            3,
        );
        check_batch_rollback(
            &code,
            &store,
            vec![time_call(SUBMIT, &fresh), time_call(SUBMIT, &fresh)],
            VaultError::DataAlreadyPending,
            1,
            1,
        );
    }

    #[test]
    fn router_multicall_submit_and_execute_timelocked_config() {
        use rattle_morpho_v2::{adapter, authority, timelock};
        let code = router_at(7, U256::ZERO);
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        let set_alloc =
            encode_call(SET_ALLOC, &[AbiArg::Address(CAROL), AbiArg::Bool(true)]).unwrap();
        let add_bob = encode_call(ADD_ADAPTER, &[AbiArg::Address(BOB)]).unwrap();
        let batch_one = encode_call(
            BATCH_CALL,
            &[AbiArg::BytesArray(vec![
                time_call(SUBMIT, &set_alloc),
                set_alloc.clone(),
                time_call(SUBMIT, &add_bob),
                add_bob.clone(),
            ])],
        )
        .unwrap();
        config_at(&code, &mut store, BATCH_CALL, &batch_one, 7);
        assert!(authority::is_allocator(&store, CAROL));
        assert!(adapter::is_adapter(&store, BOB));
        assert!(!timelock::is_pending(&store, &set_alloc));
        assert!(!timelock::is_pending(&store, &add_bob));

        let remove_bob = encode_call(REMOVE_ADAPTER, &[AbiArg::Address(BOB)]).unwrap();
        let penalty = adapter::MAX_FORCE_DEALLOCATE_PENALTY;
        let set_penalty = encode_call(
            SET_PENALTY,
            &[AbiArg::Address(CAROL), AbiArg::Uint(penalty)],
        )
        .unwrap();
        let batch_two = encode_call(
            BATCH_CALL,
            &[AbiArg::BytesArray(vec![
                time_call(SUBMIT, &remove_bob),
                remove_bob.clone(),
                time_call(SUBMIT, &set_penalty),
                set_penalty.clone(),
            ])],
        )
        .unwrap();
        config_at(&code, &mut store, BATCH_CALL, &batch_two, 7);
        assert!(!adapter::is_adapter(&store, BOB));
        assert_eq!(adapter::adapters_len(&store), 0);
        assert_eq!(adapter::force_deallocate_penalty(&store, CAROL), penalty);
        assert!(!timelock::is_pending(&store, &remove_bob));
        assert!(!timelock::is_pending(&store, &set_penalty));
    }

    #[test]
    fn router_multicall_timelocked_config_late_rollback() {
        use rattle_morpho_v2::{adapter, authority, timelock};
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        timelock::set_timelock(&mut store, selector(ADD_ADAPTER), U256::ONE).unwrap();
        let set_alloc =
            encode_call(SET_ALLOC, &[AbiArg::Address(CAROL), AbiArg::Bool(true)]).unwrap();
        let add_bob = encode_call(ADD_ADAPTER, &[AbiArg::Address(BOB)]).unwrap();
        let over_penalty = encode_call(
            SET_PENALTY,
            &[
                AbiArg::Address(BOB),
                AbiArg::Uint(
                    adapter::MAX_FORCE_DEALLOCATE_PENALTY
                        .checked_add(U256::ONE)
                        .unwrap(),
                ),
            ],
        )
        .unwrap();
        check_batch_rollback(
            &code,
            &store,
            vec![
                time_call(SUBMIT, &set_alloc),
                set_alloc.clone(),
                time_call(SUBMIT, &add_bob),
                add_bob.clone(),
            ],
            VaultError::TimelockNotExpired,
            3,
            4,
        );
        check_batch_rollback(
            &code,
            &store,
            vec![
                time_call(SUBMIT, &set_alloc),
                set_alloc.clone(),
                time_call(SUBMIT, &over_penalty),
                over_penalty,
            ],
            VaultError::PenaltyTooHigh,
            3,
            4,
        );
        check_batch_rollback(
            &code,
            &store,
            vec![time_call(SUBMIT, &set_alloc), set_alloc, add_bob],
            VaultError::DataNotTimelocked,
            2,
            3,
        );
    }

    #[test]
    fn router_multicall_submit_and_execute_timelocked_caps() {
        use rattle_morpho_v2::{authority, caps, crypto::keccak256, timelock};
        let code = router_at(7, U256::ZERO);
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        let market: Vec<u8> = (0..47u8).collect();
        let id = keccak256(&market);
        let abs_cap = u256_limbs(0, 0, u64::MAX, u64::MAX);
        let rel_cap = U256::WAD;
        let inc_abs = encode_call(
            CAP_COMMANDS[0].0,
            &[AbiArg::Bytes(market.clone()), AbiArg::Uint(abs_cap)],
        )
        .unwrap();
        let inc_rel = encode_call(
            CAP_COMMANDS[2].0,
            &[AbiArg::Bytes(market), AbiArg::Uint(rel_cap)],
        )
        .unwrap();
        let data = encode_call(
            BATCH_CALL,
            &[AbiArg::BytesArray(vec![
                time_call(SUBMIT, &inc_abs),
                inc_abs.clone(),
                time_call(SUBMIT, &inc_rel),
                inc_rel.clone(),
            ])],
        )
        .unwrap();
        config_at(&code, &mut store, BATCH_CALL, &data, 7);
        assert_eq!(caps::absolute_cap(&store, id), abs_cap);
        assert_eq!(caps::relative_cap(&store, id), rel_cap);
        assert!(!timelock::is_pending(&store, &inc_abs));
        assert!(!timelock::is_pending(&store, &inc_rel));
    }

    #[test]
    fn router_multicall_timelocked_caps_late_rollback() {
        use rattle_morpho_v2::{authority, timelock};
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        let market: Vec<u8> = (0..47u8).collect();
        let inc_abs = encode_call(
            CAP_COMMANDS[0].0,
            &[
                AbiArg::Bytes(market.clone()),
                AbiArg::Uint(U256::from_u64(500)),
            ],
        )
        .unwrap();
        let inc_abs_lo = encode_call(
            CAP_COMMANDS[0].0,
            &[
                AbiArg::Bytes(market.clone()),
                AbiArg::Uint(U256::from_u64(499)),
            ],
        )
        .unwrap();
        let inc_rel = encode_call(
            CAP_COMMANDS[2].0,
            &[AbiArg::Bytes(market.clone()), AbiArg::Uint(U256::WAD)],
        )
        .unwrap();
        let rel_over = encode_call(
            CAP_COMMANDS[2].0,
            &[
                AbiArg::Bytes(market),
                AbiArg::Uint(U256::WAD.checked_add(U256::ONE).unwrap()),
            ],
        )
        .unwrap();
        check_batch_rollback(
            &code,
            &store,
            vec![
                time_call(SUBMIT, &inc_abs),
                inc_abs.clone(),
                time_call(SUBMIT, &rel_over),
                rel_over,
            ],
            VaultError::RelativeCapAboveOne,
            3,
            4,
        );
        check_batch_rollback(
            &code,
            &store,
            vec![
                time_call(SUBMIT, &inc_abs),
                inc_abs.clone(),
                time_call(SUBMIT, &inc_abs_lo),
                inc_abs_lo,
            ],
            VaultError::AbsoluteCapNotIncreasing,
            3,
            4,
        );
        timelock::set_timelock(&mut store, selector(CAP_COMMANDS[2].0), U256::ONE).unwrap();
        check_batch_rollback(
            &code,
            &store,
            vec![
                time_call(SUBMIT, &inc_abs),
                inc_abs,
                time_call(SUBMIT, &inc_rel),
                inc_rel,
            ],
            VaultError::TimelockNotExpired,
            3,
            4,
        );
    }

    fn approve_deposit(amount: U256, short: bool) {
        use rattle_morpho_v2::{caps, fees, ports::AssetPort};
        let code = build_preview_router();
        let approve = share_call(APPROVE_CALL, &[BOB], U256::from_u64(11));
        let deposit = if short {
            encode_call("deposit(uint256)", &[AbiArg::Uint(amount)])
        } else {
            encode_call(
                DEPOSIT_CALL,
                &[AbiArg::Uint(amount), AbiArg::Address(ALICE)],
            )
        }
        .unwrap();
        let data = encode_call(BATCH_CALL, &[AbiArg::BytesArray(vec![approve, deposit])]).unwrap();
        let mut store = MemoryStorage::new();
        fees::set_last_update(&mut store, 0).unwrap();
        fees::set_total_assets(&mut store, U256::ONE).unwrap();
        caps::set_first_total_assets_if_unset(&mut store, U256::ONE).unwrap();
        native_shares::create_shares(&mut store, ALICE, U256::ONE).unwrap();
        let mut tokens = MemoryAssetPort::new(18);
        tokens.mint(ALICE, amount).unwrap();
        tokens.set_allowance(ALICE, SPENDER, amount);
        let (view, mut host) = transfer_host(&store);
        let before = view.kv.borrow().clone();
        let mut oracle = store.clone();
        let mut assets = tokens.clone();
        let expected = native_dispatch(&mut oracle, &mut assets, &data);
        let result = run_vm(
            &code,
            &mut host,
            entry_for(&code, BATCH_CALL),
            &data,
            VM_GAS_BUDGET,
        );
        if short || amount == U256::from_u128(u128::MAX) {
            assert_eq!(
                expected.unwrap_err(),
                if short {
                    VaultError::InvalidInput
                } else {
                    VaultError::ArithmeticOverflow
                }
            );
            assert_eq!(oracle, store);
            assert_eq!(assets, tokens);
            let trap = result.unwrap_err().0;
            assert_eq!(trap, ErrorCode::UserAbort);
            if !short {
                // Inspect a second run to prove approval ran before the late overflow.
                let (_, mut probe) = transfer_host(&store);
                assert_eq!(
                    run_vm(
                        &code,
                        &mut probe,
                        entry_for(&code, BATCH_CALL),
                        &data,
                        VM_GAS_BUDGET
                    )
                    .unwrap_err()
                    .0,
                    trap
                );
                let staged = probe.take_change_set(&[]);
                assert_eq!(staged.logs.len(), 1);
                assert_eq!(staged.storage_changes.len(), 3);
            }
            host.finish_vm_failure(trap);
            let pending = host.take_change_set(&[]);
            assert!(pending.storage_changes.is_empty());
            assert!(pending.logs.is_empty());
            assert!(pending.returned.is_empty());
            let mut failed = before;
            failed.failure = Some(b"RVM-ERR 204".to_vec());
            assert_eq!(*view.kv.borrow(), failed);
            return;
        }
        let expected = expected.unwrap();
        let out = result.unwrap().0;
        assert_eq!(out, expected.output);
        assert!(out.is_empty());
        let mut changes = host.take_change_set(&out);
        assert_eq!(changes.storage_changes.len(), 4);
        assert_eq!(expected.events.len(), 2);
        assert_eq!(changes.logs.len(), 2);
        let mut frames = Vec::new();
        for (log, ev) in changes.logs.iter().zip(expected.events) {
            let mut topics = 3u32.to_le_bytes().to_vec();
            for t in std::iter::once(ev.topic0).chain(ev.topics) {
                topics.extend(32u32.to_le_bytes());
                topics.extend(t);
            }
            assert_eq!(log.topics, topics);
            assert_eq!(log.data, ev.data);
            frames.push(encode_log_frame(&topics, &ev.data));
        }
        tokens
            .transfer_from(SPENDER, ALICE, SPENDER, amount)
            .unwrap();
        host.commit_storage_changes(&mut changes).unwrap();
        host.finish_change_set(&changes);
        assert_eq!(tokens, assets);
        assert_eq!(view.snapshot_morpho(), oracle_map(&oracle));
        assert_eq!(view.kv.borrow().logs, frames);
        assert_eq!(view.kv.borrow().returned.as_ref(), Some(&out));
    }

    #[test]
    fn router_multicall_approve_then_deposit() {
        approve_deposit(U256::from_u64(7), false);
    }

    #[test]
    fn router_multicall_deposit_overflow_reverts_approval() {
        approve_deposit(U256::from_u128(u128::MAX), false);
        approve_deposit(U256::ONE, true);
    }

    fn share_call(signature: &str, accounts: &[Address], amount: U256) -> Vec<u8> {
        let mut args: Vec<_> = accounts.iter().copied().map(AbiArg::Address).collect();
        args.push(AbiArg::Uint(amount));
        encode_call(signature, &args).unwrap()
    }

    // morpho-org/bundler3@4887f33299ba6e60b54a51237b16e7392dceeb97:
    // CoreAdapter.erc20Transfer, Bundler3.multicall and _multicall.
    // Model skipRevert=false with one host transaction. ALICE plays the adapter;
    // the harness resolves MAX, not the underlying ERC20 transfer selector.
    #[test]
    fn router_multicall_full_balance_skim() {
        let code = build_preview_router();
        let valid = vm_interp::validate_bytecode(&code).unwrap();
        let balance = resolve_export_selector(
            valid.exports(),
            u32::from_be_bytes(selector(BALANCE_CALL)),
            true,
        )
        .unwrap()
        .func_idx;
        let transfer = entry_for(&code, TRANSFER_CALL);
        let query = encode_call(BALANCE_CALL, &[AbiArg::Address(ALICE)]).unwrap();
        let u = U256::from_u64;
        for (initial, fail) in [(4, false), (11, false), (11, true)] {
            let mut store = MemoryStorage::new();
            native_shares::create_shares(&mut store, ALICE, u(initial)).unwrap();
            native_shares::create_shares(&mut store, CAROL, u(3)).unwrap();
            let (view, mut host) = transfer_host(&store);
            let mut oracle = store.clone();
            let mut tokens = MemoryAssetPort::new(18);
            let mut events = Vec::new();
            let mut calls = vec![(BOB, u(4)), (CAROL, U256::MAX)];
            if fail {
                calls.push((BOB, U256::ONE));
            }
            let mut failure = None;
            for (receiver, requested) in calls {
                let mut amount = requested;
                if requested == U256::MAX {
                    let out = run_vm(&code, &mut host, balance, &query, VM_GAS_BUDGET)
                        .unwrap()
                        .0;
                    amount = U256::from_be_bytes(out.try_into().unwrap());
                    assert_eq!(amount, native_shares::balance_of(&oracle, ALICE));
                    assert_eq!(amount, u(initial - 4));
                    if amount.is_zero() {
                        continue;
                    }
                }
                let data = share_call(TRANSFER_CALL, &[receiver], amount);
                let expected = native_dispatch(&mut oracle, &mut tokens, &data);
                let result = run_vm(&code, &mut host, transfer, &data, VM_GAS_BUDGET);
                match expected {
                    Ok(call) => {
                        assert_eq!(result.unwrap().0, call.output);
                        events.extend(call.events);
                    }
                    Err(err) => {
                        assert_eq!(err, VaultError::InsufficientBalance);
                        failure = Some(result.unwrap_err().0);
                        break;
                    }
                }
            }
            assert_eq!(events.len(), if initial == 4 { 1 } else { 2 });
            assert_eq!(native_shares::balance_of(&oracle, ALICE), U256::ZERO);
            assert_eq!(native_shares::balance_of(&oracle, CAROL), u(initial - 1));
            if fail {
                assert_eq!(failure, Some(ErrorCode::UserAbort));
                host.finish_vm_failure(failure.unwrap());
                let pending = host.take_change_set(&[]);
                assert!(pending.storage_changes.is_empty());
                assert!(pending.logs.is_empty());
                assert_eq!(view.snapshot_morpho(), oracle_map(&store));
                assert!(view.kv.borrow().logs.is_empty());
                continue;
            }
            assert_eq!(failure, None);
            let mut changes = host.take_change_set(&[]);
            assert_eq!(changes.logs.len(), events.len());
            for (log, event) in changes.logs.iter().zip(events) {
                assert_eq!(log.data, event.data);
                let mut topics = 3u32.to_le_bytes().to_vec();
                for topic in std::iter::once(event.topic0).chain(event.topics) {
                    topics.extend(32u32.to_le_bytes());
                    topics.extend(topic);
                }
                assert_eq!(log.topics, topics);
            }
            host.commit_storage_changes(&mut changes).unwrap();
            host.finish_change_set(&changes);
            assert_eq!(view.snapshot_morpho(), oracle_map(&oracle));
        }
    }

    #[test]
    fn router_multicall_sweep_reads_staged_balance_and_reverts_atomically() {
        let code = build_preview_router();
        let entry = entry_for(&code, BATCH_CALL);
        let mut store = MemoryStorage::new();
        native_shares::create_shares(&mut store, ALICE, U256::from_u64(11)).unwrap();
        let mut calls = vec![
            share_call(TRANSFER_CALL, &[BOB], U256::from_u64(4)),
            share_call(TRANSFER_CALL, &[CAROL], U256::MAX),
            share_call(TRANSFER_CALL, &[BOB], U256::MAX),
        ];
        // Native ERC20 calls receive concrete amounts; omit the final empty sweep.
        let mut reference = vec![
            calls[0].clone(),
            share_call(TRANSFER_CALL, &[CAROL], U256::from_u64(7)),
        ];
        let batch = |items| encode_call(BATCH_CALL, &[AbiArg::BytesArray(items)]).unwrap();
        for fail in [false, true] {
            if fail {
                let late = share_call(TRANSFER_CALL, &[BOB], U256::ONE);
                calls.push(late.clone());
                reference.push(late);
            }
            let data = batch(calls.clone());
            let mut oracle = store.clone();
            let expected = native_dispatch(
                &mut oracle,
                &mut MemoryAssetPort::new(18),
                &batch(reference.clone()),
            );
            let (view, mut host) = transfer_host(&store);
            let result = run_vm(&code, &mut host, entry, &data, VM_GAS_BUDGET);
            if fail {
                assert_eq!(expected.unwrap_err(), VaultError::InsufficientBalance);
                assert_eq!(oracle, store);
                let trap = result.unwrap_err().0;
                assert_eq!(trap, ErrorCode::UserAbort);
                let (_, mut probe) = transfer_host(&store);
                assert_eq!(
                    run_vm(&code, &mut probe, entry, &data, VM_GAS_BUDGET)
                        .unwrap_err()
                        .0,
                    trap
                );
                let staged = probe.take_change_set(&[]);
                assert_eq!(staged.logs.len(), 2);
                assert_eq!(staged.storage_changes.len(), 3);
                host.finish_vm_failure(trap);
                let pending = host.take_change_set(&[]);
                assert!(pending.storage_changes.is_empty());
                assert!(pending.logs.is_empty());
                assert!(pending.returned.is_empty());
                assert!(view.kv.borrow().logs.is_empty());
            } else {
                let expected = expected.unwrap();
                let out = result.unwrap().0;
                assert_eq!(out, expected.output);
                let mut changes = host.take_change_set(&out);
                assert_eq!(expected.events.len(), 2);
                assert_eq!(changes.logs.len(), 2);
                for (log, event) in changes.logs.iter().zip(expected.events) {
                    let mut topics = 3u32.to_le_bytes().to_vec();
                    for topic in std::iter::once(event.topic0).chain(event.topics) {
                        topics.extend(32u32.to_le_bytes());
                        topics.extend(topic);
                    }
                    assert_eq!(log.topics, topics);
                    assert_eq!(log.data, event.data);
                }
                host.commit_storage_changes(&mut changes).unwrap();
                host.finish_change_set(&changes);
            }
            assert_eq!(view.snapshot_morpho(), oracle_map(&oracle));
        }
    }

    fn check_late_batch_rejection(
        code: &[u8],
        entry: u32,
        store: &MemoryStorage,
        data: &[u8],
        reason: VaultError,
        staged_counts: (usize, usize),
    ) {
        let mut oracle = store.clone();
        let err = native_dispatch(&mut oracle, &mut MemoryAssetPort::new(18), data).unwrap_err();
        assert_eq!(err, reason);
        assert_eq!(&oracle, store);
        let (view, mut host) = transfer_host(store);
        let before = view.kv.borrow().clone();
        let (trap, _) = run_vm(code, &mut host, entry, data, VM_GAS_BUDGET).unwrap_err();
        assert_eq!(trap, ErrorCode::UserAbort);
        // Inspect a second run to prove earlier sub-calls staged writes and logs before trapping.
        let (_, mut probe) = transfer_host(store);
        assert_eq!(
            run_vm(code, &mut probe, entry, data, VM_GAS_BUDGET)
                .unwrap_err()
                .0,
            trap
        );
        let staged = probe.take_change_set(&[]);
        assert_eq!(
            (staged.storage_changes.len(), staged.logs.len()),
            staged_counts
        );
        host.finish_vm_failure(trap);
        let pending = host.take_change_set(&[]);
        assert!(pending.storage_changes.is_empty());
        assert!(pending.logs.is_empty());
        assert!(pending.returned.is_empty());
        let mut failed = before;
        failed.failure = Some(b"RVM-ERR 204".to_vec());
        assert_eq!(*view.kv.borrow(), failed);
        assert_eq!(view.snapshot_morpho(), oracle_map(store));
    }

    #[test]
    fn router_multicall_authority_and_metadata_match_native() {
        use rattle_morpho_v2::authority;
        let code = build_preview_router();
        let entry = entry_for(&code, BATCH_CALL);
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, ALICE, BOB).unwrap();
        let batch = |calls| encode_call(BATCH_CALL, &[AbiArg::BytesArray(calls)]).unwrap();
        let meta = |sig, bytes: &[u8]| encode_call(sig, &[AbiArg::Bytes(bytes.to_vec())]).unwrap();

        // Interleave multi-word UTF-8 dynamic metadata with static authority mutations,
        // including a mid-batch self-transfer of ownership before subsequent owner-gated calls.
        let long_name = "Morpho Vault V2 — é€🦀 spanning two ABI words";
        let short_symbol = "v2€";
        let first = batch(vec![
            meta(SET_NAME, long_name.as_bytes()),
            encode_call(SET_CURATOR, &[AbiArg::Address(CAROL)]).unwrap(),
            encode_call(SET_OWNER, &[AbiArg::Address(ALICE)]).unwrap(),
            meta(SET_SYMBOL, short_symbol.as_bytes()),
            encode_call(SET_SENTINEL, &[AbiArg::Address(BOB), AbiArg::Bool(true)]).unwrap(),
        ]);
        config_success(&code, &mut store, BATCH_CALL, &first);
        assert_eq!(authority::owner(&store), ALICE);
        assert_eq!(authority::curator(&store), CAROL);
        assert!(authority::is_sentinel(&store, BOB));
        assert_eq!(native_shares::name(&store), long_name.as_bytes());
        assert_eq!(native_shares::symbol(&store), short_symbol.as_bytes());

        // Exercise a non-canonical dynamic string offset (gap + trailing word), an exact
        // 32-byte word-boundary string, role teardown, and final ownership handoff to BOB.
        let gapped_value = "a deliberately long value spanning two ABI words";
        let mut gapped_name = meta(SET_NAME, gapped_value.as_bytes());
        gapped_name[35] = 64;
        gapped_name.splice(36..36, [0xab; 32]);
        gapped_name.extend([0xcd; 32]);
        let exact_word_symbol = "0123456789abcdef0123456789abcdef";
        let second = batch(vec![
            gapped_name,
            meta(SET_SYMBOL, exact_word_symbol.as_bytes()),
            encode_call(SET_SENTINEL, &[AbiArg::Address(BOB), AbiArg::Bool(false)]).unwrap(),
            encode_call(SET_CURATOR, &[AbiArg::Address(ZERO_ADDR)]).unwrap(),
            encode_call(SET_OWNER, &[AbiArg::Address(BOB)]).unwrap(),
        ]);
        config_success(&code, &mut store, BATCH_CALL, &second);
        assert_eq!(authority::owner(&store), BOB);
        assert_eq!(authority::curator(&store), ZERO_ADDR);
        assert!(!authority::is_sentinel(&store, BOB));
        assert_eq!(native_shares::name(&store), gapped_value.as_bytes());
        assert_eq!(native_shares::symbol(&store), exact_word_symbol.as_bytes());

        // Once ownership transfers to BOB, ALICE is rejected immediately with zero staged effects.
        let post_transfer = batch(vec![meta(SET_SYMBOL, b"STALE")]);
        check_rejection(
            &code,
            entry,
            &store,
            &post_transfer,
            Some(VaultError::Unauthorized),
        );
    }

    #[test]
    fn router_multicall_authority_and_metadata_rejections_roll_back_atomically() {
        use rattle_morpho_v2::authority;
        let code = build_preview_router();
        let entry = entry_for(&code, BATCH_CALL);
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, ALICE, BOB).unwrap();
        native_shares::initialize(&mut store, "Init", "INI", 18, U256::ZERO).unwrap();
        let batch = |calls| encode_call(BATCH_CALL, &[AbiArg::BytesArray(calls)]).unwrap();
        let meta = |sig, bytes: &[u8]| encode_call(sig, &[AbiArg::Bytes(bytes.to_vec())]).unwrap();

        // Early rejections (first sub-call fails before any write or log is staged).
        let mut denied = MemoryStorage::new();
        authority::initialize(&mut denied, BOB, ALICE).unwrap();
        for early in [
            batch(vec![
                encode_call(SET_CURATOR, &[AbiArg::Address(CAROL)]).unwrap(),
                meta(SET_NAME, b"Denied"),
            ]),
            batch(vec![
                meta(SET_NAME, b"Denied"),
                encode_call(SET_CURATOR, &[AbiArg::Address(CAROL)]).unwrap(),
            ]),
        ] {
            check_rejection(&code, entry, &denied, &early, Some(VaultError::Unauthorized));
        }
        check_rejection(
            &code,
            entry,
            &MemoryStorage::new(),
            &batch(vec![
                encode_call(SET_OWNER, &[AbiArg::Address(ALICE)]).unwrap(),
                meta(SET_NAME, b"Uninit"),
            ]),
            Some(VaultError::Unauthorized),
        );
        let mut bad_pad = meta(SET_NAME, b"x");
        bad_pad[99] = 1;
        let mut bad_addr = encode_call(SET_CURATOR, &[AbiArg::Address(CAROL)]).unwrap();
        bad_addr[4] = 1;
        let mut bad_bool =
            encode_call(SET_SENTINEL, &[AbiArg::Address(CAROL), AbiArg::Bool(true)]).unwrap();
        bad_bool[67] = 2;
        for malformed in [
            meta(SET_NAME, b""),
            meta(SET_SYMBOL, &[0xc0, 0xaf]),
            meta(SET_NAME, &[b'x'; MAX_ACTION_BYTES + 1]),
            bad_pad,
            bad_addr,
            bad_bool.clone(),
        ] {
            let data = batch(vec![
                malformed,
                encode_call(SET_CURATOR, &[AbiArg::Address(CAROL)]).unwrap(),
            ]);
            check_rejection(&code, entry, &store, &data, Some(VaultError::InvalidInput));
        }

        // Late rejection: mid-batch ownership transfer revokes ALICE before a dynamic metadata call.
        let transfer_then_meta = batch(vec![
            encode_call(SET_CURATOR, &[AbiArg::Address(CAROL)]).unwrap(),
            meta(
                SET_NAME,
                "Staged Vault Name — é€🦀 beyond one word".as_bytes(),
            ),
            encode_call(SET_OWNER, &[AbiArg::Address(BOB)]).unwrap(),
            meta(SET_SYMBOL, b"LATE"),
        ]);
        check_late_batch_rejection(
            &code,
            entry,
            &store,
            &transfer_then_meta,
            VaultError::Unauthorized,
            (3, 3),
        );

        // Late rejection: mid-batch ownership renunciation blocks a subsequent authority mutation.
        let renounce_then_sentinel = batch(vec![
            meta(SET_SYMBOL, "v2€".as_bytes()),
            encode_call(SET_OWNER, &[AbiArg::Address(ZERO_ADDR)]).unwrap(),
            encode_call(SET_SENTINEL, &[AbiArg::Address(CAROL), AbiArg::Bool(true)]).unwrap(),
        ]);
        check_late_batch_rejection(
            &code,
            entry,
            &store,
            &renounce_then_sentinel,
            VaultError::Unauthorized,
            (2, 2),
        );

        // Late rejection: dynamic metadata fails UTF-8 validation after authority + metadata writes.
        let late_bad_utf8 = batch(vec![
            encode_call(SET_CURATOR, &[AbiArg::Address(CAROL)]).unwrap(),
            encode_call(SET_SENTINEL, &[AbiArg::Address(BOB), AbiArg::Bool(true)]).unwrap(),
            meta(SET_NAME, b"Valid First Name"),
            meta(SET_SYMBOL, &[0xc0, 0xaf]),
        ]);
        check_late_batch_rejection(
            &code,
            entry,
            &store,
            &late_bad_utf8,
            VaultError::InvalidInput,
            (3, 3),
        );

        // Late rejection: empty dynamic metadata string after earlier authority + metadata writes.
        let late_empty_meta = batch(vec![
            encode_call(SET_SENTINEL, &[AbiArg::Address(CAROL), AbiArg::Bool(true)]).unwrap(),
            meta(SET_SYMBOL, b"OK"),
            meta(SET_NAME, b""),
        ]);
        check_late_batch_rejection(
            &code,
            entry,
            &store,
            &late_empty_meta,
            VaultError::InvalidInput,
            (2, 2),
        );

        // Late rejection: malformed authority bool after earlier dynamic metadata write.
        let late_bad_bool = batch(vec![meta(SET_NAME, b"Staged Name"), bad_bool]);
        check_late_batch_rejection(
            &code,
            entry,
            &store,
            &late_bad_bool,
            VaultError::InvalidInput,
            (1, 1),
        );

        // Confirm baseline storage state survived every rejection untouched.
        assert_eq!(authority::owner(&store), ALICE);
        assert_eq!(authority::curator(&store), BOB);
        assert!(!authority::is_sentinel(&store, BOB));
        assert!(!authority::is_sentinel(&store, CAROL));
        assert_eq!(native_shares::name(&store), b"Init".as_slice());
        assert_eq!(native_shares::symbol(&store), b"INI".as_slice());
    }

    #[test]
    fn router_multicall_approve_then_transfer_from() {
        let code = build_preview_router();
        let entry = entry_for(&code, BATCH_CALL);
        let u = U256::from_u64;
        // Both native_dispatch and the VM fixture execute every multicall sub-call
        // as caller ALICE: approve(spender, n) stages allowance[ALICE][spender],
        // while transferFrom(from, to, shares) spends allowance[from][ALICE] only
        // when from != ALICE and bypasses allowance when from == ALICE.
        let run = |store: &MemoryStorage,
                   calls: Vec<Vec<u8>>,
                   writes: usize,
                   expected_events: &[&str]| {
            let data = encode_call(BATCH_CALL, &[AbiArg::BytesArray(calls)]).unwrap();
            let mut oracle = store.clone();
            let expected =
                native_dispatch(&mut oracle, &mut MemoryAssetPort::new(18), &data).unwrap();
            let (view, mut host) = transfer_host(store);
            let (out, _) = run_vm(&code, &mut host, entry, &data, VM_GAS_BUDGET).unwrap();
            assert_eq!(out, expected.output);
            assert!(out.is_empty());
            let mut changes = host.take_change_set(&out);
            assert_eq!(changes.storage_changes.len(), writes);
            assert_eq!(expected.events.len(), expected_events.len());
            assert_eq!(changes.logs.len(), expected_events.len());
            let mut frames = Vec::new();
            for ((event, signature), log) in expected
                .events
                .iter()
                .zip(expected_events)
                .zip(&changes.logs)
            {
                assert_eq!(
                    event.topic0,
                    rattle_morpho_v2::crypto::keccak256(signature.as_bytes())
                );
                assert_eq!(event.topics.len(), 2);
                let mut topics = 3u32.to_le_bytes().to_vec();
                for topic in std::iter::once(&event.topic0).chain(&event.topics) {
                    topics.extend(32u32.to_le_bytes());
                    topics.extend(topic);
                }
                assert_eq!(log.topics, topics);
                assert_eq!(log.data, event.data);
                frames.push(encode_log_frame(&topics, &event.data));
            }
            host.commit_storage_changes(&mut changes).unwrap();
            host.finish_change_set(&changes);
            assert_eq!(view.snapshot_morpho(), oracle_map(&oracle));
            assert_eq!(view.kv.borrow().logs, frames);
            assert_eq!(view.kv.borrow().returned.as_ref(), Some(&out));
            view
        };

        // Delegated transferFrom (from == BOB != ALICE): approve stages
        // allowance[ALICE][BOB], while transferFrom spends allowance[BOB][ALICE].
        let mut delegated = MemoryStorage::new();
        native_shares::create_shares(&mut delegated, BOB, u(10)).unwrap();
        native_shares::create_shares(&mut delegated, CAROL, u(1)).unwrap();
        native_shares::approve(&mut delegated, BOB, ALICE, u(7)).unwrap();
        let view = run(
            &delegated,
            vec![
                share_call(APPROVE_CALL, &[BOB], u(11)),
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], u(4)),
            ],
            4,
            &[APPROVAL_EVENT, SPEND_EVENT, TRANSFER_EVENT],
        );
        assert_eq!(native_shares::allowance(&view, ALICE, BOB), u(11));
        assert_eq!(native_shares::allowance(&view, BOB, ALICE), u(3));
        assert_eq!(native_shares::balance_of(&view, BOB), u(6));
        assert_eq!(native_shares::balance_of(&view, CAROL), u(5));
        assert_eq!(native_shares::total_supply(&view), u(11));

        // Self transferFrom (from == ALICE == caller): approve stages
        // allowance[ALICE][ALICE], and transferFrom leaves it untouched without
        // emitting AllowanceUpdatedByTransferFrom.
        let mut self_pull = MemoryStorage::new();
        native_shares::create_shares(&mut self_pull, ALICE, u(5)).unwrap();
        native_shares::create_shares(&mut self_pull, CAROL, u(1)).unwrap();
        let view = run(
            &self_pull,
            vec![
                share_call(APPROVE_CALL, &[ALICE], u(9)),
                share_call(TRANSFER_FROM_CALL, &[ALICE, CAROL], u(2)),
            ],
            3,
            &[APPROVAL_EVENT, TRANSFER_EVENT],
        );
        assert_eq!(native_shares::allowance(&view, ALICE, ALICE), u(9));
        assert_eq!(native_shares::balance_of(&view, ALICE), u(3));
        assert_eq!(native_shares::balance_of(&view, CAROL), u(3));
        assert_eq!(native_shares::total_supply(&view), u(6));
    }

    #[test]
    fn router_permit_status_and_effects() {
        use permit_signing::{address_for_privkey, permit_digest_for, sign_digest_evm};
        let code = router_at(7, U256::ZERO);
        let entry = entry_for(&code, PERMIT_CALL);
        let owner = address_for_privkey(U256::ONE);
        let value = u256_limbs(1, 2, 3, 4);
        let signed = |key, chain, seconds| {
            let deadline = U256::from_u64(seconds);
            let digest = permit_digest_for(
                owner,
                BOB,
                value,
                U256::ZERO,
                deadline,
                U256::from_u64(chain),
                SPENDER,
            );
            let (v, r, s) = sign_digest_evm(U256::from_u64(key), &digest);
            encode_call(
                PERMIT_CALL,
                &[
                    AbiArg::Address(owner),
                    AbiArg::Address(BOB),
                    AbiArg::Uint(value),
                    AbiArg::Uint(deadline),
                    AbiArg::Uint(U256::from_u64(v.into())),
                    AbiArg::Bytes32(r),
                    AbiArg::Bytes32(s),
                ],
            )
            .unwrap()
        };
        let mut store = MemoryStorage::new();
        let run = |store: &mut MemoryStorage, data: &[u8], error: Option<(VaultError, u8)>| {
            let before = store.clone();
            let (view, mut host) = transfer_host(store);
            let native = super::vault_entry::dispatch_at(store, &mut MemoryAssetPort::new(18), data, 7);
            let (out, _) = run_vm(&code, &mut host, entry, data, VM_GAS_BUDGET).unwrap();
            let mut changes = host.take_change_set(&out);
            if let Some((reason, tag)) = error {
                assert_eq!(native.unwrap_err(), reason);
                assert_eq!(out, [tag]);
                assert_eq!(*store, before);
                assert!(changes.storage_changes.is_empty());
                assert!(changes.logs.is_empty());
            } else {
                let expected = native.unwrap();
                assert_eq!(out, [STATUS_OK]);
                assert!(expected.output.is_empty());
                assert_eq!(changes.logs.len(), 2);
                assert_eq!(expected.events.len(), 2);
                for (log, ev) in changes.logs.iter().zip(expected.events) {
                    let mut topics = 3u32.to_le_bytes().to_vec();
                    for topic in std::iter::once(ev.topic0).chain(ev.topics) {
                        topics.extend(32u32.to_le_bytes());
                        topics.extend(topic);
                    }
                    assert_eq!(log.topics, topics);
                    assert_eq!(log.data, ev.data);
                }
                host.commit_storage_changes(&mut changes).unwrap();
                host.finish_change_set(&changes);
            }
            assert_eq!(view.snapshot_morpho(), oracle_map(store));
        };
        let valid = signed(1, 1, 7);
        let invalid = Some((VaultError::InvalidInput, 1));
        for n in [4, 196, 227] {
            run(&mut store, &valid[..n], invalid);
        }
        for pos in [4, 36, 132] {
            let mut bad = valid.clone();
            bad[pos] = 1;
            run(&mut store, &bad, invalid);
        }
        run(
            &mut store,
            &signed(1, 1, 6),
            Some((VaultError::PermitDeadlineExpired, 2)),
        );
        let signer = Some((VaultError::InvalidSigner, 3));
        let mut changed = valid.clone();
        changed[99] ^= 1;
        for bad in [signed(2, 1, 7), signed(1, 2, 7), changed] {
            run(&mut store, &bad, signer);
        }
        run(&mut store, &valid, None);
        assert_eq!(native_shares::allowance(&store, owner, BOB), value);
        assert_eq!(native_shares::nonce(&store, owner), U256::ONE);
        run(&mut store, &valid, signer);
    }

    #[test]
    fn router_multicall_permit_then_transfer_from_matches_native() {
        use permit_signing::{address_for_privkey, permit_digest_for, sign_digest_evm};
        const PERMIT_EVENT: &str = "Permit(address,address,uint256,uint256,uint256)";
        let code = router_at(7, U256::ZERO);
        let entry = entry_for(&code, BATCH_CALL);
        let owner = address_for_privkey(U256::ONE);
        let sign_permit = |key, spender, value, nonce, seconds| {
            let deadline = U256::from_u64(seconds);
            let digest =
                permit_digest_for(owner, spender, value, nonce, deadline, U256::ONE, SPENDER);
            let (v, r, s) = sign_digest_evm(U256::from_u64(key), &digest);
            encode_call(
                PERMIT_CALL,
                &[
                    AbiArg::Address(owner),
                    AbiArg::Address(spender),
                    AbiArg::Uint(value),
                    AbiArg::Uint(deadline),
                    AbiArg::Uint(U256::from_u64(v.into())),
                    AbiArg::Bytes32(r),
                    AbiArg::Bytes32(s),
                ],
            )
            .unwrap()
        };
        let run = |store: &mut MemoryStorage,
                   calls: Vec<Vec<u8>>,
                   writes: usize,
                   expected_events: &[&str]| {
            let data = encode_call(BATCH_CALL, &[AbiArg::BytesArray(calls)]).unwrap();
            let mut oracle = store.clone();
            let expected = super::vault_entry::dispatch_at(
                &mut oracle,
                &mut MemoryAssetPort::new(18),
                &data,
                7,
            )
            .unwrap();
            let (view, mut host) = transfer_host(store);
            let (out, _) = run_vm(&code, &mut host, entry, &data, VM_GAS_BUDGET).unwrap();
            assert_eq!(out, expected.output);
            assert!(out.is_empty());
            let mut changes = host.take_change_set(&out);
            assert_eq!(changes.storage_changes.len(), writes);
            assert_eq!(expected.events.len(), expected_events.len());
            assert_eq!(changes.logs.len(), expected_events.len());
            let mut frames = Vec::new();
            for ((event, signature), log) in expected
                .events
                .iter()
                .zip(expected_events)
                .zip(&changes.logs)
            {
                assert_eq!(
                    event.topic0,
                    rattle_morpho_v2::crypto::keccak256(signature.as_bytes())
                );
                assert_eq!(event.topics.len(), 2);
                let mut topics = 3u32.to_le_bytes().to_vec();
                for topic in std::iter::once(&event.topic0).chain(&event.topics) {
                    topics.extend(32u32.to_le_bytes());
                    topics.extend(topic);
                }
                assert_eq!(log.topics, topics);
                assert_eq!(log.data, event.data);
                frames.push(encode_log_frame(&topics, &event.data));
            }
            host.commit_storage_changes(&mut changes).unwrap();
            host.finish_change_set(&changes);
            assert_eq!(view.snapshot_morpho(), oracle_map(&oracle));
            assert_eq!(view.kv.borrow().logs, frames);
            assert_eq!(view.kv.borrow().returned.as_ref(), Some(&out));
            *store = oracle;
        };

        let mut store = MemoryStorage::new();
        let initial = u256_limbs(0, 1, 2, 10);
        let value = u256_limbs(0, 1, 0, 7);
        let spend = u256_limbs(0, 0, 1, 4);
        native_shares::create_shares(&mut store, owner, initial).unwrap();

        // Permit grants ALICE finite allowance at nonce 0; transferFrom spends it in the same batch.
        run(
            &mut store,
            vec![
                sign_permit(1, ALICE, value, U256::ZERO, 7),
                share_call(TRANSFER_FROM_CALL, &[owner, CAROL], spend),
            ],
            4,
            &[APPROVAL_EVENT, PERMIT_EVENT, SPEND_EVENT, TRANSFER_EVENT],
        );
        assert_eq!(native_shares::nonce(&store, owner), U256::ONE);
        assert_eq!(
            native_shares::allowance(&store, owner, ALICE),
            value.checked_sub(spend).unwrap()
        );
        assert_eq!(
            native_shares::balance_of(&store, owner),
            initial.checked_sub(spend).unwrap()
        );
        assert_eq!(native_shares::balance_of(&store, CAROL), spend);

        // Second batch uses nonce 1 with a trailing ABI word and infinite allowance, then transfers.
        let mut padded_permit = sign_permit(1, ALICE, U256::MAX, U256::ONE, 7);
        padded_permit.extend([0xee; 32]);
        let spend2 = U256::from_u64(5);
        run(
            &mut store,
            vec![
                padded_permit,
                share_call(TRANSFER_FROM_CALL, &[owner, BOB], spend2),
            ],
            4,
            &[APPROVAL_EVENT, PERMIT_EVENT, TRANSFER_EVENT],
        );
        assert_eq!(native_shares::nonce(&store, owner), U256::from_u64(2));
        assert_eq!(native_shares::allowance(&store, owner, ALICE), U256::MAX);
        assert_eq!(
            native_shares::balance_of(&store, owner),
            initial
                .checked_sub(spend)
                .unwrap()
                .checked_sub(spend2)
                .unwrap()
        );
        assert_eq!(native_shares::balance_of(&store, BOB), spend2);
        assert_eq!(native_shares::total_supply(&store), initial);
    }

    #[test]
    fn router_multicall_permit_replay_rolls_back_atomically() {
        use permit_signing::{address_for_privkey, permit_digest_for, sign_digest_evm};
        const PERMIT_EVENT: &str = "Permit(address,address,uint256,uint256,uint256)";
        let code = router_at(7, U256::ZERO);
        let entry = entry_for(&code, BATCH_CALL);
        let owner = address_for_privkey(U256::ONE);
        let owner2 = address_for_privkey(U256::from_u64(2));
        let sign_permit = |signer_addr, key, spender, value, nonce, seconds| {
            let deadline = U256::from_u64(seconds);
            let digest = permit_digest_for(
                signer_addr,
                spender,
                value,
                nonce,
                deadline,
                U256::ONE,
                SPENDER,
            );
            let (v, r, s) = sign_digest_evm(U256::from_u64(key), &digest);
            encode_call(
                PERMIT_CALL,
                &[
                    AbiArg::Address(signer_addr),
                    AbiArg::Address(spender),
                    AbiArg::Uint(value),
                    AbiArg::Uint(deadline),
                    AbiArg::Uint(U256::from_u64(v.into())),
                    AbiArg::Bytes32(r),
                    AbiArg::Bytes32(s),
                ],
            )
            .unwrap()
        };
        let assert_rollback = |store: &MemoryStorage,
                               calls: Vec<Vec<u8>>,
                               reason: VaultError,
                               staged_writes: usize,
                               staged_events: &[&str]| {
            let data = encode_call(BATCH_CALL, &[AbiArg::BytesArray(calls)]).unwrap();
            let mut oracle = store.clone();
            let err = super::vault_entry::dispatch_at(
                &mut oracle,
                &mut MemoryAssetPort::new(18),
                &data,
                7,
            )
            .unwrap_err();
            assert_eq!(err, reason);
            assert_eq!(&oracle, store);

            // Probe run proves earlier sub-calls staged writes and logs before the nonzero permit abort.
            let (_, mut probe) = transfer_host(store);
            let probe_trap = run_vm(&code, &mut probe, entry, &data, VM_GAS_BUDGET)
                .unwrap_err()
                .0;
            assert_eq!(probe_trap, ErrorCode::UserAbort);
            let staged = probe.take_change_set(&[]);
            assert_eq!(staged.storage_changes.len(), staged_writes);
            assert_eq!(staged.logs.len(), staged_events.len());
            for (log, sig) in staged.logs.iter().zip(staged_events) {
                assert_eq!(log.topics.len(), 112);
                assert_eq!(
                    &log.topics[8..40],
                    rattle_morpho_v2::crypto::keccak256(sig.as_bytes()).as_slice(),
                );
            }

            // Failure cleanup discards all staged effects without mutating host KV.
            let (view, mut host) = transfer_host(store);
            let before = view.kv.borrow().clone();
            let trap = run_vm(&code, &mut host, entry, &data, VM_GAS_BUDGET)
                .unwrap_err()
                .0;
            assert_eq!(trap, ErrorCode::UserAbort);
            host.finish_vm_failure(trap);
            let pending = host.take_change_set(&[]);
            assert!(pending.storage_changes.is_empty());
            assert!(pending.logs.is_empty());
            assert!(pending.returned.is_empty());
            assert_eq!(view.snapshot_morpho(), oracle_map(store));
            let mut failed = before;
            failed.failure = Some(b"RVM-ERR 204".to_vec());
            assert_eq!(*view.kv.borrow(), failed);
        };

        let mut store = MemoryStorage::new();
        let initial = U256::from_u64(25);
        let value = u256_limbs(1, 2, 3, 4);
        native_shares::create_shares(&mut store, owner, initial).unwrap();
        let permit0 = sign_permit(owner, 1, ALICE, value, U256::ZERO, 7);

        // Same-batch direct replay: second identical permit sees staged nonce 1 -> InvalidSigner -> UserAbort.
        assert_rollback(
            &store,
            vec![permit0.clone(), permit0.clone()],
            VaultError::InvalidSigner,
            2,
            &[APPROVAL_EVENT, PERMIT_EVENT],
        );

        // Same-batch permit + transferFrom + replay rolls back both the permit and the share transfer.
        assert_rollback(
            &store,
            vec![
                permit0.clone(),
                share_call(TRANSFER_FROM_CALL, &[owner, CAROL], U256::from_u64(9)),
                permit0.clone(),
            ],
            VaultError::InvalidSigner,
            4,
            &[APPROVAL_EVENT, PERMIT_EVENT, SPEND_EVENT, TRANSFER_EVENT],
        );

        // Nonzero permit statuses (expired, malformed ABI, nonce overflow) also abort and roll back.
        let expired = sign_permit(owner, 1, BOB, value, U256::ONE, 6);
        assert_rollback(
            &store,
            vec![permit0.clone(), expired],
            VaultError::PermitDeadlineExpired,
            2,
            &[APPROVAL_EVENT, PERMIT_EVENT],
        );

        let mut dirty_padding = permit0.clone();
        dirty_padding[4] = 1;
        assert_rollback(
            &store,
            vec![permit0.clone(), dirty_padding],
            VaultError::InvalidInput,
            2,
            &[APPROVAL_EVENT, PERMIT_EVENT],
        );

        let mut overflow_store = store.clone();
        overflow_store.put(
            &map_key(native_shares::MODULE, "nonces", &owner2),
            &U256::MAX.to_be_bytes(),
        );
        let max_nonce_permit = sign_permit(owner2, 2, BOB, U256::ONE, U256::MAX, 7);
        assert_rollback(
            &overflow_store,
            vec![permit0.clone(), max_nonce_permit],
            VaultError::ArithmeticOverflow,
            2,
            &[APPROVAL_EVENT, PERMIT_EVENT],
        );

        // Cross-batch replay: commit nonce 0 first, then verify replaying permit0 after a valid nonce-1 permit rolls back nonce 1.
        let commit_first =
            encode_call(BATCH_CALL, &[AbiArg::BytesArray(vec![permit0.clone()])]).unwrap();
        config_at(&code, &mut store, BATCH_CALL, &commit_first, 7);
        assert_eq!(native_shares::nonce(&store, owner), U256::ONE);
        assert_eq!(native_shares::allowance(&store, owner, ALICE), value);

        let permit1 = sign_permit(owner, 1, BOB, U256::from_u64(99), U256::ONE, 7);
        assert_rollback(
            &store,
            vec![permit1, permit0],
            VaultError::InvalidSigner,
            2,
            &[APPROVAL_EVENT, PERMIT_EVENT],
        );
        assert_eq!(native_shares::nonce(&store, owner), U256::ONE);
        assert_eq!(native_shares::allowance(&store, owner, ALICE), value);
        assert_eq!(native_shares::allowance(&store, owner, BOB), U256::ZERO);
        assert_eq!(native_shares::balance_of(&store, owner), initial);
        assert_eq!(native_shares::balance_of(&store, CAROL), U256::ZERO);
    }

    fn transfer_host(store: &MemoryStorage) -> (NamespacedKvView, NearHost<TestNearBackend>) {
        let mut view = NamespacedKvView {
            kv: Rc::new(RefCell::new(KvState::default())),
            program_id: [0; 32],
        };
        for (key, value) in store.iter() {
            view.put(key, value);
        }
        let host = NearHost::new(
            TestNearBackend {
                kv: view.kv.clone(),
            },
            view.program_id,
            false,
        );
        (view, host)
    }

    fn entry_for(code: &[u8], signature: &str) -> u32 {
        let valid = vm_interp::validate_bytecode(code).unwrap();
        let id = u32::from_be_bytes(selector(signature));
        let entry = resolve_export_selector(valid.exports(), id, false).unwrap();
        assert_eq!(entry.flags, 0);
        assert_eq!(
            resolve_export_selector(valid.exports(), id, true),
            Err(HostCode::BadSelector)
        );
        entry.func_idx
    }

    fn check_call(
        code: &[u8],
        store: &mut MemoryStorage,
        signature: &str,
        data: &[u8],
        writes: usize,
        events: &[&str],
    ) {
        let entry = entry_for(code, signature);
        let (view, mut host) = transfer_host(store);
        let total_before = native_shares::total_supply(store);
        let expected = native_dispatch(store, &mut MemoryAssetPort::new(18), data).unwrap();
        let (out, _) = run_vm(code, &mut host, entry, data, VM_GAS_BUDGET).unwrap();
        assert_eq!(out, U256::ONE.to_be_bytes());
        assert_eq!(out, expected.output);
        let mut changes = host.take_change_set(&out);
        assert_eq!(changes.storage_changes.len(), writes);
        assert_eq!(expected.events.len(), events.len());
        assert_eq!(changes.logs.len(), events.len());
        let mut frames = vec![];
        for ((event, signature), log) in expected.events.iter().zip(events).zip(&changes.logs) {
            assert_eq!(
                event.topic0,
                rattle_morpho_v2::crypto::keccak256(signature.as_bytes())
            );
            assert_eq!(event.topics.len(), 2);
            let mut topics = 3u32.to_le_bytes().to_vec();
            for topic in std::iter::once(&event.topic0).chain(&event.topics) {
                topics.extend(32u32.to_le_bytes());
                topics.extend(topic);
            }
            assert_eq!(log.topics, topics);
            assert_eq!(log.data, event.data);
            frames.push(encode_log_frame(&topics, &event.data));
        }
        host.commit_storage_changes(&mut changes).unwrap();
        host.finish_change_set(&changes);
        assert_eq!(view.snapshot_morpho(), oracle_map(store));
        assert_eq!(native_shares::total_supply(&view), total_before);
        assert_eq!(view.kv.borrow().logs, frames);
        assert_eq!(view.kv.borrow().returned.as_ref(), Some(&out));
    }

    #[test]
    fn router_approve_overwrites_revokes_and_allows_zero_spender() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        // Share movement gates do not restrict approval.
        gates::set_send_shares_gate(&mut store, CAROL).unwrap();
        gates::set_receive_shares_gate(&mut store, CAROL).unwrap();
        for (spender, value) in [
            (BOB, U256::MAX),
            (BOB, u256_limbs(4, 3, 2, 1)),
            (BOB, U256::ZERO),
            (ZERO_ADDR, U256::ONE),
        ] {
            check_call(
                &code,
                &mut store,
                APPROVE_CALL,
                &share_call(APPROVE_CALL, &[spender], value),
                1,
                &[APPROVAL_EVENT],
            );
            assert_eq!(native_shares::allowance(&store, ALICE, spender), value);
        }
    }

    #[test]
    fn router_transfer_from_spends_finite_only_and_orders_events() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        let wide = u256_limbs(0, 1, 2, 3);
        native_shares::create_shares(&mut store, BOB, wide).unwrap();
        native_shares::approve(&mut store, BOB, ALICE, wide).unwrap();
        gates::set_send_shares_gate(&mut store, BOB).unwrap();
        gates::set_receive_shares_gate(&mut store, BOB).unwrap();
        let both = [SPEND_EVENT, TRANSFER_EVENT];
        // A same-address move still consumes delegated allowance.
        check_call(
            &code,
            &mut store,
            TRANSFER_FROM_CALL,
            &share_call(TRANSFER_FROM_CALL, &[BOB, BOB], U256::ONE),
            1,
            &both,
        );
        let rest = wide.checked_sub(U256::ONE).unwrap();
        assert_eq!(native_shares::allowance(&store, BOB, ALICE), rest);
        gates::set_receive_shares_gate(&mut store, CAROL).unwrap();
        check_call(
            &code,
            &mut store,
            TRANSFER_FROM_CALL,
            &share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], rest),
            3,
            &both,
        );
        assert_eq!(native_shares::allowance(&store, BOB, ALICE), U256::ZERO);
        native_shares::approve(&mut store, BOB, ALICE, U256::MAX).unwrap();
        check_call(
            &code,
            &mut store,
            TRANSFER_FROM_CALL,
            &share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], U256::ONE),
            2,
            &[TRANSFER_EVENT],
        );
        assert_eq!(native_shares::allowance(&store, BOB, ALICE), U256::MAX);
        gates::set_send_shares_gate(&mut store, ALICE).unwrap();
        native_shares::create_shares(&mut store, ALICE, U256::from_u64(2)).unwrap();
        native_shares::approve(&mut store, ALICE, ALICE, U256::ONE).unwrap();
        check_call(
            &code,
            &mut store,
            TRANSFER_FROM_CALL,
            &share_call(TRANSFER_FROM_CALL, &[ALICE, CAROL], U256::from_u64(2)),
            2,
            &[TRANSFER_EVENT],
        );
        assert_eq!(native_shares::allowance(&store, ALICE, ALICE), U256::ONE);
    }

    fn check_rejection(
        code: &[u8],
        entry: u32,
        store: &MemoryStorage,
        data: &[u8],
        reason: Option<VaultError>,
    ) {
        let mut native = store.clone();
        let err = native_dispatch(&mut native, &mut MemoryAssetPort::new(18), data).unwrap_err();
        if let Some(reason) = reason {
            assert_eq!(err, reason);
        }
        assert_eq!(&native, store);
        let (view, mut host) = transfer_host(store);
        let before = view.kv.borrow().clone();
        let (trap, _) = run_vm(code, &mut host, entry, data, VM_GAS_BUDGET).unwrap_err();
        assert_eq!(trap, ErrorCode::UserAbort);
        let pending = host.take_change_set(&[]);
        assert!(pending.storage_changes.is_empty());
        assert!(pending.logs.is_empty());
        assert!(pending.returned.is_empty());
        assert_eq!(*view.kv.borrow(), before);
    }

    fn config_success(code: &[u8], store: &mut MemoryStorage, sig: &str, data: &[u8]) {
        config_at(code, store, sig, data, 0)
    }
    fn config_at(code: &[u8], store: &mut MemoryStorage, sig: &str, data: &[u8], now: u64) {
        config_with_assets(code, store, sig, data, now, MemoryAssetPort::new(18));
    }

    fn config_with_assets(
        code: &[u8],
        store: &mut MemoryStorage,
        sig: &str,
        data: &[u8],
        now: u64,
        mut tokens: MemoryAssetPort,
    ) {
        let (view, mut host) = transfer_host(store);
        let expected = super::vault_entry::dispatch_at(store, &mut tokens, data, now).unwrap();
        let (out, _) = run_vm(code, &mut host, entry_for(code, sig), data, VM_GAS_BUDGET).unwrap();
        assert_eq!(out, expected.output);
        let mut changes = host.take_change_set(&out);
        assert_eq!(changes.logs.len(), expected.events.len());
        for (log, ev) in changes.logs.iter().zip(expected.events) {
            let mut topics = ((ev.topics.len() + 1) as u32).to_le_bytes().to_vec();
            for topic in std::iter::once(&ev.topic0).chain(&ev.topics) {
                topics.extend(32u32.to_le_bytes());
                topics.extend(topic);
            }
            assert_eq!(log.topics, topics);
            assert_eq!(log.data, ev.data);
        }
        host.commit_storage_changes(&mut changes).unwrap();
        host.finish_change_set(&changes);
        assert_eq!(view.snapshot_morpho(), oracle_map(store));
    }

    #[test]
    fn router_forex_deallocate_matches_native() {
        fx_exit(DEALLOCATE);
    }
    #[test]
    fn router_forex_force_deallocate_matches_native() {
        fx_exit(FORCE_FX);
    }
    fn fx_exit(sig: &str) {
        let force = sig == FORCE_FX;
        use rattle_morpho_v2::{
            adapter, authority, caps,
            crypto::SoftwarePrecompile,
            gates::AllowAllPredicate,
            mock_adapter::{MockAdapterPort, MockAdapterRegistry},
            ports::{AdapterPort, AssetPort},
            router::{dispatch_with_events, RouterContextV1},
            u256::I256,
        };
        let code = build_preview_router();
        let entry = entry_for(&code, sig);
        let u = U256::from_u64;
        let payload = b"EUR/USD".to_vec();
        for (allocator, sentinel, allowance, balance, initial, error) in if force {
            vec![
                (false, false, u(70), 100, 80, None),
                (
                    false,
                    false,
                    u(39),
                    100,
                    80,
                    Some(VaultError::InsufficientAllowance),
                ),
                (
                    false,
                    false,
                    U256::MAX,
                    100,
                    0,
                    Some(VaultError::ZeroAllocation),
                ),
                (
                    false,
                    false,
                    U256::MAX,
                    100,
                    80,
                    Some(VaultError::InsufficientBalance),
                ),
            ]
        } else {
            vec![
                (true, false, u(70), 100, 80, None),
                (false, true, U256::MAX, 100, 50, None),
                (false, false, u(70), 100, 80, Some(VaultError::Unauthorized)),
                (
                    true,
                    false,
                    u(39),
                    100,
                    80,
                    Some(VaultError::InsufficientAllowance),
                ),
                (
                    false,
                    true,
                    u(70),
                    39,
                    80,
                    Some(VaultError::InsufficientBalance),
                ),
                (true, false, u(70), 100, 0, Some(VaultError::ZeroAllocation)),
            ]
        } {
            let amount = 40;
            let mut store = MemoryStorage::new();
            authority::initialize(&mut store, BOB, CAROL).unwrap();
            authority::set_is_allocator(&mut store, CAROL, ALICE, allocator).unwrap();
            authority::set_is_sentinel(&mut store, BOB, ALICE, sentinel).unwrap();
            adapter::add_adapter(&mut store, BOB).unwrap();
            store.put(
                &map_key(caps::MODULE, "allocation", &FX_ID),
                &u(initial).to_be_bytes(),
            );
            if force {
                rattle_morpho_v2::fees::set_total_assets(&mut store, u(100)).unwrap();
                caps::set_first_total_assets_if_unset(&mut store, u(100)).unwrap();
                adapter::set_force_deallocate_penalty(
                    &mut store,
                    BOB,
                    adapter::MAX_FORCE_DEALLOCATE_PENALTY,
                )
                .unwrap();
                native_shares::create_shares(
                    &mut store,
                    if error.is_none() { ALICE } else { CAROL },
                    u(200),
                )
                .unwrap();
            }
            let mut tokens = MemoryAssetPort::new(18);
            tokens.mint(BOB, u(balance)).unwrap();
            tokens.set_allowance(BOB, SPENDER, allowance);
            let mut adapters = MockAdapterPort::new();
            adapters
                .configure_adapter(BOB, vec![FX_ID], U256::ZERO, I256::from_i128(-50))
                .unwrap();
            let mut oracle = store.clone();
            let mut assets = tokens.clone();
            let mut ports = adapters.clone();
            let mut args = vec![
                AbiArg::Address(BOB),
                AbiArg::Bytes(payload.clone()),
                AbiArg::Uint(u(amount)),
            ];
            if force {
                args.push(AbiArg::Address(ALICE));
            }
            let data = encode_call(sig, &args).unwrap();
            if error.is_none() {
                let mut dirty = data.clone();
                dirty[4] = 1;
                let mut offset = data.clone();
                offset[67] = 32;
                let mut pad = data.clone();
                *pad.last_mut().unwrap() = 1;
                for bad in [&data[..3], &data[..131], &dirty, &offset, &pad] {
                    check_rejection(&code, entry, &store, bad, Some(VaultError::InvalidInput));
                }
            }
            let expected = dispatch_with_events(
                &mut oracle,
                &mut assets,
                &mut ports,
                &MockAdapterRegistry::new(),
                &AllowAllPredicate,
                &mut SoftwarePrecompile,
                &RouterContextV1::new(SPENDER, ALICE, U256::ONE, 0),
                &data,
            );
            let (mut view, mut host) = transfer_host(&store);
            view.put(FX_ALLOWANCE, &allowance.to_be_bytes());
            view.put(FX_BALANCE, &tokens.balance_of(BOB).unwrap().to_be_bytes());
            let before = view.kv.borrow().clone();
            let result = run_vm(&code, &mut host, entry, &data, VM_GAS_BUDGET);
            if let Some(reason) = error {
                assert_eq!(expected.unwrap_err(), reason);
                assert_eq!(result.unwrap_err().0, ErrorCode::UserAbort);
                let rejected = host.take_change_set(&[]);
                assert!(rejected.storage_changes.is_empty());
                assert!(rejected.logs.is_empty());
                assert!(rejected.returned.is_empty());
                assert_eq!(*view.kv.borrow(), before);
                assert_eq!(oracle, store);
                assert_eq!(assets, tokens);
                continue;
            }
            let expected = expected.unwrap();
            let (out, _) = result.unwrap();
            assert_eq!(out, expected.output);
            if force {
                assert_eq!(out, u(2).to_be_bytes());
            }
            let mut changes = host.take_change_set(&out);
            assert_eq!(changes.logs.len(), 1);
            assert_eq!(expected.events.len(), 1);
            for (log, ev) in changes.logs.iter().zip(expected.events) {
                let mut topics = ((ev.topics.len() + 1) as u32).to_le_bytes().to_vec();
                for t in std::iter::once(ev.topic0).chain(ev.topics) {
                    topics.extend(32u32.to_le_bytes());
                    topics.extend(t);
                }
                assert_eq!(log.topics, topics);
                assert_eq!(log.data, ev.data);
            }
            host.commit_storage_changes(&mut changes).unwrap();
            host.finish_change_set(&changes);
            let transfer = view.get(FX_TRANSFER).unwrap();
            let to = transfer[..20].try_into().unwrap();
            let sent = U256::from_be_bytes(transfer[20..52].try_into().unwrap());
            adapters
                .deallocate(to, &transfer[52..], sent, selector(sig), ALICE)
                .unwrap();
            tokens.transfer_from(SPENDER, to, SPENDER, sent).unwrap();
            assert_eq!(tokens, assets);
            assert_eq!(adapters, ports);
            assert_eq!(caps::allocation(&view, FX_ID), u(initial - 50));
            if force {
                assert_eq!(native_shares::balance_of(&view, ALICE), u(198));
                assert_eq!(rattle_morpho_v2::fees::total_assets(&view), u(99));
            }
            view.del(FX_ALLOWANCE);
            view.del(FX_TRANSFER);
            view.del(FX_BALANCE);
            assert_eq!(view.snapshot_morpho(), oracle_map(&oracle));
        }
    }

    #[test]
    fn router_forex_allocate_matches_native() {
        use rattle_morpho_v2::{
            adapter, authority, caps,
            crypto::SoftwarePrecompile,
            fees,
            gates::AllowAllPredicate,
            mock_adapter::{MockAdapterPort, MockAdapterRegistry},
            ports::{AdapterPort, AssetPort},
            router::{dispatch_with_events, RouterContextV1},
            u256::I256,
        };
        let code = build_preview_router();
        let entry = entry_for(&code, ALLOCATE);
        let u = U256::from_u64;
        let payload = b"EUR/USD".to_vec();
        for (authorized, absolute, relative, amount, error) in [
            (true, 50, U256::WAD, 40, None),
            (false, 50, U256::WAD, 40, Some(VaultError::Unauthorized)),
            (
                true,
                49,
                U256::WAD,
                40,
                Some(VaultError::AbsoluteCapExceeded),
            ),
            (
                true,
                50,
                u(400_000_000_000_000_000),
                40,
                Some(VaultError::RelativeCapExceeded),
            ),
            (
                true,
                50,
                U256::WAD,
                101,
                Some(VaultError::InsufficientBalance),
            ),
        ] {
            let mut store = MemoryStorage::new();
            authority::initialize(&mut store, BOB, CAROL).unwrap();
            authority::set_is_allocator(&mut store, CAROL, ALICE, authorized).unwrap();
            adapter::add_adapter(&mut store, BOB).unwrap();
            fees::set_total_assets(&mut store, u(100)).unwrap();
            caps::set_first_total_assets_if_unset(&mut store, u(100)).unwrap();
            caps::increase_absolute_cap(&mut store, FX_ID, u(absolute)).unwrap();
            caps::increase_relative_cap(&mut store, FX_ID, relative).unwrap();
            let mut tokens = MemoryAssetPort::new(18);
            tokens.mint(SPENDER, u(100)).unwrap();
            let mut adapters = MockAdapterPort::new();
            adapters
                .configure_adapter(BOB, vec![FX_ID], U256::ZERO, I256::from_i128(50))
                .unwrap();
            let mut oracle = store.clone();
            let mut assets = tokens.clone();
            let mut ports = adapters.clone();
            let data = encode_call(
                ALLOCATE,
                &[
                    AbiArg::Address(BOB),
                    AbiArg::Bytes(payload.clone()),
                    AbiArg::Uint(u(amount)),
                ],
            )
            .unwrap();
            let expected = dispatch_with_events(
                &mut oracle,
                &mut assets,
                &mut ports,
                &MockAdapterRegistry::new(),
                &AllowAllPredicate,
                &mut SoftwarePrecompile,
                &RouterContextV1::new(SPENDER, ALICE, U256::ONE, 0),
                &data,
            );
            let (mut view, mut host) = transfer_host(&store);
            view.put(
                FX_BALANCE,
                &tokens.balance_of(SPENDER).unwrap().to_be_bytes(),
            );
            let before = view.kv.borrow().clone();
            let result = run_vm(&code, &mut host, entry, &data, VM_GAS_BUDGET);
            if let Some(reason) = error {
                assert_eq!(expected.unwrap_err(), reason);
                assert_eq!(result.unwrap_err().0, ErrorCode::UserAbort);
                let rejected = host.take_change_set(&[]);
                assert!(rejected.storage_changes.is_empty());
                assert!(rejected.logs.is_empty());
                assert!(rejected.returned.is_empty());
                assert_eq!(*view.kv.borrow(), before);
                assert_eq!(oracle, store);
                assert_eq!(assets, tokens);
                continue;
            }
            let expected = expected.unwrap();
            let (out, _) = result.unwrap();
            assert_eq!(out, expected.output);
            let mut changes = host.take_change_set(&out);
            assert_eq!(changes.logs.len(), 2);
            assert_eq!(expected.events.len(), 2);
            for (log, ev) in changes.logs.iter().zip(expected.events) {
                let mut topics = ((ev.topics.len() + 1) as u32).to_le_bytes().to_vec();
                for t in std::iter::once(ev.topic0).chain(ev.topics) {
                    topics.extend(32u32.to_le_bytes());
                    topics.extend(t);
                }
                assert_eq!(log.topics, topics);
                assert_eq!(log.data, ev.data);
            }
            host.commit_storage_changes(&mut changes).unwrap();
            host.finish_change_set(&changes);
            let transfer = view.get(FX_TRANSFER).unwrap();
            let to = transfer[..20].try_into().unwrap();
            let sent = U256::from_be_bytes(transfer[20..52].try_into().unwrap());
            adapters
                .allocate(to, &transfer[52..], sent, selector(ALLOCATE), ALICE)
                .unwrap();
            tokens.transfer(SPENDER, to, sent).unwrap();
            assert_eq!(tokens, assets);
            assert_eq!(adapters, ports);
            assert_eq!(caps::allocation(&view, FX_ID), u(50));
            view.del(FX_TRANSFER);
            view.del(FX_BALANCE);
            assert_eq!(view.snapshot_morpho(), oracle_map(&oracle));
        }
    }

    #[test]
    fn router_accrue_command_matches_native() {
        use rattle_morpho_v2::{caps, fees, ports::AssetPort};
        let u = U256::from_u64;
        let now = 31_536_000;
        let balance = u(1_500_000);
        let code = router_at(now, balance);
        let mut tokens = MemoryAssetPort::new(18);
        tokens.mint(SPENDER, balance).unwrap();
        let mut store = MemoryStorage::new();
        fees::set_total_assets(&mut store, u(1_000_000)).unwrap();
        fees::set_max_rate(&mut store, fees::MAX_MAX_RATE).unwrap();
        fees::set_performance_fee_recipient(&mut store, ALICE).unwrap();
        fees::set_management_fee_recipient(&mut store, BOB).unwrap();
        fees::set_performance_fee(&mut store, fees::MAX_PERFORMANCE_FEE).unwrap();
        fees::set_management_fee(&mut store, fees::MAX_MANAGEMENT_FEE).unwrap();
        native_shares::create_shares(&mut store, CAROL, u(2_000_000)).unwrap();
        let data = selector(ACCRUE);
        config_with_assets(&code, &mut store, ACCRUE, &data, now, tokens.clone());
        assert_eq!(fees::total_assets(&store), balance);
        assert_eq!(caps::first_total_assets(&store), balance);
        assert_eq!(fees::last_update(&store), now);
        for recipient in [ALICE, BOB] {
            assert!(native_shares::balance_of(&store, recipient) > U256::ZERO);
        }
        let supply = native_shares::total_supply(&store);
        config_with_assets(&code, &mut store, ACCRUE, &data, now, tokens);
        assert_eq!(native_shares::total_supply(&store), supply);
    }

    #[test]
    fn router_accrue_rejects_hostile_calls_without_effects() {
        use rattle_morpho_v2::fees;
        let code = build_preview_router();
        let entry = entry_for(&code, ACCRUE);
        let mut store = MemoryStorage::new();
        fees::set_last_update(&mut store, 1).unwrap();
        let data = selector(ACCRUE);
        check_rejection(
            &code,
            entry,
            &store,
            &data,
            Some(VaultError::ArithmeticOverflow),
        );
        for bad in [vec![], data[..3].to_vec(), [data.as_slice(), &[1]].concat()] {
            check_rejection(&code, entry, &store, &bad, None);
        }
    }

    #[test]
    fn router_config_timelock_and_swap_remove() {
        use rattle_morpho_v2::{authority, timelock};
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        for (sig, target, value) in [
            (SET_ALLOC, ALICE, true),
            (ADD_ADAPTER, BOB, false),
            (ADD_ADAPTER, CAROL, false),
            (REMOVE_ADAPTER, BOB, false),
            (REMOVE_ADAPTER, CAROL, false),
            (SET_ALLOC, ALICE, false),
        ] {
            let mut args = vec![AbiArg::Address(target)];
            if sig == SET_ALLOC {
                args.push(AbiArg::Bool(value));
            }
            let data = encode_call(sig, &args).unwrap();
            let entry = entry_for(&code, sig);
            check_rejection(&code, entry, &store, &[], None);
            let mut bad = data.clone();
            bad[4] = 1;
            check_rejection(&code, entry, &store, &bad, Some(VaultError::InvalidInput));
            let submit = encode_call(SUBMIT, &[AbiArg::Bytes(data.clone())]).unwrap();
            let mut early = store.clone();
            timelock::set_timelock(&mut early, selector(sig), U256::ONE).unwrap();
            config_success(&code, &mut early, SUBMIT, &submit);
            check_rejection(
                &code,
                entry,
                &early,
                &data,
                Some(VaultError::TimelockNotExpired),
            );
            config_success(&code, &mut store, SUBMIT, &submit);
            authority::set_curator(&mut store, BOB, CAROL).unwrap();
            config_success(&code, &mut store, sig, &data);
            check_rejection(
                &code,
                entry,
                &store,
                &data,
                Some(VaultError::DataNotTimelocked),
            );
            authority::set_curator(&mut store, BOB, ALICE).unwrap();
        }
    }

    #[test]
    fn router_cap_commands_match_native() {
        use rattle_morpho_v2::{authority, crypto::keccak256, timelock};
        let code = build_preview_router();
        let expired = router_at(7, U256::ZERO);
        let market = (0..47u8).collect::<Vec<_>>();
        let id = keccak256(&market);
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        let verify = |s: &MemoryStorage| {
            let valid = vm_interp::validate_bytecode(&code).unwrap();
            for sig in &CAP_VIEWS[1..] {
                let data = encode_call(sig, &[AbiArg::Bytes32(id)]).unwrap();
                let expected =
                    native_dispatch(&mut s.clone(), &mut MemoryAssetPort::new(18), &data).unwrap();
                let entry = resolve_export_selector(
                    valid.exports(),
                    u32::from_be_bytes(selector(sig)),
                    true,
                )
                .unwrap();
                let (_, mut host) = transfer_host(s);
                assert_eq!(
                    run_vm(&code, &mut host, entry.func_idx, &data, VM_GAS_BUDGET)
                        .unwrap()
                        .0,
                    expected.output
                );
            }
        };
        for (pair, max) in CAP_COMMANDS
            .chunks_exact(2)
            .zip([u256_limbs(0, 0, u64::MAX, u64::MAX), U256::WAD])
        {
            let inc = pair[0].0;
            let dec = pair[1].0;
            let call = |sig: &str, value| {
                encode_call(sig, &[AbiArg::Bytes(market.clone()), AbiArg::Uint(value)]).unwrap()
            };
            let excess = call(inc, max.checked_add(U256::ONE).unwrap());
            let mut invalid = store.clone();
            config_success(
                &code,
                &mut invalid,
                SUBMIT,
                &encode_call(SUBMIT, &[AbiArg::Bytes(excess.clone())]).unwrap(),
            );
            check_rejection(
                &code,
                entry_for(&code, inc),
                &invalid,
                &excess,
                Some(if inc == CAP_COMMANDS[0].0 {
                    VaultError::CastOverflow
                } else {
                    VaultError::RelativeCapAboveOne
                }),
            );
            let data = call(inc, max);
            let submit = encode_call(SUBMIT, &[AbiArg::Bytes(data.clone())]).unwrap();
            timelock::set_timelock(&mut store, selector(inc), U256::from_u64(7)).unwrap();
            config_success(&code, &mut store, SUBMIT, &submit);
            for sig in [inc, dec] {
                let entry = entry_for(&code, sig);
                let full = call(sig, max);
                for end in [0, 4, 35, 68, 99, full.len() - 1] {
                    check_rejection(&code, entry, &store, &full[..end], None);
                }
            }
            let entry = entry_for(&code, inc);
            check_rejection(
                &code,
                entry,
                &store,
                &data,
                Some(VaultError::TimelockNotExpired),
            );
            authority::set_curator(&mut store, BOB, CAROL).unwrap();
            config_at(&expired, &mut store, inc, &data, 7);
            assert!(!timelock::is_pending(&store, &data));
            verify(&store);
            let lower = call(dec, U256::ONE);
            check_rejection(
                &code,
                entry_for(&code, dec),
                &store,
                &lower,
                Some(VaultError::Unauthorized),
            );
            authority::set_is_sentinel(&mut store, BOB, ALICE, true).unwrap();
            config_success(&code, &mut store, dec, &lower);
            verify(&store);
            authority::set_is_sentinel(&mut store, BOB, ALICE, false).unwrap();
            authority::set_curator(&mut store, BOB, ALICE).unwrap();
            config_success(&code, &mut store, dec, &call(dec, U256::ZERO));
            verify(&store);
        }
    }

    #[test]
    fn router_fee_edits_match_native() {
        use rattle_morpho_v2::{authority, fees, timelock};
        let code = build_preview_router();
        let expired = router_at(7, U256::ZERO);
        for (pair, max) in FEE_EDITS
            .chunks_exact(2)
            .zip([fees::MAX_PERFORMANCE_FEE, fees::MAX_MANAGEMENT_FEE])
        {
            let rate = pair[0].0;
            let recipient = pair[1].0;
            let mut store = MemoryStorage::new();
            authority::initialize(&mut store, BOB, ALICE).unwrap();
            for (sig, arg, error) in [
                (
                    rate,
                    AbiArg::Uint(U256::ONE),
                    Some(VaultError::FeeInvariantBroken),
                ),
                (recipient, AbiArg::Address(CAROL), None),
                (
                    rate,
                    AbiArg::Uint(max.checked_add(U256::ONE).unwrap()),
                    Some(VaultError::FeeTooHigh),
                ),
                (rate, AbiArg::Uint(max), None),
                (
                    recipient,
                    AbiArg::Address(ZERO_ADDR),
                    Some(VaultError::FeeInvariantBroken),
                ),
                (rate, AbiArg::Uint(U256::ZERO), None),
                (recipient, AbiArg::Address(ZERO_ADDR), None),
            ] {
                let data = encode_call(sig, &[arg]).unwrap();
                let submit = encode_call(SUBMIT, &[AbiArg::Bytes(data.clone())]).unwrap();
                let entry = entry_for(&code, sig);
                let mut queued = store.clone();
                authority::set_curator(&mut queued, BOB, CAROL).unwrap();
                check_rejection(
                    &code,
                    entry_for(&code, SUBMIT),
                    &queued,
                    &submit,
                    Some(VaultError::Unauthorized),
                );
                authority::set_curator(&mut queued, BOB, ALICE).unwrap();
                let delay = if error.is_none() { 7 } else { 0 };
                timelock::set_timelock(&mut queued, selector(sig), U256::from_u64(delay)).unwrap();
                config_success(&code, &mut queued, SUBMIT, &submit);
                if let Some(reason) = error {
                    check_rejection(&code, entry, &queued, &data, Some(reason));
                    continue;
                }
                check_rejection(
                    &code,
                    entry,
                    &queued,
                    &data,
                    Some(VaultError::TimelockNotExpired),
                );
                authority::set_curator(&mut queued, BOB, CAROL).unwrap();
                config_at(&expired, &mut queued, sig, &data, 7);
                assert!(!timelock::is_pending(&queued, &data));
                super::vault_entry::check_asset_views(
                    &expired,
                    queued.clone(),
                    MemoryAssetPort::new(18),
                    &ACCOUNTING_VIEWS,
                );
                store = queued;
            }
        }
    }

    #[test]
    fn router_timelock_edits_match_native() {
        use rattle_morpho_v2::{authority, timelock};
        let code = build_preview_router();
        let expired = router_at(7, U256::ZERO);
        let target = [0xab, 0xcd, 0, 1];
        for (sig, _) in TIME_EDITS {
            let entry = entry_for(&code, sig);
            let mut store = MemoryStorage::new();
            authority::initialize(&mut store, BOB, ALICE).unwrap();
            let delay = U256::from_u64(7);
            let duration = if sig == DEC_TIME {
                U256::ONE
            } else {
                u256_limbs(3, 2, 1, 4)
            };
            timelock::set_timelock(
                &mut store,
                if sig == DEC_TIME {
                    target
                } else {
                    selector(sig)
                },
                delay,
            )
            .unwrap();
            let mut data = selector(sig).to_vec();
            data.extend(target);
            data.resize(36, 0);
            if sig != ABDICATE {
                data.extend(duration.to_be_bytes());
            }
            let submit = encode_call(SUBMIT, &[AbiArg::Bytes(data.clone())]).unwrap();
            let mut denied = store.clone();
            authority::set_curator(&mut denied, BOB, CAROL).unwrap();
            check_rejection(
                &code,
                entry_for(&code, SUBMIT),
                &denied,
                &submit,
                Some(VaultError::Unauthorized),
            );
            config_success(&code, &mut store, SUBMIT, &submit);
            assert_eq!(timelock::executable_at(&store, &data), delay);
            check_rejection(
                &code,
                entry,
                &store,
                &data,
                Some(VaultError::TimelockNotExpired),
            );
            authority::set_curator(&mut store, BOB, CAROL).unwrap();
            let mut dirty = data.clone();
            dirty[8] = 1;
            for bad in [&data[..4], &data[..data.len() - 1], &dirty[..]] {
                check_rejection(&code, entry, &store, bad, Some(VaultError::InvalidInput));
            }
            config_at(&expired, &mut store, sig, &data, 7);
            if sig == ABDICATE {
                assert!(timelock::is_abdicated(&store, target));
            } else {
                assert_eq!(timelock::timelock(&store, target), duration);
            }
            check_rejection(
                &code,
                entry,
                &store,
                &data,
                Some(VaultError::DataNotTimelocked),
            );
        }
    }

    #[test]
    fn router_max_rate_accrues_before_updating() {
        use rattle_morpho_v2::{authority, fees};
        let code = build_preview_router();
        let entry = entry_for(&code, SET_MAX_RATE);
        let call = |rate| encode_call(SET_MAX_RATE, &[AbiArg::Uint(rate)]).unwrap();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, CAROL).unwrap();
        let max = fees::MAX_MAX_RATE;
        check_rejection(&code, entry, &store, &call(max), Some(VaultError::Unauthorized));
        authority::set_is_allocator(&mut store, CAROL, ALICE, true).unwrap();
        check_rejection(
            &code,
            entry,
            &store,
            &call(max.checked_add(U256::ONE).unwrap()),
            Some(VaultError::MaxRateTooHigh),
        );
        config_success(&code, &mut store, SET_MAX_RATE, &call(max));
        assert_eq!(fees::max_rate(&store), max);

        // One second on WAD assets earns exactly the old rate, not the new zero rate.
        fees::set_total_assets(&mut store, U256::WAD).unwrap();
        let balance = U256::WAD.checked_add(max).unwrap().checked_add(U256::ONE).unwrap();
        let mut tokens = MemoryAssetPort::new(18);
        tokens.mint(SPENDER, balance).unwrap();
        config_with_assets(
            &router_at(1, balance),
            &mut store,
            SET_MAX_RATE,
            &call(U256::ZERO),
            1,
            tokens,
        );
        assert_eq!(fees::total_assets(&store), U256::WAD.checked_add(max).unwrap());
        assert_eq!(fees::last_update(&store), 1);
        assert_eq!(fees::max_rate(&store), U256::ZERO);
    }

    #[test]
    fn router_force_penalty_matches_native() {
        use rattle_morpho_v2::{adapter, authority, timelock};
        let code = build_preview_router();
        let expired = router_at(7, U256::ZERO);
        let entry = entry_for(&code, SET_PENALTY);
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        adapter::add_adapter(&mut store, BOB).unwrap();
        let max = adapter::MAX_FORCE_DEALLOCATE_PENALTY;
        // Native dispatch allows configuring a penalty before listing an adapter.
        for (target, amount) in [(BOB, max), (CAROL, U256::ONE), (BOB, U256::ZERO)] {
            let encode = |value| {
                encode_call(SET_PENALTY, &[AbiArg::Address(target), AbiArg::Uint(value)]).unwrap()
            };
            let submit = |data| encode_call(SUBMIT, &[AbiArg::Bytes(data)]).unwrap();
            let data = encode(amount);
            assert_eq!(data.len(), 68);
            let mut dirty = data.clone();
            dirty[4] = 1;
            for bad in [&data[..4], &data[..36], &data[..67], &dirty[..]] {
                check_rejection(&code, entry, &store, bad, Some(VaultError::InvalidInput));
            }
            let set_delay = |s: &mut MemoryStorage, delay| {
                timelock::set_timelock(s, selector(SET_PENALTY), U256::from_u64(delay)).unwrap()
            };
            let mut rejected = store.clone();
            set_delay(&mut rejected, 0);
            let over = encode(max.checked_add(U256::ONE).unwrap());
            config_success(&code, &mut rejected, SUBMIT, &submit(over.clone()));
            check_rejection(&code, entry, &rejected, &over, Some(VaultError::PenaltyTooHigh));
            set_delay(&mut store, 7);
            config_success(&code, &mut store, SUBMIT, &submit(data.clone()));
            check_rejection(&code, entry, &store, &data, Some(VaultError::TimelockNotExpired));
            config_at(&expired, &mut store, SET_PENALTY, &data, 7);
            assert_eq!(adapter::force_deallocate_penalty(&store, target), amount);
            check_rejection(&code, entry, &store, &data, Some(VaultError::DataNotTimelocked));
        }
    }

    #[test]
    fn router_registry_setter_matches_native() {
        use rattle_morpho_v2::{adapter, authority};
        let code = build_preview_router();
        let entry = entry_for(&code, SET_REGISTRY);
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        for target in [CAROL, ZERO_ADDR] {
            let data = encode_call(SET_REGISTRY, &[AbiArg::Address(target)]).unwrap();
            assert_eq!(data.len(), 36);
            let submit = encode_call(SUBMIT, &[AbiArg::Bytes(data.clone())]).unwrap();
            config_success(&code, &mut store, SUBMIT, &submit);
            let mut dirty = data.clone();
            dirty[4] = 1;
            for bad in [&data[..4], &data[..35], &dirty[..]] {
                check_rejection(&code, entry, &store, bad, Some(VaultError::InvalidInput));
            }
            if target != ZERO_ADDR {
                let mut denied = store.clone();
                adapter::add_adapter(&mut denied, BOB).unwrap();
                check_rejection(
                    &code,
                    entry,
                    &denied,
                    &data,
                    Some(VaultError::NotInAdapterRegistry),
                );
            } else {
                adapter::add_adapter(&mut store, BOB).unwrap();
            }
            config_success(&code, &mut store, SET_REGISTRY, &data);
            assert_eq!(adapter::adapter_registry(&store), target);
            check_rejection(
                &code,
                entry,
                &store,
                &data,
                Some(VaultError::DataNotTimelocked),
            );
        }
    }

    #[test]
    fn router_gate_setters_match_native_timelocks_and_events() {
        use rattle_morpho_v2::{authority, timelock};
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, ALICE).unwrap();
        for (sig, _, _) in GATE_SETTERS {
            let entry = entry_for(&code, sig);
            for target in [CAROL, ZERO_ADDR] {
                let data = encode_call(sig, &[AbiArg::Address(target)]).unwrap();
                let submit = encode_call(SUBMIT, &[AbiArg::Bytes(data.clone())]).unwrap();
                let mut early = store.clone();
                timelock::set_timelock(&mut early, selector(sig), U256::ONE).unwrap();
                config_success(&code, &mut early, SUBMIT, &submit);
                check_rejection(
                    &code,
                    entry,
                    &early,
                    &data,
                    Some(VaultError::TimelockNotExpired),
                );
                config_success(&code, &mut store, SUBMIT, &submit);
                authority::set_curator(&mut store, BOB, CAROL).unwrap();
                let mut dirty = data.clone();
                dirty[4] = 1;
                for bad in [&data[..4], &data[..35], &dirty[..]] {
                    check_rejection(&code, entry, &store, bad, Some(VaultError::InvalidInput));
                }
                config_success(&code, &mut store, sig, &data);
                check_rejection(
                    &code,
                    entry,
                    &store,
                    &data,
                    Some(VaultError::DataNotTimelocked),
                );
                authority::set_curator(&mut store, BOB, ALICE).unwrap();
            }
        }
    }

    #[test]
    fn router_config_liquidity() {
        use rattle_morpho_v2::authority;
        let code = build_preview_router();
        let entry = entry_for(&code, SET_LIQ);
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, BOB, CAROL).unwrap();
        let call =
            |bytes| encode_call(SET_LIQ, &[AbiArg::Address(BOB), AbiArg::Bytes(bytes)]).unwrap();
        let data = call(vec![7; 33]);
        check_rejection(&code, entry, &store, &data, Some(VaultError::Unauthorized));
        authority::set_is_allocator(&mut store, CAROL, ALICE, true).unwrap();
        config_success(&code, &mut store, SET_LIQ, &data);
        check_rejection(&code, entry, &store, &[], None);
        for pos in [4, 67, 99, 163] {
            let mut bad = data.clone();
            bad[pos] = 255;
            check_rejection(&code, entry, &store, &bad, None);
        }
        config_success(&code, &mut store, SET_LIQ, &call(vec![]));
    }

    #[test]
    fn router_submit_revoke_match_native_events_and_deadlines() {
        use rattle_morpho_v2::{authority, timelock};
        let code = build_preview_router();
        let target = [1, 2, 3, 4];
        let delay = u256_limbs(42, 1, 2, 3);
        for sentinel in [false, true] {
            let mut store = MemoryStorage::new();
            authority::initialize(&mut store, BOB, ALICE).unwrap();
            timelock::set_timelock(&mut store, target, delay).unwrap();
            let mut action = Vec::new();
            if sentinel {
                action.extend(timelock::DECREASE_TIMELOCK_SELECTOR);
            }
            action.extend(target);
            action.extend([7; 33]);
            let args = [AbiArg::Bytes(action.clone())];
            let query = encode_call(EXEC_AT_CALL, &args).unwrap();
            let valid = vm_interp::validate_bytecode(&code).unwrap();
            let view_entry = resolve_export_selector(
                valid.exports(),
                u32::from_be_bytes(selector(EXEC_AT_CALL)),
                true,
            )
            .unwrap()
            .func_idx;
            for (sig, deadline) in [(SUBMIT, delay), (REVOKE, U256::ZERO)] {
                let data = encode_call(sig, &args).unwrap();
                let entry = entry_for(&code, sig);
                let mut denied = store.clone();
                authority::set_curator(&mut denied, BOB, CAROL).unwrap();
                check_rejection(&code, entry, &denied, &data, Some(VaultError::Unauthorized));
                authority::set_is_sentinel(&mut denied, BOB, ALICE, true).unwrap();
                if sig == SUBMIT {
                    check_rejection(&code, entry, &denied, &data, Some(VaultError::Unauthorized));
                } else if sentinel {
                    store = denied;
                }
                let (view, mut host) = transfer_host(&store);
                let expected =
                    native_dispatch(&mut store, &mut MemoryAssetPort::new(18), &data).unwrap();
                let (out, _) = run_vm(&code, &mut host, entry, &data, VM_GAS_BUDGET).unwrap();
                assert_eq!(out, expected.output);
                let mut changes = host.take_change_set(&out);
                assert_eq!(changes.storage_changes.len(), 1);
                assert_eq!(expected.events.len(), 1);
                let ev = &expected.events[0];
                let mut topics = ((ev.topics.len() + 1) as u32).to_le_bytes().to_vec();
                for topic in std::iter::once(&ev.topic0).chain(&ev.topics) {
                    topics.extend(32u32.to_le_bytes());
                    topics.extend(topic);
                }
                assert_eq!(changes.logs.len(), 1);
                assert_eq!(changes.logs[0].topics, topics);
                assert_eq!(changes.logs[0].data, ev.data);
                host.commit_storage_changes(&mut changes).unwrap();
                host.finish_change_set(&changes);
                assert_eq!(view.snapshot_morpho(), oracle_map(&store));
                assert_eq!(
                    view.kv.borrow().logs,
                    vec![encode_log_frame(&topics, &ev.data)]
                );
                let expected =
                    native_dispatch(&mut store, &mut MemoryAssetPort::new(18), &query).unwrap();
                assert_eq!(expected.output, deadline.to_be_bytes());
                assert_eq!(
                    run_vm(&code, &mut host, view_entry, &query, VM_GAS_BUDGET)
                        .unwrap()
                        .0,
                    expected.output
                );
                check_rejection(
                    &code,
                    entry,
                    &store,
                    &data,
                    Some(if sig == SUBMIT {
                        VaultError::DataAlreadyPending
                    } else {
                        VaultError::DataNotTimelocked
                    }),
                );
            }
        }
    }
    #[test]
    fn router_metadata_setters_match_native_storage_and_events() {
        use rattle_morpho_v2::authority;
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, ALICE, BOB).unwrap();
        for (sig, event) in META_SETTERS {
            let entry = entry_for(&code, sig);
            for value in [
                "x",
                "é€🦀\0",
                "a deliberately long value spanning two ABI words",
                &"M".repeat(MAX_ACTION_BYTES),
            ] {
                let canonical =
                    encode_call(sig, &[AbiArg::Bytes(value.as_bytes().to_vec())]).unwrap();
                let mut data = canonical.clone();
                if value.starts_with('a') {
                    data[35] = 64;
                    data.splice(36..36, [0xab; 32]);
                    data.extend([0xcd; 32]);
                }
                let (view, mut host) = transfer_host(&store);
                let expected =
                    native_dispatch(&mut store, &mut MemoryAssetPort::new(18), &data).unwrap();
                let (out, _) = run_vm(&code, &mut host, entry, &data, VM_GAS_BUDGET).unwrap();
                assert!(out.is_empty());
                assert_eq!(out, expected.output);
                let mut changes = host.take_change_set(&out);
                assert_eq!(changes.storage_changes.len(), 1);
                assert_eq!(expected.events.len(), 1);
                let ev = &expected.events[0];
                assert_eq!(
                    ev.topic0,
                    rattle_morpho_v2::crypto::keccak256(event.as_bytes())
                );
                assert!(ev.topics.is_empty());
                assert_eq!(ev.data, canonical[4..]);
                let mut topics = 1u32.to_le_bytes().to_vec();
                topics.extend(32u32.to_le_bytes());
                topics.extend(ev.topic0);
                assert_eq!(changes.logs.len(), 1);
                assert_eq!(changes.logs[0].topics, topics);
                assert_eq!(changes.logs[0].data, ev.data);
                host.commit_storage_changes(&mut changes).unwrap();
                host.finish_change_set(&changes);
                assert_eq!(view.snapshot_morpho(), oracle_map(&store));
                assert_eq!(
                    view.kv.borrow().logs,
                    vec![encode_log_frame(&topics, &ev.data)]
                );
            }
        }
    }
    #[test]
    fn router_metadata_rejects_nonowners_bad_abi_and_invalid_utf8() {
        use rattle_morpho_v2::authority;
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, ALICE, BOB).unwrap();
        let mut denied = MemoryStorage::new();
        authority::initialize(&mut denied, BOB, ALICE).unwrap();
        for (sig, _) in META_SETTERS {
            let entry = entry_for(&code, sig);
            let encode = |bytes| encode_call(sig, &[AbiArg::Bytes(bytes)]).unwrap();
            let data = encode(vec![b'x']);
            check_rejection(&code, entry, &denied, &data, Some(VaultError::Unauthorized));
            let reject = |data: &[u8]| {
                check_rejection(&code, entry, &store, data, Some(VaultError::InvalidInput))
            };
            for end in [3, 4, 36, 68, 99] {
                reject(&data[..end]);
            }
            for (index, v) in [
                (4, 1),
                (35, 0),
                (35, 33),
                (35, 96),
                (36, 1),
                (67, 33),
                (99, 1),
            ] {
                let mut bad = data.clone();
                bad[index] = v;
                reject(&bad);
            }
            for bytes in [
                vec![],
                vec![b'x'; MAX_ACTION_BYTES + 1],
                vec![0x80],
                vec![0xc0, 0xaf],
                vec![0xe0, 0x80, 0x80],
                vec![0xed, 0xa0, 0x80],
                vec![0xf0, 0x80, 0x80, 0x80],
                vec![0xf4, 0x90, 0x80, 0x80],
                vec![0xc2, b'x'],
                vec![b'x', 0xe2, 0x82],
            ] {
                reject(&encode(bytes));
            }
        }
    }

    #[test]
    fn router_authority_setters_match_native_state_and_events() {
        use rattle_morpho_v2::authority;
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, ALICE, BOB).unwrap();
        for (i, target, flag) in [
            (1, CAROL, false),
            (1, ZERO_ADDR, false),
            (2, BOB, true),
            (2, BOB, false),
            (2, ZERO_ADDR, true),
            (0, BOB, false),
        ] {
            let (sig, event) = SETTERS[i];
            let mut args = vec![AbiArg::Address(target)];
            if sig == SET_SENTINEL {
                args.push(AbiArg::Bool(flag));
            }
            let data = encode_call(sig, &args).unwrap();
            let (view, mut host) = transfer_host(&store);
            let expected =
                native_dispatch(&mut store, &mut MemoryAssetPort::new(18), &data).unwrap();
            let (out, _) = run_vm(
                &code,
                &mut host,
                entry_for(&code, sig),
                &data,
                VM_GAS_BUDGET,
            )
            .unwrap();
            assert!(out.is_empty());
            assert_eq!(out, expected.output);
            let mut changes = host.take_change_set(&out);
            assert_eq!(changes.storage_changes.len(), 1);
            assert_eq!(expected.events.len(), 1);
            let ev = &expected.events[0];
            assert_eq!(
                ev.topic0,
                rattle_morpho_v2::crypto::keccak256(event.as_bytes())
            );
            assert_eq!(ev.topics.len(), 1);
            assert_eq!(ev.topics[0], data[4..36]);
            assert_eq!(ev.data, data[36..]);
            let mut topics = 2u32.to_le_bytes().to_vec();
            for topic in [&ev.topic0, &ev.topics[0]] {
                topics.extend(32u32.to_le_bytes());
                topics.extend(topic);
            }
            assert_eq!(changes.logs.len(), 1);
            assert_eq!(changes.logs[0].topics, topics);
            assert_eq!(changes.logs[0].data, ev.data);
            host.commit_storage_changes(&mut changes).unwrap();
            host.finish_change_set(&changes);
            assert_eq!(view.snapshot_morpho(), oracle_map(&store));
            assert_eq!(
                view.kv.borrow().logs,
                vec![encode_log_frame(&topics, &ev.data)]
            );
        }
        assert_eq!(authority::owner(&store), BOB);
    }
    #[test]
    fn router_authority_setters_reject_nonowners_and_malformed_calls() {
        use rattle_morpho_v2::authority;
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        authority::initialize(&mut store, ALICE, BOB).unwrap();
        let mut denied = MemoryStorage::new();
        authority::initialize(&mut denied, BOB, ALICE).unwrap();
        for (sig, _) in SETTERS {
            let entry = entry_for(&code, sig);
            let mut args = vec![AbiArg::Address(CAROL)];
            if sig == SET_SENTINEL {
                args.push(AbiArg::Bool(true));
            }
            let data = encode_call(sig, &args).unwrap();
            check_rejection(&code, entry, &denied, &data, Some(VaultError::Unauthorized));
            let reject = |bytes: &[u8]| {
                check_rejection(&code, entry, &store, bytes, Some(VaultError::InvalidInput))
            };
            reject(&data[..4]);
            reject(&data[..data.len() - 1]);
            reject(&[data.as_slice(), &[0]].concat());
            let mut bad = data.clone();
            bad[4] = 1;
            reject(&bad);
            if sig == SET_SENTINEL {
                reject(&data[..36]);
                let mut bad = data.clone();
                bad[67] = 2;
                reject(&bad);
                bad[67] = 1;
                bad[36] = 1;
                reject(&bad);
            }
        }
    }

    #[test]
    fn router_allowance_calls_reject_malformed_calldata_without_effects() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        native_shares::create_shares(&mut store, BOB, U256::ONE).unwrap();
        native_shares::approve(&mut store, BOB, ALICE, U256::ONE).unwrap();
        for (signature, data) in [
            (APPROVE_CALL, share_call(APPROVE_CALL, &[BOB], U256::ONE)),
            (
                TRANSFER_FROM_CALL,
                share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], U256::ONE),
            ),
        ] {
            let entry = entry_for(&code, signature);
            let mut extra = data.clone();
            extra.push(0);
            let mut wrong = data.clone();
            wrong[..4].copy_from_slice(&selector("unsupported()"));
            for bad in [&data[..3], &data[..data.len() - 1], &extra, &wrong] {
                check_rejection(&code, entry, &store, bad, None);
            }
            for offset in (4..data.len() - 32).step_by(32) {
                let mut bad = data.clone();
                bad[offset + 11] = 1;
                check_rejection(&code, entry, &store, &bad, Some(VaultError::InvalidInput));
            }
        }
    }

    #[test]
    fn router_transfer_from_denials_leave_allowance_balances_and_logs_untouched() {
        let code = build_preview_router();
        let entry = entry_for(&code, TRANSFER_FROM_CALL);
        let reject = |store: &MemoryStorage, from, to, amount, reason| {
            check_rejection(
                &code,
                entry,
                store,
                &share_call(TRANSFER_FROM_CALL, &[from, to], amount),
                Some(reason),
            );
        };
        let mut store = MemoryStorage::new();
        native_shares::create_shares(&mut store, BOB, U256::ONE).unwrap();
        for (from, to) in [(ZERO_ADDR, CAROL), (BOB, ZERO_ADDR)] {
            reject(&store, from, to, U256::ONE, VaultError::ZeroAddress);
        }
        reject(
            &store,
            BOB,
            CAROL,
            U256::ONE,
            VaultError::InsufficientAllowance,
        );
        let two = U256::from_u64(2);
        native_shares::approve(&mut store, BOB, ALICE, two).unwrap();
        reject(&store, BOB, CAROL, two, VaultError::InsufficientBalance);
        gates::set_send_shares_gate(&mut store, ALICE).unwrap();
        reject(&store, BOB, CAROL, U256::ONE, VaultError::CannotSendShares);
        gates::set_send_shares_gate(&mut store, BOB).unwrap();
        gates::set_receive_shares_gate(&mut store, ALICE).unwrap();
        reject(
            &store,
            BOB,
            CAROL,
            U256::ONE,
            VaultError::CannotReceiveShares,
        );
        gates::set_receive_shares_gate(&mut store, CAROL).unwrap();
        store.put(
            &map_key(native_shares::MODULE, "balance_of", &CAROL),
            &U256::MAX.to_be_bytes(),
        );
        reject(
            &store,
            BOB,
            CAROL,
            U256::ONE,
            VaultError::ArithmeticOverflow,
        );
    }

    fn check_late_failure(
        code: &[u8],
        entry: u32,
        store: &MemoryStorage,
        data: &[u8],
        writes: usize,
        logs: usize,
    ) {
        let (_, mut control) = transfer_host(store);
        let (_, cost) = run_vm(code, &mut control, entry, data, VM_GAS_BUDGET).unwrap();
        // Inspect a separate run: take_change_set drains the pending effects.
        let fail = |host: &mut NearHost<TestNearBackend>| {
            let (trap, _) = run_vm(code, host, entry, data, cost - 1).unwrap_err();
            assert_eq!(trap, ErrorCode::OutOfGas);
            trap
        };
        let (_, mut probe) = transfer_host(store);
        fail(&mut probe);
        let staged = probe.take_change_set(&[]);
        assert_eq!(staged.storage_changes.len(), writes);
        assert_eq!(staged.logs.len(), logs);

        let (view, mut host) = transfer_host(store);
        let trap = fail(&mut host);
        host.finish_vm_failure(trap);
        let pending = host.take_change_set(&[]);
        assert!(pending.storage_changes.is_empty());
        assert!(pending.logs.is_empty());
        assert!(pending.returned.is_empty());
        assert_eq!(view.snapshot_morpho(), oracle_map(store));
        let state = view.kv.borrow();
        assert_eq!(state.storage_write_calls, 0);
        assert!(state.logs.is_empty());
        assert!(state.returned.is_none());
    }

    #[test]
    fn router_allowance_calls_discard_staged_writes_and_events_on_late_failure() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        native_shares::create_shares(&mut store, BOB, U256::ONE).unwrap();
        native_shares::approve(&mut store, BOB, ALICE, U256::ONE).unwrap();
        check_late_failure(
            &code,
            entry_for(&code, APPROVE_CALL),
            &store,
            &share_call(APPROVE_CALL, &[BOB], U256::MAX),
            1,
            1,
        );
        check_late_failure(
            &code,
            entry_for(&code, TRANSFER_FROM_CALL),
            &store,
            &share_call(TRANSFER_FROM_CALL, &[BOB, CAROL], U256::ONE),
            3,
            2,
        );
    }

    #[test]
    fn router_transfer_matches_native_balances_and_events() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        let wide = u256_limbs(1, 2, 3, 4);
        native_shares::create_shares(&mut store, ALICE, wide).unwrap();
        native_shares::create_shares(&mut store, BOB, U256::from_u64(7)).unwrap();
        for (to, amount) in [(ALICE, U256::ONE), (CAROL, U256::ZERO), (BOB, wide)] {
            if to == BOB {
                gates::set_send_shares_gate(&mut store, ALICE).unwrap();
                gates::set_receive_shares_gate(&mut store, BOB).unwrap();
            }
            let data = share_call(TRANSFER_CALL, &[to], amount);
            check_call(
                &code,
                &mut store,
                TRANSFER_CALL,
                &data,
                if to == ALICE { 0 } else { 2 },
                &[TRANSFER_EVENT],
            );
        }
    }

    #[test]
    fn router_transfer_rejects_bad_calldata_permissions_and_balances() {
        let code = build_preview_router();
        let valid = vm_interp::validate_bytecode(&code).unwrap();
        let id = u32::from_be_bytes(selector(TRANSFER_CALL));
        let entry = resolve_export_selector(valid.exports(), id, false).unwrap();
        let mut store = MemoryStorage::new();
        native_shares::create_shares(&mut store, ALICE, U256::ONE).unwrap();
        let reject = |store: &MemoryStorage, data: &[u8], reason| {
            check_rejection(&code, entry.func_idx, store, data, reason)
        };
        let good = share_call(TRANSFER_CALL, &[BOB], U256::ONE);
        let mut wrong = good.clone();
        wrong[..4].copy_from_slice(&selector("unsupported(address,uint256)"));
        let mut extra = good.clone();
        extra.push(0);
        for data in [
            &good[..0],
            &good[..3],
            &good[..36],
            &good[..67],
            &extra,
            &wrong,
        ] {
            reject(&store, data, None);
        }
        for index in [4, 15] {
            let mut bad = good.clone();
            bad[index] = 1;
            reject(&store, &bad, Some(VaultError::InvalidInput));
        }
        reject(
            &store,
            &share_call(TRANSFER_CALL, &[ZERO_ADDR], U256::ONE),
            Some(VaultError::ZeroAddress),
        );
        for to in [BOB, ALICE] {
            reject(
                &store,
                &share_call(TRANSFER_CALL, &[to], U256::MAX),
                Some(VaultError::InsufficientBalance),
            );
        }
        gates::set_send_shares_gate(&mut store, BOB).unwrap();
        reject(&store, &good, Some(VaultError::CannotSendShares));
        gates::set_send_shares_gate(&mut store, ALICE).unwrap();
        gates::set_receive_shares_gate(&mut store, ALICE).unwrap();
        reject(&store, &good, Some(VaultError::CannotReceiveShares));
        gates::set_receive_shares_gate(&mut store, ZERO_ADDR).unwrap();
        let key = map_key(native_shares::MODULE, "balance_of", &BOB);
        store.put(&key, &U256::MAX.to_be_bytes());
        reject(&store, &good, Some(VaultError::ArithmeticOverflow));
    }

    #[test]
    fn router_transfer_late_out_of_gas_discards_writes_and_log() {
        let code = build_preview_router();
        let valid = vm_interp::validate_bytecode(&code).unwrap();
        let id = u32::from_be_bytes(selector(TRANSFER_CALL));
        let entry = resolve_export_selector(valid.exports(), id, false).unwrap();
        let data = share_call(TRANSFER_CALL, &[BOB], U256::ONE);
        let mut store = MemoryStorage::new();
        native_shares::create_shares(&mut store, ALICE, U256::ONE).unwrap();
        check_late_failure(&code, entry.func_idx, &store, &data, 2, 1);
    }
}

mod vault_entry {
    use super::*;
    use rattle_morpho_v2::{
        abi::{decode_uint256, encode_call, selector, AbiArg},
        caps,
        crypto::SoftwarePrecompile,
        fees, gates,
        mock_adapter::{MockAdapterPort, MockAdapterRegistry},
        ports::{AssetPort, MemoryAssetPort},
        router::{dispatch_with_events, RouterContextV1},
    };
    use rattle_near::near_host::encode_log_frame;

    // A nonzero fixture gate grants access to one account, named by its address.
    struct SharePermissions;

    impl gates::GatePredicatePort for SharePermissions {
        fn can_send_shares(&self, gate: Address, account: Address) -> VaultResult<bool> {
            Ok(gate == account)
        }
        fn can_receive_shares(&self, gate: Address, account: Address) -> VaultResult<bool> {
            Ok(gate == account)
        }
        fn can_send_assets(&self, gate: Address, account: Address) -> VaultResult<bool> {
            Ok(gate == account)
        }
        fn can_receive_assets(&self, gate: Address, account: Address) -> VaultResult<bool> {
            Ok(gate == account)
        }
    }

    pub(super) fn native_dispatch(
        store: &mut MemoryStorage,
        tokens: &mut MemoryAssetPort,
        data: &[u8],
    ) -> VaultResult<rattle_morpho_v2::router::RouterResultV1> {
        dispatch_at(store, tokens, data, 0)
    }
    pub(super) fn dispatch_at(
        store: &mut MemoryStorage,
        tokens: &mut MemoryAssetPort,
        data: &[u8],
        now: u64,
    ) -> VaultResult<rattle_morpho_v2::router::RouterResultV1> {
        dispatch_with_events(
            store,
            tokens,
            &mut MockAdapterPort::new(),
            &MockAdapterRegistry::new(),
            &SharePermissions,
            &mut SoftwarePrecompile,
            &RouterContextV1::new(SPENDER, ALICE, U256::ONE, now),
            data,
        )
    }

    #[test]
    fn router_accrual_matches_native_without_effects() {
        let mut store = MemoryStorage::new();
        let u = U256::from_u64;
        fees::set_total_assets(&mut store, u(1_000_000)).unwrap();
        fees::set_last_update(&mut store, 10).unwrap();
        fees::set_max_rate(&mut store, fees::MAX_MAX_RATE).unwrap();
        fees::set_performance_fee_recipient(&mut store, ALICE).unwrap();
        fees::set_management_fee_recipient(&mut store, BOB).unwrap();
        fees::set_performance_fee(&mut store, u(100_000_000_000_000_000)).unwrap();
        fees::set_management_fee(&mut store, fees::MAX_MANAGEMENT_FEE).unwrap();
        native_shares::create_shares(&mut store, ALICE, u(2_000_000)).unwrap();
        let year = 31_536_000;
        for (now, balance) in [
            (10, 900_000),
            (10 + year, 1_500_000),
            (10 + year, 4_000_000),
            (9, 1_000_000),
        ] {
            let mut tokens = MemoryAssetPort::new(18);
            tokens.mint(SPENDER, u(balance)).unwrap();
            let before = (store.clone(), tokens.clone());
            let code = router_at(now, u(balance));
            let valid = vm_interp::validate_bytecode(&code).unwrap();
            let sel = selector(ACCRUE_VIEW);
            let id = u32::from_be_bytes(sel);
            let entry = resolve_export_selector(valid.exports(), id, true).unwrap();
            assert_eq!(entry.flags, EXPORT_FLAG_VIEW_V1);
            assert_eq!(
                resolve_export_selector(valid.exports(), id, false),
                Err(HostCode::BadSelector)
            );
            let snapshot = KvState {
                entries: store
                    .iter()
                    .map(|(k, v)| (guest_storage_key(&[0; 32], k), v.clone()))
                    .collect(),
                ..Default::default()
            };
            for data in [
                sel.to_vec(),
                [sel.as_slice(), &[0xff; 32]].concat(),
                sel[..3].to_vec(),
                [sel.as_slice(), &[0]].concat(),
            ] {
                let expected = dispatch_with_events(
                    &mut store,
                    &mut tokens,
                    &mut MockAdapterPort::new(),
                    &MockAdapterRegistry::new(),
                    &SharePermissions,
                    &mut SoftwarePrecompile,
                    &RouterContextV1::new(SPENDER, ALICE, U256::ONE, now),
                    &data,
                );
                let kv = Rc::new(RefCell::new(snapshot.clone()));
                let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0; 32], true);
                let result = run_vm(&code, &mut host, entry.func_idx, &data, VM_GAS_BUDGET);
                if data.len() % 32 != 4 || now < 10 {
                    assert_eq!(
                        expected.unwrap_err(),
                        if data.len() % 32 != 4 {
                            VaultError::InvalidInput
                        } else {
                            VaultError::ArithmeticOverflow
                        }
                    );
                    assert_eq!(result.unwrap_err().0, ErrorCode::UserAbort);
                } else {
                    let expected = expected.unwrap();
                    assert!(expected.events.is_empty());
                    let (out, _) = result.unwrap();
                    assert_eq!(out.len(), 96);
                    assert_eq!(out, expected.output);
                    let oracle = fees::accrue_interest_view(
                        &store,
                        &mut tokens,
                        &mut MockAdapterPort::new(),
                        &SharePermissions,
                        SPENDER,
                        now,
                    )
                    .unwrap();
                    assert_eq!(decode_uint256(&out, 0).unwrap(), oracle.new_total_assets);
                    assert_eq!(
                        decode_uint256(&out, 32).unwrap(),
                        oracle.performance_fee_shares
                    );
                    assert_eq!(
                        decode_uint256(&out, 64).unwrap(),
                        oracle.management_fee_shares
                    );
                    if balance == 1_500_000 {
                        let interest = oracle.new_total_assets.checked_sub(u(1_000_000)).unwrap();
                        assert_eq!(interest, u(500_000));
                        assert_ne!(oracle.performance_fee_shares, U256::ZERO);
                        assert_ne!(oracle.performance_fee_shares, interest);
                        assert_ne!(oracle.management_fee_shares, U256::ZERO);
                        assert_ne!(oracle.management_fee_shares, oracle.performance_fee_shares);
                    }
                }
                let pending = host.take_change_set(&[]);
                assert!(pending.storage_changes.is_empty());
                assert!(pending.logs.is_empty());
                assert_eq!(*kv.borrow(), snapshot);
                assert_eq!((&store, &tokens), (&before.0, &before.1));
            }
        }
    }

    #[test]
    fn router_asset_and_total_assets_match_native_read_only_views() {
        use rattle_morpho_v2::erc4626;

        let code = build_preview_router();
        for initialized in [false, true] {
            let mut store = MemoryStorage::new();
            let tokens = MemoryAssetPort::new(18);
            if initialized {
                let asset = std::array::from_fn(|i| (i + 1) as u8);
                erc4626::initialize(&mut store, &tokens, asset, "Vault", "VLT", 0).unwrap();
                let total = U256::from_u128((1u128 << 100) + 37);
                fees::set_total_assets(&mut store, total).unwrap();
                caps::set_first_total_assets_if_unset(&mut store, total).unwrap();
            }
            check_asset_views(&code, store, tokens, &[ASSET_CALL, TOTAL_ASSETS_CALL]);
        }
    }

    #[test]
    fn router_virtual_shares_matches_native_read_only_view() {
        use rattle_morpho_v2::{erc4626, storage_codec::put_bytes32};

        let code = build_preview_router();
        let signatures = &[VIRTUAL_SHARES_CALL];
        let mut store = MemoryStorage::new();
        let tokens = MemoryAssetPort::new(6);
        check_asset_views(&code, store.clone(), tokens.clone(), signatures);

        erc4626::initialize(&mut store, &tokens, BOB, "Vault", "VLT", 0).unwrap();
        assert_eq!(
            erc4626::virtual_shares(&store),
            U256::from_u64(1_000_000_000_000)
        );
        check_asset_views(&code, store.clone(), tokens.clone(), signatures);

        // Seed all four limbs to distinguish a storage read from recomputing the offset.
        let key = scalar_key(erc4626::MODULE, "virtual_shares");
        for word in [u256_limbs(1 << 63, 2, 3, 4), U256::MAX] {
            put_bytes32(&mut store, &key, word.to_be_bytes()).unwrap();
            assert_eq!(erc4626::virtual_shares(&store), word);
            check_asset_views(&code, store.clone(), tokens.clone(), signatures);
        }
    }

    #[test]
    fn router_share_metadata_matches_native_without_effects() {
        use rattle_morpho_v2::erc4626;

        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        let tokens = MemoryAssetPort::new(18);
        let signatures = &[NAME_CALL, SYMBOL_CALL, DECIMALS_CALL];
        check_asset_views(&code, store.clone(), tokens.clone(), signatures);
        native_shares::initialize(
            &mut store,
            "Morpho Vault – wrapped shares across two words",
            "mvV2",
            6,
            U256::ZERO,
        )
        .unwrap();
        check_asset_views(&code, store.clone(), tokens.clone(), signatures);

        // A nonzero vault precision overrides the share-token fallback.
        store.put(&scalar_key(erc4626::MODULE, "decimals"), &[18]);
        native_shares::set_name(&mut store, &"a".repeat(MAX_ACTION_BYTES)).unwrap();
        native_shares::set_symbol(&mut store, &"b".repeat(32)).unwrap();
        check_asset_views(&code, store, tokens, signatures);
    }

    #[test]
    fn router_share_supply_and_balances_match_native_without_effects() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        let tokens = MemoryAssetPort::new(18);
        let signatures = &[SUPPLY_CALL, BALANCE_CALL];
        check_asset_views(&code, store.clone(), tokens.clone(), signatures);
        native_shares::create_shares(&mut store, ALICE, u256_limbs(1, 2, 3, 4)).unwrap();
        native_shares::create_shares(&mut store, BOB, U256::from_u64(37)).unwrap();
        check_asset_views(&code, store, tokens, signatures);
    }

    #[test]
    fn router_permit_views_match_absent_and_populated_storage_without_effects() {
        let code = build_preview_router();
        let check =
            |store| check_asset_views(&code, store, MemoryAssetPort::new(18), &PERMIT_VIEWS);
        check(MemoryStorage::new());

        let mut store = MemoryStorage::new();
        for (spender, amount) in [(BOB, 37), (CAROL, 91)] {
            native_shares::approve(&mut store, ALICE, spender, U256::from_u64(amount)).unwrap();
            native_shares::next_nonce(&mut store, ALICE).unwrap();
        }
        check(store);
    }

    #[test]
    fn router_permit_views_preserve_zero_addresses_and_full_width_words() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        for (owner, spender, value) in [
            (ALICE, BOB, U256::ZERO),
            (BOB, ALICE, U256::MAX),
            (ZERO_ADDR, BOB, u256_limbs(1, 2, 3, 4)),
            (CAROL, ZERO_ADDR, U256::ONE),
        ] {
            store.put(
                &map_key(native_shares::MODULE, "nonces", &owner),
                &value.to_be_bytes(),
            );
            store.put(
                &pair_map_key(native_shares::MODULE, "allowance", &owner, &spender),
                &value.to_be_bytes(),
            );
        }
        check_asset_views(&code, store, MemoryAssetPort::new(18), &PERMIT_VIEWS);
    }

    #[test]
    fn router_owner_and_curator_match_native_without_effects() {
        use rattle_morpho_v2::authority;

        let code = build_preview_router();
        let tokens = MemoryAssetPort::new(18);
        let mut store = MemoryStorage::new();
        check_asset_views(&code, store.clone(), tokens.clone(), &AUTHORITY_VIEWS);

        let owner = std::array::from_fn(|i| (i + 1) as u8);
        let curator = std::array::from_fn(|i| 0xff - i as u8);
        authority::initialize(&mut store, owner, curator).unwrap();
        check_asset_views(&code, store, tokens, &AUTHORITY_VIEWS);
    }

    #[test]
    fn router_share_gate_views_match_native_without_effects() {
        let code = build_preview_router();
        let check = |store: &MemoryStorage| {
            check_asset_views(
                &code,
                store.clone(),
                MemoryAssetPort::new(18),
                &SHARE_GATE_VIEWS,
            );
        };
        let mut store = MemoryStorage::new();
        check(&store);
        gates::set_receive_shares_gate(&mut store, std::array::from_fn(|i| i as u8 + 1)).unwrap();
        check(&store);
        gates::set_send_shares_gate(&mut store, std::array::from_fn(|i| 0xff - i as u8)).unwrap();
        check(&store);
        gates::set_receive_shares_gate(&mut store, ZERO_ADDR).unwrap();
        check(&store);
    }

    #[test]
    fn router_asset_gate_views_match_native_without_effects() {
        assert_eq!(selector(RECEIVE_ASSETS_CALL), [0x54, 0xcd, 0xe1, 0x3e]);
        assert_eq!(selector(SEND_ASSETS_CALL), [0x8e, 0xed, 0xe8, 0x01]);
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        let tokens = MemoryAssetPort::new(18);
        check_asset_views(&code, store.clone(), tokens.clone(), &ASSET_GATE_VIEWS);

        // Keep the share gates distinct to catch reads from the wrong gate family.
        gates::set_receive_shares_gate(&mut store, ALICE).unwrap();
        gates::set_send_shares_gate(&mut store, BOB).unwrap();
        gates::set_receive_assets_gate(&mut store, std::array::from_fn(|i| i as u8)).unwrap();
        gates::set_send_assets_gate(&mut store, std::array::from_fn(|i| 255 - i as u8)).unwrap();
        check_asset_views(&code, store.clone(), tokens.clone(), &ASSET_GATE_VIEWS);

        gates::set_receive_assets_gate(&mut store, ZERO_ADDR).unwrap();
        gates::set_send_assets_gate(&mut store, ZERO_ADDR).unwrap();
        check_asset_views(&code, store, tokens, &ASSET_GATE_VIEWS);
    }

    #[test]
    fn router_registry_and_roles_match_native_without_effects() {
        use rattle_morpho_v2::{adapter, authority};

        let code = build_preview_router();
        let check = |store: &MemoryStorage| {
            check_asset_views(
                &code,
                store.clone(),
                MemoryAssetPort::new(18),
                &REGISTRY_ROLE_VIEWS,
            );
        };
        let mut store = MemoryStorage::new();
        check(&store);
        authority::initialize(&mut store, ALICE, BOB).unwrap();
        adapter::set_adapter_registry(&mut store, std::array::from_fn(|i| 255 - i as u8)).unwrap();
        authority::set_is_sentinel(&mut store, ALICE, CAROL, true).unwrap();
        authority::set_is_allocator(&mut store, BOB, ZERO_ADDR, true).unwrap();
        check(&store);
        adapter::set_adapter_registry(&mut store, ZERO_ADDR).unwrap();
        authority::set_is_sentinel(&mut store, ALICE, CAROL, false).unwrap();
        authority::set_is_allocator(&mut store, BOB, ZERO_ADDR, false).unwrap();
        check(&store);
    }

    #[test]
    fn router_fee_views_match_native_without_effects() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        let performance = std::array::from_fn(|i| i as u8 + 1);
        let management = std::array::from_fn(|i| 255 - i as u8);
        fees::set_performance_fee_recipient(&mut store, performance).unwrap();
        fees::set_management_fee_recipient(&mut store, management).unwrap();
        fees::set_performance_fee(&mut store, U256::from_u64(100_000_000_000_000_000)).unwrap();
        fees::set_management_fee(&mut store, U256::from_u64(123_456_789)).unwrap();
        check_asset_views(&code, store, MemoryAssetPort::new(18), &ACCOUNTING_VIEWS);
    }

    #[test]
    fn router_accounting_views_match_native_without_effects() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        let tokens = MemoryAssetPort::new(18);
        check_asset_views(&code, store.clone(), tokens.clone(), &ACCOUNTING_VIEWS);

        caps::set_first_total_assets_if_unset(&mut store, U256::MAX).unwrap();
        fees::set_total_assets(&mut store, U256::from_u128((1 << 100) + 37)).unwrap();
        fees::set_last_update(&mut store, 0x0102_0304_0506_0708).unwrap();
        check_asset_views(&code, store, tokens, &ACCOUNTING_VIEWS);
    }

    #[test]
    fn router_max_rate_matches_native_without_effects() {
        let code = build_preview_router();
        for rate in [U256::ZERO, U256::from_u64(0x0102_0304), fees::MAX_MAX_RATE] {
            let mut store = MemoryStorage::new();
            fees::set_max_rate(&mut store, rate).unwrap();
            check_asset_views(&code, store, MemoryAssetPort::new(18), &[MAX_RATE_CALL]);
        }
    }

    #[test]
    fn router_adapter_views_follow_swap_removal_without_effects() {
        use rattle_morpho_v2::adapter;
        let code = build_preview_router();
        let check = |s: &MemoryStorage| {
            check_asset_views(&code, s.clone(), MemoryAssetPort::new(18), &ADAPTER_VIEWS);
        };
        let mut store = MemoryStorage::new();
        check(&store);
        for account in [ALICE, BOB, CAROL] {
            adapter::add_adapter(&mut store, account).unwrap();
        }
        check(&store);
        adapter::remove_adapter(&mut store, BOB).unwrap();
        check(&store);
    }

    fn market_ids() -> [[u8; 32]; 3] {
        let mut second = [0xa5; 32];
        second[31] ^= 1;
        [[0xa5; 32], second, [0; 32]]
    }

    #[test]
    fn router_market_caps_match_native_without_effects() {
        let mut store = MemoryStorage::new();
        let [first, second, _unset] = market_ids();
        for (id, values) in [(first, [17, 101, 300]), (second, [29, 203, 500])] {
            for (field, value) in ["allocation", "absolute_cap", "relative_cap"]
                .into_iter()
                .zip(values)
            {
                store.put(
                    &map_key(caps::MODULE, field, &id),
                    &U256::from_u64(value).to_be_bytes(),
                );
            }
        }
        check_asset_views(
            &build_preview_router(),
            store,
            MemoryAssetPort::new(18),
            &CAP_VIEWS,
        );
    }

    #[test]
    fn router_liquidity_views_match_native_without_effects() {
        use rattle_morpho_v2::adapter;

        let code = build_preview_router();
        let check = |store: &MemoryStorage| {
            check_asset_views(
                &code,
                store.clone(),
                MemoryAssetPort::new(18),
                &LIQUIDITY_VIEWS,
            );
        };
        let mut store = MemoryStorage::new();
        check(&store);
        adapter::set_force_deallocate_penalty(&mut store, ALICE, U256::from_u64(37)).unwrap();
        adapter::set_force_deallocate_penalty(
            &mut store,
            ZERO_ADDR,
            adapter::MAX_FORCE_DEALLOCATE_PENALTY,
        )
        .unwrap();
        for len in [32, 33, MAX_ACTION_BYTES] {
            let data: Vec<_> = (0..len).map(|i| i as u8).collect();
            adapter::set_liquidity_adapter_and_data(&mut store, BOB, &data).unwrap();
            check(&store);
        }
        adapter::set_liquidity_adapter_and_data(&mut store, ZERO_ADDR, &[]).unwrap();
        check(&store);
    }

    const TARGET: [u8; 4] = [0x12, 0x34, 0x56, 0x78];
    fn action() -> Vec<u8> {
        [TARGET.as_slice(), &[0xab; 33]].concat()
    }

    #[test]
    fn router_timelock_views_match_native_without_effects() {
        use rattle_morpho_v2::timelock;
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        let tokens = MemoryAssetPort::new(18);
        check_asset_views(&code, store.clone(), tokens.clone(), &TIME_VIEWS);
        timelock::set_timelock(&mut store, TARGET, u256_limbs(1, 2, 3, 4)).unwrap();
        timelock::submit(&mut store, &action(), U256::from_u64(42)).unwrap();
        timelock::abdicate(&mut store, TARGET).unwrap();
        check_asset_views(&code, store, tokens, &TIME_VIEWS);
    }

    fn time_calldata(signature: &str) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let encode = |arg| encode_call(signature, &[arg]).unwrap();
        let mut calls = vec![];
        let mut bad = vec![
            vec![],
            selector(signature).to_vec(),
            selector(signature)[..3].to_vec(),
        ];
        if signature == EXEC_AT_CALL {
            let raw = encode(AbiArg::Bytes(action()));
            for (i, value) in [
                (4, 1),
                (35, 0),
                (35, 33),
                (35, 160),
                (36, 1),
                (67, 65),
                (105, 1),
            ] {
                let mut invalid = raw.clone();
                invalid[i] = value;
                bad.push(invalid);
            }
            bad.push(raw[..36].to_vec());
            bad.push(raw[..100].to_vec());
            let mut gap = raw.clone();
            gap[35] = 64;
            gap.splice(36..36, [0xee; 32]);
            let mut other = action();
            other[36] ^= 1;
            calls.extend([
                raw,
                gap,
                encode(AbiArg::Bytes(other)),
                encode(AbiArg::Bytes(vec![])),
            ]);
        } else {
            let mut word = [0; 32];
            word[..4].copy_from_slice(&TARGET);
            calls.extend([
                encode(AbiArg::Bytes32(word)),
                encode(AbiArg::Bytes32([0; 32])),
            ]);
            word[4] = 1;
            bad.push(encode(AbiArg::Bytes32(word)));
        }
        let mut extra = calls[0].clone();
        extra.push(1);
        bad.push(extra.clone());
        extra.extend([1; 31]);
        calls.push(extra);
        (calls, bad)
    }

    #[test]
    fn router_gate_predicates_return_false_without_reverting() {
        let code = build_preview_router();
        let mut store = MemoryStorage::new();
        let check = |store: &MemoryStorage| {
            check_asset_views(&code, store.clone(), MemoryAssetPort::new(18), &PREDICATES);
        };
        check(&store);
        gates::set_send_shares_gate(&mut store, ALICE).unwrap();
        gates::set_receive_shares_gate(&mut store, BOB).unwrap();
        gates::set_send_assets_gate(&mut store, CAROL).unwrap();
        gates::set_receive_assets_gate(&mut store, [0x55; 20]).unwrap();
        check(&store);
        gates::set_send_shares_gate(&mut store, ZERO_ADDR).unwrap();
        gates::set_receive_assets_gate(&mut store, ZERO_ADDR).unwrap();
        check(&store);
    }

    fn accepts_trailing_words(signature: &str) -> bool {
        PREDICATES.contains(&signature)
            || TIME_VIEWS.contains(&signature)
            || LIQUIDITY_VIEWS.contains(&signature)
            || CAP_VIEWS.contains(&signature)
            || ADAPTER_VIEWS.contains(&signature)
            || ACCOUNTING_VIEWS.contains(&signature)
            || PERMIT_VIEWS.contains(&signature)
            || AUTHORITY_VIEWS.contains(&signature)
            || SHARE_GATE_VIEWS.contains(&signature)
            || ASSET_GATE_VIEWS.contains(&signature)
            || REGISTRY_ROLE_VIEWS.contains(&signature)
    }

    fn view_calldata(signature: &str) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        if TIME_VIEWS.contains(&signature) {
            return time_calldata(signature);
        }
        let mut calls = match signature {
            sig if PREDICATES.contains(&sig) => [ZERO_ADDR, ALICE, BOB, CAROL, SPENDER, [0x55; 20]]
                .map(|account| encode_call(sig, &[AbiArg::Address(account)]).unwrap())
                .to_vec(),
            ALLOWANCE_CALL => [
                (ALICE, BOB),
                (BOB, ALICE),
                (ZERO_ADDR, BOB),
                (CAROL, ZERO_ADDR),
                (ZERO_ADDR, ZERO_ADDR),
                (ALICE, CAROL),
            ]
            .map(|(owner, spender)| {
                encode_call(
                    signature,
                    &[AbiArg::Address(owner), AbiArg::Address(spender)],
                )
                .unwrap()
            })
            .to_vec(),
            sig if CAP_VIEWS.contains(&sig) => market_ids()
                .map(|id| encode_call(sig, &[AbiArg::Bytes32(id)]).unwrap())
                .to_vec(),
            AT_CALL => vec![encode_call(signature, &[AbiArg::Uint(U256::ZERO)]).unwrap()],
            PENALTY_CALL | MEMBER_CALL | BALANCE_CALL | NONCES_CALL | SENTINEL_CALL
            | ALLOCATOR_CALL => [ALICE, BOB, CAROL, ZERO_ADDR]
                .map(|account| encode_call(signature, &[AbiArg::Address(account)]).unwrap())
                .to_vec(),
            _ => {
                let data = encode_call(signature, &[]).unwrap();
                assert_eq!(data, selector(signature));
                vec![data]
            }
        };
        let data = &calls[0];
        let mut extra = data.clone();
        extra.push(0);
        let mut malformed = vec![
            vec![],
            data[..3].to_vec(),
            extra,
            selector("unknownView()").to_vec(),
        ];
        for start in (4..data.len()).step_by(32) {
            if !CAP_VIEWS.contains(&signature) {
                let mut dirty = data.clone();
                dirty[start + 11] = 1;
                malformed.push(dirty);
            }
            malformed.push(data[..start].to_vec());
            malformed.push(data[..start + 31].to_vec());
        }
        if ASSET_GATE_VIEWS.contains(&signature) {
            for i in 0..4 {
                let mut near_miss = data.clone();
                near_miss[i] ^= 1;
                malformed.push(near_miss);
            }
            let mut partial = data.clone();
            partial.extend([0xff; 31]);
            malformed.push(partial);
        }
        if accepts_trailing_words(signature) {
            let mut trailing = data.clone();
            trailing.extend([0xff; 32]);
            calls.push(trailing);
        }
        (calls, malformed)
    }

    pub(super) fn check_asset_views(
        code: &[u8],
        mut store: MemoryStorage,
        mut tokens: MemoryAssetPort,
        signatures: &[&str],
    ) {
        let valid = vm_interp::validate_bytecode(code).unwrap();
        let snapshot = KvState {
            entries: store
                .iter()
                .map(|(k, v)| (guest_storage_key(&[0; 32], k), v.clone()))
                .collect(),
            ..KvState::default()
        };
        let before = (store.clone(), tokens.clone());
        for &signature in signatures {
            let id = u32::from_be_bytes(selector(signature));
            let entry = resolve_export_selector(valid.exports(), id, true).unwrap();
            assert_eq!(entry.flags, EXPORT_FLAG_VIEW_V1);
            assert_eq!(
                resolve_export_selector(valid.exports(), id, false),
                Err(HostCode::BadSelector)
            );
            let run = |input: &[u8]| {
                let kv = Rc::new(RefCell::new(snapshot.clone()));
                let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0; 32], true);
                let result = run_vm(code, &mut host, entry.func_idx, input, VM_GAS_BUDGET);
                let pending = host.take_change_set(&[]);
                assert!(pending.storage_changes.is_empty());
                assert!(pending.logs.is_empty());
                assert!(pending.returned.is_empty());
                assert_eq!(*kv.borrow(), snapshot);
                result
            };
            let (mut calls, mut malformed) = view_calldata(signature);
            if signature == AT_CALL {
                let len = rattle_morpho_v2::adapter::adapters_len(&store);
                let at = |n| encode_call(signature, &[AbiArg::Uint(n)]).unwrap();
                if len == 0 {
                    malformed.append(&mut calls);
                }
                calls.extend((1..len).map(|i| at(U256::from_u64(i))));
                malformed.extend([
                    at(U256::from_u64(len)),
                    at(U256::MAX),
                    at(U256::from_u128(1 << 64)),
                ]);
            }
            for data in &calls {
                let expected = native_dispatch(&mut store, &mut tokens, data).unwrap();
                assert!(expected.events.is_empty());
                let (out, gas) = run(data).unwrap();
                if !matches!(signature, NAME_CALL | SYMBOL_CALL | DATA_CALL) {
                    assert_eq!(out.len(), 32);
                }
                assert_eq!(out, expected.output, "{signature}");
                assert_eq!(store, before.0);
                assert!(gas > 0);
            }
            for malformed in &malformed {
                assert!(native_dispatch(&mut store, &mut tokens, malformed).is_err());
                assert_eq!(run(malformed).unwrap_err().0, ErrorCode::UserAbort);
                assert_eq!(store, before.0);
            }
            if !accepts_trailing_words(signature) {
                // Older fixture routes require the exact canonical size.
                let mut extra = calls[0].clone();
                extra.resize(extra.len() + 32, 0);
                assert_eq!(run(&extra).unwrap_err().0, ErrorCode::UserAbort);
            }
        }
        assert_eq!((store, tokens), before);
    }

    #[test]
    fn router_deposit_and_mint_commit_native_output_ledgers_and_events() {
        let code = build_preview_router();
        let valid = vm_interp::validate_bytecode(&code).unwrap();
        let vault = SPENDER;

        let mut store = MemoryStorage::new();
        let initial = U256::from_u64(4);
        fees::set_total_assets(&mut store, initial).unwrap();
        caps::set_first_total_assets_if_unset(&mut store, initial).unwrap();
        fees::set_last_update(&mut store, 0).unwrap();
        share_token::create_shares(&mut store, ALICE, U256::from_u64(2)).unwrap();
        let mut tokens = MemoryAssetPort::new(18);
        let funds = u256_limbs(0, 0, 4, 0);
        tokens.mint(vault, initial).unwrap();
        tokens.mint(ALICE, funds).unwrap();
        tokens.set_allowance(ALICE, vault, funds);
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView {
            kv: kv.clone(),
            program_id: [0; 32],
        };
        for (k, v) in store.iter() {
            view.put(k, v);
        }
        let mut native_tokens = tokens.clone();
        let mut expected_logs = Vec::new();
        for (signature, amount, receiver) in [
            (DEPOSIT_CALL, U256::from_u64(7), BOB),
            (MINT_CALL, U256::from_u64(3), CAROL),
            (DEPOSIT_CALL, u256_limbs(0, 0, 1, 3), CAROL),
            (MINT_CALL, U256::ONE, BOB),
        ] {
            let data = encode_call(
                signature,
                &[AbiArg::Uint(amount), AbiArg::Address(receiver)],
            )
            .unwrap();
            let id = u32::from_be_bytes(data[..4].try_into().unwrap());
            let entry = resolve_export_selector(valid.exports(), id, false).unwrap();
            assert!(resolve_export_selector(valid.exports(), id, true).is_err());
            let expected = native_dispatch(&mut store, &mut native_tokens, &data).unwrap();
            let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0; 32], false);
            let (out, gas) =
                run_vm(&code, &mut host, entry.func_idx, &data, VM_GAS_BUDGET).unwrap();
            assert_eq!(out, expected.output, "{signature}");
            assert_eq!(out.len(), 32);
            assert!(gas > 0);
            let mut changes = host.take_change_set(&out);
            assert_eq!(changes.storage_changes.len(), 3);
            assert_eq!(changes.logs.len(), 1);
            assert_eq!(expected.events.len(), 1);
            let event = &expected.events[0];
            assert_eq!(event.topics.len(), 2);
            let mut topics = 3u32.to_le_bytes().to_vec();
            for topic in std::iter::once(&event.topic0).chain(&event.topics) {
                topics.extend(32u32.to_le_bytes());
                topics.extend(topic);
            }
            assert_eq!(changes.logs[0].topics, topics);
            assert_eq!(changes.logs[0].data, event.data);
            expected_logs.push(encode_log_frame(&topics, &event.data));

            // Stage the external transfer from the input or guest result, never the oracle.
            let assets = if signature == DEPOSIT_CALL {
                decode_uint256(&data, 4)
            } else {
                decode_uint256(&out, 0)
            }
            .unwrap();
            let mut staged = tokens.clone();
            staged.transfer_from(vault, ALICE, vault, assets).unwrap();
            host.commit_storage_changes(&mut changes).unwrap();
            tokens = staged;
            host.finish_change_set(&changes);
            assert_eq!(view.snapshot_morpho(), oracle_map(&store));
            assert_eq!(tokens, native_tokens);
            assert_eq!(tokens.raw_balance(vault), fees::total_assets(&store));
            assert_eq!(kv.borrow().logs, expected_logs);
            assert_eq!(kv.borrow().returned.as_ref(), Some(&out));
        }
    }

    #[test]
    fn router_deposit_and_mint_reject_bad_calls_and_roll_back_late_failures() {
        let code = build_preview_router();
        let valid = vm_interp::validate_bytecode(&code).unwrap();
        let mut store = MemoryStorage::new();
        fees::set_total_assets(&mut store, U256::ONE).unwrap();
        caps::set_first_total_assets_if_unset(&mut store, U256::ONE).unwrap();
        share_token::create_shares(&mut store, ALICE, U256::ONE).unwrap();
        let mut asset = MemoryAssetPort::new(18);
        asset.mint(ALICE, U256::from_u64(100)).unwrap();
        let snapshot = KvState {
            entries: store
                .iter()
                .map(|(k, v)| (guest_storage_key(&[0; 32], k), v.clone()))
                .collect(),
            ..KvState::default()
        };
        for signature in [DEPOSIT_CALL, MINT_CALL] {
            let id = u32::from_be_bytes(selector(signature));
            let entry = resolve_export_selector(valid.exports(), id, false).unwrap();
            let encode = |amount, to| {
                encode_call(signature, &[AbiArg::Uint(amount), AbiArg::Address(to)]).unwrap()
            };
            let good = encode(U256::ONE, BOB);
            let mut padded = good.clone();
            padded[47] = 1;
            let mut unknown = good.clone();
            unknown[..4].copy_from_slice(&selector("unsupported(uint256,address)"));
            let mut extra = good.clone();
            extra.push(0);
            let mut approved = asset.clone();
            approved.set_allowance(ALICE, SPENDER, U256::MAX);
            for data in [
                vec![],
                good[..3].to_vec(),
                good[..36].to_vec(),
                good[..67].to_vec(),
                extra,
                padded,
                unknown,
                encode(U256::ONE, ZERO_ADDR),
                // The total-assets addition overflows u128 after two share writes.
                encode(U256::from_u128(u128::MAX), BOB),
                good.clone(),
            ] {
                let denied = data == good;
                let tokens = if denied { &asset } else { &approved };
                let mut native_storage = store.clone();
                let mut native_asset = tokens.clone();
                let err =
                    native_dispatch(&mut native_storage, &mut native_asset, &data).unwrap_err();
                assert_eq!(native_storage, store);
                assert_eq!(&native_asset, tokens);
                let kv = Rc::new(RefCell::new(snapshot.clone()));
                let mut host = NearHost::new(TestNearBackend { kv: kv.clone() }, [0; 32], false);
                let result = run_vm(&code, &mut host, entry.func_idx, &data, VM_GAS_BUDGET);
                if denied {
                    assert_eq!(err, VaultError::InsufficientAllowance);
                    let (out, _) = result.unwrap();
                    let amount = if signature == DEPOSIT_CALL {
                        decode_uint256(&data, 4)
                    } else {
                        decode_uint256(&out, 0)
                    }
                    .unwrap();
                    let mut staged = tokens.clone();
                    assert_eq!(
                        staged.transfer_from(SPENDER, ALICE, SPENDER, amount),
                        Err(err)
                    );
                    assert_eq!(&staged, tokens);
                } else {
                    assert_eq!(
                        result.unwrap_err().0,
                        ErrorCode::UserAbort,
                        "{signature}: {data:?}"
                    );
                }
                host.finish_vm_failure(ErrorCode::UserAbort);
                let pending = host.take_change_set(&[]);
                assert!(pending.storage_changes.is_empty());
                assert!(pending.logs.is_empty());
                assert!(pending.returned.is_empty());
                let state = kv.borrow();
                assert_eq!(state.entries, snapshot.entries);
                assert_eq!(state.storage_write_calls, 0);
                assert_eq!(state.logs, snapshot.logs);
                assert_eq!(state.returned, snapshot.returned);
            }
        }
    }

    fn exit_call(signature: &str, amount: u64, receiver: Address, owner: Address) -> Vec<u8> {
        encode_call(
            signature,
            &[
                AbiArg::Uint(U256::from_u64(amount)),
                AbiArg::Address(receiver),
                AbiArg::Address(owner),
            ],
        )
        .unwrap()
    }

    // A non-integral exchange rate exercises both directions of rounding.
    fn exit_snapshot(allowance: U256) -> (MemoryStorage, MemoryAssetPort, NamespacedKvView) {
        let mut store = MemoryStorage::new();
        let assets = U256::from_u64(100);
        fees::set_total_assets(&mut store, assets).unwrap();
        caps::set_first_total_assets_if_unset(&mut store, assets).unwrap();
        fees::set_last_update(&mut store, 0).unwrap();
        share_token::create_shares(&mut store, ALICE, U256::from_u64(40)).unwrap();
        share_token::create_shares(&mut store, BOB, U256::from_u64(20)).unwrap();
        share_token::set_allowance(&mut store, BOB, ALICE, allowance).unwrap();
        let mut tokens = MemoryAssetPort::new(18);
        tokens.mint(SPENDER, assets).unwrap();
        let mut view = NamespacedKvView {
            kv: Rc::new(RefCell::new(KvState::default())),
            program_id: [0; 32],
        };
        for (k, v) in store.iter() {
            view.put(k, v);
        }
        (store, tokens, view)
    }

    #[test]
    fn router_withdraw_and_redeem_match_native_owner_allowance_and_events() {
        let code = build_preview_router();
        let valid = vm_interp::validate_bytecode(&code).unwrap();
        // withdraw(7) burns ceil(7 * 61/101) = 5; redeem(7) pays floor(7 * 101/61) = 11.
        for (signature, assets, shares) in [(WITHDRAW_CALL, 7, 5), (REDEEM_CALL, 11, 7)] {
            for (owner, receiver, approval) in [
                (ALICE, BOB, U256::ZERO),
                (BOB, CAROL, U256::from_u64(shares)),
                (BOB, ALICE, U256::MAX),
            ] {
                let (mut store, mut tokens, view) = exit_snapshot(approval);
                let mut native_tokens = tokens.clone();
                let data = exit_call(signature, 7, receiver, owner);
                assert_eq!(data.len(), 100);
                let id = u32::from_be_bytes(data[..4].try_into().unwrap());
                let entry = resolve_export_selector(valid.exports(), id, false).unwrap();
                assert!(resolve_export_selector(valid.exports(), id, true).is_err());
                let expected = native_dispatch(&mut store, &mut native_tokens, &data).unwrap();
                let mut host = NearHost::new(
                    TestNearBackend {
                        kv: view.kv.clone(),
                    },
                    view.program_id,
                    false,
                );
                let (out, gas) =
                    run_vm(&code, &mut host, entry.func_idx, &data, VM_GAS_BUDGET).unwrap();
                assert!(gas > 0);
                assert_eq!(out, expected.output);
                let by_assets = signature == WITHDRAW_CALL;
                let result = if by_assets { shares } else { assets };
                assert_eq!(out, U256::from_u64(result).to_be_bytes());
                let mut changes = host.take_change_set(&out);
                let finite = owner != ALICE && approval != U256::MAX;
                assert_eq!(changes.storage_changes.len(), 3 + usize::from(finite));
                assert_eq!(changes.logs.len(), 1);
                assert_eq!(expected.events.len(), 1);
                let event = &expected.events[0];
                assert_eq!(event.topics.len(), 3);
                let mut topics = 4u32.to_le_bytes().to_vec();
                for topic in std::iter::once(&event.topic0).chain(&event.topics) {
                    topics.extend(32u32.to_le_bytes());
                    topics.extend(topic);
                }
                assert_eq!(changes.logs[0].topics, topics);
                assert_eq!(changes.logs[0].data, event.data);

                // Drive the asset port from guest calldata/output, not the reference result.
                let payout = if by_assets {
                    decode_uint256(&data, 4)
                } else {
                    decode_uint256(&out, 0)
                }
                .unwrap();
                tokens
                    .transfer(SPENDER, data[48..68].try_into().unwrap(), payout)
                    .unwrap();
                host.commit_storage_changes(&mut changes).unwrap();
                host.finish_change_set(&changes);
                assert_eq!(tokens, native_tokens);
                assert_eq!(tokens.raw_balance(receiver), U256::from_u64(assets));
                assert_eq!(view.snapshot_morpho(), oracle_map(&store));
                assert_eq!(fees::total_assets(&view), tokens.raw_balance(SPENDER));
                assert_eq!(
                    share_token::total_supply(&view),
                    U256::from_u64(60 - shares)
                );
                assert_eq!(
                    share_token::allowance(&view, BOB, ALICE),
                    if finite { U256::ZERO } else { approval }
                );
                let state = view.kv.borrow();
                assert_eq!(state.logs, vec![encode_log_frame(&topics, &event.data)]);
                assert_eq!(state.returned.as_ref(), Some(&out));
            }
        }
    }

    #[test]
    fn router_withdraw_and_redeem_reject_bad_calldata_and_rollback_debits() {
        let code = build_preview_router();
        let valid = vm_interp::validate_bytecode(&code).unwrap();
        for signature in [WITHDRAW_CALL, REDEEM_CALL] {
            let id = u32::from_be_bytes(selector(signature));
            let entry = resolve_export_selector(valid.exports(), id, false).unwrap();
            let good = exit_call(signature, 7, CAROL, BOB);
            let mut wrong = good.clone();
            wrong[..4].copy_from_slice(&selector("unsupported(uint256,address,address)"));
            let mut extra = good.clone();
            extra.push(0);
            let mut malformed = vec![
                vec![],
                good[..3].to_vec(),
                good[..68].to_vec(),
                good[..99].to_vec(),
                extra,
                wrong,
            ];
            for offset in [36, 47, 68, 79] {
                let mut bad = good.clone();
                bad[offset] = 1;
                malformed.push(bad);
            }
            let cases = malformed.into_iter().map(|data| (data, 100, None)).chain([
                (
                    exit_call(signature, 7, ZERO_ADDR, BOB),
                    100,
                    Some(VaultError::ZeroAddress),
                ),
                (exit_call(signature, 7, CAROL, ZERO_ADDR), 100, None),
                (good.clone(), 0, Some(VaultError::InsufficientAllowance)),
                (good.clone(), 4, Some(VaultError::InsufficientAllowance)),
                // The receiver's approval cannot authorize burning the owner's shares.
                (
                    exit_call(signature, 7, BOB, CAROL),
                    100,
                    Some(VaultError::InsufficientAllowance),
                ),
                // A finite allowance debit precedes the failed burn of BOB's 20 shares.
                (
                    exit_call(signature, 40, CAROL, BOB),
                    100,
                    Some(VaultError::InsufficientBalance),
                ),
            ]);
            for (data, allowance, expected) in cases {
                let (store, tokens, view) = exit_snapshot(U256::from_u64(allowance));
                let mut staged = store.clone();
                let mut native_tokens = tokens.clone();
                let err = native_dispatch(&mut staged, &mut native_tokens, &data).unwrap_err();
                if let Some(reason) = expected {
                    assert_eq!(err, reason);
                }
                assert_eq!(staged, store);
                assert_eq!(native_tokens, tokens);
                let mut host = NearHost::new(
                    TestNearBackend {
                        kv: view.kv.clone(),
                    },
                    view.program_id,
                    false,
                );
                let (trap, _) =
                    run_vm(&code, &mut host, entry.func_idx, &data, VM_GAS_BUDGET).unwrap_err();
                assert_eq!(trap, ErrorCode::UserAbort, "{signature}: {data:?}");
                host.finish_vm_failure(trap);
                let pending = host.take_change_set(&[]);
                assert!(pending.storage_changes.is_empty());
                assert!(pending.logs.is_empty());
                assert!(pending.returned.is_empty());
                assert_eq!(view.snapshot_morpho(), oracle_map(&store));
                let state = view.kv.borrow();
                assert_eq!(state.storage_write_calls, 0);
                assert!(state.logs.is_empty());
                assert!(state.returned.is_none());
            }
        }
    }
}

#[path = "support/morpho_exports.rs"]
mod morpho_exports;
#[path = "support/morpho_install.rs"]
mod morpho_install;

pub(crate) fn fixture() -> (Vec<u8>, usize) {
    (build_preview_router(), 93)
}

#[test]
fn independent_state_install_and_reload() {
    let (code, exports) = fixture();
    let manifest = morpho_install::manifest_for(&code, exports)
        .encode()
        .unwrap();
    morpho_install::round_trip(&code, &manifest, exports);
}
