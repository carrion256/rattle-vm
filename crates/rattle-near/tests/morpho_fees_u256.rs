//! Stage-1 lowered MIR -> validated `.rvm` integration tests for Morpho Vault V2
//! fees configuration and `virtual_shares_for_decimals` (`rattle_morpho_v2::fees`).
//!
//! Covers `virtual_shares_for_decimals`, all 7 fees getters (`EXPORT_FLAG_VIEW_V1`),
//! and all 7 fees setters using direct `rattle_storage_read` / `rattle_storage_write`
//! syscalls over `storage_codec::scalar_key("fees", ...)` with full 32-byte BE U256
//! storage words (`total_assets`, `performance_fee`, `management_fee`), 8-byte LE
//! `u64` (`last_update`, `max_rate`), and 20-byte addresses (recipients).
//! Interest accrual math is intentionally out of scope for Stage 1.
//!
//! Status note: tests lowered execution parity against the native
//! `rattle_morpho_v2::fees` reference only (unverified source, unverified runtime).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

#[path = "support/morpho_exports.rs"]
mod morpho_exports;
use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition,
};
use rattle_morpho_v2::fees::{self, MAX_MANAGEMENT_FEE, MAX_MAX_RATE, MAX_PERFORMANCE_FEE};
use rattle_morpho_v2::storage_codec::{scalar_key, MemoryStorage, VaultStorage};
use rattle_morpho_v2::types::{Address, VaultError, VaultResult};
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
use vm_spec::limits::ResourceLimits;
use vm_spec::ErrorCode;
use vm_types::{AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_VERSION_V1};

const VM_GAS_BUDGET: Gas = 2_000_000;
const ZERO_ADDRESS: Address = [0u8; 20];
const PERF_RECIPIENT: Address = [0x11; 20];
const MGMT_RECIPIENT: Address = [0x22; 20];

const MAX_MAX_RATE_U64: u64 = 63_419_583_967;
const MAX_PERFORMANCE_FEE_U64: u64 = 500_000_000_000_000_000;
const MAX_MANAGEMENT_FEE_U64: u64 = 1_585_489_599;

// Wire status tags returned by lowered entrypoints.
const STATUS_OK: u8 = 0;
const ERR_CAST_OVERFLOW: u8 = 1;
const ERR_MAX_RATE_TOO_HIGH: u8 = 2;
const ERR_FEE_TOO_HIGH: u8 = 3;
const ERR_FEE_INVARIANT_BROKEN: u8 = 4;
const ERR_STORAGE_FAILURE: u8 = 5;

// Root indices follow selector order.
const FN_VIRTUAL_SHARES: u32 = 0;
const FN_TOTAL_ASSETS: u32 = 1;
const FN_LAST_UPDATE: u32 = 2;
const FN_MAX_RATE: u32 = 3;
const FN_PERFORMANCE_FEE: u32 = 4;
const FN_PERFORMANCE_FEE_RECIPIENT: u32 = 5;
const FN_MANAGEMENT_FEE: u32 = 6;
const FN_MANAGEMENT_FEE_RECIPIENT: u32 = 7;
const FN_SET_TOTAL_ASSETS: u32 = 8;
const FN_SET_LAST_UPDATE: u32 = 9;
const FN_SET_MAX_RATE: u32 = 10;
const FN_SET_PERFORMANCE_FEE: u32 = 11;
const FN_SET_PERFORMANCE_FEE_RECIPIENT: u32 = 12;
const FN_SET_MANAGEMENT_FEE: u32 = 13;
const FN_SET_MANAGEMENT_FEE_RECIPIENT: u32 = 14;

// MIR helper function IDs (roots use 1..=15).
const H_ZERO: u64 = 30;
const H_IS_ZERO: u64 = 31;
const H_REV8: u64 = 32;
const H_BE_U64: u64 = 33;
const H_U64_BE: u64 = 34;
const H_U256_LE: u64 = 35;
const H_READ_OR_ZERO: u64 = 36;
const H_READ_CHECKED: u64 = 37;
const H_WRITE: u64 = 38;

// MIR type and static IDs.
const TY_BUF_U256: u64 = 100;
const TY_BUF_ADDR: u64 = 101;
const TY_BUF_U64: u64 = 102;
const TY_KEY_BASE: u64 = 110;
const ST_KEY_BASE: u64 = 210;

const ST_TA: u64 = ST_KEY_BASE;
const ST_LU: u64 = ST_KEY_BASE + 1;
const ST_MR: u64 = ST_KEY_BASE + 2;
const ST_PF: u64 = ST_KEY_BASE + 3;
const ST_PR: u64 = ST_KEY_BASE + 4;
const ST_MF: u64 = ST_KEY_BASE + 5;
const ST_MGR: u64 = ST_KEY_BASE + 6;

const U8: Ty = Ty::Int(IntTy::U8);
const U32: Ty = Ty::Int(IntTy::U32);
const U64: Ty = Ty::Int(IntTy::U64);

// ============================================================================
// Deterministic NEAR test backend
// ============================================================================

#[derive(Default, Clone, Debug, PartialEq, Eq)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
}

struct TestNearBackend {
    kv: Rc<RefCell<KvState>>,
}

impl NearHostBackend for TestNearBackend {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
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
        self.kv
            .borrow_mut()
            .entries
            .insert(key.to_vec(), value.to_vec());
        Ok(())
    }
    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
        self.kv.borrow_mut().entries.remove(key);
        Ok(())
    }
    fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
        let acct = |b: &[u8]| AccountIdV1::from_bytes(b).expect("acct");
        Ok(ReadContextV1 {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: acct(b"curator.near"),
            signer_account_id: acct(b"curator.near"),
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
    fn log_utf8(&mut self, _bytes: &[u8]) {}
    fn value_return(&mut self, _bytes: &[u8]) {}
    fn fail_utf8(&mut self, _bytes: &[u8]) -> ErrorCode {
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
        pfx.extend_from_slice(b"mv2\x01");
        let st = self.kv.borrow();
        st.entries
            .iter()
            .filter(|(k, _)| k.starts_with(&pfx))
            .map(|(k, v)| (k[33..].to_vec(), v.clone()))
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
    let intr = Intrinsic::SystemCall(name.to_vec());
    Statement::Assign(dst, Rvalue::Intrinsic(intr, args))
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
        let generics = Generics {
            parameter_count: 0,
            terms: self.terms,
        };
        Function {
            id,
            name: name.to_string(),
            generics,
            parameters: self.params,
            result,
            variables: self.vars,
            entry: Entry::Start,
            body,
        }
    }
}

fn byte_buf_decl(id: u64, name: &str, len: usize) -> Declaration {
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

fn build_reverse_8_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, Ty::RawPointer], Vec::new());
    let [idx, rev] = b.locals(U32);
    let (done, byte) = (b.local(Ty::Bool), b.local(U8));
    let inner = vec![
        bin(rev, BinaryOp::Sub(Mode::Strict), U32, c32(7), cp(idx)),
        Statement::Assign(byte, Rvalue::Load(u8_at(0, cp(rev)))),
        Statement::Store(u8_at(1, cp(idx)), cp(byte)),
    ];
    let mut body = loop_u32(idx, done, c32(8), inner);
    body.push(unit_ret());
    b.build(H_REV8, "h_reverse_8", Ty::Unit, body)
}

fn build_be_bytes_to_u64_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer], Vec::new());
    let [acc, b64, sh] = b.locals(U64);
    let (idx, done, byte) = (b.local(U32), b.local(Ty::Bool), b.local(U8));
    let inner = vec![
        Statement::Assign(byte, Rvalue::Load(u8_at(0, cp(idx)))),
        cast(b64, U8, U64, cp(byte)),
        bin(sh, BinaryOp::Shl(Mode::Strict), U64, cp(acc), c64(8)),
        bin(acc, BinaryOp::BitOr, U64, cp(sh), cp(b64)),
    ];
    let mut body = vec![set(acc, c64(0))];
    body.extend(loop_u32(idx, done, c32(8), inner));
    body.push(Statement::Return(cp(acc)));
    b.build(H_BE_U64, "h_be_bytes_to_u64", U64, body)
}

fn build_u64_to_be_bytes_helper() -> Function {
    let mut b = FnBuilder::new(vec![U64, Ty::RawPointer], Vec::new());
    let [idx, rev, sh32] = b.locals(U32);
    let [sh64, sh, mask] = b.locals(U64);
    let (done, byte) = (b.local(Ty::Bool), b.local(U8));
    let inner = vec![
        bin(rev, BinaryOp::Sub(Mode::Strict), U32, c32(7), cp(idx)),
        bin(sh32, BinaryOp::Mul(Mode::Strict), U32, cp(rev), c32(8)),
        cast(sh64, U32, U64, cp(sh32)),
        bin(sh, BinaryOp::Shr(Mode::Strict), U64, cp(0), cp(sh64)),
        bin(mask, BinaryOp::BitAnd, U64, cp(sh), c64(0xFF)),
        cast(byte, U64, U8, cp(mask)),
        Statement::Store(u8_at(1, cp(idx)), cp(byte)),
    ];
    let mut body = loop_u32(idx, done, c32(8), inner);
    body.push(unit_ret());
    b.build(H_U64_BE, "h_u64_to_be_bytes", Ty::Unit, body)
}

fn build_u256_le_u64_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U64], Vec::new());
    let [hi_z, ok] = b.locals(Ty::Bool);
    let (lo_ptr, lo) = (b.local(Ty::RawPointer), b.local(U64));
    let ret_f = vec![Statement::Return(Operand::Constant(Ty::Bool, 0))];
    let body = vec![
        call(hi_z, H_IS_ZERO, vec![cp(0), c32(24)]),
        cond(hi_z, Vec::new(), ret_f),
        ptr_off(lo_ptr, 0, 24),
        call(lo, H_BE_U64, vec![cp(lo_ptr)]),
        bin(ok, BinaryOp::Le, U64, cp(lo), cp(1)),
        Statement::Return(cp(ok)),
    ];
    b.build(H_U256_LE, "h_u256_le_u64", Ty::Bool, body)
}

fn build_read_fixed_or_zero_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U32, Ty::RawPointer, U32], Vec::new());
    let [desc, len64, want] = b.locals(U64);
    let (bad, unit) = (b.local(Ty::Bool), b.local(Ty::Unit));
    let zero_arm = vec![call(unit, H_ZERO, vec![cp(2), cp(3)])];
    let body = vec![
        sys(
            desc,
            b"rattle_storage_read",
            vec![cp(0), cp(1), cp(2), cp(3)],
        ),
        cast(len64, U32, U64, cp(3)),
        bin(want, BinaryOp::BitOr, U64, c64(1u64 << 63), cp(len64)),
        bin(bad, BinaryOp::Ne, U64, cp(desc), cp(want)),
        cond(bad, zero_arm, Vec::new()),
        unit_ret(),
    ];
    b.build(H_READ_OR_ZERO, "h_read_fixed_or_zero", Ty::Unit, body)
}

fn build_read_fixed_checked_helper() -> Function {
    let mut b = FnBuilder::new(vec![Ty::RawPointer, U32, Ty::RawPointer, U32], Vec::new());
    let [desc, len64, want] = b.locals(U64);
    let [absent, bad] = b.locals(Ty::Bool);
    let unit = b.local(Ty::Unit);
    let ok_ret = Statement::Return(c8(u64::from(STATUS_OK)));
    let err_ret = vec![Statement::Return(c8(u64::from(ERR_STORAGE_FAILURE)))];
    let abs_arm = vec![call(unit, H_ZERO, vec![cp(2), cp(3)]), ok_ret.clone()];
    let body = vec![
        sys(
            desc,
            b"rattle_storage_read",
            vec![cp(0), cp(1), cp(2), cp(3)],
        ),
        bin(absent, BinaryOp::Eq, U64, cp(desc), c64(0)),
        cond(absent, abs_arm, Vec::new()),
        cast(len64, U32, U64, cp(3)),
        bin(want, BinaryOp::BitOr, U64, c64(1u64 << 63), cp(len64)),
        bin(bad, BinaryOp::Ne, U64, cp(desc), cp(want)),
        cond(bad, err_ret, Vec::new()),
        ok_ret,
    ];
    b.build(H_READ_CHECKED, "h_read_fixed_checked", U8, body)
}

fn build_write_fixed_helper() -> Function {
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
    b.build(H_WRITE, "h_write_fixed", Ty::Unit, body)
}

// ============================================================================
// MIR root entrypoints (`c_*`)
// ============================================================================

fn build_virtual_shares_entry() -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [bad, lt18, done] = b.locals(Ty::Bool);
    let [in_ref, dst_hi, dst_lo] = b.locals(Ty::RawPointer);
    let [dec, off, idx] = b.locals(U8);
    let [pow10, p64, desc] = b.locals(U64);
    let unit = b.local(Ty::Unit);

    let sub_arm = vec![bin(off, BinaryOp::Sub(Mode::Strict), U8, c8(18), cp(dec))];
    let loop_body = vec![
        bin(done, BinaryOp::Ge, U8, cp(idx), cp(off)),
        cond(done, vec![Statement::Exit(1)], Vec::new()),
        bin(pow10, BinaryOp::Mul(Mode::Strict), U64, cp(pow10), c64(10)),
        bin(idx, BinaryOp::Add(Mode::Strict), U8, cp(idx), c8(1)),
    ];
    let mut body = require_len(1, 1, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        Statement::Assign(dec, Rvalue::Load(u8_at(in_ref, c32(0)))),
        bin(lt18, BinaryOp::Lt, U8, cp(dec), c8(18)),
        cond(lt18, sub_arm, vec![set(off, c8(0))]),
        set(pow10, c64(1)),
        set(idx, c8(0)),
        Statement::Block(vec![Statement::Loop(loop_body)]),
        Statement::Store(u8_at(in_ref, c32(0)), c8(u64::from(STATUS_OK))),
        ptr_off(dst_hi, in_ref, 1),
        call(unit, H_ZERO, vec![cp(dst_hi), c32(24)]),
        ptr_off(dst_lo, in_ref, 25),
        call(unit, H_U64_BE, vec![cp(pow10), cp(dst_lo)]),
    ]);
    body.extend(pack_desc(0, 33, p64, desc));
    b.build(1, "c_virtual_shares_for_decimals", U64, body)
}

fn build_fixed_getter(id: u64, name: &str, key_st: u64, klen: u64, vlen: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let (bad, unit) = (b.local(Ty::Bool), b.local(Ty::Unit));
    let [in_ref, key_p, dst] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let args = vec![cp(key_p), c32(klen), cp(dst), c32(vlen)];
    let mut body = require_len(1, 0, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        Statement::Store(u8_at(in_ref, c32(0)), c8(u64::from(STATUS_OK))),
        Statement::Assign(key_p, Rvalue::StaticPointer(key_st)),
        ptr_off(dst, in_ref, 1),
        call(unit, H_READ_OR_ZERO, args),
    ]);
    body.extend(pack_desc(0, 1 + vlen, p64, desc));
    b.build(id, name, U64, body)
}

fn build_max_rate_getter(klen: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(TY_BUF_U64, Vec::new())]);
    let (bad, unit) = (b.local(Ty::Bool), b.local(Ty::Unit));
    let [in_ref, key_p, le_buf, dst_hi, dst_lo] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let inner = vec![
        Statement::Assign(key_p, Rvalue::StaticPointer(ST_MR)),
        call(
            unit,
            H_READ_OR_ZERO,
            vec![cp(key_p), c32(klen), cp(le_buf), c32(8)],
        ),
        Statement::Store(u8_at(in_ref, c32(0)), c8(u64::from(STATUS_OK))),
        ptr_off(dst_hi, in_ref, 1),
        call(unit, H_ZERO, vec![cp(dst_hi), c32(24)]),
        ptr_off(dst_lo, in_ref, 25),
        call(unit, H_REV8, vec![cp(le_buf), cp(dst_lo)]),
    ];
    let mut body = require_len(1, 0, bad);
    body.push(raw_ptr(in_ref, 0));
    body.push(Statement::WithStorage(le_buf, Ty::Term(0), inner));
    body.extend(pack_desc(0, 33, p64, desc));
    b.build(4, "c_max_rate", U64, body)
}

fn build_set_total_assets(klen: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let [bad, hi_z] = b.locals(Ty::Bool);
    let [in_ref, key_p] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let unit = b.local(Ty::Unit);
    let ovf_arm = ret_status(0, in_ref, ERR_CAST_OVERFLOW, p64, desc);
    let mut body = require_len(1, 32, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        call(hi_z, H_IS_ZERO, vec![cp(in_ref), c32(16)]),
        cond(hi_z, Vec::new(), ovf_arm),
        Statement::Assign(key_p, Rvalue::StaticPointer(ST_TA)),
        call(
            unit,
            H_WRITE,
            vec![cp(key_p), c32(klen), cp(in_ref), c32(32)],
        ),
    ]);
    body.extend(ret_status(0, in_ref, STATUS_OK, p64, desc));
    b.build(9, "c_set_total_assets", U64, body)
}

fn build_set_last_update(klen: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], Vec::new());
    let (bad, unit) = (b.local(Ty::Bool), b.local(Ty::Unit));
    let [in_ref, key_p] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let mut body = require_len(1, 8, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        Statement::Assign(key_p, Rvalue::StaticPointer(ST_LU)),
        call(
            unit,
            H_WRITE,
            vec![cp(key_p), c32(klen), cp(in_ref), c32(8)],
        ),
    ]);
    body.extend(ret_status(0, in_ref, STATUS_OK, p64, desc));
    b.build(10, "c_set_last_update", U64, body)
}

fn build_set_max_rate(klen: u64) -> Function {
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(TY_BUF_U64, Vec::new())]);
    let [bad, ok] = b.locals(Ty::Bool);
    let [in_ref, lo_src, le_buf, key_p] = b.locals(Ty::RawPointer);
    let [p64, desc] = b.locals(U64);
    let unit = b.local(Ty::Unit);
    let hi_arm = ret_status(0, in_ref, ERR_MAX_RATE_TOO_HIGH, p64, desc);
    let inner = vec![
        ptr_off(lo_src, in_ref, 24),
        call(unit, H_REV8, vec![cp(lo_src), cp(le_buf)]),
        Statement::Assign(key_p, Rvalue::StaticPointer(ST_MR)),
        call(
            unit,
            H_WRITE,
            vec![cp(key_p), c32(klen), cp(le_buf), c32(8)],
        ),
    ];
    let mut body = require_len(1, 32, bad);
    body.extend([
        raw_ptr(in_ref, 0),
        call(ok, H_U256_LE, vec![cp(in_ref), c64(MAX_MAX_RATE_U64)]),
        cond(ok, Vec::new(), hi_arm),
        Statement::WithStorage(le_buf, Ty::Term(0), inner),
    ]);
    body.extend(ret_status(0, in_ref, STATUS_OK, p64, desc));
    b.build(11, "c_set_max_rate", U64, body)
}

struct FeeSetterSpec {
    id: u64,
    name: &'static str,
    write_key: u64,
    write_klen: u64,
    peer_key: u64,
    peer_klen: u64,
    max_fee: Option<u64>,
}

/// Shared builder for fee setters (`max_fee: Some`) and recipient setters (`max_fee: None`).
fn build_fee_or_recipient_setter(s: FeeSetterSpec) -> Function {
    let (in_len, peer_ty, peer_len) = match s.max_fee {
        Some(_) => (32u64, TY_BUF_ADDR, 20u64),
        None => (20u64, TY_BUF_U256, 32u64),
    };
    let mut b = FnBuilder::new(vec![U32, U32], vec![Term::Named(peer_ty, Vec::new())]);
    let [bad, bound_ok, r_err, in_z, peer_z] = b.locals(Ty::Bool);
    let [in_ref, peer_buf, peer_k, write_k] = b.locals(Ty::RawPointer);
    let (r_st, unit) = (b.local(U8), b.local(Ty::Unit));
    let [p64, desc] = b.locals(U64);

    let mut body = require_len(1, in_len, bad);
    body.push(raw_ptr(in_ref, 0));
    if let Some(limit) = s.max_fee {
        let hi_arm = ret_status(0, in_ref, ERR_FEE_TOO_HIGH, p64, desc);
        body.push(call(bound_ok, H_U256_LE, vec![cp(in_ref), c64(limit)]));
        body.push(cond(bound_ok, Vec::new(), hi_arm));
    }
    let (rcpt_p, rcpt_z, fee_p, fee_z) = if s.max_fee.is_some() {
        (peer_buf, peer_z, in_ref, in_z)
    } else {
        (in_ref, in_z, peer_buf, peer_z)
    };
    let sf_arm = ret_status(0, in_ref, ERR_STORAGE_FAILURE, p64, desc);
    let inv_arm = ret_status(0, in_ref, ERR_FEE_INVARIANT_BROKEN, p64, desc);
    let check_fee = vec![
        call(fee_z, H_IS_ZERO, vec![cp(fee_p), c32(32)]),
        cond(fee_z, Vec::new(), inv_arm),
    ];
    let rd_args = vec![cp(peer_k), c32(s.peer_klen), cp(peer_buf), c32(peer_len)];
    let wr_args = vec![cp(write_k), c32(s.write_klen), cp(in_ref), c32(in_len)];
    let inner = vec![
        Statement::Assign(peer_k, Rvalue::StaticPointer(s.peer_key)),
        call(r_st, H_READ_CHECKED, rd_args),
        bin(r_err, BinaryOp::Ne, U8, cp(r_st), c8(u64::from(STATUS_OK))),
        cond(r_err, sf_arm, Vec::new()),
        call(rcpt_z, H_IS_ZERO, vec![cp(rcpt_p), c32(20)]),
        cond(rcpt_z, check_fee, Vec::new()),
        Statement::Assign(write_k, Rvalue::StaticPointer(s.write_key)),
        call(unit, H_WRITE, wr_args),
    ];
    body.push(Statement::WithStorage(peer_buf, Ty::Term(0), inner));
    body.extend(ret_status(0, in_ref, STATUS_OK, p64, desc));
    b.build(s.id, s.name, U64, body)
}

// ============================================================================
// Lowering, validation, and VM execution harness
// ============================================================================

struct LoweredFeesSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    code_bytes: usize,
}

fn build_lowered_fees_slice() -> LoweredFeesSlice {
    let key_names = [
        "total_assets",
        "last_update",
        "max_rate",
        "performance_fee",
        "performance_fee_recipient",
        "management_fee",
        "management_fee_recipient",
    ];
    let keys: Vec<Vec<u8>> = key_names
        .iter()
        .map(|n| scalar_key(fees::MODULE, n))
        .collect();
    let mut declarations = vec![
        byte_buf_decl(TY_BUF_U256, "U256Buf", 32),
        byte_buf_decl(TY_BUF_ADDR, "AddrBuf", 20),
        byte_buf_decl(TY_BUF_U64, "U64Buf", 8),
    ];
    for (i, (name, bytes)) in key_names.iter().zip(&keys).enumerate() {
        let tid = TY_KEY_BASE + i as u64;
        let sid = ST_KEY_BASE + i as u64;
        let (t, s) = bytes_static_decls(tid, sid, &format!("k_{name}"), bytes);
        declarations.extend([t, s]);
    }
    let kl = |i: usize| keys[i].len() as u64;

    let mk = |id, name, wk, wi, pk, pi, max_fee| FeeSetterSpec {
        id,
        name,
        write_key: wk,
        write_klen: kl(wi),
        peer_key: pk,
        peer_klen: kl(pi),
        max_fee,
    };
    let set_pf = mk(
        12,
        "c_set_performance_fee",
        ST_PF,
        3,
        ST_PR,
        4,
        Some(MAX_PERFORMANCE_FEE_U64),
    );
    let set_pr = mk(
        13,
        "c_set_performance_fee_recipient",
        ST_PR,
        4,
        ST_PF,
        3,
        None,
    );
    let set_mf = mk(
        14,
        "c_set_management_fee",
        ST_MF,
        5,
        ST_MGR,
        6,
        Some(MAX_MANAGEMENT_FEE_U64),
    );
    let set_mgr = mk(
        15,
        "c_set_management_fee_recipient",
        ST_MGR,
        6,
        ST_MF,
        5,
        None,
    );

    let program = MirProgram {
        functions: vec![
            build_virtual_shares_entry(),
            build_fixed_getter(2, "c_total_assets", ST_TA, kl(0), 32),
            build_fixed_getter(3, "c_last_update", ST_LU, kl(1), 8),
            build_max_rate_getter(kl(2)),
            build_fixed_getter(5, "c_performance_fee", ST_PF, kl(3), 32),
            build_fixed_getter(6, "c_performance_fee_recipient", ST_PR, kl(4), 20),
            build_fixed_getter(7, "c_management_fee", ST_MF, kl(5), 32),
            build_fixed_getter(8, "c_management_fee_recipient", ST_MGR, kl(6), 20),
            build_set_total_assets(kl(0)),
            build_set_last_update(kl(1)),
            build_set_max_rate(kl(2)),
            build_fee_or_recipient_setter(set_pf),
            build_fee_or_recipient_setter(set_pr),
            build_fee_or_recipient_setter(set_mf),
            build_fee_or_recipient_setter(set_mgr),
            build_zero_bytes_helper(),
            build_bytes_is_zero_helper(),
            build_reverse_8_helper(),
            build_be_bytes_to_u64_helper(),
            build_u64_to_be_bytes_helper(),
            build_u256_le_u64_helper(),
            build_read_fixed_or_zero_helper(),
            build_read_fixed_checked_helper(),
            build_write_fixed_helper(),
        ],
        declarations,
        roots: (1..=15).collect(),
        target: TargetProfile::RATTLE_VM_V1,
    };

    let exports = [
        (0x8001, FN_VIRTUAL_SHARES, true),
        (0x8002, FN_TOTAL_ASSETS, true),
        (0x8003, FN_LAST_UPDATE, true),
        (0x8004, FN_MAX_RATE, true),
        (0x8005, FN_PERFORMANCE_FEE, true),
        (0x8006, FN_PERFORMANCE_FEE_RECIPIENT, true),
        (0x8007, FN_MANAGEMENT_FEE, true),
        (0x8008, FN_MANAGEMENT_FEE_RECIPIENT, true),
        (0x8009, FN_SET_TOTAL_ASSETS, false),
        (0x800A, FN_SET_LAST_UPDATE, false),
        (0x800B, FN_SET_MAX_RATE, false),
        (0x800C, FN_SET_PERFORMANCE_FEE, false),
        (0x800D, FN_SET_PERFORMANCE_FEE_RECIPIENT, false),
        (0x800E, FN_SET_MANAGEMENT_FEE, false),
        (0x800F, FN_SET_MANAGEMENT_FEE_RECIPIENT, false),
    ];
    let lowered = morpho_exports::lower(program, &exports);
    assert_eq!(lowered.entry_points.len(), 15);

    let bytecode = lowered.encode();
    let val = vm_interp::validate_bytecode(&bytecode).expect("validate_bytecode");
    vm_interp::validate_bytecode_manifest_free(&bytecode).expect("validate_manifest_free");
    for (sel, fidx, is_view) in exports {
        let got = resolve_export_selector(val.exports(), sel, is_view).unwrap();
        assert_eq!(got.func_idx, fidx);
        let opp = resolve_export_selector(val.exports(), sel, !is_view);
        assert_eq!(opp, Err(HostCode::BadSelector));
    }
    let program_id = canonical_bytecode_hash(&bytecode).expect("canonical bytecode hash");
    LoweredFeesSlice {
        bytecode,
        program_id,
        code_bytes: lowered.image.code.len(),
    }
}

fn decode_wire(b: &[u8]) -> VaultResult<&[u8]> {
    if b[0] == STATUS_OK {
        return Ok(&b[1..]);
    }
    assert_eq!(b.len(), 1);
    Err(match b[0] {
        ERR_CAST_OVERFLOW => VaultError::CastOverflow,
        ERR_MAX_RATE_TOO_HIGH => VaultError::MaxRateTooHigh,
        ERR_FEE_TOO_HIGH => VaultError::FeeTooHigh,
        ERR_FEE_INVARIANT_BROKEN => VaultError::FeeInvariantBroken,
        ERR_STORAGE_FAILURE => VaultError::StorageFailure,
        other => panic!("unexpected wire error tag {other}"),
    })
}

fn decode_u256(b: &[u8]) -> VaultResult<U256> {
    Ok(U256::from_be_bytes(
        decode_wire(b)?.try_into().expect("32B"),
    ))
}

fn run_vm(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    entry_fn: u32,
    raw_input: &[u8],
    budget: Gas,
) -> Result<(Vec<u8>, Gas), (ErrorCode, Gas)> {
    let mem = DEFAULT_MEMORY_SIZE_BYTES_V1;
    let mut interp = Interpreter::new_with_entry(bytecode, mem, budget, entry_fn, raw_input)
        .map_err(|e| (e.code(), 0))?;
    interp.gas = GasMeter::new(budget);
    match interp.run(host, u64::MAX) {
        Ok(ExitReason::Return(desc)) => {
            let out = copy_return_bytes_from_guest(desc, &interp.memory)
                .map_err(|_| (ErrorCode::OutOfBounds, interp.gas.consumed()))?;
            Ok((out, interp.gas.consumed()))
        }
        Err(RunError::Trap(e)) => Err((e.code(), interp.gas.consumed())),
        Err(RunError::StepLimit) => Err((ErrorCode::OutOfGas, interp.gas.consumed())),
    }
}

struct Harness {
    slice: LoweredFeesSlice,
    kv: Rc<RefCell<KvState>>,
}

impl Harness {
    fn host(&self, view: bool) -> NearHost<TestNearBackend> {
        let be = TestNearBackend {
            kv: self.kv.clone(),
        };
        NearHost::new(be, self.slice.program_id, view)
    }
    fn view(&self, f: u32, input: &[u8]) -> Vec<u8> {
        let mut h = self.host(true);
        run_vm(&self.slice.bytecode, &mut h, f, input, VM_GAS_BUDGET)
            .unwrap()
            .0
    }
    fn get_u256(&self, f: u32, input: &[u8]) -> U256 {
        decode_u256(&self.view(f, input)).unwrap()
    }
    fn get_u64(&self, f: u32) -> u64 {
        let b = self.view(f, &[]);
        u64::from_le_bytes(decode_wire(&b).unwrap().try_into().expect("8B"))
    }
    fn get_addr(&self, f: u32) -> Address {
        let b = self.view(f, &[]);
        decode_wire(&b).unwrap().try_into().expect("20B")
    }
    fn mutate(&self, f: u32, input: &[u8]) -> VaultResult<()> {
        let mut h = self.host(false);
        let (ret, _) = run_vm(&self.slice.bytecode, &mut h, f, input, VM_GAS_BUDGET).unwrap();
        let res = decode_wire(&ret).map(|p| assert!(p.is_empty()));
        if res.is_ok() {
            let mut cs = h.take_change_set(&ret);
            h.commit_storage_changes(&mut cs).expect("commit");
            h.finish_change_set(&cs);
        }
        res
    }
    fn set_u256(&self, f: u32, v: U256) -> VaultResult<()> {
        self.mutate(f, &v.to_be_bytes())
    }
    fn assert_getters_match(&self, o: &MemoryStorage) {
        assert_eq!(self.get_u256(FN_TOTAL_ASSETS, &[]), fees::total_assets(o));
        assert_eq!(self.get_u64(FN_LAST_UPDATE), fees::last_update(o));
        assert_eq!(self.get_u256(FN_MAX_RATE, &[]), fees::max_rate(o));
        assert_eq!(
            self.get_u256(FN_PERFORMANCE_FEE, &[]),
            fees::performance_fee(o)
        );
        assert_eq!(
            self.get_addr(FN_PERFORMANCE_FEE_RECIPIENT),
            fees::performance_fee_recipient(o)
        );
        assert_eq!(
            self.get_u256(FN_MANAGEMENT_FEE, &[]),
            fees::management_fee(o)
        );
        assert_eq!(
            self.get_addr(FN_MANAGEMENT_FEE_RECIPIENT),
            fees::management_fee_recipient(o)
        );
    }
}

// ============================================================================
// Stage-1 integration test
// ============================================================================

#[test]
fn morpho_fees_stage1_virtual_shares_config_oracle_malformed_and_gas() {
    assert_eq!(MAX_MAX_RATE, U256::from_u64(MAX_MAX_RATE_U64));
    assert_eq!(MAX_PERFORMANCE_FEE, U256::from_u64(MAX_PERFORMANCE_FEE_U64));
    assert_eq!(MAX_MANAGEMENT_FEE, U256::from_u64(MAX_MANAGEMENT_FEE_U64));

    let slice = build_lowered_fees_slice();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut kv_view = NamespacedKvView {
        kv: kv.clone(),
        program_id: slice.program_id,
    };
    let h = Harness {
        slice,
        kv: kv.clone(),
    };
    let mut oracle = MemoryStorage::default();

    // 1. `virtual_shares_for_decimals` parity across boundary decimals.
    for d in [0u8, 6, 8, 12, 18, 19, 255] {
        let got = h.get_u256(FN_VIRTUAL_SHARES, &[d]);
        assert_eq!(got, fees::virtual_shares_for_decimals(d), "decimals={d}");
    }

    // 2. Empty-store defaults match `rattle_morpho_v2::fees` oracle.
    h.assert_getters_match(&oracle);

    // 3. Config setters, bounds, and recipient invariants vs `rattle_morpho_v2::fees`.
    let mut ovf_b = [0u8; 32];
    ovf_b[15] = 1; // 2^128 > u128::MAX
    let ovf = U256::from_be_bytes(ovf_b);
    let ta = U256::from_u128(123_456_789_000_000_000_000_000u128);
    let lu = 1_700_000_123u64;
    let rate_hi = U256::from_u64(MAX_MAX_RATE_U64 + 1);
    let pf = U256::from_u64(100_000_000_000_000_000);
    let pf_hi = U256::from_u64(MAX_PERFORMANCE_FEE_U64 + 1);
    let mf = U256::from_u64(1_000_000_000);
    let mf_hi = U256::from_u64(MAX_MANAGEMENT_FEE_U64 + 1);

    assert_eq!(
        h.set_u256(FN_SET_TOTAL_ASSETS, ovf),
        fees::set_total_assets(&mut oracle, ovf)
    );
    assert_eq!(
        h.set_u256(FN_SET_TOTAL_ASSETS, ta),
        fees::set_total_assets(&mut oracle, ta)
    );
    assert_eq!(
        h.mutate(FN_SET_LAST_UPDATE, &lu.to_le_bytes()),
        fees::set_last_update(&mut oracle, lu)
    );
    assert_eq!(
        h.set_u256(FN_SET_MAX_RATE, rate_hi),
        fees::set_max_rate(&mut oracle, rate_hi)
    );
    assert_eq!(
        h.set_u256(FN_SET_MAX_RATE, MAX_MAX_RATE),
        fees::set_max_rate(&mut oracle, MAX_MAX_RATE)
    );

    assert_eq!(
        h.set_u256(FN_SET_PERFORMANCE_FEE, pf),
        fees::set_performance_fee(&mut oracle, pf)
    );
    assert_eq!(
        h.set_u256(FN_SET_PERFORMANCE_FEE, pf_hi),
        fees::set_performance_fee(&mut oracle, pf_hi)
    );
    let r = h.mutate(FN_SET_PERFORMANCE_FEE_RECIPIENT, &PERF_RECIPIENT);
    assert_eq!(
        r,
        fees::set_performance_fee_recipient(&mut oracle, PERF_RECIPIENT)
    );
    assert_eq!(
        h.set_u256(FN_SET_PERFORMANCE_FEE, pf),
        fees::set_performance_fee(&mut oracle, pf)
    );
    let r = h.mutate(FN_SET_PERFORMANCE_FEE_RECIPIENT, &ZERO_ADDRESS);
    assert_eq!(
        r,
        fees::set_performance_fee_recipient(&mut oracle, ZERO_ADDRESS)
    );

    assert_eq!(
        h.set_u256(FN_SET_MANAGEMENT_FEE, mf),
        fees::set_management_fee(&mut oracle, mf)
    );
    assert_eq!(
        h.set_u256(FN_SET_MANAGEMENT_FEE, mf_hi),
        fees::set_management_fee(&mut oracle, mf_hi)
    );
    let r = h.mutate(FN_SET_MANAGEMENT_FEE_RECIPIENT, &MGMT_RECIPIENT);
    assert_eq!(
        r,
        fees::set_management_fee_recipient(&mut oracle, MGMT_RECIPIENT)
    );
    assert_eq!(
        h.set_u256(FN_SET_MANAGEMENT_FEE, mf),
        fees::set_management_fee(&mut oracle, mf)
    );
    let r = h.mutate(FN_SET_MANAGEMENT_FEE_RECIPIENT, &ZERO_ADDRESS);
    assert_eq!(
        r,
        fees::set_management_fee_recipient(&mut oracle, ZERO_ADDRESS)
    );

    let oracle_map: BTreeMap<_, _> = oracle.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert_eq!(kv_view.snapshot_morpho(), oracle_map);
    h.assert_getters_match(&oracle);

    // 4. Cold vs warm gas metric on a shared NearHost (full 32B U256 storage read).
    let mut wh = h.host(true);
    let (cb, cold_gas) = run_vm(
        &h.slice.bytecode,
        &mut wh,
        FN_TOTAL_ASSETS,
        &[],
        VM_GAS_BUDGET,
    )
    .unwrap();
    let (wb, warm_gas) = run_vm(
        &h.slice.bytecode,
        &mut wh,
        FN_TOTAL_ASSETS,
        &[],
        VM_GAS_BUDGET,
    )
    .unwrap();
    assert_eq!(decode_u256(&cb).unwrap(), ta);
    assert_eq!(decode_u256(&wb).unwrap(), ta);
    let sched = GasSchedule::v1();
    let limits = ResourceLimits::default_limits();
    let kw = words32(scalar_key(fees::MODULE, "total_assets").len() as u64);
    let ow = words32(32 + limits.max_storage_value_bytes);
    let (cc, cw) = (sched.storage_read(false), sched.storage_read(true));
    let expected_delta = (cc.base + cc.per_32b_input * kw + cc.per_32b_output * ow)
        - (cw.base + cw.per_32b_input * kw + cw.per_32b_output * ow);
    assert_eq!(cold_gas - warm_gas, expected_delta);
    println!(
        "[morpho_fees_u256 stage1] rvm_bytes={} code_bytes={} total_assets_gas: cold={} warm={} delta={}",
        h.slice.bytecode.len(),
        h.slice.code_bytes,
        cold_gas,
        warm_gas,
        cold_gas - warm_gas,
    );

    // 5. Malformed 31-byte and 33-byte U256 storage slots:
    //    infallible getters return U256::ZERO; checked recipient setters fail with StorageFailure.
    let k_pf = scalar_key(fees::MODULE, "performance_fee");
    let k_mf = scalar_key(fees::MODULE, "management_fee");
    for (bad_len, byte) in [(31usize, 0xAAu8), (33usize, 0xBBu8)] {
        let corrupt = vec![byte; bad_len];
        for k in [&k_pf, &k_mf] {
            kv_view.put(k, &corrupt);
            oracle.put(k, &corrupt);
        }
        assert_eq!(h.get_u256(FN_PERFORMANCE_FEE, &[]), U256::ZERO);
        assert_eq!(fees::performance_fee(&oracle), U256::ZERO);
        assert_eq!(h.get_u256(FN_MANAGEMENT_FEE, &[]), U256::ZERO);
        assert_eq!(fees::management_fee(&oracle), U256::ZERO);
        let r_pf = h.mutate(FN_SET_PERFORMANCE_FEE_RECIPIENT, &PERF_RECIPIENT);
        assert_eq!(r_pf, Err(VaultError::StorageFailure));
        assert_eq!(
            fees::set_performance_fee_recipient(&mut oracle, PERF_RECIPIENT),
            Err(VaultError::StorageFailure)
        );
        let r_mf = h.mutate(FN_SET_MANAGEMENT_FEE_RECIPIENT, &MGMT_RECIPIENT);
        assert_eq!(r_mf, Err(VaultError::StorageFailure));
        assert_eq!(
            fees::set_management_fee_recipient(&mut oracle, MGMT_RECIPIENT),
            Err(VaultError::StorageFailure)
        );
    }
}

#[path = "support/morpho_install.rs"]
mod morpho_install;

pub(crate) fn fixture() -> (Vec<u8>, usize) {
    (build_lowered_fees_slice().bytecode, 15)
}

#[test]
fn independent_state_install_and_reload() {
    let (code, exports) = fixture();
    let manifest = morpho_install::manifest_for(&code, exports)
        .encode()
        .unwrap();
    morpho_install::round_trip(&code, &manifest, exports);
}
