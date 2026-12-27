//! Lowered MIR -> validated `.rvm` integration fixture for Morpho Vault V2
//! interest accrual (`rattle_morpho_v2::fees::{accrue_interest_view, accrue_interest}`).
//!
//! Lowers full-width U256 accrual (multi-adapter `realAssets` sum, max-rate
//! smoothing, performance & management fees, `MULDIV256` SYSCALL 11,
//! `share_token::create_shares`, `caps::first_total_assets` latch, and
//! `gates::can_receive_shares`) into validated `.rvm` bytecode executed via
//! `vm_interp::Interpreter` + `NearHost` + `GasMeter`. Native
//! `rattle_morpho_v2::fees` is oracle-only, never the execution path.
//!
//! Status note: tests lowered execution parity against the native
//! `rattle_morpho_v2::fees` reference only (unverified source, unverified runtime).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

#[path = "support/morpho_exports.rs"]
mod morpho_exports;
use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition,
};
use rattle_morpho_v2::fees::{
    self, AccrualViewV1, MAX_MANAGEMENT_FEE, MAX_MAX_RATE, MAX_PERFORMANCE_FEE, SECONDS_PER_YEAR,
};
use rattle_morpho_v2::gates::{self, GatePredicatePort};
use rattle_morpho_v2::mock_adapter::MockAdapterPort;
use rattle_morpho_v2::ports::{AdapterPort, AssetPort, MemoryAssetPort};
use rattle_morpho_v2::storage_codec::{
    array_key, map_key, put_bytes32, scalar_key, MemoryStorage, VaultStorage,
};
use rattle_morpho_v2::types::{Address, VaultError, VaultResult};
use rattle_morpho_v2::u256::{I256, U256};
use rattle_morpho_v2::{adapter, caps, share_token};
use rattle_near::abi_wire::{
    canonical_bytecode_hash, copy_return_bytes_from_guest, resolve_export_selector,
};
use rattle_near::near_host::{compute_mul_div_u256, NearHost, NearHostBackend};
use rattle_near::storage_keys::guest_storage_key;
use vm_exec_core::ExitReason;
use vm_gas::{GasMeter, GasSchedule};
use vm_interp::abi::HostCode;
use vm_interp::{Interpreter, RunError, DEFAULT_MEMORY_SIZE_BYTES_V1};
use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;
use vm_types::{Gas, ReadContextV1};

const VM_GAS_BUDGET: Gas = 6_000_000;
const ZERO_ADDR: Address = [0u8; 20];
const VAULT: Address = [0xAA; 20];
const DEPOSITOR: Address = [0x01; 20];
const PERF_RCPT: Address = [0x11; 20];
const MGMT_RCPT: Address = [0x22; 20];
const SHARED_RCPT: Address = [0x33; 20];
const ADAPTER_1: Address = [0xA1; 20];
const ADAPTER_2: Address = [0xA2; 20];
const GATE_ADDR: Address = [0xEE; 20];

// Disjoint host-port bridge (`b"mport\x01"`, disjoint from `b"mv2\x01"`).
const PORT_PFX: &[u8] = b"mport\x01";
const PORT_ASSET_INFO: u8 = 1; // 27B -> status[1] || decimals[1] || balance_be[32]
const PORT_ADP_REAL: u8 = 2; // 27B -> status[1] || real_assets_be[32]
const PORT_GATE_RS: u8 = 3; // 47B -> status[1] || allowed[1]

const ERR_OVF: u8 = 1;
const ERR_DIV0: u8 = 2;
const ERR_CAST: u8 = 3;
const ERR_ZERO_ADDR: u8 = 4;
const ERR_ADP: u8 = 5;
const ERR_STOR: u8 = 6;
const ERR_MAP: &[(u8, VaultError)] = &[
    (ERR_OVF, VaultError::ArithmeticOverflow),
    (ERR_DIV0, VaultError::DivisionByZero),
    (ERR_CAST, VaultError::CastOverflow),
    (ERR_ZERO_ADDR, VaultError::ZeroAddress),
    (ERR_ADP, VaultError::AdapterFailure),
    (ERR_STOR, VaultError::StorageFailure),
    (7, VaultError::InvalidInput),
];

// Root indices follow selector order.
const FN_ACCRUE_VIEW: u32 = 0;
const FN_ACCRUE: u32 = 1;

// MIR helper IDs (roots: 1..=2) and static/type bases.
const H_ZERO: u64 = 20;
const H_COPY: u64 = 21;
const H_IS_ZERO: u64 = 22;
const H_LE_U64: u64 = 23;
const H_U64_BE: u64 = 24;
const H_U256_ADD: u64 = 25;
const H_U256_SUB: u64 = 26;
const H_U256_LT: u64 = 27;
const H_READ_CHK: u64 = 28;
const H_MULDIV_DN: u64 = 29;
const H_GATE_CHK: u64 = 30;
const H_MINT: u64 = 31;
const H_VIEW_CORE: u64 = 32;

const TY_WS_BASE: u64 = 100; // 0=MulDiv(96), 1=Gate(52), 2=Mint(96), 3=View(448), 4=Entry(208)
const TY_ST_BASE: u64 = 110;
const ST_BASE: u64 = 210;
// Statics: 0=ta 1=lu 2=mr 3=pf 4=pr 5=mf 6=mgr 7=fta 8=alen 9=apfx 10=gate 11=sup 12=bpfx 13=ppfx 14=one 15=wad
const U8: Ty = Ty::Int(IntTy::U8);
const U32: Ty = Ty::Int(IntTy::U32);
const U64: Ty = Ty::Int(IntTy::U64);
const PTR: Ty = Ty::RawPointer;

// ============================================================================
// Staged host ports & deterministic NEAR test backend
// ============================================================================

struct SelectiveGatePort {
    denied: BTreeSet<Address>,
    fail: Option<VaultError>,
    calls: Cell<u64>,
}
impl SelectiveGatePort {
    fn new(denied: &[Address], fail: Option<VaultError>) -> Self {
        Self {
            denied: denied.iter().copied().collect(),
            fail,
            calls: Cell::new(0),
        }
    }
    fn allow_all() -> Self {
        Self::new(&[], None)
    }
}
impl GatePredicatePort for SelectiveGatePort {
    fn can_receive_shares(&self, _: Address, acct: Address) -> VaultResult<bool> {
        self.calls.set(self.calls.get() + 1);
        if let Some(e) = self.fail {
            return Err(e);
        }
        Ok(!self.denied.contains(&acct))
    }
    fn can_send_shares(&self, _: Address, _: Address) -> VaultResult<bool> {
        Ok(true)
    }
    fn can_receive_assets(&self, _: Address, _: Address) -> VaultResult<bool> {
        Ok(true)
    }
    fn can_send_assets(&self, _: Address, _: Address) -> VaultResult<bool> {
        Ok(true)
    }
}

fn enc_err(e: VaultError) -> u8 {
    ERR_MAP.iter().find(|(_, v)| *v == e).expect("err").0
}
fn dec_err(t: u8) -> VaultError {
    ERR_MAP.iter().find(|(k, _)| *k == t).expect("tag").1
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    muldiv_calls: u32,
    fail_writes: bool,
}

struct TestNearBackend<'a> {
    kv: Rc<RefCell<KvState>>,
    asset: &'a RefCell<MemoryAssetPort>,
    adapters: &'a MockAdapterPort,
    gate: &'a SelectiveGatePort,
}

fn port_word(res: VaultResult<U256>, extra: Option<u8>) -> Vec<u8> {
    let mut out = vec![0u8; 33 + usize::from(extra.is_some())];
    let off = if let Some(b) = extra {
        out[1] = b;
        2
    } else {
        1
    };
    match res {
        Ok(v) => out[off..off + 32].copy_from_slice(&v.to_be_bytes()),
        Err(e) => out[0] = enc_err(e),
    }
    out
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
                [PORT_ASSET_INFO, r @ ..] if r.len() == 20 => {
                    let a: Address = r.try_into().map_err(|_| ErrorCode::StorageFault)?;
                    let mut ap = self.asset.borrow_mut();
                    port_word(ap.balance_of(a), Some(ap.decimals()))
                }
                [PORT_ADP_REAL, r @ ..] if r.len() == 20 => {
                    let a: Address = r.try_into().map_err(|_| ErrorCode::StorageFault)?;
                    port_word(self.adapters.real_assets(a), None)
                }
                [PORT_GATE_RS, r @ ..] if r.len() == 40 => {
                    let g: Address = r[..20].try_into().map_err(|_| ErrorCode::StorageFault)?;
                    let a: Address = r[20..].try_into().map_err(|_| ErrorCode::StorageFault)?;
                    match self.gate.can_receive_shares(g, a) {
                        Ok(b) => vec![0, u8::from(b)],
                        Err(e) => vec![enc_err(e), 0],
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
        self.kv.borrow_mut().entries.remove(key);
        Ok(())
    }
    fn context(&mut self, _: u64) -> Result<ReadContextV1, ErrorCode> {
        Err(ErrorCode::ContextFault)
    }
    fn mul_div_u256(
        &mut self,
        a: &[u8; 32],
        y: &[u8; 32],
        d: &[u8; 32],
        ru: bool,
    ) -> Result<([u8; 32], u8), HostCode> {
        self.kv.borrow_mut().muldiv_calls += 1;
        compute_mul_div_u256(a, y, d, ru)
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
fn srd(d: u32, kp: u32, kl: u64, op: u32, ol: u64) -> Statement {
    sys(
        d,
        b"rattle_storage_read",
        &[cp(kp), k(U32, kl), cp(op), k(U32, ol)],
    )
}
fn swr(d: u32, kp: u32, kl: u64, vp: u32, vl: u64) -> Statement {
    sys(
        d,
        b"rattle_storage_write",
        &[cp(kp), k(U32, kl), cp(vp), k(U32, vl)],
    )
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
fn sptr(d: u32, i: u64) -> Statement {
    Statement::Assign(d, Rvalue::StaticPointer(ST_BASE + i))
}
fn copy(u: u32, d: u32, s: u32, n: u64) -> Statement {
    call(u, H_COPY, &[cp(d), cp(s), k(U32, n)])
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
#[allow(clippy::too_many_arguments)]
fn rd_chk(s: &mut Vec<Statement>, sp: u32, si: u64, kl: &[u64], d: u32, vl: u64, st: u32, ne: u32) {
    let n = kl[si as usize];
    s.extend([
        sptr(sp, si),
        call(st, H_READ_CHK, &[cp(sp), k(U32, n), cp(d), k(U32, vl)]),
    ]);
    ret_err(s, st, ne);
}
fn md(s: &mut Vec<Statement>, a: u32, y: u32, d: u32, o: u32, st: u32, ne: u32) {
    s.push(call(st, H_MULDIV_DN, &[cp(a), cp(y), cp(d), cp(o)]));
    ret_err(s, st, ne);
}
fn m256(s: &mut Vec<Statement>, h: u64, a: u32, b: u32, o: u32, ok: u32) {
    s.extend([
        call(ok, h, &[cp(a), cp(b), cp(o)]),
        cond(ok, Vec::new(), vec![ret8(ERR_OVF)]),
    ]);
}
fn u256_u64(s: &mut Vec<Statement>, u: u32, v: u32, dst: u32, lo: u32) {
    s.extend([
        zero(u, dst, 24),
        poff(lo, dst, 24),
        call(u, H_U64_BE, &[cp(v), cp(lo)]),
    ]);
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
// Primitive & domain MIR helpers (`h_*`)
// ============================================================================

fn build_u256_addsub(id: u64, name: &str, is_sub: bool) -> Function {
    let mut b = FnB::new(vec![PTR; 3], None);
    let [i, pos, c, av, bv, t1, t2, lo32, hi] = b.ls(U32);
    let [ab, bb, lo] = b.ls(U8);
    let [d, ok] = b.ls(Ty::Bool);
    let mut inn = vec![
        bin(pos, BinaryOp::Sub(Mode::Strict), U32, k(U32, 31), cp(i)),
        ld8(ab, 0, cp(pos)),
        ld8(bb, 1, cp(pos)),
        cast(av, U8, U32, cp(ab)),
        cast(bv, U8, U32, cp(bb)),
    ];
    if is_sub {
        // Branchless borrow: `t2 = (av + 256) - (bv + brw)`; `brw = 1 - (t2 >> 8)`.
        inn.extend([
            bin(t1, BinaryOp::Add(Mode::Strict), U32, cp(bv), cp(c)),
            bin(hi, BinaryOp::Add(Mode::Strict), U32, cp(av), k(U32, 256)),
            bin(t2, BinaryOp::Sub(Mode::Strict), U32, cp(hi), cp(t1)),
        ]);
    } else {
        inn.extend([
            bin(t1, BinaryOp::Add(Mode::Strict), U32, cp(av), cp(bv)),
            bin(t2, BinaryOp::Add(Mode::Strict), U32, cp(t1), cp(c)),
        ]);
    }
    inn.extend([
        bin(lo32, BinaryOp::BitAnd, U32, cp(t2), k(U32, 0xFF)),
        cast(lo, U32, U8, cp(lo32)),
        st8(2, cp(pos), cp(lo)),
        bin(hi, BinaryOp::Shr(Mode::Strict), U32, cp(t2), k(U32, 8)),
    ]);
    if is_sub {
        inn.push(bin(c, BinaryOp::Sub(Mode::Strict), U32, k(U32, 1), cp(hi)));
    } else {
        inn.push(Statement::Assign(c, Rvalue::Operand(cp(hi))));
    }
    let mut body = vec![Statement::Assign(c, Rvalue::Operand(k(U32, 0)))];
    body.extend(loop_u(i, d, U32, k(U32, 32), inn));
    body.extend([
        bin(ok, BinaryOp::Eq, U32, cp(c), k(U32, 0)),
        Statement::Return(cp(ok)),
    ]);
    b.build(id, name, Ty::Bool, body)
}

fn build_helpers(kl: &[u64]) -> Vec<Function> {
    let mut fns = Vec::new();
    let ur = || Statement::Return(k(Ty::Unit, 0));

    let mut b = FnB::new(vec![PTR, U32], None);
    let (i, d) = (b.l(U32), b.l(Ty::Bool));
    let mut body = loop_u(i, d, U32, cp(1), vec![st8(0, cp(i), k(U8, 0))]);
    body.push(ur());
    fns.push(b.build(H_ZERO, "h_zero", Ty::Unit, body));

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

    let mut b = FnB::new(vec![PTR], None);
    let [i, s32] = b.ls(U32);
    let [acc, b64, s64, sh] = b.ls(U64);
    let (d, v) = (b.l(Ty::Bool), b.l(U8));
    let inn = vec![
        ld8(v, 0, cp(i)),
        cast(b64, U8, U64, cp(v)),
        bin(s32, BinaryOp::Mul(Mode::Strict), U32, cp(i), k(U32, 8)),
        cast(s64, U32, U64, cp(s32)),
        bin(sh, BinaryOp::Shl(Mode::Strict), U64, cp(b64), cp(s64)),
        bin(acc, BinaryOp::BitOr, U64, cp(acc), cp(sh)),
    ];
    let mut body = vec![Statement::Assign(acc, Rvalue::Operand(k(U64, 0)))];
    body.extend(loop_u(i, d, U32, k(U32, 8), inn));
    body.push(Statement::Return(cp(acc)));
    fns.push(b.build(H_LE_U64, "h_le_u64", U64, body));

    let mut b = FnB::new(vec![U64, PTR], None);
    let [i, rev, s32] = b.ls(U32);
    let [s64, sh, m] = b.ls(U64);
    let (d, v) = (b.l(Ty::Bool), b.l(U8));
    let inn = vec![
        bin(rev, BinaryOp::Sub(Mode::Strict), U32, k(U32, 7), cp(i)),
        bin(s32, BinaryOp::Mul(Mode::Strict), U32, cp(rev), k(U32, 8)),
        cast(s64, U32, U64, cp(s32)),
        bin(sh, BinaryOp::Shr(Mode::Strict), U64, cp(0), cp(s64)),
        bin(m, BinaryOp::BitAnd, U64, cp(sh), k(U64, 0xFF)),
        cast(v, U64, U8, cp(m)),
        st8(1, cp(i), cp(v)),
    ];
    let mut body = loop_u(i, d, U32, k(U32, 8), inn);
    body.push(ur());
    fns.push(b.build(H_U64_BE, "h_u64_be", Ty::Unit, body));

    fns.push(build_u256_addsub(H_U256_ADD, "h_u256_add", false));
    fns.push(build_u256_addsub(H_U256_SUB, "h_u256_sub", true));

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

    let mut b = FnB::new(vec![PTR, U32, PTR, U32], None);
    let [desc, l64, want] = b.ls(U64);
    let [abs, bad] = b.ls(Ty::Bool);
    let u = b.l(Ty::Unit);
    let a_arm = vec![call(u, H_ZERO, &[cp(2), cp(3)]), ret8(0)];
    let body = vec![
        sys(desc, b"rattle_storage_read", &[cp(0), cp(1), cp(2), cp(3)]),
        bin(abs, BinaryOp::Eq, U64, cp(desc), k(U64, 0)),
        cond(abs, a_arm, Vec::new()),
        cast(l64, U32, U64, cp(3)),
        bin(want, BinaryOp::BitOr, U64, k(U64, 1u64 << 63), cp(l64)),
        bin(bad, BinaryOp::Ne, U64, cp(desc), cp(want)),
        bail(bad, ERR_STOR),
        ret8(0),
    ];
    fns.push(b.build(H_READ_CHK, "h_read_chk", U8, body));

    let mut b = FnB::new(vec![PTR; 4], Some(TY_WS_BASE));
    let [buf, py, pd] = b.ls(PTR);
    let (u, rc, eq) = (b.l(Ty::Unit), b.l(U64), b.l(Ty::Bool));
    let mut inn = vec![
        copy(u, buf, 0, 32),
        poff(py, buf, 32),
        copy(u, py, 1, 32),
        poff(pd, buf, 64),
        copy(u, pd, 2, 32),
        sys(
            rc,
            b"rattle_muldiv256",
            &[cp(buf), k(U32, 96), cp(3), k(U32, 0)],
        ),
    ];
    for (c, e) in [(0, 0), (1, ERR_DIV0), (2, ERR_OVF)] {
        inn.extend([bin(eq, BinaryOp::Eq, U64, cp(rc), k(U64, c)), bail(eq, e)]);
    }
    inn.push(ret8(ERR_ADP));
    let body = vec![Statement::WithStorage(buf, Ty::Term(0), inn), ret8(ERR_ADP)];
    fns.push(b.build(H_MULDIV_DN, "h_muldiv_dn", U8, body));

    let mut b = FnB::new(vec![PTR; 3], Some(TY_WS_BASE + 1));
    let [ws, pg, pa, pr, sp] = b.ls(PTR);
    let [pst, bv] = b.ls(U8);
    let [is_z, bad, ne] = b.ls(Ty::Bool);
    let (desc, u) = (b.l(U64), b.l(Ty::Unit));
    let mut inn = vec![
        call(is_z, H_IS_ZERO, &[cp(0), k(U32, 20)]),
        cond(is_z, vec![st8(2, k(U32, 0), k(U8, 1)), ret8(0)], Vec::new()),
        sptr(sp, 13),
        copy(u, ws, sp, 6),
        st8(ws, k(U32, 6), k(U8, u64::from(PORT_GATE_RS))),
        poff(pg, ws, 7),
        copy(u, pg, 0, 20),
        poff(pa, ws, 27),
        copy(u, pa, 1, 20),
        poff(pr, ws, 47),
        srd(desc, ws, 47, pr, 2),
        bin(bad, BinaryOp::Ne, U64, cp(desc), k(U64, (1u64 << 63) | 2)),
        bail(bad, ERR_ADP),
        ld8(pst, pr, k(U32, 0)),
    ];
    ret_err(&mut inn, pst, ne);
    inn.extend([ld8(bv, pr, k(U32, 1)), st8(2, k(U32, 0), cp(bv)), ret8(0)]);
    let body = vec![Statement::WithStorage(ws, Ty::Term(0), inn), ret8(0)];
    fns.push(b.build(H_GATE_CHK, "h_gate_chk", U8, body));

    let mut b = FnB::new(vec![PTR, PTR, PTR, U8], Some(TY_WS_BASE + 2));
    let [ws, pa, pbal, sp] = b.ls(PTR);
    let [is_z, ne, ok] = b.ls(Ty::Bool);
    let (st, u, w) = (b.l(U8), b.l(Ty::Unit), b.l(U64));
    let mut inn = vec![
        call(is_z, H_IS_ZERO, &[cp(0), k(U32, 20)]),
        bail(is_z, ERR_ZERO_ADDR),
        sptr(sp, 12),
        copy(u, ws, sp, 38),
        poff(pa, ws, 38),
        copy(u, pa, 0, 20),
        poff(pbal, ws, 64),
        call(st, H_READ_CHK, &[cp(ws), k(U32, 58), cp(pbal), k(U32, 32)]),
    ];
    ret_err(&mut inn, st, ne);
    ret_err(&mut inn, 3, ne);
    m256(&mut inn, H_U256_ADD, pbal, 1, pbal, ok);
    m256(&mut inn, H_U256_ADD, 2, 1, 2, ok);
    inn.extend([swr(w, ws, 58, pbal, 32), ret8(0)]);
    let body = vec![Statement::WithStorage(ws, Ty::Term(0), inn), ret8(0)];
    fns.push(b.build(H_MINT, "h_mint", U8, body));

    fns.push(build_view_core(kl));
    fns
}

/// `fn h_view_core(vault, now, out_176) -> u8` mirroring `fees::accrue_interest_view`.
fn build_view_core(kl: &[u64]) -> Function {
    let mut b = FnB::new(vec![PTR, U64, PTR], Some(TY_WS_BASE + 3));
    let ws = b.l(PTR);
    let p: [u32; 18] = b.ls(PTR);
    let [pel, preal, pta, ptb, pint, ppf, pmf, pnf, pu64, padp, pgate, pak, paki, ppk, ppka, ppr, ppr1, ppr2] =
        p;
    let o: [u32; 5] = b.ls(PTR);
    let [opfs, omfs, opr, omgr, osup] = o;
    let [sp, pone, pwad, lo] = b.ls(PTR);
    let [st, pst, dec, off, didx] = b.ls(U8);
    let [ne, flag, ok, done, gload] = b.ls(Ty::Bool);
    let [slu, el, cnt, idx, mr, pow10, desc] = b.ls(U64);
    let u = b.l(Ty::Unit);

    let ws_offs = [
        32, 64, 96, 128, 160, 192, 224, 256, 288, 296, 316, 336, 364, 372, 379, 399, 400, 401,
    ];
    let mut s: Vec<Statement> = p
        .into_iter()
        .zip(ws_offs)
        .map(|(l, x)| poff(l, ws, x))
        .collect();
    s.extend(
        o.into_iter()
            .zip([32, 64, 96, 116, 136])
            .map(|(l, x)| poff(l, 2, x)),
    );
    s.extend([
        sptr(pone, 14),
        sptr(pwad, 15),
        Statement::Assign(gload, Rvalue::Operand(k(Ty::Bool, 0))),
    ]);

    // 1. current_total_assets + 2. caps::first_total_assets short-circuit
    rd_chk(&mut s, sp, 0, kl, ws, 32, st, ne);
    let fta_nz = vec![
        st8(2, k(U32, 169), k(U8, 0)),
        copy(u, 2, ws, 32),
        zero(u, opfs, 64),
        ret8(0),
    ];
    let fta_ok = vec![
        call(flag, H_IS_ZERO, &[cp(pel), k(U32, 32)]),
        cond(flag, vec![st8(2, k(U32, 169), k(U8, 1))], fta_nz),
    ];
    s.extend([
        sptr(sp, 7),
        call(
            st,
            H_READ_CHK,
            &[cp(sp), k(U32, kl[7]), cp(pel), k(U32, 32)],
        ),
        st8(2, k(U32, 168), cp(st)),
        bin(ne, BinaryOp::Ne, U8, cp(st), k(U8, 0)),
        cond(ne, vec![st8(2, k(U32, 169), k(U8, 1))], fta_ok),
    ]);

    // 3. last_update & elapsed; 4. asset decimals + balance_of(vault)
    rd_chk(&mut s, sp, 1, kl, pu64, 8, st, ne);
    s.extend([
        call(slu, H_LE_U64, &[cp(pu64)]),
        bin(flag, BinaryOp::Lt, U64, cp(1), cp(slu)),
        bail(flag, ERR_OVF),
        bin(el, BinaryOp::Sub(Mode::Strict), U64, cp(1), cp(slu)),
    ]);
    u256_u64(&mut s, u, el, pel, lo);
    s.extend([
        sptr(sp, 13),
        copy(u, ppk, sp, 6),
        st8(ppk, k(U32, 6), k(U8, u64::from(PORT_ASSET_INFO))),
        copy(u, ppka, 0, 20),
        srd(desc, ppk, 27, ppr, 34),
        bin(flag, BinaryOp::Ne, U64, cp(desc), k(U64, (1u64 << 63) | 34)),
        bail(flag, ERR_ADP),
        ld8(pst, ppr, k(U32, 0)),
    ]);
    ret_err(&mut s, pst, ne);
    s.extend([
        ld8(dec, ppr, k(U32, 1)),
        copy(u, preal, ppr2, 32),
        // 5. adapters_len (infallible) + multi-adapter real_assets sum
        sptr(sp, 8),
        call(
            st,
            H_READ_CHK,
            &[cp(sp), k(U32, kl[8]), cp(pu64), k(U32, 8)],
        ),
        bin(ne, BinaryOp::Ne, U8, cp(st), k(U8, 0)),
        cond(ne, vec![zero(u, pu64, 8)], Vec::new()),
        call(cnt, H_LE_U64, &[cp(pu64)]),
        sptr(sp, 9),
        copy(u, pak, sp, 28),
        st8(ppk, k(U32, 6), k(U8, u64::from(PORT_ADP_REAL))),
    ]);
    let mut ai = vec![
        call(u, H_U64_BE, &[cp(idx), cp(paki)]),
        call(st, H_READ_CHK, &[cp(pak), k(U32, 36), cp(padp), k(U32, 20)]),
    ];
    ret_err(&mut ai, st, ne);
    ai.extend([
        copy(u, ppka, padp, 20),
        srd(desc, ppk, 27, ppr, 33),
        bin(flag, BinaryOp::Ne, U64, cp(desc), k(U64, (1u64 << 63) | 33)),
        bail(flag, ERR_ADP),
        ld8(pst, ppr, k(U32, 0)),
    ]);
    ret_err(&mut ai, pst, ne);
    m256(&mut ai, H_U256_ADD, preal, ppr1, preal, ok);
    s.extend(loop_u(idx, done, U64, cp(cnt), ai));

    // 6. max_rate smoothing -> new_total_assets & interest
    rd_chk(&mut s, sp, 2, kl, pu64, 8, st, ne);
    s.push(call(mr, H_LE_U64, &[cp(pu64)]));
    u256_u64(&mut s, u, mr, pta, lo);
    md(&mut s, ws, pel, pone, ptb, st, ne);
    md(&mut s, ptb, pta, pwad, ptb, st, ne);
    m256(&mut s, H_U256_ADD, ws, ptb, ptb, ok);
    s.extend([
        call(flag, H_U256_LT, &[cp(preal), cp(ptb)]),
        cond(flag, vec![copy(u, 2, preal, 32)], vec![copy(u, 2, ptb, 32)]),
        call(ok, H_U256_SUB, &[cp(2), cp(ws), cp(pint)]),
        cond(ok, Vec::new(), vec![zero(u, pint, 32)]),
    ]);

    // 7. Performance fee & 8. Management fee (cached receive_shares_gate)
    let gate_calc = |rcpt: u32, fp: u32, calc: Vec<Statement>| {
        let mut lg = Vec::new();
        rd_chk(&mut lg, sp, 10, kl, pgate, 20, st, ne);
        lg.push(Statement::Assign(gload, Rvalue::Operand(k(Ty::Bool, 1))));
        let mut g = vec![
            cond(gload, Vec::new(), lg),
            call(st, H_GATE_CHK, &[cp(pgate), cp(rcpt), cp(ppr)]),
        ];
        ret_err(&mut g, st, ne);
        g.extend([
            ld8(pst, ppr, k(U32, 0)),
            bin(flag, BinaryOp::Ne, U8, cp(pst), k(U8, 0)),
            cond(flag, calc, vec![zero(u, fp, 32)]),
        ]);
        vec![
            call(flag, H_IS_ZERO, &[cp(fp), k(U32, 32)]),
            cond(flag, Vec::new(), g),
        ]
    };

    rd_chk(&mut s, sp, 3, kl, ppf, 32, st, ne);
    rd_chk(&mut s, sp, 4, kl, opr, 20, st, ne);
    let mut pc = Vec::new();
    md(&mut pc, pint, ppf, pwad, ppf, st, ne);
    let p_nz = gate_calc(opr, ppf, pc);
    s.extend([
        call(flag, H_IS_ZERO, &[cp(pint), k(U32, 32)]),
        cond(flag, vec![zero(u, ppf, 32)], p_nz),
    ]);

    rd_chk(&mut s, sp, 5, kl, pmf, 32, st, ne);
    rd_chk(&mut s, sp, 6, kl, omgr, 20, st, ne);
    let mut mc = Vec::new();
    md(&mut mc, 2, pel, pone, pta, st, ne);
    md(&mut mc, pta, pmf, pwad, pmf, st, ne);
    let m_nz = gate_calc(omgr, pmf, mc);
    s.extend([
        bin(flag, BinaryOp::Eq, U64, cp(el), k(U64, 0)),
        cond(flag, vec![zero(u, pmf, 32)], m_nz),
    ]);

    // 9. new_total_assets_without_fees, total_supply, virtual_shares, fee shares
    m256(&mut s, H_U256_SUB, 2, ppf, pnf, ok);
    m256(&mut s, H_U256_SUB, pnf, pmf, pnf, ok);
    let pow_b = vec![
        bin(done, BinaryOp::Ge, U8, cp(didx), cp(off)),
        cond(done, vec![Statement::Exit(1)], Vec::new()),
        bin(
            pow10,
            BinaryOp::Mul(Mode::Strict),
            U64,
            cp(pow10),
            k(U64, 10),
        ),
        bin(didx, BinaryOp::Add(Mode::Strict), U8, cp(didx), k(U8, 1)),
    ];
    let sub18 = vec![bin(
        off,
        BinaryOp::Sub(Mode::Strict),
        U8,
        k(U8, 18),
        cp(dec),
    )];
    s.extend([
        sptr(sp, 11),
        call(
            st,
            H_READ_CHK,
            &[cp(sp), k(U32, kl[11]), cp(osup), k(U32, 32)],
        ),
        st8(2, k(U32, 170), cp(st)),
        bin(ne, BinaryOp::Ne, U8, cp(st), k(U8, 0)),
        cond(ne, vec![zero(u, osup, 32)], Vec::new()),
        bin(flag, BinaryOp::Lt, U8, cp(dec), k(U8, 18)),
        cond(
            flag,
            sub18,
            vec![Statement::Assign(off, Rvalue::Operand(k(U8, 0)))],
        ),
        Statement::Assign(pow10, Rvalue::Operand(k(U64, 1))),
        Statement::Assign(didx, Rvalue::Operand(k(U8, 0))),
        Statement::Block(vec![Statement::Loop(pow_b)]),
    ]);
    u256_u64(&mut s, u, pow10, ptb, lo);
    m256(&mut s, H_U256_ADD, osup, ptb, ptb, ok);
    m256(&mut s, H_U256_ADD, pnf, pone, pnf, ok);
    md(&mut s, ppf, ptb, pnf, opfs, st, ne);
    md(&mut s, pmf, ptb, pnf, omfs, st, ne);
    s.push(ret8(0));
    b.build(
        H_VIEW_CORE,
        "h_view_core",
        U8,
        vec![Statement::WithStorage(ws, Ty::Term(0), s), ret8(0)],
    )
}

/// Shared root builder for `c_accrue_interest_view` and `c_accrue_interest` (28B input).
fn build_entry(id: u64, name: &str, mutating: bool, kl: &[u64]) -> Function {
    let mut b = FnB::new(vec![U32, U32], Some(TY_WS_BASE + 4));
    let [in_r, in_p1, ws, p_now, p_out, p_pfs, p_mfs, p_pr, p_mgr, p_sup, sp] = b.ls(PTR);
    let [now, p64, desc, w] = b.ls(U64);
    let [bad, ne, flag, minted] = b.ls(Ty::Bool);
    let [st, fta_st, fta_z, sup_st] = b.ls(U8);
    let u = b.l(Ty::Unit);

    let pack = |len: u64| {
        vec![
            cast(p64, U32, U64, cp(0)),
            bin(desc, BinaryOp::BitOr, U64, cp(p64), k(U64, len << 32)),
            Statement::Return(cp(desc)),
        ]
    };
    let ret_e = |op: Operand| {
        let mut v = vec![st8(in_r, k(U32, 0), op)];
        v.extend(pack(1));
        v
    };
    let chk = |s: &mut Vec<Statement>, l: u32| {
        s.extend([
            bin(ne, BinaryOp::Ne, U8, cp(l), k(U8, 0)),
            cond(ne, ret_e(cp(l)), Vec::new()),
        ]);
    };
    let mut inn = vec![
        copy(u, ws, in_r, 28),
        poff(p_now, ws, 20),
        call(now, H_LE_U64, &[cp(p_now)]),
        poff(p_out, ws, 32),
        call(st, H_VIEW_CORE, &[cp(ws), cp(now), cp(p_out)]),
    ];
    chk(&mut inn, st);

    if mutating {
        let wr =
            |si: u64, src: u32, vl: u64| vec![sptr(sp, si), swr(w, sp, kl[si as usize], src, vl)];
        let ops = [
            (p_pfs, 32),
            (p_mfs, 64),
            (p_pr, 96),
            (p_mgr, 116),
            (p_sup, 136),
        ];
        inn.extend(ops.into_iter().map(|(l, o)| poff(l, p_out, o)));
        inn.extend([
            Statement::Assign(minted, Rvalue::Operand(k(Ty::Bool, 0))),
            call(flag, H_IS_ZERO, &[cp(p_out), k(U32, 16)]),
            cond(flag, Vec::new(), ret_e(k(U8, u64::from(ERR_CAST)))),
        ]);
        inn.extend(wr(0, p_out, 32));
        inn.push(ld8(fta_st, p_out, k(U32, 168)));
        chk(&mut inn, fta_st);
        let latch = vec![
            call(flag, H_IS_ZERO, &[cp(p_out), k(U32, 32)]),
            cond(flag, vec![], wr(7, p_out, 32)),
        ];
        inn.extend([
            ld8(fta_z, p_out, k(U32, 169)),
            bin(flag, BinaryOp::Ne, U8, cp(fta_z), k(U8, 0)),
            cond(flag, latch, Vec::new()),
            ld8(sup_st, p_out, k(U32, 170)),
        ]);
        for (sh, rc) in [(p_pfs, p_pr), (p_mfs, p_mgr)] {
            let mut m = vec![call(st, H_MINT, &[cp(rc), cp(sh), cp(p_sup), cp(sup_st)])];
            chk(&mut m, st);
            m.push(Statement::Assign(minted, Rvalue::Operand(k(Ty::Bool, 1))));
            inn.extend([
                call(flag, H_IS_ZERO, &[cp(sh), k(U32, 32)]),
                cond(flag, Vec::new(), m),
            ]);
        }
        inn.push(cond(minted, wr(11, p_sup, 32), Vec::new()));
        inn.extend(wr(1, p_now, 8));
    }

    inn.extend([
        st8(in_r, k(U32, 0), k(U8, 0)),
        poff(in_p1, in_r, 1),
        copy(u, in_p1, p_out, 96),
    ]);
    inn.extend(pack(97));
    let raw = Place {
        pointer: k(PTR, 0),
        ty: U8,
        projections: vec![Projection::Further(cp(0))],
    };
    let body = vec![
        bin(bad, BinaryOp::Ne, U32, cp(1), k(U32, 28)),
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

// ============================================================================
// Lowering, validation, and VM execution harness
// ============================================================================

struct LoweredSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    code_bytes: usize,
}

fn build_lowered_slice() -> LoweredSlice {
    let adp0 = array_key(adapter::MODULE, "adapters", 0);
    let bal0 = map_key(share_token::MODULE, "balance_of", &ZERO_ADDR);
    assert_eq!((adp0.len(), bal0.len()), (36, 58));

    let statics = [
        ("ta", scalar_key(fees::MODULE, "total_assets")),
        ("lu", scalar_key(fees::MODULE, "last_update")),
        ("mr", scalar_key(fees::MODULE, "max_rate")),
        ("pf", scalar_key(fees::MODULE, "performance_fee")),
        ("pr", scalar_key(fees::MODULE, "performance_fee_recipient")),
        ("mf", scalar_key(fees::MODULE, "management_fee")),
        ("mgr", scalar_key(fees::MODULE, "management_fee_recipient")),
        ("fta", scalar_key(caps::MODULE, "first_total_assets")),
        ("alen", scalar_key(adapter::MODULE, "adapters_len")),
        ("apfx", adp0[..28].to_vec()),
        ("grs", scalar_key(gates::MODULE, "receive_shares_gate")),
        ("sup", scalar_key(share_token::MODULE, "total_supply")),
        ("bpfx", bal0[..38].to_vec()),
        ("ppfx", PORT_PFX.to_vec()),
        ("one", U256::ONE.to_be_bytes().to_vec()),
        ("wad", U256::WAD.to_be_bytes().to_vec()),
    ];
    let kl: Vec<u64> = statics.iter().map(|(_, b)| b.len() as u64).collect();
    let ws_lens = [
        ("MulDiv", 96),
        ("Gate", 52),
        ("Mint", 96),
        ("View", 448),
        ("Entry", 208),
    ];
    let mut declarations: Vec<_> = ws_lens
        .iter()
        .enumerate()
        .map(|(i, (n, l))| buf_decl(TY_WS_BASE + i as u64, n, *l))
        .collect();
    for (i, (n, b)) in statics.iter().enumerate() {
        declarations.extend(static_decls(
            TY_ST_BASE + i as u64,
            ST_BASE + i as u64,
            n,
            b,
        ));
    }
    let mut functions = vec![
        build_entry(1, "c_accrue_interest", true, &kl),
        build_entry(2, "c_accrue_interest_view", false, &kl),
    ];
    functions.extend(build_helpers(&kl));

    let prog = MirProgram {
        functions,
        declarations,
        roots: vec![2, 1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let exports = [
        (0x8101u32, FN_ACCRUE_VIEW, true),
        (0x8102u32, FN_ACCRUE, false),
    ];
    let lowered = morpho_exports::lower(prog, &exports);
    assert_eq!(lowered.entry_points.len(), 2);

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
        code_bytes: lowered.image.code.len(),
        bytecode,
    }
}

fn dec_out(b: &[u8]) -> VaultResult<AccrualViewV1> {
    if b[0] != 0 {
        assert_eq!(b.len(), 1);
        return Err(dec_err(b[0]));
    }
    assert_eq!(b.len(), 97);
    Ok(AccrualViewV1 {
        new_total_assets: U256::from_be_bytes(b[1..33].try_into().unwrap()),
        performance_fee_shares: U256::from_be_bytes(b[33..65].try_into().unwrap()),
        management_fee_shares: U256::from_be_bytes(b[65..97].try_into().unwrap()),
    })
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

struct Harness<'s> {
    sl: &'s LoweredSlice,
    kv: Rc<RefCell<KvState>>,
    or: MemoryStorage,
}

impl<'s> Harness<'s> {
    fn new(sl: &'s LoweredSlice, or: MemoryStorage) -> Self {
        let h = Self {
            sl,
            kv: Rc::new(RefCell::new(KvState::default())),
            or,
        };
        h.sync();
        h
    }
    fn sync(&self) {
        let mut e = self.kv.borrow_mut();
        e.entries.clear();
        for (k, v) in self.or.iter() {
            e.entries
                .insert(guest_storage_key(&self.sl.program_id, k), v.clone());
        }
    }
    fn host<'a>(
        &self,
        asset: &'a RefCell<MemoryAssetPort>,
        adapters: &'a MockAdapterPort,
        gate: &'a SelectiveGatePort,
        view: bool,
    ) -> NearHost<TestNearBackend<'a>> {
        let be = TestNearBackend {
            kv: self.kv.clone(),
            asset,
            adapters,
            gate,
        };
        NearHost::new(be, self.sl.program_id, view)
    }
    fn snap(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let pfx = [&[0x01][..], &self.sl.program_id, b"mv2\x01"].concat();
        self.kv
            .borrow()
            .entries
            .iter()
            .filter(|(k, _)| k.starts_with(&pfx))
            .map(|(k, v)| (k[33..].to_vec(), v.clone()))
            .collect()
    }
    fn inp(now: u64) -> [u8; 28] {
        let mut o = [0u8; 28];
        o[..20].copy_from_slice(&VAULT);
        o[20..28].copy_from_slice(&now.to_le_bytes());
        o
    }
    fn exec(
        &mut self,
        mutating: bool,
        a: &RefCell<MemoryAssetPort>,
        adp: &MockAdapterPort,
        g: &SelectiveGatePort,
        now: u64,
    ) -> VaultResult<AccrualViewV1> {
        let before = self.snap();
        let mut h = self.host(a, adp, g, !mutating);
        let f = if mutating { FN_ACCRUE } else { FN_ACCRUE_VIEW };
        let (ret, _) =
            run_vm(&self.sl.bytecode, &mut h, f, &Self::inp(now), VM_GAS_BUDGET).unwrap();
        let vm = dec_out(&ret);
        if mutating && vm.is_ok() {
            let mut cs = h.take_change_set(&ret);
            h.commit_storage_changes(&mut cs).expect("commit");
            h.finish_change_set(&cs);
        } else {
            assert_eq!(self.snap(), before);
        }
        let or = if mutating {
            fees::accrue_interest(&mut self.or, &mut *a.borrow_mut(), adp, g, VAULT, now)
        } else {
            fees::accrue_interest_view(&self.or, &mut *a.borrow_mut(), adp, g, VAULT, now)
        };
        let om: BTreeMap<_, _> = self
            .or
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assert_eq!(vm, or);
        assert_eq!(self.snap(), om);
        vm
    }
}

fn u(v: u64) -> U256 {
    U256::from_u64(v)
}
fn limbs(l: [u64; 4]) -> U256 {
    let mut o = [0u8; 32];
    for (i, w) in l.iter().enumerate() {
        o[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
    }
    U256::from_be_bytes(o)
}
fn asset(dec: u8, amt: U256) -> RefCell<MemoryAssetPort> {
    let mut a = MemoryAssetPort::new(dec);
    if !amt.is_zero() {
        a.mint(VAULT, amt).unwrap();
    }
    RefCell::new(a)
}
fn adps(items: &[(Address, U256)]) -> MockAdapterPort {
    let mut m = MockAdapterPort::new();
    for &(addr, real) in items {
        m.configure_adapter(addr, vec![], real, I256::ZERO).unwrap();
    }
    m
}
fn base_store(ta: U256, lu: u64, mr: U256, sup: U256) -> MemoryStorage {
    let mut s = MemoryStorage::new();
    fees::initialize(&mut s, ta, lu, mr).unwrap();
    if !sup.is_zero() {
        share_token::create_shares(&mut s, DEPOSITOR, sup).unwrap();
    }
    s
}
fn set_pf(s: &mut MemoryStorage, r: Address, f: U256) {
    fees::set_performance_fee_recipient(s, r).unwrap();
    fees::set_performance_fee(s, f).unwrap();
}
fn set_mf(s: &mut MemoryStorage, r: Address, f: U256) {
    fees::set_management_fee_recipient(s, r).unwrap();
    fees::set_management_fee(s, f).unwrap();
}

// ============================================================================
// End-to-end Morpho accrual integration suite
// ============================================================================

#[test]
fn morpho_fees_accrual_u256_end_to_end_oracle_parity_and_gas() {
    let sl = build_lowered_slice();
    let ok = SelectiveGatePort::allow_all();
    let no_adp = MockAdapterPort::new();
    let ten = U256::WAD.checked_div(u(10)).unwrap();
    let twenty = U256::WAD.checked_div(u(5)).unwrap();
    let yr = SECONDS_PER_YEAR;
    let ovf = Err(VaultError::ArithmeticOverflow);

    // 1. Zero-elapsed donations, reversed timestamps (unchanged storage), and zero-elapsed losses.
    let mut s1 = base_store(u(1_000_000), 500, MAX_MAX_RATE, u(1_000_000));
    set_pf(&mut s1, PERF_RCPT, MAX_PERFORMANCE_FEE);
    set_mf(&mut s1, MGMT_RCPT, MAX_MANAGEMENT_FEE);
    adapter::add_adapter(&mut s1, ADAPTER_1).unwrap();
    let mut h1 = Harness::new(&sl, s1);
    let a1 = asset(18, u(200_000));
    let mut ap1 = adps(&[(ADAPTER_1, u(1_300_000))]);
    assert_eq!(
        h1.exec(false, &a1, &ap1, &ok, 500)
            .unwrap()
            .new_total_assets,
        u(1_000_000)
    );
    assert_eq!(h1.exec(false, &a1, &ap1, &ok, 499), ovf);
    assert_eq!(h1.exec(true, &a1, &ap1, &ok, 499), ovf);
    ap1.set_real_assets(ADAPTER_1, u(600_000)).unwrap();
    let lv = h1.exec(true, &a1, &ap1, &ok, 500).unwrap();
    assert_eq!(
        (lv.new_total_assets, lv.performance_fee_shares),
        (u(800_000), U256::ZERO)
    );
    assert_eq!(caps::first_total_assets(&h1.or), u(800_000));

    // 2. Max-rate clipping across two adapters (realAssets sum) + full-width U256 (>2^64 & >2^192).
    let mut s2 = base_store(u(1_000_000), 1_000, U256::ZERO, u(1_000_000));
    set_pf(&mut s2, PERF_RCPT, ten);
    adapter::add_adapter(&mut s2, ADAPTER_1).unwrap();
    adapter::add_adapter(&mut s2, ADAPTER_2).unwrap();
    let mut h2 = Harness::new(&sl, s2);
    let a2 = asset(18, u(100_000));
    let ap2 = adps(&[(ADAPTER_1, u(700_000)), (ADAPTER_2, u(700_000))]);
    assert_eq!(
        h2.exec(false, &a2, &ap2, &ok, 1_100)
            .unwrap()
            .new_total_assets,
        u(1_000_000)
    );
    fees::set_max_rate(&mut h2.or, u(10_000_000_000)).unwrap();
    h2.sync();
    let v2 = h2.exec(false, &a2, &ap2, &ok, 10_001_000).unwrap();
    assert_eq!(h2.exec(true, &a2, &ap2, &ok, 10_001_000).unwrap(), v2);
    assert_eq!(
        (v2.new_total_assets, v2.performance_fee_shares),
        (u(1_100_000), u(9_174))
    );

    let big_ta = limbs([0, 0, 5, 0xFFFF_FFFF_FFFF_0000]);
    let big_sup = limbs([3, u64::MAX, 0x1234_5678_9ABC_DEF0, 0xFFFF_FFFF_FFFF_F000]);
    let mut sb = base_store(big_ta, 1_000, MAX_MAX_RATE, big_sup);
    set_pf(&mut sb, PERF_RCPT, twenty);
    set_mf(&mut sb, MGMT_RCPT, MAX_MANAGEMENT_FEE);
    adapter::add_adapter(&mut sb, ADAPTER_1).unwrap();
    adapter::add_adapter(&mut sb, ADAPTER_2).unwrap();
    let mut hb = Harness::new(&sl, sb);
    let ab = asset(6, limbs([0, 0, 1, 100]));
    let w = limbs([0, 0, 3, 50_000]);
    let apb = adps(&[(ADAPTER_1, w), (ADAPTER_2, w)]);
    let md0 = hb.kv.borrow().muldiv_calls;
    let rb = hb.exec(true, &ab, &apb, &ok, 1_000 + yr).unwrap();
    assert!(rb.performance_fee_shares > u(u64::MAX) && rb.management_fee_shares > u(u64::MAX));
    assert!(hb.kv.borrow().muldiv_calls >= md0 + 6);

    // 3. Threshold rounding at decimal boundaries (6, 18, 24 decimals).
    let mut s6 = base_store(u(1_000), 100, MAX_MAX_RATE, u(1_000_000_000_000_000));
    set_pf(&mut s6, PERF_RCPT, ten);
    let mut h6 = Harness::new(&sl, s6);
    let a6 = asset(6, u(1_009));
    let now3 = 100 + yr;
    let dust = h6.exec(false, &a6, &no_adp, &ok, now3).unwrap();
    assert_eq!(dust.performance_fee_shares, U256::ZERO);
    a6.borrow_mut().mint(VAULT, U256::ONE).unwrap();
    let thr = h6
        .exec(false, &a6, &no_adp, &ok, now3)
        .unwrap()
        .performance_fee_shares;
    let dn = U256::ONE
        .mul_div_down(u(1_001_000_000_000_000), u(1_010))
        .unwrap();
    let up = U256::ONE
        .mul_div_up(u(1_001_000_000_000_000), u(1_010))
        .unwrap();
    assert_eq!(thr, dn);
    assert!(thr < up);
    for dec in [18u8, 24u8] {
        let mut sd = base_store(u(1_000_000), 100, MAX_MAX_RATE, u(1_000_000));
        set_pf(&mut sd, PERF_RCPT, MAX_PERFORMANCE_FEE);
        let mut hd = Harness::new(&sl, sd);
        let ad = asset(dec, u(1_500_001));
        assert_eq!(
            hd.exec(true, &ad, &no_adp, &ok, now3)
                .unwrap()
                .performance_fee_shares,
            u(199_999)
        );
    }

    // 4. Management fees during losses (+ 21-year >100% underflow rollback).
    let mut s4 = base_store(u(1_000_000), 1_000, MAX_MAX_RATE, u(1_000_000));
    set_pf(&mut s4, SHARED_RCPT, MAX_PERFORMANCE_FEE);
    set_mf(&mut s4, SHARED_RCPT, MAX_MANAGEMENT_FEE);
    let mut h4 = Harness::new(&sl, s4);
    let al = asset(18, u(500_000));
    let l4 = h4.exec(true, &al, &no_adp, &ok, 1_000 + yr).unwrap();
    assert_eq!(
        (l4.new_total_assets, l4.performance_fee_shares),
        (u(500_000), U256::ZERO)
    );
    assert!(l4.management_fee_shares > U256::ZERO);
    let mut stale = base_store(u(1_000_000), 0, MAX_MAX_RATE, U256::ZERO);
    set_mf(&mut stale, SHARED_RCPT, MAX_MANAGEMENT_FEE);
    assert_eq!(
        Harness::new(&sl, stale).exec(true, &al, &no_adp, &ok, 21 * yr),
        ovf
    );

    // 5. Same & separate recipients, caps latch short-circuit, and gate recipient denial.
    let now5 = 1_000 + yr;
    let a5 = asset(18, u(1_200_000));
    let mut s_same = base_store(u(1_000_000), 1_000, MAX_MAX_RATE, u(1_000_000));
    set_pf(&mut s_same, SHARED_RCPT, twenty);
    set_mf(&mut s_same, SHARED_RCPT, MAX_MANAGEMENT_FEE);
    let mut h_same = Harness::new(&sl, s_same);
    let rs = h_same.exec(true, &a5, &no_adp, &ok, now5).unwrap();
    let sum = rs
        .performance_fee_shares
        .checked_add(rs.management_fee_shares)
        .unwrap();
    assert!(rs.performance_fee_shares > U256::ZERO && rs.management_fee_shares > U256::ZERO);
    assert_eq!(share_token::balance_of(&h_same.or, SHARED_RCPT), sum);

    let mut base5 = base_store(u(1_000_000), 1_000, MAX_MAX_RATE, u(1_000_000));
    set_pf(&mut base5, PERF_RCPT, twenty);
    set_mf(&mut base5, MGMT_RCPT, MAX_MANAGEMENT_FEE);
    gates::set_receive_shares_gate(&mut base5, GATE_ADDR).unwrap();
    let mut h_sep = Harness::new(&sl, base5.clone());
    let r_sep = h_sep.exec(true, &a5, &no_adp, &ok, now5).unwrap();
    assert_eq!(
        share_token::balance_of(&h_sep.or, PERF_RCPT),
        r_sep.performance_fee_shares
    );
    assert_eq!(
        share_token::balance_of(&h_sep.or, MGMT_RCPT),
        r_sep.management_fee_shares
    );
    assert_eq!(caps::first_total_assets(&h_sep.or), u(1_200_000));

    let fg = SelectiveGatePort::new(&[], Some(VaultError::AdapterFailure));
    let sc = h_sep.exec(true, &a5, &no_adp, &fg, now5 + yr).unwrap();
    assert_eq!(
        (
            sc.performance_fee_shares,
            sc.management_fee_shares,
            fg.calls.get()
        ),
        (U256::ZERO, U256::ZERO, 0)
    );

    let mut hz = Harness::new(&sl, base_store(U256::ZERO, 100, MAX_MAX_RATE, U256::ZERO));
    let az = asset(18, U256::ZERO);
    assert_eq!(
        hz.exec(true, &az, &no_adp, &ok, 200)
            .unwrap()
            .new_total_assets,
        U256::ZERO
    );
    assert_eq!(caps::first_total_assets(&hz.or), U256::ZERO);

    let gate_cases = [
        (&[PERF_RCPT][..], false, true),
        (&[MGMT_RCPT][..], true, false),
        (&[PERF_RCPT, MGMT_RCPT][..], false, false),
    ];
    for (denied, ep, em) in gate_cases {
        let mut hg = Harness::new(&sl, base5.clone());
        let gp = SelectiveGatePort::new(denied, None);
        let r = hg.exec(true, &a5, &no_adp, &gp, now5).unwrap();
        assert_eq!(
            (
                !r.performance_fee_shares.is_zero(),
                !r.management_fee_shares.is_zero()
            ),
            (ep, em)
        );
    }
    let adp_err = Err(VaultError::AdapterFailure);
    assert_eq!(
        Harness::new(&sl, base5).exec(true, &a5, &no_adp, &fg, now5),
        adp_err
    );

    // 6. Malformed storage, atomic rollback boundaries, and hostile VM/host boundaries.
    let mut sa = base_store(u(1_000), 100, MAX_MAX_RATE, U256::ZERO);
    adapter::add_adapter(&mut sa, ADAPTER_1).unwrap();
    assert_eq!(
        Harness::new(&sl, sa).exec(true, &a5, &no_adp, &ok, 200),
        adp_err
    );

    let u128_max = U256::from_u128(u128::MAX);
    let mut hu = Harness::new(&sl, base_store(u128_max, 0, MAX_MAX_RATE, U256::ZERO));
    let a_over = asset(18, u128_max.checked_add(u(1_000)).unwrap());
    assert!(
        hu.exec(false, &a_over, &no_adp, &ok, yr)
            .unwrap()
            .new_total_assets
            > u128_max
    );
    assert_eq!(
        hu.exec(true, &a_over, &no_adp, &ok, yr),
        Err(VaultError::CastOverflow)
    );

    let mut so = base_store(u(1_000_000), 1_000, MAX_MAX_RATE, u(1_000_000));
    set_pf(&mut so, PERF_RCPT, ten);
    set_mf(&mut so, MGMT_RCPT, MAX_MANAGEMENT_FEE);
    let mk = map_key(share_token::MODULE, "balance_of", &MGMT_RCPT);
    put_bytes32(&mut so, &mk, U256::MAX.to_be_bytes()).unwrap();
    assert_eq!(
        Harness::new(&sl, so).exec(true, &a5, &no_adp, &ok, now5),
        ovf
    );

    let stor_err = Err(VaultError::StorageFailure);
    let mut sb = base_store(u(1_000_000), 1_000, MAX_MAX_RATE, u(1_000_000));
    sb.put(&scalar_key(fees::MODULE, "total_assets"), &[0xFF; 31]);
    assert_eq!(
        Harness::new(&sl, sb).exec(false, &a5, &no_adp, &ok, 2_000),
        stor_err
    );

    let mut sf = base_store(u(1_000_000), 1_000, MAX_MAX_RATE, u(1_000_000));
    sf.put(&scalar_key(caps::MODULE, "first_total_assets"), &[0xEE; 33]);
    let mut hf = Harness::new(&sl, sf);
    assert!(hf.exec(false, &a5, &no_adp, &ok, 2_000).is_ok());
    assert_eq!(hf.exec(true, &a5, &no_adp, &ok, 2_000), stor_err);

    let hh = Harness::new(
        &sl,
        base_store(u(1_000_000), 1_000, MAX_MAX_RATE, u(1_000_000)),
    );
    let snap = hh.snap();
    let inp6 = Harness::inp(2_000);
    let mut vh = hh.host(&a5, &no_adp, &ok, true);
    let e1 = run_vm(
        &sl.bytecode,
        &mut vh,
        FN_ACCRUE_VIEW,
        &[0u8; 27],
        VM_GAS_BUDGET,
    );
    let e2 = run_vm(&sl.bytecode, &mut vh, FN_ACCRUE, &inp6, VM_GAS_BUDGET);
    assert_eq!(
        (e1.unwrap_err().0, e2.unwrap_err().0),
        (ErrorCode::UserAbort, ErrorCode::ReadOnlyMode)
    );
    let mut mh = hh.host(&a5, &no_adp, &ok, false);
    let e3 = run_vm(&sl.bytecode, &mut mh, FN_ACCRUE, &inp6, 120_000);
    assert_eq!(e3.unwrap_err().0, ErrorCode::OutOfGas);
    assert_eq!(hh.snap(), snap);
    hh.kv.borrow_mut().fail_writes = true;
    let mut fh = hh.host(&a5, &no_adp, &ok, false);
    let (ret, _) = run_vm(&sl.bytecode, &mut fh, FN_ACCRUE, &inp6, VM_GAS_BUDGET).unwrap();
    let mut cs = fh.take_change_set(&ret);
    assert_eq!(
        fh.commit_storage_changes(&mut cs),
        Err(ErrorCode::StorageFault)
    );
    assert_eq!(hh.snap(), snap);

    // 7. Cold vs warm gas metric print on a shared NearHost (view & accrue + MULDIV256).
    let mut s7 = base_store(u(1_000_000), 1_000, MAX_MAX_RATE, u(1_000_000));
    set_pf(&mut s7, PERF_RCPT, ten);
    let h7 = Harness::new(&sl, s7);
    let inp7 = Harness::inp(now5);

    let mut sv = h7.host(&a5, &no_adp, &ok, true);
    let (cb, cold_v) = run_vm(&sl.bytecode, &mut sv, FN_ACCRUE_VIEW, &inp7, VM_GAS_BUDGET).unwrap();
    let (wb, warm_v) = run_vm(&sl.bytecode, &mut sv, FN_ACCRUE_VIEW, &inp7, VM_GAS_BUDGET).unwrap();
    assert_eq!(dec_out(&cb), dec_out(&wb));
    assert!(warm_v < cold_v);

    let mut cm = h7.host(&a5, &no_adp, &ok, false);
    let (_, cold_a) = run_vm(&sl.bytecode, &mut cm, FN_ACCRUE, &inp7, VM_GAS_BUDGET).unwrap();
    let mut wm = h7.host(&a5, &no_adp, &ok, false);
    let _ = run_vm(&sl.bytecode, &mut wm, FN_ACCRUE_VIEW, &inp7, VM_GAS_BUDGET).unwrap();
    let (_, warm_a) = run_vm(&sl.bytecode, &mut wm, FN_ACCRUE, &inp7, VM_GAS_BUDGET).unwrap();
    assert!(warm_a < cold_a);

    let sched = GasSchedule::v1();
    let md_e = sched.syscall(v1::MULDIV256).expect("muldiv256 schedule");
    let md_gas = sched.syscall_dispatch_base() + md_e.base + md_e.per_32b_input * 3;
    println!(
        "[morpho_fees_accrual_u256] rvm_bytes={} code_bytes={} view_gas: cold={} warm={} delta={} accrue_gas: cold={} warm={} delta={} muldiv256_gas={} muldiv_calls={}",
        sl.bytecode.len(), sl.code_bytes, cold_v, warm_v, cold_v - warm_v,
        cold_a, warm_a, cold_a - warm_a, md_gas, h7.kv.borrow().muldiv_calls,
    );
}

#[path = "support/morpho_install.rs"]
mod morpho_install;

pub(crate) fn fixture() -> (Vec<u8>, usize) {
    (build_lowered_slice().bytecode, 2)
}

#[test]
fn independent_state_install_and_reload() {
    let (code, exports) = fixture();
    let manifest = morpho_install::manifest_for(&code, exports)
        .encode()
        .unwrap();
    morpho_install::round_trip(&code, &manifest, exports);
}
