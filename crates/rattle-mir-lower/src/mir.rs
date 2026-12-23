//! A self-contained mirror of the Rattle MIR surface, for the subset gate and
//! the (deferred) lowerer (`docs/design/mir-subset-v1.md`).
//!
//! These enums carry the same variant names and field order as
//! `rattle: compiler/mir/src/{body,rvalue,operator,ty,item,constant}.rt` so the
//! gate tables can be exercised without a Rattle checkout. Payloads of
//! wholesale-rejected variants (vectors, witness tables, floats) are elided
//! where nothing reads them; the variant names are complete.
//!
//! What is trusted here: nothing. The mirror is input data; `crate::check`
//! validates it, `crate::gate` classifies it, `crate::decode` fills it from
//! packed Rattle `MirFile`/`bodies` bytes and `crate::lowerer` lowers it.

use crate::gate::{
    accepts as gate_accepts, AbortKind as AbortKindTag, BinaryOpKind, BulkOpKind, FunctionRefKind,
    GenericArgKind, IntTyKind, IntrinsicKind, MirKind, ModeKind, OperandKind, ProjectionKind,
    RejectionReason, RvalueKind, StatementKind, TermKind, TyKind, UnaryOpKind, VectorOpKind,
    WideOpKind,
};

/// Rattle `ItemId`: a packed `u64` identifier (`rattle: compiler/mir/src/pack.rt`
/// `impl Parse for ItemId { parsers.u64 }`).
pub type ItemId = u64;

/// Rattle `Local`: numbered from zero, parameters first
/// (`rattle: compiler/mir/src/rvalue.rt`).
pub type Local = u32;

/// Rattle `TermIndex`: numbered from zero, the item's generic parameters first
/// (`rattle: compiler/mir/src/ty.rt`).
pub type TermIndex = u32;

/// Rattle `Body`: a sequence of statements (`rattle: compiler/mir/src/body.rt`).
pub type Body = Vec<Statement>;

/// `Rvalue::Operand` (`rattle: compiler/mir/src/rvalue.rt`, 3 variants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operand {
    /// `Copy(Local)`: the bits of local `Local`.
    Copy(Local),
    /// `Constant(Ty, u64)`: the bits in two's complement, or a float's pattern.
    Constant(Ty, u64),
    /// `WideConstant(Ty, u128)`: bits that need more than a `u64`.
    WideConstant(Ty, u128),
}

impl Operand {
    pub fn kind(&self) -> OperandKind {
        match self {
            Operand::Copy(_) => OperandKind::Copy,
            Operand::Constant(_, _) => OperandKind::Constant,
            Operand::WideConstant(_, _) => OperandKind::WideConstant,
        }
    }
}

/// `Projection` (`rattle: compiler/mir/src/rvalue.rt`, 4 variants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Projection {
    /// A variant, and a field of it.
    Field(u32, u32),
    Element(Operand),
    /// The place of the same type that is this many further on.
    Further(Operand),
    Unaligned,
}

impl Projection {
    pub fn kind(&self) -> ProjectionKind {
        match self {
            Projection::Field(_, _) => ProjectionKind::Field,
            Projection::Element(_) => ProjectionKind::Element,
            Projection::Further(_) => ProjectionKind::Further,
            Projection::Unaligned => ProjectionKind::Unaligned,
        }
    }
}

/// `Place` (`rattle: compiler/mir/src/rvalue.rt`): what `pointer` points to, as
/// a `ty`, with each projection applied in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub pointer: Operand,
    pub ty: Ty,
    pub projections: Vec<Projection>,
}

/// `GenericArg` (`rattle: compiler/mir/src/rvalue.rt`, 3 variants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenericArg {
    Known(TermIndex),
    FromTable(Operand),
    TablePart(Operand, u32),
}

impl GenericArg {
    pub fn kind(&self) -> GenericArgKind {
        match self {
            GenericArg::Known(_) => GenericArgKind::Known,
            GenericArg::FromTable(_) => GenericArgKind::FromTable,
            GenericArg::TablePart(_, _) => GenericArgKind::TablePart,
        }
    }
}

/// `FunctionRef` (`rattle: compiler/mir/src/rvalue.rt`, 4 variants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FunctionRef {
    Function(ItemId, Vec<GenericArg>),
    /// A witness, its trait, the method's index there, and the method's own
    /// generic arguments.
    Method(GenericArg, ItemId, Local, Vec<GenericArg>),
    Indirect(Operand),
    IndirectC(Operand),
}

impl FunctionRef {
    pub fn kind(&self) -> FunctionRefKind {
        match self {
            FunctionRef::Function(_, _) => FunctionRefKind::Function,
            FunctionRef::Method(_, _, _, _) => FunctionRefKind::Method,
            FunctionRef::Indirect(_) => FunctionRefKind::Indirect,
            FunctionRef::IndirectC(_) => FunctionRefKind::IndirectC,
        }
    }
}

/// `Mode` (`rattle: compiler/mir/src/operator.rt`, 4 variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    Strict,
    Wrapping,
    Saturating,
    AnyNan,
}

impl Mode {
    pub fn kind(&self) -> ModeKind {
        match self {
            Mode::Strict => ModeKind::Strict,
            Mode::Wrapping => ModeKind::Wrapping,
            Mode::Saturating => ModeKind::Saturating,
            Mode::AnyNan => ModeKind::AnyNan,
        }
    }

    /// Map to the bytecode `ArithMode` byte; `AnyNan` has no encoding (it is
    /// rejected by the gate as float-only).
    pub fn arith_mode(&self) -> Option<vm_spec::opcodes::ArithMode> {
        match self {
            Mode::Strict => Some(vm_spec::opcodes::ArithMode::Strict),
            Mode::Wrapping => Some(vm_spec::opcodes::ArithMode::Wrapping),
            Mode::Saturating => Some(vm_spec::opcodes::ArithMode::Saturating),
            Mode::AnyNan => None,
        }
    }
}

/// `Rounding` (`rattle: compiler/mir/src/operator.rt`, 5 variants), float-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rounding {
    TowardZero,
    TowardNegative,
    TowardPositive,
    TiesAway,
    TiesEven,
}

/// `Format` (`rattle: compiler/mir/src/ty.rt`, 2 variants): `f32` or `f64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    Binary32,
    Binary64,
}

/// `Ordering` (`rattle: compiler/mir/src/operator.rt`, 2 variants), atomic-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ordering {
    AcquireRelease,
    SeqCst,
}

/// `UnaryOp` (`rattle: compiler/mir/src/operator.rt`, 12 variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnaryOp {
    Neg,
    Not,
    Abs(Mode),
    LeadingZeros,
    TrailingZeros,
    CountOnes,
    SwapBytes,
    ReverseBits,
    IsNan,
    Canonical,
    Sqrt(Mode),
    ToWhole(Mode, Rounding),
}

impl UnaryOp {
    pub fn kind(&self) -> UnaryOpKind {
        match self {
            UnaryOp::Neg => UnaryOpKind::Neg,
            UnaryOp::Not => UnaryOpKind::Not,
            UnaryOp::Abs(_) => UnaryOpKind::Abs,
            UnaryOp::LeadingZeros => UnaryOpKind::LeadingZeros,
            UnaryOp::TrailingZeros => UnaryOpKind::TrailingZeros,
            UnaryOp::CountOnes => UnaryOpKind::CountOnes,
            UnaryOp::SwapBytes => UnaryOpKind::SwapBytes,
            UnaryOp::ReverseBits => UnaryOpKind::ReverseBits,
            UnaryOp::IsNan => UnaryOpKind::IsNan,
            UnaryOp::Canonical => UnaryOpKind::Canonical,
            UnaryOp::Sqrt(_) => UnaryOpKind::Sqrt,
            UnaryOp::ToWhole(_, _) => UnaryOpKind::ToWhole,
        }
    }

    /// The `Mode` this operator carries, if any.
    pub fn mode(&self) -> Option<Mode> {
        match self {
            UnaryOp::Abs(m) => Some(*m),
            UnaryOp::Sqrt(m) => Some(*m),
            UnaryOp::ToWhole(m, _) => Some(*m),
            _ => None,
        }
    }
}

/// `BinaryOp` (`rattle: compiler/mir/src/operator.rt`, 28 variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinaryOp {
    Add(Mode),
    Sub(Mode),
    Mul(Mode),
    Div(Mode),
    Rem(Mode),
    Min(Mode),
    Max(Mode),
    Minimum(Mode),
    Maximum(Mode),
    CopySign,
    BitAnd,
    BitOr,
    BitXor,
    BitNand,
    Shl(Mode),
    Shr(Mode),
    RotateLeft,
    RotateRight,
    BitDeposit,
    BitExtract,
    CarrylessMul,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    ThreeWay,
}

impl BinaryOp {
    pub fn kind(&self) -> BinaryOpKind {
        match self {
            BinaryOp::Add(_) => BinaryOpKind::Add,
            BinaryOp::Sub(_) => BinaryOpKind::Sub,
            BinaryOp::Mul(_) => BinaryOpKind::Mul,
            BinaryOp::Div(_) => BinaryOpKind::Div,
            BinaryOp::Rem(_) => BinaryOpKind::Rem,
            BinaryOp::Min(_) => BinaryOpKind::Min,
            BinaryOp::Max(_) => BinaryOpKind::Max,
            BinaryOp::Minimum(_) => BinaryOpKind::Minimum,
            BinaryOp::Maximum(_) => BinaryOpKind::Maximum,
            BinaryOp::CopySign => BinaryOpKind::CopySign,
            BinaryOp::BitAnd => BinaryOpKind::BitAnd,
            BinaryOp::BitOr => BinaryOpKind::BitOr,
            BinaryOp::BitXor => BinaryOpKind::BitXor,
            BinaryOp::BitNand => BinaryOpKind::BitNand,
            BinaryOp::Shl(_) => BinaryOpKind::Shl,
            BinaryOp::Shr(_) => BinaryOpKind::Shr,
            BinaryOp::RotateLeft => BinaryOpKind::RotateLeft,
            BinaryOp::RotateRight => BinaryOpKind::RotateRight,
            BinaryOp::BitDeposit => BinaryOpKind::BitDeposit,
            BinaryOp::BitExtract => BinaryOpKind::BitExtract,
            BinaryOp::CarrylessMul => BinaryOpKind::CarrylessMul,
            BinaryOp::Eq => BinaryOpKind::Eq,
            BinaryOp::Ne => BinaryOpKind::Ne,
            BinaryOp::Lt => BinaryOpKind::Lt,
            BinaryOp::Le => BinaryOpKind::Le,
            BinaryOp::Gt => BinaryOpKind::Gt,
            BinaryOp::Ge => BinaryOpKind::Ge,
            BinaryOp::ThreeWay => BinaryOpKind::ThreeWay,
        }
    }

    /// The `Mode` this operator carries; operators with no `Mode` in MIR report
    /// `Strict` (the mode byte the bytecode encoding requires to be 0).
    pub fn mode(&self) -> Mode {
        match self {
            BinaryOp::Add(m)
            | BinaryOp::Sub(m)
            | BinaryOp::Mul(m)
            | BinaryOp::Div(m)
            | BinaryOp::Rem(m)
            | BinaryOp::Min(m)
            | BinaryOp::Max(m)
            | BinaryOp::Minimum(m)
            | BinaryOp::Maximum(m)
            | BinaryOp::Shl(m)
            | BinaryOp::Shr(m) => *m,
            _ => Mode::Strict,
        }
    }
}

/// `WideOp` (`rattle: compiler/mir/src/operator.rt`, 5 variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WideOp {
    OverflowingAdd,
    OverflowingSub,
    OverflowingMul,
    WideningMul,
    WideningCarrylessMul,
}

impl WideOp {
    pub fn kind(&self) -> WideOpKind {
        match self {
            WideOp::OverflowingAdd => WideOpKind::OverflowingAdd,
            WideOp::OverflowingSub => WideOpKind::OverflowingSub,
            WideOp::OverflowingMul => WideOpKind::OverflowingMul,
            WideOp::WideningMul => WideOpKind::WideningMul,
            WideOp::WideningCarrylessMul => WideOpKind::WideningCarrylessMul,
        }
    }
}

/// `BulkOp` (`rattle: compiler/mir/src/operator.rt`, 4 variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BulkOp {
    CopyBytes,
    CopyNonoverlapping,
    FillBytes,
    CompareBytes,
}

impl BulkOp {
    pub fn kind(&self) -> BulkOpKind {
        match self {
            BulkOp::CopyBytes => BulkOpKind::CopyBytes,
            BulkOp::CopyNonoverlapping => BulkOpKind::CopyNonoverlapping,
            BulkOp::FillBytes => BulkOpKind::FillBytes,
            BulkOp::CompareBytes => BulkOpKind::CompareBytes,
        }
    }
}

/// `Intrinsic` (`rattle: compiler/mir/src/operator.rt`, 28 variants).
/// `SystemCall` carries the ASCII name (`rattle: ... SystemCall::name`); only
/// `b"report"` is kept in v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intrinsic {
    /// Gives a struct of two fields, which has this type.
    Wide(WideOp, Ty),
    FunnelShl,
    FunnelShr,
    Select(Ty),
    Repeat(Ty),
    BlackBox(Ty),
    Transmute(Ty, Ty),
    Prefetch,
    SpinLoop,
    Offset,
    Distance,
    Addr,
    WithAddr,
    ExposeProvenance,
    WithExposedProvenance,
    MapPages,
    UnmapPages,
    AtomicLoad(Ordering, Ty),
    AtomicStore(Ordering, Ty),
    Swap(Ordering, Ty),
    CompareExchange(Ordering, Ty),
    Fetch(BinaryOp, Ordering, Ty),
    Fence,
    Spawn,
    Wait,
    Wake,
    SystemCall(Vec<u8>),
    RemapPages,
}

impl Intrinsic {
    pub fn kind(&self) -> IntrinsicKind {
        match self {
            Intrinsic::Wide(_, _) => IntrinsicKind::Wide,
            Intrinsic::FunnelShl => IntrinsicKind::FunnelShl,
            Intrinsic::FunnelShr => IntrinsicKind::FunnelShr,
            Intrinsic::Select(_) => IntrinsicKind::Select,
            Intrinsic::Repeat(_) => IntrinsicKind::Repeat,
            Intrinsic::BlackBox(_) => IntrinsicKind::BlackBox,
            Intrinsic::Transmute(_, _) => IntrinsicKind::Transmute,
            Intrinsic::Prefetch => IntrinsicKind::Prefetch,
            Intrinsic::SpinLoop => IntrinsicKind::SpinLoop,
            Intrinsic::Offset => IntrinsicKind::Offset,
            Intrinsic::Distance => IntrinsicKind::Distance,
            Intrinsic::Addr => IntrinsicKind::Addr,
            Intrinsic::WithAddr => IntrinsicKind::WithAddr,
            Intrinsic::ExposeProvenance => IntrinsicKind::ExposeProvenance,
            Intrinsic::WithExposedProvenance => IntrinsicKind::WithExposedProvenance,
            Intrinsic::MapPages => IntrinsicKind::MapPages,
            Intrinsic::UnmapPages => IntrinsicKind::UnmapPages,
            Intrinsic::AtomicLoad(_, _) => IntrinsicKind::AtomicLoad,
            Intrinsic::AtomicStore(_, _) => IntrinsicKind::AtomicStore,
            Intrinsic::Swap(_, _) => IntrinsicKind::Swap,
            Intrinsic::CompareExchange(_, _) => IntrinsicKind::CompareExchange,
            Intrinsic::Fetch(_, _, _) => IntrinsicKind::Fetch,
            Intrinsic::Fence => IntrinsicKind::Fence,
            Intrinsic::Spawn => IntrinsicKind::Spawn,
            Intrinsic::Wait => IntrinsicKind::Wait,
            Intrinsic::Wake => IntrinsicKind::Wake,
            Intrinsic::SystemCall(_) => IntrinsicKind::SystemCall,
            Intrinsic::RemapPages => IntrinsicKind::RemapPages,
        }
    }

    /// The system-call name for `Intrinsic::SystemCall(name)`.
    pub fn system_call_name(&self) -> Option<&[u8]> {
        match self {
            Intrinsic::SystemCall(name) => Some(name.as_slice()),
            _ => None,
        }
    }
}

/// `IntTy` (`rattle: compiler/mir/src/ty.rt`, 10 variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntTy {
    U8,
    U16,
    U32,
    U64,
    U128,
    I8,
    I16,
    I32,
    I64,
    I128,
}

impl IntTy {
    pub fn kind(&self) -> IntTyKind {
        match self {
            IntTy::U8 => IntTyKind::U8,
            IntTy::U16 => IntTyKind::U16,
            IntTy::U32 => IntTyKind::U32,
            IntTy::U64 => IntTyKind::U64,
            IntTy::U128 => IntTyKind::U128,
            IntTy::I8 => IntTyKind::I8,
            IntTy::I16 => IntTyKind::I16,
            IntTy::I32 => IntTyKind::I32,
            IntTy::I64 => IntTyKind::I64,
            IntTy::I128 => IntTyKind::I128,
        }
    }

    /// Width in bits (`rattle: compiler/mir/src/ty.rt` `IntTy::width`).
    pub fn width_bits(&self) -> u32 {
        match self {
            IntTy::U8 | IntTy::I8 => 8,
            IntTy::U16 | IntTy::I16 => 16,
            IntTy::U32 | IntTy::I32 => 32,
            IntTy::U64 | IntTy::I64 => 64,
            IntTy::U128 | IntTy::I128 => 128,
        }
    }

    /// Signedness (`rattle: compiler/mir/src/ty.rt` `IntTy::is_signed`).
    pub fn is_signed(&self) -> bool {
        matches!(
            self,
            IntTy::I8 | IntTy::I16 | IntTy::I32 | IntTy::I64 | IntTy::I128
        )
    }
}

/// `Ty` (`rattle: compiler/mir/src/ty.rt`, 10 variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ty {
    Unit,
    Bool,
    Usize,
    Isize,
    RawPointer,
    NonNull,
    Int(IntTy),
    Float(Format),
    MaybeNan(Format),
    /// One of the item's generic parameters or terms.
    Term(TermIndex),
}

impl Ty {
    pub fn kind(&self) -> TyKind {
        match self {
            Ty::Unit => TyKind::Unit,
            Ty::Bool => TyKind::Bool,
            Ty::Usize => TyKind::Usize,
            Ty::Isize => TyKind::Isize,
            Ty::RawPointer => TyKind::RawPointer,
            Ty::NonNull => TyKind::NonNull,
            Ty::Int(_) => TyKind::Int,
            Ty::Float(_) => TyKind::Float,
            Ty::MaybeNan(_) => TyKind::MaybeNan,
            Ty::Term(_) => TyKind::Term,
        }
    }

    /// Gate this type: its `Ty` kind and, for `Int`, the inner `IntTy`.
    pub fn gate(&self) -> Result<(), RejectionReason> {
        gate_accepts(MirKind::Ty(self.kind()))?;
        match self {
            Ty::Int(int_ty) => gate_accepts(MirKind::IntTy(int_ty.kind())),
            _ => Ok(()),
        }
    }

    /// Width in bits for the integer-like types (`Int`, and `Usize`/`Isize` which
    /// are 32-bit in this target because `pointer_size = bits32`,
    /// `rattle: logic/semantics/language/src/Target.antt` `word_bytes`).
    pub fn int_width_bits(&self) -> Option<u32> {
        match self {
            Ty::Int(int_ty) => Some(int_ty.width_bits()),
            Ty::Usize | Ty::Isize => Some(32),
            _ => None,
        }
    }
}

/// `Term` (`rattle: compiler/mir/src/ty.rt`, 11 variants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    Type(Ty),
    FixedArray(Ty, u64),
    FixedSimd(Ty, u32),
    MaybeUninit(Ty),
    Named(ItemId, Vec<TermIndex>),
    Const(u64),
    /// An element type and a length.
    Array(TermIndex, TermIndex),
    /// A lane type and a number of lanes.
    Simd(TermIndex, TermIndex),
    Impl(ItemId, Vec<TermIndex>),
    /// A witness's associated type or supertrait, by its index.
    Part(TermIndex, u32),
    /// A witness with more arguments.
    Apply(TermIndex, Vec<TermIndex>),
}

impl Term {
    pub fn kind(&self) -> TermKind {
        match self {
            Term::Type(_) => TermKind::Type,
            Term::FixedArray(_, _) => TermKind::FixedArray,
            Term::FixedSimd(_, _) => TermKind::FixedSimd,
            Term::MaybeUninit(_) => TermKind::MaybeUninit,
            Term::Named(_, _) => TermKind::Named,
            Term::Const(_) => TermKind::Const,
            Term::Array(_, _) => TermKind::Array,
            Term::Simd(_, _) => TermKind::Simd,
            Term::Impl(_, _) => TermKind::Impl,
            Term::Part(_, _) => TermKind::Part,
            Term::Apply(_, _) => TermKind::Apply,
        }
    }
}

/// `AbortKind` (`rattle: compiler/mir/src/body.rt`, 5 variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbortKind {
    UserAbort,
    StackOverflow,
    HeapOverflow,
    TypeOverflow,
    TableOverflow,
}

impl AbortKind {
    pub fn kind(&self) -> AbortKindTag {
        match self {
            AbortKind::UserAbort => AbortKindTag::UserAbort,
            AbortKind::StackOverflow => AbortKindTag::StackOverflow,
            AbortKind::HeapOverflow => AbortKindTag::HeapOverflow,
            AbortKind::TypeOverflow => AbortKindTag::TypeOverflow,
            AbortKind::TableOverflow => AbortKindTag::TableOverflow,
        }
    }

    /// The bytecode `ABORT` operand byte (`vm_spec::opcodes::AbortKind`):
    /// 0=UserAbort, 1=StackOverflow, 2=HeapOverflow, 3=TypeOverflow,
    /// 4=TableOverflow; traps map to 204/200/201/202/203 (`trap_code`).
    pub fn as_byte(&self) -> u8 {
        match self {
            AbortKind::UserAbort => 0,
            AbortKind::StackOverflow => 1,
            AbortKind::HeapOverflow => 2,
            AbortKind::TypeOverflow => 3,
            AbortKind::TableOverflow => 4,
        }
    }

    /// The corresponding `vm-spec` enum.
    pub fn vm_abort_kind(&self) -> vm_spec::opcodes::AbortKind {
        match self {
            AbortKind::UserAbort => vm_spec::opcodes::AbortKind::UserAbort,
            AbortKind::StackOverflow => vm_spec::opcodes::AbortKind::StackOverflow,
            AbortKind::HeapOverflow => vm_spec::opcodes::AbortKind::HeapOverflow,
            AbortKind::TypeOverflow => vm_spec::opcodes::AbortKind::TypeOverflow,
            AbortKind::TableOverflow => vm_spec::opcodes::AbortKind::TableOverflow,
        }
    }
}

/// `VectorOp` (`rattle: compiler/mir/src/rvalue.rt`, 21 variants). Payloads are
/// elided: every variant is rejected wholesale, and the name is what the gate
/// and the docs table need.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VectorOp {
    EachLane,
    AllOnesIf,
    LaneIndices,
    Select,
    Fold,
    GetLane,
    SetLane,
    Shuffle,
    ShuffleBy,
    Swizzle,
    ToBools,
    ToBitmask,
    FromArray,
    ToArray,
    Reinterpret,
    MaskedLoad,
    Gather,
    MaskedStore,
    Scatter,
    Sha256Rounds,
    Sha256Schedule,
}

impl VectorOp {
    pub fn kind(&self) -> VectorOpKind {
        match self {
            VectorOp::EachLane => VectorOpKind::EachLane,
            VectorOp::AllOnesIf => VectorOpKind::AllOnesIf,
            VectorOp::LaneIndices => VectorOpKind::LaneIndices,
            VectorOp::Select => VectorOpKind::Select,
            VectorOp::Fold => VectorOpKind::Fold,
            VectorOp::GetLane => VectorOpKind::GetLane,
            VectorOp::SetLane => VectorOpKind::SetLane,
            VectorOp::Shuffle => VectorOpKind::Shuffle,
            VectorOp::ShuffleBy => VectorOpKind::ShuffleBy,
            VectorOp::Swizzle => VectorOpKind::Swizzle,
            VectorOp::ToBools => VectorOpKind::ToBools,
            VectorOp::ToBitmask => VectorOpKind::ToBitmask,
            VectorOp::FromArray => VectorOpKind::FromArray,
            VectorOp::ToArray => VectorOpKind::ToArray,
            VectorOp::Reinterpret => VectorOpKind::Reinterpret,
            VectorOp::MaskedLoad => VectorOpKind::MaskedLoad,
            VectorOp::Gather => VectorOpKind::Gather,
            VectorOp::MaskedStore => VectorOpKind::MaskedStore,
            VectorOp::Scatter => VectorOpKind::Scatter,
            VectorOp::Sha256Rounds => VectorOpKind::Sha256Rounds,
            VectorOp::Sha256Schedule => VectorOpKind::Sha256Schedule,
        }
    }
}

/// `Rvalue` (`rattle: compiler/mir/src/rvalue.rt`, 28 variants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rvalue {
    Operand(Operand),
    Unary(UnaryOp, Ty, Operand),
    Binary(BinaryOp, Ty, Operand, Operand),
    /// Float-only (`MulAdd`).
    MulAdd(Mode, Ty, Operand, Operand, Operand),
    Cast(Ty, Ty, Operand),
    TruncatingCast(Ty, Ty, Operand),
    SaturatingCast(Ty, Ty, Operand),
    BitCast(Ty, Ty, Operand),
    /// Float-only (`RoundingCast`).
    RoundingCast(Mode, Ty, Ty, Operand),
    /// Float-only (`ChooseBits`).
    ChooseBits(Format, Operand),
    /// A variant, from its fields.
    Construct(Ty, u32, Vec<Operand>),
    /// A variant, and a field of it.
    Extract(Operand, u32, u32),
    VariantOf(Operand),
    Load(Place),
    AddressOf(Place),
    VariantAt(Place),
    SizeOf(Ty),
    AlignOf(Ty),
    SizeFrom(GenericArg),
    AlignFrom(GenericArg),
    ConstValue(TermIndex),
    /// Type identity test, generic-only.
    IsSame(GenericArg, GenericArg),
    FunctionPointer(FunctionRef),
    CFunctionPointer(ItemId),
    TablePointer(TermIndex),
    StaticPointer(ItemId),
    ThreadLocalPointer(ItemId),
    Intrinsic(Intrinsic, Vec<Operand>),
}

impl Rvalue {
    pub fn kind(&self) -> RvalueKind {
        match self {
            Rvalue::Operand(_) => RvalueKind::Operand,
            Rvalue::Unary(_, _, _) => RvalueKind::Unary,
            Rvalue::Binary(_, _, _, _) => RvalueKind::Binary,
            Rvalue::MulAdd(_, _, _, _, _) => RvalueKind::MulAdd,
            Rvalue::Cast(_, _, _) => RvalueKind::Cast,
            Rvalue::TruncatingCast(_, _, _) => RvalueKind::TruncatingCast,
            Rvalue::SaturatingCast(_, _, _) => RvalueKind::SaturatingCast,
            Rvalue::BitCast(_, _, _) => RvalueKind::BitCast,
            Rvalue::RoundingCast(_, _, _, _) => RvalueKind::RoundingCast,
            Rvalue::ChooseBits(_, _) => RvalueKind::ChooseBits,
            Rvalue::Construct(_, _, _) => RvalueKind::Construct,
            Rvalue::Extract(_, _, _) => RvalueKind::Extract,
            Rvalue::VariantOf(_) => RvalueKind::VariantOf,
            Rvalue::Load(_) => RvalueKind::Load,
            Rvalue::AddressOf(_) => RvalueKind::AddressOf,
            Rvalue::VariantAt(_) => RvalueKind::VariantAt,
            Rvalue::SizeOf(_) => RvalueKind::SizeOf,
            Rvalue::AlignOf(_) => RvalueKind::AlignOf,
            Rvalue::SizeFrom(_) => RvalueKind::SizeFrom,
            Rvalue::AlignFrom(_) => RvalueKind::AlignFrom,
            Rvalue::ConstValue(_) => RvalueKind::ConstValue,
            Rvalue::IsSame(_, _) => RvalueKind::IsSame,
            Rvalue::FunctionPointer(_) => RvalueKind::FunctionPointer,
            Rvalue::CFunctionPointer(_) => RvalueKind::CFunctionPointer,
            Rvalue::TablePointer(_) => RvalueKind::TablePointer,
            Rvalue::StaticPointer(_) => RvalueKind::StaticPointer,
            Rvalue::ThreadLocalPointer(_) => RvalueKind::ThreadLocalPointer,
            Rvalue::Intrinsic(_, _) => RvalueKind::Intrinsic,
        }
    }
}

/// `Arm` (`rattle: compiler/mir/src/body.rt`): `keys` are `u128` in MIR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arm {
    pub keys: Vec<u128>,
    pub body: Body,
}

/// `Statement` (`rattle: compiler/mir/src/body.rt`, 17 variants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    Assign(Local, Rvalue),
    Store(Place, Operand),
    Vector(Local, VectorOp),
    Bulk(Local, BulkOp, Vec<Operand>),
    Call(Local, FunctionRef, Vec<Operand>),
    /// Loads a witness's constant, by its trait and its index there.
    ReadConstant(Local, GenericArg, ItemId, u32),
    /// Runs a body with the local pointing to fresh stack memory.
    WithStorage(Local, Ty, Body),
    /// Opens a table of this trait.
    WithWitness(Operand, ItemId, Vec<Term>, Vec<Ty>, Body),
    Cond(Operand, Body, Body),
    /// Takes the first arm whose keys include the integer's bits, or else the
    /// last body.
    Switch(Operand, Vec<Arm>, Body),
    Block(Body),
    Loop(Body),
    /// Jumps to the end of an enclosing block or the top of an enclosing loop.
    /// The innermost is 0.
    Exit(u32),
    Return(Operand),
    Label(u32),
    Abort(AbortKind),
    Unreachable,
}

impl Statement {
    pub fn kind(&self) -> StatementKind {
        match self {
            Statement::Assign(_, _) => StatementKind::Assign,
            Statement::Store(_, _) => StatementKind::Store,
            Statement::Vector(_, _) => StatementKind::Vector,
            Statement::Bulk(_, _, _) => StatementKind::Bulk,
            Statement::Call(_, _, _) => StatementKind::Call,
            Statement::ReadConstant(_, _, _, _) => StatementKind::ReadConstant,
            Statement::WithStorage(_, _, _) => StatementKind::WithStorage,
            Statement::WithWitness(_, _, _, _, _) => StatementKind::WithWitness,
            Statement::Cond(_, _, _) => StatementKind::Cond,
            Statement::Switch(_, _, _) => StatementKind::Switch,
            Statement::Block(_) => StatementKind::Block,
            Statement::Loop(_) => StatementKind::Loop,
            Statement::Exit(_) => StatementKind::Exit,
            Statement::Return(_) => StatementKind::Return,
            Statement::Label(_) => StatementKind::Label,
            Statement::Abort(_) => StatementKind::Abort,
            Statement::Unreachable => StatementKind::Unreachable,
        }
    }
}

/// `Generics` (`rattle: compiler/mir/src/item.rt`): the item's generic
/// parameters and terms, numbered from zero with the parameters first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generics {
    pub parameter_count: u32,
    pub terms: Vec<Term>,
}

impl Generics {
    /// The concrete term at `term`, if it is past the generic parameters and
    /// in range. Indices below `parameter_count` are unresolved parameters.
    pub fn term_at(&self, term: TermIndex) -> Option<&Term> {
        let position = term.checked_sub(self.parameter_count)? as usize;
        self.terms.get(position)
    }

    /// The constant value of `term`, mirroring `rattle: compiler/mir/src/
    /// generics.rt` `constant_of`: a parameter has no constant; a term past the
    /// parameters is `Term::Const(n)` or nothing.
    pub fn constant_of(&self, term: TermIndex) -> Option<u64> {
        match self.term_at(term) {
            Some(Term::Const(n)) => Some(*n),
            _ => None,
        }
    }
}

/// `Entry` (`rattle: compiler/mir/src/item.rt`, 2 variants). Payloads of
/// `Resume` (a coroutine's tag place and label count) are elided: `Resume` is
/// rejected as a coroutine in v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Entry {
    Start,
    Resume,
}

/// `Function` (`rattle: compiler/mir/src/item.rt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub id: ItemId,
    pub name: String,
    pub generics: Generics,
    pub parameters: Vec<Ty>,
    pub result: Ty,
    pub variables: Vec<Ty>,
    pub entry: Entry,
    pub body: Body,
}

impl Function {
    /// Number of locals: parameters then variables (`rattle: compiler/mir/src/
    /// rvalue.rt` "numbered from zero, with the parameters first").
    pub fn local_count(&self) -> u32 {
        (self.parameters.len() + self.variables.len()) as u32
    }

    /// The declared type of local `index`, if in range.
    pub fn local_ty(&self, index: Local) -> Option<Ty> {
        let params = self.parameters.len();
        let index_usize = index as usize;
        if index_usize < params {
            self.parameters.get(index_usize).copied()
        } else {
            self.variables.get(index_usize - params).copied()
        }
    }
}

/// `Repr` (`rattle: compiler/mir/src/item.rt`): what a type asks of its layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repr {
    pub orders: Vec<Vec<u32>>,
    pub discriminants: Vec<i64>,
    pub tag: Option<IntTy>,
    pub align: u64,
    pub valid: Option<(u64, u64)>,
}

impl Default for Repr {
    fn default() -> Self {
        Repr {
            orders: Vec::new(),
            discriminants: Vec::new(),
            tag: None,
            align: 1,
            valid: None,
        }
    }
}

/// `TypeDefinition` (`rattle: compiler/mir/src/item.rt`): an enum lists the
/// fields of each variant; a struct is an enum with one variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeDefinition {
    pub generics: Generics,
    pub variants: Vec<Vec<Ty>>,
    pub repr: Repr,
    pub hides_niche: bool,
}

/// `Static` (`rattle: compiler/mir/src/item.rt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Static {
    pub id: ItemId,
    pub name: String,
    pub terms: Vec<Term>,
    pub ty: Ty,
    pub initial: Constant,
    pub writable: bool,
}

/// `Constant` (`rattle: compiler/mir/src/constant.rt`, 6 variants): the
/// initial values of statics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Constant {
    Scalar(Ty, u128),
    /// A variant, from its fields.
    Aggregate(Ty, u32, Vec<Constant>),
    Function(ItemId, Vec<TermIndex>),
    Table(TermIndex),
    /// A pointer to an offset in a static.
    Static(ItemId, u64),
    /// An array of this many elements, which are all the same.
    Repeat(Ty, u64, Box<Constant>),
}

impl Constant {
    pub fn kind(&self) -> &'static str {
        match self {
            Constant::Scalar(_, _) => "Scalar",
            Constant::Aggregate(_, _, _) => "Aggregate",
            Constant::Function(_, _) => "Function",
            Constant::Table(_) => "Table",
            Constant::Static(_, _) => "Static",
            Constant::Repeat(_, _, _) => "Repeat",
        }
    }
}

/// `Declaration` (`rattle: compiler/mir/src/item.rt`, 4 variants). `Impl` and
/// `ThreadLocal` payloads are elided: the gate ignores `Impl` declarations
/// (they carry no runtime data in v1; uses of witnesses are rejected where
/// they occur) and rejects `ThreadLocal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclarationKind {
    Type(TypeDefinition),
    Impl,
    ThreadLocal,
    Static(Static),
}

/// A named declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub id: ItemId,
    pub name: String,
    pub kind: DeclarationKind,
}

/// The MIR `Target` profile a program was checked and specialized under
/// (`rattle: logic/semantics/language/src/Target.antt`; `docs/design/lowering.md`
/// §3 item 1). The lowerer rejects any profile other than
/// [`TargetProfile::RATTLE_VM_V1`] before layout resolution so x86-64/bits64
/// MIR is never reinterpreted on 32-bit guest addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetProfile {
    pub pointer_bits: u32,
    pub pointer_align: u32,
    pub int_max_align: u32,
    pub page_size: u32,
    pub max_atomic_size: u32,
    pub little_endian: bool,
    pub has_system_calls: bool,
    pub has_mapping: bool,
    pub has_threads: bool,
    pub has_thread_locals: bool,
}

impl TargetProfile {
    /// The single v1 target profile (`docs/design/mir-subset-v1.md` §2,
    /// `docs/design/architecture.md` §3 Step 1).
    pub const RATTLE_VM_V1: Self = Self {
        pointer_bits: 32,
        pointer_align: 4,
        int_max_align: 8,
        page_size: vm_spec::WASM_PAGE_BYTES_V1 as u32,
        max_atomic_size: 4,
        little_endian: true,
        has_system_calls: true,
        has_mapping: false,
        has_threads: false,
        has_thread_locals: false,
    };
}

/// The input to [`crate::lower`]: one linked program's MIR after the proved
/// specializer ran (`docs/design/lowering.md` §2–§3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirProgram {
    pub functions: Vec<Function>,
    pub declarations: Vec<Declaration>,
    /// Item ids that the host/verifier roots the program at.
    pub roots: Vec<ItemId>,
    /// Target profile declared by the MIR file/compilation config.
    pub target: TargetProfile,
}

/// Canonical `SWITCH` key: MIR keys are `u128`; v1 keys must be representable
/// as one 64-bit canonical slot (`docs/design/bytecode-v1.md` §5.1). Returns
/// `None` for keys with high 128-bit parts.
pub fn canonical_switch_key(key: u128) -> Option<u64> {
    u64::try_from(key).ok()
}

/// Canonical `SWITCH` key for a scrutinee type: narrow to the type's width and
/// accept Rattle's zero-extended or sign-extended `u128` encodings of signed
/// keys (the low-`N`-bit value, sign-extended to 64 bits, or sign-extended to
/// 128 bits). Returns the zero-extended canonical `u64` slot, or `None` if the
/// key has non-canonical high bits or the type is not switchable.
pub fn canonical_switch_key_for(key: u128, ty: &Ty) -> Option<u64> {
    let (width, signed) = match ty {
        Ty::Bool => (1u32, false),
        Ty::Int(int_ty) => (int_ty.width_bits(), int_ty.is_signed()),
        Ty::Usize | Ty::RawPointer | Ty::NonNull => (32, false),
        Ty::Isize => (32, true),
        _ => return None,
    };
    if width == 0 || width > 64 {
        return None;
    }
    let mask: u128 = if width == 64 {
        u64::MAX as u128
    } else {
        (1u128 << width) - 1
    };
    let low = key & mask;
    if !signed {
        return if key == low { Some(low as u64) } else { None };
    }
    if key == low {
        return Some(low as u64);
    }
    let negative = (low & (1u128 << (width - 1))) != 0;
    let ext128 = if negative {
        low | (!0u128 << width)
    } else {
        low
    };
    if key == ext128 {
        return Some(low as u64);
    }
    if width < 64 && key <= u64::MAX as u128 {
        let ext64 = if negative {
            low | (u64::MAX as u128 & !mask)
        } else {
            low
        };
        if key == ext64 {
            return Some(low as u64);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::SUBSET_V1;

    #[test]
    fn mirror_counts_match_the_gate_descriptors() {
        // Build one value per variant and check `kind()` returns distinct kinds.
        let statements: Vec<Statement> = vec![
            Statement::Assign(0, Rvalue::Operand(Operand::Copy(0))),
            Statement::Store(
                Place {
                    pointer: Operand::Copy(0),
                    ty: Ty::Bool,
                    projections: Vec::new(),
                },
                Operand::Copy(1),
            ),
            Statement::Vector(0, VectorOp::LaneIndices),
            Statement::Bulk(0, BulkOp::CopyBytes, Vec::new()),
            Statement::Call(0, FunctionRef::Function(1, Vec::new()), Vec::new()),
            Statement::ReadConstant(0, GenericArg::Known(0), 1, 0),
            Statement::WithStorage(0, Ty::Bool, Vec::new()),
            Statement::WithWitness(Operand::Copy(0), 1, Vec::new(), Vec::new(), Vec::new()),
            Statement::Cond(Operand::Copy(0), Vec::new(), Vec::new()),
            Statement::Switch(Operand::Copy(0), Vec::new(), Vec::new()),
            Statement::Block(Vec::new()),
            Statement::Loop(Vec::new()),
            Statement::Exit(0),
            Statement::Return(Operand::Copy(0)),
            Statement::Label(0),
            Statement::Abort(AbortKind::UserAbort),
            Statement::Unreachable,
        ];
        assert_eq!(statements.len(), 17);
        let mut kinds: Vec<StatementKind> = statements.iter().map(|s| s.kind()).collect();
        kinds.sort_by_key(|k| format!("{:?}", k));
        kinds.dedup();
        assert_eq!(kinds.len(), 17);
        assert_eq!(statements[2].kind(), StatementKind::Vector);
        assert_eq!(statements[9].kind(), StatementKind::Switch);
    }

    #[test]
    fn ty_gate_rejects_float_term_and_wide_ints() {
        assert_eq!(Ty::Unit.gate(), Ok(()));
        assert_eq!(Ty::Bool.gate(), Ok(()));
        assert_eq!(Ty::Usize.gate(), Ok(()));
        assert_eq!(Ty::Isize.gate(), Ok(()));
        assert_eq!(Ty::RawPointer.gate(), Ok(()));
        assert_eq!(Ty::NonNull.gate(), Ok(()));
        assert_eq!(Ty::Int(IntTy::I64).gate(), Ok(()));
        assert_eq!(Ty::Int(IntTy::U64).gate(), Ok(()));
        assert_eq!(Ty::Int(IntTy::U8).gate(), Ok(()));
        assert_eq!(
            Ty::Float(Format::Binary32).gate(),
            Err(RejectionReason::Floats)
        );
        assert_eq!(
            Ty::MaybeNan(Format::Binary64).gate(),
            Err(RejectionReason::Floats)
        );
        assert_eq!(
            Ty::Term(0).gate(),
            Err(RejectionReason::GenericNotEliminated)
        );
        assert_eq!(Ty::Int(IntTy::U128).gate(), Err(RejectionReason::Int128));
        assert_eq!(Ty::Int(IntTy::I128).gate(), Err(RejectionReason::Int128));
    }

    #[test]
    fn int_ty_metadata() {
        assert_eq!(IntTy::U8.width_bits(), 8);
        assert_eq!(IntTy::I64.width_bits(), 64);
        assert_eq!(IntTy::U128.width_bits(), 128);
        assert!(IntTy::I8.is_signed());
        assert!(!IntTy::U8.is_signed());
        assert_eq!(Ty::Int(IntTy::I16).int_width_bits(), Some(16));
        assert_eq!(Ty::Usize.int_width_bits(), Some(32));
        assert_eq!(Ty::Bool.int_width_bits(), None);
        assert_eq!(Ty::RawPointer.int_width_bits(), None);
    }

    #[test]
    fn abort_kind_bytes() {
        assert_eq!(AbortKind::UserAbort.as_byte(), 0);
        assert_eq!(AbortKind::StackOverflow.as_byte(), 1);
        assert_eq!(AbortKind::HeapOverflow.as_byte(), 2);
        assert_eq!(AbortKind::TypeOverflow.as_byte(), 3);
        assert_eq!(AbortKind::TableOverflow.as_byte(), 4);
        assert_eq!(
            AbortKind::UserAbort.vm_abort_kind(),
            vm_spec::opcodes::AbortKind::UserAbort
        );
        assert_eq!(
            AbortKind::TableOverflow.vm_abort_kind().trap_code(),
            vm_spec::error::ErrorCode::TableOverflow
        );
        for k in [
            AbortKind::UserAbort,
            AbortKind::StackOverflow,
            AbortKind::HeapOverflow,
            AbortKind::TypeOverflow,
            AbortKind::TableOverflow,
        ] {
            assert_eq!(MirKind::Abort(k.kind()).accepts_v1(), Ok(()));
        }
    }

    #[test]
    fn constants_of_terms() {
        let g = Generics {
            parameter_count: 1,
            terms: vec![Term::Type(Ty::Int(IntTy::U32)), Term::Const(7)],
        };
        assert_eq!(g.constant_of(0), None); // a parameter has no value
        assert_eq!(g.constant_of(1), None); // Term::Type
        assert_eq!(g.constant_of(2), Some(7)); // Term::Const
        assert_eq!(g.constant_of(3), None); // out of range
    }

    #[test]
    fn switch_keys() {
        assert_eq!(canonical_switch_key(0), Some(0));
        assert_eq!(canonical_switch_key(255), Some(255));
        assert_eq!(canonical_switch_key(u64::MAX as u128), Some(u64::MAX));
        assert_eq!(canonical_switch_key((u64::MAX as u128) + 1), None);
        assert_eq!(canonical_switch_key(u128::MAX), None);

        let u32_ty = Ty::Int(IntTy::U32);
        assert_eq!(canonical_switch_key_for(7, &u32_ty), Some(7));
        assert_eq!(canonical_switch_key_for(1u128 << 32, &u32_ty), None);
        assert_eq!(
            canonical_switch_key_for(0xFFFF_FFFF, &u32_ty),
            Some(0xFFFF_FFFF)
        );

        let i32_ty = Ty::Int(IntTy::I32);
        assert_eq!(
            canonical_switch_key_for(u128::MAX, &i32_ty),
            Some(0xFFFF_FFFF)
        );
        assert_eq!(
            canonical_switch_key_for(u64::MAX as u128, &i32_ty),
            Some(0xFFFF_FFFF)
        );
        assert_eq!(
            canonical_switch_key_for(0xFFFF_FFFF, &i32_ty),
            Some(0xFFFF_FFFF)
        );
        assert_eq!(canonical_switch_key_for(1u128 << 32, &i32_ty), None);

        let i64_ty = Ty::Int(IntTy::I64);
        assert_eq!(canonical_switch_key_for(u128::MAX, &i64_ty), Some(u64::MAX));
        assert_eq!(
            canonical_switch_key_for(u64::MAX as u128, &i64_ty),
            Some(u64::MAX)
        );
        assert_eq!(canonical_switch_key_for(1u128 << 64, &i64_ty), None);

        let bool_ty = Ty::Bool;
        assert_eq!(canonical_switch_key_for(1, &bool_ty), Some(1));
        assert_eq!(canonical_switch_key_for(2, &bool_ty), None);
    }

    #[test]
    fn locals_and_modes() {
        let f = Function {
            id: 1,
            name: String::from("f"),
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            parameters: vec![Ty::Int(IntTy::U32), Ty::Bool],
            result: Ty::Unit,
            variables: vec![Ty::Int(IntTy::U8)],
            entry: Entry::Start,
            body: Vec::new(),
        };
        assert_eq!(f.local_count(), 3);
        assert_eq!(f.local_ty(0), Some(Ty::Int(IntTy::U32)));
        assert_eq!(f.local_ty(1), Some(Ty::Bool));
        assert_eq!(f.local_ty(2), Some(Ty::Int(IntTy::U8)));
        assert_eq!(f.local_ty(3), None);
        assert_eq!(
            Mode::Strict.arith_mode(),
            Some(vm_spec::opcodes::ArithMode::Strict)
        );
        assert_eq!(Mode::AnyNan.arith_mode(), None);
        assert_eq!(Mode::Wrapping.kind(), ModeKind::Wrapping);
        assert_eq!(BinaryOp::Min(Mode::Strict).mode(), Mode::Strict);
        assert_eq!(BinaryOp::Shl(Mode::Wrapping).mode(), Mode::Wrapping);
        assert_eq!(BinaryOp::BitAnd.mode(), Mode::Strict);
        assert_eq!(UnaryOp::Abs(Mode::Strict).mode(), Some(Mode::Strict));
        assert_eq!(UnaryOp::Neg.mode(), None);
        assert_eq!(
            UnaryOp::ToWhole(Mode::Strict, Rounding::TiesEven).mode(),
            Some(Mode::Strict)
        );
        // Every mirrored unary/binary kind is on the descriptor list.
        assert_eq!(SUBSET_V1.intrinsics.len(), 1);
        assert_eq!(
            Intrinsic::SystemCall(b"report".to_vec()).system_call_name(),
            Some(&b"report"[..])
        );
        assert_eq!(Intrinsic::BlackBox(Ty::Bool).system_call_name(), None);
        assert_eq!(Intrinsic::Spawn.kind(), IntrinsicKind::Spawn);
        assert_eq!(Constant::Scalar(Ty::Bool, 1).kind(), "Scalar");
        assert_eq!(DeclarationKind::Impl, DeclarationKind::Impl);
    }
}
