//! The MIR subset gate for **rattle-vm v1** (`docs/design/mir-subset-v1.md`,
//! `docs/design/CONVENTIONS.md` §5).
//!
//! **The gate invariant: when unsure, reject.** The subset can grow with proofs;
//! it cannot shrink without breaking deployed contracts. Every table here is a
//! mirror of the allowlist in `docs/design/mir-subset-v1.md`; the mirror exists so
//! the tables are testable without a Rattle checkout (`crate::mir` carries the
//! data-carrying mirror types, this module carries the descriptors).
//!
//! The same allowlist is enforced twice (defense in depth, CONVENTIONS §5):
//! 1. here, at lowering time on MIR (`rattle-mir-lower`);
//! 2. at deploy time by `vm-validate` on the `.rvm` container's declared
//!    metadata/sections (the `SUBSET` flags, `TYPES` kinds, opcode numbers).
//!
//! What is trusted here: nothing about the caller. `accepts` is a pure function
//! of the descriptor and the profile; it never panics and never consults I/O.
//!
//! Evidence:
//! - `rattle: compiler/mir/src/body.rt` (`Statement`, `AbortKind`)
//! - `rattle: compiler/mir/src/rvalue.rt` (`Rvalue`, `Operand`, `Place`,
//!   `Projection`, `GenericArg`, `FunctionRef`, `VectorOp`, `Mask`)
//! - `rattle: compiler/mir/src/operator.rt` (`Mode`, `Rounding`, `UnaryOp`,
//!   `BinaryOp`, `WideOp`, `BulkOp`, `Ordering`, `Intrinsic`)
//! - `rattle: compiler/mir/src/ty.rt` (`IntTy`, `Format`, `Ty`, `Term`)
//! - `rattle: logic/semantics/language/src/Target.antt` (`is_report`,
//!   `has_intrinsic`: a target without threads/mapping/system-calls has only
//!   the `report` system call)

use vm_spec::limits::ResourceLimits;
use vm_spec::syscalls::v1::Syscall;

/// Largest integer width kept in v1, in bits (`IntTy` `U128`/`I128` and
/// `Operand::WideConstant` are rejected).
pub const MAX_INT_WIDTH_BITS_V1: u32 = 64;

/// Maximum locals in one function: taken from the frozen `vm-spec` limit so the
/// lowerer and `vm-validate` agree (`ResourceLimits::max_locals_per_function`,
/// 4096).
pub const MAX_LOCALS_V1: u32 = ResourceLimits::default_limits().max_locals_per_function;

/// Maximum functions in one program (`ResourceLimits::max_functions`, 4096).
pub const MAX_FUNCTIONS_V1: u32 = ResourceLimits::default_limits().max_functions;

/// Maximum entries in the `TYPES` table (`ResourceLimits::max_types`, 65536).
pub const MAX_TYPES_V1: u32 = ResourceLimits::default_limits().max_types;

/// Maximum entries in the `CONSTS` pool (`ResourceLimits::max_constants`, 65536).
pub const MAX_CONSTANTS_V1: u32 = ResourceLimits::default_limits().max_constants;

/// Maximum entries in the `STATICS` table (`ResourceLimits::max_statics`, 4096).
pub const MAX_STATICS_V1: u32 = ResourceLimits::default_limits().max_statics;

/// Outcome of the subset gate for one MIR item (`docs/design/mir-subset-v1.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateDecision {
    /// The item is in the v1 subset.
    Keep,
    /// The item is outside the v1 subset; the payload says why.
    Reject(RejectionReason),
}

impl GateDecision {
    /// Turn an `accepts` result into a decision.
    pub fn from_result(result: Result<(), RejectionReason>) -> Self {
        match result {
            Ok(()) => GateDecision::Keep,
            Err(reason) => GateDecision::Reject(reason),
        }
    }

    /// True only for [`GateDecision::Keep`].
    pub fn is_keep(self) -> bool {
        matches!(self, GateDecision::Keep)
    }

    /// The rejection reason, if any.
    pub fn reason(self) -> Option<RejectionReason> {
        match self {
            GateDecision::Keep => None,
            GateDecision::Reject(reason) => Some(reason),
        }
    }
}

/// Why an item is rejected by the v1 subset gate. One variant per rejection
/// category named in `docs/design/mir-subset-v1.md` §2 (categories line up with
/// `docs/design/CONVENTIONS.md` §5 and the `SUBSET` flag bits of
/// `vm_spec::bytecode::SUBSET_FLAG_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RejectionReason {
    /// MIR threads: `Intrinsic::Spawn`, `Wait`, `Wake`. Single-threaded VM
    /// (CONVENTIONS §3; `SUBSET_FLAG_THREADS`).
    Threads,
    /// Atomic operations and fences: `AtomicLoad`, `AtomicStore`, `Swap`,
    /// `CompareExchange`, `Fetch`, `Fence` (`SUBSET_FLAG_ATOMICS`).
    Atomics,
    /// Coroutines / async: `Entry::Resume`, coroutine intrinsics
    /// (`SUBSET_FLAG_COROUTINES`).
    Coroutines,
    /// SIMD vectors: `Statement::Vector`, `VectorOp`, `Mask`, `Term::Simd`,
    /// `Term::FixedSimd`; NEAR wasm has no SIMD (`SUBSET_FLAG_VECTORS`).
    Vectors,
    /// Bulk memory: `Statement::Bulk`, every `BulkOp` (`SUBSET_FLAG_BULK`).
    Bulk,
    /// Floating point: `Ty::Float`, `Ty::MaybeNan`, `Format`, `MulAdd`,
    /// `RoundingCast`, `ChooseBits`, float-only `UnaryOp`/`BinaryOp`,
    /// `Mode::AnyNan`, `Rounding` (`SUBSET_FLAG_FLOATS`).
    Floats,
    /// 128-bit integers: `IntTy::{U128,I128}`, `Operand::WideConstant`,
    /// scalars wider than 64 bits, `Intrinsic::Wide`, `WideOp`
    /// (`SUBSET_FLAG_INT128`; `SUBSET_FLAG_BULK` is separate).
    Int128,
    /// Witness tables: `Statement::WithWitness`, `Term::{Impl,Part,Apply}`,
    /// witness-carrying declarations (`WithWitness` bodies are gone after the
    /// proved specializer, but a `dyn`/generic path can keep them).
    Witness,
    /// Reading a trait constant: `Statement::ReadConstant`.
    WitnessConstant,
    /// Witness-derived generic arguments: `GenericArg::{FromTable,TablePart}`.
    TableGenericArg,
    /// Generic terms that the specializer did not eliminate: `Ty::Term`,
    /// `Term::Array`/`Named` with unresolved arguments, `Rvalue::{SizeFrom,
    /// AlignFrom,IsSame}`, `ConstValue` whose term is not a `Term::Const`.
    GenericNotEliminated,
    /// Function pointers: `Rvalue::FunctionPointer`, `CFunctionPointer`,
    /// `Constant::Function`.
    FunctionPointer,
    /// Table/witness pointers: `Rvalue::TablePointer`, `Constant::Table`.
    TablePointer,
    /// Thread-local data: `Rvalue::ThreadLocalPointer`, `Declaration::
    /// ThreadLocal`.
    ThreadLocal,
    /// Dynamic method dispatch through a witness: `FunctionRef::Method`.
    MethodCall,
    /// Indirect calls: `FunctionRef::{Indirect,IndirectC}`.
    IndirectCall,
    /// Pointer-observing intrinsics: `Addr`, `WithAddr`, `ExposeProvenance`,
    /// `WithExposedProvenance`, `Offset`, `Distance` (CONVENTIONS §4: no
    /// provenance in v1).
    PointerProvenance,
    /// Page mapping intrinsics: `MapPages`, `UnmapPages`, `RemapPages`
    /// (`SUBSET_FLAG_MAPPING`).
    MemoryMapping,
    /// System-call intrinsics whose name is outside the closed host-ABI
    /// allowlist (`has_system_calls = true`; the gate still admits only
    /// `HOST_SYSCALL_ALLOWLIST`, §6.9).
    SystemCallIntrinsic,
    /// An intrinsic that is not on the v1 allowlist and not in another
    /// category: `FunnelShl`, `FunnelShr`, `Select`, `Repeat`, `BlackBox`,
    /// `Transmute`, `Prefetch`, `SpinLoop`.
    UnlistedIntrinsic,
    /// A type form with no v1 `TYPES` mapping (`Term::MaybeUninit`).
    UnsupportedType,
    /// An operator applied to an unsupported operand type (e.g. arithmetic
    /// on `Bool`/references, order comparison on `Bool`, `Abs` on unsigned).
    /// `Bool` is allowed for `Not`, bitwise, `Eq`/`Ne`; references for `Eq`/`Ne`.
    OperatorOnUnsupportedTy,
    /// A cast whose source/result pair is not allowed (int-like↔int-like,
    /// `Bool`→int-like, or ref-like↔ref-like no-op), or a `BitCast` of
    /// unequal sizes.
    NonIntCast,
    /// A non-`Strict` mode on an operator whose bytecode encoding has no mode
    /// (the mode byte must be 0), `Saturating` on `Shl`/`Shr`, or `Abs` on
    /// unsigned.
    OperatorModeNotAllowed,
    /// Wide (two-result) integer arithmetic: every `WideOp`.
    WideArithmetic,
    /// A Rattle layout that the v1 `TYPES` encoding cannot represent:
    /// niche-tagged enums (`untagged != none`) or alignments outside
    /// {1,2,4,8}. Tag sizes 0/1/2/4/8 with `u64` discriminants are representable.
    LayoutNotRepresentable,
    /// `Declaration::Static` with `writable = true`: v1 statics are read-only
    /// (bytecode-v1.md §3.6).
    WritableStatic,
    /// A static initializer containing a relocatable pointer (a pointer to
    /// another static, or a non-zero pointer-typed scalar): `STATICS` has no
    /// relocations in v1 (bytecode-v1.md §3.6).
    RelocatableStatic,
    /// A scalar constant with non-canonical bits for its type (upper bits set,
    /// `Bool > 1`, `Unit != 0`), a zero `NonNull` scalar, or an unspilled
    /// non-scalar `Constant(Scalar)`/`Operand::Constant`.
    InvalidConstant,
    /// Catch-all: the item is not on the profile's allowlist and the specific
    /// reason function had not classified it (keep it as a reject).
    NotInAllowlist,
}

impl RejectionReason {
    /// Short stable diagnostic name (for logs and tests).
    pub fn name(self) -> &'static str {
        match self {
            RejectionReason::Threads => "threads",
            RejectionReason::Atomics => "atomics",
            RejectionReason::Coroutines => "coroutines",
            RejectionReason::Vectors => "vectors",
            RejectionReason::Bulk => "bulk",
            RejectionReason::Floats => "floats",
            RejectionReason::Int128 => "int128",
            RejectionReason::Witness => "witness",
            RejectionReason::WitnessConstant => "witness_constant",
            RejectionReason::TableGenericArg => "table_generic_arg",
            RejectionReason::GenericNotEliminated => "generic_not_eliminated",
            RejectionReason::FunctionPointer => "function_pointer",
            RejectionReason::TablePointer => "table_pointer",
            RejectionReason::ThreadLocal => "thread_local",
            RejectionReason::MethodCall => "method_call",
            RejectionReason::IndirectCall => "indirect_call",
            RejectionReason::PointerProvenance => "pointer_provenance",
            RejectionReason::MemoryMapping => "memory_mapping",
            RejectionReason::SystemCallIntrinsic => "system_call_intrinsic",
            RejectionReason::UnlistedIntrinsic => "unlisted_intrinsic",
            RejectionReason::UnsupportedType => "unsupported_type",
            RejectionReason::OperatorOnUnsupportedTy => "operator_on_unsupported_ty",
            RejectionReason::NonIntCast => "non_int_cast",
            RejectionReason::OperatorModeNotAllowed => "operator_mode_not_allowed",
            RejectionReason::WideArithmetic => "wide_arithmetic",
            RejectionReason::LayoutNotRepresentable => "layout_not_representable",
            RejectionReason::WritableStatic => "writable_static",
            RejectionReason::RelocatableStatic => "relocatable_static",
            RejectionReason::InvalidConstant => "invalid_constant",
            RejectionReason::NotInAllowlist => "not_in_allowlist",
        }
    }
}

impl core::fmt::Display for RejectionReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// `Statement` variants (`rattle: compiler/mir/src/body.rt`, 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatementKind {
    Assign,
    Store,
    Vector,
    Bulk,
    Call,
    ReadConstant,
    WithStorage,
    WithWitness,
    Cond,
    Switch,
    Block,
    Loop,
    Exit,
    Return,
    Label,
    Abort,
    Unreachable,
}

/// Every `Statement` variant, in source order.
pub const ALL_STATEMENT_KINDS: [StatementKind; 17] = [
    StatementKind::Assign,
    StatementKind::Store,
    StatementKind::Vector,
    StatementKind::Bulk,
    StatementKind::Call,
    StatementKind::ReadConstant,
    StatementKind::WithStorage,
    StatementKind::WithWitness,
    StatementKind::Cond,
    StatementKind::Switch,
    StatementKind::Block,
    StatementKind::Loop,
    StatementKind::Exit,
    StatementKind::Return,
    StatementKind::Label,
    StatementKind::Abort,
    StatementKind::Unreachable,
];

/// `Rvalue` variants (`rattle: compiler/mir/src/rvalue.rt`, 28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RvalueKind {
    Operand,
    Unary,
    Binary,
    MulAdd,
    Cast,
    TruncatingCast,
    SaturatingCast,
    BitCast,
    RoundingCast,
    ChooseBits,
    Construct,
    Extract,
    VariantOf,
    Load,
    AddressOf,
    VariantAt,
    SizeOf,
    AlignOf,
    SizeFrom,
    AlignFrom,
    ConstValue,
    IsSame,
    FunctionPointer,
    CFunctionPointer,
    TablePointer,
    StaticPointer,
    ThreadLocalPointer,
    Intrinsic,
}

/// Every `Rvalue` variant, in source order.
pub const ALL_RVALUE_KINDS: [RvalueKind; 28] = [
    RvalueKind::Operand,
    RvalueKind::Unary,
    RvalueKind::Binary,
    RvalueKind::MulAdd,
    RvalueKind::Cast,
    RvalueKind::TruncatingCast,
    RvalueKind::SaturatingCast,
    RvalueKind::BitCast,
    RvalueKind::RoundingCast,
    RvalueKind::ChooseBits,
    RvalueKind::Construct,
    RvalueKind::Extract,
    RvalueKind::VariantOf,
    RvalueKind::Load,
    RvalueKind::AddressOf,
    RvalueKind::VariantAt,
    RvalueKind::SizeOf,
    RvalueKind::AlignOf,
    RvalueKind::SizeFrom,
    RvalueKind::AlignFrom,
    RvalueKind::ConstValue,
    RvalueKind::IsSame,
    RvalueKind::FunctionPointer,
    RvalueKind::CFunctionPointer,
    RvalueKind::TablePointer,
    RvalueKind::StaticPointer,
    RvalueKind::ThreadLocalPointer,
    RvalueKind::Intrinsic,
];

/// `UnaryOp` variants (`rattle: compiler/mir/src/operator.rt`, 12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnaryOpKind {
    Neg,
    Not,
    Abs,
    LeadingZeros,
    TrailingZeros,
    CountOnes,
    SwapBytes,
    ReverseBits,
    IsNan,
    Canonical,
    Sqrt,
    ToWhole,
}

/// Every `UnaryOp` variant, in source order.
pub const ALL_UNARY_OP_KINDS: [UnaryOpKind; 12] = [
    UnaryOpKind::Neg,
    UnaryOpKind::Not,
    UnaryOpKind::Abs,
    UnaryOpKind::LeadingZeros,
    UnaryOpKind::TrailingZeros,
    UnaryOpKind::CountOnes,
    UnaryOpKind::SwapBytes,
    UnaryOpKind::ReverseBits,
    UnaryOpKind::IsNan,
    UnaryOpKind::Canonical,
    UnaryOpKind::Sqrt,
    UnaryOpKind::ToWhole,
];

/// `BinaryOp` variants (`rattle: compiler/mir/src/operator.rt`, 28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinaryOpKind {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Min,
    Max,
    Minimum,
    Maximum,
    CopySign,
    BitAnd,
    BitOr,
    BitXor,
    BitNand,
    Shl,
    Shr,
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

/// Every `BinaryOp` variant, in source order.
pub const ALL_BINARY_OP_KINDS: [BinaryOpKind; 28] = [
    BinaryOpKind::Add,
    BinaryOpKind::Sub,
    BinaryOpKind::Mul,
    BinaryOpKind::Div,
    BinaryOpKind::Rem,
    BinaryOpKind::Min,
    BinaryOpKind::Max,
    BinaryOpKind::Minimum,
    BinaryOpKind::Maximum,
    BinaryOpKind::CopySign,
    BinaryOpKind::BitAnd,
    BinaryOpKind::BitOr,
    BinaryOpKind::BitXor,
    BinaryOpKind::BitNand,
    BinaryOpKind::Shl,
    BinaryOpKind::Shr,
    BinaryOpKind::RotateLeft,
    BinaryOpKind::RotateRight,
    BinaryOpKind::BitDeposit,
    BinaryOpKind::BitExtract,
    BinaryOpKind::CarrylessMul,
    BinaryOpKind::Eq,
    BinaryOpKind::Ne,
    BinaryOpKind::Lt,
    BinaryOpKind::Le,
    BinaryOpKind::Gt,
    BinaryOpKind::Ge,
    BinaryOpKind::ThreeWay,
];

/// `WideOp` variants (`rattle: compiler/mir/src/operator.rt`, 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WideOpKind {
    OverflowingAdd,
    OverflowingSub,
    OverflowingMul,
    WideningMul,
    WideningCarrylessMul,
}

/// Every `WideOp` variant, in source order.
pub const ALL_WIDE_OP_KINDS: [WideOpKind; 5] = [
    WideOpKind::OverflowingAdd,
    WideOpKind::OverflowingSub,
    WideOpKind::OverflowingMul,
    WideOpKind::WideningMul,
    WideOpKind::WideningCarrylessMul,
];

/// `BulkOp` variants (`rattle: compiler/mir/src/operator.rt`, 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BulkOpKind {
    CopyBytes,
    CopyNonoverlapping,
    FillBytes,
    CompareBytes,
}

/// Every `BulkOp` variant, in source order.
pub const ALL_BULK_OP_KINDS: [BulkOpKind; 4] = [
    BulkOpKind::CopyBytes,
    BulkOpKind::CopyNonoverlapping,
    BulkOpKind::FillBytes,
    BulkOpKind::CompareBytes,
];

/// `Mode` variants (`rattle: compiler/mir/src/operator.rt`, 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModeKind {
    Strict,
    Wrapping,
    Saturating,
    AnyNan,
}

/// Every `Mode` variant, in source order.
pub const ALL_MODE_KINDS: [ModeKind; 4] = [
    ModeKind::Strict,
    ModeKind::Wrapping,
    ModeKind::Saturating,
    ModeKind::AnyNan,
];

/// `Intrinsic` variants (`rattle: compiler/mir/src/operator.rt`, 28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntrinsicKind {
    Wide,
    FunnelShl,
    FunnelShr,
    Select,
    Repeat,
    BlackBox,
    Transmute,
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
    AtomicLoad,
    AtomicStore,
    Swap,
    CompareExchange,
    Fetch,
    Fence,
    Spawn,
    Wait,
    Wake,
    SystemCall,
    RemapPages,
}

/// Every `Intrinsic` variant, in source order.
pub const ALL_INTRINSIC_KINDS: [IntrinsicKind; 28] = [
    IntrinsicKind::Wide,
    IntrinsicKind::FunnelShl,
    IntrinsicKind::FunnelShr,
    IntrinsicKind::Select,
    IntrinsicKind::Repeat,
    IntrinsicKind::BlackBox,
    IntrinsicKind::Transmute,
    IntrinsicKind::Prefetch,
    IntrinsicKind::SpinLoop,
    IntrinsicKind::Offset,
    IntrinsicKind::Distance,
    IntrinsicKind::Addr,
    IntrinsicKind::WithAddr,
    IntrinsicKind::ExposeProvenance,
    IntrinsicKind::WithExposedProvenance,
    IntrinsicKind::MapPages,
    IntrinsicKind::UnmapPages,
    IntrinsicKind::AtomicLoad,
    IntrinsicKind::AtomicStore,
    IntrinsicKind::Swap,
    IntrinsicKind::CompareExchange,
    IntrinsicKind::Fetch,
    IntrinsicKind::Fence,
    IntrinsicKind::Spawn,
    IntrinsicKind::Wait,
    IntrinsicKind::Wake,
    IntrinsicKind::SystemCall,
    IntrinsicKind::RemapPages,
];

/// `Ty` variants (`rattle: compiler/mir/src/ty.rt`, 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TyKind {
    Unit,
    Bool,
    Usize,
    Isize,
    RawPointer,
    NonNull,
    Int,
    Float,
    MaybeNan,
    Term,
}

/// Every `Ty` variant, in source order.
pub const ALL_TY_KINDS: [TyKind; 10] = [
    TyKind::Unit,
    TyKind::Bool,
    TyKind::Usize,
    TyKind::Isize,
    TyKind::RawPointer,
    TyKind::NonNull,
    TyKind::Int,
    TyKind::Float,
    TyKind::MaybeNan,
    TyKind::Term,
];

/// `IntTy` variants (`rattle: compiler/mir/src/ty.rt`, 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntTyKind {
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

/// Every `IntTy` variant, in source order.
pub const ALL_INT_TY_KINDS: [IntTyKind; 10] = [
    IntTyKind::U8,
    IntTyKind::U16,
    IntTyKind::U32,
    IntTyKind::U64,
    IntTyKind::U128,
    IntTyKind::I8,
    IntTyKind::I16,
    IntTyKind::I32,
    IntTyKind::I64,
    IntTyKind::I128,
];

/// `AbortKind` variants (`rattle: compiler/mir/src/body.rt`, 5). Mirrors
/// `vm_spec::opcodes::AbortKind`; all five are kept because the `ABORT`
/// opcode encodes all five trap codes (`vm_spec::opcodes::AbortKind::trap_code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbortKind {
    UserAbort,
    StackOverflow,
    HeapOverflow,
    TypeOverflow,
    TableOverflow,
}

/// Every `AbortKind` variant, in source order.
pub const ALL_ABORT_KINDS: [AbortKind; 5] = [
    AbortKind::UserAbort,
    AbortKind::StackOverflow,
    AbortKind::HeapOverflow,
    AbortKind::TypeOverflow,
    AbortKind::TableOverflow,
];

/// `Term` variants (`rattle: compiler/mir/src/ty.rt`, 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TermKind {
    Type,
    FixedArray,
    FixedSimd,
    MaybeUninit,
    Named,
    Const,
    Array,
    Simd,
    Impl,
    Part,
    Apply,
}

/// Every `Term` variant, in source order.
pub const ALL_TERM_KINDS: [TermKind; 11] = [
    TermKind::Type,
    TermKind::FixedArray,
    TermKind::FixedSimd,
    TermKind::MaybeUninit,
    TermKind::Named,
    TermKind::Const,
    TermKind::Array,
    TermKind::Simd,
    TermKind::Impl,
    TermKind::Part,
    TermKind::Apply,
];

/// `VectorOp` variants (`rattle: compiler/mir/src/rvalue.rt`, 21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VectorOpKind {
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

/// Every `VectorOp` variant, in source order.
pub const ALL_VECTOR_OP_KINDS: [VectorOpKind; 21] = [
    VectorOpKind::EachLane,
    VectorOpKind::AllOnesIf,
    VectorOpKind::LaneIndices,
    VectorOpKind::Select,
    VectorOpKind::Fold,
    VectorOpKind::GetLane,
    VectorOpKind::SetLane,
    VectorOpKind::Shuffle,
    VectorOpKind::ShuffleBy,
    VectorOpKind::Swizzle,
    VectorOpKind::ToBools,
    VectorOpKind::ToBitmask,
    VectorOpKind::FromArray,
    VectorOpKind::ToArray,
    VectorOpKind::Reinterpret,
    VectorOpKind::MaskedLoad,
    VectorOpKind::Gather,
    VectorOpKind::MaskedStore,
    VectorOpKind::Scatter,
    VectorOpKind::Sha256Rounds,
    VectorOpKind::Sha256Schedule,
];

/// `Projection` variants (`rattle: compiler/mir/src/rvalue.rt`, 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectionKind {
    Field,
    Element,
    Further,
    Unaligned,
}

/// Every `Projection` variant, in source order.
pub const ALL_PROJECTION_KINDS: [ProjectionKind; 4] = [
    ProjectionKind::Field,
    ProjectionKind::Element,
    ProjectionKind::Further,
    ProjectionKind::Unaligned,
];

/// `Operand` variants (`rattle: compiler/mir/src/rvalue.rt`, 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperandKind {
    Copy,
    Constant,
    WideConstant,
}

/// Every `Operand` variant, in source order.
pub const ALL_OPERAND_KINDS: [OperandKind; 3] = [
    OperandKind::Copy,
    OperandKind::Constant,
    OperandKind::WideConstant,
];

/// `FunctionRef` variants (`rattle: compiler/mir/src/rvalue.rt`, 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FunctionRefKind {
    Function,
    Method,
    Indirect,
    IndirectC,
}

/// Every `FunctionRef` variant, in source order.
pub const ALL_FUNCTION_REF_KINDS: [FunctionRefKind; 4] = [
    FunctionRefKind::Function,
    FunctionRefKind::Method,
    FunctionRefKind::Indirect,
    FunctionRefKind::IndirectC,
];

/// `GenericArg` variants (`rattle: compiler/mir/src/rvalue.rt`, 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenericArgKind {
    Known,
    FromTable,
    TablePart,
}

/// Every `GenericArg` variant, in source order.
pub const ALL_GENERIC_ARG_KINDS: [GenericArgKind; 3] = [
    GenericArgKind::Known,
    GenericArgKind::FromTable,
    GenericArgKind::TablePart,
];

/// `Constant` variants (`rattle: compiler/mir/src/constant.rt`, 6).
/// `Scalar`, `Aggregate` and `Repeat` are the kept forms (§8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConstantKind {
    Scalar,
    Aggregate,
    Function,
    Table,
    Static,
    Repeat,
}

/// Every `Constant` variant, in source order.
pub const ALL_CONSTANT_KINDS: [ConstantKind; 6] = [
    ConstantKind::Scalar,
    ConstantKind::Aggregate,
    ConstantKind::Function,
    ConstantKind::Table,
    ConstantKind::Static,
    ConstantKind::Repeat,
];

/// `Declaration` variants (`rattle: compiler/mir/src/item.rt`, 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeclarationKind {
    Type,
    Impl,
    ThreadLocal,
    Static,
}

/// Every `Declaration` variant, in source order.
pub const ALL_DECLARATION_KINDS: [DeclarationKind; 4] = [
    DeclarationKind::Type,
    DeclarationKind::Impl,
    DeclarationKind::ThreadLocal,
    DeclarationKind::Static,
];

/// `Entry` variants (`rattle: compiler/mir/src/item.rt`, 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    Start,
    Resume,
}

/// Every `Entry` variant, in source order.
pub const ALL_ENTRY_KINDS: [EntryKind; 2] = [EntryKind::Start, EntryKind::Resume];

/// The descriptor that [`MirKind::accepts`] classifies. Each variant carries the
/// kind of a MIR item; see `crate::mir` for the data-carrying mirror enums whose
/// `.kind()` methods produce these descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MirKind {
    Statement(StatementKind),
    Rvalue(RvalueKind),
    Unary(UnaryOpKind),
    Binary(BinaryOpKind),
    Wide(WideOpKind),
    Bulk(BulkOpKind),
    Mode(ModeKind),
    Intrinsic(IntrinsicKind),
    Ty(TyKind),
    IntTy(IntTyKind),
    Abort(AbortKind),
    Term(TermKind),
    Projection(ProjectionKind),
    Operand(OperandKind),
    FunctionRef(FunctionRefKind),
    GenericArg(GenericArgKind),
    Vector(VectorOpKind),
}

/// An allowlist profile. [`SUBSET_V1`] is the frozen v1 profile; the struct
/// exists so the tables can be inspected and compared in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsetProfile {
    /// Profile id (`vm_spec::PROFILE_ID_V1` for v1).
    pub id: &'static str,
    /// Kept `Statement` variants (13 of 17).
    pub statements: &'static [StatementKind],
    /// Kept `Rvalue` variants (18 of 28).
    pub rvalues: &'static [RvalueKind],
    /// Kept `UnaryOp` variants (8 of 12).
    pub unary_ops: &'static [UnaryOpKind],
    /// Kept `BinaryOp` variants (25 of 28).
    pub binary_ops: &'static [BinaryOpKind],
    /// Kept `Mode` variants (3 of 4; `AnyNan` is float-only).
    pub modes: &'static [ModeKind],
    /// Kept intrinsic *forms* (only `SystemCall`; its name is checked against
    /// [`HOST_SYSCALL_ALLOWLIST`]).
    pub intrinsics: &'static [IntrinsicKind],
    /// Kept `AbortKind` variants (all 5).
    pub abort_kinds: &'static [AbortKind],
    /// Kept `Ty` variants (7 of 10).
    pub ty_kinds: &'static [TyKind],
    /// Kept `IntTy` variants (8 of 10).
    pub int_ty_kinds: &'static [IntTyKind],
    /// Kept `Term` variants (5 of 11).
    pub term_kinds: &'static [TermKind],
    /// Kept `Operand` variants (2 of 3).
    pub operand_kinds: &'static [OperandKind],
    /// Kept `Projection` variants (all 4).
    pub projection_kinds: &'static [ProjectionKind],
    /// Kept `FunctionRef` variants (1 of 4).
    pub function_ref_kinds: &'static [FunctionRefKind],
    /// Kept `GenericArg` variants (1 of 3).
    pub generic_arg_kinds: &'static [GenericArgKind],
    /// Largest kept integer width in bits (64).
    pub max_int_width_bits: u32,
    /// Maximum locals per function (4096, from `vm-spec` limits).
    pub max_locals: u32,
}

/// The frozen v1 allowlist (`docs/design/mir-subset-v1.md` §3–§7 and
/// `docs/design/CONVENTIONS.md` §5).
pub const SUBSET_V1: SubsetProfile = SubsetProfile {
    id: "rattle-vm-v1",
    statements: &[
        StatementKind::Assign,
        StatementKind::Store,
        StatementKind::Call,
        StatementKind::WithStorage,
        StatementKind::Cond,
        StatementKind::Switch,
        StatementKind::Block,
        StatementKind::Loop,
        StatementKind::Exit,
        StatementKind::Return,
        StatementKind::Label,
        StatementKind::Abort,
        StatementKind::Unreachable,
    ],
    rvalues: &[
        RvalueKind::Operand,
        RvalueKind::Unary,
        RvalueKind::Binary,
        RvalueKind::Cast,
        RvalueKind::TruncatingCast,
        RvalueKind::SaturatingCast,
        RvalueKind::BitCast,
        RvalueKind::Construct,
        RvalueKind::Extract,
        RvalueKind::VariantOf,
        RvalueKind::Load,
        RvalueKind::AddressOf,
        RvalueKind::VariantAt,
        RvalueKind::SizeOf,
        RvalueKind::AlignOf,
        RvalueKind::ConstValue,
        RvalueKind::StaticPointer,
        RvalueKind::Intrinsic,
    ],
    unary_ops: &[
        UnaryOpKind::Neg,
        UnaryOpKind::Not,
        UnaryOpKind::Abs,
        UnaryOpKind::LeadingZeros,
        UnaryOpKind::TrailingZeros,
        UnaryOpKind::CountOnes,
        UnaryOpKind::SwapBytes,
        UnaryOpKind::ReverseBits,
    ],
    binary_ops: &[
        BinaryOpKind::Add,
        BinaryOpKind::Sub,
        BinaryOpKind::Mul,
        BinaryOpKind::Div,
        BinaryOpKind::Rem,
        BinaryOpKind::Min,
        BinaryOpKind::Max,
        BinaryOpKind::BitAnd,
        BinaryOpKind::BitOr,
        BinaryOpKind::BitXor,
        BinaryOpKind::BitNand,
        BinaryOpKind::Shl,
        BinaryOpKind::Shr,
        BinaryOpKind::RotateLeft,
        BinaryOpKind::RotateRight,
        BinaryOpKind::BitDeposit,
        BinaryOpKind::BitExtract,
        BinaryOpKind::CarrylessMul,
        BinaryOpKind::Eq,
        BinaryOpKind::Ne,
        BinaryOpKind::Lt,
        BinaryOpKind::Le,
        BinaryOpKind::Gt,
        BinaryOpKind::Ge,
        BinaryOpKind::ThreeWay,
    ],
    modes: &[ModeKind::Strict, ModeKind::Wrapping, ModeKind::Saturating],
    intrinsics: &[IntrinsicKind::SystemCall],
    abort_kinds: &[
        AbortKind::UserAbort,
        AbortKind::StackOverflow,
        AbortKind::HeapOverflow,
        AbortKind::TypeOverflow,
        AbortKind::TableOverflow,
    ],
    ty_kinds: &[
        TyKind::Unit,
        TyKind::Bool,
        TyKind::Usize,
        TyKind::Isize,
        TyKind::RawPointer,
        TyKind::NonNull,
        TyKind::Int,
    ],
    int_ty_kinds: &[
        IntTyKind::U8,
        IntTyKind::U16,
        IntTyKind::U32,
        IntTyKind::U64,
        IntTyKind::I8,
        IntTyKind::I16,
        IntTyKind::I32,
        IntTyKind::I64,
    ],
    term_kinds: &[
        TermKind::Type,
        TermKind::FixedArray,
        TermKind::Named,
        TermKind::Const,
        TermKind::Array,
    ],
    operand_kinds: &[OperandKind::Copy, OperandKind::Constant],
    projection_kinds: &[
        ProjectionKind::Field,
        ProjectionKind::Element,
        ProjectionKind::Further,
        ProjectionKind::Unaligned,
    ],
    function_ref_kinds: &[FunctionRefKind::Function],
    generic_arg_kinds: &[GenericArgKind::Known],
    max_int_width_bits: MAX_INT_WIDTH_BITS_V1,
    max_locals: MAX_LOCALS_V1,
};

/// Category reason for a `Statement` kind that is not on the allowlist.
pub fn statement_reason(kind: StatementKind) -> RejectionReason {
    match kind {
        StatementKind::Vector => RejectionReason::Vectors,
        StatementKind::Bulk => RejectionReason::Bulk,
        StatementKind::ReadConstant => RejectionReason::WitnessConstant,
        StatementKind::WithWitness => RejectionReason::Witness,
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for an `Rvalue` kind that is not on the allowlist.
pub fn rvalue_reason(kind: RvalueKind) -> RejectionReason {
    match kind {
        RvalueKind::MulAdd | RvalueKind::RoundingCast | RvalueKind::ChooseBits => {
            RejectionReason::Floats
        }
        RvalueKind::SizeFrom | RvalueKind::AlignFrom | RvalueKind::IsSame => {
            RejectionReason::GenericNotEliminated
        }
        RvalueKind::FunctionPointer | RvalueKind::CFunctionPointer => {
            RejectionReason::FunctionPointer
        }
        RvalueKind::TablePointer => RejectionReason::TablePointer,
        RvalueKind::ThreadLocalPointer => RejectionReason::ThreadLocal,
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for a `UnaryOp` kind that is not on the allowlist.
pub fn unary_reason(kind: UnaryOpKind) -> RejectionReason {
    match kind {
        UnaryOpKind::IsNan | UnaryOpKind::Canonical | UnaryOpKind::Sqrt | UnaryOpKind::ToWhole => {
            RejectionReason::Floats
        }
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for a `BinaryOp` kind that is not on the allowlist.
pub fn binary_reason(kind: BinaryOpKind) -> RejectionReason {
    match kind {
        BinaryOpKind::Minimum | BinaryOpKind::Maximum | BinaryOpKind::CopySign => {
            RejectionReason::Floats
        }
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for a `Mode` kind that is not on the allowlist.
pub fn mode_reason(kind: ModeKind) -> RejectionReason {
    match kind {
        ModeKind::AnyNan => RejectionReason::Floats,
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for a `Ty` kind that is not on the allowlist.
pub fn ty_reason(kind: TyKind) -> RejectionReason {
    match kind {
        TyKind::Float | TyKind::MaybeNan => RejectionReason::Floats,
        TyKind::Term => RejectionReason::GenericNotEliminated,
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for an `IntTy` kind that is not on the allowlist.
pub fn int_ty_reason(kind: IntTyKind) -> RejectionReason {
    match kind {
        IntTyKind::U128 | IntTyKind::I128 => RejectionReason::Int128,
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for an `Intrinsic` kind that is not on the allowlist.
pub fn intrinsic_reason(kind: IntrinsicKind) -> RejectionReason {
    match kind {
        IntrinsicKind::Wide => RejectionReason::WideArithmetic,
        IntrinsicKind::Offset
        | IntrinsicKind::Distance
        | IntrinsicKind::Addr
        | IntrinsicKind::WithAddr
        | IntrinsicKind::ExposeProvenance
        | IntrinsicKind::WithExposedProvenance => RejectionReason::PointerProvenance,
        IntrinsicKind::MapPages | IntrinsicKind::UnmapPages | IntrinsicKind::RemapPages => {
            RejectionReason::MemoryMapping
        }
        IntrinsicKind::AtomicLoad
        | IntrinsicKind::AtomicStore
        | IntrinsicKind::Swap
        | IntrinsicKind::CompareExchange
        | IntrinsicKind::Fetch
        | IntrinsicKind::Fence => RejectionReason::Atomics,
        IntrinsicKind::Spawn | IntrinsicKind::Wait | IntrinsicKind::Wake => {
            RejectionReason::Threads
        }
        IntrinsicKind::SystemCall => RejectionReason::SystemCallIntrinsic,
        IntrinsicKind::FunnelShl
        | IntrinsicKind::FunnelShr
        | IntrinsicKind::Select
        | IntrinsicKind::Repeat
        | IntrinsicKind::BlackBox
        | IntrinsicKind::Transmute
        | IntrinsicKind::Prefetch
        | IntrinsicKind::SpinLoop => RejectionReason::UnlistedIntrinsic,
    }
}

/// Category reason for a `Term` kind that is not on the allowlist.
pub fn term_reason(kind: TermKind) -> RejectionReason {
    match kind {
        TermKind::FixedSimd | TermKind::Simd => RejectionReason::Vectors,
        TermKind::MaybeUninit => RejectionReason::UnsupportedType,
        TermKind::Impl | TermKind::Part | TermKind::Apply => RejectionReason::Witness,
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for an `Operand` kind that is not on the allowlist.
pub fn operand_reason(kind: OperandKind) -> RejectionReason {
    match kind {
        OperandKind::WideConstant => RejectionReason::Int128,
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for a `FunctionRef` kind that is not on the allowlist.
pub fn function_ref_reason(kind: FunctionRefKind) -> RejectionReason {
    match kind {
        FunctionRefKind::Method => RejectionReason::MethodCall,
        FunctionRefKind::Indirect | FunctionRefKind::IndirectC => RejectionReason::IndirectCall,
        _ => RejectionReason::NotInAllowlist,
    }
}

/// Category reason for a `GenericArg` kind that is not on the allowlist.
pub fn generic_arg_reason(kind: GenericArgKind) -> RejectionReason {
    match kind {
        GenericArgKind::FromTable | GenericArgKind::TablePart => RejectionReason::TableGenericArg,
        _ => RejectionReason::NotInAllowlist,
    }
}

impl MirKind {
    /// Classify this item against `profile`. The allowlist membership is the
    /// decision; the reason functions only name the category.
    pub fn accepts(&self, profile: &SubsetProfile) -> Result<(), RejectionReason> {
        match self {
            MirKind::Statement(k) => {
                if profile.statements.contains(k) {
                    Ok(())
                } else {
                    Err(statement_reason(*k))
                }
            }
            MirKind::Rvalue(k) => {
                if profile.rvalues.contains(k) {
                    Ok(())
                } else {
                    Err(rvalue_reason(*k))
                }
            }
            MirKind::Unary(k) => {
                if profile.unary_ops.contains(k) {
                    Ok(())
                } else {
                    Err(unary_reason(*k))
                }
            }
            MirKind::Binary(k) => {
                if profile.binary_ops.contains(k) {
                    Ok(())
                } else {
                    Err(binary_reason(*k))
                }
            }
            MirKind::Wide(_) => Err(RejectionReason::WideArithmetic),
            MirKind::Bulk(_) => Err(RejectionReason::Bulk),
            MirKind::Mode(k) => {
                if profile.modes.contains(k) {
                    Ok(())
                } else {
                    Err(mode_reason(*k))
                }
            }
            MirKind::Intrinsic(k) => {
                if profile.intrinsics.contains(k) {
                    Ok(())
                } else {
                    Err(intrinsic_reason(*k))
                }
            }
            MirKind::Ty(k) => {
                if profile.ty_kinds.contains(k) {
                    Ok(())
                } else {
                    Err(ty_reason(*k))
                }
            }
            MirKind::IntTy(k) => {
                if profile.int_ty_kinds.contains(k) {
                    Ok(())
                } else {
                    Err(int_ty_reason(*k))
                }
            }
            MirKind::Abort(k) => {
                if profile.abort_kinds.contains(k) {
                    Ok(())
                } else {
                    Err(RejectionReason::NotInAllowlist)
                }
            }
            MirKind::Term(k) => {
                if profile.term_kinds.contains(k) {
                    Ok(())
                } else {
                    Err(term_reason(*k))
                }
            }
            MirKind::Projection(k) => {
                if profile.projection_kinds.contains(k) {
                    Ok(())
                } else {
                    Err(RejectionReason::NotInAllowlist)
                }
            }
            MirKind::Operand(k) => {
                if profile.operand_kinds.contains(k) {
                    Ok(())
                } else {
                    Err(operand_reason(*k))
                }
            }
            MirKind::FunctionRef(k) => {
                if profile.function_ref_kinds.contains(k) {
                    Ok(())
                } else {
                    Err(function_ref_reason(*k))
                }
            }
            MirKind::GenericArg(k) => {
                if profile.generic_arg_kinds.contains(k) {
                    Ok(())
                } else {
                    Err(generic_arg_reason(*k))
                }
            }
            MirKind::Vector(_) => Err(RejectionReason::Vectors),
        }
    }

    /// [`MirKind::accepts`] against the frozen v1 profile [`SUBSET_V1`].
    pub fn accepts_v1(&self) -> Result<(), RejectionReason> {
        self.accepts(&SUBSET_V1)
    }

    /// [`MirKind::accepts_v1`] as a [`GateDecision`].
    pub fn decision(&self) -> GateDecision {
        GateDecision::from_result(self.accepts_v1())
    }
}

/// Convenience: classify a descriptor against v1.
pub fn accepts(kind: MirKind) -> Result<(), RejectionReason> {
    kind.accepts_v1()
}

/// Convenience: classify a descriptor against v1 with a decision.
pub fn accepts_v1(kind: MirKind) -> Result<(), RejectionReason> {
    kind.accepts_v1()
}

/// One allowlisted `Intrinsic::SystemCall` name and its host-ABI lowering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSyscallBinding {
    /// Exact ASCII MIR system-call name.
    pub name: &'static str,
    /// Number of `List<Operand>` entries on the MIR intrinsic.
    pub mir_arity: usize,
    /// Target `SYSCALL` ID the lowerer emits.
    pub syscall: Syscall,
}

/// Closed v1 host-ABI allowlist (`docs/design/mir-subset-v1.md` §6.9).
/// `report` is the legacy two-operand Rattle log call; the 11 `rattle_*` names
/// cover every host syscall in `vm_spec::syscalls::v1` (IDs 1..=11, including
/// the read-only compute precompiles `KECCAK256`, `ECRECOVER`, and `MULDIV256`)
/// and make the priced `EMIT_LOG` topics channel reachable from MIR.
pub const HOST_SYSCALL_ALLOWLIST: [HostSyscallBinding; 12] = [
    HostSyscallBinding {
        name: "report",
        mir_arity: 2,
        syscall: Syscall::EmitLog,
    },
    HostSyscallBinding {
        name: "rattle_gas_left",
        mir_arity: 0,
        syscall: Syscall::GasLeft,
    },
    HostSyscallBinding {
        name: "rattle_read_context",
        mir_arity: 3,
        syscall: Syscall::ReadContext,
    },
    HostSyscallBinding {
        name: "rattle_storage_read",
        mir_arity: 4,
        syscall: Syscall::StorageRead,
    },
    HostSyscallBinding {
        name: "rattle_storage_write",
        mir_arity: 4,
        syscall: Syscall::StorageWrite,
    },
    HostSyscallBinding {
        name: "rattle_storage_scan_range",
        mir_arity: 4,
        syscall: Syscall::StorageScanRange,
    },
    HostSyscallBinding {
        name: "rattle_emit_log",
        mir_arity: 4,
        syscall: Syscall::EmitLog,
    },
    HostSyscallBinding {
        name: "rattle_storage_remove",
        mir_arity: 2,
        syscall: Syscall::StorageRemove,
    },
    HostSyscallBinding {
        name: "rattle_kernel_call",
        mir_arity: 4,
        syscall: Syscall::KernelCall,
    },
    HostSyscallBinding {
        name: "rattle_keccak256",
        mir_arity: 3,
        syscall: Syscall::Keccak256,
    },
    HostSyscallBinding {
        name: "rattle_ecrecover",
        mir_arity: 3,
        syscall: Syscall::Ecrecover,
    },
    HostSyscallBinding {
        name: "rattle_muldiv256",
        mir_arity: 4,
        syscall: Syscall::MulDiv256,
    },
];

/// Look up an allowlisted host-ABI system-call name.
pub fn host_syscall_binding(name: &[u8]) -> Option<HostSyscallBinding> {
    HOST_SYSCALL_ALLOWLIST
        .iter()
        .copied()
        .find(|binding| binding.name.as_bytes() == name)
}

/// The `Intrinsic::SystemCall` name check against the closed host-ABI
/// allowlist. Any other name is rejected with
/// [`RejectionReason::SystemCallIntrinsic`].
pub fn accepts_system_call_name(name: &[u8]) -> Result<(), RejectionReason> {
    if host_syscall_binding(name).is_some() {
        Ok(())
    } else {
        Err(RejectionReason::SystemCallIntrinsic)
    }
}

/// True when the binary operator carries a MIR `Mode` that the bytecode
/// `mode` operand reflects (`Add`, `Sub`, `Mul`, `Div`, `Rem`, `Shl`, `Shr`).
/// For every other kept binary operator the encoding's mode byte must be 0
/// (`Strict`) and a non-`Strict` mode is rejected with
/// [`RejectionReason::OperatorModeNotAllowed`].
pub fn binary_takes_mode(kind: BinaryOpKind) -> bool {
    matches!(
        kind,
        BinaryOpKind::Add
            | BinaryOpKind::Sub
            | BinaryOpKind::Mul
            | BinaryOpKind::Div
            | BinaryOpKind::Rem
            | BinaryOpKind::Shl
            | BinaryOpKind::Shr
    )
}

/// True when the unary operator's bytecode encoding carries a meaningful
/// mode (`Abs` in MIR; `Neg` accepts the uniform mode operand but its MIR
/// semantics is strict).
pub fn unary_takes_mode(kind: UnaryOpKind) -> bool {
    matches!(kind, UnaryOpKind::Neg | UnaryOpKind::Abs)
}

/// True when an integer width in bits fits the v1 profile's maximum (64).
pub fn accepts_int_width(width_bits: u32, profile: &SubsetProfile) -> Result<(), RejectionReason> {
    if width_bits <= profile.max_int_width_bits {
        Ok(())
    } else {
        Err(RejectionReason::Int128)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_come_from_vm_spec() {
        assert_eq!(MAX_INT_WIDTH_BITS_V1, 64);
        assert_eq!(MAX_LOCALS_V1, 4096);
        assert_eq!(
            MAX_LOCALS_V1,
            ResourceLimits::default_limits().max_locals_per_function
        );
        assert_eq!(MAX_FUNCTIONS_V1, 4096);
        assert_eq!(MAX_TYPES_V1, 65_536);
        assert_eq!(MAX_CONSTANTS_V1, 65_536);
        assert_eq!(MAX_STATICS_V1, 4096);
        assert_eq!(SUBSET_V1.max_int_width_bits, 64);
        assert_eq!(SUBSET_V1.max_locals, 4096);
    }

    #[test]
    fn source_counts_match_rattle() {
        assert_eq!(ALL_STATEMENT_KINDS.len(), 17);
        assert_eq!(ALL_RVALUE_KINDS.len(), 28);
        assert_eq!(ALL_UNARY_OP_KINDS.len(), 12);
        assert_eq!(ALL_BINARY_OP_KINDS.len(), 28);
        assert_eq!(ALL_WIDE_OP_KINDS.len(), 5);
        assert_eq!(ALL_BULK_OP_KINDS.len(), 4);
        assert_eq!(ALL_MODE_KINDS.len(), 4);
        assert_eq!(ALL_INTRINSIC_KINDS.len(), 28);
        assert_eq!(ALL_TY_KINDS.len(), 10);
        assert_eq!(ALL_INT_TY_KINDS.len(), 10);
        assert_eq!(ALL_ABORT_KINDS.len(), 5);
        assert_eq!(ALL_TERM_KINDS.len(), 11);
        assert_eq!(ALL_VECTOR_OP_KINDS.len(), 21);
        assert_eq!(ALL_PROJECTION_KINDS.len(), 4);
        assert_eq!(ALL_OPERAND_KINDS.len(), 3);
        assert_eq!(ALL_FUNCTION_REF_KINDS.len(), 4);
        assert_eq!(ALL_GENERIC_ARG_KINDS.len(), 3);
        assert_eq!(ALL_CONSTANT_KINDS.len(), 6);
        assert_eq!(ALL_DECLARATION_KINDS.len(), 4);
        assert_eq!(ALL_ENTRY_KINDS.len(), 2);
    }

    #[test]
    fn allowlist_sizes() {
        assert_eq!(SUBSET_V1.statements.len(), 13);
        assert_eq!(SUBSET_V1.rvalues.len(), 18);
        assert_eq!(SUBSET_V1.unary_ops.len(), 8);
        assert_eq!(SUBSET_V1.binary_ops.len(), 25);
        assert_eq!(SUBSET_V1.modes.len(), 3);
        assert_eq!(SUBSET_V1.intrinsics.len(), 1);
        assert_eq!(SUBSET_V1.abort_kinds.len(), 5);
        assert_eq!(SUBSET_V1.ty_kinds.len(), 7);
        assert_eq!(SUBSET_V1.int_ty_kinds.len(), 8);
        assert_eq!(SUBSET_V1.term_kinds.len(), 5);
        assert_eq!(SUBSET_V1.operand_kinds.len(), 2);
        assert_eq!(SUBSET_V1.projection_kinds.len(), 4);
        assert_eq!(SUBSET_V1.function_ref_kinds.len(), 1);
        assert_eq!(SUBSET_V1.generic_arg_kinds.len(), 1);
    }

    #[test]
    fn statements_classified() {
        for &k in &ALL_STATEMENT_KINDS {
            let allowed = SUBSET_V1.statements.contains(&k);
            let got = MirKind::Statement(k).accepts_v1();
            assert_eq!(got.is_ok(), allowed, "statement {:?}", k);
            if !allowed {
                assert_eq!(got, Err(statement_reason(k)));
            }
        }
        assert_eq!(
            MirKind::Statement(StatementKind::Vector).accepts_v1(),
            Err(RejectionReason::Vectors)
        );
        assert_eq!(
            MirKind::Statement(StatementKind::Bulk).accepts_v1(),
            Err(RejectionReason::Bulk)
        );
        assert_eq!(
            MirKind::Statement(StatementKind::ReadConstant).accepts_v1(),
            Err(RejectionReason::WitnessConstant)
        );
        assert_eq!(
            MirKind::Statement(StatementKind::WithWitness).accepts_v1(),
            Err(RejectionReason::Witness)
        );
    }

    #[test]
    fn rvalues_classified() {
        for &k in &ALL_RVALUE_KINDS {
            let allowed = SUBSET_V1.rvalues.contains(&k);
            let got = MirKind::Rvalue(k).accepts_v1();
            assert_eq!(got.is_ok(), allowed, "rvalue {:?}", k);
            if !allowed {
                assert_eq!(got, Err(rvalue_reason(k)));
            }
        }
        assert_eq!(
            MirKind::Rvalue(RvalueKind::MulAdd).accepts_v1(),
            Err(RejectionReason::Floats)
        );
        assert_eq!(
            MirKind::Rvalue(RvalueKind::FunctionPointer).accepts_v1(),
            Err(RejectionReason::FunctionPointer)
        );
        assert_eq!(
            MirKind::Rvalue(RvalueKind::TablePointer).accepts_v1(),
            Err(RejectionReason::TablePointer)
        );
        assert_eq!(
            MirKind::Rvalue(RvalueKind::ThreadLocalPointer).accepts_v1(),
            Err(RejectionReason::ThreadLocal)
        );
        assert_eq!(
            MirKind::Rvalue(RvalueKind::IsSame).accepts_v1(),
            Err(RejectionReason::GenericNotEliminated)
        );
    }

    #[test]
    fn operators_classified() {
        for &k in &ALL_UNARY_OP_KINDS {
            let allowed = SUBSET_V1.unary_ops.contains(&k);
            assert_eq!(
                MirKind::Unary(k).accepts_v1().is_ok(),
                allowed,
                "unary {:?}",
                k
            );
        }
        for &k in &ALL_BINARY_OP_KINDS {
            let allowed = SUBSET_V1.binary_ops.contains(&k);
            assert_eq!(
                MirKind::Binary(k).accepts_v1().is_ok(),
                allowed,
                "binary {:?}",
                k
            );
        }
        for &k in &ALL_WIDE_OP_KINDS {
            assert_eq!(
                MirKind::Wide(k).accepts_v1(),
                Err(RejectionReason::WideArithmetic)
            );
        }
        for &k in &ALL_BULK_OP_KINDS {
            assert_eq!(MirKind::Bulk(k).accepts_v1(), Err(RejectionReason::Bulk));
        }
        for &k in &ALL_MODE_KINDS {
            let allowed = SUBSET_V1.modes.contains(&k);
            assert_eq!(
                MirKind::Mode(k).accepts_v1().is_ok(),
                allowed,
                "mode {:?}",
                k
            );
        }
        assert_eq!(
            MirKind::Binary(BinaryOpKind::Minimum).accepts_v1(),
            Err(RejectionReason::Floats)
        );
        assert_eq!(
            MirKind::Binary(BinaryOpKind::CopySign).accepts_v1(),
            Err(RejectionReason::Floats)
        );
        assert_eq!(
            MirKind::Unary(UnaryOpKind::Sqrt).accepts_v1(),
            Err(RejectionReason::Floats)
        );
        assert_eq!(
            MirKind::Mode(ModeKind::AnyNan).accepts_v1(),
            Err(RejectionReason::Floats)
        );
    }

    #[test]
    fn intrinsics_classified() {
        for &k in &ALL_INTRINSIC_KINDS {
            let allowed = SUBSET_V1.intrinsics.contains(&k);
            assert_eq!(
                MirKind::Intrinsic(k).accepts_v1().is_ok(),
                allowed,
                "intrinsic {:?}",
                k
            );
            if !allowed {
                assert_eq!(
                    MirKind::Intrinsic(k).accepts_v1(),
                    Err(intrinsic_reason(k)),
                    "intrinsic {:?}",
                    k
                );
            }
        }
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::AtomicLoad).accepts_v1(),
            Err(RejectionReason::Atomics)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::Fence).accepts_v1(),
            Err(RejectionReason::Atomics)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::Spawn).accepts_v1(),
            Err(RejectionReason::Threads)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::Wait).accepts_v1(),
            Err(RejectionReason::Threads)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::Wake).accepts_v1(),
            Err(RejectionReason::Threads)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::Addr).accepts_v1(),
            Err(RejectionReason::PointerProvenance)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::WithExposedProvenance).accepts_v1(),
            Err(RejectionReason::PointerProvenance)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::Offset).accepts_v1(),
            Err(RejectionReason::PointerProvenance)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::Distance).accepts_v1(),
            Err(RejectionReason::PointerProvenance)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::MapPages).accepts_v1(),
            Err(RejectionReason::MemoryMapping)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::RemapPages).accepts_v1(),
            Err(RejectionReason::MemoryMapping)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::BlackBox).accepts_v1(),
            Err(RejectionReason::UnlistedIntrinsic)
        );
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::Wide).accepts_v1(),
            Err(RejectionReason::WideArithmetic)
        );
    }

    #[test]
    fn host_syscall_allowlist_is_closed() {
        assert_eq!(
            MirKind::Intrinsic(IntrinsicKind::SystemCall).accepts_v1(),
            Ok(())
        );
        assert_eq!(HOST_SYSCALL_ALLOWLIST.len(), 12);
        let mut seen_names = Vec::new();
        for binding in HOST_SYSCALL_ALLOWLIST {
            assert!(
                !seen_names.contains(&binding.name),
                "duplicate host syscall name {}",
                binding.name
            );
            seen_names.push(binding.name);
            assert_eq!(
                accepts_system_call_name(binding.name.as_bytes()),
                Ok(()),
                "{binding:?}"
            );
            assert_eq!(host_syscall_binding(binding.name.as_bytes()), Some(binding));
            assert_eq!(
                vm_spec::syscalls::v1::arity(binding.syscall.id()),
                Some(binding.syscall.arity())
            );
            if binding.name != "report" {
                assert_eq!(binding.mir_arity, binding.syscall.arity() as usize);
            }
        }
        // Every assigned v1 syscall ID (1..=11) must be reachable through a
        // `rattle_*` binding whose MIR arity matches `vm_spec::syscalls::v1`.
        for id in
            vm_spec::syscalls::v1::MIN_SYSCALL_ID_V1..=vm_spec::syscalls::v1::MAX_SYSCALL_ID_V1
        {
            let expected = Syscall::from_id(id).expect("assigned v1 syscall id");
            let matches: Vec<_> = HOST_SYSCALL_ALLOWLIST
                .iter()
                .filter(|b| b.name.starts_with("rattle_") && b.syscall == expected)
                .collect();
            assert_eq!(
                matches.len(),
                1,
                "expected exactly one rattle_* binding for {expected:?} (ID {id})"
            );
            assert_eq!(matches[0].mir_arity, expected.arity() as usize);
        }
        // `report` is the legacy two-operand call that lowers to arity-4 EMIT_LOG.
        assert_eq!(
            host_syscall_binding(b"report"),
            Some(HostSyscallBinding {
                name: "report",
                mir_arity: 2,
                syscall: Syscall::EmitLog,
            })
        );
        assert_eq!(
            host_syscall_binding(b"rattle_keccak256"),
            Some(HostSyscallBinding {
                name: "rattle_keccak256",
                mir_arity: 3,
                syscall: Syscall::Keccak256,
            })
        );
        assert_eq!(
            host_syscall_binding(b"rattle_ecrecover"),
            Some(HostSyscallBinding {
                name: "rattle_ecrecover",
                mir_arity: 3,
                syscall: Syscall::Ecrecover,
            })
        );
        assert_eq!(
            host_syscall_binding(b"rattle_muldiv256"),
            Some(HostSyscallBinding {
                name: "rattle_muldiv256",
                mir_arity: 4,
                syscall: Syscall::MulDiv256,
            })
        );
        for bad in [
            b"write".as_slice(),
            b"",
            b"report ",
            b"rattle_gas_left\0",
            b"keccak256",
            b"ecrecover",
            b"muldiv256",
            b"rattle_keccak256 ",
            b"rattle_muldiv256\0",
        ] {
            assert_eq!(
                accepts_system_call_name(bad),
                Err(RejectionReason::SystemCallIntrinsic)
            );
            assert_eq!(host_syscall_binding(bad), None);
        }
    }

    #[test]
    fn types_and_terms_classified() {
        for &k in &ALL_TY_KINDS {
            let allowed = SUBSET_V1.ty_kinds.contains(&k);
            assert_eq!(MirKind::Ty(k).accepts_v1().is_ok(), allowed, "ty {:?}", k);
        }
        for &k in &ALL_INT_TY_KINDS {
            let allowed = SUBSET_V1.int_ty_kinds.contains(&k);
            assert_eq!(
                MirKind::IntTy(k).accepts_v1().is_ok(),
                allowed,
                "int {:?}",
                k
            );
        }
        for &k in &ALL_ABORT_KINDS {
            assert_eq!(MirKind::Abort(k).accepts_v1(), Ok(()));
        }
        for &k in &ALL_TERM_KINDS {
            let allowed = SUBSET_V1.term_kinds.contains(&k);
            assert_eq!(
                MirKind::Term(k).accepts_v1().is_ok(),
                allowed,
                "term {:?}",
                k
            );
        }
        for &k in &ALL_PROJECTION_KINDS {
            assert_eq!(MirKind::Projection(k).accepts_v1(), Ok(()));
        }
        for &k in &ALL_OPERAND_KINDS {
            let allowed = SUBSET_V1.operand_kinds.contains(&k);
            assert_eq!(
                MirKind::Operand(k).accepts_v1().is_ok(),
                allowed,
                "operand {:?}",
                k
            );
        }
        for &k in &ALL_FUNCTION_REF_KINDS {
            let allowed = SUBSET_V1.function_ref_kinds.contains(&k);
            assert_eq!(
                MirKind::FunctionRef(k).accepts_v1().is_ok(),
                allowed,
                "fref {:?}",
                k
            );
        }
        for &k in &ALL_GENERIC_ARG_KINDS {
            let allowed = SUBSET_V1.generic_arg_kinds.contains(&k);
            assert_eq!(
                MirKind::GenericArg(k).accepts_v1().is_ok(),
                allowed,
                "garg {:?}",
                k
            );
        }
        for &k in &ALL_VECTOR_OP_KINDS {
            assert_eq!(
                MirKind::Vector(k).accepts_v1(),
                Err(RejectionReason::Vectors)
            );
        }
    }

    #[test]
    fn numeric_checks() {
        assert_eq!(accepts_int_width(64, &SUBSET_V1), Ok(()));
        assert_eq!(accepts_int_width(8, &SUBSET_V1), Ok(()));
        assert_eq!(
            accepts_int_width(128, &SUBSET_V1),
            Err(RejectionReason::Int128)
        );
        assert_eq!(accepts_int_width(0, &SUBSET_V1), Ok(()));
    }

    #[test]
    fn mode_carriers() {
        assert!(binary_takes_mode(BinaryOpKind::Add));
        assert!(binary_takes_mode(BinaryOpKind::Shl));
        assert!(!binary_takes_mode(BinaryOpKind::Min));
        assert!(!binary_takes_mode(BinaryOpKind::Eq));
        assert!(unary_takes_mode(UnaryOpKind::Abs));
        assert!(unary_takes_mode(UnaryOpKind::Neg));
    }

    #[test]
    fn decisions_round_trip() {
        let keep = GateDecision::from_result(Ok(()));
        assert!(keep.is_keep());
        assert_eq!(keep.reason(), None);
        let reject = GateDecision::from_result(Err(RejectionReason::Bulk));
        assert!(!reject.is_keep());
        assert_eq!(reject.reason(), Some(RejectionReason::Bulk));
        assert_eq!(
            MirKind::Statement(StatementKind::Bulk).decision(),
            GateDecision::Reject(RejectionReason::Bulk)
        );
        assert_eq!(
            MirKind::Statement(StatementKind::Assign).decision(),
            GateDecision::Keep
        );
        assert_eq!(
            RejectionReason::LayoutNotRepresentable.name(),
            "layout_not_representable"
        );
    }

    #[test]
    fn reason_names_are_unique() {
        let all = [
            RejectionReason::Threads,
            RejectionReason::Atomics,
            RejectionReason::Coroutines,
            RejectionReason::Vectors,
            RejectionReason::Bulk,
            RejectionReason::Floats,
            RejectionReason::Int128,
            RejectionReason::Witness,
            RejectionReason::WitnessConstant,
            RejectionReason::TableGenericArg,
            RejectionReason::GenericNotEliminated,
            RejectionReason::FunctionPointer,
            RejectionReason::TablePointer,
            RejectionReason::ThreadLocal,
            RejectionReason::MethodCall,
            RejectionReason::IndirectCall,
            RejectionReason::PointerProvenance,
            RejectionReason::MemoryMapping,
            RejectionReason::SystemCallIntrinsic,
            RejectionReason::UnlistedIntrinsic,
            RejectionReason::UnsupportedType,
            RejectionReason::OperatorOnUnsupportedTy,
            RejectionReason::NonIntCast,
            RejectionReason::OperatorModeNotAllowed,
            RejectionReason::WideArithmetic,
            RejectionReason::LayoutNotRepresentable,
            RejectionReason::WritableStatic,
            RejectionReason::RelocatableStatic,
            RejectionReason::InvalidConstant,
            RejectionReason::NotInAllowlist,
        ];
        let mut seen: Vec<&str> = Vec::new();
        for r in all {
            let name = r.name();
            assert!(!seen.contains(&name), "duplicate reason name {name}");
            seen.push(name);
        }
        assert_eq!(seen.len(), all.len());
    }
}
