//! Decoded instruction operands for bytecode v1.
//!
//! Shapes mirror the inline operand encodings in
//! `crates/vm-spec/src/opcodes.rs` and `docs/design/bytecode-v1.md` §2/§5:
//! `OperandRef` (5 bytes), `PlaceEnc` (`PLACE_HEADER_BYTES` + projections),
//! `SWITCH` arm tables, and fixed-width immediates. All multi-byte integers
//! are little-endian. Every field is a decoded value; no raw bytes remain.

use alloc::vec::Vec;

use vm_spec::opcodes::{AbortKind, ArithMode, ArithType, Opcode};

/// Inline `OperandRef` (5 bytes: `u8` tag + `u32` index), `vm_spec::opcodes::OperandTag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperandRef {
    /// `Copy(Local)` — local index.
    Local(u32),
    /// `Constant` — constant-pool index.
    Const(u32),
}

impl OperandRef {
    /// The referenced index (local index or const index).
    pub const fn index(self) -> u32 {
        match self {
            OperandRef::Local(i) => i,
            OperandRef::Const(i) => i,
        }
    }

    /// True when the reference names a local.
    pub const fn is_local(self) -> bool {
        matches!(self, OperandRef::Local(_))
    }
}

/// One inline `PlaceEnc` projection (`vm_spec::opcodes::ProjectionTag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Projection {
    /// `Field`: payload `variant: u32, field: u32` (8 bytes).
    Field { variant: u32, field: u32 },
    /// `Element`: payload `index: OperandRef` (5 bytes).
    Element(OperandRef),
    /// `Further`: payload `n: OperandRef` (5 bytes).
    Further(OperandRef),
    /// `Unaligned`: no payload.
    Unaligned,
}

/// Decoded `PlaceEnc`: `ptr: OperandRef`, `ty: u32`, `projections: Vec<Projection>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceEnc {
    /// Pointer operand (local or const) holding the base guest address.
    pub ptr: OperandRef,
    /// `TYPES` index the pointer points to.
    pub ty: u32,
    /// Projections in encoding order (applied left to right).
    pub projections: Vec<Projection>,
}

/// One `SWITCH` arm: a list of 64-bit test keys and a byte-offset target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchArm {
    /// Test keys matched by raw 64-bit slot equality.
    pub keys: Vec<u64>,
    /// Target byte offset within the function's `CODE` slice.
    pub target: u32,
}

/// Decoded `SWITCH` operand table (`docs/design/bytecode-v1.md` §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchTable {
    /// Arms in table order; the first arm containing the test key wins.
    pub arms: Vec<SwitchArm>,
    /// Target when no arm matches.
    pub otherwise_target: u32,
}

/// Decoded inline operands of one instruction.
///
/// The variant is determined by the instruction's [`Opcode`] (see
/// [`crate::decode_at`]); `Operand::None` is used for operand-less opcodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operand {
    /// No inline operands (`RETURN`, `UNREACHABLE`, `POP`, `DUP`, `SWAP`,
    /// `FREE_STORAGE`).
    None,
    /// `target: u32` — `JUMP`, `JUMP_IF_ZERO`, `EXIT`.
    Target(u32),
    /// `id: u32` — `LABEL`.
    Label(u32),
    /// `kind: u8` — `ABORT`.
    Abort(AbortKind),
    /// `const_index: u32` — `PUSH_CONST`.
    ConstIndex(u32),
    /// `static_index: u32` — `PUSH_STATIC`.
    StaticIndex(u32),
    /// `local: u32` — `GET_LOCAL`, `SET_LOCAL`.
    Local(u32),
    /// `PlaceEnc` — `LOAD`, `STORE`, `ADDRESS_OF`, `VARIANT_AT`.
    Place(PlaceEnc),
    /// `ty: u32, local: u32` — `ALLOC_STORAGE`.
    AllocStorage { ty: u32, local: u32 },
    /// `ty: u8` — `UNARY_NEG`, `UNARY_NOT`, `UNARY_LEADING_ZEROS`,
    /// `UNARY_TRAILING_ZEROS`, `UNARY_COUNT_ONES`, `UNARY_SWAP_BYTES`,
    /// `UNARY_REVERSE_BITS`.
    UnaryArith { ty: ArithType },
    /// `ty: u8, mode: u8` — `UNARY_ABS`.
    UnaryAbs { ty: ArithType, mode: ArithMode },
    /// `ty: u8, mode: u8` — every `BINARY_*` (0x0410..=0x0428).
    BinaryArith { ty: ArithType, mode: ArithMode },
    /// `from_ty: u32, to_ty: u32` — `CAST`, `TRUNCATING_CAST`,
    /// `SATURATING_CAST`, `BIT_CAST`.
    Cast { from_ty: u32, to_ty: u32 },
    /// `ty: u32, variant: u32` — `CONSTRUCT`.
    Construct { ty: u32, variant: u32 },
    /// `ty: u32, variant: u32, field: u32` — `EXTRACT`.
    Extract { ty: u32, variant: u32, field: u32 },
    /// `ty: u32` — `VARIANT_OF`, `SIZE_OF`, `ALIGN_OF`.
    TypeIndex(u32),
    /// `fn_index: u32` — `CALL`.
    Call(u32),
    /// `syscall_id: u16` — `SYSCALL`.
    Syscall(u16),
    /// `SWITCH` arm table.
    Switch(SwitchTable),
}

/// One decoded instruction: opcode, total encoded length, decoded operand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedOp {
    /// Decoded opcode (always an assigned `vm_spec::opcodes::Opcode`).
    pub opcode: Opcode,
    /// Total instruction length in bytes, including the 2-byte opcode.
    pub len: u32,
    /// Decoded inline operands.
    pub operand: Operand,
}
