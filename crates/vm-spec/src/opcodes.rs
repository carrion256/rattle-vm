//! Bytecode v1 opcode table (`docs/design/bytecode-v1.md` §Instruction set).
//!
//! **This enum and the table in `docs/design/bytecode-v1.md` are the same
//! contract.** Every other crate dispatches on these numbers; unassigned
//! numbers are invalid (`ErrorCode::BadOpcode`). Numbers are never reused.
//!
//! Encoding summary (all little-endian; fixed-width operands; no LEB128 in v1):
//!
//! - Instruction = `u16` opcode + inline operands as documented per variant.
//! - `OperandRef` = `u8` tag (0 = local, 1 = const pool) + `u32` index (5 bytes).
//! - `PlaceEnc` = `OperandRef ptr` + `u32 ty` + `u16 nprj` + projections.
//! - Branch targets are `u32` byte offsets from the start of the function's
//!   `CODE` slice (never file offsets).
//! - Function references are `u32` indices into the `FUNCTIONS` table.
//!
//! Prefix groups (CONVENTIONS §6):
//!
//! | Prefix | Group |
//! |---|---|
//! | `0x00xx` | control (`RETURN`, `JUMP`, `JUMP_IF_ZERO`, `SWITCH`, `EXIT`, `LABEL`, `ABORT`, `UNREACHABLE`) |
//! | `0x01xx` | stack / const / exchange (`PUSH_CONST`, `PUSH_STATIC`, `POP`, `DUP`, `SWAP`) |
//! | `0x02xx` | locals (`GET_LOCAL`, `SET_LOCAL`) |
//! | `0x03xx` | memory (`LOAD`, `STORE`, `ADDRESS_OF`, `VARIANT_AT`, `ALLOC_STORAGE`, `FREE_STORAGE`) |
//! | `0x04xx` | integer arithmetic/logic (type + mode operands) |
//! | `0x05xx` | casts (`CAST`, `TRUNCATING_CAST`, `SATURATING_CAST`, `BIT_CAST`) |
//! | `0x06xx` | aggregates / type layout queries (`CONSTRUCT`, `EXTRACT`, `VARIANT_OF`, `SIZE_OF`, `ALIGN_OF`) |
//! | `0x07xx` | calls (`CALL`, direct function only) |
//! | `0x08xx` | host / syscall (`SYSCALL`) |
//! | `0x09xx` | reserved in v1 (Bulk / Vector / coroutine; unassigned -> invalid) |
//!
//! Evidence:
//! - MIR statements: `rattle: compiler/mir/src/body.rt`
//! - MIR rvalues / operands / places: `rattle: compiler/mir/src/rvalue.rt`
//! - MIR operators: `rattle: compiler/mir/src/operator.rt`
//! - Operator behavior: `rattle: compiler/interpreter/src/language/operators.rt`

use crate::error::ErrorCode;

/// Byte length of an inline [`OperandTag`] reference: `u8` tag + `u32` index.
pub const OPERAND_REF_BYTES: usize = 5;

/// Byte length of the fixed part of a `PlaceEnc`: ptr(5) + ty(4) + nprj(2).
pub const PLACE_HEADER_BYTES: usize = 11;

/// Byte length of a `Field` projection payload: variant(4) + field(4).
pub const PROJECTION_FIELD_PAYLOAD_BYTES: usize = 8;

/// How an inline operand reference is encoded (first byte of `OperandRef`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperandTag {
    /// Copy a local (`index`: local index < `local_count`). Produces the local's
    /// slot value for scalars or its storage address for aggregates.
    Local = 0,
    /// Read a constant-pool entry (`index`: const index < `const_count`).
    /// Constants are scalar only (aggregates cannot be constants in v1).
    Const = 1,
}

impl OperandTag {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(OperandTag::Local),
            1 => Some(OperandTag::Const),
            _ => None,
        }
    }
}

/// Projection tag inside an inline `PlaceEnc` (each projection starts with this byte).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectionTag {
    /// `Field`: payload `variant: u32, field: u32` (8 bytes). Offset resolved
    /// from `TYPES[cur_ty]`.
    Field = 0,
    /// `Element`: payload `index: OperandRef` (5 bytes). Array element access
    /// with bounds check against `TYPES[cur_ty]` (Array).
    Element = 1,
    /// `Further`: payload `n: OperandRef` (5 bytes). Steps signed 32-bit
    /// `isize` or unsigned 32-bit `usize` by `n * size(cur_ty)`
    /// bytes forward; type unchanged.
    Further = 2,
    /// `Unaligned`: no payload. Sets the unaligned flag for the final access.
    Unaligned = 3,
}

impl ProjectionTag {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(ProjectionTag::Field),
            1 => Some(ProjectionTag::Element),
            2 => Some(ProjectionTag::Further),
            3 => Some(ProjectionTag::Unaligned),
            _ => None,
        }
    }
}

/// Type descriptor used by 0x04xx arithmetic/logic opcodes (`ty: u8`).
///
/// Canonical slot values are the low `width_bits()` bits, zero-extended to 64
/// bits (see `vm_types::Value`). `Bool` (8) is accepted only by the boolean
/// forms documented in §5.5 (NOT, bitwise and/or/xor/nand, Eq/Ne) and by
/// widening casts to integers; its operand slots must be canonical {0, 1}.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArithType {
    U8 = 0,
    U16 = 1,
    U32 = 2,
    U64 = 3,
    I8 = 4,
    I16 = 5,
    I32 = 6,
    I64 = 7,
    Bool = 8,
}

impl ArithType {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(ArithType::U8),
            1 => Some(ArithType::U16),
            2 => Some(ArithType::U32),
            3 => Some(ArithType::U64),
            4 => Some(ArithType::I8),
            5 => Some(ArithType::I16),
            6 => Some(ArithType::I32),
            7 => Some(ArithType::I64),
            8 => Some(ArithType::Bool),
            _ => None,
        }
    }

    pub const fn width_bits(self) -> u32 {
        match self {
            ArithType::Bool => 1,
            ArithType::U8 | ArithType::I8 => 8,
            ArithType::U16 | ArithType::I16 => 16,
            ArithType::U32 | ArithType::I32 => 32,
            ArithType::U64 | ArithType::I64 => 64,
        }
    }

    pub const fn is_signed(self) -> bool {
        matches!(
            self,
            ArithType::I8 | ArithType::I16 | ArithType::I32 | ArithType::I64
        )
    }
}

/// Overflow mode operand (`mode: u8`) for 0x04xx opcodes that take a MIR `Mode`.
///
/// Mirrors `rattle: compiler/mir/src/operator.rt` `Mode::{Strict, Wrapping,
/// Saturating}` (the float-only `AnyNan` is rejected in v1). For opcodes whose
/// MIR operator has no `Mode`, the byte must be `0` (`Strict`) and is ignored.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArithMode {
    Strict = 0,
    Wrapping = 1,
    Saturating = 2,
}

impl ArithMode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(ArithMode::Strict),
            1 => Some(ArithMode::Wrapping),
            2 => Some(ArithMode::Saturating),
            _ => None,
        }
    }
}

/// MIR `AbortKind` operand of the `ABORT` opcode (`rattle: compiler/mir/src/body.rt`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbortKind {
    UserAbort = 0,
    StackOverflow = 1,
    HeapOverflow = 2,
    TypeOverflow = 3,
    TableOverflow = 4,
}

impl AbortKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(AbortKind::UserAbort),
            1 => Some(AbortKind::StackOverflow),
            2 => Some(AbortKind::HeapOverflow),
            3 => Some(AbortKind::TypeOverflow),
            4 => Some(AbortKind::TableOverflow),
            _ => None,
        }
    }

    /// Trap code this MIR abort raises (CONVENTIONS §8 `2xx` range).
    pub const fn trap_code(self) -> ErrorCode {
        match self {
            AbortKind::UserAbort => ErrorCode::UserAbort,
            AbortKind::StackOverflow => ErrorCode::StackOverflow,
            AbortKind::HeapOverflow => ErrorCode::HeapOverflow,
            AbortKind::TypeOverflow => ErrorCode::TypeOverflow,
            AbortKind::TableOverflow => ErrorCode::TableOverflow,
        }
    }
}

/// Bytecode v1 opcode (`u16`). The numeric values are the ABI.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Opcode {
    // ---- 0x00xx: control ----------------------------------------------------
    /// `RETURN` — encode: no operands. Stack: pops 1 (return value), returns.
    /// The popped slot is the function's result; an aggregate result is a
    /// pointer whose bytes `CALL` copies before popping the callee frame.
    /// Traps: none. (MIR `Return(Operand)` preceded by pushing the operand.)
    Return = 0x0000,

    /// `JUMP` — encode: `target: u32`. Stack: 0->0. Unconditional branch within
    /// the current function's `CODE` slice.
    Jump = 0x0001,

    /// `JUMP_IF_ZERO` — encode: `target: u32`. Stack: pops 1. Jumps when the
    /// popped slot is `0` (bool `false`), else falls through.
    JumpIfZero = 0x0002,

    /// `SWITCH` — encode: `n_arms: u16`, then for each arm
    /// `{ n_keys: u16, keys: [u64; n_keys], target: u32 }`, then
    /// `otherwise_target: u32`. Stack: pops 1 (the test value, raw 64-bit slot
    /// bits). Jumps to the first arm (in table order) containing a key equal to
    /// the test value; else jumps to `otherwise_target`. Empty arms never match.
    Switch = 0x0003,

    /// `EXIT` — encode: `target: u32`. Stack: 0->0. Identical runtime behavior
    /// to `JUMP`; emitted when lowering MIR `Exit(depth)` after the lowerer has
    /// resolved the enclosing block/loop target and emitted any `FREE_STORAGE`
    /// needed for `WithStorage` bodies left behind.
    Exit = 0x0004,

    /// `LABEL` — encode: `id: u32`. Stack: 0->0. No-op marker/anchor; branch
    /// targets may point at any instruction start, `LABEL` is optional and
    /// carries debug/label provenance. `id` is informational.
    Label = 0x0005,

    /// `ABORT` — encode: `kind: u8` (`AbortKind` 0..=4). Stack: 0->0. Traps
    /// with `AbortKind::trap_code()` (`2xx`).
    Abort = 0x0006,

    /// `UNREACHABLE` — encode: no operands. Stack: 0->0. Traps `Unreachable`
    /// (205).
    Unreachable = 0x0007,

    // ---- 0x01xx: stack / const / exchange -----------------------------------
    /// `PUSH_CONST` — encode: `const_index: u32`. Stack: 0->1. Pushes the
    /// constant-pool entry's 64-bit slot value.
    PushConst = 0x0100,

    /// `PUSH_STATIC` — encode: `static_index: u32`. Stack: 0->1. Pushes the
    /// guest address (`u32` zero-extended) of the static's block in ReadOnly:
    /// `ReadOnly.base + STATICS[static_index].offset`.
    PushStatic = 0x0101,

    /// `POP` — encode: no operands. Stack: pops 1, pushes 0. Discards top slot.
    Pop = 0x0102,

    /// `DUP` — encode: no operands. Stack: requires depth >= 1, pushes a copy
    /// of the top slot (+1 net).
    Dup = 0x0103,

    /// `SWAP` — encode: no operands. Stack: requires depth >= 2, swaps the top
    /// two slots (0 net).
    Swap = 0x0104,

    // ---- 0x02xx: locals -----------------------------------------------------
    /// `GET_LOCAL` — encode: `local: u32`. Stack: 0->1. Scalar/Unit local: pushes
    /// its 8-byte slot word. Aggregate local: pushes the address (`u32`
    /// zero-extended) of its frame storage.
    GetLocal = 0x0200,

    /// `SET_LOCAL` — encode: `local: u32`. Stack: pops 1. Scalar/Unit local:
    /// stores the slot word in the local's 8-byte storage. Aggregate local:
    /// copies `TYPES[local.ty].size` bytes from the pointer in the popped slot
    /// into the local's frame storage (overlap-safe).
    SetLocal = 0x0201,

    // ---- 0x03xx: memory -----------------------------------------------------
    /// `LOAD` — encode: `PlaceEnc`. Stack: 0->1. Computes the place
    /// (address, final type, unaligned flag) and reads it: scalar -> value
    /// slot; aggregate -> copies `size` bytes into the frame temp block and
    /// pushes its address.
    Load = 0x0300,

    /// `STORE` — encode: `PlaceEnc`. Stack: pops 1 (value). Writes to the place:
    /// scalar -> writes low `size` bytes of the slot; aggregate -> the popped
    /// slot is a pointer to source bytes, copies `size` bytes.
    Store = 0x0301,

    /// `ADDRESS_OF` — encode: `PlaceEnc`. Stack: 0->1. Computes the place
    /// address and pushes it (`u32` zero-extended); performs no memory access
    /// (no region/alignment check; 32-bit address overflow traps `BadAddress`).
    AddressOf = 0x0302,

    /// `VARIANT_AT` — encode: `PlaceEnc`. Stack: 0->1. The place's final type
    /// must be `Enum`; reads the discriminant tag at `addr + tag_offset` with
    /// `tag_size` bytes (LE) and pushes it zero-extended to 64 bits.
    VariantAt = 0x0303,

    /// `ALLOC_STORAGE` — encode: `ty: u32, local: u32` (`local` must be a Ref
    /// local). Stack: 0->0. Lowers MIR `WithStorage(Local, Ty, body)`:
    /// allocates `TYPES[ty].size` bytes (aligned to `TYPES[ty].align`,
    /// zero-filled) from the dedicated LIFO `StorageStack`, saves the previous
    /// arena mark on the frame's storage stack, and stores the block address
    /// into `local`. Traps `HeapOverflow` on exhaustion.
    AllocStorage = 0x0304,

    /// `FREE_STORAGE` — encode: no operands. Stack: 0->0. Releases the most
    /// recent `ALLOC_STORAGE` block (restores the saved arena mark). Underflow
    /// traps `InvalidOperand` (209) until static LIFO validation lands.
    FreeStorage = 0x0305,

    // ---- 0x04xx: integer arithmetic / logic ---------------------------------
    //
    // Every 0x04xx opcode is integer-only (`ArithType`), pops its operand(s)
    // from the value stack and pushes one canonical slot. `mode: ArithMode` is
    // present on BINARY_* uniformly and on UNARY_ABS; where the MIR operator
    // has no Mode the byte must be 0 (Strict) and is ignored.
    /// `UNARY_NEG` — encode: `ty: u8, mode: u8`. Stack: 1->1. Signed types
    /// per `Neg(Mode)`; strict overflow traps `Overflow`.
    UnaryNeg = 0x0400,

    /// `UNARY_NOT` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 1->1.
    /// Bitwise not within an integer width; `ty = Bool` returns 1-x.
    UnaryNot = 0x0401,

    /// `UNARY_ABS` — encode: `ty: u8, mode: u8`. Stack: 1->1. Signed types
    /// only; `mode` 0..=2. Strict traps `Overflow` on `MIN`.
    UnaryAbs = 0x0402,

    /// `UNARY_LEADING_ZEROS` — encode: `ty: u8, mode: u8` (mode must be 0).
    /// Stack: 1->1. Count over the type's width; zero -> width.
    UnaryLeadingZeros = 0x0403,

    /// `UNARY_TRAILING_ZEROS` — encode: `ty: u8, mode: u8` (mode must be 0).
    /// Stack: 1->1. Zero -> width.
    UnaryTrailingZeros = 0x0404,

    /// `UNARY_COUNT_ONES` — encode: `ty: u8, mode: u8` (mode must be 0).
    /// Stack: 1->1.
    UnaryCountOnes = 0x0405,

    /// `UNARY_SWAP_BYTES` — encode: `ty: u8, mode: u8` (mode must be 0).
    /// Stack: 1->1. Byte swap within the type's width (wrapping).
    UnarySwapBytes = 0x0406,

    /// `UNARY_REVERSE_BITS` — encode: `ty: u8, mode: u8` (mode must be 0).
    /// Stack: 1->1. Bit reversal within the type's width (wrapping).
    UnaryReverseBits = 0x0407,

    /// `BINARY_ADD` — encode: `ty: u8, mode: u8`. Stack: pops 2 (left then
    /// right is top), pushes 1. Mode 0/1/2.
    BinaryAdd = 0x0410,

    /// `BINARY_SUB` — encode: `ty: u8, mode: u8`. Stack: 2->1.
    BinarySub = 0x0411,

    /// `BINARY_MUL` — encode: `ty: u8, mode: u8`. Stack: 2->1.
    BinaryMul = 0x0412,

    /// `BINARY_DIV` — encode: `ty: u8, mode: u8`. Stack: 2->1. Division by zero
    /// traps `DivisionByZero` (206); signed `MIN / -1` per mode.
    BinaryDiv = 0x0413,

    /// `BINARY_REM` — encode: `ty: u8, mode: u8`. Stack: 2->1. Division by zero
    /// traps `DivisionByZero`; signed `MIN % -1` per mode.
    BinaryRem = 0x0414,

    /// `BINARY_MIN` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryMin = 0x0415,

    /// `BINARY_MAX` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryMax = 0x0416,

    /// `BINARY_BIT_AND` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryBitAnd = 0x0417,

    /// `BINARY_BIT_OR` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryBitOr = 0x0418,

    /// `BINARY_BIT_XOR` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryBitXor = 0x0419,

    /// `BINARY_BIT_NAND` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    /// `!(a & b)` within width.
    BinaryBitNand = 0x041A,

    /// `BINARY_SHL` — encode: `ty: u8, mode: u8`. Stack: 2->1. Shift amount
    /// reduced per mode (strict requires amount in range, else `ShiftOutOfRange`).
    BinaryShl = 0x041B,

    /// `BINARY_SHR` — encode: `ty: u8, mode: u8`. Stack: 2->1. Arithmetic for
    /// signed types, logical for unsigned.
    BinaryShr = 0x041C,

    /// `BINARY_ROTATE_LEFT` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryRotateLeft = 0x041D,

    /// `BINARY_ROTATE_RIGHT` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryRotateRight = 0x041E,

    /// `BINARY_BIT_DEPOSIT` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryBitDeposit = 0x041F,

    /// `BINARY_BIT_EXTRACT` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryBitExtract = 0x0420,

    /// `BINARY_CARRYLESS_MUL` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryCarrylessMul = 0x0421,

    /// `BINARY_EQ` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    /// Pushes bool slot (0/1).
    BinaryEq = 0x0422,

    /// `BINARY_NE` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryNe = 0x0423,

    /// `BINARY_LT` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryLt = 0x0424,

    /// `BINARY_LE` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryLe = 0x0425,

    /// `BINARY_GT` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryGt = 0x0426,

    /// `BINARY_GE` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    BinaryGe = 0x0427,

    /// `BINARY_THREE_WAY` — encode: `ty: u8, mode: u8` (mode must be 0). Stack: 2->1.
    /// Pushes an `i8` in the canonical slot: `0xFF` (-1) if left < right,
    /// `0x00` (0) if equal, `0x01` (+1) if left > right.
    /// Evidence: `rattle: compiler/interpreter/src/language/operators.rt`
    /// `three_way`.
    BinaryThreeWay = 0x0428,

    /// `PTR_EQ` — encode: no operands. Stack: 2->1. Compares two Ref slots
    /// (canonical u32 addresses) as raw 64-bit words; pushes bool 0/1.
    PtrEq = 0x0429,

    /// `PTR_NE` — encode: no operands. Stack: 2->1. Inequality of two Ref
    /// slots, pushes bool 0/1.
    PtrNe = 0x042A,

    // ---- 0x05xx: casts ------------------------------------------------------
    /// `CAST` — encode: `from_ty: u32, to_ty: u32` (indices into `TYPES`:
    /// Int->Int, or Bool->Int widening). Stack: 1->1. Strict cast; out-of-range
    /// traps `Overflow`.
    Cast = 0x0500,

    /// `TRUNCATING_CAST` — encode: `from_ty: u32, to_ty: u32`. Stack: 1->1.
    /// Wrapping integer cast (low target-width bits).
    TruncatingCast = 0x0501,

    /// `SATURATING_CAST` — encode: `from_ty: u32, to_ty: u32`. Stack: 1->1.
    /// Clamps out-of-range values to the target min/max.
    SaturatingCast = 0x0502,

    /// `BIT_CAST` — encode: `from_ty: u32, to_ty: u32`. Stack: 1->1. Same-size
    /// reinterpretation: Int->Int, or Ref->Ref (a u32 address no-op, preserving
    /// provenance blindness). Validator requires equal size.
    BitCast = 0x0503,

    // ---- 0x06xx: aggregates / type layout -----------------------------------
    /// `CONSTRUCT` — encode: `ty: u32, variant: u32`. Stack: pops
    /// `field_count` (from `TYPES[ty]` for `variant`; record requires
    /// `variant == 0`), pushes 1 (temp block address). Zero-fills a temp block
    /// of `TYPES[ty].size`, writes fields in order, writes the variant's
    /// discriminant tag (for Enums).
    Construct = 0x0600,

    /// `EXTRACT` — encode: `ty: u32, variant: u32, field: u32`. Stack: 1->1.
    /// Pops an aggregate pointer of type `ty`; reads field `field` of
    /// `variant`. Scalar field -> value slot; aggregate field -> copies into
    /// temp block and pushes its address.
    Extract = 0x0601,

    /// `VARIANT_OF` — encode: `ty: u32`. Stack: 1->1. Pops an aggregate pointer
    /// of enum type `ty`; pushes its discriminant (zero-extended).
    VariantOf = 0x0602,

    /// `SIZE_OF` — encode: `ty: u32`. Stack: 0->1. Pushes `TYPES[ty].size`.
    SizeOf = 0x0603,

    /// `ALIGN_OF` — encode: `ty: u32`. Stack: 0->1. Pushes `TYPES[ty].align`.
    AlignOf = 0x0604,

    // ---- 0x07xx: calls ------------------------------------------------------
    /// `CALL` — encode: `fn_index: u32`. Stack: pops `param_count` (from the
    /// callee's `FUNCTIONS` metadata), pushes 1 (return value). Direct MIR
    /// `FunctionRef::Function` only; no generic arguments in v1.
    Call = 0x0700,

    // ---- 0x08xx: host / syscall ---------------------------------------------
    /// `SYSCALL` — encode: `syscall_id: u16` (valid IDs 1..=8). Stack: pops
    /// `arity(id)` argument slots, pushes 1 result slot on success; non-zero
    /// host status traps with the `4xx`/`5xx`/`6xx` code.
    Syscall = 0x0800,
}

/// Every assigned opcode, ascending. Useful for exhaustive tests/tables.
pub const ALL_OPCODES: [Opcode; 67] = [
    Opcode::Return,
    Opcode::Jump,
    Opcode::JumpIfZero,
    Opcode::Switch,
    Opcode::Exit,
    Opcode::Label,
    Opcode::Abort,
    Opcode::Unreachable,
    Opcode::PushConst,
    Opcode::PushStatic,
    Opcode::Pop,
    Opcode::Dup,
    Opcode::Swap,
    Opcode::GetLocal,
    Opcode::SetLocal,
    Opcode::Load,
    Opcode::Store,
    Opcode::AddressOf,
    Opcode::VariantAt,
    Opcode::AllocStorage,
    Opcode::FreeStorage,
    Opcode::UnaryNeg,
    Opcode::UnaryNot,
    Opcode::UnaryAbs,
    Opcode::UnaryLeadingZeros,
    Opcode::UnaryTrailingZeros,
    Opcode::UnaryCountOnes,
    Opcode::UnarySwapBytes,
    Opcode::UnaryReverseBits,
    Opcode::BinaryAdd,
    Opcode::BinarySub,
    Opcode::BinaryMul,
    Opcode::BinaryDiv,
    Opcode::BinaryRem,
    Opcode::BinaryMin,
    Opcode::BinaryMax,
    Opcode::BinaryBitAnd,
    Opcode::BinaryBitOr,
    Opcode::BinaryBitXor,
    Opcode::BinaryBitNand,
    Opcode::BinaryShl,
    Opcode::BinaryShr,
    Opcode::BinaryRotateLeft,
    Opcode::BinaryRotateRight,
    Opcode::BinaryBitDeposit,
    Opcode::BinaryBitExtract,
    Opcode::BinaryCarrylessMul,
    Opcode::BinaryEq,
    Opcode::BinaryNe,
    Opcode::BinaryLt,
    Opcode::BinaryLe,
    Opcode::BinaryGt,
    Opcode::BinaryGe,
    Opcode::BinaryThreeWay,
    Opcode::PtrEq,
    Opcode::PtrNe,
    Opcode::Cast,
    Opcode::TruncatingCast,
    Opcode::SaturatingCast,
    Opcode::BitCast,
    Opcode::Construct,
    Opcode::Extract,
    Opcode::VariantOf,
    Opcode::SizeOf,
    Opcode::AlignOf,
    Opcode::Call,
    Opcode::Syscall,
];

impl Opcode {
    /// Numeric opcode (the ABI value).
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Alias for [`Opcode::to_u16`].
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Decode a `u16` opcode; `None` for unassigned/reserved numbers.
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0x0000 => Some(Opcode::Return),
            0x0001 => Some(Opcode::Jump),
            0x0002 => Some(Opcode::JumpIfZero),
            0x0003 => Some(Opcode::Switch),
            0x0004 => Some(Opcode::Exit),
            0x0005 => Some(Opcode::Label),
            0x0006 => Some(Opcode::Abort),
            0x0007 => Some(Opcode::Unreachable),
            0x0100 => Some(Opcode::PushConst),
            0x0101 => Some(Opcode::PushStatic),
            0x0102 => Some(Opcode::Pop),
            0x0103 => Some(Opcode::Dup),
            0x0104 => Some(Opcode::Swap),
            0x0200 => Some(Opcode::GetLocal),
            0x0201 => Some(Opcode::SetLocal),
            0x0300 => Some(Opcode::Load),
            0x0301 => Some(Opcode::Store),
            0x0302 => Some(Opcode::AddressOf),
            0x0303 => Some(Opcode::VariantAt),
            0x0304 => Some(Opcode::AllocStorage),
            0x0305 => Some(Opcode::FreeStorage),
            0x0400 => Some(Opcode::UnaryNeg),
            0x0401 => Some(Opcode::UnaryNot),
            0x0402 => Some(Opcode::UnaryAbs),
            0x0403 => Some(Opcode::UnaryLeadingZeros),
            0x0404 => Some(Opcode::UnaryTrailingZeros),
            0x0405 => Some(Opcode::UnaryCountOnes),
            0x0406 => Some(Opcode::UnarySwapBytes),
            0x0407 => Some(Opcode::UnaryReverseBits),
            0x0410 => Some(Opcode::BinaryAdd),
            0x0411 => Some(Opcode::BinarySub),
            0x0412 => Some(Opcode::BinaryMul),
            0x0413 => Some(Opcode::BinaryDiv),
            0x0414 => Some(Opcode::BinaryRem),
            0x0415 => Some(Opcode::BinaryMin),
            0x0416 => Some(Opcode::BinaryMax),
            0x0417 => Some(Opcode::BinaryBitAnd),
            0x0418 => Some(Opcode::BinaryBitOr),
            0x0419 => Some(Opcode::BinaryBitXor),
            0x041A => Some(Opcode::BinaryBitNand),
            0x041B => Some(Opcode::BinaryShl),
            0x041C => Some(Opcode::BinaryShr),
            0x041D => Some(Opcode::BinaryRotateLeft),
            0x041E => Some(Opcode::BinaryRotateRight),
            0x041F => Some(Opcode::BinaryBitDeposit),
            0x0420 => Some(Opcode::BinaryBitExtract),
            0x0421 => Some(Opcode::BinaryCarrylessMul),
            0x0422 => Some(Opcode::BinaryEq),
            0x0423 => Some(Opcode::BinaryNe),
            0x0424 => Some(Opcode::BinaryLt),
            0x0425 => Some(Opcode::BinaryLe),
            0x0426 => Some(Opcode::BinaryGt),
            0x0427 => Some(Opcode::BinaryGe),
            0x0428 => Some(Opcode::BinaryThreeWay),
            0x0429 => Some(Opcode::PtrEq),
            0x042A => Some(Opcode::PtrNe),
            0x0500 => Some(Opcode::Cast),
            0x0501 => Some(Opcode::TruncatingCast),
            0x0502 => Some(Opcode::SaturatingCast),
            0x0503 => Some(Opcode::BitCast),
            0x0600 => Some(Opcode::Construct),
            0x0601 => Some(Opcode::Extract),
            0x0602 => Some(Opcode::VariantOf),
            0x0603 => Some(Opcode::SizeOf),
            0x0604 => Some(Opcode::AlignOf),
            0x0700 => Some(Opcode::Call),
            0x0800 => Some(Opcode::Syscall),
            _ => None,
        }
    }

    /// Prefix group byte (`value >> 8`), matching CONVENTIONS §6.
    pub const fn group(self) -> u16 {
        self.to_u16() >> 8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn opcode_numbers_are_exact() {
        assert_eq!(Opcode::Return.to_u16(), 0x0000);
        assert_eq!(Opcode::Unreachable.to_u16(), 0x0007);
        assert_eq!(Opcode::Syscall.to_u16(), 0x0800);
        assert_eq!(Opcode::BinaryThreeWay.to_u16(), 0x0428);
        assert_eq!(Opcode::PtrEq.to_u16(), 0x0429);
        assert_eq!(Opcode::PtrNe.to_u16(), 0x042A);
        assert_eq!(Opcode::BinaryThreeWay.group(), 0x04);
        assert_eq!(Opcode::Syscall.group(), 0x08);
    }

    #[test]
    fn all_opcodes_round_trip_and_are_unique() {
        let mut prev: Option<u16> = None;
        for &op in &ALL_OPCODES {
            let n = op.to_u16();
            assert_eq!(Opcode::from_u16(n), Some(op));
            assert_eq!(Opcode::from_u16(n).map(|o| o.to_u16()), Some(n));
            if let Some(p) = prev {
                assert!(n > p);
            }
            prev = Some(n);
        }
    }

    #[test]
    fn unassigned_and_reserved_numbers_are_none() {
        for n in [
            0x0008u16, 0x00FF, 0x0105, 0x0202, 0x0306, 0x0408, 0x040F, 0x042B, 0x0504, 0x0605,
            0x0701, 0x0801, 0x0900, 0x09FF, 0x0A00, 0xFFFF,
        ] {
            assert_eq!(Opcode::from_u16(n), None);
        }
    }

    #[test]
    fn arith_type_descriptors() {
        for (code, ty) in [
            (0u8, ArithType::U8),
            (1, ArithType::U16),
            (2, ArithType::U32),
            (3, ArithType::U64),
            (4, ArithType::I8),
            (5, ArithType::I16),
            (6, ArithType::I32),
            (7, ArithType::I64),
            (8, ArithType::Bool),
        ] {
            assert_eq!(ArithType::from_u8(code), Some(ty));
            assert_eq!(ty.as_u8(), code);
        }
        assert_eq!(ArithType::from_u8(9), None);
        assert_eq!(ArithType::Bool.width_bits(), 1);
        assert_eq!(ArithType::U32.width_bits(), 32);
        assert_eq!(ArithType::I64.width_bits(), 64);
        assert!(ArithType::I16.is_signed());
        assert!(!ArithType::U16.is_signed());
    }

    #[test]
    fn modes_and_abort_kinds() {
        assert_eq!(ArithMode::from_u8(0), Some(ArithMode::Strict));
        assert_eq!(ArithMode::from_u8(1), Some(ArithMode::Wrapping));
        assert_eq!(ArithMode::from_u8(2), Some(ArithMode::Saturating));
        assert_eq!(ArithMode::from_u8(3), None);

        assert_eq!(AbortKind::from_u8(0), Some(AbortKind::UserAbort));
        assert_eq!(AbortKind::from_u8(4), Some(AbortKind::TableOverflow));
        assert_eq!(AbortKind::from_u8(5), None);
        assert_eq!(AbortKind::UserAbort.trap_code(), ErrorCode::UserAbort);
        assert_eq!(
            AbortKind::StackOverflow.trap_code(),
            ErrorCode::StackOverflow
        );
        assert_eq!(AbortKind::HeapOverflow.trap_code(), ErrorCode::HeapOverflow);
        assert_eq!(AbortKind::TypeOverflow.trap_code(), ErrorCode::TypeOverflow);
        assert_eq!(
            AbortKind::TableOverflow.trap_code(),
            ErrorCode::TableOverflow
        );
    }

    #[test]
    fn operand_and_projection_tags() {
        assert_eq!(OperandTag::from_u8(0), Some(OperandTag::Local));
        assert_eq!(OperandTag::from_u8(1), Some(OperandTag::Const));
        assert_eq!(OperandTag::from_u8(2), None);
        assert_eq!(ProjectionTag::from_u8(0), Some(ProjectionTag::Field));
        assert_eq!(ProjectionTag::from_u8(1), Some(ProjectionTag::Element));
        assert_eq!(ProjectionTag::from_u8(2), Some(ProjectionTag::Further));
        assert_eq!(ProjectionTag::from_u8(3), Some(ProjectionTag::Unaligned));
        assert_eq!(ProjectionTag::from_u8(4), None);
    }
}
