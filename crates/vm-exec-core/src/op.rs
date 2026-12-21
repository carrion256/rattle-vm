//! Decoded instruction operands for bytecode v1.
//!
//! Shapes mirror the inline operand encodings in
//! `crates/vm-spec/src/opcodes.rs` and `docs/design/bytecode-v1.md` §2/§5:
//! `OperandRef` (5 bytes), `PlaceEnc` (`PLACE_HEADER_BYTES` + projections),
//! `SWITCH` arm tables, and fixed-width immediates. All multi-byte integers
//! are little-endian. Every field is a decoded value; no raw bytes remain.

use core::fmt;
use core::ops::Index;

use vm_spec::limits::MAX_PROJECTIONS_PER_PLACE_V1;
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

/// Inline decoded PlaceEnc projections, bounded by
/// `MAX_PROJECTIONS_PER_PLACE_V1` (no heap allocation).
#[derive(Clone)]
pub struct PlaceProjections {
    entries: [Projection; MAX_PROJECTIONS_PER_PLACE_V1 as usize],
    len: u8,
}

impl PlaceProjections {
    /// Empty projection list.
    pub(crate) const fn new() -> Self {
        Self {
            entries: [Projection::Unaligned; MAX_PROJECTIONS_PER_PLACE_V1 as usize],
            len: 0,
        }
    }

    /// Append one projection; returns `false` if the inline cap is reached.
    pub(crate) fn try_push(&mut self, projection: Projection) -> bool {
        let index = self.len as usize;
        if index >= MAX_PROJECTIONS_PER_PLACE_V1 as usize {
            return false;
        }
        self.entries[index] = projection;
        self.len += 1;
        true
    }

    /// Number of decoded projections.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// True when no projections are present.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Decoded projections in encoding order.
    pub fn as_slice(&self) -> &[Projection] {
        match self.entries.get(..self.len as usize) {
            Some(slice) => slice,
            None => &[],
        }
    }
}

impl Index<usize> for PlaceProjections {
    type Output = Projection;

    fn index(&self, index: usize) -> &Projection {
        &self.as_slice()[index]
    }
}

impl<'a> IntoIterator for &'a PlaceProjections {
    type Item = &'a Projection;
    type IntoIter = core::slice::Iter<'a, Projection>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl PartialEq for PlaceProjections {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for PlaceProjections {}

impl fmt::Debug for PlaceProjections {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

/// Decoded `PlaceEnc`: `ptr: OperandRef`, `ty: u32`, inline projections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceEnc {
    /// Pointer operand (local or const) holding the base guest address.
    pub ptr: OperandRef,
    /// `TYPES` index the pointer points to.
    pub ty: u32,
    /// Projections in encoding order (applied left to right).
    pub projections: PlaceProjections,
}

/// One flattened `SWITCH` entry: a 64-bit test key and its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchEntry {
    /// Test key matched by raw 64-bit slot equality.
    pub key: u64,
    /// Target byte offset within the function's `CODE` slice.
    pub target: u32,
}

/// Decoded `SWITCH` operand table (`docs/design/bytecode-v1.md` §5.1):
/// strictly ascending keys, binary-searched in O(log K) comparisons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchTable {
    /// Byte offset of the first 12-byte entry inside the instruction's CODE slice.
    pub entries_offset: u32,
    /// Number of entries in the inline table.
    pub n_entries: u16,
    /// Target when no entry matches.
    pub otherwise_target: u32,
}

impl SwitchTable {
    /// Number of inline entries.
    pub const fn len(&self) -> u16 {
        self.n_entries
    }

    /// True when there are no inline entries.
    pub const fn is_empty(&self) -> bool {
        self.n_entries == 0
    }

    /// Decode entry `index` from `code` without allocating.
    pub fn entry(&self, code: &[u8], index: u16) -> Option<SwitchEntry> {
        if index >= self.n_entries {
            return None;
        }
        let start = self.entries_offset as usize + (index as usize) * 12;
        let bytes = code.get(start..start.checked_add(12)?)?;
        let mut key_bytes = [0u8; 8];
        key_bytes.copy_from_slice(&bytes[..8]);
        let mut target_bytes = [0u8; 4];
        target_bytes.copy_from_slice(&bytes[8..12]);
        Some(SwitchEntry {
            key: u64::from_le_bytes(key_bytes),
            target: u32::from_le_bytes(target_bytes),
        })
    }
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
    /// `ty: u8, mode: u8` — every `0x04xx` unary op (`0x0400..=0x0407`).
    /// Mode-less MIR operators carry mode 0 (`Strict`).
    UnaryArith { ty: ArithType, mode: ArithMode },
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
