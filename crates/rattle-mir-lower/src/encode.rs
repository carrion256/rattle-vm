//! Little-endian encoding helpers for the `.rvm` v1 container and its
//! instructions (`docs/design/bytecode-v1.md` §2–§3, `docs/design/lowering.md`
//! §6–§7).
//!
//! All integers little-endian, fixed-width, **no LEB128** in v1. This module
//! writes bytes into a caller's `Vec<u8>`; it never allocates on its own except
//! through that buffer, never panics, and only uses numbers from `vm-spec`.
//!
//! What is trusted here: the caller. `vm-validate` re-checks every container at
//! deploy time (CONVENTIONS §5).

use vm_spec::bytecode::{SectionTag, DIRECTORY_ENTRY_LEN, HEADER_LEN, MAX_SECTIONS_V1};
use vm_spec::limits::MAX_SWITCH_ENTRIES_V1;
use vm_spec::opcodes::{
    AbortKind, ArithMode, ArithType, Opcode, OperandTag, ProjectionTag, OPERAND_REF_BYTES,
    PLACE_HEADER_BYTES, PROJECTION_FIELD_PAYLOAD_BYTES,
};
use vm_spec::{BYTECODE_MAGIC, BYTECODE_VERSION_V1, CONTRACT_ABI_VERSION_V1};

/// Byte length of an instruction opcode word (`u16`).
pub const INSTR_OPCODE_BYTES: usize = 2;

/// Append one byte.
pub fn write_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

/// Append a little-endian `u16`.
pub fn write_u16_le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Append a little-endian `u32`.
pub fn write_u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Append a little-endian `u64`.
pub fn write_u64_le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Append raw bytes.
pub fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
}

/// Round `value` up to a multiple of `align` (saturating; `align == 0` returns
/// `value`).
pub fn align_up(value: usize, align: usize) -> usize {
    if align == 0 {
        return value;
    }
    let remainder = value % align;
    if remainder == 0 {
        value
    } else {
        value.saturating_add(align - remainder)
    }
}

/// Round `value` up to a multiple of 4, mirroring the private `align_up_4` in
/// `vm_spec::bytecode`.
pub fn align_up_4(value: usize) -> usize {
    value.saturating_add(3) & !3
}

/// Append zero bytes until `out.len() == offset` (no-op if already past it).
pub fn pad_to(out: &mut Vec<u8>, offset: usize) {
    while out.len() < offset {
        out.push(0);
    }
}

/// Append the fixed 28-byte `.rvm` v1 header: magic `RVM\x01`,
/// `bytecode_version` 1, `abi_version` 1, 16-byte NUL-padded profile id
/// `"rattle-vm-v1"`, `flags` 0. Matches `vm_spec::bytecode::parse_header`.
pub fn encode_header(out: &mut Vec<u8>) {
    write_bytes(out, &BYTECODE_MAGIC);
    write_u16_le(out, BYTECODE_VERSION_V1);
    write_u16_le(out, CONTRACT_ABI_VERSION_V1);
    write_bytes(out, &vm_spec::bytecode::profile_id_field());
    write_u32_le(out, 0);
}

/// One planned section: tag, absolute file offset, byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionPlan {
    pub tag: SectionTag,
    pub offset: u32,
    pub len: u32,
}

/// Plan the canonical section layout for payload lengths in tag order
/// (`vm_spec::bytecode::parse_directory`: entries strictly increasing by tag,
/// 4-byte aligned offsets, each section at `align_up_4(end of previous)`, the
/// first at `align_up_4(HEADER_LEN + 4 + 10 * count)`).
///
/// Returns `None` for more than `MAX_SECTIONS_V1` sections, non-increasing tags,
/// or offsets past `u32::MAX`.
pub fn plan_sections(payload_lens: &[(SectionTag, u32)]) -> Option<Vec<SectionPlan>> {
    let count = payload_lens.len();
    if count > MAX_SECTIONS_V1 {
        return None;
    }
    let mut plans = Vec::with_capacity(count);
    let mut cursor = align_up_4(HEADER_LEN + 4 + count * DIRECTORY_ENTRY_LEN);
    let mut previous_tag: u16 = 0;
    for &(tag, len) in payload_lens {
        let tag_number = tag.as_u16();
        if tag_number <= previous_tag {
            return None;
        }
        previous_tag = tag_number;
        if cursor > u32::MAX as usize {
            return None;
        }
        plans.push(SectionPlan {
            tag,
            offset: cursor as u32,
            len,
        });
        cursor = align_up_4(cursor.checked_add(len as usize)?);
    }
    Some(plans)
}

/// Append the section directory: `u32 section_count`, then each entry as
/// `tag: u16, offset: u32, len: u32` (10 bytes). The caller writes the sections
/// themselves at the planned offsets.
pub fn encode_directory(out: &mut Vec<u8>, plans: &[SectionPlan]) {
    write_u32_le(out, plans.len() as u32);
    for plan in plans {
        write_u16_le(out, plan.tag.as_u16());
        write_u32_le(out, plan.offset);
        write_u32_le(out, plan.len);
    }
}

/// Inline reference to a MIR `Operand` (`bytecode-v1.md` §2): `tag: u8` +
/// `index: u32` = 5 bytes. `Local` = 0, `Const` = 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperandRef {
    pub tag: OperandTag,
    pub index: u32,
}

impl OperandRef {
    /// `Copy(local)` — read local `index`.
    pub const fn local(index: u32) -> Self {
        OperandRef {
            tag: OperandTag::Local,
            index,
        }
    }

    /// `Constant` — read constant-pool entry `index`.
    pub const fn constant(index: u32) -> Self {
        OperandRef {
            tag: OperandTag::Const,
            index,
        }
    }

    /// Fixed byte length (5).
    pub const fn encoded_len(&self) -> usize {
        OPERAND_REF_BYTES
    }

    /// Append `tag: u8` then `index: u32` LE.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        write_u8(out, self.tag.as_u8());
        write_u32_le(out, self.index);
    }
}

/// One projection inside a [`PlaceEnc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaceProjection {
    /// `Field(variant, field)`: tag 0, payload `variant: u32, field: u32`.
    Field { variant: u32, field: u32 },
    /// `Element(operand)`: tag 1, payload `OperandRef`.
    Element(OperandRef),
    /// `Further(operand)`: tag 2, payload `OperandRef`.
    Further(OperandRef),
    /// `Unaligned`: tag 3, no payload.
    Unaligned,
}

impl PlaceProjection {
    /// The `ProjectionTag` byte.
    pub fn tag(&self) -> ProjectionTag {
        match self {
            PlaceProjection::Field { .. } => ProjectionTag::Field,
            PlaceProjection::Element(_) => ProjectionTag::Element,
            PlaceProjection::Further(_) => ProjectionTag::Further,
            PlaceProjection::Unaligned => ProjectionTag::Unaligned,
        }
    }

    /// Payload byte length after the tag byte.
    pub fn payload_len(&self) -> usize {
        match self {
            PlaceProjection::Field { .. } => PROJECTION_FIELD_PAYLOAD_BYTES,
            PlaceProjection::Element(_) | PlaceProjection::Further(_) => OPERAND_REF_BYTES,
            PlaceProjection::Unaligned => 0,
        }
    }

    /// Append `tag: u8` then the payload.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        write_u8(out, self.tag().as_u8());
        match self {
            PlaceProjection::Field { variant, field } => {
                write_u32_le(out, *variant);
                write_u32_le(out, *field);
            }
            PlaceProjection::Element(operand) | PlaceProjection::Further(operand) => {
                operand.encode_into(out);
            }
            PlaceProjection::Unaligned => {}
        }
    }
}

/// Inline MIR `Place` (`bytecode-v1.md` §2): `ptr: OperandRef` (5) +
/// `ty: u32` (4) + `nprj: u16` (2) + projections. Fixed header 11 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceEnc {
    pub ptr: OperandRef,
    pub ty: u32,
    pub projections: Vec<PlaceProjection>,
}

impl PlaceEnc {
    /// Total byte length: 11 + sum(1 + payload) over projections.
    pub fn encoded_len(&self) -> usize {
        let mut len = PLACE_HEADER_BYTES;
        for projection in &self.projections {
            len += 1 + projection.payload_len();
        }
        len
    }

    /// Append the place encoding. `nprj` is truncated to `u16`; callers keep
    /// projection counts below 65536.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        self.ptr.encode_into(out);
        write_u32_le(out, self.ty);
        write_u16_le(out, self.projections.len() as u16);
        for projection in &self.projections {
            projection.encode_into(out);
        }
    }
}

/// One MIR arm of a `SWITCH` instruction: canonical `u64` keys and a byte-offset
/// target into the function's `CODE` slice. Lowering flattens arms into the
/// sorted key table (duplicate keys keep the first arm's target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchArm {
    pub keys: Vec<u64>,
    pub target: u32,
}

/// Flatten MIR arms to the wire format `(key, target)` entries sorted by
/// strictly ascending key; the first arm containing a key wins on duplicates.
pub fn switch_entries(arms: &[SwitchArm]) -> Vec<(u64, u32)> {
    let mut entries: Vec<(u64, u32)> = Vec::new();
    for arm in arms {
        for &key in &arm.keys {
            entries.push((key, arm.target));
        }
    }
    // Stable sort preserves arm/key encounter order for equal keys; dedup keeps
    // the first occurrence, implementing MIR's first-arm-wins semantics.
    entries.sort_by_key(|entry| entry.0);
    entries.dedup_by_key(|entry| entry.0);
    entries
}

/// Byte length of a `SWITCH` instruction with these arms: opcode(2) +
/// `n_entries`(2) + 12 * flattened entries + otherwise(4).
pub fn switch_encoded_len(arms: &[SwitchArm]) -> usize {
    INSTR_OPCODE_BYTES + 2 + 12 * switch_entries(arms).len() + 4
}

/// Append a `SWITCH` instruction (`0x0003`): `n_entries: u16`, then sorted
/// `{ key: u64, target: u32 }` entries, then `otherwise_target: u32`.
/// Returns `None` (writing nothing) if the flattened table would exceed `u16::MAX`.
pub fn ins_switch(out: &mut Vec<u8>, arms: &[SwitchArm], otherwise_target: u32) -> Option<()> {
    let entries = switch_entries(arms);
    if entries.len() > MAX_SWITCH_ENTRIES_V1 as usize {
        return None;
    }
    ins_op(out, Opcode::Switch);
    write_u16_le(out, entries.len() as u16);
    for (key, target) in entries {
        write_u64_le(out, key);
        write_u32_le(out, target);
    }
    write_u32_le(out, otherwise_target);
    Some(())
}

// ---- Generic instruction writers -------------------------------------------

/// Append only the opcode word.
pub fn ins_op(out: &mut Vec<u8>, op: Opcode) {
    write_u16_le(out, op.to_u16());
}

/// Opcode + one `u8` operand (e.g. `ABORT kind`, the width-only unary ops).
pub fn ins_op_u8(out: &mut Vec<u8>, op: Opcode, a: u8) {
    ins_op(out, op);
    write_u8(out, a);
}

/// Opcode + two `u8` operands (`UNARY_ABS ty, mode`; every `BINARY_* ty, mode`).
pub fn ins_op_u8_u8(out: &mut Vec<u8>, op: Opcode, a: u8, b: u8) {
    ins_op(out, op);
    write_u8(out, a);
    write_u8(out, b);
}

/// Opcode + `ty: ArithType` + `mode: ArithMode` (`0x04xx` ops that carry a mode).
pub fn ins_ty_mode(out: &mut Vec<u8>, op: Opcode, ty: ArithType, mode: ArithMode) {
    ins_op_u8_u8(out, op, ty.as_u8(), mode.as_u8());
}

/// Opcode + one `u16` operand (`SYSCALL id`).
pub fn ins_op_u16(out: &mut Vec<u8>, op: Opcode, a: u16) {
    ins_op(out, op);
    write_u16_le(out, a);
}

/// Opcode + one `u32` operand (`JUMP`, `JUMP_IF_ZERO`, `EXIT`, `LABEL`,
/// `PUSH_CONST`, `PUSH_STATIC`, `GET_LOCAL`, `SET_LOCAL`, `CALL`, `VARIANT_OF`,
/// `SIZE_OF`, `ALIGN_OF`).
pub fn ins_op_u32(out: &mut Vec<u8>, op: Opcode, a: u32) {
    ins_op(out, op);
    write_u32_le(out, a);
}

/// Opcode + two `u32` operands (`ALLOC_STORAGE ty, local`; `CONSTRUCT ty,
/// variant`; `CAST`/`TRUNCATING_CAST`/`SATURATING_CAST`/`BIT_CAST from, to`).
pub fn ins_op_u32_u32(out: &mut Vec<u8>, op: Opcode, a: u32, b: u32) {
    ins_op(out, op);
    write_u32_le(out, a);
    write_u32_le(out, b);
}

/// Opcode + three `u32` operands (`EXTRACT ty, variant, field`).
pub fn ins_op_u32_u32_u32(out: &mut Vec<u8>, op: Opcode, a: u32, b: u32, c: u32) {
    ins_op(out, op);
    write_u32_le(out, a);
    write_u32_le(out, b);
    write_u32_le(out, c);
}

/// Opcode + a `PlaceEnc` (`LOAD`, `STORE`, `ADDRESS_OF`, `VARIANT_AT`).
pub fn ins_place(out: &mut Vec<u8>, op: Opcode, place: &PlaceEnc) {
    ins_op(out, op);
    place.encode_into(out);
}

// ---- Named wrappers for the `0x00xx`–`0x07xx` instructions ------------------

/// `RETURN` (`0x0000`), no operands.
pub fn ins_return(out: &mut Vec<u8>) {
    ins_op(out, Opcode::Return);
}

/// `JUMP target` (`0x0001`).
pub fn ins_jump(out: &mut Vec<u8>, target: u32) {
    ins_op_u32(out, Opcode::Jump, target);
}

/// `JUMP_IF_ZERO target` (`0x0002`).
pub fn ins_jump_if_zero(out: &mut Vec<u8>, target: u32) {
    ins_op_u32(out, Opcode::JumpIfZero, target);
}

/// `EXIT target` (`0x0004`).
pub fn ins_exit(out: &mut Vec<u8>, target: u32) {
    ins_op_u32(out, Opcode::Exit, target);
}

/// `LABEL id` (`0x0005`) legacy/hand-written encoder.
///
/// The lowerer must not emit `LABEL` (branch targets are raw offsets, so a
/// 7-cycle no-op marker cannot perturb `MIRCharge`); this wrapper remains as
/// an exported encoder for hand-written conformance/negative bytecode.
pub fn ins_label(out: &mut Vec<u8>, id: u32) {
    ins_op_u32(out, Opcode::Label, id);
}

/// `ABORT kind` (`0x0006`), `kind` 0..=4.
pub fn ins_abort(out: &mut Vec<u8>, kind: AbortKind) {
    ins_op_u8(out, Opcode::Abort, kind.as_u8());
}

/// `UNREACHABLE` (`0x0007`).
pub fn ins_unreachable(out: &mut Vec<u8>) {
    ins_op(out, Opcode::Unreachable);
}

/// `PUSH_CONST const_index` (`0x0100`).
pub fn ins_push_const(out: &mut Vec<u8>, const_index: u32) {
    ins_op_u32(out, Opcode::PushConst, const_index);
}

/// `PUSH_STATIC static_index` (`0x0101`).
pub fn ins_push_static(out: &mut Vec<u8>, static_index: u32) {
    ins_op_u32(out, Opcode::PushStatic, static_index);
}

/// `POP` (`0x0102`).
pub fn ins_pop(out: &mut Vec<u8>) {
    ins_op(out, Opcode::Pop);
}

/// `DUP` (`0x0103`).
pub fn ins_dup(out: &mut Vec<u8>) {
    ins_op(out, Opcode::Dup);
}

/// `SWAP` (`0x0104`).
pub fn ins_swap(out: &mut Vec<u8>) {
    ins_op(out, Opcode::Swap);
}

/// `GET_LOCAL local` (`0x0200`).
pub fn ins_get_local(out: &mut Vec<u8>, local: u32) {
    ins_op_u32(out, Opcode::GetLocal, local);
}

/// `SET_LOCAL local` (`0x0201`).
pub fn ins_set_local(out: &mut Vec<u8>, local: u32) {
    ins_op_u32(out, Opcode::SetLocal, local);
}

/// `LOAD place` (`0x0300`).
pub fn ins_load(out: &mut Vec<u8>, place: &PlaceEnc) {
    ins_place(out, Opcode::Load, place);
}

/// `STORE place` (`0x0301`).
pub fn ins_store(out: &mut Vec<u8>, place: &PlaceEnc) {
    ins_place(out, Opcode::Store, place);
}

/// `ADDRESS_OF place` (`0x0302`).
pub fn ins_address_of(out: &mut Vec<u8>, place: &PlaceEnc) {
    ins_place(out, Opcode::AddressOf, place);
}

/// `VARIANT_AT place` (`0x0303`).
pub fn ins_variant_at(out: &mut Vec<u8>, place: &PlaceEnc) {
    ins_place(out, Opcode::VariantAt, place);
}

/// `ALLOC_STORAGE ty, local` (`0x0304`).
pub fn ins_alloc_storage(out: &mut Vec<u8>, ty: u32, local: u32) {
    ins_op_u32_u32(out, Opcode::AllocStorage, ty, local);
}

/// `FREE_STORAGE` (`0x0305`).
pub fn ins_free_storage(out: &mut Vec<u8>) {
    ins_op(out, Opcode::FreeStorage);
}

/// `CONSTRUCT ty, variant` (`0x0600`).
pub fn ins_construct(out: &mut Vec<u8>, ty: u32, variant: u32) {
    ins_op_u32_u32(out, Opcode::Construct, ty, variant);
}

/// `EXTRACT ty, variant, field` (`0x0601`).
pub fn ins_extract(out: &mut Vec<u8>, ty: u32, variant: u32, field: u32) {
    ins_op_u32_u32_u32(out, Opcode::Extract, ty, variant, field);
}

/// `VARIANT_OF ty` (`0x0602`).
pub fn ins_variant_of(out: &mut Vec<u8>, ty: u32) {
    ins_op_u32(out, Opcode::VariantOf, ty);
}

/// `SIZE_OF ty` (`0x0603`).
pub fn ins_size_of(out: &mut Vec<u8>, ty: u32) {
    ins_op_u32(out, Opcode::SizeOf, ty);
}

/// `ALIGN_OF ty` (`0x0604`).
pub fn ins_align_of(out: &mut Vec<u8>, ty: u32) {
    ins_op_u32(out, Opcode::AlignOf, ty);
}

/// `CALL fn_index` (`0x0700`).
pub fn ins_call(out: &mut Vec<u8>, fn_index: u32) {
    ins_op_u32(out, Opcode::Call, fn_index);
}

/// `SYSCALL syscall_id` (`0x0800`), ID 1..=8 (`vm_spec::syscalls::v1`).
pub fn ins_syscall(out: &mut Vec<u8>, syscall_id: u16) {
    ins_op_u16(out, Opcode::Syscall, syscall_id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_spec::bytecode::parse_container;

    #[test]
    fn header_is_the_frozen_28_bytes() {
        let mut out = Vec::new();
        encode_header(&mut out);
        assert_eq!(out.len(), HEADER_LEN);
        assert_eq!(&out[0..4], &BYTECODE_MAGIC);
        assert_eq!(&out[4..6], &[1, 0]);
        assert_eq!(&out[6..8], &[1, 0]);
        assert_eq!(&out[8..20], b"rattle-vm-v1");
        assert_eq!(&out[20..24], &[0u8; 4]);
        assert_eq!(&out[24..28], &[0u8; 4]);
    }

    #[test]
    fn section_plan_is_canonical() {
        let lens = [
            (SectionTag::Functions, 76u32),
            (SectionTag::Types, 14),
            (SectionTag::Consts, 4),
            (SectionTag::Statics, 4),
            (SectionTag::Code, 30),
            (SectionTag::Subset, 16),
        ];
        let plans = plan_sections(&lens).expect("plans");
        assert_eq!(plans.len(), 6);
        assert_eq!(plans[0].offset, 92);
        assert_eq!(plans[1].offset, 168);
        assert_eq!(plans[2].offset, 184); // 168 + 14 = 182 -> 184
        assert_eq!(plans[3].offset, 188);
        assert_eq!(plans[4].offset, 192);
        assert_eq!(plans[5].offset, 224); // 192 + 30 = 222 -> 224
        for plan in &plans {
            assert_eq!(plan.offset % 4, 0);
        }
        assert!(plan_sections(&lens[..]).is_some());
        // Eight sections is too many.
        let mut eight: Vec<(SectionTag, u32)> = Vec::new();
        for _ in 0..8 {
            eight.push((SectionTag::Functions, 0));
        }
        assert!(plan_sections(&eight).is_none());
        // Out-of-order tags are refused.
        assert!(plan_sections(&[(SectionTag::Types, 0), (SectionTag::Functions, 0)]).is_none());
    }

    #[test]
    fn directory_layout() {
        let lens = [
            (SectionTag::Functions, 76u32),
            (SectionTag::Types, 14),
            (SectionTag::Consts, 4),
            (SectionTag::Statics, 4),
            (SectionTag::Code, 30),
            (SectionTag::Subset, 16),
        ];
        let plans = plan_sections(&lens).expect("plans");
        let mut out = Vec::new();
        encode_header(&mut out);
        encode_directory(&mut out, &plans);
        assert_eq!(out.len(), 28 + 4 + 60);
        assert_eq!(&out[28..32], &[6, 0, 0, 0]);
        assert_eq!(&out[32..34], &[1, 0]); // Functions tag
        assert_eq!(&out[34..38], &[92, 0, 0, 0]);
        assert_eq!(&out[38..42], &[76, 0, 0, 0]);
    }

    #[test]
    fn operand_ref_encoding() {
        let mut out = Vec::new();
        OperandRef::local(3).encode_into(&mut out);
        assert_eq!(out, [0x00, 0x03, 0x00, 0x00, 0x00]);
        assert_eq!(out.len(), OPERAND_REF_BYTES);
        let mut out = Vec::new();
        OperandRef::constant(258).encode_into(&mut out);
        assert_eq!(out, [0x01, 0x02, 0x01, 0x00, 0x00]);
        assert_eq!(OperandRef::local(0).encoded_len(), 5);
    }

    #[test]
    fn place_encoding() {
        let place = PlaceEnc {
            ptr: OperandRef::local(0),
            ty: 2,
            projections: vec![
                PlaceProjection::Field {
                    variant: 0,
                    field: 1,
                },
                PlaceProjection::Unaligned,
            ],
        };
        assert_eq!(place.encoded_len(), 11 + 9 + 1);
        let mut out = Vec::new();
        place.encode_into(&mut out);
        assert_eq!(out.len(), place.encoded_len());
        assert_eq!(
            out,
            vec![
                0x00, 0x00, 0x00, 0x00, 0x00, // ptr: Local 0
                0x02, 0x00, 0x00, 0x00, // ty 2
                0x02, 0x00, // nprj 2
                0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // Field(0,1)
                0x03, // Unaligned
            ]
        );
        let element = PlaceEnc {
            ptr: OperandRef::local(1),
            ty: 3,
            projections: vec![PlaceProjection::Element(OperandRef::local(2))],
        };
        assert_eq!(
            element.encoded_len(),
            PLACE_HEADER_BYTES + 1 + OPERAND_REF_BYTES
        );
        let mut out = Vec::new();
        element.encode_into(&mut out);
        assert_eq!(out.len(), element.encoded_len());
        assert_eq!(out[11], 0x01); // Element projection tag
        assert_eq!(out[12], 0x00); // OperandTag::Local
        assert_eq!(&out[13..17], &[2, 0, 0, 0]);
    }

    #[test]
    fn instructions_match_bytecode_v1() {
        let mut code = Vec::new();
        ins_get_local(&mut code, 0);
        assert_eq!(code, [0x00, 0x02, 0x00, 0x00, 0x00, 0x00]);
        let mut code = Vec::new();
        ins_get_local(&mut code, 1);
        assert_eq!(code, [0x00, 0x02, 0x01, 0x00, 0x00, 0x00]);
        let mut code = Vec::new();
        ins_ty_mode(
            &mut code,
            Opcode::BinaryAdd,
            ArithType::U32,
            ArithMode::Strict,
        );
        assert_eq!(code, [0x10, 0x04, 0x02, 0x00]);
        let mut code = Vec::new();
        ins_set_local(&mut code, 2);
        assert_eq!(code, [0x01, 0x02, 0x02, 0x00, 0x00, 0x00]);
        let mut code = Vec::new();
        ins_return(&mut code);
        assert_eq!(code, [0x00, 0x00]);
        let mut code = Vec::new();
        ins_abort(&mut code, AbortKind::UserAbort);
        assert_eq!(code, [0x06, 0x00, 0x00]);
        let mut code = Vec::new();
        ins_unreachable(&mut code);
        assert_eq!(code, [0x07, 0x00]);
        let mut code = Vec::new();
        ins_jump(&mut code, 0x0102);
        assert_eq!(code, [0x01, 0x00, 0x02, 0x01, 0x00, 0x00]);
        let mut code = Vec::new();
        ins_push_const(&mut code, 7);
        assert_eq!(code, [0x00, 0x01, 0x07, 0x00, 0x00, 0x00]);
        let mut code = Vec::new();
        ins_ty_mode(
            &mut code,
            Opcode::UnaryAbs,
            ArithType::I32,
            ArithMode::Saturating,
        );
        assert_eq!(code, [0x02, 0x04, 0x06, 0x02]);
        let mut code = Vec::new();
        ins_construct(&mut code, 4, 1);
        assert_eq!(
            code,
            [0x00, 0x06, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
        );
        let mut code = Vec::new();
        ins_syscall(&mut code, 6);
        assert_eq!(code, [0x00, 0x08, 0x06, 0x00]);
    }

    #[test]
    fn switch_encoding() {
        let arms = vec![
            SwitchArm {
                keys: vec![1, 2],
                target: 10,
            },
            SwitchArm {
                keys: vec![3],
                target: 20,
            },
        ];
        let mut out = Vec::new();
        assert_eq!(ins_switch(&mut out, &arms, 30), Some(()));
        assert_eq!(out.len(), switch_encoded_len(&arms));
        assert_eq!(out.len(), 2 + 2 + 12 * 3 + 4);
        assert_eq!(&out[0..2], &[0x03, 0x00]); // SWITCH
        assert_eq!(&out[2..4], &[3, 0]); // n_entries
        assert_eq!(&out[4..12], &1u64.to_le_bytes()); // key 1
        assert_eq!(&out[12..16], &10u32.to_le_bytes()); // target 10
        assert_eq!(&out[16..24], &2u64.to_le_bytes()); // key 2
        assert_eq!(&out[24..28], &10u32.to_le_bytes());
        assert_eq!(&out[28..36], &3u64.to_le_bytes()); // key 3
        assert_eq!(&out[36..40], &20u32.to_le_bytes());
        assert_eq!(&out[40..44], &30u32.to_le_bytes());
    }

    #[test]
    fn align_helpers() {
        assert_eq!(align_up(0, 8), 0);
        assert_eq!(align_up(1, 8), 8);
        assert_eq!(align_up(8, 8), 8);
        assert_eq!(align_up(13, 8), 16);
        assert_eq!(align_up(5, 0), 5);
        assert_eq!(align_up_4(0), 0);
        assert_eq!(align_up_4(1), 4);
        assert_eq!(align_up_4(4), 4);
        assert_eq!(align_up_4(182), 184);
    }

    #[test]
    fn header_and_directory_parse_with_vm_spec() {
        // Build a minimal 7-section container using the helpers and parse it
        // with vm-spec's parser.
        let payload_lens = [
            (SectionTag::Functions, 0u32),
            (SectionTag::Types, 0),
            (SectionTag::Consts, 0),
            (SectionTag::Statics, 0),
            (SectionTag::Code, 0),
            (SectionTag::Subset, 0),
            (SectionTag::Exports, 0),
        ];
        let plans = plan_sections(&payload_lens).expect("plans");
        let mut out = Vec::new();
        encode_header(&mut out);
        encode_directory(&mut out, &plans);
        for plan in &plans {
            pad_to(&mut out, plan.offset as usize);
        }
        assert_eq!(out.len(), 104);
        let (header, entries) = parse_container(&out).expect("parses");
        assert_eq!(header.bytecode_version, 1);
        assert_eq!(header.abi_version, 1);
        assert_eq!(entries.len(), 7);
        assert_eq!(entries[0].tag, SectionTag::Functions);
        assert_eq!(entries[5].tag, SectionTag::Subset);
        assert_eq!(entries[6].tag, SectionTag::Exports);
    }
}
