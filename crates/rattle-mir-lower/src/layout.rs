//! Layout and metadata structures emitted into the `.rvm` sections
//! (`docs/design/bytecode-v1.md` §3.3–§3.6, `docs/design/lowering.md` §5–§6).
//!
//! The later stages of `lower` (layout resolution from Rattle's rules, section
//! emission) are deferred to `docs/design/lowering.md`; these structs and their
//! encoders are real, tested, and are what those stages must fill in.
//!
//! What is trusted here: the caller. `vm-validate` re-checks `TYPES`/`FUNCTIONS`/
//! `CONSTS`/`STATICS` invariants at deploy.

use crate::encode::{
    align_up_4, encode_directory, encode_header, pad_to, plan_sections, write_bytes, write_u32_le,
    write_u64_le, write_u8, SectionPlan,
};
use crate::error::LowerError;
use vm_spec::bytecode::{
    ExportEntry, SectionTag, SubsetInfoV1, TypeKind, SUBSET_FLAGS_V1, SUBSET_PAGE_SIZE_V1,
    SUBSET_POINTER_BITS_V1, SUBSET_SECTION_LEN, TYPE_FLAG_SIGNED,
};
use vm_spec::manifest::ContractDeployManifestV1;

/// One rattle-vm `TYPES` entry (`bytecode-v1.md` §3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeLayout {
    /// `TypeKind` byte (0 Unit, 1 Bool, 2 Int, 3 Ref, 4 Record, 5 Enum, 6 Array).
    pub kind: TypeKind,
    /// Flag byte; bit 0 = signed for `Int`, other bits must be 0.
    pub flags: u8,
    /// Size in bytes.
    pub size: u32,
    /// Alignment in bytes, a power of two in {1,2,4,8}.
    pub align: u32,
    /// Kind-specific payload.
    pub detail: TypeDetail,
}

/// Kind-specific `TYPES` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeDetail {
    /// Unit, Bool, Int, Ref: no payload.
    None,
    /// Record: fields `(offset, ty)` in field-number order.
    Record(Vec<FieldLayout>),
    /// Enum: tag placement and per-variant fields.
    Enum(EnumLayout),
    /// Array: element type, count, element stride.
    Array(ArrayLayout),
}

/// One record/enum field: offset from the aggregate start and its `TYPES` index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldLayout {
    pub offset: u32,
    pub ty: u32,
}

/// One `TYPES` enum variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantLayout {
    /// Discriminant written at `tag_offset` (`tag_size` bytes LE, low bytes of
    /// this `u64`); fits in `tag_size` bytes (0 when tagless).
    pub discriminant: u64,
    /// Fields of this variant, in field-number order.
    pub fields: Vec<FieldLayout>,
}

/// `TYPES` enum payload (`bytecode-v1.md` §3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumLayout {
    pub tag_offset: u32,
    /// Tag width in bytes: 0, 1, 2, 4 or 8 (`bytecode-v1.md` §3.4). A Rattle
    /// `with_tag_in_niche` plan (`untagged != none`) has no encoding and is
    /// rejected (`RejectionReason::LayoutNotRepresentable`).
    pub tag_size: u8,
    pub variants: Vec<VariantLayout>,
}

/// `TYPES` array payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArrayLayout {
    pub elem_ty: u32,
    pub count: u32,
    /// Bytes per element: Rattle's `elements` stride is `element.size`
    /// (`rattle: logic/semantics/language/src/Layout/Shapes.antt`), which
    /// `bytecode-v1.md` §3.4 accepts as an explicit stride when it is a multiple
    /// of the element alignment.
    pub elem_stride: u32,
}

impl TypeLayout {
    /// `Unit`: size 0, align 1.
    pub fn unit() -> Self {
        TypeLayout {
            kind: TypeKind::Unit,
            flags: 0,
            size: 0,
            align: 1,
            detail: TypeDetail::None,
        }
    }

    /// `bool`: size 1, align 1.
    pub fn bool_ty() -> Self {
        TypeLayout {
            kind: TypeKind::Bool,
            flags: 0,
            size: 1,
            align: 1,
            detail: TypeDetail::None,
        }
    }

    /// An integer of `width_bits` in {8,16,32,64}; `align = min(size, int_max_align)`
    /// with `int_max_align = 8` for this target, i.e. `align == size`.
    pub fn int(width_bits: u32, signed: bool) -> Self {
        let size = width_bits / 8;
        TypeLayout {
            kind: TypeKind::Int,
            flags: if signed { TYPE_FLAG_SIGNED } else { 0 },
            size,
            align: size,
            detail: TypeDetail::None,
        }
    }

    /// A pointer/reference (`RawPointer` or `NonNull`, both `Ref` in v1): size 4,
    /// align 4 (pointer_size = bits32).
    pub fn ref_ty() -> Self {
        TypeLayout {
            kind: TypeKind::Ref,
            flags: 0,
            size: 4,
            align: 4,
            detail: TypeDetail::None,
        }
    }

    /// An array with the Rattle stride `elem_size`.
    pub fn array(elem_ty: u32, count: u32, elem_size: u32, element_align: u32) -> Self {
        TypeLayout {
            kind: TypeKind::Array,
            flags: 0,
            size: count * elem_size,
            align: element_align,
            detail: TypeDetail::Array(ArrayLayout {
                elem_ty,
                count,
                elem_stride: elem_size,
            }),
        }
    }

    /// Byte length of the encoded entry (10 + payload).
    pub fn encoded_len(&self) -> usize {
        let mut len = 10;
        match &self.detail {
            TypeDetail::None => {}
            TypeDetail::Record(fields) => len += 4 + 8 * fields.len(),
            TypeDetail::Enum(e) => {
                len += 4 + 1 + 4;
                for variant in &e.variants {
                    len += 8 + 4 + 8 * variant.fields.len();
                }
            }
            TypeDetail::Array(_) => len += 12,
        }
        len
    }

    /// Append the `TYPES` entry: `kind: u8, flags: u8, size: u32, align: u32`, then
    /// the kind payload (`bytecode-v1.md` §3.4).
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        write_u8(out, self.kind.as_u8());
        write_u8(out, self.flags);
        write_u32_le(out, self.size);
        write_u32_le(out, self.align);
        match &self.detail {
            TypeDetail::None => {}
            TypeDetail::Record(fields) => {
                write_u32_le(out, fields.len() as u32);
                for field in fields {
                    write_u32_le(out, field.offset);
                    write_u32_le(out, field.ty);
                }
            }
            TypeDetail::Enum(enum_layout) => {
                write_u32_le(out, enum_layout.tag_offset);
                write_u8(out, enum_layout.tag_size);
                write_u32_le(out, enum_layout.variants.len() as u32);
                for variant in &enum_layout.variants {
                    write_u64_le(out, variant.discriminant);
                    write_u32_le(out, variant.fields.len() as u32);
                    for field in &variant.fields {
                        write_u32_le(out, field.offset);
                        write_u32_le(out, field.ty);
                    }
                }
            }
            TypeDetail::Array(array) => {
                write_u32_le(out, array.elem_ty);
                write_u32_le(out, array.count);
                write_u32_le(out, array.elem_stride);
            }
        }
    }
}

/// One local's frame slot metadata (`bytecode-v1.md` §3.3 `LocalEntry`, 12 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalLayout {
    /// Offset from the frame base, 8-aligned.
    pub offset: u32,
    /// Storage span: 8 for scalar/Unit; `align_up(layout.size, 8)` for aggregate.
    pub size: u32,
    /// `TYPES` index.
    pub ty: u32,
}

/// `FUNCTIONS` entry metadata (`bytecode-v1.md` §3.3 `FunctionHeader`, 36 bytes
/// plus 12 bytes per local).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionMeta {
    pub code_offset: u32,
    pub code_len: u32,
    pub param_count: u32,
    pub local_count: u32,
    pub local_bytes: u32,
    pub temp_bytes: u32,
    pub max_stack: u32,
    pub max_storage_depth: u32,
    pub return_ty: u32,
    pub locals: Vec<LocalLayout>,
}

impl FunctionMeta {
    /// Encoded size in bytes: 36 + 12 * locals.
    pub fn encoded_len(&self) -> usize {
        36 + 12 * self.locals.len()
    }

    /// Append the 9 header `u32`s and each local's 3 `u32`s, little-endian.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.code_offset);
        write_u32_le(out, self.code_len);
        write_u32_le(out, self.param_count);
        write_u32_le(out, self.local_count);
        write_u32_le(out, self.local_bytes);
        write_u32_le(out, self.temp_bytes);
        write_u32_le(out, self.max_stack);
        write_u32_le(out, self.max_storage_depth);
        write_u32_le(out, self.return_ty);
        for local in &self.locals {
            write_u32_le(out, local.offset);
            write_u32_le(out, local.size);
            write_u32_le(out, local.ty);
        }
    }
}

/// One scalar constant-pool entry (`bytecode-v1.md` §3.5 `ConstEntry`, 12 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConstEntry {
    /// `TYPES` index; must be a scalar kind.
    pub ty: u32,
    /// Canonical 64-bit slot bits.
    pub value: u64,
}

impl ConstEntry {
    /// Fixed 12 bytes.
    pub const fn encoded_len(&self) -> usize {
        12
    }

    /// Append `ty: u32, value: u64` LE.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.ty);
        write_u64_le(out, self.value);
    }
}

/// One static's initializer (`bytecode-v1.md` §3.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticEntry {
    /// Power of two in {1,2,4,8}.
    pub align: u32,
    /// Offset relative to the ReadOnly data base, aligned to `align`.
    pub offset: u32,
    /// Byte length.
    pub size: u32,
    /// Initializer bytes (exactly `size` bytes).
    pub bytes: Vec<u8>,
}

impl StaticEntry {
    /// Encoded size: 12 + bytes.
    pub fn encoded_len(&self) -> usize {
        12 + self.bytes.len()
    }

    /// Append `align: u32, offset: u32, size: u32, bytes`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.align);
        write_u32_le(out, self.offset);
        write_u32_le(out, self.size);
        write_bytes(out, &self.bytes);
    }
}

/// The v1 `SUBSET` payload: flags 0, pointer_bits 32, page_size 65536, reserved 0
/// (`bytecode-v1.md` §3.8, `vm_spec::bytecode::SubsetInfoV1`).
pub fn subset_v1() -> SubsetInfoV1 {
    SubsetInfoV1 {
        flags: SUBSET_FLAGS_V1,
        pointer_bits: SUBSET_POINTER_BITS_V1,
        page_size: SUBSET_PAGE_SIZE_V1,
        reserved: 0,
    }
}

/// A whole `.rvm` program image before the optional `MANIFEST` section
/// (`docs/design/lowering.md` §6). Sections are emitted in the canonical order
/// `FUNCTIONS, TYPES, CONSTS, STATICS, CODE, SUBSET, EXPORTS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramImage {
    pub functions: Vec<FunctionMeta>,
    pub types: Vec<TypeLayout>,
    pub consts: Vec<ConstEntry>,
    pub statics: Vec<StaticEntry>,
    /// Concatenated per-function instruction streams, function-index order.
    pub code: Vec<u8>,
    pub subset: SubsetInfoV1,
    /// Mandatory host-callable entry table; at least one entry.
    pub exports: Vec<ExportEntry>,
}

impl ProgramImage {
    /// Encode the seven mandatory sections into a canonical `.rvm` container
    /// (header + directory + `FUNCTIONS..EXPORTS`), without a `MANIFEST` section.
    ///
    /// This byte string is exactly what `bytecode_hash` is computed over
    /// (`vm_spec::manifest` docs): blake3 of the container without `MANIFEST`.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_sections(None)
    }

    /// Encode with an embedded `MANIFEST` section (tag 8) appended after
    /// `EXPORTS`. The manifest is validated and encoded with
    /// `vm_spec::manifest::ContractDeployManifestV1`; `bytecode_hash` is the
    /// caller's responsibility (deploy tooling computes blake3 over
    /// [`ProgramImage::encode`]).
    pub fn encode_with_manifest(
        &self,
        manifest: &ContractDeployManifestV1,
    ) -> Result<Vec<u8>, LowerError> {
        manifest
            .validate()
            .map_err(|code| LowerError::malformed(format!("manifest fields rejected: {code:?}")))?;
        let bytes = manifest
            .encode()
            .map_err(|code| LowerError::malformed(format!("manifest encode failed: {code:?}")))?;
        Ok(self.encode_sections(Some(&bytes)))
    }

    fn encoded_functions(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_u32_le(&mut out, self.functions.len() as u32);
        for meta in &self.functions {
            meta.encode_into(&mut out);
        }
        out
    }

    fn encoded_types(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_u32_le(&mut out, self.types.len() as u32);
        for ty in &self.types {
            ty.encode_into(&mut out);
        }
        out
    }

    fn encoded_consts(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_u32_le(&mut out, self.consts.len() as u32);
        for entry in &self.consts {
            entry.encode_into(&mut out);
        }
        out
    }

    fn encoded_statics(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_u32_le(&mut out, self.statics.len() as u32);
        for entry in &self.statics {
            entry.encode_into(&mut out);
        }
        out
    }

    fn encoded_subset(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SUBSET_SECTION_LEN);
        write_u32_le(&mut out, self.subset.flags);
        write_u32_le(&mut out, self.subset.pointer_bits);
        write_u32_le(&mut out, self.subset.page_size);
        write_u32_le(&mut out, self.subset.reserved);
        out
    }

    fn encoded_exports(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_u32_le(&mut out, self.exports.len() as u32);
        for entry in &self.exports {
            write_u32_le(&mut out, entry.selector_id);
            write_u32_le(&mut out, entry.func_idx);
            write_u32_le(&mut out, entry.flags);
        }
        out
    }

    fn encode_sections(&self, manifest: Option<&[u8]>) -> Vec<u8> {
        let mut payloads: Vec<(SectionTag, Vec<u8>)> = vec![
            (SectionTag::Functions, self.encoded_functions()),
            (SectionTag::Types, self.encoded_types()),
            (SectionTag::Consts, self.encoded_consts()),
            (SectionTag::Statics, self.encoded_statics()),
            (SectionTag::Code, self.code.clone()),
            (SectionTag::Subset, self.encoded_subset()),
            (SectionTag::Exports, self.encoded_exports()),
        ];
        if let Some(bytes) = manifest {
            payloads.push((SectionTag::Manifest, bytes.to_vec()));
        }
        let lengths: Vec<(SectionTag, u32)> = payloads
            .iter()
            .map(|(tag, bytes)| (*tag, bytes.len() as u32))
            .collect();
        // At most 8 sections by construction (7 + optional MANIFEST).
        let plans: Vec<SectionPlan> = match plan_sections(&lengths) {
            Some(plans) => plans,
            None => return Vec::new(),
        };
        let mut out = Vec::new();
        encode_header(&mut out);
        encode_directory(&mut out, &plans);
        for (index, (_, payload)) in payloads.iter().enumerate() {
            if let Some(plan) = plans.get(index) {
                pad_to(&mut out, plan.offset as usize);
                write_bytes(&mut out, payload);
            }
        }
        // No trailing bytes after the last section (`parse_directory` rule).
        out
    }
}

/// `align_up_4` is re-exported for callers planning section layouts.
pub fn canonical_section_align(value: usize) -> usize {
    align_up_4(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{ins_get_local, ins_return, ins_set_local, ins_ty_mode};
    use crate::mir::AbortKind;
    use vm_spec::bytecode::{parse_container, section_slice, SubsetInfoV1};
    use vm_spec::opcodes::{ArithMode, ArithType, Opcode};

    fn add_image() -> ProgramImage {
        let mut code = Vec::new();
        ins_get_local(&mut code, 0);
        ins_get_local(&mut code, 1);
        ins_ty_mode(
            &mut code,
            Opcode::BinaryAdd,
            ArithType::U32,
            ArithMode::Strict,
        );
        ins_set_local(&mut code, 2);
        ins_get_local(&mut code, 2);
        ins_return(&mut code);
        assert_eq!(code.len(), 30);
        let local = LocalLayout {
            offset: 0,
            size: 8,
            ty: 0,
        };
        ProgramImage {
            functions: vec![FunctionMeta {
                code_offset: 0,
                code_len: code.len() as u32,
                param_count: 2,
                local_count: 3,
                local_bytes: 24,
                temp_bytes: 0,
                max_stack: 2,
                max_storage_depth: 0,
                return_ty: 0,
                locals: vec![
                    local,
                    LocalLayout {
                        offset: 8,
                        size: 8,
                        ty: 0,
                    },
                    LocalLayout {
                        offset: 16,
                        size: 8,
                        ty: 0,
                    },
                ],
            }],
            types: vec![TypeLayout::int(32, false)],
            consts: Vec::new(),
            statics: Vec::new(),
            code,
            subset: subset_v1(),
            exports: vec![ExportEntry {
                selector_id: 0,
                func_idx: 0,
                flags: 0,
            }],
        }
    }

    #[test]
    fn type_entries_encode() {
        let mut out = Vec::new();
        TypeLayout::int(32, false).encode_into(&mut out);
        assert_eq!(out.len(), 10);
        assert_eq!(out, [2, 0, 4, 0, 0, 0, 4, 0, 0, 0]);
        let mut out = Vec::new();
        TypeLayout::int(8, true).encode_into(&mut out);
        assert_eq!(out, [2, 1, 1, 0, 0, 0, 1, 0, 0, 0]);
        let mut out = Vec::new();
        TypeLayout::unit().encode_into(&mut out);
        assert_eq!(out, [0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
        let mut out = Vec::new();
        TypeLayout::bool_ty().encode_into(&mut out);
        assert_eq!(out, [1, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        let mut out = Vec::new();
        TypeLayout::ref_ty().encode_into(&mut out);
        assert_eq!(out, [3, 0, 4, 0, 0, 0, 4, 0, 0, 0]);

        let record = TypeLayout {
            kind: TypeKind::Record,
            flags: 0,
            size: 16,
            align: 8,
            detail: TypeDetail::Record(vec![
                FieldLayout { offset: 0, ty: 1 },
                FieldLayout { offset: 8, ty: 2 },
            ]),
        };
        assert_eq!(record.encoded_len(), 10 + 4 + 16);
        let mut out = Vec::new();
        record.encode_into(&mut out);
        assert_eq!(out.len(), record.encoded_len());
        assert_eq!(&out[10..14], &[2, 0, 0, 0]);

        let enum_ty = TypeLayout {
            kind: TypeKind::Enum,
            flags: 0,
            size: 8,
            align: 4,
            detail: TypeDetail::Enum(EnumLayout {
                tag_offset: 0,
                tag_size: 4,
                variants: vec![
                    VariantLayout {
                        discriminant: 0,
                        fields: vec![FieldLayout { offset: 4, ty: 3 }],
                    },
                    VariantLayout {
                        discriminant: 1,
                        fields: Vec::new(),
                    },
                ],
            }),
        };
        assert_eq!(enum_ty.encoded_len(), 10 + 9 + 20 + 12);
        let mut out = Vec::new();
        enum_ty.encode_into(&mut out);
        assert_eq!(out.len(), enum_ty.encoded_len());
        assert_eq!(&out[10..14], &[0, 0, 0, 0]); // tag_offset 0
        assert_eq!(out[14], 4); // tag_size
        assert_eq!(&out[15..19], &[2, 0, 0, 0]); // variant_count
        assert_eq!(&out[19..27], &[0; 8]); // u64 discriminant 0
        assert_eq!(&out[27..31], &[1, 0, 0, 0]); // field_count 1

        // tag_size 8 with a u64 discriminant beyond u32::MAX, and tag_size 0.
        let wide_tag = TypeLayout {
            kind: TypeKind::Enum,
            flags: 0,
            size: 16,
            align: 8,
            detail: TypeDetail::Enum(EnumLayout {
                tag_offset: 0,
                tag_size: 8,
                variants: vec![VariantLayout {
                    discriminant: (1u64 << 32) + 7,
                    fields: Vec::new(),
                }],
            }),
        };
        let mut out = Vec::new();
        wide_tag.encode_into(&mut out);
        assert_eq!(out[14], 8);
        let mut disc = [0u8; 8];
        disc.copy_from_slice(&out[19..27]);
        assert_eq!(u64::from_le_bytes(disc), (1u64 << 32) + 7);

        let tagless = TypeLayout {
            kind: TypeKind::Enum,
            flags: 0,
            size: 0,
            align: 1,
            detail: TypeDetail::Enum(EnumLayout {
                tag_offset: 0,
                tag_size: 0,
                variants: Vec::new(),
            }),
        };
        let mut out = Vec::new();
        tagless.encode_into(&mut out);
        assert_eq!(out[14], 0);
        assert_eq!(&out[15..19], &[0, 0, 0, 0]);

        let arr = TypeLayout::array(1, 4, 8, 8);
        assert_eq!(arr.size, 32);
        assert_eq!(arr.align, 8);
        let mut out = Vec::new();
        arr.encode_into(&mut out);
        assert_eq!(out.len(), 22);
        assert_eq!(&out[10..14], &[1, 0, 0, 0]);
        assert_eq!(&out[14..18], &[4, 0, 0, 0]);
        assert_eq!(&out[18..22], &[8, 0, 0, 0]);
    }

    #[test]
    fn function_metadata_encodes() {
        let meta = FunctionMeta {
            code_offset: 0,
            code_len: 30,
            param_count: 2,
            local_count: 3,
            local_bytes: 24,
            temp_bytes: 0,
            max_stack: 2,
            max_storage_depth: 0,
            return_ty: 0,
            locals: vec![
                LocalLayout {
                    offset: 0,
                    size: 8,
                    ty: 0,
                },
                LocalLayout {
                    offset: 8,
                    size: 8,
                    ty: 0,
                },
                LocalLayout {
                    offset: 16,
                    size: 8,
                    ty: 0,
                },
            ],
        };
        assert_eq!(meta.encoded_len(), 36 + 36);
        let mut out = Vec::new();
        meta.encode_into(&mut out);
        assert_eq!(out.len(), 72);
        assert_eq!(&out[0..4], &[0, 0, 0, 0]);
        assert_eq!(&out[4..8], &30u32.to_le_bytes());
        assert_eq!(&out[8..12], &2u32.to_le_bytes());
        assert_eq!(&out[12..16], &3u32.to_le_bytes());
        assert_eq!(&out[16..20], &24u32.to_le_bytes());
        assert_eq!(&out[36..40], &[0, 0, 0, 0]);
        assert_eq!(&out[48..52], &8u32.to_le_bytes());
        assert_eq!(AbortKind::UserAbort.as_byte(), 0);
    }

    #[test]
    fn const_and_static_entries_encode() {
        let mut out = Vec::new();
        ConstEntry {
            ty: 1,
            value: 0x0102_0304_0506_0708,
        }
        .encode_into(&mut out);
        assert_eq!(out.len(), 12);
        assert_eq!(&out[0..4], &[1, 0, 0, 0]);
        assert_eq!(&out[4..12], &0x0102_0304_0506_0708u64.to_le_bytes());

        let entry = StaticEntry {
            align: 4,
            offset: 0,
            size: 8,
            bytes: vec![0x10, 0x20, 0x30, 0x40, 0, 0, 0, 0],
        };
        assert_eq!(entry.encoded_len(), 20);
        let mut out = Vec::new();
        entry.encode_into(&mut out);
        assert_eq!(out.len(), 20);
        assert_eq!(&out[0..4], &[4, 0, 0, 0]);
        assert_eq!(&out[4..8], &[0, 0, 0, 0]);
        assert_eq!(&out[8..12], &[8, 0, 0, 0]);
        assert_eq!(&out[12..16], &[0x10, 0x20, 0x30, 0x40]);
    }

    #[test]
    fn add_example_container_is_268_bytes_and_parses() {
        let image = add_image();
        let bytes = image.encode();
        assert_eq!(bytes.len(), 268);
        let (header, entries) = parse_container(&bytes).expect("canonical container");
        assert_eq!(header.bytecode_version, 1);
        assert_eq!(header.abi_version, 1);
        assert_eq!(&header.profile_id[..12], b"rattle-vm-v1");
        assert_eq!(entries.len(), 7);
        assert_eq!(entries[0].tag, SectionTag::Functions);
        assert_eq!(entries[0].offset, 104);
        assert_eq!(entries[0].len, 76);
        assert_eq!(entries[1].tag, SectionTag::Types);
        assert_eq!(entries[1].offset, 180);
        assert_eq!(entries[1].len, 14);
        assert_eq!(entries[2].tag, SectionTag::Consts);
        assert_eq!(entries[2].offset, 196);
        assert_eq!(entries[2].len, 4);
        assert_eq!(entries[3].tag, SectionTag::Statics);
        assert_eq!(entries[3].offset, 200);
        assert_eq!(entries[3].len, 4);
        assert_eq!(entries[4].tag, SectionTag::Code);
        assert_eq!(entries[4].offset, 204);
        assert_eq!(entries[4].len, 30);
        assert_eq!(entries[5].tag, SectionTag::Subset);
        assert_eq!(entries[5].offset, 236);
        assert_eq!(entries[5].len, 16);
        assert_eq!(entries[6].tag, SectionTag::Exports);
        assert_eq!(entries[6].offset, 252);
        assert_eq!(entries[6].len, 16);
        assert_eq!(
            entries[6].offset as usize + entries[6].len as usize,
            bytes.len()
        );

        let code = section_slice(&bytes, &entries, SectionTag::Code).expect("code");
        assert_eq!(code.len(), 30);
        assert_eq!(
            code,
            vec![
                0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // GET_LOCAL 0
                0x00, 0x02, 0x01, 0x00, 0x00, 0x00, // GET_LOCAL 1
                0x10, 0x04, 0x02, 0x00, // BINARY_ADD u32, strict
                0x01, 0x02, 0x02, 0x00, 0x00, 0x00, // SET_LOCAL 2
                0x00, 0x02, 0x02, 0x00, 0x00, 0x00, // GET_LOCAL 2
                0x00, 0x00, // RETURN
            ]
        );
        let subset = section_slice(&bytes, &entries, SectionTag::Subset).expect("subset");
        let info = SubsetInfoV1::parse_valid(subset).expect("v1 subset");
        assert_eq!(info.flags, 0);
        assert_eq!(info.pointer_bits, 32);
        assert_eq!(info.page_size, 65_536);
        let types = section_slice(&bytes, &entries, SectionTag::Types).expect("types");
        assert_eq!(&types[0..4], &[1, 0, 0, 0]);
        assert_eq!(&types[4..14], &[2, 0, 4, 0, 0, 0, 4, 0, 0, 0]);
        let functions = section_slice(&bytes, &entries, SectionTag::Functions).expect("fns");
        assert_eq!(&functions[0..4], &[1, 0, 0, 0]);
        assert_eq!(&functions[4..8], &[0, 0, 0, 0]); // code_offset
        assert_eq!(&functions[8..12], &[30, 0, 0, 0]); // code_len
    }

    #[test]
    fn manifest_section_is_optional_and_last() {
        let image = add_image();
        let mut manifest = crate::deploy::build_manifest(
            "0123456789abcdef0123456789abcdef01234567",
            crate::MIR_ENCODING_V1,
            vec![0],
            vm_spec::manifest::ProofStatus::VerifiedSource,
            vm_spec::manifest::AxiomProfile::Empty,
            vm_spec::manifest::AXIOM_MANIFEST_EMPTY_HASH_V1,
            [5u8; 32],
        )
        .expect("manifest");
        crate::deploy::set_bytecode_hash(&mut manifest, [7u8; 32]);
        let bytes = image
            .encode_with_manifest(&manifest)
            .expect("manifest container");
        let (header, entries) = parse_container(&bytes).expect("parses");
        assert_eq!(header.bytecode_version, 1);
        assert_eq!(entries.len(), 8);
        assert_eq!(entries[7].tag, SectionTag::Manifest);
        let manifest_bytes =
            section_slice(&bytes, &entries, SectionTag::Manifest).expect("manifest");
        let decoded = ContractDeployManifestV1::decode_valid(manifest_bytes).expect("decodes");
        assert_eq!(
            decoded.proof_status,
            vm_spec::manifest::ProofStatus::VerifiedSource
        );
        assert_eq!(decoded.bytecode_hash, [7u8; 32]);
        assert_eq!(decoded.entry_points, vec![0]);
        assert_eq!(decoded.translator_version, vm_spec::TRANSLATOR_VERSION_V1);
        assert_eq!(decoded.schema_version, vm_spec::MANIFEST_SCHEMA_VERSION_V1);
        assert_eq!(decoded.abi_version, vm_spec::CONTRACT_ABI_VERSION_V1);
        assert_eq!(decoded.profile_id, vm_spec::PROFILE_ID_V1);
        assert_eq!(decoded.gas_schedule_id, vm_spec::GAS_SCHEDULE_ID_V1);
        // The manifest-less container has seven sections and a smaller
        // directory; with MANIFEST the directory grows by one 10-byte entry, so
        // the section offsets shift. `bytecode_hash` always covers the
        // manifest-less bytes (`image.encode()`), never this container.
        let plain = image.encode();
        assert!(bytes.len() > plain.len());
        let (_, plain_entries) = parse_container(&plain).expect("plain parses");
        assert_eq!(plain_entries.len(), 7);
        assert_eq!(
            manifest_bytes.len(),
            manifest.encode().expect("manifest bytes").len()
        );
        assert_eq!(canonical_section_align(182), 184);
    }
}
