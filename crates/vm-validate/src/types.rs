//! `TYPES` section (tag 2) decoder and layout checker.
//!
//! Layouts are emitted concretely by `rattle-mir-lower` (the VM never re-derives
//! Rattle's layout algorithm); this module re-checks the invariants in
//! `docs/design/bytecode-v1.md` §3.4: kind/flags/sizes/alignments, field
//! offsets in bounds, aligned to the field type's alignment and non-overlapping,
//! enum tag placement and unique discriminants, array stride/size consistency,
//! and no cyclic self-reference.

use alloc::vec::Vec;

use vm_spec::bytecode::{TypeKind, TYPE_FLAG_SIGNED};
use vm_spec::error::ErrorCode;
use vm_spec::limits::{ResourceLimits, MAX_FIELDS_PER_TYPE_V1, MAX_TYPE_DEPTH_V1};

use crate::reader::Reader;
use crate::view::{FieldMeta, TypeLayout, TypeMeta, VariantMeta};

fn align_is_valid(align: u32) -> bool {
    matches!(align, 1 | 2 | 4 | 8)
}

pub(crate) fn parse_types(
    section: &[u8],
    limits: &ResourceLimits,
) -> Result<Vec<TypeMeta>, ErrorCode> {
    let mut rd = Reader::new(section);
    let count = rd.read_u32(ErrorCode::BadLayout)?;
    if count > limits.max_types {
        return Err(ErrorCode::BadLayout);
    }
    let mut types: Vec<TypeMeta> = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let kind =
            TypeKind::from_u8(rd.read_u8(ErrorCode::BadLayout)?).ok_or(ErrorCode::BadLayout)?;
        let flags = rd.read_u8(ErrorCode::BadLayout)?;
        let size = rd.read_u32(ErrorCode::BadLayout)?;
        let align = rd.read_u32(ErrorCode::BadLayout)?;
        let layout = match kind {
            TypeKind::Unit | TypeKind::Bool | TypeKind::Ref | TypeKind::Int => TypeLayout::Scalar,
            TypeKind::Record => {
                let field_count = rd.read_u32(ErrorCode::BadLayout)?;
                if field_count > MAX_FIELDS_PER_TYPE_V1 {
                    return Err(ErrorCode::BadLayout);
                }
                // Each field is 8 bytes; bound the allocation by what is left.
                if field_count as usize > rd.remaining() / 8 {
                    return Err(ErrorCode::BadLayout);
                }
                let mut fields = Vec::with_capacity(field_count as usize);
                for _ in 0..field_count {
                    let offset = rd.read_u32(ErrorCode::BadLayout)?;
                    let ty = rd.read_u32(ErrorCode::BadLayout)?;
                    fields.push(FieldMeta { offset, ty });
                }
                TypeLayout::Record { fields }
            }
            TypeKind::Enum => {
                let tag_offset = rd.read_u32(ErrorCode::BadLayout)?;
                let tag_size = rd.read_u8(ErrorCode::BadLayout)?;
                let variant_count = rd.read_u32(ErrorCode::BadLayout)?;
                // Each variant needs at least discriminant(8) + field_count(4).
                if variant_count as usize > rd.remaining() / 12 {
                    return Err(ErrorCode::BadLayout);
                }
                let mut variants = Vec::with_capacity(variant_count as usize);
                for _ in 0..variant_count {
                    let discriminant = rd.read_u64(ErrorCode::BadLayout)?;
                    let field_count = rd.read_u32(ErrorCode::BadLayout)?;
                    if field_count > MAX_FIELDS_PER_TYPE_V1 {
                        return Err(ErrorCode::BadLayout);
                    }
                    if field_count as usize > rd.remaining() / 8 {
                        return Err(ErrorCode::BadLayout);
                    }
                    let mut fields = Vec::with_capacity(field_count as usize);
                    for _ in 0..field_count {
                        let offset = rd.read_u32(ErrorCode::BadLayout)?;
                        let ty = rd.read_u32(ErrorCode::BadLayout)?;
                        fields.push(FieldMeta { offset, ty });
                    }
                    variants.push(VariantMeta {
                        discriminant,
                        fields,
                    });
                }
                TypeLayout::Enum {
                    tag_offset,
                    tag_size,
                    variants,
                }
            }
            TypeKind::Array => {
                let elem_ty = rd.read_u32(ErrorCode::BadLayout)?;
                let count = rd.read_u32(ErrorCode::BadLayout)?;
                let elem_stride = rd.read_u32(ErrorCode::BadLayout)?;
                TypeLayout::Array {
                    elem_ty,
                    count,
                    elem_stride,
                }
            }
        };
        types.push(TypeMeta {
            kind,
            flags,
            size,
            align,
            layout,
        });
    }
    if !rd.is_exhausted() {
        return Err(ErrorCode::BadLayout);
    }
    validate_layouts(&types)?;
    Ok(types)
}

/// For each `TYPES` entry, whether its value bytes may contain a `Ref` slot,
/// transitively through aggregate fields/elements. Requires the canonical
/// child-before-container order enforced by `validate_layouts`.
pub(crate) fn type_ref_flags(types: &[TypeMeta]) -> Vec<bool> {
    let mut flags: Vec<bool> = Vec::with_capacity(types.len());
    for meta in types.iter() {
        let has_ref = match meta.kind {
            TypeKind::Ref => true,
            TypeKind::Record => match &meta.layout {
                TypeLayout::Record { fields } => fields
                    .iter()
                    .any(|field| flags.get(field.ty as usize).copied().unwrap_or(false)),
                _ => false,
            },
            TypeKind::Enum => match &meta.layout {
                TypeLayout::Enum { variants, .. } => variants.iter().any(|variant| {
                    variant
                        .fields
                        .iter()
                        .any(|field| flags.get(field.ty as usize).copied().unwrap_or(false))
                }),
                _ => false,
            },
            TypeKind::Array => match &meta.layout {
                TypeLayout::Array { elem_ty, .. } => {
                    flags.get(*elem_ty as usize).copied().unwrap_or(false)
                }
                _ => false,
            },
            _ => false,
        };
        flags.push(has_ref);
    }
    flags
}

fn validate_layouts(types: &[TypeMeta]) -> Result<(), ErrorCode> {
    for (index, meta) in types.iter().enumerate() {
        match meta.kind {
            TypeKind::Unit => {
                if meta.flags != 0 || meta.size != 0 || meta.align != 1 {
                    return Err(ErrorCode::BadLayout);
                }
                if !matches!(meta.layout, TypeLayout::Scalar) {
                    return Err(ErrorCode::BadLayout);
                }
            }
            TypeKind::Bool => {
                if meta.flags != 0 || meta.size != 1 || meta.align != 1 {
                    return Err(ErrorCode::BadLayout);
                }
                if !matches!(meta.layout, TypeLayout::Scalar) {
                    return Err(ErrorCode::BadLayout);
                }
            }
            TypeKind::Ref => {
                if meta.flags != 0 || meta.size != 4 || meta.align != 4 {
                    return Err(ErrorCode::BadLayout);
                }
                if !matches!(meta.layout, TypeLayout::Scalar) {
                    return Err(ErrorCode::BadLayout);
                }
            }
            TypeKind::Int => {
                if meta.flags & !TYPE_FLAG_SIGNED != 0 {
                    return Err(ErrorCode::BadLayout);
                }
                if !matches!(meta.size, 1 | 2 | 4 | 8) {
                    return Err(ErrorCode::BadLayout);
                }
                if meta.align != meta.size {
                    return Err(ErrorCode::BadLayout);
                }
                if !matches!(meta.layout, TypeLayout::Scalar) {
                    return Err(ErrorCode::BadLayout);
                }
            }
            TypeKind::Record => {
                if meta.flags != 0 || !align_is_valid(meta.align) {
                    return Err(ErrorCode::BadLayout);
                }
                match &meta.layout {
                    TypeLayout::Record { fields } => {
                        validate_fields(fields, meta.size, types, index, None)?;
                    }
                    _ => return Err(ErrorCode::BadLayout),
                }
            }
            TypeKind::Enum => {
                if meta.flags != 0 || !align_is_valid(meta.align) {
                    return Err(ErrorCode::BadLayout);
                }
                match &meta.layout {
                    TypeLayout::Enum {
                        tag_offset,
                        tag_size,
                        variants,
                    } => {
                        if !matches!(*tag_size, 0 | 1 | 2 | 4 | 8) {
                            return Err(ErrorCode::BadLayout);
                        }
                        let tag_start = *tag_offset as u64;
                        let tag_end = tag_start
                            .checked_add(*tag_size as u64)
                            .ok_or(ErrorCode::BadLayout)?;
                        if tag_end > meta.size as u64 {
                            return Err(ErrorCode::BadLayout);
                        }
                        if *tag_size == 0 {
                            // Tagless: at most one inhabitant (0-variant `!` or
                            // single-variant payload stored with discriminant 0).
                            if variants.len() > 1 || tag_offset != &0 {
                                return Err(ErrorCode::BadLayout);
                            }
                            if let Some(v) = variants.first() {
                                if v.discriminant != 0 {
                                    return Err(ErrorCode::BadLayout);
                                }
                            }
                        }
                        // Discriminants must fit the tag width and be unique.
                        let max_discriminant: u64 = match *tag_size {
                            8 => u64::MAX,
                            4 => u32::MAX as u64,
                            2 => 0xFFFF,
                            1 => 0xFF,
                            _ => 0,
                        };
                        let mut seen: Vec<u64> = Vec::with_capacity(variants.len());
                        for variant in variants.iter() {
                            if variant.discriminant > max_discriminant {
                                return Err(ErrorCode::BadLayout);
                            }
                            seen.push(variant.discriminant);
                        }
                        seen.sort_unstable();
                        for pair in seen.windows(2) {
                            if pair[0] == pair[1] {
                                return Err(ErrorCode::BadLayout);
                            }
                        }
                        for variant in variants.iter() {
                            validate_fields(
                                &variant.fields,
                                meta.size,
                                types,
                                index,
                                Some((tag_start, tag_end)),
                            )?;
                        }
                    }
                    _ => return Err(ErrorCode::BadLayout),
                }
            }
            TypeKind::Array => {
                if meta.flags != 0 || !align_is_valid(meta.align) {
                    return Err(ErrorCode::BadLayout);
                }
                if meta.size % meta.align != 0 {
                    return Err(ErrorCode::BadLayout);
                }
                match &meta.layout {
                    TypeLayout::Array {
                        elem_ty,
                        count,
                        elem_stride,
                    } => {
                        let elem_index = *elem_ty as usize;
                        // TYPES is topologically ordered: by-value children must
                        // precede their container, which also rules out cycles.
                        if elem_index >= index || elem_index >= types.len() {
                            return Err(ErrorCode::BadLayout);
                        }
                        let elem = &types[elem_index];
                        if *elem_stride < elem.size {
                            return Err(ErrorCode::BadLayout);
                        }
                        let total = (*count as u64)
                            .checked_mul(*elem_stride as u64)
                            .ok_or(ErrorCode::BadLayout)?;
                        if total != meta.size as u64 {
                            return Err(ErrorCode::BadLayout);
                        }
                    }
                    _ => return Err(ErrorCode::BadLayout),
                }
            }
        }
    }
    let mut depths: Vec<u32> = Vec::with_capacity(types.len());
    for meta in types.iter() {
        let mut child_max: u32 = 0;
        match &meta.layout {
            TypeLayout::Record { fields } => {
                for field in fields.iter() {
                    let child = *depths.get(field.ty as usize).unwrap_or(&0);
                    if child > child_max {
                        child_max = child;
                    }
                }
            }
            TypeLayout::Enum { variants, .. } => {
                for variant in variants.iter() {
                    for field in variant.fields.iter() {
                        let child = *depths.get(field.ty as usize).unwrap_or(&0);
                        if child > child_max {
                            child_max = child;
                        }
                    }
                }
            }
            TypeLayout::Array { elem_ty, .. } => {
                child_max = *depths.get(*elem_ty as usize).unwrap_or(&0);
            }
            TypeLayout::Scalar => {}
        }
        let depth = child_max.saturating_add(1);
        if depth > MAX_TYPE_DEPTH_V1 {
            return Err(ErrorCode::BadLayout);
        }
        depths.push(depth);
    }
    Ok(())
}

/// Check one field list: type indices valid and topologically earlier than
/// their container, offsets aligned to the field type and in bounds on
/// half-open `[offset, offset+size)` intervals, non-overlapping (empty intervals
/// do not overlap), and clear of an optional enum-tag range. `Projection::Unaligned`
/// bypasses the access-time alignment check, not the canonical layout rule.
/// Zero-sized fields at `offset == size` are valid.
fn validate_fields(
    fields: &[FieldMeta],
    container_size: u32,
    types: &[TypeMeta],
    owner: usize,
    tag_range: Option<(u64, u64)>,
) -> Result<(), ErrorCode> {
    let mut spans: Vec<(u64, u64)> = Vec::with_capacity(fields.len());
    for field in fields {
        let field_index = field.ty as usize;
        if field_index >= types.len() || field_index >= owner {
            return Err(ErrorCode::BadLayout);
        }
        let field_ty = &types[field_index];
        if field_ty.align == 0 {
            return Err(ErrorCode::BadLayout);
        }
        let start = field.offset as u64;
        let end = start
            .checked_add(field_ty.size as u64)
            .ok_or(ErrorCode::BadLayout)?;
        if end > container_size as u64 {
            return Err(ErrorCode::BadLayout);
        }
        if !start.is_multiple_of(field_ty.align as u64) {
            return Err(ErrorCode::BadLayout);
        }
        if let Some((tag_start, tag_end)) = tag_range {
            if start < end && start < tag_end && tag_start < end {
                return Err(ErrorCode::BadLayout);
            }
        }
        if start < end {
            spans.push((start, end));
        }
    }
    spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut prev_end = 0u64;
    for &(start, end) in spans.iter() {
        if start < prev_end {
            return Err(ErrorCode::BadLayout);
        }
        if end > prev_end {
            prev_end = end;
        }
    }
    Ok(())
}
