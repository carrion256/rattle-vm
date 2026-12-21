//! `CONSTS`, `STATICS`, and `FUNCTIONS` section decoders.
//!
//! Invariants follow `docs/design/bytecode-v1.md` §3.3/§3.5/§3.6:
//! canonical constant values, canonical static packing within the ReadOnly
//! budget, and function table/frame invariants (contiguous code slices,
//! canonical local packing, limit checks).

use alloc::vec::Vec;

use vm_spec::bytecode::TypeKind;
use vm_spec::error::ErrorCode;
use vm_spec::limits::{ResourceLimits, MAX_PARAMS_PER_FUNCTION_V1};

use crate::reader::Reader;
use crate::view::{ConstMeta, FunctionMeta, LocalMeta, StaticMeta, TypeMeta};

fn align_up_8(value: u64) -> u64 {
    value.saturating_add(7) & !7u64
}

fn align_up(value: u64, align: u64, err: ErrorCode) -> Result<u64, ErrorCode> {
    if align <= 1 {
        return Ok(value);
    }
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value.checked_add(align - rem).ok_or(err)
    }
}

fn is_aggregate_kind(kind: TypeKind) -> bool {
    matches!(kind, TypeKind::Record | TypeKind::Enum | TypeKind::Array)
}

pub(crate) fn parse_consts(
    section: &[u8],
    types: &[TypeMeta],
    limits: &ResourceLimits,
) -> Result<Vec<ConstMeta>, ErrorCode> {
    let mut rd = Reader::new(section);
    let count = rd.read_u32(ErrorCode::BadConstPool)?;
    if count > limits.max_constants {
        return Err(ErrorCode::BadConstPool);
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let ty = rd.read_u32(ErrorCode::BadConstPool)?;
        let value = rd.read_u64(ErrorCode::BadConstPool)?;
        let meta = types.get(ty as usize).ok_or(ErrorCode::BadConstPool)?;
        let canonical = match meta.kind {
            TypeKind::Unit => value == 0,
            TypeKind::Bool => value <= 1,
            TypeKind::Int => {
                let bits = (meta.size as u64) * 8;
                if bits >= 64 {
                    true
                } else {
                    value < (1u64 << bits)
                }
            }
            TypeKind::Ref => value <= u32::MAX as u64,
            TypeKind::Record | TypeKind::Enum | TypeKind::Array => false,
        };
        if !canonical {
            return Err(ErrorCode::BadConstPool);
        }
        out.push(ConstMeta { ty, value });
    }
    if !rd.is_exhausted() {
        return Err(ErrorCode::BadConstPool);
    }
    Ok(out)
}

pub(crate) fn parse_statics(
    section: &[u8],
    limits: &ResourceLimits,
) -> Result<Vec<StaticMeta>, ErrorCode> {
    let mut rd = Reader::new(section);
    let count = rd.read_u32(ErrorCode::BadStaticTable)?;
    if count > limits.max_statics {
        return Err(ErrorCode::BadStaticTable);
    }
    let mut out = Vec::with_capacity(count as usize);
    let mut running_end: u64 = 0;
    for _ in 0..count {
        let align = rd.read_u32(ErrorCode::BadStaticTable)?;
        let offset = rd.read_u32(ErrorCode::BadStaticTable)?;
        let size = rd.read_u32(ErrorCode::BadStaticTable)?;
        if !matches!(align, 1 | 2 | 4 | 8) {
            return Err(ErrorCode::BadStaticTable);
        }
        if !(offset as u64).is_multiple_of(align as u64) {
            return Err(ErrorCode::BadStaticTable);
        }
        let expected = align_up(running_end, align as u64, ErrorCode::BadStaticTable)?;
        if offset as u64 != expected {
            return Err(ErrorCode::BadStaticTable);
        }
        let data_offset = rd.position() as u32;
        let _bytes = rd.read_bytes(size as usize, ErrorCode::BadStaticTable)?;
        let end = expected
            .checked_add(size as u64)
            .ok_or(ErrorCode::BadStaticTable)?;
        // The whole static area must fit inside the guest memory budget; the
        // exact ReadOnly region placement is vm-memory's (see
        // docs/design/validation-and-manifest.md).
        if end > limits.max_memory_bytes {
            return Err(ErrorCode::BadStaticTable);
        }
        running_end = end;
        out.push(StaticMeta {
            align,
            offset,
            size,
            data_offset,
        });
    }
    if !rd.is_exhausted() {
        return Err(ErrorCode::BadStaticTable);
    }
    Ok(out)
}

pub(crate) fn parse_functions(
    section: &[u8],
    types: &[TypeMeta],
    code_section_len: u32,
    limits: &ResourceLimits,
) -> Result<Vec<FunctionMeta>, ErrorCode> {
    let mut rd = Reader::new(section);
    let count = rd.read_u32(ErrorCode::BadFunctionTable)?;
    if count == 0 || count > limits.max_functions {
        return Err(ErrorCode::BadFunctionTable);
    }
    let mut out = Vec::with_capacity(count as usize);
    let mut running_code: u64 = 0;
    let ref_flags = crate::types::type_ref_flags(types);

    for _ in 0..count {
        let code_offset = rd.read_u32(ErrorCode::BadFunctionTable)?;
        let code_len = rd.read_u32(ErrorCode::BadFunctionTable)?;
        let param_count = rd.read_u32(ErrorCode::BadFunctionTable)?;
        let local_count = rd.read_u32(ErrorCode::BadFunctionTable)?;
        let local_bytes = rd.read_u32(ErrorCode::BadFunctionTable)?;
        let temp_bytes = rd.read_u32(ErrorCode::BadFunctionTable)?;
        let max_stack = rd.read_u32(ErrorCode::BadFunctionTable)?;
        let max_storage_depth = rd.read_u32(ErrorCode::BadFunctionTable)?;
        let return_ty = rd.read_u32(ErrorCode::BadFunctionTable)?;

        if code_len == 0 {
            return Err(ErrorCode::BadFunctionTable);
        }
        if code_offset as u64 != running_code {
            return Err(ErrorCode::BadFunctionTable);
        }
        running_code = running_code
            .checked_add(code_len as u64)
            .ok_or(ErrorCode::BadFunctionTable)?;
        if running_code > u32::MAX as u64 {
            return Err(ErrorCode::BadFunctionTable);
        }

        if param_count > MAX_PARAMS_PER_FUNCTION_V1 || param_count > local_count {
            return Err(ErrorCode::BadFunctionTable);
        }
        if local_count > limits.max_locals_per_function {
            return Err(ErrorCode::BadFunctionTable);
        }
        if max_stack > limits.max_stack_slots_per_frame {
            return Err(ErrorCode::BadFunctionTable);
        }
        if max_storage_depth > limits.max_storage_depth_per_frame {
            return Err(ErrorCode::BadFunctionTable);
        }
        if local_bytes % 8 != 0 || temp_bytes % 8 != 0 {
            return Err(ErrorCode::BadFunctionTable);
        }
        if return_ty as usize >= types.len() {
            return Err(ErrorCode::BadFunctionTable);
        }

        // Each local entry is 12 bytes; bound the allocation before reserves.
        if local_count as usize > rd.remaining() / 12 {
            return Err(ErrorCode::BadFunctionTable);
        }
        let mut locals: Vec<LocalMeta> = Vec::with_capacity(local_count as usize);
        let mut running_local: u64 = 0;
        for _ in 0..local_count {
            let offset = rd.read_u32(ErrorCode::BadFunctionTable)?;
            let size = rd.read_u32(ErrorCode::BadFunctionTable)?;
            let ty = rd.read_u32(ErrorCode::BadFunctionTable)?;
            let meta = types.get(ty as usize).ok_or(ErrorCode::BadFunctionTable)?;
            if offset as u64 != running_local {
                return Err(ErrorCode::BadFunctionTable);
            }
            let expected_size: u64 = if is_aggregate_kind(meta.kind) {
                align_up_8(meta.size as u64)
            } else {
                8
            };
            if size as u64 != expected_size {
                return Err(ErrorCode::BadFunctionTable);
            }
            running_local = running_local
                .checked_add(expected_size)
                .ok_or(ErrorCode::BadFunctionTable)?;
            if running_local > u32::MAX as u64 {
                return Err(ErrorCode::BadFunctionTable);
            }
            locals.push(LocalMeta { offset, size, ty });
        }
        if local_bytes as u64 != running_local {
            return Err(ErrorCode::BadFunctionTable);
        }
        for local in locals.iter().take(param_count as usize) {
            let meta = types
                .get(local.ty as usize)
                .ok_or(ErrorCode::BadFunctionTable)?;
            if is_aggregate_kind(meta.kind)
                && ref_flags.get(local.ty as usize).copied().unwrap_or(false)
            {
                return Err(ErrorCode::BadFunctionTable);
            }
        }

        // Frame bytes = local_bytes + temp_bytes + max_stack * 8 must fit the
        // per-frame share of the Stack region.
        let stack_bytes = (max_stack as u64)
            .checked_mul(8)
            .ok_or(ErrorCode::BadFunctionTable)?;
        let frame_bytes = (local_bytes as u64)
            .checked_add(temp_bytes as u64)
            .and_then(|v| v.checked_add(stack_bytes))
            .ok_or(ErrorCode::BadFunctionTable)?;
        if frame_bytes > limits.max_stack_bytes {
            return Err(ErrorCode::BadFunctionTable);
        }

        out.push(FunctionMeta {
            code_offset,
            code_len,
            param_count,
            local_count,
            local_bytes,
            temp_bytes,
            max_stack,
            max_storage_depth,
            return_ty,
            locals,
        });
    }

    if running_code != code_section_len as u64 {
        return Err(ErrorCode::BadFunctionTable);
    }
    if !rd.is_exhausted() {
        return Err(ErrorCode::BadFunctionTable);
    }
    Ok(out)
}
