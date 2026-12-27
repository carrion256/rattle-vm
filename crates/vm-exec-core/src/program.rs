//! Minimal `.rvm` container loader producing [`Program`] metadata.
//!
//! This is **not** the deploy validator (`vm-validate` re-checks the full
//! container, subset allowlist, branch targets and stack discipline at deploy
//! time). `Program::parse` performs only the structural parsing the
//! interpreter needs to execute: header/directory (`vm_spec::bytecode::
//! parse_container`), the `SUBSET` profile (`SubsetInfoV1::parse_valid`),
//! section bodies (`FUNCTIONS`, `TYPES`, `CONSTS`, `STATICS`, `CODE`), and a
//! handful of bounds/count checks against `ResourceLimits` defaults.
//!
//! Section layouts: `docs/design/bytecode-v1.md` §3.3–§3.8. All integers are
//! little-endian. Truncated or overflowed section bodies map to
//! `ErrorCode::MalformedContainer` (100); structural faults specific to a
//! section map to `BadFunctionTable`/`BadLayout`/`BadConstPool`/
//! `BadStaticTable`.

use alloc::vec::Vec;

use vm_spec::bytecode::{
    self, read_u16_le, read_u32_le, read_u64_le, section_slice, SectionTag, SubsetInfoV1, TypeKind,
};
use vm_spec::limits::{ResourceLimits, MAX_FIELDS_PER_TYPE_V1, MAX_PARAMS_PER_FUNCTION_V1};
use vm_spec::ErrorCode;
use vm_types::Word;

use crate::decode::decode_into;
use crate::op::{DecodedOp, Operand};

/// One field of a `Record` or `Enum` variant: `offset` from the aggregate
/// start and its `TYPES` index (`docs/design/bytecode-v1.md` §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldInfo {
    pub offset: u32,
    pub ty: u32,
}

/// One `Enum` variant: discriminant and ordered fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantInfo {
    pub discriminant: u64,
    pub fields: Vec<FieldInfo>,
}

/// Parsed `TYPES` entry (`docs/design/bytecode-v1.md` §3.4).
///
/// Fields not applicable to `kind` are zero/empty:
/// `fields` only for `Record`; `tag_offset`/`tag_size`/`variants` only for
/// `Enum`; `elem_ty`/`count`/`elem_stride` only for `Array`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeInfo {
    pub kind: TypeKind,
    /// Bit 0: signed (Int only).
    pub flags: u8,
    /// Byte size of the type.
    pub size: u32,
    /// Alignment in bytes (power of two in {1,2,4,8}).
    pub align: u32,
    /// `Record` fields.
    pub fields: Vec<FieldInfo>,
    /// `Enum` discriminant offset.
    pub tag_offset: u32,
    /// `Enum` discriminant size in bytes ({0,1,2,4,8}).
    pub tag_size: u8,
    /// `Enum` variants.
    pub variants: Vec<VariantInfo>,
    /// `Array` element type.
    pub elem_ty: u32,
    /// `Array` element count.
    pub count: u32,
    /// `Array` element stride in bytes.
    pub elem_stride: u32,
}

impl TypeInfo {
    /// True for aggregate kinds (`Record`, `Enum`, `Array`): values of these
    /// types live in guest memory and their slots hold a guest address.
    /// `Unit`, `Bool`, `Int`, `Ref` are scalar slots (`vm_types::Value`).
    pub fn is_aggregate(&self) -> bool {
        matches!(
            self.kind,
            TypeKind::Record | TypeKind::Enum | TypeKind::Array
        )
    }

    /// True for signed `Int` types (`flags` bit 0).
    pub fn is_signed_int(&self) -> bool {
        matches!(self.kind, TypeKind::Int)
            && (self.flags & vm_spec::bytecode::TYPE_FLAG_SIGNED) != 0
    }
}

/// One local's frame storage shape (`docs/design/bytecode-v1.md` §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalInfo {
    /// Offset from frame base (multiple of 8).
    pub offset: u32,
    /// Storage span: 8 for scalar/Unit; `align_up(layout.size, 8)` for aggregates.
    pub size: u32,
    /// `TYPES` index.
    pub ty: u32,
}

/// Parsed `FUNCTIONS` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionInfo {
    /// Byte offset into the `CODE` section.
    pub code_offset: u32,
    /// Byte length of this function's code slice (> 0).
    pub code_len: u32,
    /// Number of parameters (locals `0..param_count-1`).
    pub param_count: u32,
    /// Total locals.
    pub local_count: u32,
    /// Total bytes of the local storage area (multiple of 8).
    pub local_bytes: u32,
    /// Frame temp block size (multiple of 8; one aggregate temp at a time).
    pub temp_bytes: u32,
    /// Maximum operand-stack depth in slots.
    pub max_stack: u32,
    /// Maximum simultaneously active `WithStorage` blocks.
    pub max_storage_depth: u32,
    /// `TYPES` index of the return type.
    pub return_ty: u32,
    /// Per-local storage entries, in local-index order.
    pub locals: Vec<LocalInfo>,
}

/// Parsed `STATICS` entry (`docs/design/bytecode-v1.md` §3.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticInfo {
    pub align: u32,
    /// Offset relative to the `ReadOnly` region data base.
    pub offset: u32,
    pub size: u32,
    /// Initializer bytes (copied to `readonly_base + offset` at load time).
    pub bytes: Vec<u8>,
}

/// Loaded `.rvm` program metadata. Owned by `VmState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// `FUNCTIONS` table in index order.
    pub functions: Vec<FunctionInfo>,
    /// `TYPES` table in index order.
    pub types: Vec<TypeInfo>,
    /// Constant-pool slot values (`CONSTS`); the declared type index is
    /// validated by `vm-validate` and not needed by the easy core.
    pub consts: Vec<Word>,
    /// `STATICS` entries in index order.
    pub statics: Vec<StaticInfo>,
    /// `CODE` section bytes (concatenated per-function streams).
    pub code: Vec<u8>,
    /// Per-function instruction-boundary bitsets (bit `offset % 64` in
    /// `bounds[offset / 64]` is set iff an instruction starts at `offset`).
    pub boundaries: Vec<Vec<u64>>,
}

impl Program {
    /// Function metadata by index.
    pub fn function(&self, index: u32) -> Option<&FunctionInfo> {
        self.functions.get(index as usize)
    }

    /// Type metadata by index.
    pub fn type_info(&self, index: u32) -> Option<&TypeInfo> {
        self.types.get(index as usize)
    }

    /// Total `ReadOnly` data bytes required by the statics
    /// (`max(offset + size)`), or 0 when there are no statics.
    pub fn statics_data_bytes(&self) -> u64 {
        let mut total: u64 = 0;
        for s in &self.statics {
            let end = (s.offset as u64).saturating_add(s.size as u64);
            if end > total {
                total = end;
            }
        }
        total
    }

    /// Parse a `.rvm` container into `Program` metadata.
    ///
    /// Checks (in order): container header/directory, presence of the six
    /// mandatory sections, `SUBSET` profile, section body parsing, counts
    /// against [`ResourceLimits`] defaults, code slices in `CODE` bounds, and
    /// that every local's/return's type index exists. `Program::parse` also
    /// decodes every function slice once to build the per-function
    /// instruction-boundary bitset and rejects unassigned opcodes, truncated
    /// instructions and branch/switch/exit targets not on an instruction
    /// boundary. Opcode allowlists, layout invariants and stack discipline are
    /// **not** checked here (`vm-validate` owns them).
    pub fn parse(container: &[u8]) -> Result<Self, ErrorCode> {
        let (_header, entries) = bytecode::parse_container(container)?;
        let functions_bytes = section_slice(container, &entries, SectionTag::Functions)
            .ok_or(ErrorCode::MissingSection)?;
        let types_bytes = section_slice(container, &entries, SectionTag::Types)
            .ok_or(ErrorCode::MissingSection)?;
        let consts_bytes = section_slice(container, &entries, SectionTag::Consts)
            .ok_or(ErrorCode::MissingSection)?;
        let statics_bytes = section_slice(container, &entries, SectionTag::Statics)
            .ok_or(ErrorCode::MissingSection)?;
        let code_bytes = section_slice(container, &entries, SectionTag::Code)
            .ok_or(ErrorCode::MissingSection)?;
        let subset_bytes = section_slice(container, &entries, SectionTag::Subset)
            .ok_or(ErrorCode::MissingSection)?;
        SubsetInfoV1::parse_valid(subset_bytes)?;

        let limits = ResourceLimits::default();
        let functions = parse_functions(functions_bytes, limits)?;
        let types = parse_types(types_bytes, limits)?;
        let consts = parse_consts(consts_bytes, limits)?;
        let statics = parse_statics(statics_bytes, limits)?;
        let code = code_bytes.to_vec();

        let mut boundaries = Vec::with_capacity(functions.len());
        for f in &functions {
            let start = f.code_offset as usize;
            let end = start
                .checked_add(f.code_len as usize)
                .ok_or(ErrorCode::BadFunctionTable)?;
            let slice = code.get(start..end).ok_or(ErrorCode::BadFunctionTable)?;
            boundaries.push(Self::compute_boundaries(slice)?);
        }
        let program = Self {
            functions,
            types,
            consts,
            statics,
            code,
            boundaries,
        };
        program.check_minimal()?;
        Ok(program)
    }

    /// Decode a function slice and build its instruction-boundary bitset,
    /// rejecting unassigned opcodes/truncated operands (`BadOpcode`/`BadCode`)
    /// and branch targets not on an instruction boundary (`BadBranchTarget`).
    pub fn compute_boundaries(slice: &[u8]) -> Result<Vec<u64>, ErrorCode> {
        let len = slice.len();
        let mut bits = alloc::vec![0u64; len.div_ceil(64)];
        let mut op = DecodedOp::scratch();
        let mut has_targets = false;
        let mut pos = 0usize;
        while pos < len {
            decode_into(slice, pos as u32, &mut op).map_err(|err| err.code())?;
            has_targets |= matches!(op.operand, Operand::Target(_) | Operand::Switch(_));
            let op_len = op.len as usize;
            let next = pos.checked_add(op_len).ok_or(ErrorCode::BadCode)?;
            if op_len < 2 || next > len {
                return Err(ErrorCode::BadCode);
            }
            bits[pos / 64] |= 1u64 << (pos % 64);
            pos = next;
        }
        if !has_targets {
            return Ok(bits);
        }
        let mut pos = 0usize;
        while pos < len {
            decode_into(slice, pos as u32, &mut op).map_err(|err| err.code())?;
            match &op.operand {
                Operand::Target(target) => check_boundary(&bits, len, *target)?,
                Operand::Switch(table) => {
                    for index in 0..table.len() {
                        let entry = table.entry(slice, index).ok_or(ErrorCode::BadCode)?;
                        check_boundary(&bits, len, entry.target)?;
                    }
                    check_boundary(&bits, len, table.otherwise_target)?;
                }
                _ => {}
            }
            let next = pos.checked_add(op.len as usize).ok_or(ErrorCode::BadCode)?;
            if next > len || next <= pos {
                return Err(ErrorCode::BadCode);
            }
            pos = next;
        }
        Ok(bits)
    }

    /// True iff `target` is an instruction start in function `fn_index`.
    pub fn is_boundary(&self, fn_index: u32, target: u32) -> bool {
        let function = match self.function(fn_index) {
            Some(f) => f,
            None => return false,
        };
        if target >= function.code_len {
            return false;
        }
        let bits = match self.boundaries.get(fn_index as usize) {
            Some(b) => b,
            None => return false,
        };
        let idx = (target as usize) / 64;
        match bits.get(idx) {
            Some(word) => word & (1u64 << (target as usize % 64)) != 0,
            None => false,
        }
    }

    /// Cheap structural invariants the interpreter relies on.
    fn check_minimal(&self) -> Result<(), ErrorCode> {
        let code_len = self.code.len() as u64;
        for f in &self.functions {
            if f.code_len == 0 {
                return Err(ErrorCode::BadFunctionTable);
            }
            let end = (f.code_offset as u64).saturating_add(f.code_len as u64);
            if end > code_len {
                return Err(ErrorCode::BadFunctionTable);
            }
            if self.type_info(f.return_ty).is_none() {
                return Err(ErrorCode::BadLayout);
            }
            for local in &f.locals {
                if self.type_info(local.ty).is_none() {
                    return Err(ErrorCode::BadLayout);
                }
            }
        }
        Ok(())
    }
}

fn check_boundary(bits: &[u64], len: usize, target: u32) -> Result<(), ErrorCode> {
    let t = target as usize;
    if t >= len {
        return Err(ErrorCode::BadBranchTarget);
    }
    let word = bits.get(t / 64).ok_or(ErrorCode::BadBranchTarget)?;
    if word & (1u64 << (t % 64)) == 0 {
        return Err(ErrorCode::BadBranchTarget);
    }
    Ok(())
}

/// Bounds-checked little-endian cursor over a section body.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u8(&mut self) -> Result<u8, ErrorCode> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or(ErrorCode::MalformedContainer)?;
        self.pos += 1;
        Ok(byte)
    }

    #[allow(dead_code)]
    fn u16(&mut self) -> Result<u16, ErrorCode> {
        let v = read_u16_le(self.data, self.pos).ok_or(ErrorCode::MalformedContainer)?;
        self.pos += 2;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32, ErrorCode> {
        let v = read_u32_le(self.data, self.pos).ok_or(ErrorCode::MalformedContainer)?;
        self.pos += 4;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64, ErrorCode> {
        let v = read_u64_le(self.data, self.pos).ok_or(ErrorCode::MalformedContainer)?;
        self.pos += 8;
        Ok(v)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], ErrorCode> {
        let data: &'a [u8] = self.data;
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ErrorCode::MalformedContainer)?;
        let slice = data
            .get(self.pos..end)
            .ok_or(ErrorCode::MalformedContainer)?;
        self.pos = end;
        Ok(slice)
    }

    fn is_exhausted(&self) -> bool {
        self.pos == self.data.len()
    }
}

fn parse_functions(data: &[u8], limits: ResourceLimits) -> Result<Vec<FunctionInfo>, ErrorCode> {
    let mut r = Reader::new(data);
    let count = r.u32()?;
    if count > limits.max_functions {
        return Err(ErrorCode::BadFunctionTable);
    }
    let mut out = Vec::new();
    let mut fi = 0u32;
    while fi < count {
        let code_offset = r.u32()?;
        let code_len = r.u32()?;
        let param_count = r.u32()?;
        let local_count = r.u32()?;
        let local_bytes = r.u32()?;
        let temp_bytes = r.u32()?;
        let max_stack = r.u32()?;
        let max_storage_depth = r.u32()?;
        let return_ty = r.u32()?;
        if param_count > MAX_PARAMS_PER_FUNCTION_V1
            || param_count > local_count
            || local_count > limits.max_locals_per_function
            || max_stack > limits.max_stack_slots_per_frame
            || max_storage_depth > limits.max_storage_depth_per_frame
        {
            return Err(ErrorCode::BadFunctionTable);
        }
        let mut locals = Vec::new();
        let mut li = 0u32;
        while li < local_count {
            let offset = r.u32()?;
            let size = r.u32()?;
            let ty = r.u32()?;
            locals.push(LocalInfo { offset, size, ty });
            li += 1;
        }
        out.push(FunctionInfo {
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
        fi += 1;
    }
    if !r.is_exhausted() {
        return Err(ErrorCode::MalformedContainer);
    }
    Ok(out)
}

fn parse_types(data: &[u8], limits: ResourceLimits) -> Result<Vec<TypeInfo>, ErrorCode> {
    let mut r = Reader::new(data);
    let count = r.u32()?;
    if count > limits.max_types {
        return Err(ErrorCode::BadLayout);
    }
    let mut out = Vec::new();
    let mut ti = 0u32;
    while ti < count {
        let kind_raw = r.u8()?;
        let kind = TypeKind::from_u8(kind_raw).ok_or(ErrorCode::BadLayout)?;
        let flags = r.u8()?;
        let size = r.u32()?;
        let align = r.u32()?;
        let mut fields: Vec<FieldInfo> = Vec::new();
        let mut tag_offset: u32 = 0;
        let mut tag_size: u8 = 0;
        let mut variants: Vec<VariantInfo> = Vec::new();
        let mut elem_ty: u32 = 0;
        let mut elem_count: u32 = 0;
        let mut elem_stride: u32 = 0;
        match kind {
            TypeKind::Unit | TypeKind::Bool | TypeKind::Int | TypeKind::Ref => {}
            TypeKind::Record => {
                let field_count = r.u32()?;
                if field_count > MAX_FIELDS_PER_TYPE_V1 {
                    return Err(ErrorCode::BadLayout);
                }
                let mut i = 0u32;
                while i < field_count {
                    let offset = r.u32()?;
                    let ty = r.u32()?;
                    fields.push(FieldInfo { offset, ty });
                    i += 1;
                }
            }
            TypeKind::Enum => {
                tag_offset = r.u32()?;
                tag_size = r.u8()?;
                let variant_count = r.u32()?;
                let mut vi = 0u32;
                while vi < variant_count {
                    let discriminant = r.u64()?;
                    let field_count = r.u32()?;
                    if field_count > MAX_FIELDS_PER_TYPE_V1 {
                        return Err(ErrorCode::BadLayout);
                    }
                    let mut vfields: Vec<FieldInfo> = Vec::new();
                    let mut fi = 0u32;
                    while fi < field_count {
                        let offset = r.u32()?;
                        let ty = r.u32()?;
                        vfields.push(FieldInfo { offset, ty });
                        fi += 1;
                    }
                    variants.push(VariantInfo {
                        discriminant,
                        fields: vfields,
                    });
                    vi += 1;
                }
            }
            TypeKind::Array => {
                elem_ty = r.u32()?;
                elem_count = r.u32()?;
                elem_stride = r.u32()?;
            }
        }
        out.push(TypeInfo {
            kind,
            flags,
            size,
            align,
            fields,
            tag_offset,
            tag_size,
            variants,
            elem_ty,
            count: elem_count,
            elem_stride,
        });
        ti += 1;
    }
    if !r.is_exhausted() {
        return Err(ErrorCode::MalformedContainer);
    }
    Ok(out)
}

fn parse_consts(data: &[u8], limits: ResourceLimits) -> Result<Vec<Word>, ErrorCode> {
    let mut r = Reader::new(data);
    let count = r.u32()?;
    if count > limits.max_constants {
        return Err(ErrorCode::BadConstPool);
    }
    let mut out = Vec::new();
    let mut i = 0u32;
    while i < count {
        let _ty = r.u32()?;
        let value = r.u64()?;
        out.push(value);
        i += 1;
    }
    if !r.is_exhausted() {
        return Err(ErrorCode::MalformedContainer);
    }
    Ok(out)
}

fn parse_statics(data: &[u8], limits: ResourceLimits) -> Result<Vec<StaticInfo>, ErrorCode> {
    let mut r = Reader::new(data);
    let count = r.u32()?;
    if count > limits.max_statics {
        return Err(ErrorCode::BadStaticTable);
    }
    let mut out = Vec::new();
    let mut i = 0u32;
    while i < count {
        let align = r.u32()?;
        let offset = r.u32()?;
        let size = r.u32()?;
        let bytes = r.bytes(size as usize)?.to_vec();
        out.push(StaticInfo {
            align,
            offset,
            size,
            bytes,
        });
        i += 1;
    }
    if !r.is_exhausted() {
        return Err(ErrorCode::MalformedContainer);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_caps_fields_before_payload() {
        for kind in [TypeKind::Record, TypeKind::Enum] {
            let mut data = 1u32.to_le_bytes().to_vec();
            data.extend_from_slice(&[kind.as_u8(), 0]);
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&1u32.to_le_bytes());
            if kind == TypeKind::Enum {
                data.extend_from_slice(&0u32.to_le_bytes()); // tag offset
                data.push(1);
                data.extend_from_slice(&1u32.to_le_bytes()); // variants
                data.extend_from_slice(&0u64.to_le_bytes()); // discriminant
            }
            data.extend_from_slice(&(MAX_FIELDS_PER_TYPE_V1 + 1).to_le_bytes());
            // No field payload: the shape error must precede a truncated read.
            assert_eq!(
                parse_types(&data, ResourceLimits::default()).unwrap_err(),
                ErrorCode::BadLayout
            );
        }
    }

    #[test]
    fn shape_caps_params_before_locals() {
        let count = MAX_PARAMS_PER_FUNCTION_V1 + 1;
        let mut data = Vec::new();
        for value in [1u32, 0, 8, count, count, count * 8, 0, 1, 0, 0] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        // No locals payload: without the cap this returns MalformedContainer.
        assert_eq!(
            parse_functions(&data, ResourceLimits::default()).unwrap_err(),
            ErrorCode::BadFunctionTable
        );
    }
}
