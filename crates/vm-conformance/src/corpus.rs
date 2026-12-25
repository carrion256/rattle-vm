//! Deterministic conformance corpus for v1.
//!
//! The bytecode is assembled in-process from the `vm-spec` encodings
//! (`docs/design/bytecode-v1.md` §3/§5) so the corpus has no external file
//! dependency and every vector's container layout is auditable here.
//!
//! These tiny vectors pin exit classification and exact gas remaining. The
//! `gas_tests` snapshot independently checks the compiled schedule against
//! `docs/gas-schedules/gas-v1.json`.

use super::{ConformanceVector, ExpectedExit, SyscallStrategy};
use vm_exec_core::op::{OperandRef, Projection};
use vm_exec_core::{frame_bytes_for, Program};
use vm_spec::bytecode::TypeKind;
use vm_spec::opcodes::{AbortKind, ArithMode, ArithType, Opcode, OperandTag, ProjectionTag};
use vm_spec::syscalls::v1 as syscall_v1;
use vm_types::{Gas, GuestAddr};

/// Memory size handed to `vm-interp::Interpreter::new` for tiny vectors
/// (4 MiB, inside the 128 MiB NEAR ceiling; generous so fixed region layouts
/// always fit — RECONCILE with `vm-interp`'s minimum memory requirement).
pub const DEFAULT_MEMORY_SIZE: GuestAddr = 4 * 1024 * 1024;

/// Default VM gas budget for vectors that are expected to complete.
pub const DEFAULT_GAS_LIMIT: Gas = 1_000_000;

/// Default step cap: tiny programs finish far below this.
pub const DEFAULT_MAX_STEPS: u64 = 1_000_000;

pub(crate) fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn align4(value: usize) -> usize {
    (value + 3) & !3
}

pub(crate) fn align8(value: u32) -> u32 {
    (value + 7) & !7
}

pub(crate) fn unit_type() -> Vec<u8> {
    let mut entry = vec![TypeKind::Unit.as_u8(), 0];
    push_u32(&mut entry, 0);
    push_u32(&mut entry, 1);
    entry
}

pub(crate) fn bool_type() -> Vec<u8> {
    let mut entry = vec![TypeKind::Bool.as_u8(), 0];
    push_u32(&mut entry, 1);
    push_u32(&mut entry, 1);
    entry
}

pub(crate) fn int_type(size: u32, signed: bool) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.push(TypeKind::Int.as_u8());
    entry.push(if signed {
        vm_spec::bytecode::TYPE_FLAG_SIGNED
    } else {
        0
    });
    push_u32(&mut entry, size);
    push_u32(&mut entry, size);
    entry
}

pub(crate) fn ref_type() -> Vec<u8> {
    let mut entry = vec![TypeKind::Ref.as_u8(), 0];
    push_u32(&mut entry, 4);
    push_u32(&mut entry, 4);
    entry
}

pub(crate) fn record_type(size: u32, align: u32, fields: &[(u32, u32)]) -> Vec<u8> {
    let mut entry = vec![TypeKind::Record.as_u8(), 0];
    push_u32(&mut entry, size);
    push_u32(&mut entry, align);
    push_u32(&mut entry, fields.len() as u32);
    for &(offset, ty) in fields {
        push_u32(&mut entry, offset);
        push_u32(&mut entry, ty);
    }
    entry
}

pub(crate) fn enum_type(
    size: u32,
    align: u32,
    tag_offset: u32,
    tag_size: u8,
    variants: &[(u64, &[(u32, u32)])],
) -> Vec<u8> {
    let mut entry = vec![TypeKind::Enum.as_u8(), 0];
    push_u32(&mut entry, size);
    push_u32(&mut entry, align);
    push_u32(&mut entry, tag_offset);
    entry.push(tag_size);
    push_u32(&mut entry, variants.len() as u32);
    for &(discriminant, fields) in variants {
        push_u64(&mut entry, discriminant);
        push_u32(&mut entry, fields.len() as u32);
        for &(offset, ty) in fields {
            push_u32(&mut entry, offset);
            push_u32(&mut entry, ty);
        }
    }
    entry
}

pub(crate) fn array_type(
    size: u32,
    align: u32,
    elem_ty: u32,
    count: u32,
    elem_stride: u32,
) -> Vec<u8> {
    let mut entry = vec![TypeKind::Array.as_u8(), 0];
    push_u32(&mut entry, size);
    push_u32(&mut entry, align);
    push_u32(&mut entry, elem_ty);
    push_u32(&mut entry, count);
    push_u32(&mut entry, elem_stride);
    entry
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StaticSpec<'a> {
    pub(crate) align: u32,
    pub(crate) bytes: &'a [u8],
}

#[derive(Clone)]
pub(crate) struct FnSpec {
    pub(crate) code_len: u32,
    pub(crate) param_count: u32,
    pub(crate) local_count: u32,
    pub(crate) local_bytes: u32,
    pub(crate) temp_bytes: u32,
    pub(crate) max_stack: u32,
    pub(crate) max_storage_depth: u32,
    pub(crate) return_ty: u32,
    pub(crate) locals: Vec<(u32, u32, u32)>,
}

impl FnSpec {
    /// Build a canonically packed local layout from `(ty_index, byte_size_if_agg_else_none)` pairs.
    pub(crate) fn with_locals(
        code_len: u32,
        param_count: u32,
        temp_bytes: u32,
        max_stack: u32,
        max_storage_depth: u32,
        return_ty: u32,
        local_specs: &[(u32, Option<u32>)],
    ) -> Self {
        let mut locals = Vec::with_capacity(local_specs.len());
        let mut offset = 0u32;
        for &(ty, agg_size) in local_specs {
            let size = match agg_size {
                Some(bytes) => align8(bytes),
                None => 8,
            };
            locals.push((offset, size, ty));
            offset += size;
        }
        Self {
            code_len,
            param_count,
            local_count: locals.len() as u32,
            local_bytes: offset,
            temp_bytes: align8(temp_bytes),
            max_stack,
            max_storage_depth,
            return_ty,
            locals,
        }
    }
}

/// Label-aware bytecode emitter shared by the corpus, coverage audit, and generator.
#[derive(Default, Clone)]
pub(crate) struct CodeBuilder {
    bytes: Vec<u8>,
    labels: Vec<Option<u32>>,
    fixups: Vec<(usize, usize)>,
}

impl CodeBuilder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn new_label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        id
    }

    pub(crate) fn bind_label(&mut self, label: usize) {
        self.labels[label] = Some(self.bytes.len() as u32);
    }

    pub(crate) fn op(&mut self, opcode: Opcode) {
        push_u16(&mut self.bytes, opcode.to_u16());
    }

    pub(crate) fn ret(&mut self) {
        self.op(Opcode::Return);
    }

    pub(crate) fn unreachable(&mut self) {
        self.op(Opcode::Unreachable);
    }

    pub(crate) fn pop(&mut self) {
        self.op(Opcode::Pop);
    }

    pub(crate) fn dup(&mut self) {
        self.op(Opcode::Dup);
    }

    pub(crate) fn swap(&mut self) {
        self.op(Opcode::Swap);
    }

    pub(crate) fn free_storage(&mut self) {
        self.op(Opcode::FreeStorage);
    }

    pub(crate) fn ptr_eq(&mut self) {
        self.op(Opcode::PtrEq);
    }

    pub(crate) fn ptr_ne(&mut self) {
        self.op(Opcode::PtrNe);
    }

    pub(crate) fn label_marker(&mut self, id: u32) {
        self.op(Opcode::Label);
        push_u32(&mut self.bytes, id);
    }

    pub(crate) fn abort(&mut self, kind: AbortKind) {
        self.op(Opcode::Abort);
        self.bytes.push(kind.as_u8());
    }

    fn emit_target(&mut self, label: usize) {
        let pos = self.bytes.len();
        push_u32(&mut self.bytes, 0);
        self.fixups.push((pos, label));
    }

    pub(crate) fn jump(&mut self, label: usize) {
        self.op(Opcode::Jump);
        self.emit_target(label);
    }

    pub(crate) fn jump_if_zero(&mut self, label: usize) {
        self.op(Opcode::JumpIfZero);
        self.emit_target(label);
    }

    pub(crate) fn exit_to(&mut self, label: usize) {
        self.op(Opcode::Exit);
        self.emit_target(label);
    }

    /// Emit `SWITCH` with strictly increasing `(key, label)` entries and an `otherwise` label.
    pub(crate) fn switch(&mut self, entries: &[(u64, usize)], otherwise: usize) {
        self.op(Opcode::Switch);
        push_u16(&mut self.bytes, entries.len() as u16);
        for &(key, target) in entries {
            push_u64(&mut self.bytes, key);
            self.emit_target(target);
        }
        self.emit_target(otherwise);
    }

    pub(crate) fn push_const(&mut self, index: u32) {
        self.op(Opcode::PushConst);
        push_u32(&mut self.bytes, index);
    }

    pub(crate) fn push_static(&mut self, index: u32) {
        self.op(Opcode::PushStatic);
        push_u32(&mut self.bytes, index);
    }

    pub(crate) fn get_local(&mut self, index: u32) {
        self.op(Opcode::GetLocal);
        push_u32(&mut self.bytes, index);
    }

    pub(crate) fn set_local(&mut self, index: u32) {
        self.op(Opcode::SetLocal);
        push_u32(&mut self.bytes, index);
    }

    fn emit_operand_ref(&mut self, operand: OperandRef) {
        match operand {
            OperandRef::Local(idx) => {
                self.bytes.push(OperandTag::Local.as_u8());
                push_u32(&mut self.bytes, idx);
            }
            OperandRef::Const(idx) => {
                self.bytes.push(OperandTag::Const.as_u8());
                push_u32(&mut self.bytes, idx);
            }
        }
    }

    pub(crate) fn place_op(
        &mut self,
        opcode: Opcode,
        ptr: OperandRef,
        ty: u32,
        projections: &[Projection],
    ) {
        self.op(opcode);
        self.emit_operand_ref(ptr);
        push_u32(&mut self.bytes, ty);
        push_u16(&mut self.bytes, projections.len() as u16);
        for proj in projections {
            match *proj {
                Projection::Field { variant, field } => {
                    self.bytes.push(ProjectionTag::Field.as_u8());
                    push_u32(&mut self.bytes, variant);
                    push_u32(&mut self.bytes, field);
                }
                Projection::Element(index) => {
                    self.bytes.push(ProjectionTag::Element.as_u8());
                    self.emit_operand_ref(index);
                }
                Projection::Further(count) => {
                    self.bytes.push(ProjectionTag::Further.as_u8());
                    self.emit_operand_ref(count);
                }
                Projection::Unaligned => {
                    self.bytes.push(ProjectionTag::Unaligned.as_u8());
                }
            }
        }
    }

    pub(crate) fn alloc_storage(&mut self, ty: u32, local: u32) {
        self.op(Opcode::AllocStorage);
        push_u32(&mut self.bytes, ty);
        push_u32(&mut self.bytes, local);
    }

    pub(crate) fn arith(&mut self, opcode: Opcode, ty: ArithType, mode: ArithMode) {
        self.op(opcode);
        self.bytes.push(ty.as_u8());
        self.bytes.push(mode.as_u8());
    }

    pub(crate) fn cast(&mut self, opcode: Opcode, from_ty: u32, to_ty: u32) {
        self.op(opcode);
        push_u32(&mut self.bytes, from_ty);
        push_u32(&mut self.bytes, to_ty);
    }

    pub(crate) fn construct(&mut self, ty: u32, variant: u32) {
        self.op(Opcode::Construct);
        push_u32(&mut self.bytes, ty);
        push_u32(&mut self.bytes, variant);
    }

    pub(crate) fn extract(&mut self, ty: u32, variant: u32, field: u32) {
        self.op(Opcode::Extract);
        push_u32(&mut self.bytes, ty);
        push_u32(&mut self.bytes, variant);
        push_u32(&mut self.bytes, field);
    }

    pub(crate) fn variant_of(&mut self, ty: u32) {
        self.op(Opcode::VariantOf);
        push_u32(&mut self.bytes, ty);
    }

    pub(crate) fn size_of(&mut self, ty: u32) {
        self.op(Opcode::SizeOf);
        push_u32(&mut self.bytes, ty);
    }

    pub(crate) fn align_of(&mut self, ty: u32) {
        self.op(Opcode::AlignOf);
        push_u32(&mut self.bytes, ty);
    }

    pub(crate) fn call(&mut self, fn_idx: u32) {
        self.op(Opcode::Call);
        push_u32(&mut self.bytes, fn_idx);
    }

    pub(crate) fn syscall(&mut self, id: u16) {
        self.op(Opcode::Syscall);
        push_u16(&mut self.bytes, id);
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = self.labels[label].expect("CodeBuilder label must be bound");
            self.bytes[pos..pos + 4].copy_from_slice(&target.to_le_bytes());
        }
        self.bytes
    }
}

pub(crate) fn build_rvm(
    types: &[Vec<u8>],
    consts: &[(u32, u64)],
    specs: &[FnSpec],
    code: Vec<u8>,
) -> Vec<u8> {
    build_rvm_with_statics(types, consts, &[], specs, code)
}

pub(crate) fn build_rvm_with_statics(
    types: &[Vec<u8>],
    consts: &[(u32, u64)],
    statics: &[StaticSpec<'_>],
    specs: &[FnSpec],
    code: Vec<u8>,
) -> Vec<u8> {
    let exports: Vec<(u32, u32, u32)> = (0..specs.len())
        .map(|index| (index as u32, index as u32, 0))
        .collect();
    build_rvm_full(types, consts, statics, specs, code, &exports)
}

fn build_rvm_with_exports(
    types: &[Vec<u8>],
    consts: &[(u32, u64)],
    specs: &[FnSpec],
    code: Vec<u8>,
    exports: &[(u32, u32, u32)],
) -> Vec<u8> {
    build_rvm_full(types, consts, &[], specs, code, exports)
}

pub(crate) fn build_rvm_full(
    types: &[Vec<u8>],
    consts: &[(u32, u64)],
    statics: &[StaticSpec<'_>],
    specs: &[FnSpec],
    code: Vec<u8>,
    exports: &[(u32, u32, u32)],
) -> Vec<u8> {
    // Section bodies.
    let mut types_body: Vec<u8> = Vec::new();
    push_u32(&mut types_body, types.len() as u32);
    for entry in types.iter() {
        types_body.extend_from_slice(entry);
    }

    let mut consts_body: Vec<u8> = Vec::new();
    push_u32(&mut consts_body, consts.len() as u32);
    for (ty, value) in consts.iter() {
        push_u32(&mut consts_body, *ty);
        push_u64(&mut consts_body, *value);
    }

    let mut statics_body: Vec<u8> = Vec::new();
    push_u32(&mut statics_body, statics.len() as u32);
    let mut running_static = 0u32;
    for entry in statics.iter() {
        let align = entry.align;
        let rem = running_static % align;
        let offset = if rem == 0 {
            running_static
        } else {
            running_static + (align - rem)
        };
        push_u32(&mut statics_body, align);
        push_u32(&mut statics_body, offset);
        push_u32(&mut statics_body, entry.bytes.len() as u32);
        statics_body.extend_from_slice(entry.bytes);
        running_static = offset + entry.bytes.len() as u32;
    }

    let mut functions_body: Vec<u8> = Vec::new();
    push_u32(&mut functions_body, specs.len() as u32);
    let mut code_offset: u32 = 0;
    for spec in specs.iter() {
        push_u32(&mut functions_body, code_offset);
        push_u32(&mut functions_body, spec.code_len);
        push_u32(&mut functions_body, spec.param_count);
        push_u32(&mut functions_body, spec.local_count);
        push_u32(&mut functions_body, spec.local_bytes);
        push_u32(&mut functions_body, spec.temp_bytes);
        push_u32(&mut functions_body, spec.max_stack);
        push_u32(&mut functions_body, spec.max_storage_depth);
        push_u32(&mut functions_body, spec.return_ty);
        for (offset, size, ty) in spec.locals.iter() {
            push_u32(&mut functions_body, *offset);
            push_u32(&mut functions_body, *size);
            push_u32(&mut functions_body, *ty);
        }
        code_offset += spec.code_len;
    }

    let mut subset_body: Vec<u8> = Vec::new();
    push_u32(&mut subset_body, 0); // flags
    push_u32(&mut subset_body, 32); // pointer_bits
    push_u32(&mut subset_body, 65_536); // page_size
    push_u32(&mut subset_body, 0); // reserved

    let mut exports_body: Vec<u8> = Vec::new();
    push_u32(&mut exports_body, exports.len() as u32);
    for (selector, func_idx, flags) in exports.iter() {
        push_u32(&mut exports_body, *selector);
        push_u32(&mut exports_body, *func_idx);
        push_u32(&mut exports_body, *flags);
    }

    let sections: Vec<(u16, Vec<u8>)> = vec![
        (
            vm_spec::bytecode::SectionTag::Functions.as_u16(),
            functions_body,
        ),
        (vm_spec::bytecode::SectionTag::Types.as_u16(), types_body),
        (vm_spec::bytecode::SectionTag::Consts.as_u16(), consts_body),
        (
            vm_spec::bytecode::SectionTag::Statics.as_u16(),
            statics_body,
        ),
        (vm_spec::bytecode::SectionTag::Code.as_u16(), code),
        (vm_spec::bytecode::SectionTag::Subset.as_u16(), subset_body),
        (
            vm_spec::bytecode::SectionTag::Exports.as_u16(),
            exports_body,
        ),
    ];

    // Header + directory + canonically packed sections.
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&vm_spec::BYTECODE_MAGIC);
    push_u16(&mut out, vm_spec::BYTECODE_VERSION_V1);
    push_u16(&mut out, vm_spec::CONTRACT_ABI_VERSION_V1);
    out.extend_from_slice(&vm_spec::bytecode::profile_id_field());
    push_u32(&mut out, 0); // flags
    push_u32(&mut out, sections.len() as u32);

    let dir_end =
        vm_spec::bytecode::HEADER_LEN + 4 + sections.len() * vm_spec::bytecode::DIRECTORY_ENTRY_LEN;
    let mut entries: Vec<(u16, u32, u32)> = Vec::new();
    let mut offset = align4(dir_end);
    for (tag, body) in sections.iter() {
        entries.push((*tag, offset as u32, body.len() as u32));
        offset = align4(offset + body.len());
    }
    for (tag, off, len) in entries.iter() {
        push_u16(&mut out, *tag);
        push_u32(&mut out, *off);
        push_u32(&mut out, *len);
    }
    let first = align4(dir_end);
    while out.len() < first {
        out.push(0);
    }
    for (index, (_, body)) in sections.iter().enumerate() {
        let target = entries[index].1 as usize;
        while out.len() < target {
            out.push(0);
        }
        out.extend_from_slice(body);
        if index + 1 < sections.len() {
            let next = align4(out.len());
            while out.len() < next {
                out.push(0);
            }
        }
    }
    out
}

/// Checked load-time `mem_init` charge for a corpus container (entry function 0).
pub(crate) fn load_cost(bytecode: &[u8]) -> Gas {
    load_cost_for(bytecode, 0)
}

/// Checked load-time `mem_init` charge for a corpus container entered at `entry_fn`.
pub(crate) fn load_cost_for(bytecode: &[u8], entry_fn: u32) -> Gas {
    let program = Program::parse(bytecode).expect("corpus container parses");
    let statics_bytes: u64 = program.statics.iter().map(|s| s.bytes.len() as u64).sum();
    let frame_bytes =
        frame_bytes_for(program.function(entry_fn).expect("entry function present")) as u64;
    let canonical = vm_spec::bytecode::canonical_manifest_free_len(bytecode)
        .expect("canonical manifest-free length");
    vm_interp::load_mem_init_cost(canonical, statics_bytes, frame_bytes).expect("load cost")
}

/// `PUSH_CONST 0; RETURN` (8 bytes).
fn code_return_const() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0100);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0000);
    code
}

/// `GET_LOCAL 0; GET_LOCAL 1; BINARY_ADD u64 Strict; RETURN` (18 bytes).
fn code_add() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0410);
    code.push(3); // ArithType::U64
    code.push(0); // ArithMode::Strict
    push_u16(&mut code, 0x0000);
    code
}

/// `ABORT UserAbort` (3 bytes).
fn code_abort() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0006);
    code.push(0);
    code
}

/// `PUSH_CONST 0; PUSH_CONST 1; BINARY_DIV u64 Strict; RETURN` (18 bytes).
fn code_div_by_zero() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0100);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0100);
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0413);
    code.push(3); // U64
    code.push(0); // Strict
    push_u16(&mut code, 0x0000);
    code
}

fn return_const_bytecode() -> Vec<u8> {
    let spec = FnSpec {
        code_len: 8,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    build_rvm(
        &[int_type(8, false)],
        &[(0, 7)],
        &[spec],
        code_return_const(),
    )
}

fn gas_left_vector() -> ConformanceVector {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0800); // SYSCALL
    push_u16(&mut code, 1); // GAS_LEFT
    push_u16(&mut code, 0x0000); // RETURN
    let spec = FnSpec {
        code_len: 6,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    let mut result = vector(
        "gas_left_charges_itself",
        build_rvm(&[int_type(8, false)], &[], &[spec], code),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(999_744),
    ); // Load 209 (canonical container + entry frame word); SYSCALL 1+4, handler 30+5, RETURN 5+2.
    result.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    result
}

fn gas_left_out_of_gas_vector() -> ConformanceVector {
    let mut result = gas_left_vector();
    result.name = "gas_left_insufficient_handler_budget";
    // Load paid first; 30 cycles remain for execution.
    result.gas_limit = load_cost(&result.bytecode) + 30;
    result.expected_exit = ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas);
    result.expected_gas_remaining = Some(25); // 1+4 paid; combined handler charge fails.
    result
}

fn add_bytecode() -> Vec<u8> {
    let spec = FnSpec {
        code_len: 18,
        param_count: 2,
        local_count: 2,
        local_bytes: 16,
        temp_bytes: 0,
        max_stack: 2,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![(0, 8, 0), (8, 8, 0)],
    };
    build_rvm(&[int_type(8, false)], &[], &[spec], code_add())
}

fn abort_bytecode() -> Vec<u8> {
    let spec = FnSpec {
        code_len: 3,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 0,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    build_rvm(&[int_type(8, false)], &[], &[spec], code_abort())
}

fn div_by_zero_bytecode() -> Vec<u8> {
    let spec = FnSpec {
        code_len: 18,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 2,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    build_rvm(
        &[int_type(8, false)],
        &[(0, 7), (0, 0)],
        &[spec],
        code_div_by_zero(),
    )
}

fn vector(
    name: &'static str,
    bytecode: Vec<u8>,
    gas_limit: Gas,
    expected_exit: ExpectedExit,
    expected_gas_remaining: Option<Gas>,
) -> ConformanceVector {
    ConformanceVector {
        name,
        bytecode,
        initial_memory_size: DEFAULT_MEMORY_SIZE,
        gas_limit,
        max_steps: DEFAULT_MAX_STEPS,
        syscall_strategy: SyscallStrategy::RejectAll,
        expected_exit,
        expected_gas_remaining,
        expected_return: None,
        expected_logs: Vec::new(),
        expected_host_events: Vec::new(),
        entry_fn: 0,
        raw_input: None,
    }
}

/// Two-parameter raw-bytes entry signature `(ptr: u32, len: u32) -> return_ty`.
fn raw_entry_spec(code_len: u32, return_ty: u32) -> FnSpec {
    FnSpec {
        code_len,
        param_count: 2,
        local_count: 2,
        local_bytes: 16,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty,
        locals: vec![(0, 8, 0), (8, 8, 0)],
    }
}

/// `GET_LOCAL 1; RETURN`: returns the raw input length.
fn raw_entry_returns_len_bytecode() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0000);
    let spec = raw_entry_spec(code.len() as u32, 0);
    build_rvm(
        &[int_type(4, false), int_type(1, false)],
        &[],
        &[spec],
        code,
    )
}

/// `GET_LOCAL 0; RETURN`: returns the host-populated raw input pointer (`Heap.base`).
fn raw_entry_returns_pointer_bytecode() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0000);
    let spec = raw_entry_spec(code.len() as u32, 0);
    build_rvm(
        &[int_type(4, false), int_type(1, false)],
        &[],
        &[spec],
        code,
    )
}

/// Non-zero export selector `7 -> func_idx 1`; function 1 is the raw entry.
fn raw_entry_nonzero_selector_bytecode() -> Vec<u8> {
    let mut code = code_return_const(); // func 0 (unused)
    let fn0_len = code.len() as u32;
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0000);
    let fn1_len = code.len() as u32 - fn0_len;
    let fn0 = FnSpec {
        code_len: fn0_len,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    let fn1 = raw_entry_spec(fn1_len, 0);
    build_rvm_with_exports(
        &[int_type(4, false), int_type(1, false)],
        &[(0, 7)],
        &[fn0, fn1],
        code,
        &[(7, 1, 0)],
    )
}

// ---- Extended v1 conformance vectors covering all 67 opcodes & all v1 syscalls ----

fn control_jump_branch_label_exit_vector() -> ConformanceVector {
    // Types: 0=u64, 1=bool. Consts: 0=0u64, 1=10u64, 2=32u64, 3=false, 4=true.
    let mut cb = CodeBuilder::new();
    let l_skip = cb.new_label();
    let l_branch_taken = cb.new_label();
    let l_done = cb.new_label();

    cb.label_marker(1);
    cb.push_const(1); // 10
    cb.set_local(0);
    cb.jump(l_skip);

    cb.push_const(0); // unreachable dead const
    cb.set_local(0);

    cb.bind_label(l_skip);
    cb.push_const(4); // true -> JumpIfZero falls through
    cb.jump_if_zero(l_done);
    cb.push_const(3); // false -> JumpIfZero jumps to l_branch_taken
    cb.jump_if_zero(l_branch_taken);
    cb.unreachable();

    cb.bind_label(l_branch_taken);
    cb.get_local(0);
    cb.push_const(2); // 32
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.set_local(0);
    cb.exit_to(l_done);

    cb.bind_label(l_done);
    cb.get_local(0);
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 2, 0, 0, &[(0, None)]);
    let bytecode = build_rvm(
        &[int_type(8, false), bool_type()],
        &[(0, 0), (0, 10), (0, 32), (1, 0), (1, 1)],
        &[spec],
        code,
    );
    let mut v = vector(
        "control_jump_branch_label_exit",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 107),
    );
    v.expected_return = Some(42);
    v
}

fn control_switch_match_and_otherwise_vector() -> ConformanceVector {
    // fn 0 calls fn 1(20) + fn 1(99) = 200 + 7 = 207.
    // fn 1 switches on param 0: 10->100, 20->200, otherwise->7.
    let mut f0 = CodeBuilder::new();
    f0.push_const(0); // 20
    f0.call(1);
    f0.push_const(1); // 99
    f0.call(1);
    f0.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    f0.ret();
    let code0 = f0.finish();

    let mut f1 = CodeBuilder::new();
    let l10 = f1.new_label();
    let l20 = f1.new_label();
    let l_other = f1.new_label();
    f1.get_local(0);
    f1.switch(&[(10, l10), (20, l20)], l_other);
    f1.bind_label(l10);
    f1.push_const(2); // 100
    f1.ret();
    f1.bind_label(l20);
    f1.push_const(3); // 200
    f1.ret();
    f1.bind_label(l_other);
    f1.push_const(4); // 7
    f1.ret();
    let code1 = f1.finish();

    let spec0 = FnSpec::with_locals(code0.len() as u32, 0, 0, 2, 0, 0, &[]);
    let spec1 = FnSpec::with_locals(code1.len() as u32, 1, 0, 1, 0, 0, &[(0, None)]);
    let mut code = code0;
    code.extend_from_slice(&code1);
    let bytecode = build_rvm(
        &[int_type(8, false)],
        &[(0, 20), (0, 99), (0, 100), (0, 200), (0, 7)],
        &[spec0, spec1],
        code,
    );
    let mut v = vector(
        "control_switch_match_and_otherwise",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 238),
    );
    v.expected_return = Some(207);
    v
}

fn control_unreachable_traps_vector() -> ConformanceVector {
    let mut cb = CodeBuilder::new();
    cb.unreachable();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 0, 0, 0, &[]);
    let bytecode = build_rvm(&[int_type(8, false)], &[], &[spec], code);
    vector(
        "control_unreachable_traps",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::Unreachable),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 3), // UNREACHABLE: base 1 + 2 bytes
    )
}

fn stack_ops_pop_dup_swap_and_static_vector() -> ConformanceVector {
    // Types: 0=u64, 1=Ref. Statics: 0 = 0x1122_3344_5566_7788u64 LE.
    // PushStatic 0 -> SetLocal 0 -> Load(Local 0, u64) -> Dup -> Pop ->
    // PushConst 100 -> PushConst 30 -> Swap -> BinarySub? Wait: Swap makes [30, 100],
    // so PushConst 30; PushConst 100; Swap => [100, 30] => Sub => 70.
    // Add static word => 0x1122_3344_5566_7788 + 70 = 0x1122_3344_5566_77CE.
    let static_val: u64 = 0x1122_3344_5566_7788;
    let static_bytes = static_val.to_le_bytes();
    let mut cb = CodeBuilder::new();
    cb.push_static(0);
    cb.set_local(0);
    cb.place_op(Opcode::Load, OperandRef::Local(0), 0, &[]);
    cb.dup();
    cb.pop();
    cb.push_const(0); // 30
    cb.push_const(1); // 100
    cb.swap(); // [static_val, 100, 30]
    cb.arith(Opcode::BinarySub, ArithType::U64, ArithMode::Strict); // 70
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // static_val + 70
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 0, 0, &[(1, None)]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false), ref_type()],
        &[(0, 30), (0, 100)],
        &[StaticSpec {
            align: 8,
            bytes: &static_bytes,
        }],
        &[spec],
        code,
    );
    let mut v = vector(
        "stack_ops_pop_dup_swap_and_static",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 125),
    );
    v.expected_return = Some(static_val + 70);
    v
}

fn unary_arith_all_ops_vector() -> ConformanceVector {
    // Types: 0=u64, 1=i64, 2=bool.
    // Covers all 8 unary opcodes:
    // 1. UnaryNeg(i64, Strict) on -15i64 => 15i64
    // 2. UnaryAbs(i64, Strict) on -27i64 => 27i64
    //    sum_i64 = 42, BitCast i64->u64 => 42u64
    // 3. UnaryNot(u64) on 0xFFFF_FFFF_FFFF_FF00 => 0xFF (255)
    // 4. UnaryNot(bool) on false => true, Cast bool->u64 => 1
    // 5. UnaryLeadingZeros(u64) on 0x0000_0000_0000_0080 => 56
    // 6. UnaryTrailingZeros(u64) on 0x0000_0000_0000_0080 => 7
    // 7. UnaryCountOnes(u64) on 0x0000_0000_0000_00F5 => 6
    // 8. UnarySwapBytes(u64) on 0x0100_0000_0000_0000 => 1
    // 9. UnaryReverseBits(u64) on 0x8000_0000_0000_0000 => 1
    // Total sum = 42 + 255 + 1 + 56 + 7 + 6 + 1 + 1 = 369.
    let mut cb = CodeBuilder::new();
    cb.push_const(0); // -15i64
    cb.arith(Opcode::UnaryNeg, ArithType::I64, ArithMode::Strict); // 15
    cb.push_const(1); // -27i64
    cb.arith(Opcode::UnaryAbs, ArithType::I64, ArithMode::Strict); // 27
    cb.arith(Opcode::BinaryAdd, ArithType::I64, ArithMode::Strict); // 42i64
    cb.cast(Opcode::BitCast, 1, 0); // 42u64

    cb.push_const(2); // !0xFFu64
    cb.arith(Opcode::UnaryNot, ArithType::U64, ArithMode::Strict); // 255
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.push_const(3); // false
    cb.arith(Opcode::UnaryNot, ArithType::Bool, ArithMode::Strict); // true
    cb.cast(Opcode::Cast, 2, 0); // 1u64
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.push_const(4); // 0x80
    cb.arith(Opcode::UnaryLeadingZeros, ArithType::U64, ArithMode::Strict); // 56
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.push_const(4); // 0x80
    cb.arith(
        Opcode::UnaryTrailingZeros,
        ArithType::U64,
        ArithMode::Strict,
    ); // 7
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.push_const(5); // 0xF5
    cb.arith(Opcode::UnaryCountOnes, ArithType::U64, ArithMode::Strict); // 6
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.push_const(6); // 0x0100_0000_0000_0000
    cb.arith(Opcode::UnarySwapBytes, ArithType::U64, ArithMode::Strict); // 1
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.push_const(7); // 0x8000_0000_0000_0000
    cb.arith(Opcode::UnaryReverseBits, ArithType::U64, ArithMode::Strict); // 1
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 0, 0, &[]);
    let bytecode = build_rvm(
        &[int_type(8, false), int_type(8, true), bool_type()],
        &[
            (1, (-15i64) as u64),
            (1, (-27i64) as u64),
            (0, !0xFFu64),
            (2, 0),
            (0, 0x80),
            (0, 0xF5),
            (0, 0x0100_0000_0000_0000),
            (0, 0x8000_0000_0000_0000),
        ],
        &[spec],
        code,
    );
    let mut v = vector(
        "unary_arith_all_ops",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 184),
    );
    v.expected_return = Some(369);
    v
}

fn binary_arith_and_bitwise_ops_vector() -> ConformanceVector {
    // Types: 0=u64.
    // Exercises every binary arithmetic/bitwise/shift/rotate/bitmanip op in sequence:
    // add(10, 5)=15; sub(20, 7)=13; mul(6, 7)=42; div(85, 4)=21; rem(85, 4)=1;
    // min(9, 4)=4; max(9, 4)=9; and(0xF0, 0x3C)=0x30(48); or(0x05, 0x0A)=0x0F(15);
    // xor(0xFF, 0x0F)=0xF0(240); nand(0xFFFF_FFFF_FFFF_FF00, 0xFFFF_FFFF_FFFF_FF0F)=0xFF(255);
    // shl(3, 4)=48; shr(64, 2)=16; rol(1, 3)=8; ror(8, 2)=2;
    // bit_deposit(0b101, 0b101010)=0b100010(34);
    // bit_extract(0b101100, 0b101010)=0b110(6);
    // carryless_mul(0b101, 0b11)=0b1111(15).
    // Sum = 15+13+42+21+1+4+9+48+15+240+255+48+16+8+2+34+6+15 = 792.
    let mut cb = CodeBuilder::new();
    let ops: &[(u32, u32, Opcode, ArithMode)] = &[
        (0, 1, Opcode::BinaryAdd, ArithMode::Strict), // 10 + 5 = 15
        (2, 3, Opcode::BinarySub, ArithMode::Strict), // 20 - 7 = 13
        (4, 3, Opcode::BinaryMul, ArithMode::Strict), // 6 * 7 = 42
        (5, 6, Opcode::BinaryDiv, ArithMode::Strict), // 85 / 4 = 21
        (5, 6, Opcode::BinaryRem, ArithMode::Strict), // 85 % 4 = 1
        (7, 6, Opcode::BinaryMin, ArithMode::Strict), // min(9, 4) = 4
        (7, 6, Opcode::BinaryMax, ArithMode::Strict), // max(9, 4) = 9
        (8, 9, Opcode::BinaryBitAnd, ArithMode::Strict), // 0xF0 & 0x3C = 48
        (1, 0, Opcode::BinaryBitOr, ArithMode::Strict), // 5 | 10 = 15
        (10, 11, Opcode::BinaryBitXor, ArithMode::Strict), // 0xFF ^ 0x0F = 240
        (12, 13, Opcode::BinaryBitNand, ArithMode::Strict), // !(~0xFF & ~0xF0) = 255
        (14, 6, Opcode::BinaryShl, ArithMode::Strict), // 3 << 4 = 48
        (15, 16, Opcode::BinaryShr, ArithMode::Strict), // 64 >> 2 = 16
        (17, 14, Opcode::BinaryRotateLeft, ArithMode::Strict), // rol(1, 3) = 8
        (18, 16, Opcode::BinaryRotateRight, ArithMode::Strict), // ror(8, 2) = 2
        (1, 19, Opcode::BinaryBitDeposit, ArithMode::Strict), // pdep(0b101, 0b101010) = 34
        (20, 19, Opcode::BinaryBitExtract, ArithMode::Strict), // pext(0b101100, 0b101010) = 6
        (1, 14, Opcode::BinaryCarrylessMul, ArithMode::Strict), // clmul(0b101, 0b11) = 15
    ];
    for (i, &(a, b, op, mode)) in ops.iter().enumerate() {
        cb.push_const(a);
        cb.push_const(b);
        cb.arith(op, ArithType::U64, mode);
        if i > 0 {
            cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
        }
    }
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 0, 0, &[]);
    let bytecode = build_rvm(
        &[int_type(8, false)],
        &[
            (0, 10),        // 0
            (0, 5),         // 1
            (0, 20),        // 2
            (0, 7),         // 3
            (0, 6),         // 4
            (0, 85),        // 5
            (0, 4),         // 6
            (0, 9),         // 7
            (0, 0xF0),      // 8
            (0, 0x3C),      // 9
            (0, 0xFF),      // 10
            (0, 0x0F),      // 11
            (0, !0xFFu64),  // 12
            (0, !0xF0u64),  // 13
            (0, 3),         // 14
            (0, 64),        // 15
            (0, 2),         // 16
            (0, 1),         // 17
            (0, 8),         // 18
            (0, 0b10_1010), // 19
            (0, 0b10_1100), // 20
        ],
        &[spec],
        code,
    );
    let mut v = vector(
        "binary_arith_and_bitwise_ops",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 486),
    );
    v.expected_return = Some(792);
    v
}

fn binary_comparisons_and_three_way_vector() -> ConformanceVector {
    // Types: 0=u64, 1=bool, 2=i8.
    // eq(5,5)=1, ne(5,6)=1, lt(4,5)=1, le(5,5)=1, gt(6,5)=1, ge(5,5)=1 => sum 6.
    // three_way(4,5) = -1i8 (0xFF), truncating/cast to u64 via BitCast? No, use TruncatingCast i8->u64:
    // Actually Cast i8->u64 would fail on -1, so use three_way(9, 4) = +1i8 -> Cast i8->u64 = 1!
    // Also test three_way(4, 9) = -1i8 -> TruncatingCast i8->u8 = 0xFF -> Cast u8->u64 = 255!
    // Total = 6 + 1 + 255 = 262.
    let mut cb = CodeBuilder::new();
    let cmps: &[(u32, u32, Opcode)] = &[
        (0, 0, Opcode::BinaryEq), // 5 == 5 -> 1
        (0, 1, Opcode::BinaryNe), // 5 != 6 -> 1
        (2, 0, Opcode::BinaryLt), // 4 < 5 -> 1
        (0, 0, Opcode::BinaryLe), // 5 <= 5 -> 1
        (1, 0, Opcode::BinaryGt), // 6 > 5 -> 1
        (0, 0, Opcode::BinaryGe), // 5 >= 5 -> 1
    ];
    for (i, &(a, b, op)) in cmps.iter().enumerate() {
        cb.push_const(a);
        cb.push_const(b);
        cb.arith(op, ArithType::U64, ArithMode::Strict);
        cb.cast(Opcode::Cast, 1, 0);
        if i > 0 {
            cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
        }
    }
    cb.push_const(1); // 6
    cb.push_const(2); // 4
    cb.arith(Opcode::BinaryThreeWay, ArithType::U64, ArithMode::Strict); // +1i8
    cb.cast(Opcode::Cast, 2, 0); // 1u64
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.push_const(2); // 4
    cb.push_const(1); // 6
    cb.arith(Opcode::BinaryThreeWay, ArithType::U64, ArithMode::Strict); // -1i8
    cb.cast(Opcode::BitCast, 2, 3); // 0xFFu8
    cb.cast(Opcode::Cast, 3, 0); // 255u64
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 0, 0, &[]);
    let bytecode = build_rvm(
        &[
            int_type(8, false), // 0: u64
            bool_type(),        // 1: bool
            int_type(1, true),  // 2: i8
            int_type(1, false), // 3: u8
        ],
        &[(0, 5), (0, 6), (0, 4)],
        &[spec],
        code,
    );
    let mut v = vector(
        "binary_comparisons_and_three_way",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 302),
    );
    v.expected_return = Some(262);
    v
}

fn casts_all_four_kinds_vector() -> ConformanceVector {
    // Types: 0=u64, 1=u8, 2=i8, 3=i64, 4=u32, 5=i32, 6=bool.
    // 1. Cast(bool(true) -> u64) = 1
    // 2. TruncatingCast(u64(0x1234) -> u8) = 0x34 (52) -> Cast(u8 -> u64) = 52
    // 3. SaturatingCast(i64(500) -> i8) = 127 -> Cast(i8 -> u64) = 127
    // 4. BitCast(u32(42) -> i32) -> Cast(i32 -> u64) = 42
    // Total = 1 + 52 + 127 + 42 = 222.
    let mut cb = CodeBuilder::new();
    cb.push_const(0); // true
    cb.cast(Opcode::Cast, 6, 0);

    cb.push_const(1); // 0x1234u64
    cb.cast(Opcode::TruncatingCast, 0, 1);
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.push_const(2); // 500i64
    cb.cast(Opcode::SaturatingCast, 3, 2);
    cb.cast(Opcode::Cast, 2, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.push_const(3); // 42u32
    cb.cast(Opcode::BitCast, 4, 5);
    cb.cast(Opcode::Cast, 5, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 2, 0, 0, &[]);
    let bytecode = build_rvm(
        &[
            int_type(8, false), // 0: u64
            int_type(1, false), // 1: u8
            int_type(1, true),  // 2: i8
            int_type(8, true),  // 3: i64
            int_type(4, false), // 4: u32
            int_type(4, true),  // 5: i32
            bool_type(),        // 6: bool
        ],
        &[(6, 1), (0, 0x1234), (3, 500), (4, 42)],
        &[spec],
        code,
    );
    let mut v = vector(
        "casts_all_four_kinds",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 134),
    );
    v.expected_return = Some(222);
    v
}

fn cast_strict_overflow_traps_vector() -> ConformanceVector {
    // Cast(u64(300) -> u8) traps Overflow (207).
    let mut cb = CodeBuilder::new();
    cb.push_const(0); // 300u64
    cb.cast(Opcode::Cast, 0, 1);
    cb.cast(Opcode::Cast, 1, 0);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 1, 0, 0, &[]);
    let bytecode = build_rvm(
        &[int_type(8, false), int_type(1, false)],
        &[(0, 300)],
        &[spec],
        code,
    );
    vector(
        "cast_strict_overflow_traps",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::Overflow),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 19), // PushConst (1+6) + Cast (2+10) = 19
    )
}

fn aggregates_construct_extract_variant_layout_vector() -> ConformanceVector {
    // Types:
    // 0: u64 (size 8, align 8)
    // 1: u32 (size 4, align 4)
    // 2: Record { f0: u64 @ 0, f1: u32 @ 8 } (size 16, align 8)
    // 3: Enum (size 16, align 8, tag_offset 0, tag_size 4):
    //      variant 0: disc 3, fields []
    //      variant 1: disc 9, fields [(8, u64)]
    // Locals: 0: Record (agg, size 16), 1: Enum (agg, size 16).
    // Constructs Record(100, 23), stores into local 0, extracts f0 (100) and f1 (23 -> u64).
    // Constructs Enum::v1(50), stores into local 1, VariantOf -> 9 -> u64, Extract(v1, f0) -> 50.
    // SizeOf(Record) -> 16, AlignOf(Record) -> 8.
    // Total = 100 + 23 + 9 + 50 + 16 + 8 = 206.
    let mut cb = CodeBuilder::new();
    cb.push_const(0); // 100u64
    cb.push_const(1); // 23u32
    cb.construct(2, 0);
    cb.set_local(0);

    cb.get_local(0);
    cb.extract(2, 0, 0); // 100u64
    cb.get_local(0);
    cb.extract(2, 0, 1); // 23u32
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 123

    cb.push_const(2); // 50u64
    cb.construct(3, 1);
    cb.set_local(1);

    cb.get_local(1);
    cb.variant_of(3); // 9u32
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 132

    cb.get_local(1);
    cb.extract(3, 1, 0); // 50u64
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 182

    cb.size_of(2); // 16u32
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 198

    cb.align_of(2); // 8u32
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 206

    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(
        code.len() as u32,
        0,
        16,
        3,
        0,
        0,
        &[(2, Some(16)), (3, Some(16))],
    );
    let bytecode = build_rvm(
        &[
            int_type(8, false),
            int_type(4, false),
            record_type(16, 8, &[(0, 0), (8, 1)]),
            enum_type(16, 8, 0, 4, &[(3, &[]), (9, &[(8, 0)])]),
        ],
        &[(0, 100), (1, 23), (0, 50)],
        &[spec],
        code,
    );
    let mut v = vector(
        "aggregates_construct_extract_variant_layout",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 341),
    );
    v.expected_return = Some(206);
    v
}

fn memory_storage_place_projections_and_ptrs_vector() -> ConformanceVector {
    // Types:
    // 0: u64 (8, 8)
    // 1: u32 (4, 4)
    // 2: bool (1, 1)
    // 3: Ref (4, 4)
    // 4: Record { f0: u64 @ 0, f1: u32 @ 8 } (16, 8)
    // 5: Enum (16, 8, tag_offset=0, tag_size=4): v0(disc=5, []), v1(disc=11, [(8, u64)])
    // 6: Array [u64; 3] (24, 8, elem=0, count=3, stride=8)
    //
    // Locals: 0: Ref (Record), 1: Ref (Enum), 2: Ref (Array), 3: Ref (elem0 ptr), 4: Ref (elem1 ptr)
    // Exercises: AllocStorage, Store (scalar + aggregate), Load (Field + Element + Further + Unaligned),
    // AddressOf, VariantAt, PtrEq, PtrNe, FreeStorage.
    // Values:
    // - record.f0 = 10, record.f1 = 20 -> Load Field(0,0) = 10, Load Field(0,1) = 20
    // - enum = v1(30) -> VariantAt = 11, Load Field(1,0) = 30
    // - arr[0] = 40, arr[1] = 50 -> AddressOf(arr, Element(0)) -> l3;
    //   AddressOf(arr, Element(1)) -> l4;
    //   PtrEq(l3, l3) = 1, PtrNe(l3, l4) = 1;
    //   Load(l3, ty=u64, [Further(Const 1), Unaligned]) = 50!
    // Total = 10 + 20 + 11 + 30 + 1 + 1 + 50 = 123.
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(4, 0);
    cb.alloc_storage(5, 1);
    cb.alloc_storage(6, 2);

    // Store Record(10, 20) into *l0
    cb.push_const(0); // 10u64
    cb.push_const(1); // 20u32
    cb.construct(4, 0);
    cb.place_op(Opcode::Store, OperandRef::Local(0), 4, &[]);

    // Store Enum::v1(30) into *l1
    cb.push_const(2); // 30u64
    cb.construct(5, 1);
    cb.place_op(Opcode::Store, OperandRef::Local(1), 5, &[]);

    // Store arr[0]=40, arr[1]=50 into *l2
    cb.push_const(3); // 40u64
    cb.place_op(
        Opcode::Store,
        OperandRef::Local(2),
        6,
        &[Projection::Element(OperandRef::Const(5))], // idx 0
    );
    cb.push_const(4); // 50u64
    cb.place_op(
        Opcode::Store,
        OperandRef::Local(2),
        6,
        &[Projection::Element(OperandRef::Const(6))], // idx 1
    );

    // AddressOf elem0 and elem1
    cb.place_op(
        Opcode::AddressOf,
        OperandRef::Local(2),
        6,
        &[Projection::Element(OperandRef::Const(5))],
    );
    cb.set_local(3);
    cb.place_op(
        Opcode::AddressOf,
        OperandRef::Local(2),
        6,
        &[Projection::Element(OperandRef::Const(6))],
    );
    cb.set_local(4);

    // Load record.f0 (10) + record.f1 (20)
    cb.place_op(
        Opcode::Load,
        OperandRef::Local(0),
        4,
        &[Projection::Field {
            variant: 0,
            field: 0,
        }],
    );
    cb.place_op(
        Opcode::Load,
        OperandRef::Local(0),
        4,
        &[Projection::Field {
            variant: 0,
            field: 1,
        }],
    );
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 30

    // VariantAt(*l1) -> 11 + Load(l1, Field(1,0)) -> 30
    cb.place_op(Opcode::VariantAt, OperandRef::Local(1), 5, &[]);
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 41

    cb.place_op(
        Opcode::Load,
        OperandRef::Local(1),
        5,
        &[Projection::Field {
            variant: 1,
            field: 0,
        }],
    );
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 71

    // PtrEq(l3, l3) = 1 + PtrNe(l3, l4) = 1
    cb.get_local(3);
    cb.get_local(3);
    cb.ptr_eq();
    cb.cast(Opcode::Cast, 2, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 72

    cb.get_local(3);
    cb.get_local(4);
    cb.ptr_ne();
    cb.cast(Opcode::Cast, 2, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 73

    // Load(l3, ty=u64, [Further(Const 1), Unaligned]) -> arr[1] = 50
    cb.place_op(
        Opcode::Load,
        OperandRef::Local(3),
        0,
        &[
            Projection::Further(OperandRef::Const(6)),
            Projection::Unaligned,
        ],
    );
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict); // 123

    cb.free_storage();
    cb.free_storage();
    cb.free_storage();
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(
        code.len() as u32,
        0,
        24,
        4,
        3,
        0,
        &[(3, None), (3, None), (3, None), (3, None), (3, None)],
    );
    let bytecode = build_rvm(
        &[
            int_type(8, false),                                   // 0: u64
            int_type(4, false),                                   // 1: u32
            bool_type(),                                          // 2: bool
            ref_type(),                                           // 3: Ref
            record_type(16, 8, &[(0, 0), (8, 1)]),                // 4: Record
            enum_type(16, 8, 0, 4, &[(5, &[]), (11, &[(8, 0)])]), // 5: Enum
            array_type(24, 8, 0, 3, 8),                           // 6: [u64; 3]
        ],
        &[
            (0, 10), // 0
            (1, 20), // 1
            (0, 30), // 2
            (0, 40), // 3
            (0, 50), // 4
            (1, 0),  // 5: index 0
            (1, 1),  // 6: index/further 1
        ],
        &[spec],
        code,
    );
    let mut v = vector(
        "memory_storage_place_projections_and_ptrs",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 822),
    );
    v.expected_return = Some(123);
    v
}

fn call_direct_scalar_and_aggregate_vector() -> ConformanceVector {
    // Types: 0=u64, 1=Record { a: u64 @ 0, b: u64 @ 8 } (size 16, align 8).
    // fn 0: constructs Record(17, 25), passes it + scalar 3 to fn 1, receives Record(20, 28),
    //       extracts a + b = 48.
    // fn 1(r: Record, delta: u64) -> Record: returns Record(r.a + delta, r.b + delta).
    let mut f0 = CodeBuilder::new();
    f0.push_const(0); // 17
    f0.push_const(1); // 25
    f0.construct(1, 0);
    f0.push_const(2); // 3
    f0.call(1);
    f0.set_local(0);
    f0.get_local(0);
    f0.extract(1, 0, 0);
    f0.get_local(0);
    f0.extract(1, 0, 1);
    f0.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    f0.ret();
    let code0 = f0.finish();

    let mut f1 = CodeBuilder::new();
    f1.get_local(0);
    f1.extract(1, 0, 0);
    f1.get_local(1);
    f1.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    f1.get_local(0);
    f1.extract(1, 0, 1);
    f1.get_local(1);
    f1.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    f1.construct(1, 0);
    f1.ret();
    let code1 = f1.finish();

    let spec0 = FnSpec::with_locals(code0.len() as u32, 0, 16, 3, 0, 0, &[(1, Some(16))]);
    let spec1 = FnSpec::with_locals(
        code1.len() as u32,
        2,
        16,
        3,
        0,
        1,
        &[(1, Some(16)), (0, None)],
    );
    let mut code = code0;
    code.extend_from_slice(&code1);
    let bytecode = build_rvm(
        &[int_type(8, false), record_type(16, 8, &[(0, 0), (8, 0)])],
        &[(0, 17), (0, 25), (0, 3)],
        &[spec0, spec1],
        code,
    );
    let mut v = vector(
        "call_direct_scalar_and_aggregate",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 323),
    );
    v.expected_return = Some(48);
    v
}

// ---- Syscall v1 conformance vectors (IDs 2..=7; ID 1 is in gas_left_vector) ----

fn syscall_read_context_selected_fields_vector() -> ConformanceVector {
    // Types: 0=u64, 1=u8, 2=Ref, 3=[u8; 64].
    // AllocStorage([u8; 64], l0); READ_CONTEXT(BLOCK_HEIGHT | EPOCH_HEIGHT, l0, 64) -> 21 bytes.
    // Also loads byte 0 (version == 1) and returns bytes_written * 100 + version = 2101.
    let mask =
        vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT | vm_types::READ_CONTEXT_FIELD_EPOCH_HEIGHT;
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(3, 0);
    cb.push_const(0); // mask
    cb.get_local(0); // out_ptr
    cb.push_const(1); // out_len = 64
    cb.syscall(syscall_v1::READ_CONTEXT as u16); // returns 21
    cb.push_const(2); // 100
    cb.arith(Opcode::BinaryMul, ArithType::U64, ArithMode::Strict);
    cb.place_op(Opcode::Load, OperandRef::Local(0), 1, &[]); // version = 1u8
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.free_storage();
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 1, 0, &[(2, None)]);
    let bytecode = build_rvm(
        &[
            int_type(8, false),
            int_type(1, false),
            ref_type(),
            array_type(64, 1, 1, 64, 1),
        ],
        &[(0, mask), (0, 64), (0, 100)],
        &[spec],
        code,
    );
    let mut v = vector(
        "syscall_read_context_selected_fields",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 273),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v.expected_return = Some(2101);
    v
}

fn syscall_read_context_unknown_mask_traps_vector() -> ConformanceVector {
    // Unknown mask bit (1 << 31) -> BadSyscallArgument (501) before handler gas charge.
    let mut cb = CodeBuilder::new();
    cb.push_const(0); // unknown mask bit
    cb.push_const(1); // out_ptr = 0
    cb.push_const(1); // out_len = 0
    cb.syscall(syscall_v1::READ_CONTEXT as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 0, 0, &[]);
    let bytecode = build_rvm(
        &[int_type(8, false)],
        &[(0, 1u64 << 31), (0, 0)],
        &[spec],
        code,
    );
    let mut v = vector(
        "syscall_read_context_unknown_mask_traps",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 26), // 3x PushConst(7) + Syscall(1+4) = 26; 0 handler gas
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_read_context_undersized_buf_bytecode() -> Vec<u8> {
    // Valid mask (BLOCK_HEIGHT -> needs 13 bytes), writable 4-byte buffer -> step 3 charges 30+20=50,
    // step 4 rejects undersized buffer with BadSyscallArgument (501).
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(3, 0);
    cb.push_const(0); // BLOCK_HEIGHT
    cb.get_local(0); // out_ptr
    cb.push_const(1); // out_len = 4 (< 13)
    cb.syscall(syscall_v1::READ_CONTEXT as u16);
    cb.free_storage();
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 1, 0, &[(2, None)]);
    build_rvm(
        &[
            int_type(8, false),
            int_type(1, false),
            ref_type(),
            array_type(4, 1, 1, 4, 1),
        ],
        &[(0, vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT), (0, 4)],
        &[spec],
        code,
    )
}

fn syscall_read_context_undersized_buf_traps_vector() -> ConformanceVector {
    let bytecode = syscall_read_context_undersized_buf_bytecode();
    let mut v = vector(
        "syscall_read_context_undersized_buf_traps",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 209),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_read_context_oog_before_501_vector() -> ConformanceVector {
    // Same undersized READ_CONTEXT, but budget leaves 49 cycles before handler charge (needs 50)
    // -> traps OutOfGas (400) BEFORE dynamic 501, leaving 49 cycles untouched.
    let bytecode = syscall_read_context_undersized_buf_bytecode();
    let pre_handler_exec = 209 - 50; // 159 cycles before handler's 30+20=50 charge
    let mut v = vector(
        "syscall_read_context_oog_before_501",
        bytecode.clone(),
        load_cost(&bytecode) + pre_handler_exec + 49,
        ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas),
        Some(49),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_storage_lifecycle_warm_cold_and_remove_vector() -> ConformanceVector {
    // Types: 0=u64, 1=u8, 2=Ref, 3=[u8; 8].
    // Statics: 0 = b"k1" (2B), 1 = b"val4" (4B).
    // 1. STORAGE_READ("k1", out, 8) -> absent (cold), returns 0.
    // 2. STORAGE_WRITE("k1", "val4") -> warms "k1", returns 0.
    // 3. STORAGE_READ("k1", out, 8) -> present (warm!), writes "val4", returns (1<<63)|4.
    //    Verify first byte of out == b'v' (118).
    // 4. STORAGE_READ("k1", out, 2) -> undersized present (warm), writes nothing, returns (1<<63)|4.
    // 5. STORAGE_WRITE("k1", empty 0B) -> writes present empty value, returns 0.
    // 6. STORAGE_READ("k1", out, 8) -> present empty (warm), returns (1<<63)|0.
    // 7. STORAGE_REMOVE("k1") -> deletes "k1" and drops from warm set, returns 0.
    // 8. STORAGE_READ("k1", out, 8) -> absent (cold again!), returns 0.
    // 9. STORAGE_REMOVE("k1") -> absent no-op, returns 0.
    // Returns: (r1==0) + (r3 == (1<<63)|4) + (r4 == (1<<63)|4) + (r6 == 1<<63) + (r8==0) + out[0]
    //        = 1 + 1 + 1 + 1 + 1 + 118 = 123.
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(3, 0); // l0 = out buf (8 bytes)
    cb.push_static(0);
    cb.set_local(1); // l1 = "k1"
    cb.push_static(1);
    cb.set_local(2); // l2 = "val4"

    // 1. Absent cold read -> 0
    cb.get_local(1);
    cb.push_const(0); // 2
    cb.get_local(0);
    cb.push_const(1); // 8
    cb.syscall(syscall_v1::STORAGE_READ as u16);
    cb.push_const(2); // 0
    cb.arith(Opcode::BinaryEq, ArithType::U64, ArithMode::Strict);
    cb.cast(Opcode::Cast, 4, 0);
    cb.set_local(3); // acc = 1

    // 2. Write "k1" -> "val4"
    cb.get_local(1);
    cb.push_const(0); // 2
    cb.get_local(2);
    cb.push_const(3); // 4
    cb.syscall(syscall_v1::STORAGE_WRITE as u16);
    cb.pop();

    // 3. Present warm read -> (1<<63)|4, writes "val4"
    cb.get_local(1);
    cb.push_const(0); // 2
    cb.get_local(0);
    cb.push_const(1); // 8
    cb.syscall(syscall_v1::STORAGE_READ as u16);
    cb.push_const(4); // (1<<63)|4
    cb.arith(Opcode::BinaryEq, ArithType::U64, ArithMode::Strict);
    cb.cast(Opcode::Cast, 4, 0);
    cb.get_local(3);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.set_local(3);

    // Load out[0] ('v' == 118)
    cb.place_op(Opcode::Load, OperandRef::Local(0), 1, &[]);
    cb.cast(Opcode::Cast, 1, 0);
    cb.get_local(3);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.set_local(3);

    // 4. Undersized warm read (out_len = 2 < 4) -> (1<<63)|4
    cb.get_local(1);
    cb.push_const(0); // 2
    cb.get_local(0);
    cb.push_const(0); // 2
    cb.syscall(syscall_v1::STORAGE_READ as u16);
    cb.push_const(4); // (1<<63)|4
    cb.arith(Opcode::BinaryEq, ArithType::U64, ArithMode::Strict);
    cb.cast(Opcode::Cast, 4, 0);
    cb.get_local(3);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.set_local(3);

    // 5. Overwrite "k1" with empty value (0 bytes)
    cb.get_local(1);
    cb.push_const(0); // 2
    cb.push_const(2); // val_ptr = 0
    cb.push_const(2); // val_len = 0
    cb.syscall(syscall_v1::STORAGE_WRITE as u16);
    cb.pop();

    // 6. Read present empty -> 1<<63
    cb.get_local(1);
    cb.push_const(0); // 2
    cb.get_local(0);
    cb.push_const(1); // 8
    cb.syscall(syscall_v1::STORAGE_READ as u16);
    cb.push_const(5); // 1<<63
    cb.arith(Opcode::BinaryEq, ArithType::U64, ArithMode::Strict);
    cb.cast(Opcode::Cast, 4, 0);
    cb.get_local(3);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.set_local(3);

    // 7. Remove "k1"
    cb.get_local(1);
    cb.push_const(0); // 2
    cb.syscall(syscall_v1::STORAGE_REMOVE as u16);
    cb.pop();

    // 8. Absent cold read again -> 0
    cb.get_local(1);
    cb.push_const(0); // 2
    cb.get_local(0);
    cb.push_const(1); // 8
    cb.syscall(syscall_v1::STORAGE_READ as u16);
    cb.push_const(2); // 0
    cb.arith(Opcode::BinaryEq, ArithType::U64, ArithMode::Strict);
    cb.cast(Opcode::Cast, 4, 0);
    cb.get_local(3);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.set_local(3);

    // 9. Remove absent key -> 0 no-op
    cb.get_local(1);
    cb.push_const(0); // 2
    cb.syscall(syscall_v1::STORAGE_REMOVE as u16);
    cb.pop();

    cb.get_local(3);
    cb.free_storage();
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(
        code.len() as u32,
        0,
        0,
        4,
        1,
        0,
        &[(2, None), (2, None), (2, None), (0, None)],
    );
    let bytecode = build_rvm_with_statics(
        &[
            int_type(8, false),        // 0: u64
            int_type(1, false),        // 1: u8
            ref_type(),                // 2: Ref
            array_type(8, 1, 1, 8, 1), // 3: [u8; 8]
            bool_type(),               // 4: bool
        ],
        &[
            (0, 2),
            (0, 8),
            (0, 0),
            (0, 4),
            (0, vm_syscalls::storage_read_result(true, 4)),
            (0, vm_syscalls::storage_read_result(true, 0)),
        ],
        &[
            StaticSpec {
                align: 1,
                bytes: b"k1",
            },
            StaticSpec {
                align: 1,
                bytes: b"val4",
            },
        ],
        &[spec],
        code,
    );
    let mut v = vector(
        "syscall_storage_lifecycle_warm_cold_and_remove",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 251_175),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v.expected_return = Some(123);
    v
}

fn syscall_storage_write_empty_key_traps_vector() -> ConformanceVector {
    let mut cb = CodeBuilder::new();
    cb.push_const(0); // key_ptr = 0
    cb.push_const(0); // key_len = 0 (invalid)
    cb.push_const(0); // val_ptr = 0
    cb.push_const(0); // val_len = 0
    cb.syscall(syscall_v1::STORAGE_WRITE as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm(&[int_type(8, false)], &[(0, 0)], &[spec], code);
    let mut v = vector(
        "syscall_storage_write_empty_key_traps",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 33), // 4*7 + 5 = 33, 0 handler gas
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_storage_read_empty_key_traps_vector() -> ConformanceVector {
    let mut cb = CodeBuilder::new();
    cb.push_const(0);
    cb.push_const(0);
    cb.push_const(0);
    cb.push_const(0);
    cb.syscall(syscall_v1::STORAGE_READ as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm(&[int_type(8, false)], &[(0, 0)], &[spec], code);
    let mut v = vector(
        "syscall_storage_read_empty_key_traps",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 33),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_storage_remove_empty_key_traps_vector() -> ConformanceVector {
    let mut cb = CodeBuilder::new();
    cb.push_const(0);
    cb.push_const(0);
    cb.syscall(syscall_v1::STORAGE_REMOVE as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 2, 0, 0, &[]);
    let bytecode = build_rvm(&[int_type(8, false)], &[(0, 0)], &[spec], code);
    let mut v = vector(
        "syscall_storage_remove_empty_key_traps",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 19), // 2*7 + 5 = 19, 0 handler gas
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_storage_write_oog_traps_vector() -> ConformanceVector {
    // Valid STORAGE_WRITE("a", "b") with budget 100 after load -> opcode/predecode paid (33),
    // handler needs 30 + 32000 + 2049*8 = 48422 -> traps OutOfGas leaving 67 cycles.
    let mut cb = CodeBuilder::new();
    cb.push_static(0);
    cb.push_const(0); // 1
    cb.push_static(1);
    cb.push_const(0); // 1
    cb.syscall(syscall_v1::STORAGE_WRITE as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false)],
        &[(0, 1)],
        &[
            StaticSpec {
                align: 1,
                bytes: b"a",
            },
            StaticSpec {
                align: 1,
                bytes: b"b",
            },
        ],
        &[spec],
        code,
    );
    let mut v = vector(
        "syscall_storage_write_oog_traps",
        bytecode.clone(),
        load_cost(&bytecode) + 100,
        ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas),
        Some(67), // 4*(1+6) + (1+4) = 33 charged; handler fails -> 100 - 33 = 67
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_kernel_call_success_vector() -> ConformanceVector {
    // Valid 44-byte request: zero kernel hash, selector 0, flags 0, input_len 0.
    let request = [0u8; 44];
    let mut cb = CodeBuilder::new();
    cb.push_static(0);
    cb.push_const(1); // request_len = 44
    cb.push_const(0); // out_ptr = 0
    cb.push_const(0); // out_len = 0
    cb.syscall(syscall_v1::KERNEL_CALL as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false)],
        &[(0, 0), (0, 44)],
        &[StaticSpec {
            align: 1,
            bytes: &request,
        }],
        &[spec],
        code,
    );
    let expected_gas = DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 578;
    let mut v = vector(
        "syscall_kernel_call_success",
        bytecode,
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(expected_gas),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v.expected_return = Some(0);
    v
}

fn syscall_kernel_call_bad_request_traps_vector() -> ConformanceVector {
    // 43-byte request is shorter than the 44-byte header: 501 before charge.
    let request = [0u8; 43];
    let mut cb = CodeBuilder::new();
    cb.push_static(0);
    cb.push_const(1); // request_len = 43
    cb.push_const(0);
    cb.push_const(0);
    cb.syscall(syscall_v1::KERNEL_CALL as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false)],
        &[(0, 0), (0, 43)],
        &[StaticSpec {
            align: 1,
            bytes: &request,
        }],
        &[spec],
        code,
    );
    let expected_gas = DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 33;
    let mut v = vector(
        "syscall_kernel_call_bad_request_traps",
        bytecode,
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(expected_gas),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_keccak256_success_vector() -> ConformanceVector {
    // AllocStorage([u8; 32], l0); KECCAK256(b"rattle-keccak", 13, l0) -> 0.
    // Exec: ALLOC_STORAGE (133) + 3*(1+6) + SYSCALL (1+4) + handler (30+2000+1*6) + FREE (2+2) + RET (5+2) = 2206.
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(3, 0);
    cb.push_static(0);
    cb.push_const(0); // in_len = 13
    cb.get_local(0); // out_ptr
    cb.syscall(syscall_v1::KECCAK256 as u16);
    cb.free_storage();
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 1, 0, &[(2, None)]);
    let bytecode = build_rvm_with_statics(
        &[
            int_type(8, false),
            int_type(1, false),
            ref_type(),
            array_type(32, 1, 1, 32, 1),
        ],
        &[(0, 13)],
        &[StaticSpec {
            align: 1,
            bytes: b"rattle-keccak",
        }],
        &[spec],
        code,
    );
    let expected_gas = DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 2_206;
    let mut v = vector(
        "syscall_keccak256_success",
        bytecode,
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(expected_gas),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v.expected_return = Some(0);
    v
}

fn syscall_keccak256_oversized_input_traps_vector() -> ConformanceVector {
    // Input length MAX_PRECOMPILE_INPUT_BYTES_V1 + 1 (16385) -> BadSyscallArgument (501) before handler gas.
    let mut cb = CodeBuilder::new();
    cb.push_const(0); // in_ptr = 0
    cb.push_const(1); // in_len = 16385 (> 16 KiB)
    cb.push_const(0); // out_ptr = 0
    cb.syscall(syscall_v1::KECCAK256 as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 0, 0, &[]);
    let bytecode = build_rvm(
        &[int_type(8, false)],
        &[
            (0, 0),
            (0, vm_spec::limits::MAX_PRECOMPILE_INPUT_BYTES_V1 + 1),
        ],
        &[spec],
        code,
    );
    let expected_gas = DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 26; // 3*(1+6) + (1+4) = 26; 0 handler gas
    let mut v = vector(
        "syscall_keccak256_oversized_input_traps",
        bytecode,
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(expected_gas),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_ecrecover_success_vector() -> ConformanceVector {
    // Valid 128-byte EVM precompile input: digest[32] || v_word[32] (v=27) || r[32] || s[32].
    // Exec: ALLOC_STORAGE (133) + 3*(1+6) + SYSCALL (1+4) + handler (30+3000+4*4) + FREE (2+2) + RET (5+2) = 3216.
    let mut input = [0u8; 128];
    input[0..32].fill(0x11);
    input[63] = 27;
    input[64..96].fill(0x22);
    input[96..128].fill(0x33);
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(3, 0);
    cb.push_static(0);
    cb.push_const(0); // in_len = 128
    cb.get_local(0); // out_ptr
    cb.syscall(syscall_v1::ECRECOVER as u16);
    cb.free_storage();
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 1, 0, &[(2, None)]);
    let bytecode = build_rvm_with_statics(
        &[
            int_type(8, false),
            int_type(1, false),
            ref_type(),
            array_type(32, 1, 1, 32, 1),
        ],
        &[(0, syscall_v1::ECRECOVER_INPUT_BYTES_V1)],
        &[StaticSpec {
            align: 1,
            bytes: &input,
        }],
        &[spec],
        code,
    );
    let expected_gas = DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 3_216;
    let mut v = vector(
        "syscall_ecrecover_success",
        bytecode,
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(expected_gas),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v.expected_return = Some(1);
    v
}

fn syscall_ecrecover_bad_len_traps_vector() -> ConformanceVector {
    // 127-byte input (!= 128) -> BadSyscallArgument (501) before handler gas.
    let input = [0u8; 127];
    let mut cb = CodeBuilder::new();
    cb.push_static(0);
    cb.push_const(0); // in_len = 127
    cb.push_const(1); // out_ptr = 0
    cb.syscall(syscall_v1::ECRECOVER as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 3, 0, 0, &[]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false)],
        &[(0, 127), (0, 0)],
        &[StaticSpec {
            align: 1,
            bytes: &input,
        }],
        &[spec],
        code,
    );
    let expected_gas = DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 26; // 3*(1+6) + (1+4) = 26; 0 handler gas
    let mut v = vector(
        "syscall_ecrecover_bad_len_traps",
        bytecode,
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(expected_gas),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_muldiv256_success_vector() -> ConformanceVector {
    // Valid 96-byte BE input: a[32] || y[32] || d[32] with round_up = 0.
    // Exec: ALLOC_STORAGE (133) + 4*(1+6) + SYSCALL (1+4) + handler (30+5000+3*8) + FREE (2+2) + RET (5+2) = 5231.
    let mut input = [0u8; 96];
    input[31] = 6;
    input[63] = 7;
    input[95] = 3;
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(3, 0);
    cb.push_static(0);
    cb.push_const(0); // in_len = 96
    cb.get_local(0); // out_ptr
    cb.push_const(1); // round_up = 0
    cb.syscall(syscall_v1::MULDIV256 as u16);
    cb.free_storage();
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 1, 0, &[(2, None)]);
    let bytecode = build_rvm_with_statics(
        &[
            int_type(8, false),
            int_type(1, false),
            ref_type(),
            array_type(32, 1, 1, 32, 1),
        ],
        &[(0, syscall_v1::MULDIV256_INPUT_BYTES_V1), (0, 0)],
        &[StaticSpec {
            align: 1,
            bytes: &input,
        }],
        &[spec],
        code,
    );
    let expected_gas = DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 5_231;
    let mut v = vector(
        "syscall_muldiv256_success",
        bytecode,
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(expected_gas),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v.expected_return = Some(0);
    v
}

fn syscall_muldiv256_bad_len_traps_vector() -> ConformanceVector {
    // 95-byte input (!= 96) -> BadSyscallArgument (501) before handler gas.
    let input = [0u8; 95];
    let mut cb = CodeBuilder::new();
    cb.push_static(0);
    cb.push_const(0); // in_len = 95
    cb.push_const(1); // out_ptr = 0
    cb.push_const(1); // round_up = 0
    cb.syscall(syscall_v1::MULDIV256 as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false)],
        &[(0, 95), (0, 0)],
        &[StaticSpec {
            align: 1,
            bytes: &input,
        }],
        &[spec],
        code,
    );
    let expected_gas = DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 33; // 4*(1+6) + (1+4) = 33; 0 handler gas
    let mut v = vector(
        "syscall_muldiv256_bad_len_traps",
        bytecode,
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(expected_gas),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_muldiv256_bad_round_up_traps_vector() -> ConformanceVector {
    // round_up = 2 (not 0 or 1) -> BadSyscallArgument (501) before handler gas.
    let input = [0u8; 96];
    let mut cb = CodeBuilder::new();
    cb.push_static(0);
    cb.push_const(0); // in_len = 96
    cb.push_const(1); // out_ptr = 0
    cb.push_const(2); // round_up = 2
    cb.syscall(syscall_v1::MULDIV256 as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false)],
        &[(0, syscall_v1::MULDIV256_INPUT_BYTES_V1), (0, 0), (0, 2)],
        &[StaticSpec {
            align: 1,
            bytes: &input,
        }],
        &[spec],
        code,
    );
    let expected_gas = DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 33; // 4*(1+6) + (1+4) = 33; 0 handler gas
    let mut v = vector(
        "syscall_muldiv256_bad_round_up_traps",
        bytecode,
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(expected_gas),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_muldiv256_oog_traps_vector() -> ConformanceVector {
    // Valid MULDIV256 with budget = load + pre-handler (133 + 28 + 5 = 166) + (5054 - 1) -> OutOfGas leaving 5053.
    let input = [0u8; 96];
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(3, 0);
    cb.push_static(0);
    cb.push_const(0); // in_len = 96
    cb.get_local(0); // out_ptr
    cb.push_const(1); // round_up = 0
    cb.syscall(syscall_v1::MULDIV256 as u16);
    cb.free_storage();
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 1, 0, &[(2, None)]);
    let bytecode = build_rvm_with_statics(
        &[
            int_type(8, false),
            int_type(1, false),
            ref_type(),
            array_type(32, 1, 1, 32, 1),
        ],
        &[(0, syscall_v1::MULDIV256_INPUT_BYTES_V1), (0, 0)],
        &[StaticSpec {
            align: 1,
            bytes: &input,
        }],
        &[spec],
        code,
    );
    let budget = load_cost(&bytecode) + 166 + 5_053;
    let mut v = vector(
        "syscall_muldiv256_oog_traps",
        bytecode,
        budget,
        ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas),
        Some(5_053),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_storage_scan_range_unsupported_vector() -> ConformanceVector {
    // ID 5 (STORAGE_SCAN_RANGE) is assigned in v1 ABI (valid bytecode) but always traps 603 with 0 handler gas.
    let mut cb = CodeBuilder::new();
    cb.push_const(0);
    cb.push_const(0);
    cb.push_const(0);
    cb.push_const(0);
    cb.syscall(syscall_v1::STORAGE_SCAN_RANGE as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm(&[int_type(8, false)], &[(0, 0)], &[spec], code);
    let mut v = vector(
        "syscall_storage_scan_range_unsupported",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::UnsupportedHostOperation),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 33), // 4*7 + 5 = 33; 0 handler gas
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_emit_log_empty_and_structured_topics_vector() -> ConformanceVector {
    // Static 0: b"hello" (5B)
    // Static 1: topics blob with 2 topics ("t1", "t2") = 4 + (4+2) + (4+2) = 16B
    // Static 2: b"world" (5B)
    let mut topics_blob = Vec::new();
    push_u32(&mut topics_blob, 2);
    push_u32(&mut topics_blob, 2);
    topics_blob.extend_from_slice(b"t1");
    push_u32(&mut topics_blob, 2);
    topics_blob.extend_from_slice(b"t2");

    let mut cb = CodeBuilder::new();
    // Log 1: empty topics (0, 0), data "hello" (5B)
    cb.push_const(0); // 0
    cb.push_const(0); // 0
    cb.push_static(0);
    cb.push_const(1); // 5
    cb.syscall(syscall_v1::EMIT_LOG as u16);
    cb.pop();

    // Log 2: 2 topics (16B blob), data "world" (5B)
    cb.push_static(1);
    cb.push_const(2); // 16
    cb.push_static(2);
    cb.push_const(1); // 5
    cb.syscall(syscall_v1::EMIT_LOG as u16);
    cb.ret(); // returns 0 from second EMIT_LOG

    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false)],
        &[(0, 0), (0, 5), (0, topics_blob.len() as u64)],
        &[
            StaticSpec {
                align: 1,
                bytes: b"hello",
            },
            StaticSpec {
                align: 1,
                bytes: &topics_blob,
            },
            StaticSpec {
                align: 1,
                bytes: b"world",
            },
        ],
        &[spec],
        code,
    );
    let mut v = vector(
        "syscall_emit_log_empty_and_structured_topics",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 14_056),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v.expected_return = Some(0);
    v.expected_logs = vec![b"hello".to_vec(), b"world".to_vec()];
    v
}

fn syscall_emit_log_malformed_topics_traps_vector() -> ConformanceVector {
    // Topics blob with count = 5 (> MAX_LOG_TOPICS_V1 = 4) -> BadSyscallArgument (501), 0 handler gas.
    let bad_topics = 5u32.to_le_bytes();
    let mut cb = CodeBuilder::new();
    cb.push_static(0);
    cb.push_const(0); // 4
    cb.push_const(1); // 0
    cb.push_const(1); // 0
    cb.syscall(syscall_v1::EMIT_LOG as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false)],
        &[(0, 4), (0, 0)],
        &[StaticSpec {
            align: 1,
            bytes: &bad_topics,
        }],
        &[spec],
        code,
    );
    let mut v = vector(
        "syscall_emit_log_malformed_topics_traps",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 33),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_emit_log_oog_traps_vector() -> ConformanceVector {
    // Valid empty EMIT_LOG with 100 cycles after load -> 33 cycles for push/syscall dispatch,
    // handler needs 30+6000=6030 -> traps OutOfGas leaving 67 cycles, 0 logs emitted.
    let mut cb = CodeBuilder::new();
    cb.push_const(0);
    cb.push_const(0);
    cb.push_const(0);
    cb.push_const(0);
    cb.syscall(syscall_v1::EMIT_LOG as u16);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm(&[int_type(8, false)], &[(0, 0)], &[spec], code);
    let mut v = vector(
        "syscall_emit_log_oog_traps",
        bytecode.clone(),
        load_cost(&bytecode) + 100,
        ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas),
        Some(67),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_emit_log_cumulative_limit_traps_vector() -> ConformanceVector {
    // AllocStorage([u8; 32768], l0); emit 32768B twice (= 65536B == MAX_LOG_BYTES_PER_CALL_V1),
    // then 1B log crosses cap -> BadSyscallArgument (501) before 3rd handler charge.
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(3, 0);

    for _ in 0..2 {
        cb.push_const(0); // 0
        cb.push_const(0); // 0
        cb.get_local(0);
        cb.push_const(1); // 32768
        cb.syscall(syscall_v1::EMIT_LOG as u16);
        cb.pop();
    }
    cb.push_const(0);
    cb.push_const(0);
    cb.get_local(0);
    cb.push_const(2); // 1 byte -> crosses 64 KiB cap
    cb.syscall(syscall_v1::EMIT_LOG as u16);
    cb.free_storage();
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 1, 0, &[(2, None)]);
    let bytecode = build_rvm(
        &[
            int_type(8, false),
            int_type(1, false),
            ref_type(),
            array_type(32_768, 1, 1, 32_768, 1),
        ],
        &[(0, 0), (0, 32_768), (0, 1)],
        &[spec],
        code,
    );
    let mut v = vector(
        "syscall_emit_log_cumulative_limit_traps",
        bytecode.clone(),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(DEFAULT_GAS_LIMIT - load_cost(&bytecode) - 341_425),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

fn syscall_storage_io_cumulative_limit_traps_vector() -> ConformanceVector {
    // Loop writing 1B key + 1B value (each write accounts 65538B toward 2 MiB = 2,097,152B).
    // 31 writes = 2,031,678B succeed; 32nd write crosses 2 MiB -> BadSyscallArgument (501).
    let mut cb = CodeBuilder::new();
    let l_loop = cb.new_label();
    cb.bind_label(l_loop);
    cb.push_static(0);
    cb.push_const(0); // 1
    cb.push_static(0);
    cb.push_const(0); // 1
    cb.syscall(syscall_v1::STORAGE_WRITE as u16);
    cb.pop();
    cb.jump(l_loop);
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
    let bytecode = build_rvm_with_statics(
        &[int_type(8, false)],
        &[(0, 1)],
        &[StaticSpec {
            align: 1,
            bytes: b"k",
        }],
        &[spec],
        code,
    );
    let budget: Gas = 5_000_000;
    let mut v = vector(
        "syscall_storage_io_cumulative_limit_traps",
        bytecode.clone(),
        budget,
        ExpectedExit::Trap(vm_spec::ErrorCode::BadSyscallArgument),
        Some(budget - load_cost(&bytecode) - 1_502_479),
    );
    v.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    v
}

/// Canonical v1 conformance vectors.
///
/// Gas and exit classification are fully specified. Each vector's bytecode is
/// a complete, canonically packed `.rvm` container (header, directory, sections).
pub fn vectors_v1() -> Vec<ConformanceVector> {
    vec![
        gas_left_vector(),
        gas_left_out_of_gas_vector(),
        {
            let mut v = vector(
                "return_const_7",
                return_const_bytecode(),
                DEFAULT_GAS_LIMIT,
                ExpectedExit::Ok,
                Some(999_765), // Load 221; bases 1 + 5; predecode 6 + 2 bytes.
            );
            v.expected_return = Some(7);
            v
        },
        vector(
            "add_two_u64_locals",
            add_bytecode(),
            DEFAULT_GAS_LIMIT,
            ExpectedExit::Ok,
            Some(999_729), // Load 245; bases 1 + 1 + 1 + 5; predecode 18 bytes.
        ),
        vector(
            "abort_user",
            abort_bytecode(),
            DEFAULT_GAS_LIMIT,
            ExpectedExit::Trap(vm_spec::ErrorCode::UserAbort),
            Some(999_792), // Load 204; ABORT base 1 + 3 bytes before trap.
        ),
        vector(
            "out_of_gas_zero_budget",
            return_const_bytecode(),
            load_cost(&return_const_bytecode()),
            ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas),
            Some(0), // Load paid; zero execution budget; failed first dispatch leaves 0.
        ),
        vector(
            "div_by_zero_traps",
            div_by_zero_bytecode(),
            DEFAULT_GAS_LIMIT,
            ExpectedExit::Trap(vm_spec::ErrorCode::DivisionByZero),
            Some(999_717), // Load 245; bases 1 + 1 + 20; 16 bytes; RETURN never executes.
        ),
        {
            let bytecode = raw_entry_returns_len_bytecode();
            let mut v = vector(
                "raw_entry_returns_input_len",
                bytecode.clone(),
                DEFAULT_GAS_LIMIT,
                ExpectedExit::Ok,
                Some(
                    DEFAULT_GAS_LIMIT - load_cost_for(&bytecode, 0) - 14, // GET_LOCAL 1 + predecode 6; RETURN 5 + predecode 2
                ),
            );
            v.raw_input = Some(vec![1, 2, 3]);
            v.expected_return = Some(3);
            v
        },
        {
            let bytecode = raw_entry_returns_pointer_bytecode();
            let mut v = vector(
                "raw_entry_returns_input_ptr",
                bytecode.clone(),
                DEFAULT_GAS_LIMIT,
                ExpectedExit::Ok,
                Some(
                    DEFAULT_GAS_LIMIT - load_cost_for(&bytecode, 0) - 14, // GET_LOCAL 0 + RETURN
                ),
            );
            v.raw_input = Some(vec![42]);
            v.expected_return = Some(65536); // Heap.base: 64 KiB null page, no statics
            v
        },
        {
            let bytecode = raw_entry_nonzero_selector_bytecode();
            let mut v = vector(
                "raw_entry_nonzero_selector",
                bytecode.clone(),
                DEFAULT_GAS_LIMIT,
                ExpectedExit::Ok,
                Some(
                    DEFAULT_GAS_LIMIT - load_cost_for(&bytecode, 1) - 14, // GET_LOCAL 1 + RETURN
                ),
            );
            v.entry_fn = 1;
            v.raw_input = Some(vec![10, 20]);
            v.expected_return = Some(2);
            v
        },
        control_jump_branch_label_exit_vector(),
        control_switch_match_and_otherwise_vector(),
        control_unreachable_traps_vector(),
        stack_ops_pop_dup_swap_and_static_vector(),
        unary_arith_all_ops_vector(),
        binary_arith_and_bitwise_ops_vector(),
        binary_comparisons_and_three_way_vector(),
        casts_all_four_kinds_vector(),
        cast_strict_overflow_traps_vector(),
        aggregates_construct_extract_variant_layout_vector(),
        memory_storage_place_projections_and_ptrs_vector(),
        call_direct_scalar_and_aggregate_vector(),
        syscall_read_context_selected_fields_vector(),
        syscall_read_context_unknown_mask_traps_vector(),
        syscall_read_context_undersized_buf_traps_vector(),
        syscall_read_context_oog_before_501_vector(),
        syscall_storage_lifecycle_warm_cold_and_remove_vector(),
        syscall_storage_write_empty_key_traps_vector(),
        syscall_storage_read_empty_key_traps_vector(),
        syscall_storage_remove_empty_key_traps_vector(),
        syscall_storage_write_oog_traps_vector(),
        syscall_storage_scan_range_unsupported_vector(),
        syscall_kernel_call_success_vector(),
        syscall_kernel_call_bad_request_traps_vector(),
        syscall_keccak256_success_vector(),
        syscall_keccak256_oversized_input_traps_vector(),
        syscall_ecrecover_success_vector(),
        syscall_ecrecover_bad_len_traps_vector(),
        syscall_muldiv256_success_vector(),
        syscall_muldiv256_bad_len_traps_vector(),
        syscall_muldiv256_bad_round_up_traps_vector(),
        syscall_muldiv256_oog_traps_vector(),
        syscall_emit_log_empty_and_structured_topics_vector(),
        syscall_emit_log_malformed_topics_traps_vector(),
        syscall_emit_log_oog_traps_vector(),
        syscall_emit_log_cumulative_limit_traps_vector(),
        syscall_storage_io_cumulative_limit_traps_vector(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use vm_exec_core::ExitReason;
    use vm_gas::GasMeter;
    use vm_interp::Interpreter;
    use vm_spec::bytecode::{
        SectionTag, DIRECTORY_ENTRIES_OFFSET, DIRECTORY_ENTRY_LEN, HEADER_LEN, SUBSET_FLAG_THREADS,
    };
    use vm_spec::opcodes::Opcode;
    use vm_spec::syscalls::v1;
    use vm_syscalls::{TestSyscallHandler, TestSyscallMode};

    const SEEDED_PROPERTY_SEED: u64 = 0x9E37_79B9_7F4A_7C15;
    const SEEDED_PROPERTY_CASES: usize = 64;
    const SEEDED_MAX_STEPS: usize = 128;

    struct SplitMix64 {
        state: u64,
    }

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn pick(&mut self, bound: usize) -> usize {
            (self.next_u64() % bound as u64) as usize
        }

        fn bytes(&mut self, len: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                out.push(self.next_u64() as u8);
            }
            out
        }

        fn random_bytes(&mut self) -> Vec<u8> {
            let len = self.pick(9);
            self.bytes(len)
        }
    }

    #[derive(Clone, Debug)]
    struct GeneratedCase {
        kind: u8,
        bytecode: Vec<u8>,
        entry_fn: u32,
        raw_input: Option<Vec<u8>>,
        gas_limit: Gas,
    }

    fn generated_valid_v1_cases(seed: u64, count: usize) -> Vec<GeneratedCase> {
        let mut rng = SplitMix64::new(seed);
        let mut cases = Vec::with_capacity(count);
        for index in 0..count {
            let kind = (index % 7) as u8;
            let (bytecode, entry_fn, raw_input) = match kind {
                0 => {
                    let width = [1u32, 2, 4, 8][rng.pick(4)];
                    let mask = if width == 8 {
                        u64::MAX
                    } else {
                        (1u64 << (width * 8)) - 1
                    };
                    let value = rng.next_u64() & mask;
                    let spec = FnSpec {
                        code_len: 8,
                        param_count: 0,
                        local_count: 0,
                        local_bytes: 0,
                        temp_bytes: 0,
                        max_stack: 1,
                        max_storage_depth: 0,
                        return_ty: 0,
                        locals: vec![],
                    };
                    (
                        build_rvm(
                            &[int_type(width, false)],
                            &[(0, value)],
                            &[spec],
                            code_return_const(),
                        ),
                        0,
                        None,
                    )
                }
                1 => {
                    let max_stack = 2 + rng.pick(7) as u32;
                    let spec = FnSpec {
                        code_len: 18,
                        param_count: 2,
                        local_count: 2,
                        local_bytes: 16,
                        temp_bytes: 0,
                        max_stack,
                        max_storage_depth: 0,
                        return_ty: 0,
                        locals: vec![(0, 8, 0), (8, 8, 0)],
                    };
                    (
                        build_rvm(&[int_type(8, false)], &[], &[spec], code_add()),
                        0,
                        None,
                    )
                }
                2 => (
                    raw_entry_returns_len_bytecode(),
                    0,
                    Some(rng.random_bytes()),
                ),
                3 => (
                    raw_entry_returns_pointer_bytecode(),
                    0,
                    Some(rng.random_bytes()),
                ),
                4 => (
                    raw_entry_nonzero_selector_bytecode(),
                    1,
                    Some(rng.random_bytes()),
                ),
                5 => (abort_bytecode(), 0, None),
                _ => (div_by_zero_bytecode(), 0, None),
            };
            cases.push(GeneratedCase {
                kind,
                bytecode,
                entry_fn,
                raw_input,
                gas_limit: DEFAULT_GAS_LIMIT,
            });
        }
        cases
    }

    fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    }

    fn write_u16_le(bytes: &mut [u8], off: usize, value: u16) {
        bytes[off..off + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32_le(bytes: &mut [u8], off: usize, value: u32) {
        bytes[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn section_range(bytes: &[u8], tag: u16) -> Option<(usize, usize)> {
        if bytes.len() < HEADER_LEN + 4 {
            return None;
        }
        let count = read_u32_le(bytes, HEADER_LEN) as usize;
        for i in 0..count {
            let base = DIRECTORY_ENTRIES_OFFSET + i * DIRECTORY_ENTRY_LEN;
            if base + DIRECTORY_ENTRY_LEN > bytes.len() {
                return None;
            }
            if u16::from_le_bytes([bytes[base], bytes[base + 1]]) == tag {
                return Some((
                    read_u32_le(bytes, base + 2) as usize,
                    read_u32_le(bytes, base + 6) as usize,
                ));
            }
        }
        None
    }

    fn assert_structured_rejection(label: &str, bytes: &[u8]) {
        let outcome = catch_unwind(AssertUnwindSafe(|| vm_interp::validate_bytecode(bytes)));
        match outcome {
            Ok(Ok(_)) => panic!("validator accepted mutation {label}"),
            Ok(Err(code)) => assert_ne!(code.as_u32(), 0, "zero error code for {label}"),
            Err(_) => panic!("validator panicked on mutation {label}"),
        }
    }

    fn assert_out_of_profile_mutations_rejected(index: usize, bytes: &[u8]) {
        let mut truncated = bytes.to_vec();
        truncated.pop();
        assert_structured_rejection(&format!("case {index}: truncate"), &truncated);

        let mut bad_magic = bytes.to_vec();
        bad_magic[0] ^= 0x01;
        assert_structured_rejection(&format!("case {index}: bad magic"), &bad_magic);

        let (subset_off, _) = section_range(bytes, SectionTag::Subset.as_u16())
            .expect("generated container has SUBSET");
        let mut subset_violation = bytes.to_vec();
        write_u32_le(&mut subset_violation, subset_off, SUBSET_FLAG_THREADS);
        assert_structured_rejection(
            &format!("case {index}: out-of-profile subset flag"),
            &subset_violation,
        );

        let (code_off, _) =
            section_range(bytes, SectionTag::Code.as_u16()).expect("generated container has CODE");
        let mut unassigned_opcode = bytes.to_vec();
        write_u16_le(&mut unassigned_opcode, code_off, 0x0008);
        assert_structured_rejection(
            &format!("case {index}: unassigned opcode"),
            &unassigned_opcode,
        );

        let (types_off, _) = section_range(bytes, SectionTag::Types.as_u16())
            .expect("generated container has TYPES");
        let mut unknown_kind = bytes.to_vec();
        unknown_kind[types_off + 4] = 0xFF;
        assert_structured_rejection(&format!("case {index}: unknown type kind"), &unknown_kind);
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum BoundedExit {
        Returned,
        Trapped,
        StepCap,
    }

    fn execute_bounded(case: &GeneratedCase, max_steps: usize) -> (usize, BoundedExit) {
        let mut interp = if let Some(input) = case.raw_input.as_deref() {
            vm_interp::Interpreter::new_with_entry(
                &case.bytecode,
                DEFAULT_MEMORY_SIZE,
                case.gas_limit,
                case.entry_fn,
                input,
            )
            .expect("generated valid container loads")
        } else {
            vm_interp::Interpreter::new(&case.bytecode, DEFAULT_MEMORY_SIZE, case.gas_limit)
                .expect("generated valid container loads")
        };
        let mut host = vm_syscalls::TestSyscallHandler::new_with_mode(
            vm_syscalls::TestSyscallMode::DeterministicTestHost,
        );
        let mut steps = 0usize;
        while steps < max_steps && interp.state.halted.is_none() {
            steps += 1;
            if interp.step(&mut host).is_err() {
                return (steps, BoundedExit::Trapped);
            }
        }
        if interp.state.halted.is_some() {
            (steps, BoundedExit::Returned)
        } else {
            (steps, BoundedExit::StepCap)
        }
    }

    #[test]
    fn deterministic_seeded_valid_v1_containers_validate_and_execute_bounded() {
        let cases = generated_valid_v1_cases(SEEDED_PROPERTY_SEED, SEEDED_PROPERTY_CASES);
        assert_eq!(cases.len(), SEEDED_PROPERTY_CASES);

        for (index, case) in cases.iter().enumerate() {
            let validation = catch_unwind(AssertUnwindSafe(|| {
                vm_interp::validate_bytecode(&case.bytecode)
            }));
            match validation {
                Ok(Ok(_)) => {}
                Ok(Err(code)) => panic!(
                    "generated case {index} (kind {}) rejected: {:?}",
                    case.kind, code
                ),
                Err(_) => panic!("validator panicked on generated case {index}"),
            }

            let execution =
                catch_unwind(AssertUnwindSafe(|| execute_bounded(case, SEEDED_MAX_STEPS)));
            let (steps, outcome) = match execution {
                Ok(result) => result,
                Err(_) => panic!("execution panicked on generated case {index}"),
            };
            assert!(steps > 0, "generated case {index} executed zero steps");
            assert!(
                steps <= SEEDED_MAX_STEPS,
                "generated case {index} exceeded cap"
            );
            assert_ne!(
                outcome,
                BoundedExit::StepCap,
                "generated case {index} did not terminate within {SEEDED_MAX_STEPS} steps"
            );
            match case.kind {
                5 | 6 => assert_eq!(
                    outcome,
                    BoundedExit::Trapped,
                    "generated case {index} should trap"
                ),
                _ => assert_eq!(
                    outcome,
                    BoundedExit::Returned,
                    "generated case {index} should return"
                ),
            }

            assert_out_of_profile_mutations_rejected(index, &case.bytecode);
        }
    }

    #[test]
    fn vectors_are_well_formed_containers() {
        for vector in vectors_v1() {
            assert!(
                vector.bytecode.starts_with(&vm_spec::BYTECODE_MAGIC),
                "{}: missing magic",
                vector.name
            );
            assert!(vector.bytecode.len() >= vm_spec::bytecode::HEADER_LEN + 4);
            assert!(vector.max_steps > 0, "{}: max_steps sanity", vector.name);
            assert!(
                vector.expected_gas_remaining.is_some(),
                "{}: gas is pinned",
                vector.name
            );
        }
    }

    #[test]
    fn vector_names_are_unique() {
        let vectors = vectors_v1();
        for (i, a) in vectors.iter().enumerate() {
            for b in vectors.iter().skip(i + 1) {
                assert_ne!(a.name, b.name, "duplicate vector name {}", a.name);
            }
        }
    }

    #[test]
    fn raw_entry_vectors_cover_entry_fn_and_raw_input_abi() {
        let vectors = vectors_v1();
        let len = vectors
            .iter()
            .find(|v| v.name == "raw_entry_returns_input_len")
            .expect("raw entry len vector");
        assert_eq!(len.entry_fn, 0);
        assert_eq!(len.raw_input.as_deref(), Some(&[1u8, 2, 3][..]));
        assert_eq!(len.expected_return, Some(3));

        let ptr = vectors
            .iter()
            .find(|v| v.name == "raw_entry_returns_input_ptr")
            .expect("raw entry ptr vector");
        assert_eq!(ptr.raw_input.as_deref(), Some(&[42u8][..]));
        assert_eq!(ptr.expected_return, Some(65536));

        let selector = vectors
            .iter()
            .find(|v| v.name == "raw_entry_nonzero_selector")
            .expect("non-zero selector vector");
        assert_eq!(selector.entry_fn, 1);
        assert_eq!(selector.raw_input.as_deref(), Some(&[10u8, 20][..]));
        assert_eq!(selector.expected_return, Some(2));
    }

    #[test]
    fn host_code_rejections_cover_7xx_and_vm_codes_are_disjoint() {
        for code in 700u32..=708 {
            let host = vm_interp::abi::HostCode::from_u32(code).expect("assigned host code");
            assert_eq!(host.as_u32(), code);
            assert_eq!(vm_spec::ErrorCode::from_u32(code), None);
        }
        assert_eq!(vm_interp::abi::HostCode::from_u32(699), None);
        assert_eq!(vm_interp::abi::HostCode::from_u32(709), None);
    }

    fn emit_log_program_bytecode() -> Vec<u8> {
        let mut code = Vec::new();
        for _ in 0..4 {
            push_u16(&mut code, Opcode::PushConst.to_u16());
            push_u32(&mut code, 0);
        }
        push_u16(&mut code, Opcode::Syscall.to_u16());
        push_u16(&mut code, v1::EMIT_LOG as u16);
        push_u16(&mut code, Opcode::Pop.to_u16());
        push_u16(&mut code, Opcode::PushConst.to_u16());
        push_u32(&mut code, 0);
        push_u16(&mut code, Opcode::Return.to_u16());
        let spec = FnSpec {
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 0,
            local_bytes: 0,
            temp_bytes: 0,
            max_stack: 4,
            max_storage_depth: 0,
            return_ty: 0,
            locals: vec![],
        };
        build_rvm(&[int_type(8, false)], &[(0, 0)], &[spec], code)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ObservedRun {
        steps: usize,
        returned: u64,
        consumed: Gas,
        remaining: Gas,
        trace: Vec<vm_syscalls::TestSyscallCall>,
        logs: Vec<Vec<u8>>,
    }

    fn observe_completed_run(bytecode: &[u8], budget: Gas) -> ObservedRun {
        let mut interp = Interpreter::new(bytecode, DEFAULT_MEMORY_SIZE, budget)
            .expect("valid fixture must load");
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let loaded_remaining = interp.gas.remaining();
        let loaded_consumed = interp.gas.consumed();
        assert_eq!(
            loaded_remaining + loaded_consumed,
            budget,
            "gas conservation broken after load"
        );
        assert_eq!(interp.gas.limit(), budget);

        let mut previous_consumed = loaded_consumed;
        let mut previous_remaining = loaded_remaining;
        let mut steps = 0usize;
        while interp.state.halted.is_none() && steps < DEFAULT_MAX_STEPS as usize {
            steps += 1;
            let result = interp.step(&mut host);
            let remaining = interp.gas.remaining();
            let consumed = interp.gas.consumed();
            assert_eq!(
                remaining + consumed,
                budget,
                "gas conservation broken at step {steps}"
            );
            assert!(
                consumed >= previous_consumed,
                "total charged decreased at step {steps}"
            );
            assert!(
                remaining <= previous_remaining,
                "remaining increased at step {steps}"
            );
            assert_eq!(
                consumed - previous_consumed,
                previous_remaining - remaining,
                "charge delta mismatch at step {steps}"
            );
            previous_consumed = consumed;
            previous_remaining = remaining;
            result.expect("completed fixture must not trap");
        }
        assert!(
            steps > 0 && steps < DEFAULT_MAX_STEPS as usize,
            "fixture did not complete inside the step cap"
        );
        let Some(ExitReason::Return(word)) = interp.state.halted.as_ref() else {
            panic!("completed fixture must halt with Return");
        };
        let consumed = interp.gas.consumed();
        let remaining = interp.gas.remaining();
        assert_eq!(remaining + consumed, budget);
        ObservedRun {
            steps,
            returned: *word,
            consumed,
            remaining,
            trace: host.trace().to_vec(),
            logs: host.logs().to_vec(),
        }
    }

    #[test]
    fn gas_conservation_and_charge_monotonicity_hold_during_completed_execution() {
        let bytecode = emit_log_program_bytecode();
        vm_interp::validate_bytecode(&bytecode).expect("fixture must validate");
        let run = observe_completed_run(&bytecode, DEFAULT_GAS_LIMIT);
        assert_eq!(run.returned, 0);
        assert_eq!(run.consumed + run.remaining, DEFAULT_GAS_LIMIT);
        assert_eq!(
            run.trace.len(),
            1,
            "EMIT_LOG must be observed in host trace"
        );
        assert_eq!(run.trace[0].id, v1::EMIT_LOG);
        assert_eq!(run.trace[0].args, vec![0, 0, 0, 0]);
        assert_eq!(run.logs, vec![Vec::<u8>::new()]);
    }

    #[test]
    fn failed_charge_leaves_meter_and_interpreter_gas_unchanged() {
        let mut meter = GasMeter::new(100);
        meter.charge(30).expect("initial charge fits");
        let before = (meter.limit(), meter.remaining(), meter.consumed());
        assert_eq!(before.1 + before.2, before.0);
        let err = meter
            .charge(71)
            .expect_err("charge beyond remaining must fail");
        assert_eq!(err, vm_spec::ErrorCode::OutOfGas);
        assert_eq!(
            (meter.limit(), meter.remaining(), meter.consumed()),
            before,
            "failed meter charge must be a no-op"
        );

        let bytecode = emit_log_program_bytecode();
        let load = load_cost(&bytecode);
        let mut interp = Interpreter::new(&bytecode, DEFAULT_MEMORY_SIZE, load)
            .expect("exact load budget must succeed");
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let before = (
            interp.gas.limit(),
            interp.gas.remaining(),
            interp.gas.consumed(),
        );
        let err = interp
            .step(&mut host)
            .expect_err("first instruction dispatch charge must fail at zero remaining");
        assert_eq!(err.code(), vm_spec::ErrorCode::OutOfGas);
        let after = (
            interp.gas.limit(),
            interp.gas.remaining(),
            interp.gas.consumed(),
        );
        assert_eq!(after, before, "failed interpreter charge must be a no-op");
        assert_eq!(after.0, load);
        assert_eq!(after.1 + after.2, load);
    }

    #[test]
    fn completed_traces_and_consumption_are_identical_across_budgets() {
        let bytecode = emit_log_program_bytecode();
        let budgets = [
            DEFAULT_GAS_LIMIT,
            DEFAULT_GAS_LIMIT + 12_345,
            DEFAULT_GAS_LIMIT + 777_777,
        ];
        let runs: Vec<ObservedRun> = budgets
            .iter()
            .map(|&budget| observe_completed_run(&bytecode, budget))
            .collect();
        for run in &runs {
            assert!(!run.trace.is_empty());
            assert!(!run.logs.is_empty());
        }
        let first = &runs[0];
        for (budget, run) in budgets.iter().zip(runs.iter()).skip(1) {
            assert_eq!(run.steps, first.steps);
            assert_eq!(run.returned, first.returned);
            assert_eq!(run.consumed, first.consumed);
            assert_eq!(run.trace, first.trace);
            assert_eq!(run.logs, first.logs);
            assert_eq!(run.remaining, *budget - first.consumed);
        }
    }

    fn reference_type_metadata() -> Vec<u8> {
        let mut entry = vec![vm_spec::bytecode::TypeKind::Ref.as_u8(), 0];
        // TypeKind::Ref: size 4, alignment 4 (bytecode-v1 §5.2).
        push_u32(&mut entry, 4);
        push_u32(&mut entry, 4);
        entry
    }

    fn memory_load_fault_bytecode(pointer: u64, unaligned_projection: bool) -> Vec<u8> {
        let mut code = Vec::new();
        push_u16(&mut code, Opcode::Load.to_u16());
        code.push(1); // OperandTag::Const
        push_u32(&mut code, 0); // const pool entry 0
        push_u32(&mut code, 0); // final type: U64 scalar
        if unaligned_projection {
            push_u16(&mut code, 1);
            code.push(3); // ProjectionTag::Unaligned
        } else {
            push_u16(&mut code, 0);
        }
        push_u16(&mut code, Opcode::Return.to_u16());
        let spec = FnSpec {
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 0,
            local_bytes: 0,
            temp_bytes: 0,
            max_stack: 1,
            max_storage_depth: 0,
            return_ty: 0,
            locals: vec![],
        };
        build_rvm(
            &[int_type(8, false), reference_type_metadata()],
            &[(1, pointer)],
            &[spec],
            code,
        )
    }

    fn default_memory_heap_limit() -> u64 {
        let limits = vm_spec::limits::ResourceLimits::default();
        let page = limits.logical_page_bytes;
        let round_down = |bytes: u64| bytes / page * page;
        let usable = round_down(u64::from(DEFAULT_MEMORY_SIZE));
        let null = vm_spec::limits::NULL_PAGE_BYTES_V1;
        let mut remaining = usable.saturating_sub(null);
        let stack = round_down(limits.max_stack_bytes.min(remaining));
        remaining = remaining.saturating_sub(stack);
        let storage = round_down(limits.max_storage_bytes.min(remaining));
        remaining = remaining.saturating_sub(storage);
        let heap = round_down(limits.max_heap_bytes.min(remaining));
        null.saturating_add(heap)
    }

    fn memory_fault_code(bytecode: &[u8], memory_size: u32) -> vm_spec::ErrorCode {
        let mut interp = Interpreter::new(bytecode, memory_size, DEFAULT_GAS_LIMIT)
            .expect("memory fault fixture must load");
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        interp
            .step(&mut host)
            .expect_err("guest memory escape must fault on the first LOAD")
            .code()
    }

    #[test]
    fn bounded_memory_guest_escapes_return_deterministic_3xx_codes() {
        let heap_limit = default_memory_heap_limit();
        let cases = [
            (
                "null_region_out_of_region",
                0u64,
                false,
                DEFAULT_MEMORY_SIZE,
                vm_spec::ErrorCode::OutOfRegion,
            ),
            (
                "unaligned_heap_access",
                65_537u64,
                false,
                DEFAULT_MEMORY_SIZE,
                vm_spec::ErrorCode::UnalignedAccess,
            ),
            (
                "high_address_bad_address",
                0x8000_0000u64,
                false,
                DEFAULT_MEMORY_SIZE,
                vm_spec::ErrorCode::BadAddress,
            ),
            (
                "heap_boundary_escape_out_of_bounds",
                heap_limit - 4,
                true,
                DEFAULT_MEMORY_SIZE,
                vm_spec::ErrorCode::OutOfBounds,
            ),
            (
                "stack_region_access_violation",
                65_536u64,
                false,
                131_072u32,
                vm_spec::ErrorCode::AccessViolation,
            ),
        ];
        for (name, pointer, unaligned, memory_size, expected) in cases {
            let bytecode = memory_load_fault_bytecode(pointer, unaligned);
            vm_interp::validate_bytecode(&bytecode)
                .unwrap_or_else(|e| panic!("{name} fixture must validate: {e}"));
            let first = memory_fault_code(&bytecode, memory_size);
            let second = memory_fault_code(&bytecode, memory_size);
            assert_eq!(first, expected, "{name}: first run fault code");
            assert_eq!(second, expected, "{name}: second run fault code");
            assert_eq!(first.as_u32() / 100, 3, "{name}: must be a 3xx fault");
        }
    }
}
