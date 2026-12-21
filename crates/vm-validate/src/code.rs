//! `CODE` section decoder: opcode/operand validation, index checks, branch
//! target checks and operand-stack dataflow.
//!
//! Every function slice is decoded completely (`docs/design/bytecode-v1.md`
//! §3.7, §5). The validator checks:
//! - every opcode is assigned (`Opcode::from_u16`, unassigned -> `BadOpcode`);
//! - every inline operand decodes and its indices are in range
//!   (locals/consts/statics/types/functions/syscall IDs);
//! - `PlaceEnc` projections are valid for the layout table;
//! - branch/switch/exit targets lie in the slice at instruction boundaries;
//! - the slice ends with a terminator instruction;
//! - operand-stack depth is consistent at every reachable join, never underflows,
//!   and stays within the declared `max_stack`;
//! - `temp_bytes` covers the largest aggregate temporary produced by the
//!   function.
//!
//! Typed-stack dataflow enforces abstract slot types (Unit/Bool/Int(width,
//! signed)/Ref/Agg(type)) across reachable code, including return/local/call
//! types, joins, aggregate pointer positions (blocking scalar Ref misuse), and
//! arithmetic/cast/SWITCH operand types. The interpreter still enforces
//! runtime traps; validation does not prove provenance from MIR. See
//! `docs/design/validation-and-manifest.md`.

use alloc::vec;
use alloc::vec::Vec;

use vm_spec::bytecode::TypeKind;
use vm_spec::error::ErrorCode;
use vm_spec::limits::{
    MAX_PROJECTIONS_PER_PLACE_V1, MAX_SWITCH_ENTRIES_V1, MAX_SWITCH_TOTAL_KEYS_V1,
};
use vm_spec::opcodes::{AbortKind, ArithMode, ArithType, Opcode, OperandTag, ProjectionTag};
use vm_spec::syscalls::v1::Syscall;

use crate::reader::Reader;
use crate::view::{ConstMeta, FunctionMeta, TypeLayout, TypeMeta};

/// Abstract operand-stack slot type (`validation-and-manifest.md` Check 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackTy {
    Unit,
    Bool,
    Int { width: u32, signed: bool },
    Ref,
    Agg(u32),
}

impl StackTy {
    const fn is_int_like(self) -> bool {
        matches!(self, StackTy::Bool | StackTy::Int { .. })
    }
}

/// Type effect of one instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StackEffect {
    /// Fixed pop types in pop order (top first) and optional pushed type.
    Fixed {
        pop_types: Vec<StackTy>,
        push: Option<StackTy>,
    },
    /// Pop `instr.pops` slots of any type (POP/SYSCALL) and push optionally.
    AnyPops { push: Option<StackTy> },
    /// Pop one integer-like scrubinee (SWITCH).
    PopIntLike,
    /// Duplicate the top slot.
    Dup,
    /// Swap the top two slots.
    Swap,
}

/// Persistent operand-stack node: type plus the slot below it.
#[derive(Debug, Clone, Copy)]
struct StackNode {
    prev: u32,
    ty: StackTy,
}

/// One decoded instruction's metadata used by the stack dataflow.
struct Instr {
    offset: u32,
    pops: u32,
    pushes: u32,
    min_depth: u32,
    /// `ALLOC_STORAGE` +1, `FREE_STORAGE` -1, everything else 0.
    storage_delta: i8,
    stack_effect: StackEffect,
    flow: Flow,
}

enum Flow {
    Fallthrough,
    /// `Jump` / `Exit` / `JumpIfZero` target.
    Jump(u32),
    /// `JumpIfZero`: target when zero, else fallthrough.
    CondJump(u32),
    /// `Switch`: arm targets followed by the otherwise target.
    Switch(Vec<u32>),
    Terminate,
}

fn is_aggregate(kind: TypeKind) -> bool {
    matches!(kind, TypeKind::Record | TypeKind::Enum | TypeKind::Array)
}

fn is_terminator(op: Opcode) -> bool {
    matches!(
        op,
        Opcode::Return
            | Opcode::Jump
            | Opcode::Exit
            | Opcode::Switch
            | Opcode::Abort
            | Opcode::Unreachable
    )
}

fn is_pointer_slot_type(meta: &TypeMeta) -> bool {
    meta.kind == TypeKind::Ref
}

fn stack_ty(types: &[TypeMeta], ty: u32) -> Result<StackTy, ErrorCode> {
    let meta = types.get(ty as usize).ok_or(ErrorCode::BadOpcode)?;
    Ok(match meta.kind {
        TypeKind::Unit => StackTy::Unit,
        TypeKind::Bool => StackTy::Bool,
        TypeKind::Int => StackTy::Int {
            width: meta.size * 8,
            signed: meta.flags & 1 != 0,
        },
        TypeKind::Ref => StackTy::Ref,
        TypeKind::Record | TypeKind::Enum | TypeKind::Array => StackTy::Agg(ty),
    })
}

fn arith_stack_ty(ty: ArithType) -> StackTy {
    if ty == ArithType::Bool {
        StackTy::Bool
    } else {
        StackTy::Int {
            width: ty.width_bits(),
            signed: ty.is_signed(),
        }
    }
}

/// Decode one `OperandRef` (5 bytes) and return its `TYPES` index.
fn read_operand_ref(
    rd: &mut Reader<'_>,
    func: &FunctionMeta,
    constants: &[ConstMeta],
) -> Result<u32, ErrorCode> {
    let tag = OperandTag::from_u8(rd.read_u8(ErrorCode::BadCode)?).ok_or(ErrorCode::BadCode)?;
    let index = rd.read_u32(ErrorCode::BadCode)?;
    match tag {
        OperandTag::Local => {
            let local = func
                .locals
                .get(index as usize)
                .ok_or(ErrorCode::BadOpcode)?;
            Ok(local.ty)
        }
        OperandTag::Const => {
            let constant = constants.get(index as usize).ok_or(ErrorCode::BadOpcode)?;
            Ok(constant.ty)
        }
    }
}

/// Decode a `PlaceEnc` and return the final `TYPES` index after walking its
/// projections through the layout table.
fn decode_place(
    rd: &mut Reader<'_>,
    func: &FunctionMeta,
    constants: &[ConstMeta],
    types: &[TypeMeta],
) -> Result<u32, ErrorCode> {
    let ptr_ty = read_operand_ref(rd, func, constants)?;
    let ptr_meta = types.get(ptr_ty as usize).ok_or(ErrorCode::BadOpcode)?;
    if !is_pointer_slot_type(ptr_meta) {
        return Err(ErrorCode::BadOpcode);
    }

    let mut cur_ty = rd.read_u32(ErrorCode::BadCode)?;
    if cur_ty as usize >= types.len() {
        return Err(ErrorCode::BadOpcode);
    }
    let projection_count = rd.read_u16(ErrorCode::BadCode)?;
    if projection_count > MAX_PROJECTIONS_PER_PLACE_V1 {
        return Err(ErrorCode::BadCode);
    }
    for _ in 0..projection_count {
        let tag =
            ProjectionTag::from_u8(rd.read_u8(ErrorCode::BadCode)?).ok_or(ErrorCode::BadCode)?;
        match tag {
            ProjectionTag::Field => {
                let variant = rd.read_u32(ErrorCode::BadCode)?;
                let field = rd.read_u32(ErrorCode::BadCode)?;
                let meta = types.get(cur_ty as usize).ok_or(ErrorCode::BadOpcode)?;
                match &meta.layout {
                    TypeLayout::Record { fields } => {
                        if variant != 0 {
                            return Err(ErrorCode::BadOpcode);
                        }
                        let entry = fields.get(field as usize).ok_or(ErrorCode::BadOpcode)?;
                        cur_ty = entry.ty;
                    }
                    TypeLayout::Enum { variants, .. } => {
                        let v = variants.get(variant as usize).ok_or(ErrorCode::BadOpcode)?;
                        let entry = v.fields.get(field as usize).ok_or(ErrorCode::BadOpcode)?;
                        cur_ty = entry.ty;
                    }
                    _ => return Err(ErrorCode::BadOpcode),
                }
                if cur_ty as usize >= types.len() {
                    return Err(ErrorCode::BadOpcode);
                }
            }
            ProjectionTag::Element => {
                let _index_ty = read_operand_ref(rd, func, constants)?;
                let meta = types.get(cur_ty as usize).ok_or(ErrorCode::BadOpcode)?;
                match &meta.layout {
                    TypeLayout::Array { elem_ty, .. } => cur_ty = *elem_ty,
                    _ => return Err(ErrorCode::BadOpcode),
                }
                if cur_ty as usize >= types.len() {
                    return Err(ErrorCode::BadOpcode);
                }
            }
            ProjectionTag::Further => {
                let _count_ty = read_operand_ref(rd, func, constants)?;
                types.get(cur_ty as usize).ok_or(ErrorCode::BadOpcode)?;
            }
            ProjectionTag::Unaligned => {}
        }
    }
    if cur_ty as usize >= types.len() {
        return Err(ErrorCode::BadOpcode);
    }
    Ok(cur_ty)
}

fn validate_arith_ty(ty_raw: u8, allow_bool: bool) -> Result<ArithType, ErrorCode> {
    let ty = ArithType::from_u8(ty_raw).ok_or(ErrorCode::BadCode)?;
    if ty == ArithType::Bool && !allow_bool {
        return Err(ErrorCode::BadOpcode);
    }
    Ok(ty)
}

fn parse_mode(mode_raw: u8, allow_non_strict: bool) -> Result<ArithMode, ErrorCode> {
    let mode = ArithMode::from_u8(mode_raw).ok_or(ErrorCode::BadCode)?;
    if !allow_non_strict && mode != ArithMode::Strict {
        return Err(ErrorCode::BadOpcode);
    }
    Ok(mode)
}

/// Return the `TYPES` index of field `field` of `variant`.
fn extract_field_ty(meta: &TypeMeta, variant: u32, field: u32) -> Result<u32, ErrorCode> {
    match &meta.layout {
        TypeLayout::Record { fields } => {
            if variant != 0 {
                return Err(ErrorCode::BadOpcode);
            }
            let entry = fields.get(field as usize).ok_or(ErrorCode::BadOpcode)?;
            Ok(entry.ty)
        }
        TypeLayout::Enum { variants, .. } => {
            let v = variants.get(variant as usize).ok_or(ErrorCode::BadOpcode)?;
            let entry = v.fields.get(field as usize).ok_or(ErrorCode::BadOpcode)?;
            Ok(entry.ty)
        }
        _ => Err(ErrorCode::BadOpcode),
    }
}

/// Validate one function's code slice against its metadata and the tables.
pub(crate) fn validate_function(
    code: &[u8],
    func: &FunctionMeta,
    types: &[TypeMeta],
    constants: &[ConstMeta],
    functions: &[FunctionMeta],
    static_count: u32,
) -> Result<(), ErrorCode> {
    let mut rd = Reader::new(code);
    let mut instrs: Vec<Instr> = Vec::new();
    let mut max_temp_needed: u64 = 0;
    let mut total_switch_keys: u32 = 0;
    let mut last_op: Option<Opcode> = None;

    while !rd.is_exhausted() {
        let offset = rd.position() as u32;
        let op = Opcode::from_u16(rd.read_u16(ErrorCode::BadCode)?).ok_or(ErrorCode::BadOpcode)?;
        last_op = Some(op);

        let mut pops: u32 = 0;
        let mut pushes: u32 = 0;
        let mut min_depth: u32 = 0;
        let mut storage_delta: i8 = 0;
        let mut flow = Flow::Fallthrough;
        let mut stack_effect = StackEffect::Fixed {
            pop_types: Vec::new(),
            push: None,
        };

        match op {
            Opcode::Return => {
                pops = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![stack_ty(types, func.return_ty)?],
                    push: None,
                };
                flow = Flow::Terminate;
            }
            Opcode::Jump | Opcode::Exit => {
                let target = rd.read_u32(ErrorCode::BadCode)?;
                flow = Flow::Jump(target);
            }
            Opcode::JumpIfZero => {
                let target = rd.read_u32(ErrorCode::BadCode)?;
                pops = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![StackTy::Bool],
                    push: None,
                };
                flow = Flow::CondJump(target);
            }
            Opcode::Switch => {
                // Flat table: { key: u64, target: u32 } * n_entries, sorted by
                // strictly increasing key, then otherwise_target: u32.
                let n_entries = rd.read_u16(ErrorCode::BadCode)?;
                if n_entries > MAX_SWITCH_ENTRIES_V1 {
                    return Err(ErrorCode::BadCode);
                }
                total_switch_keys = total_switch_keys
                    .checked_add(u32::from(n_entries))
                    .ok_or(ErrorCode::BadCode)?;
                if total_switch_keys > MAX_SWITCH_TOTAL_KEYS_V1 {
                    return Err(ErrorCode::BadCode);
                }
                if n_entries as usize > rd.remaining() / 12 {
                    return Err(ErrorCode::BadCode);
                }
                let mut targets: Vec<u32> = Vec::with_capacity(n_entries as usize + 1);
                let mut prev: Option<u64> = None;
                for _ in 0..n_entries {
                    let key = rd.read_u64(ErrorCode::BadCode)?;
                    if let Some(p) = prev {
                        if key <= p {
                            return Err(ErrorCode::BadCode);
                        }
                    }
                    prev = Some(key);
                    let target = rd.read_u32(ErrorCode::BadCode)?;
                    targets.push(target);
                }
                let otherwise = rd.read_u32(ErrorCode::BadCode)?;
                targets.push(otherwise);
                pops = 1;
                stack_effect = StackEffect::PopIntLike;
                flow = Flow::Switch(targets);
            }
            Opcode::Label => {
                let _id = rd.read_u32(ErrorCode::BadCode)?;
            }
            Opcode::Abort => {
                let kind_raw = rd.read_u8(ErrorCode::BadCode)?;
                let _kind = AbortKind::from_u8(kind_raw).ok_or(ErrorCode::BadOpcode)?;
                flow = Flow::Terminate;
            }
            Opcode::Unreachable => {
                flow = Flow::Terminate;
            }
            Opcode::PushConst => {
                let index = rd.read_u32(ErrorCode::BadCode)?;
                let constant = constants.get(index as usize).ok_or(ErrorCode::BadOpcode)?;
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: Vec::new(),
                    push: Some(stack_ty(types, constant.ty)?),
                };
            }
            Opcode::PushStatic => {
                let index = rd.read_u32(ErrorCode::BadCode)?;
                if index >= static_count {
                    return Err(ErrorCode::BadOpcode);
                }
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: Vec::new(),
                    push: Some(StackTy::Ref),
                };
            }
            Opcode::Pop => {
                pops = 1;
                stack_effect = StackEffect::AnyPops { push: None };
            }
            Opcode::Dup => {
                pushes = 1;
                min_depth = 1;
                stack_effect = StackEffect::Dup;
            }
            Opcode::Swap => {
                min_depth = 2;
                stack_effect = StackEffect::Swap;
            }
            Opcode::GetLocal => {
                let index = rd.read_u32(ErrorCode::BadCode)?;
                let local = func
                    .locals
                    .get(index as usize)
                    .ok_or(ErrorCode::BadOpcode)?;
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: Vec::new(),
                    push: Some(stack_ty(types, local.ty)?),
                };
            }
            Opcode::SetLocal => {
                let index = rd.read_u32(ErrorCode::BadCode)?;
                let local = func
                    .locals
                    .get(index as usize)
                    .ok_or(ErrorCode::BadOpcode)?;
                pops = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![stack_ty(types, local.ty)?],
                    push: None,
                };
            }
            Opcode::Load => {
                let final_ty = decode_place(&mut rd, func, constants, types)?;
                let meta = types.get(final_ty as usize).ok_or(ErrorCode::BadOpcode)?;
                if is_aggregate(meta.kind) {
                    max_temp_needed = max_temp_needed.max(meta.size as u64);
                }
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: Vec::new(),
                    push: Some(stack_ty(types, final_ty)?),
                };
            }
            Opcode::Store => {
                let final_ty = decode_place(&mut rd, func, constants, types)?;
                pops = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![stack_ty(types, final_ty)?],
                    push: None,
                };
            }
            Opcode::AddressOf => {
                let _ = decode_place(&mut rd, func, constants, types)?;
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: Vec::new(),
                    push: Some(StackTy::Ref),
                };
            }
            Opcode::VariantAt => {
                let final_ty = decode_place(&mut rd, func, constants, types)?;
                let meta = types.get(final_ty as usize).ok_or(ErrorCode::BadOpcode)?;
                if meta.kind != TypeKind::Enum {
                    return Err(ErrorCode::BadOpcode);
                }
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: Vec::new(),
                    push: Some(StackTy::Int {
                        width: 32,
                        signed: false,
                    }),
                };
            }
            Opcode::AllocStorage => {
                storage_delta = 1;
                let ty = rd.read_u32(ErrorCode::BadCode)?;
                let local_index = rd.read_u32(ErrorCode::BadCode)?;
                let _ty_meta = types.get(ty as usize).ok_or(ErrorCode::BadOpcode)?;
                let local = func
                    .locals
                    .get(local_index as usize)
                    .ok_or(ErrorCode::BadOpcode)?;
                let local_meta = types.get(local.ty as usize).ok_or(ErrorCode::BadOpcode)?;
                // The destination local must be a Ref slot, not an aggregate
                // local: ALLOC_STORAGE writes a pointer, and aggregate locals
                // have no scalar slot to overwrite.
                if local_meta.kind != TypeKind::Ref {
                    return Err(ErrorCode::BadOpcode);
                }
            }
            Opcode::FreeStorage => {
                storage_delta = -1;
            }
            Opcode::UnaryNeg
            | Opcode::UnaryNot
            | Opcode::UnaryAbs
            | Opcode::UnaryLeadingZeros
            | Opcode::UnaryTrailingZeros
            | Opcode::UnaryCountOnes
            | Opcode::UnarySwapBytes
            | Opcode::UnaryReverseBits => {
                let ty_raw = rd.read_u8(ErrorCode::BadCode)?;
                let mode_raw = rd.read_u8(ErrorCode::BadCode)?;
                let bool_ok = op == Opcode::UnaryNot;
                let ty = validate_arith_ty(ty_raw, bool_ok)?;
                match op {
                    Opcode::UnaryNeg => {
                        let _ = parse_mode(mode_raw, true)?;
                    }
                    Opcode::UnaryAbs => {
                        if ty == ArithType::Bool || !ty.is_signed() {
                            return Err(ErrorCode::BadOpcode);
                        }
                        let _ = parse_mode(mode_raw, true)?;
                    }
                    _ => {
                        let _ = parse_mode(mode_raw, false)?;
                    }
                }
                pops = 1;
                pushes = 1;
                let st = arith_stack_ty(ty);
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![st],
                    push: Some(st),
                };
            }
            Opcode::BinaryAdd
            | Opcode::BinarySub
            | Opcode::BinaryMul
            | Opcode::BinaryDiv
            | Opcode::BinaryRem
            | Opcode::BinaryShl
            | Opcode::BinaryShr => {
                let ty_raw = rd.read_u8(ErrorCode::BadCode)?;
                let mode_raw = rd.read_u8(ErrorCode::BadCode)?;
                let ty = validate_arith_ty(ty_raw, false)?;
                let mode = parse_mode(mode_raw, true)?;
                if matches!(op, Opcode::BinaryShl | Opcode::BinaryShr)
                    && mode == ArithMode::Saturating
                {
                    return Err(ErrorCode::BadOpcode);
                }
                pops = 2;
                pushes = 1;
                let st = arith_stack_ty(ty);
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![st, st],
                    push: Some(st),
                };
            }
            Opcode::BinaryMin
            | Opcode::BinaryMax
            | Opcode::BinaryBitAnd
            | Opcode::BinaryBitOr
            | Opcode::BinaryBitXor
            | Opcode::BinaryBitNand
            | Opcode::BinaryRotateLeft
            | Opcode::BinaryRotateRight
            | Opcode::BinaryBitDeposit
            | Opcode::BinaryBitExtract
            | Opcode::BinaryCarrylessMul
            | Opcode::BinaryEq
            | Opcode::BinaryNe
            | Opcode::BinaryLt
            | Opcode::BinaryLe
            | Opcode::BinaryGt
            | Opcode::BinaryGe
            | Opcode::BinaryThreeWay => {
                let ty_raw = rd.read_u8(ErrorCode::BadCode)?;
                let mode_raw = rd.read_u8(ErrorCode::BadCode)?;
                let bool_ok = matches!(
                    op,
                    Opcode::BinaryBitAnd
                        | Opcode::BinaryBitOr
                        | Opcode::BinaryBitXor
                        | Opcode::BinaryBitNand
                        | Opcode::BinaryEq
                        | Opcode::BinaryNe
                );
                let ty = validate_arith_ty(ty_raw, bool_ok)?;
                let _ = parse_mode(mode_raw, false)?;
                pops = 2;
                pushes = 1;
                let st = arith_stack_ty(ty);
                let result = match op {
                    Opcode::BinaryEq
                    | Opcode::BinaryNe
                    | Opcode::BinaryLt
                    | Opcode::BinaryLe
                    | Opcode::BinaryGt
                    | Opcode::BinaryGe => StackTy::Bool,
                    Opcode::BinaryThreeWay => StackTy::Int {
                        width: 8,
                        signed: true,
                    },
                    _ => st,
                };
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![st, st],
                    push: Some(result),
                };
            }
            Opcode::PtrEq | Opcode::PtrNe => {
                pops = 2;
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![StackTy::Ref, StackTy::Ref],
                    push: Some(StackTy::Bool),
                };
            }
            Opcode::Cast | Opcode::TruncatingCast | Opcode::SaturatingCast | Opcode::BitCast => {
                let from_ty = rd.read_u32(ErrorCode::BadCode)?;
                let to_ty = rd.read_u32(ErrorCode::BadCode)?;
                let from_meta = types.get(from_ty as usize).ok_or(ErrorCode::BadOpcode)?;
                let to_meta = types.get(to_ty as usize).ok_or(ErrorCode::BadOpcode)?;
                if op == Opcode::BitCast {
                    let ok = from_meta.size == to_meta.size
                        && ((from_meta.kind == TypeKind::Int && to_meta.kind == TypeKind::Int)
                            || (from_meta.kind == TypeKind::Ref && to_meta.kind == TypeKind::Ref));
                    if !ok {
                        return Err(ErrorCode::BadOpcode);
                    }
                } else {
                    let ok = (from_meta.kind == TypeKind::Int && to_meta.kind == TypeKind::Int)
                        || (from_meta.kind == TypeKind::Bool && to_meta.kind == TypeKind::Int);
                    if !ok {
                        return Err(ErrorCode::BadOpcode);
                    }
                }
                pops = 1;
                pushes = 1;
                let from_st = stack_ty(types, from_ty)?;
                let to_st = stack_ty(types, to_ty)?;
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![from_st],
                    push: Some(to_st),
                };
            }
            Opcode::Construct => {
                let ty = rd.read_u32(ErrorCode::BadCode)?;
                let variant = rd.read_u32(ErrorCode::BadCode)?;
                let meta = types.get(ty as usize).ok_or(ErrorCode::BadOpcode)?;
                let fields = match &meta.layout {
                    TypeLayout::Record { fields } => {
                        if variant != 0 {
                            return Err(ErrorCode::BadOpcode);
                        }
                        fields
                    }
                    TypeLayout::Enum { variants, .. } => {
                        let v = variants.get(variant as usize).ok_or(ErrorCode::BadOpcode)?;
                        &v.fields
                    }
                    _ => return Err(ErrorCode::BadOpcode),
                };
                max_temp_needed = max_temp_needed.max(meta.size as u64);
                pops = fields.len() as u32;
                pushes = 1;
                let mut pop_types = Vec::with_capacity(fields.len());
                let mut i = fields.len();
                while i > 0 {
                    i -= 1;
                    pop_types.push(stack_ty(types, fields[i].ty)?);
                }
                stack_effect = StackEffect::Fixed {
                    pop_types,
                    push: Some(stack_ty(types, ty)?),
                };
            }
            Opcode::Extract => {
                let ty = rd.read_u32(ErrorCode::BadCode)?;
                let variant = rd.read_u32(ErrorCode::BadCode)?;
                let field = rd.read_u32(ErrorCode::BadCode)?;
                let meta = types.get(ty as usize).ok_or(ErrorCode::BadOpcode)?;
                let field_ty = extract_field_ty(meta, variant, field)?;
                let field_meta = types.get(field_ty as usize).ok_or(ErrorCode::BadOpcode)?;
                if is_aggregate(field_meta.kind) {
                    max_temp_needed = max_temp_needed.max(field_meta.size as u64);
                }
                pops = 1;
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![StackTy::Agg(ty)],
                    push: Some(stack_ty(types, field_ty)?),
                };
            }
            Opcode::VariantOf => {
                let ty = rd.read_u32(ErrorCode::BadCode)?;
                let meta = types.get(ty as usize).ok_or(ErrorCode::BadOpcode)?;
                if meta.kind != TypeKind::Enum {
                    return Err(ErrorCode::BadOpcode);
                }
                pops = 1;
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: vec![StackTy::Agg(ty)],
                    push: Some(StackTy::Int {
                        width: 32,
                        signed: false,
                    }),
                };
            }
            Opcode::SizeOf | Opcode::AlignOf => {
                let ty = rd.read_u32(ErrorCode::BadCode)?;
                let _meta = types.get(ty as usize).ok_or(ErrorCode::BadOpcode)?;
                pushes = 1;
                stack_effect = StackEffect::Fixed {
                    pop_types: Vec::new(),
                    push: Some(StackTy::Int {
                        width: 32,
                        signed: false,
                    }),
                };
            }
            Opcode::Call => {
                let fn_index = rd.read_u32(ErrorCode::BadCode)?;
                let callee = functions
                    .get(fn_index as usize)
                    .ok_or(ErrorCode::BadOpcode)?;
                pops = callee.param_count;
                pushes = 1;
                let ret_meta = types
                    .get(callee.return_ty as usize)
                    .ok_or(ErrorCode::BadOpcode)?;
                if is_aggregate(ret_meta.kind) {
                    max_temp_needed = max_temp_needed.max(ret_meta.size as u64);
                }
                let mut pop_types = Vec::with_capacity(callee.param_count as usize);
                let mut i = callee.param_count;
                while i > 0 {
                    i -= 1;
                    let local = callee.locals.get(i as usize).ok_or(ErrorCode::BadOpcode)?;
                    pop_types.push(stack_ty(types, local.ty)?);
                }
                stack_effect = StackEffect::Fixed {
                    pop_types,
                    push: Some(stack_ty(types, callee.return_ty)?),
                };
            }
            Opcode::Syscall => {
                let id = rd.read_u16(ErrorCode::BadCode)?;
                let syscall = Syscall::from_id(id as u32).ok_or(ErrorCode::BadOpcode)?;
                pops = syscall.arity();
                pushes = 1;
                stack_effect = StackEffect::AnyPops {
                    push: Some(StackTy::Int {
                        width: 64,
                        signed: false,
                    }),
                };
            }
        }

        instrs.push(Instr {
            offset,
            pops,
            pushes,
            min_depth,
            storage_delta,
            stack_effect,
            flow,
        });
    }

    match last_op {
        Some(op) if is_terminator(op) => {}
        _ => return Err(ErrorCode::BadCode),
    }

    // Branch-target check over every decoded instruction, reachable or not:
    // a linear pass builds the instruction-boundary set and checks every
    // JUMP/JUMP_IF_ZERO/SWITCH/EXIT target in the function slice.
    for instr in instrs.iter() {
        match &instr.flow {
            Flow::Jump(target) | Flow::CondJump(target) => {
                let _ = find_boundary(&instrs, *target)?;
            }
            Flow::Switch(targets) => {
                for target in targets.iter() {
                    let _ = find_boundary(&instrs, *target)?;
                }
            }
            Flow::Fallthrough | Flow::Terminate => {}
        }
    }

    // Typed-stack and storage-mark dataflow: validate branch targets are
    // instruction boundaries, propagate stack depths and abstract slot types
    // (Unit/Bool/Int(width,signed)/Ref/Agg(type)), verify every opcode's
    // operand types and joins, and prove ALLOC_STORAGE/FREE_STORAGE LIFO
    // balance (no underflow, agreeing joins, observed depth <=
    // max_storage_depth) through the reachable graph. The operand stack is a
    // persistent cons list in `nodes`, so state is O(instructions), not
    // O(instructions * max_stack).
    let count = instrs.len();
    let mut states: Vec<Option<(u32, u32, u32)>> = alloc::vec![None; count];
    let mut nodes: Vec<StackNode> = vec![StackNode {
        prev: 0,
        ty: StackTy::Unit,
    }];
    let mut work: Vec<(usize, u32, u32, u32)> = Vec::new();
    states[0] = Some((0, 0, 0));
    work.push((0, 0, 0, 0));
    let mut max_depth: u32 = 0;

    while let Some((index, depth, storage_depth, head)) = work.pop() {
        let instr = &instrs[index];
        if depth < instr.min_depth || depth < instr.pops {
            return Err(ErrorCode::BadCode);
        }
        let after = depth
            .checked_sub(instr.pops)
            .and_then(|v| v.checked_add(instr.pushes))
            .ok_or(ErrorCode::BadCode)?;
        if after > max_depth {
            max_depth = after;
        }
        let after_storage = if instr.storage_delta > 0 {
            let next = storage_depth.checked_add(1).ok_or(ErrorCode::BadCode)?;
            if next > func.max_storage_depth {
                return Err(ErrorCode::BadFunctionTable);
            }
            next
        } else if instr.storage_delta < 0 {
            if storage_depth == 0 {
                return Err(ErrorCode::BadCode);
            }
            storage_depth - 1
        } else {
            storage_depth
        };

        let mut after_head = head;
        match &instr.stack_effect {
            StackEffect::Fixed { pop_types, push } => {
                if pop_types.len() as u32 != instr.pops {
                    return Err(ErrorCode::BadCode);
                }
                for expected in pop_types.iter() {
                    if after_head == 0 {
                        return Err(ErrorCode::BadCode);
                    }
                    let node = nodes.get(after_head as usize).ok_or(ErrorCode::BadCode)?;
                    if node.ty != *expected {
                        return Err(ErrorCode::BadCode);
                    }
                    after_head = node.prev;
                }
                if let Some(ty) = push {
                    after_head = push_node(&mut nodes, after_head, *ty)?;
                }
            }
            StackEffect::AnyPops { push } => {
                let mut remaining = instr.pops;
                while remaining > 0 {
                    if after_head == 0 {
                        return Err(ErrorCode::BadCode);
                    }
                    let node = nodes.get(after_head as usize).ok_or(ErrorCode::BadCode)?;
                    after_head = node.prev;
                    remaining -= 1;
                }
                if let Some(ty) = push {
                    after_head = push_node(&mut nodes, after_head, *ty)?;
                }
            }
            StackEffect::PopIntLike => {
                if after_head == 0 {
                    return Err(ErrorCode::BadCode);
                }
                let node = nodes.get(after_head as usize).ok_or(ErrorCode::BadCode)?;
                if !node.ty.is_int_like() {
                    return Err(ErrorCode::BadCode);
                }
                after_head = node.prev;
            }
            StackEffect::Dup => {
                if after_head == 0 {
                    return Err(ErrorCode::BadCode);
                }
                let top = nodes.get(after_head as usize).ok_or(ErrorCode::BadCode)?.ty;
                after_head = push_node(&mut nodes, after_head, top)?;
            }
            StackEffect::Swap => {
                if after_head == 0 {
                    return Err(ErrorCode::BadCode);
                }
                let top = nodes
                    .get(after_head as usize)
                    .copied()
                    .ok_or(ErrorCode::BadCode)?;
                if top.prev == 0 {
                    return Err(ErrorCode::BadCode);
                }
                let second = nodes
                    .get(top.prev as usize)
                    .copied()
                    .ok_or(ErrorCode::BadCode)?;
                let new_a = push_node(&mut nodes, second.prev, top.ty)?;
                after_head = push_node(&mut nodes, new_a, second.ty)?;
            }
        }

        match &instr.flow {
            Flow::Terminate => {}
            Flow::Fallthrough => {
                if index + 1 >= count {
                    return Err(ErrorCode::BadCode);
                }
                visit(
                    index + 1,
                    after,
                    after_storage,
                    after_head,
                    &mut states,
                    &mut work,
                    &nodes,
                )?;
            }
            Flow::Jump(target) => {
                let target_index = find_boundary(&instrs, *target)?;
                visit(
                    target_index,
                    after,
                    after_storage,
                    after_head,
                    &mut states,
                    &mut work,
                    &nodes,
                )?;
            }
            Flow::CondJump(target) => {
                let target_index = find_boundary(&instrs, *target)?;
                visit(
                    target_index,
                    after,
                    after_storage,
                    after_head,
                    &mut states,
                    &mut work,
                    &nodes,
                )?;
                if index + 1 >= count {
                    return Err(ErrorCode::BadCode);
                }
                visit(
                    index + 1,
                    after,
                    after_storage,
                    after_head,
                    &mut states,
                    &mut work,
                    &nodes,
                )?;
            }
            Flow::Switch(targets) => {
                for target in targets.iter() {
                    let target_index = find_boundary(&instrs, *target)?;
                    visit(
                        target_index,
                        after,
                        after_storage,
                        after_head,
                        &mut states,
                        &mut work,
                        &nodes,
                    )?;
                }
            }
        }
    }

    if max_depth > func.max_stack {
        return Err(ErrorCode::BadFunctionTable);
    }
    let needed_temp = if max_temp_needed == 0 {
        0
    } else {
        (max_temp_needed.saturating_add(7)) & !7u64
    };
    if needed_temp > func.temp_bytes as u64 {
        return Err(ErrorCode::BadFunctionTable);
    }
    Ok(())
}

fn find_boundary(instrs: &[Instr], target: u32) -> Result<usize, ErrorCode> {
    instrs
        .binary_search_by(|instr| instr.offset.cmp(&target))
        .map_err(|_| ErrorCode::BadBranchTarget)
}

fn push_node(nodes: &mut Vec<StackNode>, prev: u32, ty: StackTy) -> Result<u32, ErrorCode> {
    if nodes.len() >= u32::MAX as usize {
        return Err(ErrorCode::BadCode);
    }
    let id = nodes.len() as u32;
    nodes.push(StackNode { prev, ty });
    Ok(id)
}

fn stacks_equal(mut a: u32, mut b: u32, nodes: &[StackNode]) -> bool {
    while a != b {
        if a == 0 || b == 0 {
            return false;
        }
        let node_a = match nodes.get(a as usize) {
            Some(node) => node,
            None => return false,
        };
        let node_b = match nodes.get(b as usize) {
            Some(node) => node,
            None => return false,
        };
        if node_a.ty != node_b.ty {
            return false;
        }
        a = node_a.prev;
        b = node_b.prev;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn visit(
    target_index: usize,
    depth_value: u32,
    storage_depth: u32,
    head: u32,
    states: &mut [Option<(u32, u32, u32)>],
    work: &mut Vec<(usize, u32, u32, u32)>,
    nodes: &[StackNode],
) -> Result<(), ErrorCode> {
    match states[target_index] {
        None => {
            states[target_index] = Some((depth_value, storage_depth, head));
            work.push((target_index, depth_value, storage_depth, head));
            Ok(())
        }
        Some((existing_depth, existing_storage, existing_head))
            if existing_depth == depth_value
                && existing_storage == storage_depth
                && stacks_equal(head, existing_head, nodes) =>
        {
            Ok(())
        }
        // A join reached with different stack depths, slot types or storage
        // mark depths is a lowering bug / unbalanced WithStorage.
        Some(_) => Err(ErrorCode::BadCode),
    }
}
