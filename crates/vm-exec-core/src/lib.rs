#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Execution core for **rattle-vm v1**: bytecode decoding, VM state and the
//! one-instruction `step` relation (`docs/design/interpreter.md`,
//! `docs/design/bytecode-v1.md` §4–§6).
//!
//! What is trusted here: the step relation is trusted to implement the VM
//! semantics; the AnTT refinement theorem (`IsRunByVm`, `docs/design/
//! trust-model.md` §4) is Phase 2's guarantee, not this crate's. The
//! interpreter assumes validated bytecode for static properties (types,
//! indices, operand tags, branch targets — `vm-validate` re-checks them at
//! deploy time) but still enforces every dynamic trap: gas, stack limits,
//! memory faults, arithmetic faults and syscall statuses. Kani harnesses
//! (`src/kani.rs`) are supplemental evidence only.
//!
//! Step model: fetch/decode at `state.pc` from the current function's `CODE`
//! slice → charge opcode base + predecode bytes (before semantics) → execute →
//! `StepOutcome::Continue` or `StepOutcome::Halted(ExitReason::Return(v))`;
//! traps and faults are `VmError`. A trapped run leaves the state untouched
//! beyond what the trapping instruction already changed, and the host reverts
//! the whole call (`docs/design/CONVENTIONS.md` §3).
//!
//! Semantics implemented in this crate (real, tested): control `RETURN`,
//! `JUMP`, `JUMP_IF_ZERO`, `EXIT` (= `JUMP`), `LABEL`, `ABORT`, `UNREACHABLE`;
//! stack/const `PUSH_CONST`, `PUSH_STATIC`, `POP`, `DUP`, `SWAP`; locals
//! `GET_LOCAL`, `SET_LOCAL` (scalar and aggregate); memory `LOAD`, `STORE`,
//! `ADDRESS_OF` (place projections, alignment/region/permission checks,
//! zero-size and address-0 rules); all 0x04xx integer unary/binary ops;
//! `SIZE_OF`, `ALIGN_OF`; `SWITCH`; `SYSCALL` wiring; `CALL` with argument
//! marshalling, caller-frame snapshot, zeroed/charged callee frames, and
//! aggregate return copying; `ALLOC_STORAGE`/`FREE_STORAGE`;
//! `CONSTRUCT`/`EXTRACT`/`VARIANT_OF` with layout bounds checks and the
//! combined temp/source overlay charge; all four casts.
//!
//! Evidence: `rattle: compiler/mir/src/body.rt` (`AbortKind`), `rattle:
//! compiler/interpreter/src/language/operators.rt` (integer operator
//! semantics), `ashen: crates/vm-exec-core/src/lib.rs` (step shape).

extern crate alloc;

#[cfg(test)]
extern crate std;

use vm_gas::{GasCategory, GasMeter, GasSchedule};
use vm_memory::{AccessSpec, LinearMemory, PageRegion};
use vm_spec::bytecode::TypeKind;
use vm_spec::limits::MAX_FIELDS_PER_TYPE_V1;
use vm_spec::opcodes::{AbortKind, ArithMode, ArithType, Opcode};
use vm_spec::ErrorCode;
use vm_syscalls::SyscallHandler;
use vm_types::{GuestAddr, Word};

pub mod decode;
pub mod op;
pub mod program;
pub mod state;

#[cfg(kani)]
mod kani;

pub use crate::decode::decode_at;
pub use crate::op::{DecodedOp, Operand, OperandRef, PlaceEnc, Projection, SwitchTable};
pub use crate::program::{
    FieldInfo, FunctionInfo, LocalInfo, Program, StaticInfo, TypeInfo, VariantInfo,
};
pub use crate::state::{
    frame_bytes_for, ExitReason, FrameRecord, MemoryLayout, StepOutcome, VmError, VmState,
};

/// Bound instruction fetches and switch-table reads to the current function.
#[inline(always)]
fn function_code(state: &VmState) -> Result<&[u8], ErrorCode> {
    let function = state
        .program
        .function(state.fn_index)
        .ok_or(ErrorCode::BadFunctionTable)?;
    let start = function.code_offset as usize;
    let end = start
        .checked_add(function.code_len as usize)
        .ok_or(ErrorCode::BadFunctionTable)?;
    state
        .program
        .code
        .get(start..end)
        .ok_or(ErrorCode::BadFunctionTable)
}

// ---- value-stack helpers ---------------------------------------------------

#[inline(always)]
fn push_slot(state: &mut VmState, value: Word) -> Result<(), ErrorCode> {
    let max_stack = match state.program.function(state.fn_index) {
        Some(f) => f.max_stack,
        None => return Err(ErrorCode::InternalError),
    };
    if state.stack.len() as u64 >= max_stack as u64 {
        return Err(ErrorCode::StackOverflow);
    }
    state.stack.push(value);
    Ok(())
}

#[inline(always)]
fn pop_slot(state: &mut VmState) -> Result<Word, ErrorCode> {
    state.stack.pop().ok_or(ErrorCode::InternalError)
}

fn check_target(state: &VmState, target: u32) -> Result<u32, ErrorCode> {
    if state.program.is_boundary(state.fn_index, target) {
        Ok(target)
    } else {
        Err(ErrorCode::BadBranchTarget)
    }
}

// ---- operand extraction helpers --------------------------------------------

fn operand_target(op: &DecodedOp) -> Result<u32, ErrorCode> {
    match &op.operand {
        Operand::Target(target) => Ok(*target),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

fn operand_abort(op: &DecodedOp) -> Result<AbortKind, ErrorCode> {
    match &op.operand {
        Operand::Abort(kind) => Ok(*kind),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

fn operand_local(op: &DecodedOp) -> Result<u32, ErrorCode> {
    match &op.operand {
        Operand::Local(index) => Ok(*index),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

fn operand_const(op: &DecodedOp) -> Result<u32, ErrorCode> {
    match &op.operand {
        Operand::ConstIndex(index) => Ok(*index),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

fn operand_static(op: &DecodedOp) -> Result<u32, ErrorCode> {
    match &op.operand {
        Operand::StaticIndex(index) => Ok(*index),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

fn operand_type_index(op: &DecodedOp) -> Result<u32, ErrorCode> {
    match &op.operand {
        Operand::TypeIndex(index) => Ok(*index),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

/// `ty` operand of a unary 0x04xx opcode (`UnaryArith` or `UnaryAbs`).
fn operand_unary_type(op: &DecodedOp) -> Result<ArithType, ErrorCode> {
    match &op.operand {
        Operand::UnaryArith { ty, .. } => Ok(*ty),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

/// `mode` operand of every `0x04xx` unary op.
fn operand_unary_mode(op: &DecodedOp) -> ArithMode {
    match &op.operand {
        Operand::UnaryArith { mode, .. } => *mode,
        _ => ArithMode::Strict,
    }
}

fn operand_binary(op: &DecodedOp) -> Result<(ArithType, ArithMode), ErrorCode> {
    match &op.operand {
        Operand::BinaryArith { ty, mode } => Ok((*ty, *mode)),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

fn operand_syscall(op: &DecodedOp) -> Result<u16, ErrorCode> {
    match &op.operand {
        Operand::Syscall(id) => Ok(*id),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

fn operand_place(op: &DecodedOp) -> Result<&PlaceEnc, ErrorCode> {
    match &op.operand {
        Operand::Place(place) => Ok(place),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

/// Resolve an inline `OperandRef` to its 64-bit slot value.
///
/// Aggregate locals have no scalar slot (their slot is a placeholder), so
/// referencing one here is `InvalidOperand` (validated bytecode never does).
fn resolve_operand_slot(state: &VmState, operand: &OperandRef) -> Result<Word, ErrorCode> {
    match operand {
        OperandRef::Local(index) => {
            let function = state
                .program
                .function(state.fn_index)
                .ok_or(ErrorCode::InternalError)?;
            let local = function
                .locals
                .get(*index as usize)
                .ok_or(ErrorCode::InvalidOperand)?;
            let meta = state
                .program
                .type_info(local.ty)
                .ok_or(ErrorCode::BadLayout)?;
            if meta.is_aggregate() {
                return Err(ErrorCode::InvalidOperand);
            }
            state
                .locals
                .get(*index as usize)
                .copied()
                .ok_or(ErrorCode::InvalidOperand)
        }
        OperandRef::Const(index) => state
            .program
            .consts
            .get(*index as usize)
            .copied()
            .ok_or(ErrorCode::InvalidOperand),
    }
}

/// Evaluate a `PlaceEnc` (bytecode-v1 §6.1): resolve the base pointer and apply
/// field/element/further projections with checked 64-bit address arithmetic.
///
/// Returns `(addr, final_ty, unaligned)`. No alignment, region, bounds, or
/// permission check is performed (the caller checks those only for a nonzero
/// access); a pointer slot above `u32::MAX` or a projection address overflow is
/// `BadAddress` (302), invalid fields/variants/elements are `OutOfBounds` (303).
fn eval_place(state: &VmState, place: &PlaceEnc) -> Result<(GuestAddr, u32, bool), ErrorCode> {
    let raw = resolve_operand_slot(state, &place.ptr)?;
    if raw > u32::MAX as Word {
        return Err(ErrorCode::BadAddress);
    }
    let mut addr = raw;
    let mut cur_ty = place.ty;
    let mut unaligned = false;
    for projection in &place.projections {
        match projection {
            Projection::Field { variant, field } => {
                let meta = state
                    .program
                    .type_info(cur_ty)
                    .ok_or(ErrorCode::BadLayout)?;
                let field_info = match meta.kind {
                    TypeKind::Record => {
                        if *variant != 0 {
                            return Err(ErrorCode::OutOfBounds);
                        }
                        meta.fields.get(*field as usize)
                    }
                    TypeKind::Enum => {
                        let v = meta
                            .variants
                            .get(*variant as usize)
                            .ok_or(ErrorCode::OutOfBounds)?;
                        v.fields.get(*field as usize)
                    }
                    _ => None,
                }
                .ok_or(ErrorCode::OutOfBounds)?;
                let sum = addr
                    .checked_add(field_info.offset as u64)
                    .ok_or(ErrorCode::BadAddress)?;
                if sum > u32::MAX as u64 {
                    return Err(ErrorCode::BadAddress);
                }
                addr = sum;
                cur_ty = field_info.ty;
            }
            Projection::Element(index) => {
                let meta = state
                    .program
                    .type_info(cur_ty)
                    .ok_or(ErrorCode::BadLayout)?;
                if meta.kind != TypeKind::Array {
                    return Err(ErrorCode::OutOfBounds);
                }
                let raw_index = resolve_operand_slot(state, index)?;
                if raw_index > u32::MAX as u64 || raw_index >= meta.count as u64 {
                    return Err(ErrorCode::OutOfBounds);
                }
                let delta = raw_index
                    .checked_mul(meta.elem_stride as u64)
                    .ok_or(ErrorCode::BadAddress)?;
                let sum = addr.checked_add(delta).ok_or(ErrorCode::BadAddress)?;
                if sum > u32::MAX as u64 {
                    return Err(ErrorCode::BadAddress);
                }
                addr = sum;
                cur_ty = meta.elem_ty;
            }
            Projection::Further(count) => {
                let meta = state
                    .program
                    .type_info(cur_ty)
                    .ok_or(ErrorCode::BadLayout)?;
                let raw_n = resolve_operand_slot(state, count)?;
                let negative = raw_n > u32::MAX as u64;
                let magnitude = if negative {
                    if raw_n < u64::MAX - (1u64 << 31) + 1 {
                        return Err(ErrorCode::BadAddress);
                    }
                    raw_n.wrapping_neg()
                } else {
                    raw_n
                };
                let delta = magnitude
                    .checked_mul(meta.size as u64)
                    .ok_or(ErrorCode::BadAddress)?;
                let sum = if negative {
                    addr.checked_sub(delta).ok_or(ErrorCode::BadAddress)?
                } else {
                    addr.checked_add(delta).ok_or(ErrorCode::BadAddress)?
                };
                if sum > u32::MAX as u64 {
                    return Err(ErrorCode::BadAddress);
                }
                addr = sum;
            }
            Projection::Unaligned => {
                unaligned = true;
            }
        }
    }
    if state.program.type_info(cur_ty).is_none() {
        return Err(ErrorCode::BadLayout);
    }
    Ok((addr as GuestAddr, cur_ty, unaligned))
}

fn check_place_alignment(
    addr: GuestAddr,
    meta: &TypeInfo,
    unaligned: bool,
) -> Result<(), ErrorCode> {
    if unaligned {
        return Ok(());
    }
    if meta.align == 0 {
        return Err(ErrorCode::BadLayout);
    }
    if !addr.is_multiple_of(meta.align) {
        return Err(ErrorCode::UnalignedAccess);
    }
    Ok(())
}

/// Validate scalar layout invariants and return the byte width.
fn scalar_size(meta: &TypeInfo) -> Result<u32, ErrorCode> {
    match meta.kind {
        TypeKind::Unit if meta.size == 0 => Ok(0),
        TypeKind::Bool if meta.size == 1 => Ok(1),
        TypeKind::Int if matches!(meta.size, 1 | 2 | 4 | 8) => Ok(meta.size),
        TypeKind::Ref if meta.size == 4 => Ok(4),
        _ => Err(ErrorCode::BadLayout),
    }
}

/// Canonical scalar slot per vm_types::Value: Unit 0, Bool 0/1, Int in the
/// low 8*size bits, Ref zero-extended u32.
pub fn is_canonical_scalar(meta: &TypeInfo, value: Word) -> bool {
    match meta.kind {
        TypeKind::Unit => value == 0,
        TypeKind::Bool => value <= 1,
        TypeKind::Int => {
            let bits = meta.size * 8;
            bits >= 64 || value < (1u64 << bits)
        }
        TypeKind::Ref => value <= u32::MAX as Word,
        _ => false,
    }
}

// ---- 64-bit canonical-slot arithmetic helpers ------------------------------
//
// Slot invariant (`vm_types::Value`): an integer of width N bits is the raw
// two's-complement bit pattern in the low N bits, zero-extended to 64 bits.
// Semantics per `docs/design/bytecode-v1.md` §6.4 (`rattle:
// compiler/interpreter/src/language/operators.rt`).

const fn width_mask(width: u32) -> Word {
    if width >= 64 {
        Word::MAX
    } else {
        (1u64 << width) - 1
    }
}

/// Sign-extend the low `width` bits of `bits` to `i64`.
fn sign_extend(bits: Word, width: u32) -> i64 {
    let shift = 64u32.wrapping_sub(width);
    ((bits << shift) as i64) >> shift
}

fn signed_min(width: u32) -> i128 {
    -(1i128 << (width - 1))
}

fn signed_max(width: u32) -> i128 {
    (1i128 << (width - 1)) - 1
}

/// Encode an exact signed result as a canonical slot (two's complement in
/// the low `width` bits, zero-extended).
fn encode_i128(value: i128, width: u32) -> Word {
    (value as u64) & width_mask(width)
}

fn unary_result(
    opcode: Opcode,
    ty: ArithType,
    mode: ArithMode,
    a: Word,
) -> Result<Word, ErrorCode> {
    let width = ty.width_bits();
    let mask = width_mask(width);
    let bits = a & mask;
    let signed = ty.is_signed();
    match opcode {
        Opcode::UnaryNeg => {
            let (lo, hi) = if signed {
                (signed_min(width), signed_max(width))
            } else {
                (0, mask as i128)
            };
            let v = if signed {
                sign_extend(bits, width) as i128
            } else {
                bits as i128
            };
            let neg = -v;
            match mode {
                ArithMode::Strict => {
                    if neg < lo || neg > hi {
                        Err(ErrorCode::Overflow)
                    } else {
                        Ok(encode_i128(neg, width))
                    }
                }
                ArithMode::Wrapping => Ok(encode_i128(neg, width)),
                ArithMode::Saturating => {
                    let clamped = if neg < lo {
                        lo
                    } else if neg > hi {
                        hi
                    } else {
                        neg
                    };
                    Ok(encode_i128(clamped, width))
                }
            }
        }
        Opcode::UnaryNot => {
            if ty == ArithType::Bool {
                if mode != ArithMode::Strict {
                    return Err(ErrorCode::InvalidOperand);
                }
                if a > 1 {
                    return Err(ErrorCode::InvalidOperand);
                }
                return Ok(if a == 0 { 1 } else { 0 });
            }
            if mode != ArithMode::Strict {
                return Err(ErrorCode::InvalidOperand);
            }
            Ok((!bits) & mask)
        }
        Opcode::UnaryAbs => {
            if !signed {
                return Err(ErrorCode::InvalidOperand);
            }
            let v = sign_extend(bits, width) as i128;
            if v >= 0 {
                return Ok(encode_i128(v, width));
            }
            let mag = -v;
            let hi = signed_max(width);
            if mag <= hi {
                return Ok(encode_i128(mag, width));
            }
            match mode {
                ArithMode::Strict => Err(ErrorCode::Overflow),
                ArithMode::Wrapping => Ok(encode_i128(mag, width)),
                ArithMode::Saturating => Ok(encode_i128(hi, width)),
            }
        }
        Opcode::UnaryLeadingZeros => {
            if mode != ArithMode::Strict || ty == ArithType::Bool {
                return Err(ErrorCode::InvalidOperand);
            }
            // bits is masked to `width` bits, so at least (64 - width) upper
            // bits are zero; subtract them to count over the type's width.
            // Zero inputs yield exactly `width`.
            let lz = bits.leading_zeros() - (64 - width);
            Ok((lz as Word) & mask)
        }
        Opcode::UnaryTrailingZeros => {
            if mode != ArithMode::Strict || ty == ArithType::Bool {
                return Err(ErrorCode::InvalidOperand);
            }
            // Zero inputs yield exactly `width`.
            let tz = if bits == 0 {
                width
            } else {
                bits.trailing_zeros()
            };
            Ok((tz as Word) & mask)
        }
        Opcode::UnaryCountOnes => {
            if mode != ArithMode::Strict || ty == ArithType::Bool {
                return Err(ErrorCode::InvalidOperand);
            }
            Ok((bits.count_ones() as Word) & mask)
        }
        Opcode::UnarySwapBytes => {
            if mode != ArithMode::Strict || ty == ArithType::Bool {
                return Err(ErrorCode::InvalidOperand);
            }
            let nbytes = width / 8;
            let mut out: Word = 0;
            let mut i: u32 = 0;
            while i < nbytes {
                let byte = (bits >> (i * 8)) & 0xFF;
                out |= byte << ((nbytes - 1 - i) * 8);
                i += 1;
            }
            Ok(out & mask)
        }
        Opcode::UnaryReverseBits => {
            if mode != ArithMode::Strict || ty == ArithType::Bool {
                return Err(ErrorCode::InvalidOperand);
            }
            let mut out: Word = 0;
            let mut i: u32 = 0;
            while i < width {
                out |= ((bits >> i) & 1) << (width - 1 - i);
                i += 1;
            }
            Ok(out & mask)
        }
        _ => Err(ErrorCode::InvalidOperand),
    }
}

fn binary_result(
    opcode: Opcode,
    ty: ArithType,
    mode: ArithMode,
    left: Word,
    right: Word,
) -> Result<Word, ErrorCode> {
    if ty == ArithType::Bool {
        // Bool slots are canonical {0, 1}. Only boolean forms are encodable
        // (validation rejects the others); non-canonical slots trap.
        if left > 1 || right > 1 || mode != ArithMode::Strict {
            return Err(ErrorCode::InvalidOperand);
        }
        return match opcode {
            Opcode::BinaryBitAnd => Ok(left & right),
            Opcode::BinaryBitOr => Ok(left | right),
            Opcode::BinaryBitXor => Ok(left ^ right),
            Opcode::BinaryBitNand => Ok(if (left & right) == 0 { 1 } else { 0 }),
            Opcode::BinaryEq => Ok(if left == right { 1 } else { 0 }),
            Opcode::BinaryNe => Ok(if left != right { 1 } else { 0 }),
            _ => Err(ErrorCode::InvalidOperand),
        };
    }
    let width = ty.width_bits();
    let mask = width_mask(width);
    let a = left & mask;
    let b = right & mask;
    let signed = ty.is_signed();

    match opcode {
        Opcode::BinaryAdd | Opcode::BinarySub | Opcode::BinaryMul => {
            if signed {
                let x = sign_extend(a, width) as i128;
                let y = sign_extend(b, width) as i128;
                let exact: i128 = match opcode {
                    Opcode::BinaryAdd => x + y,
                    Opcode::BinarySub => x - y,
                    _ => x * y,
                };
                let lo = signed_min(width);
                let hi = signed_max(width);
                match mode {
                    ArithMode::Strict => {
                        if exact < lo || exact > hi {
                            Err(ErrorCode::Overflow)
                        } else {
                            Ok(encode_i128(exact, width))
                        }
                    }
                    ArithMode::Wrapping => Ok(encode_i128(exact, width)),
                    ArithMode::Saturating => {
                        let clamped = if exact < lo {
                            lo
                        } else if exact > hi {
                            hi
                        } else {
                            exact
                        };
                        Ok(encode_i128(clamped, width))
                    }
                }
            } else {
                // Stay in native Wasm i64; check both slot and guest-width overflow.
                let (result, overflow) = match opcode {
                    Opcode::BinaryAdd => a.overflowing_add(b),
                    Opcode::BinarySub => a.overflowing_sub(b),
                    _ => a.overflowing_mul(b),
                };
                if !overflow && result <= mask {
                    return Ok(result);
                }
                match mode {
                    ArithMode::Strict => Err(ErrorCode::Overflow),
                    ArithMode::Wrapping => Ok(result & mask),
                    ArithMode::Saturating => Ok(if opcode == Opcode::BinarySub { 0 } else { mask }),
                }
            }
        }
        Opcode::BinaryDiv => {
            if b == 0 {
                return Err(ErrorCode::DivisionByZero);
            }
            if signed {
                let x = sign_extend(a, width) as i128;
                let y = sign_extend(b, width) as i128;
                let lo = signed_min(width);
                let hi = signed_max(width);
                if x == lo && y == -1 {
                    return match mode {
                        ArithMode::Strict => Err(ErrorCode::Overflow),
                        ArithMode::Wrapping => Ok(encode_i128(lo, width)),
                        ArithMode::Saturating => Ok(encode_i128(hi, width)),
                    };
                }
                Ok(encode_i128(x / y, width))
            } else {
                Ok(a / b)
            }
        }
        Opcode::BinaryRem => {
            if b == 0 {
                return Err(ErrorCode::DivisionByZero);
            }
            if signed {
                let x = sign_extend(a, width) as i128;
                let y = sign_extend(b, width) as i128;
                let lo = signed_min(width);
                if x == lo && y == -1 {
                    return match mode {
                        ArithMode::Strict => Err(ErrorCode::Overflow),
                        _ => Ok(0),
                    };
                }
                Ok(encode_i128(x % y, width))
            } else {
                Ok(a % b)
            }
        }
        Opcode::BinaryMin | Opcode::BinaryMax => {
            let (x, y): (i128, i128) = if signed {
                (sign_extend(a, width) as i128, sign_extend(b, width) as i128)
            } else {
                (a as i128, b as i128)
            };
            let chosen = if opcode == Opcode::BinaryMin {
                if x <= y {
                    x
                } else {
                    y
                }
            } else if x >= y {
                x
            } else {
                y
            };
            Ok(encode_i128(chosen, width))
        }
        Opcode::BinaryBitAnd => Ok((a & b) & mask),
        Opcode::BinaryBitOr => Ok((a | b) & mask),
        Opcode::BinaryBitXor => Ok((a ^ b) & mask),
        Opcode::BinaryBitNand => Ok((!(a & b)) & mask),
        Opcode::BinaryShl | Opcode::BinaryShr => {
            if mode == ArithMode::Saturating {
                return Err(ErrorCode::InvalidOperand);
            }
            // reduced = (low byte of b) & (N - 1); strict compares the full
            // 64-bit slot value `right` (not masked to the operand width) with
            // the reduced amount, so e.g. u8 << 256 traps ShiftOutOfRange.
            let reduced = ((right & 0xFF) as u32) & (width - 1);
            if matches!(mode, ArithMode::Strict) && right != reduced as Word {
                return Err(ErrorCode::ShiftOutOfRange);
            }
            if opcode == Opcode::BinaryShl {
                Ok((a << reduced) & mask)
            } else if signed {
                let v = sign_extend(a, width);
                Ok(((v >> reduced) as Word) & mask)
            } else {
                Ok((a >> reduced) & mask)
            }
        }
        Opcode::BinaryRotateLeft | Opcode::BinaryRotateRight => {
            let reduced = ((b & 0xFF) as u32) & (width - 1);
            if reduced == 0 {
                return Ok(a & mask);
            }
            let rotated = if opcode == Opcode::BinaryRotateLeft {
                ((a << reduced) | (a >> (width - reduced))) & mask
            } else {
                ((a >> reduced) | (a << (width - reduced))) & mask
            };
            Ok(rotated)
        }
        Opcode::BinaryBitDeposit => {
            let mut out = 0;
            let mut source = 0;
            let mut bit = 0;
            while bit < width {
                if (b >> bit) & 1 != 0 {
                    out |= ((a >> source) & 1) << bit;
                    source += 1;
                }
                bit += 1;
            }
            Ok(out)
        }
        Opcode::BinaryBitExtract => {
            let mut out = 0;
            let mut target = 0;
            let mut bit = 0;
            while bit < width {
                if (b >> bit) & 1 != 0 {
                    out |= ((a >> bit) & 1) << target;
                    target += 1;
                }
                bit += 1;
            }
            Ok(out)
        }
        Opcode::BinaryCarrylessMul => {
            let mut out = 0u128;
            let mut bit = 0;
            while bit < width {
                if (b >> bit) & 1 != 0 {
                    out ^= (a as u128) << bit;
                }
                bit += 1;
            }
            Ok((out as u64) & mask)
        }
        Opcode::BinaryEq
        | Opcode::BinaryNe
        | Opcode::BinaryLt
        | Opcode::BinaryLe
        | Opcode::BinaryGt
        | Opcode::BinaryGe => {
            let (x, y): (i128, i128) = if signed {
                (sign_extend(a, width) as i128, sign_extend(b, width) as i128)
            } else {
                (a as i128, b as i128)
            };
            let result = match opcode {
                Opcode::BinaryEq => x == y,
                Opcode::BinaryNe => x != y,
                Opcode::BinaryLt => x < y,
                Opcode::BinaryLe => x <= y,
                Opcode::BinaryGt => x > y,
                Opcode::BinaryGe => x >= y,
                _ => return Err(ErrorCode::InternalError),
            };
            Ok(if result { 1 } else { 0 })
        }
        Opcode::BinaryThreeWay => {
            let (x, y): (i128, i128) = if signed {
                (sign_extend(a, width) as i128, sign_extend(b, width) as i128)
            } else {
                (a as i128, b as i128)
            };
            let order = if x < y {
                0xFF
            } else if x > y {
                1
            } else {
                0
            };
            Ok(order)
        }
        _ => Err(ErrorCode::InvalidOperand),
    }
}

// ---- locals -----------------------------------------------------------------

#[inline(always)]
fn exec_get_local(state: &mut VmState, local_index: u32) -> Result<(), VmError> {
    let function = state
        .program
        .function(state.fn_index)
        .ok_or(ErrorCode::InternalError)?;
    let local = match function.locals.get(local_index as usize) {
        Some(l) => *l,
        None => return Err(ErrorCode::InvalidOperand.into()),
    };
    let is_agg = match state.program.type_info(local.ty) {
        Some(t) => t.is_aggregate(),
        None => return Err(ErrorCode::BadLayout.into()),
    };
    let value: Word = if is_agg {
        let addr = state
            .frame_base
            .checked_add(local.offset)
            .ok_or(ErrorCode::BadAddress)?;
        addr as Word
    } else {
        match state.locals.get(local_index as usize) {
            Some(slot) => *slot,
            None => return Err(ErrorCode::InvalidOperand.into()),
        }
    };
    push_slot(state, value)?;
    Ok(())
}

/// Price one validated, nonempty access from a precomputed `AccessRecord`
/// (gas-v1 §3.3). Bitmap page accounting in `vm-memory` scans 64 pages per
/// word, so this is O(pages/64) not O(pages).
fn overlay_cost_from_record(
    memory: &LinearMemory,
    schedule: &GasSchedule,
    addr: GuestAddr,
    write: bool,
    record: &vm_memory::AccessRecord,
) -> Result<u64, ErrorCode> {
    let heap = matches!(
        memory.page_region(addr),
        Some(PageRegion::Heap) | Some(PageRegion::StorageStack)
    );
    overlay_cost_from_record_class(schedule, heap, write, record)
}

fn overlay_cost_from_record_class(
    schedule: &GasSchedule,
    heap: bool,
    write: bool,
    record: &vm_memory::AccessRecord,
) -> Result<u64, ErrorCode> {
    let category = match (write, heap, record.is_cold) {
        (false, false, false) => GasCategory::LoadWarmStackRodataAligned,
        (false, false, true) => GasCategory::LoadColdStackRodata,
        (false, true, false) => GasCategory::LoadWarmHeapData,
        (false, true, true) => GasCategory::LoadColdHeapData,
        (true, false, _) => GasCategory::StoreWarmStack,
        (true, true, false) => GasCategory::StoreWarmHeapData,
        (true, true, true) => GasCategory::StoreColdHeapData,
    };
    let touch = u64::from(record.newly_touched_pages)
        .checked_mul(schedule.category(GasCategory::PageFaultFirstTouch))
        .ok_or(ErrorCode::GasOverflow)?;
    let dirty = u64::from(record.newly_dirty_pages)
        .checked_mul(schedule.category(GasCategory::DirtyPageFirstWrite))
        .ok_or(ErrorCode::GasOverflow)?;
    let boundary = if record.crosses_page_boundary {
        schedule.category(GasCategory::PageBoundaryCrossPenalty)
    } else {
        0
    };
    schedule
        .category(category)
        .checked_add(touch)
        .and_then(|cost| cost.checked_add(dirty))
        .and_then(|cost| cost.checked_add(boundary))
        .ok_or(ErrorCode::GasOverflow)
}

/// Per-32B cost for zero-fills (gas-v1 memory cost `mem_zero_per_32b`).
fn bulk_zero_cost(schedule: &GasSchedule, size: u32) -> Result<u64, ErrorCode> {
    let rate = schedule
        .memory("mem_zero_per_32b")
        .ok_or(ErrorCode::GasScheduleMismatch)?;
    vm_gas::words32(u64::from(size))
        .checked_mul(rate)
        .ok_or(ErrorCode::GasOverflow)
}

/// Per-32B cost for aggregate copies (gas-v1 memory cost `mem_copy_per_32b`).
fn bulk_copy_cost(schedule: &GasSchedule, size: u32) -> Result<u64, ErrorCode> {
    schedule
        .category(GasCategory::MemCopyPer32b)
        .checked_mul(vm_gas::words32(size as u64))
        .ok_or(ErrorCode::GasOverflow)
}

/// Per-field/per-param loop overhead for `CONSTRUCT`/`CALL` (gas-v1
/// `mem_copy_per_32b` unit per item).
fn item_overhead_cost(schedule: &GasSchedule, items: usize) -> Result<u64, ErrorCode> {
    schedule
        .category(GasCategory::MemCopyPer32b)
        .checked_mul(items as u64)
        .ok_or(ErrorCode::GasOverflow)
}

/// Charge and copy \`size\` bytes between two internal/opaque-addressable
/// ranges (CALL aggregate arguments and aggregate RETURN). Both ends are
/// checked with the internal range rules, charged for read/write overlays plus
/// \`mem_copy_per_32b\`, and charged before the memmove.
fn exec_copy_aggregate_bytes(
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    src: GuestAddr,
    dst: GuestAddr,
    size: u32,
) -> Result<(), VmError> {
    if size == 0 {
        return Ok(());
    }
    let size = size as usize;
    let (read_record, write_record) =
        memory.preview_copy_records_with(src, size, true, dst, size, true)?;
    let read = overlay_cost_from_record(memory, schedule, src, false, &read_record)?;
    let write = overlay_cost_from_record(memory, schedule, dst, true, &write_record)?;
    let copy = bulk_copy_cost(schedule, size as u32)?;
    let total = read
        .checked_add(write)
        .and_then(|cost| cost.checked_add(copy))
        .ok_or(ErrorCode::GasOverflow)?;
    gas.charge(total)?;
    memory.internal_record_read(src, size)?;
    memory.internal_record_write(dst, size)?;
    memory.copy_within(src, dst, size)?;
    Ok(())
}

/// Guest Place/syscall accesses must never target the VM-internal Stack
/// region (valid MIR Place pointers live in Heap/ReadOnly).
fn reject_stack_place(memory: &LinearMemory, addr: GuestAddr) -> Result<(), VmError> {
    if memory.page_region(addr) == Some(PageRegion::Stack) {
        return Err(ErrorCode::AccessViolation.into());
    }
    Ok(())
}

/// `LOAD place` (bytecode-v1 §6.1–§6.2): scalar/Unit read or aggregate copy
/// into the frame temp block. A zero-size final type performs no memory access
/// and no alignment/region/permission check (only place evaluation can fault).
fn exec_load(
    state: &mut VmState,
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    place: &PlaceEnc,
) -> Result<(), VmError> {
    let (addr, cur_ty, unaligned) = eval_place(state, place)?;
    let meta = state
        .program
        .type_info(cur_ty)
        .ok_or(ErrorCode::BadLayout)?;
    let kind = meta.kind;
    let size = meta.size;
    let size_usize = size as usize;
    if size == 0 {
        match kind {
            TypeKind::Unit => {
                push_slot(state, 0)?;
            }
            TypeKind::Record | TypeKind::Enum | TypeKind::Array => {
                let function = state
                    .program
                    .function(state.fn_index)
                    .ok_or(ErrorCode::InternalError)?;
                let temp = state
                    .frame_base
                    .checked_add(function.local_bytes)
                    .ok_or(ErrorCode::BadAddress)?;
                push_slot(state, temp as Word)?;
            }
            _ => return Err(ErrorCode::BadLayout.into()),
        }
        return Ok(());
    }
    if meta.is_aggregate() {
        let function = state
            .program
            .function(state.fn_index)
            .ok_or(ErrorCode::InternalError)?;
        if size as u64 > function.temp_bytes as u64 {
            return Err(ErrorCode::InternalError.into());
        }
        let temp = state
            .frame_base
            .checked_add(function.local_bytes)
            .ok_or(ErrorCode::BadAddress)?;
        check_place_alignment(addr, meta, unaligned)?;
        reject_stack_place(memory, addr)?;
        let (read_record, write_record) =
            memory.preview_copy_records_with(addr, size_usize, false, temp, size_usize, true)?;
        let read_cost = overlay_cost_from_record(memory, schedule, addr, false, &read_record)?;
        let write_cost = overlay_cost_from_record(memory, schedule, temp, true, &write_record)?;
        let copy_cost = bulk_copy_cost(schedule, size)?;
        let total = read_cost
            .checked_add(write_cost)
            .and_then(|cost| cost.checked_add(copy_cost))
            .ok_or(ErrorCode::GasOverflow)?;
        gas.charge(total)?;
        memory.record_read(addr, size_usize)?;
        memory.internal_record_write(temp, size_usize)?;
        memory.copy_within(addr, temp, size_usize)?;
        push_slot(state, temp as Word)?;
        return Ok(());
    }
    let _ = scalar_size(meta)?;
    check_place_alignment(addr, meta, unaligned)?;
    reject_stack_place(memory, addr)?;
    let record = memory.preview_read(addr, size_usize)?;
    let cost = overlay_cost_from_record(memory, schedule, addr, false, &record)?;
    gas.charge(cost)?;
    memory.record_read(addr, size_usize)?;
    let mut raw = [0u8; 8];
    memory.read_into(addr, &mut raw[..size_usize])?;
    let value = decode_scalar_slot(meta, &raw[..size_usize])?;
    push_slot(state, value)?;
    Ok(())
}

/// `STORE place` (bytecode-v1 §6.1, §6.3): pop a value and write scalar bytes or
/// copy an aggregate block. A zero-size final type writes nothing and does no
/// alignment/region/permission check (only place evaluation can fault).
fn exec_store(
    state: &mut VmState,
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    place: &PlaceEnc,
) -> Result<(), VmError> {
    // Operand/stack precondition precedes place evaluation; keep the slot until
    // validation and overlay charging succeed so a failed step leaves the
    // operand stack intact.
    let value = *state.stack.last().ok_or(ErrorCode::InternalError)?;
    let (addr, cur_ty, unaligned) = eval_place(state, place)?;
    let meta = state
        .program
        .type_info(cur_ty)
        .ok_or(ErrorCode::BadLayout)?;
    let kind = meta.kind;
    let size = meta.size;
    let size_usize = size as usize;
    if size == 0 {
        match kind {
            TypeKind::Unit | TypeKind::Record | TypeKind::Enum | TypeKind::Array => {
                let _ = pop_slot(state)?;
                return Ok(());
            }
            _ => return Err(ErrorCode::BadLayout.into()),
        }
    }
    check_place_alignment(addr, meta, unaligned)?;
    reject_stack_place(memory, addr)?;
    if meta.is_aggregate() {
        if value > u32::MAX as Word {
            return Err(ErrorCode::BadAddress.into());
        }
        let src = value as GuestAddr;
        let (read_record, write_record) =
            memory.preview_copy_records_with(src, size_usize, true, addr, size_usize, false)?;
        let read_cost = overlay_cost_from_record(memory, schedule, src, false, &read_record)?;
        let write_cost = overlay_cost_from_record(memory, schedule, addr, true, &write_record)?;
        let copy_cost = bulk_copy_cost(schedule, size)?;
        let total = read_cost
            .checked_add(write_cost)
            .and_then(|cost| cost.checked_add(copy_cost))
            .ok_or(ErrorCode::GasOverflow)?;
        gas.charge(total)?;
        memory.internal_record_read(src, size_usize)?;
        memory.record_write(addr, size_usize)?;
        memory.copy_within(src, addr, size_usize)?;
        let _ = pop_slot(state)?;
        return Ok(());
    }
    let _ = scalar_size(meta)?;
    if kind == TypeKind::Bool && value > 1 {
        return Err(ErrorCode::InvalidOperand.into());
    }
    let record = memory.preview_write(addr, size_usize)?;
    let cost = overlay_cost_from_record(memory, schedule, addr, true, &record)?;
    gas.charge(cost)?;
    memory.record_write(addr, size_usize)?;
    let encoded = value.to_le_bytes();
    let payload = match kind {
        TypeKind::Bool => encoded.get(0..1).ok_or(ErrorCode::BadLayout)?,
        TypeKind::Int => encoded.get(0..size_usize).ok_or(ErrorCode::BadLayout)?,
        TypeKind::Ref => encoded.get(0..4).ok_or(ErrorCode::BadLayout)?,
        _ => return Err(ErrorCode::BadLayout.into()),
    };
    memory.copy_into(addr, payload)?;
    let _ = pop_slot(state)?;
    Ok(())
}

fn exec_variant_at(
    state: &mut VmState,
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    place: &PlaceEnc,
) -> Result<(), VmError> {
    let (addr, cur_ty, unaligned) = eval_place(state, place)?;
    let meta = state
        .program
        .type_info(cur_ty)
        .ok_or(ErrorCode::BadLayout)?;
    if meta.kind != TypeKind::Enum {
        return Err(ErrorCode::BadLayout.into());
    }
    let tag_size = meta.tag_size;
    if !matches!(tag_size, 0 | 1 | 2 | 4 | 8) {
        return Err(ErrorCode::BadLayout.into());
    }
    if tag_size == 0 {
        if meta.tag_offset != 0 {
            return Err(ErrorCode::BadLayout.into());
        }
        push_slot(state, 0)?;
        return Ok(());
    }
    check_place_alignment(addr, meta, unaligned)?;
    let tag_addr = addr
        .checked_add(meta.tag_offset)
        .ok_or(ErrorCode::BadAddress)?;
    reject_stack_place(memory, tag_addr)?;
    let tag_len = usize::from(tag_size);
    let record = memory.preview_read(tag_addr, tag_len)?;
    let cost = overlay_cost_from_record(memory, schedule, tag_addr, false, &record)?;
    gas.charge(cost)?;
    memory.record_read(tag_addr, tag_len)?;
    let mut raw = [0u8; 8];
    memory.read_into(tag_addr, &mut raw[..tag_len])?;
    push_slot(state, u64::from_le_bytes(raw))?;
    Ok(())
}

fn decode_scalar_slot(meta: &TypeInfo, bytes: &[u8]) -> Result<Word, ErrorCode> {
    let size = scalar_size(meta)? as usize;
    if size == 0 {
        return Ok(0);
    }
    if bytes.len() < size {
        return Err(ErrorCode::BadLayout);
    }
    if meta.kind == TypeKind::Bool {
        let byte = *bytes.first().ok_or(ErrorCode::BadLayout)?;
        if byte > 1 {
            return Err(ErrorCode::InvalidOperand);
        }
        return Ok(u64::from(byte));
    }
    let mut value = 0u64;
    let mut i = 0usize;
    while i < size {
        let byte = bytes.get(i).copied().ok_or(ErrorCode::BadLayout)?;
        if i >= 8 {
            return Err(ErrorCode::BadLayout);
        }
        value |= u64::from(byte) << (8 * i);
        i += 1;
    }
    Ok(value)
}

fn variant_fields(meta: &TypeInfo, variant: u32) -> Result<&[FieldInfo], ErrorCode> {
    match meta.kind {
        TypeKind::Record => {
            if variant != 0 {
                return Err(ErrorCode::BadLayout);
            }
            Ok(&meta.fields)
        }
        TypeKind::Enum => {
            let v = meta
                .variants
                .get(variant as usize)
                .ok_or(ErrorCode::BadLayout)?;
            Ok(&v.fields)
        }
        _ => Err(ErrorCode::BadLayout),
    }
}

fn exec_construct(
    state: &mut VmState,
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    ty: u32,
    variant: u32,
) -> Result<(), VmError> {
    let (temp, stack_start) = (|| -> Result<(GuestAddr, usize), VmError> {
        let meta = state.program.type_info(ty).ok_or(ErrorCode::BadLayout)?;
        let fields = variant_fields(meta, variant)?;
        if fields.len() > MAX_FIELDS_PER_TYPE_V1 as usize {
            return Err(ErrorCode::BadLayout.into());
        }
        let nfields = fields.len();
        if state.stack.len() < nfields {
            return Err(ErrorCode::InternalError.into());
        }
        let stack_start = state.stack.len() - nfields;
        let function = state
            .program
            .function(state.fn_index)
            .ok_or(ErrorCode::InternalError)?;
        let temp = state
            .frame_base
            .checked_add(function.local_bytes)
            .ok_or(ErrorCode::BadAddress)?;
        let size = meta.size;

        for (i, field) in fields.iter().enumerate() {
            let field_meta = state
                .program
                .type_info(field.ty)
                .ok_or(ErrorCode::BadLayout)?;
            let end = u64::from(field.offset)
                .checked_add(u64::from(field_meta.size))
                .ok_or(ErrorCode::BadLayout)?;
            if end > u64::from(size) {
                return Err(ErrorCode::BadLayout.into());
            }
            let value = state.stack[stack_start + i];
            if field_meta.is_aggregate() {
                if field_meta.size != 0 && value > u64::from(u32::MAX) {
                    return Err(ErrorCode::BadAddress.into());
                }
            } else {
                let _ = scalar_size(field_meta)?;
                if field_meta.kind == TypeKind::Bool && value > 1 {
                    return Err(ErrorCode::InvalidOperand.into());
                }
            }
        }

        let tag = if meta.kind == TypeKind::Enum {
            let tag_size = meta.tag_size;
            if !matches!(tag_size, 0 | 1 | 2 | 4 | 8) {
                return Err(ErrorCode::BadLayout.into());
            }
            let v = meta
                .variants
                .get(variant as usize)
                .ok_or(ErrorCode::BadLayout)?;
            let discriminant = v.discriminant;
            if tag_size == 0 {
                if meta.tag_offset != 0 || meta.variants.len() > 1 || discriminant != 0 {
                    return Err(ErrorCode::BadLayout.into());
                }
                None
            } else {
                let end = u64::from(meta.tag_offset)
                    .checked_add(u64::from(tag_size))
                    .ok_or(ErrorCode::BadLayout)?;
                if end > u64::from(size) {
                    return Err(ErrorCode::BadLayout.into());
                }
                let bits = u64::from(tag_size) * 8;
                if bits < 64 && discriminant >= (1u64 << bits) {
                    return Err(ErrorCode::BadLayout.into());
                }
                Some((meta.tag_offset, tag_size, discriminant))
            }
        } else {
            None
        };

        let item_cost = item_overhead_cost(schedule, fields.len())?;
        if size == 0 {
            if item_cost != 0 {
                gas.charge(item_cost)?;
            }
            return Ok((temp, stack_start));
        }
        if u64::from(size) > u64::from(function.temp_bytes) {
            return Err(ErrorCode::InternalError.into());
        }

        let mut specs = [AccessSpec::EMPTY; MAX_FIELDS_PER_TYPE_V1 as usize + 1];
        let mut spec_count = 1usize;
        specs[0] = AccessSpec {
            addr: temp,
            len: size as usize,
            write: true,
            internal: true,
        };
        for (i, field) in fields.iter().enumerate() {
            let field_meta = state
                .program
                .type_info(field.ty)
                .ok_or(ErrorCode::BadLayout)?;
            if field_meta.is_aggregate() && field_meta.size != 0 {
                specs[spec_count] = AccessSpec {
                    addr: state.stack[stack_start + i] as GuestAddr,
                    len: field_meta.size as usize,
                    write: false,
                    internal: true,
                };
                spec_count += 1;
            }
        }

        let mut overlay_total = 0u64;
        memory.preview_union_accesses(&specs[..spec_count], |is_heap, write, record| {
            let cost = overlay_cost_from_record_class(schedule, is_heap, write, record)?;
            overlay_total = overlay_total
                .checked_add(cost)
                .ok_or(ErrorCode::GasOverflow)?;
            Ok(())
        })?;
        let zero_cost = bulk_zero_cost(schedule, size)?;
        let mut copy_total = 0u64;
        for field in fields.iter() {
            let field_meta = state
                .program
                .type_info(field.ty)
                .ok_or(ErrorCode::BadLayout)?;
            if field_meta.is_aggregate() && field_meta.size != 0 {
                let cost = bulk_copy_cost(schedule, field_meta.size)?;
                copy_total = copy_total.checked_add(cost).ok_or(ErrorCode::GasOverflow)?;
            }
        }
        let total = overlay_total
            .checked_add(zero_cost)
            .and_then(|cost| cost.checked_add(copy_total))
            .and_then(|cost| cost.checked_add(item_cost))
            .ok_or(ErrorCode::GasOverflow)?;
        gas.charge(total)?;

        memory.internal_record_write(temp, size as usize)?;
        for (i, field) in fields.iter().enumerate() {
            let field_meta = state
                .program
                .type_info(field.ty)
                .ok_or(ErrorCode::BadLayout)?;
            if field_meta.is_aggregate() && field_meta.size != 0 {
                let src = state.stack[stack_start + i] as GuestAddr;
                memory.internal_record_read(src, field_meta.size as usize)?;
            }
        }
        // Copy aggregate fields before zeroing padding so a source pointer that
        // aliases this temp block is not clobbered, and record each destination
        // field range so only padding/tag bytes are zeroed after all copies.
        let mut field_ranges: [(u32, u32); MAX_FIELDS_PER_TYPE_V1 as usize] =
            [(0, 0); MAX_FIELDS_PER_TYPE_V1 as usize];
        let mut range_count = 0usize;
        for (i, field) in fields.iter().enumerate() {
            let field_meta = state
                .program
                .type_info(field.ty)
                .ok_or(ErrorCode::BadLayout)?;
            let field_end = field
                .offset
                .checked_add(field_meta.size)
                .ok_or(ErrorCode::BadLayout)?;
            if field_end > size {
                return Err(ErrorCode::BadLayout.into());
            }
            if field_meta.size != 0 {
                field_ranges[range_count] = (field.offset, field_end);
                range_count += 1;
            }
            if field_meta.is_aggregate() && field_meta.size != 0 {
                let dst = temp
                    .checked_add(field.offset)
                    .ok_or(ErrorCode::BadAddress)?;
                let src = state.stack[stack_start + i] as GuestAddr;
                memory.copy_within(src, dst, field_meta.size as usize)?;
            }
        }
        for (i, field) in fields.iter().enumerate() {
            let field_meta = state
                .program
                .type_info(field.ty)
                .ok_or(ErrorCode::BadLayout)?;
            if field_meta.is_aggregate() {
                continue;
            }
            let field_size = scalar_size(field_meta)? as usize;
            if field_size == 0 {
                continue;
            }
            let dst = temp
                .checked_add(field.offset)
                .ok_or(ErrorCode::BadAddress)?;
            let value = state.stack[stack_start + i];
            let encoded = value.to_le_bytes();
            let payload = match field_meta.kind {
                TypeKind::Bool => encoded.get(0..1).ok_or(ErrorCode::BadLayout)?,
                TypeKind::Int => encoded.get(0..field_size).ok_or(ErrorCode::BadLayout)?,
                TypeKind::Ref => encoded.get(0..4).ok_or(ErrorCode::BadLayout)?,
                _ => return Err(ErrorCode::BadLayout.into()),
            };
            memory.internal_copy_into(dst, payload)?;
        }
        for i in 1..range_count {
            let key = field_ranges[i];
            let mut j = i;
            while j > 0 && field_ranges[j - 1].0 > key.0 {
                field_ranges[j] = field_ranges[j - 1];
                j -= 1;
            }
            field_ranges[j] = key;
        }
        let mut cursor = 0u32;
        for &(start, end) in field_ranges.iter().take(range_count) {
            if start > cursor {
                let dst = temp.checked_add(cursor).ok_or(ErrorCode::BadAddress)?;
                memory.internal_zero_range(dst, (start - cursor) as usize)?;
            }
            if end > cursor {
                cursor = end;
            }
        }
        if cursor < size {
            let dst = temp.checked_add(cursor).ok_or(ErrorCode::BadAddress)?;
            memory.internal_zero_range(dst, (size - cursor) as usize)?;
        }
        if let Some((tag_offset, tag_size, discriminant)) = tag {
            let tag_dst = temp.checked_add(tag_offset).ok_or(ErrorCode::BadAddress)?;
            let encoded = discriminant.to_le_bytes();
            let payload = encoded
                .get(0..usize::from(tag_size))
                .ok_or(ErrorCode::BadLayout)?;
            memory.internal_copy_into(tag_dst, payload)?;
        }
        Ok((temp, stack_start))
    })()?;
    state.stack.truncate(stack_start);
    push_slot(state, u64::from(temp))?;
    Ok(())
}

fn exec_extract(
    state: &mut VmState,
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    ty: u32,
    variant: u32,
    field_index: u32,
) -> Result<(), VmError> {
    let value = *state.stack.last().ok_or(ErrorCode::InternalError)?;
    let result = (|| -> Result<Word, VmError> {
        let meta = state.program.type_info(ty).ok_or(ErrorCode::BadLayout)?;
        let fields = variant_fields(meta, variant)?;
        let field = fields
            .get(field_index as usize)
            .copied()
            .ok_or(ErrorCode::BadLayout)?;
        let field_meta = state
            .program
            .type_info(field.ty)
            .ok_or(ErrorCode::BadLayout)?;
        let end = u64::from(field.offset)
            .checked_add(u64::from(field_meta.size))
            .ok_or(ErrorCode::BadLayout)?;
        if end > u64::from(meta.size) {
            return Err(ErrorCode::BadLayout.into());
        }
        let function = state
            .program
            .function(state.fn_index)
            .ok_or(ErrorCode::InternalError)?;
        let temp = state
            .frame_base
            .checked_add(function.local_bytes)
            .ok_or(ErrorCode::BadAddress)?;
        if meta.size == 0 {
            if field_meta.is_aggregate() {
                return Ok(u64::from(temp));
            }
            let _ = scalar_size(field_meta)?;
            return Ok(0);
        }
        if value > u64::from(u32::MAX) {
            return Err(ErrorCode::BadAddress.into());
        }
        let p = value as GuestAddr;
        check_place_alignment(p, meta, false)?;
        memory.internal_preview_read(p, meta.size as usize)?;
        let addr = p.checked_add(field.offset).ok_or(ErrorCode::BadAddress)?;
        if field_meta.is_aggregate() {
            if field_meta.size == 0 {
                Ok(u64::from(temp))
            } else {
                if u64::from(field_meta.size) > u64::from(function.temp_bytes) {
                    return Err(ErrorCode::InternalError.into());
                }
                exec_copy_aggregate_bytes(memory, gas, schedule, addr, temp, field_meta.size)?;
                Ok(u64::from(temp))
            }
        } else {
            let field_size = scalar_size(field_meta)?;
            if field_size == 0 {
                Ok(0)
            } else {
                let len = field_size as usize;
                let record = memory.internal_preview_read(addr, len)?;
                let cost = overlay_cost_from_record(memory, schedule, addr, false, &record)?;
                gas.charge(cost)?;
                memory.internal_record_read(addr, len)?;
                let mut raw = [0u8; 8];
                memory.internal_read_into(addr, &mut raw[..len])?;
                decode_scalar_slot(field_meta, &raw[..len]).map_err(VmError::from)
            }
        }
    })()?;
    let _ = pop_slot(state)?;
    push_slot(state, result)?;
    Ok(())
}

fn exec_variant_of(
    state: &mut VmState,
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    ty: u32,
) -> Result<(), VmError> {
    let value = *state.stack.last().ok_or(ErrorCode::InternalError)?;
    let discriminant = {
        let meta = state.program.type_info(ty).ok_or(ErrorCode::BadLayout)?;
        if meta.kind != TypeKind::Enum {
            return Err(ErrorCode::BadLayout.into());
        }
        let tag_size = meta.tag_size;
        if !matches!(tag_size, 0 | 1 | 2 | 4 | 8) {
            return Err(ErrorCode::BadLayout.into());
        }
        if tag_size == 0 {
            if meta.tag_offset != 0 || meta.variants.len() > 1 {
                return Err(ErrorCode::BadLayout.into());
            }
            if let Some(variant) = meta.variants.first() {
                if variant.discriminant != 0 {
                    return Err(ErrorCode::BadLayout.into());
                }
            }
            0
        } else {
            let end = u64::from(meta.tag_offset)
                .checked_add(u64::from(tag_size))
                .ok_or(ErrorCode::BadLayout)?;
            if end > u64::from(meta.size) {
                return Err(ErrorCode::BadLayout.into());
            }
            if value > u64::from(u32::MAX) {
                return Err(ErrorCode::BadAddress.into());
            }
            let p = value as GuestAddr;
            check_place_alignment(p, meta, false)?;
            let tag_addr = p
                .checked_add(meta.tag_offset)
                .ok_or(ErrorCode::BadAddress)?;
            let len = usize::from(tag_size);
            let record = memory.internal_preview_read(tag_addr, len)?;
            let cost = overlay_cost_from_record(memory, schedule, tag_addr, false, &record)?;
            gas.charge(cost)?;
            memory.internal_record_read(tag_addr, len)?;
            let mut raw = [0u8; 8];
            memory.internal_read_into(tag_addr, &mut raw[..len])?;
            u64::from_le_bytes(raw)
        }
    };
    let _ = pop_slot(state)?;
    push_slot(state, discriminant)?;
    Ok(())
}

#[inline(always)]
fn exec_set_local(
    state: &mut VmState,
    memory: &mut LinearMemory,
    local_index: u32,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
) -> Result<(), VmError> {
    let function = state
        .program
        .function(state.fn_index)
        .ok_or(ErrorCode::InternalError)?;
    let local = match function.locals.get(local_index as usize) {
        Some(l) => *l,
        None => return Err(ErrorCode::InvalidOperand.into()),
    };
    let (is_agg, size) = match state.program.type_info(local.ty) {
        Some(t) => (t.is_aggregate(), t.size),
        None => return Err(ErrorCode::BadLayout.into()),
    };
    // Keep the operand intact until validation and overlay charging succeed.
    let value = *state.stack.last().ok_or(ErrorCode::InternalError)?;
    if is_agg {
        if size == 0 {
            pop_slot(state)?;
            return Ok(());
        }
        if value > u32::MAX as Word {
            return Err(ErrorCode::BadAddress.into());
        }
        let src: GuestAddr = value as GuestAddr;
        let dst = state
            .frame_base
            .checked_add(local.offset)
            .ok_or(ErrorCode::BadAddress)?;
        // Validate both ranges and compute their overlays in one combined
        // pre-effect charge; shared pages are warmed/dirtied once.
        let (read_record, write_record) =
            memory.preview_copy_records_with(src, size as usize, true, dst, size as usize, true)?;
        let read_cost = overlay_cost_from_record(memory, schedule, src, false, &read_record)?;
        let write_cost = overlay_cost_from_record(memory, schedule, dst, true, &write_record)?;
        let copy_cost = bulk_copy_cost(schedule, size)?;
        gas.charge(
            read_cost
                .checked_add(write_cost)
                .and_then(|cost| cost.checked_add(copy_cost))
                .ok_or(ErrorCode::GasOverflow)?,
        )?;
        pop_slot(state)?;
        memory.internal_record_read(src, size as usize)?;
        memory.internal_record_write(dst, size as usize)?;
        memory.copy_within(src, dst, size as usize)?;
    } else {
        let meta = state
            .program
            .type_info(local.ty)
            .ok_or(ErrorCode::BadLayout)?;
        if !is_canonical_scalar(meta, value) {
            return Err(ErrorCode::InvalidOperand.into());
        }
        let slot = state
            .locals
            .get_mut(local_index as usize)
            .ok_or(ErrorCode::InvalidOperand)?;
        state.stack.pop().ok_or(ErrorCode::InternalError)?;
        *slot = value;
    }
    Ok(())
}

fn exec_alloc_storage(
    state: &mut VmState,
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    ty: u32,
    local_index: u32,
) -> Result<(), VmError> {
    let function = state
        .program
        .function(state.fn_index)
        .ok_or(ErrorCode::InternalError)?;
    let local = function
        .locals
        .get(local_index as usize)
        .ok_or(ErrorCode::InvalidOperand)?;
    let local_meta = state
        .program
        .type_info(local.ty)
        .ok_or(ErrorCode::BadLayout)?;
    if local_meta.kind != TypeKind::Ref {
        return Err(ErrorCode::InvalidOperand.into());
    }
    let meta = state.program.type_info(ty).ok_or(ErrorCode::BadLayout)?;
    if state.storage_marks.len() as u64 >= u64::from(function.max_storage_depth) {
        return Err(ErrorCode::StackOverflow.into());
    }
    let align = meta.align;
    if align == 0 || !align.is_power_of_two() {
        return Err(ErrorCode::BadAddress.into());
    }
    let cursor = u64::from(state.storage_arena.cursor());
    let aligned = cursor
        .checked_add(u64::from(align) - 1)
        .ok_or(ErrorCode::BadAddress)?
        & !(u64::from(align) - 1);
    let end = aligned
        .checked_add(u64::from(meta.size))
        .ok_or(ErrorCode::BadAddress)?;
    if end > vm_spec::limits::MAX_GUEST_ADDRESSABLE_BYTES_V1 {
        return Err(ErrorCode::BadAddress.into());
    }
    if end > u64::from(state.storage_arena.limit()) {
        return Err(ErrorCode::HeapOverflow.into());
    }
    let addr = aligned as GuestAddr;
    let size = meta.size as usize;
    let record = memory.preview_write(addr, size)?;
    let overlay = overlay_cost_from_record(memory, schedule, addr, true, &record)?;
    let zero_cost = bulk_zero_cost(schedule, meta.size)?;
    let total = overlay
        .checked_add(zero_cost)
        .ok_or(ErrorCode::GasOverflow)?;
    gas.charge(total)?;
    let allocated = state.storage_arena.alloc(meta.size, align)?;
    if allocated != addr {
        return Err(ErrorCode::InternalError.into());
    }
    if size > 0 {
        memory.record_write(allocated, size)?;
        memory.internal_zero_range(allocated, size)?;
    }
    state.storage_marks.push(allocated);
    let slot = state
        .locals
        .get_mut(local_index as usize)
        .ok_or(ErrorCode::InvalidOperand)?;
    *slot = Word::from(allocated);
    Ok(())
}

fn exec_free_storage(state: &mut VmState) -> Result<(), VmError> {
    if state.storage_marks.pop().is_none() {
        return Err(ErrorCode::InternalError.into());
    }
    state.storage_arena.free()?;
    Ok(())
}

// ---- syscall wiring ---------------------------------------------------------

fn exec_syscall<H: SyscallHandler>(
    state: &mut VmState,
    memory: &mut LinearMemory,
    syscalls: &mut H,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    id_raw: u16,
) -> Result<(), ErrorCode> {
    let id = id_raw as vm_types::SyscallId;
    let arity = match vm_spec::syscalls::v1::arity(id) {
        Some(a) => a as usize,
        None => return Err(ErrorCode::IllegalSyscall),
    };
    if arity > vm_syscalls::MAX_SYSCALL_ARGS_V1 {
        return Err(ErrorCode::IllegalSyscall);
    }
    // Stack convention (`vm_spec::syscalls` module docs): a0 deepest,
    // a{arity-1} on top. Pop top-first into the array from the back.
    let mut args = [0u64; vm_syscalls::MAX_SYSCALL_ARGS_V1];
    let mut i = arity;
    while i > 0 {
        i -= 1;
        args[i] = pop_slot(state)?;
    }
    let result = syscalls.ecall(id, &args[..arity], memory, gas, schedule)?;
    push_slot(state, result)?;
    Ok(())
}

// ---- instruction execution --------------------------------------------------

/// \`CALL fn_index\` (bytecode-v1 §4.5, interpreter.md §4.4): check frame depth
/// and Stack space, pop arguments last-to-first, zero the callee frame (with
/// overlay and bulk-zero gas charged before the zeroing), marshal scalar and
/// aggregate parameters into the callee locals, then snapshot the caller into
/// a \`Frame\` and switch to the callee state.
///
/// Frame marks: the saved \`Frame\` keeps the caller's own frame-entry marks;
/// the callee's entry marks (call-site arena positions) are installed in
/// \`state.heap_mark\` / \`state.storage_mark\` so RETURN can restore the arenas
/// to the call site and preserve allocations the caller made before CALL.
fn exec_call(
    state: &mut VmState,
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    fn_index: u32,
    next_pc: u32,
) -> Result<(), VmError> {
    let callee = state
        .program
        .function(fn_index)
        .ok_or(ErrorCode::InvalidOperand)?;
    let param_count = callee.param_count as usize;
    if param_count > callee.locals.len()
        || param_count > callee.local_count as usize
        || callee.local_count as usize > callee.locals.len()
    {
        return Err(ErrorCode::BadLayout.into());
    }
    if state.frames.len() >= state.max_frames as usize {
        return Err(ErrorCode::StackOverflow.into());
    }

    let frame_bytes = frame_bytes_for(callee);
    let frame_base = state.stack_top;
    let stack_top = frame_base
        .checked_add(frame_bytes)
        .ok_or(ErrorCode::BadAddress)?;
    if stack_top > state.layout.stack_limit {
        return Err(ErrorCode::StackOverflow.into());
    }
    if state.stack.len() < param_count {
        return Err(ErrorCode::InternalError.into());
    }

    // Snapshot the caller's locals and remaining operand stack (args excluded)
    // onto the preallocated slab before reusing the current-frame buffers.
    let caller_local_count = state
        .program
        .function(state.fn_index)
        .map(|f| f.local_count as usize)
        .ok_or(ErrorCode::InternalError)?;
    if state.locals.len() != caller_local_count {
        return Err(ErrorCode::InternalError.into());
    }
    let remaining_stack = state.stack.len() - param_count;
    let locals_base = state.slab.len();
    state.slab.extend_from_slice(&state.locals);
    let stack_base_idx = state.slab.len();
    state
        .slab
        .extend_from_slice(&state.stack[..remaining_stack]);

    // Reuse the preallocated current-locals buffer for the callee's zeroed
    // locals; aggregate source pointers are held here until frame zeroing.
    state.locals.clear();
    state.locals.resize(callee.local_count as usize, 0);

    let mut i = param_count;
    while i > 0 {
        i -= 1;
        let value = state.stack.pop().ok_or(ErrorCode::InternalError)?;
        let local = callee.locals.get(i).copied().ok_or(ErrorCode::BadLayout)?;
        let (is_agg, size) = {
            let meta = state
                .program
                .type_info(local.ty)
                .ok_or(ErrorCode::BadLayout)?;
            let is_agg = meta.is_aggregate();
            if !is_agg && !is_canonical_scalar(meta, value) {
                return Err(ErrorCode::InvalidOperand.into());
            }
            (is_agg, meta.size)
        };
        if is_agg {
            if size != 0 {
                let end = u64::from(local.offset)
                    .checked_add(u64::from(size))
                    .ok_or(ErrorCode::BadAddress)?;
                if end > u64::from(callee.local_bytes) {
                    return Err(ErrorCode::BadLayout.into());
                }
                if value > u64::from(u32::MAX) {
                    return Err(ErrorCode::BadAddress.into());
                }
                memory.internal_preview_read(value as GuestAddr, size as usize)?;
                state.locals[i] = value;
            }
        } else {
            state.locals[i] = value;
        }
    }

    let item_cost = item_overhead_cost(schedule, param_count)?;

    // Snapshot the caller's WithStorage marks onto the preallocated slab.
    let marks_base_idx = state.marks_slab.len();
    state.marks_slab.extend_from_slice(&state.storage_marks);
    state.storage_marks.clear();
    state.stack.clear();

    // Zero the whole callee frame, charging the write overlay and zero-fill
    // cost before the effect. Stack pages are addressed internally.
    if frame_bytes != 0 {
        let record = memory.internal_preview_write(frame_base, frame_bytes as usize)?;
        let overlay = overlay_cost_from_record(memory, schedule, frame_base, true, &record)?;
        let zero = bulk_zero_cost(schedule, frame_bytes)?;
        let total = overlay
            .checked_add(zero)
            .and_then(|cost| cost.checked_add(item_cost))
            .ok_or(ErrorCode::GasOverflow)?;
        gas.charge(total)?;
        memory.internal_record_write(frame_base, frame_bytes as usize)?;
        memory.internal_zero_range(frame_base, frame_bytes as usize)?;
    } else if item_cost != 0 {
        gas.charge(item_cost)?;
    }

    // Marshal aggregate parameters into their Stack locals and clear the
    // temporary pointer slots; scalars are already in state.locals.
    for i in 0..param_count {
        let local = callee.locals.get(i).copied().ok_or(ErrorCode::BadLayout)?;
        let (is_agg, size) = {
            let meta = state
                .program
                .type_info(local.ty)
                .ok_or(ErrorCode::BadLayout)?;
            (meta.is_aggregate(), meta.size)
        };
        if is_agg {
            if size != 0 {
                let src = state.locals[i] as GuestAddr;
                let dst = frame_base
                    .checked_add(local.offset)
                    .ok_or(ErrorCode::BadAddress)?;
                exec_copy_aggregate_bytes(memory, gas, schedule, src, dst, size)?;
            }
            state.locals[i] = 0;
        }
    }

    // Snapshot the caller BEFORE any callee-field assignment overwrites it.
    let caller_frame = FrameRecord {
        fn_index: state.fn_index,
        resume_pc: next_pc,
        frame_base: state.frame_base,
        entry_heap_mark: state.heap_mark,
        locals_base,
        stack_base_idx,
        marks_base_idx,
        entry_storage_mark: state.storage_mark,
    };
    // Call-site arena marks become the callee's frame-entry marks.
    let callee_heap_mark = state.heap_arena.cursor();
    let callee_storage_mark = state.storage_arena.mark();

    state.frames.push(caller_frame);
    state.fn_index = fn_index;
    state.pc = 0;
    state.frame_base = frame_base;
    state.stack_top = stack_top;
    state.heap_mark = callee_heap_mark;
    state.storage_mark = callee_storage_mark;
    Ok(())
}

fn exec_return(
    state: &mut VmState,
    memory: &mut LinearMemory,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
) -> Result<(), VmError> {
    let return_ty = state
        .program
        .function(state.fn_index)
        .map(|f| f.return_ty)
        .ok_or(ErrorCode::InternalError)?;
    let (return_aggregate, return_size) = match state.program.type_info(return_ty) {
        Some(meta) => (meta.is_aggregate(), meta.size),
        None => (false, 0),
    };
    let mut value = pop_slot(state)?;

    if return_aggregate {
        let src = if return_size > 0 {
            if value > u64::from(u32::MAX) {
                return Err(ErrorCode::BadAddress.into());
            }
            Some(value as GuestAddr)
        } else {
            None
        };
        if let Some(frame) = state.frames.last().copied() {
            let caller_local_bytes = state
                .program
                .function(frame.fn_index)
                .map(|f| f.local_bytes)
                .ok_or(ErrorCode::InternalError)?;
            let caller_temp_bytes = state
                .program
                .function(frame.fn_index)
                .map(|f| f.temp_bytes)
                .ok_or(ErrorCode::InternalError)?;
            let caller_stack_top = {
                let caller = state
                    .program
                    .function(frame.fn_index)
                    .ok_or(ErrorCode::InternalError)?;
                frame
                    .frame_base
                    .checked_add(frame_bytes_for(caller))
                    .ok_or(ErrorCode::BadAddress)?
            };
            if return_size > caller_temp_bytes {
                return Err(ErrorCode::InternalError.into());
            }
            let dst = frame
                .frame_base
                .checked_add(caller_local_bytes)
                .ok_or(ErrorCode::BadAddress)?;
            if u64::from(dst) + u64::from(return_size) > u64::from(caller_stack_top) {
                return Err(ErrorCode::InternalError.into());
            }
            if let Some(src) = src {
                exec_copy_aggregate_bytes(memory, gas, schedule, src, dst, return_size)?;
            }
            value = u64::from(dst);
        } else if let Some(src) = src {
            let len = return_size as usize;
            let record = memory.internal_preview_read(src, len)?;
            let overlay = overlay_cost_from_record(memory, schedule, src, false, &record)?;
            let copy = bulk_copy_cost(schedule, return_size)?;
            let total = overlay.checked_add(copy).ok_or(ErrorCode::GasOverflow)?;
            gas.charge(total)?;
            memory.internal_record_read(src, len)?;
        }
    }

    match state.frames.pop() {
        Some(frame) => {
            // `state.*_mark` still holds this callee's entry marks: restore the
            // arenas to them so the callee's dynamic/storage blocks are freed,
            // then reinstall the caller's marks and live storage block list.
            let callee_heap_mark = state.heap_mark;
            let callee_storage_mark = state.storage_mark;
            state.heap_arena.restore(callee_heap_mark);
            state.storage_arena.restore(callee_storage_mark)?;
            state.heap_mark = frame.entry_heap_mark;
            state.storage_mark = frame.entry_storage_mark;

            let marks_end = state.marks_slab.len();
            if frame.marks_base_idx > marks_end {
                return Err(ErrorCode::InternalError.into());
            }
            state.storage_marks.clear();
            state
                .storage_marks
                .extend_from_slice(&state.marks_slab[frame.marks_base_idx..marks_end]);
            state.marks_slab.truncate(frame.marks_base_idx);

            let caller_local_count = state
                .program
                .function(frame.fn_index)
                .map(|f| f.local_count as usize)
                .ok_or(ErrorCode::InternalError)?;
            if frame.locals_base > frame.stack_base_idx
                || frame.stack_base_idx > state.slab.len()
                || frame.stack_base_idx - frame.locals_base != caller_local_count
            {
                return Err(ErrorCode::InternalError.into());
            }
            state.locals.clear();
            state
                .locals
                .extend_from_slice(&state.slab[frame.locals_base..frame.stack_base_idx]);
            state.stack.clear();
            state
                .stack
                .extend_from_slice(&state.slab[frame.stack_base_idx..]);
            state.slab.truncate(frame.locals_base);

            let caller_stack_top = {
                let caller = state
                    .program
                    .function(frame.fn_index)
                    .ok_or(ErrorCode::InternalError)?;
                frame
                    .frame_base
                    .checked_add(frame_bytes_for(caller))
                    .ok_or(ErrorCode::BadAddress)?
            };
            state.fn_index = frame.fn_index;
            state.pc = frame.resume_pc;
            state.frame_base = frame.frame_base;
            state.stack_top = caller_stack_top;
            push_slot(state, value)?;
        }
        None => {
            state.halted = Some(ExitReason::Return(value));
        }
    }
    Ok(())
}

#[inline(always)]
fn execute<H: SyscallHandler>(
    state: &mut VmState,
    memory: &mut LinearMemory,
    syscalls: &mut H,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    op: &DecodedOp,
) -> Result<(), VmError> {
    let next_pc = state
        .pc
        .checked_add(op.len)
        .ok_or(ErrorCode::InternalError)?;

    match op.opcode {
        // ---- control ------------------------------------------------------
        Opcode::Return => {
            return exec_return(state, memory, gas, schedule);
        }
        Opcode::Jump | Opcode::Exit => {
            let target = operand_target(op)?;
            state.pc = check_target(state, target)?;
            return Ok(());
        }
        Opcode::JumpIfZero => {
            let target = operand_target(op)?;
            let test = pop_slot(state)?;
            if test == 0 {
                state.pc = check_target(state, target)?;
            } else {
                state.pc = next_pc;
            }
            return Ok(());
        }
        Opcode::Label => {
            state.pc = next_pc;
            return Ok(());
        }
        Opcode::Abort => {
            let kind = operand_abort(op)?;
            return Err(kind.trap_code().into());
        }
        Opcode::Unreachable => {
            return Err(ErrorCode::Unreachable.into());
        }

        // ---- stack / const / exchange -------------------------------------
        Opcode::PushConst => {
            let index = operand_const(op)?;
            let value = match state.program.consts.get(index as usize) {
                Some(v) => *v,
                None => return Err(ErrorCode::InvalidOperand.into()),
            };
            push_slot(state, value)?;
        }
        Opcode::PushStatic => {
            let index = operand_static(op)?;
            let offset = match state.program.statics.get(index as usize) {
                Some(s) => s.offset,
                None => return Err(ErrorCode::InvalidOperand.into()),
            };
            let addr = state
                .layout
                .readonly_base
                .checked_add(offset)
                .ok_or(ErrorCode::BadAddress)?;
            push_slot(state, addr as Word)?;
        }
        Opcode::Pop => {
            let _ = pop_slot(state)?;
        }
        Opcode::Dup => {
            let top = match state.stack.last() {
                Some(v) => *v,
                None => return Err(ErrorCode::InternalError.into()),
            };
            push_slot(state, top)?;
        }
        Opcode::Swap => {
            let len = state.stack.len();
            if len < 2 {
                return Err(ErrorCode::InternalError.into());
            }
            state.stack.swap(len - 1, len - 2);
        }

        // ---- locals -------------------------------------------------------
        Opcode::GetLocal => {
            let index = operand_local(op)?;
            exec_get_local(state, index)?;
        }
        Opcode::SetLocal => {
            let index = operand_local(op)?;
            exec_set_local(state, memory, index, gas, schedule)?;
        }

        // ---- 0x04xx unary integer ops -------------------------------------
        Opcode::UnaryNeg
        | Opcode::UnaryNot
        | Opcode::UnaryAbs
        | Opcode::UnaryLeadingZeros
        | Opcode::UnaryTrailingZeros
        | Opcode::UnaryCountOnes
        | Opcode::UnarySwapBytes
        | Opcode::UnaryReverseBits => {
            let ty = operand_unary_type(op)?;
            let mode = operand_unary_mode(op);
            let a = pop_slot(state)?;
            let result = unary_result(op.opcode, ty, mode, a)?;
            push_slot(state, result)?;
        }

        // ---- 0x04xx binary integer ops ------------------------------------
        Opcode::BinaryAdd
        | Opcode::BinarySub
        | Opcode::BinaryMul
        | Opcode::BinaryDiv
        | Opcode::BinaryRem
        | Opcode::BinaryMin
        | Opcode::BinaryMax
        | Opcode::BinaryBitAnd
        | Opcode::BinaryBitOr
        | Opcode::BinaryBitXor
        | Opcode::BinaryBitNand
        | Opcode::BinaryShl
        | Opcode::BinaryShr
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
            let (ty, mode) = operand_binary(op)?;
            // Stack: pops 2 (left then right is top), pushes 1.
            let right = pop_slot(state)?;
            let left = pop_slot(state)?;
            let result = binary_result(op.opcode, ty, mode, left, right)?;
            push_slot(state, result)?;
        }

        // ---- 0x04xx pointer equality --------------------------------------
        Opcode::PtrEq | Opcode::PtrNe => {
            let right = pop_slot(state)?;
            let left = pop_slot(state)?;
            let equal = left == right;
            let result = if op.opcode == Opcode::PtrEq {
                equal
            } else {
                !equal
            };
            push_slot(state, if result { 1 } else { 0 })?;
        }

        // ---- type layout queries ------------------------------------------
        Opcode::SizeOf | Opcode::AlignOf => {
            let index = operand_type_index(op)?;
            let value = match state.program.type_info(index) {
                Some(t) => {
                    if op.opcode == Opcode::SizeOf {
                        t.size
                    } else {
                        t.align
                    }
                }
                None => return Err(ErrorCode::BadLayout.into()),
            };
            push_slot(state, value as Word)?;
        }

        // ---- 0x08xx host / syscall ----------------------------------------
        Opcode::Syscall => {
            let id_raw = operand_syscall(op)?;
            exec_syscall(state, memory, syscalls, gas, schedule, id_raw)?;
        }

        // ---- SWITCH (flat sorted key table; see docs/design/bytecode-v1.md §5) ----
        Opcode::Switch => {
            let table = match &op.operand {
                Operand::Switch(table) => table,
                _ => return Err(ErrorCode::InvalidOperand.into()),
            };
            let test = pop_slot(state)?;
            let code = function_code(state)?;
            // Binary search over strictly ascending keys: <= 16 comparisons
            // for the full u16 entry count (bounds the outer-meter ratio k).
            let mut lo = 0usize;
            let mut hi = table.len() as usize;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let entry = table
                    .entry(code, mid as u16)
                    .ok_or(ErrorCode::InternalError)?;
                if entry.key < test {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let target = if lo < table.len() as usize {
                let entry = table
                    .entry(code, lo as u16)
                    .ok_or(ErrorCode::InternalError)?;
                if entry.key == test {
                    entry.target
                } else {
                    table.otherwise_target
                }
            } else {
                table.otherwise_target
            };
            state.pc = check_target(state, target)?;
            return Ok(());
        }
        Opcode::Call => {
            let fn_index = match op.operand {
                Operand::Call(i) => i,
                _ => return Err(ErrorCode::InternalError.into()),
            };
            exec_call(state, memory, gas, schedule, fn_index, next_pc)?;
            // Callee resumes at pc 0; generic next_pc assignment must not
            // overwrite it.
            return Ok(());
        }
        Opcode::Load => {
            let place = operand_place(op)?;
            exec_load(state, memory, gas, schedule, place)?;
        }
        Opcode::Store => {
            let place = operand_place(op)?;
            exec_store(state, memory, gas, schedule, place)?;
        }
        Opcode::AddressOf => {
            let place = operand_place(op)?;
            let (addr, _, _) = eval_place(state, place)?;
            push_slot(state, addr as Word)?;
        }
        Opcode::VariantAt => {
            let place = operand_place(op)?;
            exec_variant_at(state, memory, gas, schedule, place)?;
        }
        Opcode::AllocStorage => {
            let (ty, local_index) = match op.operand {
                Operand::AllocStorage { ty, local } => (ty, local),
                _ => return Err(ErrorCode::InvalidOperand.into()),
            };
            exec_alloc_storage(state, memory, gas, schedule, ty, local_index)?;
        }
        Opcode::FreeStorage => {
            exec_free_storage(state)?;
        }
        Opcode::Construct => {
            let (ty, variant) = match op.operand {
                Operand::Construct { ty, variant } => (ty, variant),
                _ => return Err(ErrorCode::InvalidOperand.into()),
            };
            exec_construct(state, memory, gas, schedule, ty, variant)?;
        }
        Opcode::Extract => {
            let (ty, variant, field) = match op.operand {
                Operand::Extract { ty, variant, field } => (ty, variant, field),
                _ => return Err(ErrorCode::InvalidOperand.into()),
            };
            exec_extract(state, memory, gas, schedule, ty, variant, field)?;
        }
        Opcode::VariantOf => {
            let ty = operand_type_index(op)?;
            exec_variant_of(state, memory, gas, schedule, ty)?;
        }
        Opcode::Cast | Opcode::TruncatingCast | Opcode::SaturatingCast | Opcode::BitCast => {
            let (from_ty, to_ty) = match op.operand {
                Operand::Cast { from_ty, to_ty } => (from_ty, to_ty),
                _ => return Err(ErrorCode::InvalidOperand.into()),
            };
            let (source, target) = match (
                state.program.type_info(from_ty),
                state.program.type_info(to_ty),
            ) {
                (Some(source), Some(target)) => (source, target),
                _ => return Err(ErrorCode::BadLayout.into()),
            };
            let value = cast_result(
                op.opcode,
                source,
                target,
                *state.stack.last().ok_or(ErrorCode::InternalError)?,
            )?;
            state.stack.pop();
            push_slot(state, value)?;
        }
    }

    state.pc = next_pc;
    Ok(())
}

// ---- the step relation ------------------------------------------------------

/// Execute one VM instruction.
///
/// Order (deterministic, `docs/design/interpreter.md` §Step model):
/// 1. if `state.halted`, return `Halted(reason)` without charging gas
///    (idempotent);
/// 2. fetch + decode the instruction at `state.pc` from the current function's
///    `CODE` slice;
/// 3. charge opcode base + predecode bytes (gas-v1 §3.1) **before** executing
///    (`OutOfGas` traps before any semantic effect of the instruction);
/// 4. execute; traps/faults return `Err(VmError)`; `RETURN` of the entry
///    function sets `state.halted` and yields `Halted(ExitReason::Return(v))`.
///
/// All mutable state is passed in — there is no global state
/// (`ashen: crates/vm-exec-core/src/lib.rs` style).
#[inline(always)]
pub fn step<H: SyscallHandler>(
    state: &mut VmState,
    memory: &mut LinearMemory,
    syscalls: &mut H,
    gas: &mut GasMeter,
    schedule: &GasSchedule,
) -> Result<StepOutcome, VmError> {
    if let Some(reason) = state.halted {
        return Ok(StepOutcome::Halted(reason));
    }
    let mut op = DecodedOp::scratch();
    decode::decode_into(function_code(state)?, state.pc, &mut op)?;
    let dispatch_cost = u64::from(op.len)
        .checked_mul(schedule.category(GasCategory::PredecodePerByte))
        .and_then(|cost| cost.checked_add(schedule.opcode(op.opcode)))
        .ok_or(ErrorCode::GasOverflow)?;
    gas.charge(dispatch_cost)?;
    execute(state, memory, syscalls, gas, schedule, &op)?;
    if let Some(reason) = state.halted {
        Ok(StepOutcome::Halted(reason))
    } else {
        Ok(StepOutcome::Continue)
    }
}

fn cast_result(
    opcode: Opcode,
    source: &TypeInfo,
    target: &TypeInfo,
    value: Word,
) -> Result<Word, ErrorCode> {
    if opcode == Opcode::BitCast {
        if source.size != target.size {
            return Err(ErrorCode::BadLayout);
        }
        if source.kind == TypeKind::Ref && target.kind == TypeKind::Ref {
            return Ok(value & u64::from(u32::MAX));
        }
        if source.kind != TypeKind::Int || target.kind != TypeKind::Int {
            return Err(ErrorCode::BadLayout);
        }
        return Ok(value);
    }
    if source.kind == TypeKind::Bool && target.kind == TypeKind::Int {
        // Bool -> Int widening: {0,1} fits every integer target width.
        if value > 1 {
            return Err(ErrorCode::InvalidOperand);
        }
        return Ok(value);
    }
    if source.kind != TypeKind::Int || target.kind != TypeKind::Int {
        return Err(ErrorCode::BadLayout);
    }
    let source_bits = source.size.checked_mul(8).ok_or(ErrorCode::BadLayout)?;
    let target_bits = target.size.checked_mul(8).ok_or(ErrorCode::BadLayout)?;
    if !matches!(source_bits, 8 | 16 | 32 | 64) || !matches!(target_bits, 8 | 16 | 32 | 64) {
        return Err(ErrorCode::BadLayout);
    }
    let source_signed = source.flags & 1 != 0;
    let target_signed = target.flags & 1 != 0;
    let (min, max) = signed_bounds(target_signed, target_bits);
    if source_signed {
        let shift = 128 - source_bits;
        let signed = ((value as i128) << shift) >> shift;
        match opcode {
            Opcode::TruncatingCast => Ok(signed as u64 & width_mask(target_bits)),
            Opcode::SaturatingCast => Ok(signed.clamp(min, max) as u64 & width_mask(target_bits)),
            Opcode::Cast => signed_to_word(signed, target_bits, min, max),
            _ => Err(ErrorCode::BadOpcode),
        }
    } else {
        let unsigned = value as i128;
        match opcode {
            Opcode::TruncatingCast => Ok(value & width_mask(target_bits)),
            Opcode::SaturatingCast => Ok(value.min(max as u64) & width_mask(target_bits)),
            Opcode::Cast => {
                if unsigned < min || unsigned > max {
                    return Err(ErrorCode::Overflow);
                }
                Ok(value & width_mask(target_bits))
            }
            _ => Err(ErrorCode::BadOpcode),
        }
    }
}

fn signed_bounds(signed: bool, bits: u32) -> (i128, i128) {
    if signed {
        let max = (1i128 << (bits - 1)) - 1;
        (-(max + 1), max)
    } else {
        (0, ((1u128 << bits) - 1) as i128)
    }
}

fn signed_to_word(signed: i128, bits: u32, min: i128, max: i128) -> Result<Word, ErrorCode> {
    if signed < min || signed > max {
        return Err(ErrorCode::Overflow);
    }
    Ok(signed as u64 & width_mask(bits))
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    extern crate alloc;
    extern crate std;

    use super::*;
    use alloc::vec::Vec;
    use vm_memory::PageRegion;
    use vm_syscalls::TestSyscallHandler;
    use vm_types::{AccountIdV1, SyscallId};

    fn enc_u16(code: &mut Vec<u8>, v: u16) {
        code.extend_from_slice(&v.to_le_bytes());
    }

    fn enc_u32(code: &mut Vec<u8>, v: u32) {
        code.extend_from_slice(&v.to_le_bytes());
    }

    fn op_const(code: &mut Vec<u8>, index: u32) {
        enc_u16(code, Opcode::PushConst.to_u16());
        enc_u32(code, index);
    }

    fn op_local(code: &mut Vec<u8>, opcode: Opcode, index: u32) {
        enc_u16(code, opcode.to_u16());
        enc_u32(code, index);
    }

    fn op_binary(code: &mut Vec<u8>, opcode: Opcode, ty: ArithType, mode: ArithMode) {
        enc_u16(code, opcode.to_u16());
        code.push(ty.as_u8());
        code.push(mode.as_u8());
    }

    fn op_cast(code: &mut Vec<u8>, opcode: Opcode, from: u32, to: u32) {
        enc_u16(code, opcode.to_u16());
        enc_u32(code, from);
        enc_u32(code, to);
    }

    fn op_none(code: &mut Vec<u8>, opcode: Opcode) {
        enc_u16(code, opcode.to_u16());
    }

    fn op_switch(code: &mut Vec<u8>, arms: &[(&[u64], u32)], otherwise: u32) {
        // Flatten arms into strictly ascending keys, keeping the first arm's
        // target for duplicate keys (matching the lowerer's stable sort+dedup).
        let mut entries: Vec<(u64, u32)> = Vec::new();
        for (keys, target) in arms {
            for key in *keys {
                entries.push((*key, *target));
            }
        }
        entries.sort_by_key(|entry| entry.0);
        entries.dedup_by_key(|entry| entry.0);
        enc_u16(code, Opcode::Switch.to_u16());
        enc_u16(code, entries.len() as u16);
        for (key, target) in entries {
            code.extend_from_slice(&key.to_le_bytes());
            enc_u32(code, target);
        }
        enc_u32(code, otherwise);
    }

    fn switch_step(
        arms: &[(&[u64], u32)],
        otherwise: u32,
        test: Word,
    ) -> (Result<StepOutcome, VmError>, u32, usize) {
        let mut code = Vec::new();
        op_switch(&mut code, arms, otherwise);
        let body_start = code.len() as u32;
        op_none(&mut code, Opcode::Return);
        op_none(&mut code, Opcode::Return);
        op_none(&mut code, Opcode::Return);
        let adjusted: Vec<(Vec<u64>, u32)> = arms
            .iter()
            .map(|(keys, target)| (keys.to_vec(), body_start + *target))
            .collect();
        let borrowed: Vec<(&[u64], u32)> = adjusted
            .iter()
            .map(|(keys, target)| (keys.as_slice(), *target))
            .collect();
        let mut rebuilt = Vec::new();
        op_switch(&mut rebuilt, &borrowed, body_start + otherwise);
        rebuilt.extend_from_slice(&code[body_start as usize..]);
        let program = program_with(rebuilt, Vec::new(), Vec::new(), Vec::new());
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        state.stack.push(test);
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let result = step(
            &mut state,
            &mut memory,
            &mut syscalls,
            &mut gas,
            GasSchedule::v1(),
        );
        (result, state.pc, state.stack.len())
    }

    #[test]
    fn switch_first_arm_wins_for_duplicate_keys() {
        let (result, pc, depth) = switch_step(&[(&[20], 0), (&[20], 2)], 4, 20);
        assert!(matches!(result, Ok(StepOutcome::Continue)));
        assert_eq!(pc, 20);
        assert_eq!(depth, 0);
    }

    #[test]
    fn switch_later_arm_matches() {
        let (result, pc, depth) = switch_step(&[(&[1], 0), (&[2], 2)], 4, 2);
        assert!(matches!(result, Ok(StepOutcome::Continue)));
        assert_eq!(pc, 34);
        assert_eq!(depth, 0);
    }

    #[test]
    fn switch_unmatched_uses_otherwise() {
        let (result, pc, depth) = switch_step(&[(&[1], 0)], 4, 99);
        assert!(matches!(result, Ok(StepOutcome::Continue)));
        assert_eq!(pc, 24);
        assert_eq!(depth, 0);
    }

    #[test]
    fn switch_matches_raw_high_bit_key() {
        let key = 0x8000_0000_0000_0001u64;
        let (result, pc, _) = switch_step(&[(&[key], 0)], 4, key);
        assert!(matches!(result, Ok(StepOutcome::Continue)));
        assert_eq!(pc, 20);
    }

    #[test]
    fn switch_rejects_out_of_range_target() {
        let mut code = Vec::new();
        op_switch(&mut code, &[(&[7], 99)], 0);
        code.extend_from_slice(&[0, 0]);
        let program = program_with(code, Vec::new(), Vec::new(), Vec::new());
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        state.stack.push(7);
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let result = step(
            &mut state,
            &mut memory,
            &mut syscalls,
            &mut gas,
            GasSchedule::v1(),
        );
        assert!(matches!(
            result,
            Err(VmError::Decode(ErrorCode::BadBranchTarget))
        ));
    }

    fn enc_operand_ref(code: &mut Vec<u8>, operand: OperandRef) {
        match operand {
            OperandRef::Local(i) => {
                code.push(0);
                enc_u32(code, i);
            }
            OperandRef::Const(i) => {
                code.push(1);
                enc_u32(code, i);
            }
        }
    }

    fn op_place(
        code: &mut Vec<u8>,
        opcode: Opcode,
        ptr: OperandRef,
        ty: u32,
        projections: &[Projection],
    ) {
        enc_u16(code, opcode.to_u16());
        enc_operand_ref(code, ptr);
        enc_u32(code, ty);
        enc_u16(code, projections.len() as u16);
        for p in projections {
            match p {
                Projection::Field { variant, field } => {
                    code.push(0);
                    enc_u32(code, *variant);
                    enc_u32(code, *field);
                }
                Projection::Element(index) => {
                    code.push(1);
                    enc_operand_ref(code, *index);
                }
                Projection::Further(count) => {
                    code.push(2);
                    enc_operand_ref(code, *count);
                }
                Projection::Unaligned => {
                    code.push(3);
                }
            }
        }
    }

    fn unit_type() -> TypeInfo {
        TypeInfo {
            kind: vm_spec::bytecode::TypeKind::Unit,
            flags: 0,
            size: 0,
            align: 1,
            fields: Vec::new(),
            tag_offset: 0,
            tag_size: 0,
            variants: Vec::new(),
            elem_ty: 0,
            count: 0,
            elem_stride: 0,
        }
    }

    fn enum_type(size: u32, align: u32, tag_offset: u32, tag_size: u8) -> TypeInfo {
        TypeInfo {
            kind: vm_spec::bytecode::TypeKind::Enum,
            flags: 0,
            size,
            align,
            fields: Vec::new(),
            tag_offset,
            tag_size,
            variants: Vec::new(),
            elem_ty: 0,
            count: 2,
            elem_stride: 0,
        }
    }

    fn int_type(size: u32, align: u32) -> TypeInfo {
        TypeInfo {
            kind: vm_spec::bytecode::TypeKind::Int,
            flags: 0,
            size,
            align,
            fields: Vec::new(),
            tag_offset: 0,
            tag_size: 0,
            variants: Vec::new(),
            elem_ty: 0,
            count: 0,
            elem_stride: 0,
        }
    }

    fn record_fields_type(size: u32, align: u32, fields: Vec<FieldInfo>) -> TypeInfo {
        TypeInfo {
            kind: vm_spec::bytecode::TypeKind::Record,
            flags: 0,
            size,
            align,
            fields,
            tag_offset: 0,
            tag_size: 0,
            variants: Vec::new(),
            elem_ty: 0,
            count: 0,
            elem_stride: 0,
        }
    }

    fn array_type(elem_ty: u32, count: u32, elem_stride: u32, size: u32, align: u32) -> TypeInfo {
        TypeInfo {
            kind: vm_spec::bytecode::TypeKind::Array,
            flags: 0,
            size,
            align,
            fields: Vec::new(),
            tag_offset: 0,
            tag_size: 0,
            variants: Vec::new(),
            elem_ty,
            count,
            elem_stride,
        }
    }

    fn scalar_u64_type() -> TypeInfo {
        TypeInfo {
            kind: vm_spec::bytecode::TypeKind::Int,
            flags: 0,
            size: 8,
            align: 8,
            fields: Vec::new(),
            tag_offset: 0,
            tag_size: 0,
            variants: Vec::new(),
            elem_ty: 0,
            count: 0,
            elem_stride: 0,
        }
    }

    fn record_type(size: u32) -> TypeInfo {
        let fields = vec![FieldInfo { offset: 0, ty: 1 }];
        TypeInfo {
            kind: vm_spec::bytecode::TypeKind::Record,
            flags: 0,
            size,
            align: 8,
            fields,
            tag_offset: 0,
            tag_size: 0,
            variants: Vec::new(),
            elem_ty: 0,
            count: 0,
            elem_stride: 0,
        }
    }

    fn program_with(
        code: Vec<u8>,
        consts: Vec<Word>,
        types: Vec<TypeInfo>,
        locals: Vec<LocalInfo>,
    ) -> Program {
        let code_len = code.len() as u32;
        let mut local_bytes: u32 = 0;
        for l in &locals {
            let end = l.offset.saturating_add(l.size);
            if end > local_bytes {
                local_bytes = end;
            }
        }
        let functions = vec![FunctionInfo {
            code_offset: 0,
            code_len,
            param_count: 0,
            local_count: locals.len() as u32,
            local_bytes,
            temp_bytes: 0,
            max_stack: 32,
            max_storage_depth: 0,
            return_ty: 0,
            locals,
        }];
        let boundaries = vec![Program::compute_boundaries(&code).unwrap_or_default()];
        Program {
            functions,
            types,
            consts,
            statics: Vec::new(),
            code,
            boundaries,
        }
    }

    fn multi_function_program(
        code: Vec<u8>,
        functions: Vec<FunctionInfo>,
        types: Vec<TypeInfo>,
    ) -> Program {
        let boundaries = functions
            .iter()
            .map(|f| {
                let start = f.code_offset as usize;
                let end = start + f.code_len as usize;
                Program::compute_boundaries(&code[start..end]).unwrap_or_default()
            })
            .collect();
        Program {
            functions,
            types,
            consts: Vec::new(),
            statics: Vec::new(),
            code,
            boundaries,
        }
    }

    fn test_layout() -> MemoryLayout {
        MemoryLayout {
            stack_limit: 4096,
            ..MemoryLayout::default()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_place(
        opcode: Opcode,
        types: Vec<TypeInfo>,
        consts: Vec<Word>,
        ptr: OperandRef,
        ty: u32,
        projections: &[Projection],
        stack_value: Option<Word>,
        memory: &mut LinearMemory,
        layout: MemoryLayout,
        budget: u64,
    ) -> (Result<StepOutcome, VmError>, VmState, GasMeter) {
        let mut code = Vec::new();
        op_place(&mut code, opcode, ptr, ty, projections);
        let program = program_with(code, consts, types, Vec::new());
        let mut state = VmState::new(program, 0, layout).expect("state");
        if let Some(value) = stack_value {
            state.stack.push(value);
        }
        let mut gas = GasMeter::new(budget);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let result = step(
            &mut state,
            memory,
            &mut syscalls,
            &mut gas,
            GasSchedule::v1(),
        );
        (result, state, gas)
    }

    fn run_single_step(
        code: Vec<u8>,
        consts: Vec<Word>,
        budget: u64,
        syscalls: &mut impl SyscallHandler,
    ) -> (Result<StepOutcome, VmError>, VmState, GasMeter) {
        let program = program_with(code, consts, Vec::new(), Vec::new());
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(budget);
        let result = step(
            &mut state,
            &mut memory,
            syscalls,
            &mut gas,
            GasSchedule::v1(),
        );
        (result, state, gas)
    }

    fn run_steps(
        state: &mut VmState,
        memory: &mut LinearMemory,
        gas: &mut GasMeter,
        schedule: &GasSchedule,
    ) -> Result<ExitReason, VmError> {
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let mut n = 0u32;
        while n < 1000 {
            match step(state, memory, &mut syscalls, gas, schedule)? {
                StepOutcome::Continue => n += 1,
                StepOutcome::Halted(reason) => return Ok(reason),
            }
        }
        Err(ErrorCode::InternalError.into())
    }

    #[test]
    fn push_const_add_return() {
        let mut code = Vec::new();
        op_const(&mut code, 0);
        op_const(&mut code, 1);
        op_binary(
            &mut code,
            Opcode::BinaryAdd,
            ArithType::U64,
            ArithMode::Strict,
        );
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[5, 7]), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(12));
        assert!(state.is_halted());
        // Halted steps are idempotent and free.
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let before = gas.consumed();
        let again =
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("halted step");
        assert_eq!(again, StepOutcome::Halted(ExitReason::Return(12)));
        assert_eq!(gas.consumed(), before);
    }

    #[test]
    fn step_charges_opcode_and_predecode_gas_before_semantics() {
        let mut code = Vec::new();
        op_const(&mut code, 0);
        let (result, state, gas) = run_single_step(
            code,
            alloc_vec(&[1]),
            1_000_000,
            &mut vm_syscalls::NullSyscallHandler,
        );
        let outcome = result.expect("push_const step");
        assert_eq!(outcome, StepOutcome::Continue);
        assert_eq!(gas.consumed(), 7); // PUSH_CONST base 1 + 6 bytes.
        assert_eq!(state.stack.len(), 1);
        assert_eq!(state.stack[0], 1);
        assert_eq!(state.pc, 6);
    }

    #[test]
    fn predecode_budget_boundary_leaves_failed_step_unchanged() {
        for budget in [1, 6, 7] {
            let mut code = Vec::new();
            op_const(&mut code, 0);
            let (result, state, gas) = run_single_step(
                code,
                alloc_vec(&[1]),
                budget,
                &mut vm_syscalls::NullSyscallHandler,
            );
            if budget < 7 {
                assert_eq!(result, Err(VmError::Gas(ErrorCode::OutOfGas)));
                assert_eq!(gas.remaining(), budget);
                assert_eq!(state.pc, 0);
                assert!(state.stack.is_empty());
            } else {
                assert_eq!(result, Ok(StepOutcome::Continue));
                assert_eq!(gas.remaining(), 0);
                assert_eq!(state.pc, 6);
                assert_eq!(state.stack, alloc_vec(&[1]));
            }
        }
    }

    #[test]
    fn out_of_gas_traps_before_execution() {
        let mut code = Vec::new();
        op_none(&mut code, Opcode::Return);
        let (result, _, _) =
            run_single_step(code, Vec::new(), 0, &mut vm_syscalls::NullSyscallHandler);
        let err = result.expect_err("must run out of gas");
        assert_eq!(err.code(), ErrorCode::OutOfGas);
        assert!(matches!(err, VmError::Gas(_)));
    }

    #[test]
    fn jump_if_zero_taken_and_not_taken() {
        // consts: [0, 7, 9]
        // 0: PUSH_CONST 0 ; 6: JUMP_IF_ZERO 20 ; 12: PUSH_CONST 1 ; 18: RETURN
        // 20: PUSH_CONST 2 ; 26: RETURN
        let build = |const_zero: Word| {
            let mut code = Vec::new();
            op_const(&mut code, 0);
            enc_u16(&mut code, Opcode::JumpIfZero.to_u16());
            enc_u32(&mut code, 20);
            op_const(&mut code, 1);
            op_none(&mut code, Opcode::Return);
            op_const(&mut code, 2);
            op_none(&mut code, Opcode::Return);
            program_with(code, alloc_vec(&[const_zero, 7, 9]), Vec::new(), Vec::new())
        };
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);

        let mut state_taken = VmState::new(build(0), 0, test_layout()).expect("state");
        let taken = run_steps(&mut state_taken, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(taken, ExitReason::Return(9));

        let mut gas2 = GasMeter::new(1_000_000);
        let mut state_not_taken = VmState::new(build(3), 0, test_layout()).expect("state");
        let not_taken =
            run_steps(&mut state_not_taken, &mut memory, &mut gas2, schedule).expect("run");
        assert_eq!(not_taken, ExitReason::Return(7));
    }

    #[test]
    fn jump_exit_and_label_control_flow() {
        // 0..6: LABEL id=5
        // 6..12: JUMP target 18
        // 12..18: dead PUSH_CONST index 9 (out of range on purpose: never runs)
        // 18..20: RETURN
        let mut code = Vec::new();
        op_none(&mut code, Opcode::Label);
        enc_u32(&mut code, 5);
        enc_u16(&mut code, Opcode::Jump.to_u16());
        enc_u32(&mut code, 18);
        op_const(&mut code, 9);
        op_none(&mut code, Opcode::Return);
        assert_eq!(code.len(), 20);
        let program = program_with(code, alloc_vec(&[1]), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        // stack must have a value for RETURN; push one manually before running.
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        state.stack.push(77);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        // LABEL: pc -> 6
        let _ = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("label");
        assert_eq!(state.pc, 6);
        // JUMP -> 18
        let _ = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("jump");
        assert_eq!(state.pc, 18);
        // RETURN
        let outcome =
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("ret");
        assert_eq!(outcome, StepOutcome::Halted(ExitReason::Return(77)));
    }

    #[test]
    fn exit_behaves_like_jump() {
        // 0..6: EXIT target 12
        // 6..12: dead PUSH_CONST 0
        // 12..14: RETURN
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::Exit.to_u16());
        enc_u32(&mut code, 12);
        op_const(&mut code, 0);
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[5]), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        state.stack.push(3);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let _ = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("exit");
        assert_eq!(state.pc, 12);
        let outcome =
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("ret");
        assert_eq!(outcome, StepOutcome::Halted(ExitReason::Return(3)));
    }

    #[test]
    fn bad_jump_target_is_rejected() {
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::Jump.to_u16());
        enc_u32(&mut code, 999);
        let program = program_with(code, Vec::new(), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("bad target");
        assert_eq!(err.code(), ErrorCode::BadBranchTarget);
    }

    #[test]
    fn reused_decode_slot_clears_projections_and_operands() {
        let mut code = Vec::new();
        op_place(
            &mut code,
            Opcode::Load,
            OperandRef::Local(0),
            0,
            &[Projection::Unaligned],
        );
        op_place(&mut code, Opcode::Store, OperandRef::Const(1), 2, &[]);
        op_none(&mut code, Opcode::Return);

        let mut op = DecodedOp::scratch();
        decode::decode_into(&code, 0, &mut op).unwrap();
        assert_eq!(op.len, 14);
        decode::decode_into(&code, 14, &mut op).unwrap();
        let Operand::Place(place) = &op.operand else {
            panic!("expected store place")
        };
        assert!(place.projections.is_empty());
        assert_eq!(place.ptr, OperandRef::Const(1));
        decode::decode_into(&code, 27, &mut op).unwrap();
        assert_eq!(op.operand, Operand::None);
        assert_eq!(
            Program::compute_boundaries(&code).unwrap(),
            vec![1 | 1 << 14 | 1 << 27]
        );
    }

    #[test]
    fn boundary_scan_checks_switch_targets_after_straight_line_code() {
        let mut code = Vec::new();
        op_const(&mut code, 0);
        op_switch(&mut code, &[(&[7], 1)], 0);
        op_none(&mut code, Opcode::Return);
        assert_eq!(
            Program::compute_boundaries(&code),
            Err(ErrorCode::BadBranchTarget)
        );

        // Finish decoding before reporting a bad target, even for a later truncation.
        code.pop();
        assert_eq!(Program::compute_boundaries(&code), Err(ErrorCode::BadCode));
    }

    #[test]
    fn jump_into_immediate_is_rejected() {
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::Jump.to_u16());
        enc_u32(&mut code, 3);
        op_none(&mut code, Opcode::Return);
        assert_eq!(
            Program::compute_boundaries(&code).unwrap_err(),
            ErrorCode::BadBranchTarget
        );
        let program = program_with(code, Vec::new(), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("mid-instruction target");
        assert_eq!(err.code(), ErrorCode::BadBranchTarget);
    }

    #[test]
    fn pop_dup_swap() {
        let mut code = Vec::new();
        op_const(&mut code, 1); // 4
        op_const(&mut code, 0); // 9
        op_none(&mut code, Opcode::Swap); // stack [9, 4]
        op_binary(
            &mut code,
            Opcode::BinarySub,
            ArithType::U64,
            ArithMode::Strict,
        ); // 9 - 4 = 5
        op_none(&mut code, Opcode::Dup); // [5, 5]
        op_none(&mut code, Opcode::Pop); // [5]
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[9, 4]), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(5));
    }

    #[test]
    fn set_local_rejects_noncanonical_bool_slot() {
        let mut bool_ty = scalar_u64_type();
        bool_ty.kind = vm_spec::bytecode::TypeKind::Bool;
        bool_ty.size = 1;
        bool_ty.align = 1;
        let mut code = Vec::new();
        op_const(&mut code, 0); // 2 is not a Bool slot
        op_local(&mut code, Opcode::SetLocal, 0);
        op_none(&mut code, Opcode::Return);
        let locals = alloc_vec(&[LocalInfo {
            offset: 0,
            size: 8,
            ty: 0,
        }]);
        let program = program_with(code, alloc_vec(&[2]), alloc_vec(&[bool_ty]), locals);
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Stack)
            .expect("stack region");
        let layout = MemoryLayout {
            stack_base: 0,
            stack_limit: 4096,
            ..MemoryLayout::default()
        };
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, layout).expect("state");
        let err = run_steps(&mut state, &mut memory, &mut gas, schedule).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidOperand);
    }

    #[test]
    fn return_restores_callee_entry_marks_and_keeps_caller_storage() {
        let mut code = Vec::new();
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, Vec::new(), Vec::new(), Vec::new());
        let layout = MemoryLayout {
            heap_base: 4096,
            heap_limit: 8192,
            storage_base: 8192,
            storage_limit: 12288,
            stack_base: 12288,
            stack_limit: 16384,
            ..MemoryLayout::default()
        };
        let mut state = VmState::new(program, 0, layout).expect("state");

        // Caller-owned live state at the moment of CALL.
        state.heap_arena.alloc(8, 8).expect("caller heap");
        let caller_heap_entry_mark = layout.heap_base;
        let callee_heap_entry_mark = state.heap_arena.cursor();
        state.heap_mark = callee_heap_entry_mark;
        let caller_storage = state.storage_arena.alloc(8, 8).expect("caller storage");
        state.storage_marks.push(caller_storage);
        let callee_storage_entry_mark = state.storage_arena.mark();
        state.storage_mark = callee_storage_entry_mark;

        // Callee-owned allocations that RETURN must discard.
        state.heap_arena.alloc(16, 8).expect("callee heap");
        state.storage_arena.alloc(8, 8).expect("callee storage");
        state.storage_marks.push(8256);

        state.marks_slab.push(caller_storage);
        state.frames.push(FrameRecord {
            fn_index: 0,
            resume_pc: 1,
            frame_base: layout.stack_base,
            entry_heap_mark: caller_heap_entry_mark,
            locals_base: 0,
            stack_base_idx: 0,
            marks_base_idx: 0,
            entry_storage_mark: (layout.storage_base, 0),
        });
        state.stack.push(7);

        let mut memory = LinearMemory::new(16384);
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        exec_return(&mut state, &mut memory, &mut gas, schedule).expect("return");

        assert_eq!(state.stack, alloc::vec![7]);
        assert_eq!(state.heap_arena.cursor(), callee_heap_entry_mark);
        assert_eq!(state.heap_mark, caller_heap_entry_mark);
        assert_eq!(state.storage_arena.mark(), callee_storage_entry_mark);
        assert_eq!(state.storage_mark, (layout.storage_base, 0));
        assert_eq!(state.storage_marks, alloc::vec![caller_storage]);
    }

    #[test]
    fn aggregate_return_from_callee_storage_copies_before_unwinding_arena() {
        let mut code = Vec::new();
        op_none(&mut code, Opcode::Return);
        op_none(&mut code, Opcode::Return);
        let functions = vec![
            FunctionInfo {
                code_offset: 0,
                code_len: 2,
                param_count: 0,
                local_count: 0,
                local_bytes: 0,
                temp_bytes: 8,
                max_stack: 1,
                max_storage_depth: 1,
                return_ty: 0,
                locals: vec![],
            },
            FunctionInfo {
                code_offset: 2,
                code_len: 2,
                param_count: 0,
                local_count: 0,
                local_bytes: 0,
                temp_bytes: 0,
                max_stack: 1,
                max_storage_depth: 1,
                return_ty: 1,
                locals: vec![],
            },
        ];
        let record = record_fields_type(8, 8, vec![FieldInfo { offset: 0, ty: 0 }]);
        let program = multi_function_program(code, functions, vec![int_type(8, 8), record]);
        let layout = MemoryLayout {
            heap_base: 4096,
            heap_limit: 8192,
            storage_base: 8192,
            storage_limit: 12288,
            stack_base: 12288,
            stack_limit: 16384,
            ..MemoryLayout::default()
        };
        let mut state = VmState::new(program, 1, layout).expect("state");
        let mut memory = LinearMemory::new(16384);
        memory
            .set_region(8192, 4096, PageRegion::StorageStack)
            .unwrap();
        memory.set_region(12288, 4096, PageRegion::Stack).unwrap();

        let caller_storage = state.storage_arena.alloc(8, 8).expect("caller storage");
        state.storage_marks.push(caller_storage);
        let callee_storage_entry_mark = state.storage_arena.mark();
        state.storage_mark = callee_storage_entry_mark;
        let callee_block = state.storage_arena.alloc(8, 8).expect("callee storage");
        state.storage_marks.push(callee_block);
        memory
            .internal_copy_into(callee_block, &[1, 2, 3, 4, 5, 6, 7, 8])
            .expect("block bytes");

        state.marks_slab.push(caller_storage);
        state.frames.push(FrameRecord {
            fn_index: 0,
            resume_pc: 0,
            frame_base: layout.stack_base,
            entry_heap_mark: layout.heap_base,
            locals_base: 0,
            stack_base_idx: 0,
            marks_base_idx: 0,
            entry_storage_mark: (layout.storage_base, 0),
        });
        state.stack.push(u64::from(callee_block));

        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        exec_return(&mut state, &mut memory, &mut gas, schedule).expect("return");

        let caller_temp = layout.stack_base;
        assert_eq!(state.stack, alloc::vec![u64::from(caller_temp)]);
        assert_eq!(
            memory.internal_slice(caller_temp, 8).expect("caller temp"),
            &[1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(state.storage_arena.mark(), callee_storage_entry_mark);
        assert_eq!(state.storage_marks, alloc::vec![caller_storage]);
        assert!(state.frames.is_empty());
    }

    #[test]
    fn call_snapshots_caller_marshals_args_and_restores_marks() {
        let mut caller_code = Vec::new();
        enc_u16(&mut caller_code, Opcode::Call.to_u16());
        enc_u32(&mut caller_code, 1);
        op_none(&mut caller_code, Opcode::Return);
        let mut code = caller_code;
        let callee_offset = code.len() as u32;
        op_local(&mut code, Opcode::GetLocal, 0);
        op_none(&mut code, Opcode::Return);
        let functions = vec![
            FunctionInfo {
                code_offset: 0,
                code_len: callee_offset,
                param_count: 0,
                local_count: 1,
                local_bytes: 8,
                temp_bytes: 0,
                max_stack: 2,
                max_storage_depth: 1,
                return_ty: 0,
                locals: vec![LocalInfo {
                    offset: 0,
                    size: 8,
                    ty: 0,
                }],
            },
            FunctionInfo {
                code_offset: callee_offset,
                code_len: 8,
                param_count: 2,
                local_count: 2,
                local_bytes: 16,
                temp_bytes: 0,
                max_stack: 2,
                max_storage_depth: 0,
                return_ty: 0,
                locals: vec![
                    LocalInfo {
                        offset: 0,
                        size: 8,
                        ty: 0,
                    },
                    LocalInfo {
                        offset: 8,
                        size: 8,
                        ty: 0,
                    },
                ],
            },
        ];
        let program = multi_function_program(code, functions, vec![int_type(8, 8)]);
        let layout = MemoryLayout {
            heap_base: 4096,
            heap_limit: 8192,
            storage_base: 8192,
            storage_limit: 12288,
            stack_base: 12288,
            stack_limit: 16384,
            ..MemoryLayout::default()
        };
        let mut state = VmState::new(program, 0, layout).expect("state");
        state.locals[0] = 77;
        state.heap_arena.alloc(8, 8).expect("caller heap");
        let caller_heap_entry_mark = state.heap_mark;
        let call_site_heap_mark = state.heap_arena.cursor();
        let caller_storage = state.storage_arena.alloc(8, 8).expect("caller storage");
        state.storage_marks.push(caller_storage);
        let caller_storage_entry_mark = state.storage_mark;
        let call_site_storage_mark = state.storage_arena.mark();
        let caller_frame_base = state.frame_base;
        let caller_stack_top = state.stack_top;
        state.stack.push(11);
        state.stack.push(22);

        let mut memory = LinearMemory::new(16384);
        memory.set_region(4096, 4096, PageRegion::Heap).unwrap();
        memory
            .set_region(8192, 4096, PageRegion::StorageStack)
            .unwrap();
        memory.set_region(12288, 4096, PageRegion::Stack).unwrap();
        let schedule = GasSchedule::v1();
        let mut gas = GasMeter::new(1_000_000);
        let mut syscalls = TestSyscallHandler::new();
        let callee_size = frame_bytes_for(state.program.function(1).unwrap());
        let mut probe = LinearMemory::new(16384);
        probe.set_region(4096, 4096, PageRegion::Heap).unwrap();
        probe
            .set_region(8192, 4096, PageRegion::StorageStack)
            .unwrap();
        probe.set_region(12288, 4096, PageRegion::Stack).unwrap();
        let zero_record = probe
            .internal_preview_write(caller_stack_top, callee_size as usize)
            .unwrap();
        let expected_zero =
            overlay_cost_from_record(&probe, schedule, caller_stack_top, true, &zero_record)
                .unwrap()
                + bulk_zero_cost(schedule, callee_size).unwrap();
        let dispatch_cost =
            6 * schedule.category(GasCategory::PredecodePerByte) + schedule.opcode(Opcode::Call);
        let item_cost = 2 * schedule.category(GasCategory::MemCopyPer32b);
        let expected_call_cost = dispatch_cost + expected_zero + item_cost;

        let outcome =
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("call step");
        assert_eq!(outcome, StepOutcome::Continue);
        assert_eq!(gas.consumed(), expected_call_cost);
        assert_eq!(state.frames.len(), 1);
        assert_eq!(state.fn_index, 1);
        assert_eq!(state.pc, 0);
        assert_eq!(state.locals, vec![11, 22]);
        assert!(state.stack.is_empty());
        assert_eq!(state.frame_base, caller_stack_top);
        assert_eq!(state.stack_top, caller_stack_top + callee_size);
        assert_eq!(state.heap_mark, call_site_heap_mark);
        assert_eq!(state.heap_arena.cursor(), call_site_heap_mark);
        assert_eq!(state.storage_mark, call_site_storage_mark);
        assert!(state.storage_marks.is_empty());

        let frame = state.frames[0];
        assert_eq!(frame.fn_index, 0);
        assert_eq!(frame.resume_pc, 6);
        assert_eq!(
            state.slab[frame.locals_base..frame.stack_base_idx],
            vec![77]
        );
        assert_eq!(frame.stack_base_idx, state.slab.len());
        assert_eq!(frame.frame_base, caller_frame_base);
        assert_eq!(frame.entry_heap_mark, caller_heap_entry_mark);
        assert_eq!(frame.entry_storage_mark, caller_storage_entry_mark);
        assert_eq!(
            state.marks_slab[frame.marks_base_idx..],
            vec![caller_storage]
        );

        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("get_local"),
            StepOutcome::Continue
        );
        assert_eq!(state.stack, vec![11]);
        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
                .expect("callee return"),
            StepOutcome::Continue
        );
        assert!(state.frames.is_empty());
        assert_eq!(state.fn_index, 0);
        assert_eq!(state.pc, 6);
        assert_eq!(state.locals, vec![77]);
        assert_eq!(state.stack, vec![11]);
        assert_eq!(state.frame_base, caller_frame_base);
        assert_eq!(state.stack_top, caller_stack_top);
        assert_eq!(state.heap_mark, caller_heap_entry_mark);
        assert_eq!(state.heap_arena.cursor(), call_site_heap_mark);
        assert_eq!(state.storage_mark, caller_storage_entry_mark);
        assert_eq!(state.storage_arena.mark(), call_site_storage_mark);
        assert_eq!(state.storage_marks, vec![caller_storage]);

        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("entry return"),
            StepOutcome::Halted(ExitReason::Return(11))
        );
    }

    #[test]
    fn nested_call_restores_slab_locals_stack_and_marks() {
        // f0: CALL 1; RETURN.  f1: PUSH_CONST 0; CALL 2; RETURN.
        // f2: PUSH_CONST 1; RETURN.  consts = [5, 7].
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::Call.to_u16());
        enc_u32(&mut code, 1);
        op_none(&mut code, Opcode::Return);
        let f1_offset = code.len() as u32;
        op_const(&mut code, 0);
        enc_u16(&mut code, Opcode::Call.to_u16());
        enc_u32(&mut code, 2);
        op_none(&mut code, Opcode::Return);
        let f2_offset = code.len() as u32;
        op_const(&mut code, 1);
        op_none(&mut code, Opcode::Return);

        let functions = vec![
            FunctionInfo {
                code_offset: 0,
                code_len: f1_offset,
                param_count: 0,
                local_count: 1,
                local_bytes: 8,
                temp_bytes: 0,
                max_stack: 2,
                max_storage_depth: 1,
                return_ty: 0,
                locals: vec![LocalInfo {
                    offset: 0,
                    size: 8,
                    ty: 0,
                }],
            },
            FunctionInfo {
                code_offset: f1_offset,
                code_len: f2_offset - f1_offset,
                param_count: 0,
                local_count: 1,
                local_bytes: 8,
                temp_bytes: 0,
                max_stack: 2,
                max_storage_depth: 0,
                return_ty: 0,
                locals: vec![LocalInfo {
                    offset: 0,
                    size: 8,
                    ty: 0,
                }],
            },
            FunctionInfo {
                code_offset: f2_offset,
                code_len: 8,
                param_count: 0,
                local_count: 0,
                local_bytes: 0,
                temp_bytes: 0,
                max_stack: 1,
                max_storage_depth: 0,
                return_ty: 0,
                locals: vec![],
            },
        ];
        let mut program = multi_function_program(code, functions, vec![int_type(8, 8)]);
        program.consts = vec![5, 7];
        let layout = MemoryLayout {
            heap_base: 4096,
            heap_limit: 8192,
            storage_base: 8192,
            storage_limit: 12288,
            stack_base: 12288,
            stack_limit: 16384,
            ..MemoryLayout::default()
        };
        let mut state = VmState::new(program, 0, layout).expect("state");
        let stack_slots = ((layout.stack_limit - layout.stack_base) / 8) as usize;
        assert!(state.slab.capacity() >= stack_slots);
        assert!(state.frames.capacity() >= state.max_frames as usize);
        assert!(state.marks_slab.capacity() >= state.max_frames as usize);
        let slab_cap = state.slab.capacity();
        let frames_cap = state.frames.capacity();
        let marks_cap = state.marks_slab.capacity();
        let locals_cap = state.locals.capacity();
        let stack_cap = state.stack.capacity();
        state.locals[0] = 77;
        let caller_storage = state.storage_arena.alloc(8, 8).expect("caller storage");
        state.storage_marks.push(caller_storage);

        let mut memory = LinearMemory::new(16384);
        memory.set_region(4096, 4096, PageRegion::Heap).unwrap();
        memory
            .set_region(8192, 4096, PageRegion::StorageStack)
            .unwrap();
        memory.set_region(12288, 4096, PageRegion::Stack).unwrap();
        let schedule = GasSchedule::v1();
        let mut gas = GasMeter::new(1_000_000);
        let mut syscalls = TestSyscallHandler::new();

        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("f0 CALL"),
            StepOutcome::Continue
        );
        assert_eq!(state.fn_index, 1);
        assert_eq!(state.frames.len(), 1);
        assert_eq!(state.locals, vec![0]);
        assert!(state.stack.is_empty());
        assert!(state.storage_marks.is_empty());
        assert_eq!(state.slab, vec![77]);
        assert_eq!(state.marks_slab, vec![caller_storage]);

        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("f1 const"),
            StepOutcome::Continue
        );
        assert_eq!(state.stack, vec![5]);
        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("f1 CALL"),
            StepOutcome::Continue
        );
        assert_eq!(state.fn_index, 2);
        assert_eq!(state.frames.len(), 2);
        assert_eq!(state.slab, vec![77, 0, 5]);
        assert_eq!(state.marks_slab, vec![caller_storage]);
        assert_eq!(state.frames[1].marks_base_idx, 1);

        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("f2 const"),
            StepOutcome::Continue
        );
        assert_eq!(state.stack, vec![7]);
        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("f2 RETURN"),
            StepOutcome::Continue
        );
        assert_eq!(state.fn_index, 1);
        assert_eq!(state.pc, 12);
        assert_eq!(state.stack, vec![5, 7]);
        assert_eq!(state.locals, vec![0]);
        assert!(state.storage_marks.is_empty());
        assert_eq!(state.slab, vec![77]);
        assert_eq!(state.marks_slab, vec![caller_storage]);

        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("f1 RETURN"),
            StepOutcome::Continue
        );
        assert_eq!(state.fn_index, 0);
        assert_eq!(state.pc, 6);
        assert_eq!(state.stack, vec![7]);
        assert_eq!(state.locals, vec![77]);
        assert_eq!(state.storage_marks, vec![caller_storage]);
        assert!(state.slab.is_empty());
        assert!(state.marks_slab.is_empty());
        assert_eq!(state.storage_arena.mark(), (8200, 1));

        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("f0 RETURN"),
            StepOutcome::Halted(ExitReason::Return(7))
        );
        assert_eq!(state.slab.capacity(), slab_cap);
        assert_eq!(state.frames.capacity(), frames_cap);
        assert_eq!(state.marks_slab.capacity(), marks_cap);
        assert_eq!(state.locals.capacity(), locals_cap);
        assert_eq!(state.stack.capacity(), stack_cap);
    }

    #[test]
    fn call_copies_aggregate_arg_and_return_to_caller_temp() {
        let mut caller_code = Vec::new();
        enc_u16(&mut caller_code, Opcode::Call.to_u16());
        enc_u32(&mut caller_code, 1);
        op_none(&mut caller_code, Opcode::Return);
        let mut code = caller_code;
        let callee_offset = code.len() as u32;
        op_local(&mut code, Opcode::GetLocal, 0);
        op_none(&mut code, Opcode::Return);
        let record = record_fields_type(8, 8, vec![FieldInfo { offset: 0, ty: 0 }]);
        let functions = vec![
            FunctionInfo {
                code_offset: 0,
                code_len: callee_offset,
                param_count: 0,
                local_count: 0,
                local_bytes: 0,
                temp_bytes: 8,
                max_stack: 1,
                max_storage_depth: 0,
                return_ty: 0,
                locals: vec![],
            },
            FunctionInfo {
                code_offset: callee_offset,
                code_len: 8,
                param_count: 1,
                local_count: 2,
                local_bytes: 16,
                temp_bytes: 0,
                max_stack: 1,
                max_storage_depth: 0,
                return_ty: 1,
                locals: vec![
                    LocalInfo {
                        offset: 0,
                        size: 8,
                        ty: 1,
                    },
                    LocalInfo {
                        offset: 8,
                        size: 8,
                        ty: 1,
                    },
                ],
            },
        ];
        let program = multi_function_program(code, functions, vec![int_type(8, 8), record]);
        let layout = MemoryLayout {
            heap_base: 4096,
            heap_limit: 8192,
            storage_base: 8192,
            storage_limit: 12288,
            stack_base: 12288,
            stack_limit: 16384,
            ..MemoryLayout::default()
        };
        let mut state = VmState::new(program, 0, layout).expect("state");
        let mut memory = LinearMemory::new(16384);
        memory.set_region(4096, 4096, PageRegion::Heap).unwrap();
        memory
            .set_region(8192, 4096, PageRegion::StorageStack)
            .unwrap();
        memory.set_region(12288, 4096, PageRegion::Stack).unwrap();
        memory
            .internal_copy_into(4096, &[1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap();
        let callee_frame_base = state.stack_top;
        let callee_frame_bytes = frame_bytes_for(state.program.function(1).unwrap());
        memory
            .internal_copy_into(callee_frame_base, &vec![0xAA; callee_frame_bytes as usize])
            .unwrap();
        state.stack.push(4096);
        let caller_temp = state.frame_base + state.program.function(0).unwrap().local_bytes;
        let schedule = GasSchedule::v1();
        let mut gas = GasMeter::new(1_000_000);
        let mut syscalls = TestSyscallHandler::new();
        let mut probe = LinearMemory::new(16384);
        probe.set_region(4096, 4096, PageRegion::Heap).unwrap();
        probe
            .set_region(8192, 4096, PageRegion::StorageStack)
            .unwrap();
        probe.set_region(12288, 4096, PageRegion::Stack).unwrap();
        probe
            .internal_copy_into(4096, &[1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap();
        probe
            .internal_copy_into(callee_frame_base, &vec![0xAA; callee_frame_bytes as usize])
            .unwrap();
        let zero_rec = probe
            .internal_preview_write(callee_frame_base, callee_frame_bytes as usize)
            .unwrap();
        let expected_zero =
            overlay_cost_from_record(&probe, schedule, callee_frame_base, true, &zero_rec).unwrap()
                + bulk_zero_cost(schedule, callee_frame_bytes).unwrap();
        probe
            .internal_record_write(callee_frame_base, callee_frame_bytes as usize)
            .unwrap();
        probe
            .internal_zero_range(callee_frame_base, callee_frame_bytes as usize)
            .unwrap();
        let (read_rec, write_rec) = probe
            .preview_copy_records_with(4096, 8, true, callee_frame_base, 8, true)
            .unwrap();
        let expected_arg_copy = overlay_cost_from_record(&probe, schedule, 4096, false, &read_rec)
            .unwrap()
            + overlay_cost_from_record(&probe, schedule, callee_frame_base, true, &write_rec)
                .unwrap()
            + bulk_copy_cost(schedule, 8).unwrap();
        let dispatch_call =
            6 * schedule.category(GasCategory::PredecodePerByte) + schedule.opcode(Opcode::Call);
        let item_cost = schedule.category(GasCategory::MemCopyPer32b);
        let expected_call = dispatch_call + expected_zero + expected_arg_copy + item_cost;

        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("call step"),
            StepOutcome::Continue
        );
        assert_eq!(gas.consumed(), expected_call);
        assert_eq!(state.fn_index, 1);
        assert_eq!(state.stack, Vec::<Word>::new());
        let callee_local = state.frame_base;
        assert_eq!(
            memory.internal_slice(callee_local, 8).unwrap(),
            &[1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert!(memory
            .internal_slice(callee_frame_base + 8, callee_frame_bytes as usize - 8)
            .unwrap()
            .iter()
            .all(|b| *b == 0));

        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("get_local"),
            StepOutcome::Continue
        );
        assert_eq!(state.stack, vec![u64::from(callee_local)]);
        let (read_rec, write_rec) = probe
            .preview_copy_records_with(callee_local, 8, true, caller_temp, 8, true)
            .unwrap();
        let expected_return_copy =
            overlay_cost_from_record(&probe, schedule, callee_local, false, &read_rec).unwrap()
                + overlay_cost_from_record(&probe, schedule, caller_temp, true, &write_rec)
                    .unwrap()
                + bulk_copy_cost(schedule, 8).unwrap();
        let dispatch_return =
            2 * schedule.category(GasCategory::PredecodePerByte) + schedule.opcode(Opcode::Return);
        let before_return = gas.consumed();
        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
                .expect("aggregate return"),
            StepOutcome::Continue
        );
        assert_eq!(
            gas.consumed() - before_return,
            dispatch_return + expected_return_copy
        );
        assert!(state.frames.is_empty());
        assert_eq!(state.fn_index, 0);
        assert_eq!(state.pc, 6);
        assert_eq!(state.stack, vec![u64::from(caller_temp)]);
        assert_eq!(
            memory.internal_slice(caller_temp, 8).unwrap(),
            &[1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    #[test]
    fn entry_aggregate_return_charges_copy_and_cold_overlay_before_halt() {
        const PTR: u32 = 4096;
        let make_program = || {
            let mut code = Vec::new();
            op_const(&mut code, 0);
            op_none(&mut code, Opcode::Return);
            let record = record_fields_type(8, 8, vec![FieldInfo { offset: 0, ty: 0 }]);
            let functions = vec![FunctionInfo {
                code_offset: 0,
                code_len: code.len() as u32,
                param_count: 0,
                local_count: 0,
                local_bytes: 0,
                temp_bytes: 8,
                max_stack: 1,
                max_storage_depth: 0,
                return_ty: 1,
                locals: vec![],
            }];
            let mut program = multi_function_program(code, functions, vec![int_type(8, 8), record]);
            program.consts.push(u64::from(PTR));
            program
        };
        let layout = MemoryLayout {
            heap_base: 4096,
            heap_limit: 8192,
            storage_base: 8192,
            storage_limit: 12288,
            stack_base: 12288,
            stack_limit: 16384,
            ..MemoryLayout::default()
        };
        let mut memory = LinearMemory::new(16384);
        memory.set_region(4096, 4096, PageRegion::Heap).unwrap();
        memory
            .set_region(8192, 4096, PageRegion::StorageStack)
            .unwrap();
        memory.set_region(12288, 4096, PageRegion::Stack).unwrap();
        let schedule = GasSchedule::v1();

        let read_rec = memory.internal_preview_read(PTR, 8).unwrap();
        let expected_overlay =
            overlay_cost_from_record(&memory, schedule, PTR, false, &read_rec).unwrap();
        let expected_copy = bulk_copy_cost(schedule, 8).unwrap();
        let dispatch_return =
            2 * schedule.category(GasCategory::PredecodePerByte) + schedule.opcode(Opcode::Return);

        let mut state = VmState::new(make_program(), 0, layout).expect("state");
        let mut gas = GasMeter::new(1_000_000);
        let mut syscalls = TestSyscallHandler::new();
        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("push const"),
            StepOutcome::Continue
        );
        assert_eq!(state.stack, vec![u64::from(PTR)]);
        let before_return = gas.consumed();
        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
                .expect("entry aggregate return"),
            StepOutcome::Halted(ExitReason::Return(u64::from(PTR)))
        );
        assert_eq!(
            gas.consumed() - before_return,
            dispatch_return + expected_overlay + expected_copy
        );

        // Insufficient gas for the copy-out charge traps before halting.
        let mut state = VmState::new(make_program(), 0, layout).expect("state");
        state.pc = 6;
        state.stack.push(u64::from(PTR));
        let mut gas = GasMeter::new(dispatch_return);
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("copy-out gas");
        assert_eq!(err.code(), ErrorCode::OutOfGas);
        assert_eq!(state.halted, None);
    }

    #[test]
    fn alloc_and_free_storage_use_lifo_arena() {
        let mut ref_ty = scalar_u64_type();
        ref_ty.kind = vm_spec::bytecode::TypeKind::Ref;
        ref_ty.size = 4;
        ref_ty.align = 4;
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::AllocStorage.to_u16());
        enc_u32(&mut code, 0);
        enc_u32(&mut code, 0);
        enc_u16(&mut code, Opcode::FreeStorage.to_u16());
        op_const(&mut code, 0);
        op_none(&mut code, Opcode::Return);
        let locals = alloc_vec(&[LocalInfo {
            offset: 0,
            size: 8,
            ty: 1,
        }]);
        let mut program = program_with(
            code,
            alloc_vec(&[7]),
            alloc_vec(&[scalar_u64_type(), ref_ty]),
            locals,
        );
        program.functions[0].max_storage_depth = 1;
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(16384);
        memory
            .set_region(4096, 4096, PageRegion::StorageStack)
            .expect("storage region");
        let layout = MemoryLayout {
            storage_base: 4096,
            storage_limit: 8192,
            stack_base: 8192,
            stack_limit: 12288,
            ..test_layout()
        };
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, layout).expect("state");
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(7));
        assert_eq!(state.locals[0], 4096);
        assert!(state.storage_marks.is_empty());
        assert_eq!(state.storage_arena.cursor(), 4096);

        // FREE_STORAGE without a live block traps deterministically.
        let mut underflow = Vec::new();
        enc_u16(&mut underflow, Opcode::FreeStorage.to_u16());
        op_const(&mut underflow, 0);
        op_none(&mut underflow, Opcode::Return);
        let program = program_with(
            underflow,
            alloc_vec(&[7]),
            alloc_vec(&[scalar_u64_type()]),
            Vec::new(),
        );
        let mut memory = LinearMemory::new(16384);
        memory
            .set_region(4096, 4096, PageRegion::StorageStack)
            .expect("storage region");
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, layout).expect("state");
        let err = run_steps(&mut state, &mut memory, &mut gas, schedule).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InternalError);
    }

    #[test]
    fn get_local_set_local_scalar() {
        let mut code = Vec::new();
        op_const(&mut code, 0); // 42
        op_local(&mut code, Opcode::SetLocal, 0);
        op_local(&mut code, Opcode::GetLocal, 0);
        op_local(&mut code, Opcode::SetLocal, 1);
        op_local(&mut code, Opcode::GetLocal, 1);
        op_none(&mut code, Opcode::Return);
        let locals = alloc_vec2(
            LocalInfo {
                offset: 0,
                size: 8,
                ty: 0,
            },
            LocalInfo {
                offset: 8,
                size: 8,
                ty: 0,
            },
        );
        let types = alloc_vec(&[scalar_u64_type()]);
        let program = program_with(code, alloc_vec(&[42]), types, locals);
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Stack)
            .expect("stack region");
        let layout = MemoryLayout {
            stack_base: 0,
            stack_limit: 4096,
            ..MemoryLayout::default()
        };
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, layout).expect("state");
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(42));
        assert_eq!(state.locals, alloc_vec(&[42, 42]));
    }

    #[test]
    fn aggregate_copy_overlay_cold_warm_and_out_of_gas() {
        for (warm, budget, expected_cost, succeeds) in [
            (false, 1_000, 131, true),
            (true, 1_000, 15, true),
            (false, 128, 7, false),
            (true, 12, 7, false),
        ] {
            let mut code = Vec::new();
            op_local(&mut code, Opcode::SetLocal, 0);
            let program = program_with(
                code,
                Vec::new(),
                alloc_vec(&[record_type(8)]),
                alloc_vec(&[LocalInfo {
                    offset: 0,
                    size: 8,
                    ty: 0,
                }]),
            );
            let mut memory = LinearMemory::new(8192);
            memory.set_region(4096, 4096, PageRegion::Stack).unwrap();
            memory.write_u64(0, 42).unwrap();
            let layout = MemoryLayout {
                stack_base: 4096,
                stack_limit: 8192,
                ..MemoryLayout::default()
            };
            let mut state = VmState::new(program, 0, layout).unwrap();
            state.stack.push(0);
            if warm {
                memory.record_read(0, 8).unwrap();
                memory.internal_record_write(4096, 8).unwrap();
            }
            let state_before = state.clone();
            let memory_before = memory.clone();
            let mut gas = GasMeter::new(budget);
            let result = step(
                &mut state,
                &mut memory,
                &mut vm_syscalls::NullSyscallHandler,
                &mut gas,
                GasSchedule::v1(),
            );
            if succeeds {
                assert_eq!(result, Ok(StepOutcome::Continue));
                assert_eq!(
                    memory.internal_slice(4096, 8).unwrap(),
                    42u64.to_le_bytes().to_vec()
                );
                assert!(state.stack.is_empty());
                assert!(memory.is_warm(0));
                assert!(memory.is_warm(1));
                assert!(memory.is_dirty(1));
                assert!(!memory.is_dirty(0));
            } else {
                assert_eq!(result.unwrap_err().code(), ErrorCode::OutOfGas);
                assert_eq!(state.stack, state_before.stack);
                assert_eq!(state, state_before);
                assert_eq!(memory, memory_before);
                assert!(!memory.is_dirty(0));
                assert_eq!(
                    memory.internal_slice(4096, 8).unwrap(),
                    0u64.to_le_bytes().to_vec()
                );
                assert_eq!(memory.is_warm(0), warm);
                assert_eq!(memory.is_warm(1), warm);
                assert_eq!(memory.is_dirty(1), warm);
            }
            assert_eq!(gas.consumed(), expected_cost);
        }
    }

    #[test]
    fn aggregate_copy_charges_each_page_and_boundary() {
        let size = 4097;
        let program = program_with(
            Vec::new(),
            Vec::new(),
            alloc_vec(&[record_type(size)]),
            alloc_vec(&[LocalInfo {
                offset: 0,
                size,
                ty: 0,
            }]),
        );
        let mut memory = LinearMemory::new(16384);
        memory.set_region(8192, 8192, PageRegion::Stack).unwrap();
        memory.write_u8(4096, 42).unwrap();
        let layout = MemoryLayout {
            stack_base: 8192,
            stack_limit: 16384,
            ..MemoryLayout::default()
        };
        let mut state = VmState::new(program, 0, layout).unwrap();
        state.stack.push(0);
        let mut gas = GasMeter::new(1000);
        exec_set_local(&mut state, &mut memory, 0, &mut gas, GasSchedule::v1()).unwrap();
        assert_eq!(gas.consumed(), 498); // read 114 + write 126 + copy 258
        assert_eq!(memory.internal_slice(12288, 1).unwrap(), alloc_vec(&[42]));
        for page in 0..4 {
            assert!(memory.is_warm(page));
            assert_eq!(memory.is_dirty(page), page >= 2);
        }
    }

    #[test]
    fn aggregate_copy_overlap_and_zero_size() {
        for size in [0, 8] {
            let program = program_with(
                Vec::new(),
                Vec::new(),
                alloc_vec(&[record_type(size)]),
                alloc_vec(&[LocalInfo {
                    offset: if size == 0 { 0 } else { 8 },
                    size,
                    ty: 0,
                }]),
            );
            let mut memory = LinearMemory::new(8192);
            memory
                .set_region(0, 4096, PageRegion::StorageStack)
                .unwrap();
            memory.set_region(4096, 4096, PageRegion::Stack).unwrap();
            let src: GuestAddr = if size == 0 { 0 } else { 4100 };
            memory
                .internal_copy_into(src, &[1, 2, 3, 4, 5, 6, 7, 8])
                .unwrap();
            let layout = MemoryLayout {
                stack_base: 4096,
                stack_limit: 8192,
                ..MemoryLayout::default()
            };
            let mut state = VmState::new(program, 0, layout).unwrap();
            state
                .stack
                .push(if size == 0 { u64::MAX } else { src as u64 });
            let mut gas = GasMeter::new(200);
            exec_set_local(&mut state, &mut memory, 0, &mut gas, GasSchedule::v1()).unwrap();
            assert!(state.stack.is_empty());
            if size == 0 {
                assert_eq!(
                    memory.internal_slice(0, 8).unwrap(),
                    &[1, 2, 3, 4, 5, 6, 7, 8]
                );
                assert_eq!(gas.consumed(), 0);
                assert!(!memory.is_warm(0));
            } else {
                // Local at 4096+8=4104 overlaps source 4100..4108; memmove
                // keeps the original prefix 1..4 before the shifted copy.
                assert_eq!(
                    memory.internal_slice(4100, 12).unwrap(),
                    &[1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8]
                );
                assert_eq!(memory.internal_slice(4112, 1).unwrap()[0], 0);
                assert_eq!(gas.consumed(), 70);
                assert!(memory.is_warm(1));
                assert!(memory.is_dirty(1));
            }
        }
    }

    #[test]
    fn address_zero_is_executable_readable_and_write_rejected_in_exec() {
        let mut memory = LinearMemory::new(8192);
        memory.write_u32(0, 0x1122_3344).expect("preload");
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("exec");
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let types = alloc_vec(&[int_type(4, 4)]);
        let schedule = GasSchedule::v1();

        let mut code = Vec::new();
        op_place(&mut code, Opcode::Load, OperandRef::Const(0), 0, &[]);
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[0]), types.clone(), Vec::new());
        let mut state = VmState::new(program, 0, layout).expect("state");
        let mut gas = GasMeter::new(1_000_000);
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(0x1122_3344));

        let mut code = Vec::new();
        op_const(&mut code, 1);
        op_place(&mut code, Opcode::Store, OperandRef::Const(0), 0, &[]);
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[0, 7]), types, Vec::new());
        let mut state = VmState::new(program, 0, layout).expect("state");
        let mut gas = GasMeter::new(1_000_000);
        let err =
            run_steps(&mut state, &mut memory, &mut gas, schedule).expect_err("write rejected");
        assert_eq!(err.code(), ErrorCode::AccessViolation);
        assert_eq!(memory.read_u32(0), Ok(0x1122_3344));
    }

    #[test]
    fn zero_size_load_and_store_skip_memory_access_and_region_checks() {
        let types = alloc_vec(&[unit_type(), record_fields_type(0, 8, Vec::new())]);
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut memory = LinearMemory::new(8192);
        memory.write_u8(0, 0xAA).expect("preload");
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("exec");
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");

        for addr in [0u32, 8192, u32::MAX] {
            let (load_result, load_state, load_gas) = step_place(
                Opcode::Load,
                types.clone(),
                alloc_vec(&[addr as Word]),
                OperandRef::Const(0),
                0,
                &[],
                None,
                &mut memory,
                layout,
                1_000_000,
            );
            assert_eq!(load_result.expect("unit load"), StepOutcome::Continue);
            assert_eq!(load_state.stack, alloc_vec(&[0]));
            assert_eq!(load_gas.consumed(), 15); // load(2) + 13-byte PlaceEnc predecode
            assert!(!memory.is_warm(memory.logical_page(addr)));

            let (store_result, store_state, store_gas) = step_place(
                Opcode::Store,
                types.clone(),
                alloc_vec(&[addr as Word]),
                OperandRef::Const(0),
                0,
                &[],
                Some(u64::MAX),
                &mut memory,
                layout,
                1_000_000,
            );
            assert_eq!(store_result.expect("unit store"), StepOutcome::Continue);
            assert!(store_state.stack.is_empty());
            assert_eq!(store_gas.consumed(), 15);
            assert!(!memory.is_warm(memory.logical_page(addr)));
            assert!(!memory.is_dirty(memory.logical_page(addr)));
        }

        // An empty, unaligned, read-only aggregate address: still no access, no
        // alignment fault, and no permission fault.
        let addr: Word = 1;
        let (load_result, load_state, load_gas) = step_place(
            Opcode::Load,
            types.clone(),
            alloc_vec(&[addr]),
            OperandRef::Const(0),
            1,
            &[],
            None,
            &mut memory,
            layout,
            1_000_000,
        );
        assert_eq!(
            load_result.expect("empty aggregate load"),
            StepOutcome::Continue
        );
        assert_eq!(load_state.stack, alloc_vec(&[4096])); // frame_base + local_bytes
        assert_eq!(load_gas.consumed(), 15);

        let (store_result, store_state, store_gas) = step_place(
            Opcode::Store,
            types,
            alloc_vec(&[addr]),
            OperandRef::Const(0),
            1,
            &[],
            Some(0),
            &mut memory,
            layout,
            1_000_000,
        );
        assert_eq!(
            store_result.expect("empty aggregate store"),
            StepOutcome::Continue
        );
        assert!(store_state.stack.is_empty());
        assert_eq!(store_gas.consumed(), 15);
        assert_eq!(memory.read_u8(0), Ok(0xAA));
        assert!(!memory.is_warm(0));
        assert!(!memory.is_dirty(0));
    }

    #[test]
    fn zero_size_place_still_checks_pointer_arithmetic_and_bounds() {
        let unit = unit_type();
        for opcode in [Opcode::Load, Opcode::Store, Opcode::AddressOf] {
            let stack_value = if opcode == Opcode::Store {
                Some(0)
            } else {
                None
            };
            let (result, _, _) = step_place(
                opcode,
                alloc_vec(core::slice::from_ref(&unit)),
                alloc_vec(&[1u64 << 32]),
                OperandRef::Const(0),
                0,
                &[],
                stack_value,
                &mut LinearMemory::new(64),
                test_layout(),
                1_000_000,
            );
            assert_eq!(result.unwrap_err().code(), ErrorCode::BadAddress);
        }

        let rec = record_fields_type(16, 8, alloc_vec(&[FieldInfo { offset: 8, ty: 1 }]));
        let types = alloc_vec(&[rec, unit.clone()]);
        for opcode in [Opcode::Load, Opcode::Store, Opcode::AddressOf] {
            let stack_value = if opcode == Opcode::Store {
                Some(0)
            } else {
                None
            };
            let (result, _, _) = step_place(
                opcode,
                types.clone(),
                alloc_vec(&[0xFFFF_FFF8]),
                OperandRef::Const(0),
                0,
                &[Projection::Field {
                    variant: 0,
                    field: 0,
                }],
                stack_value,
                &mut LinearMemory::new(64),
                test_layout(),
                1_000_000,
            );
            assert_eq!(result.unwrap_err().code(), ErrorCode::BadAddress);
        }

        let array = array_type(1, 2, 0, 0, 1);
        let types = alloc_vec(&[array, unit]);
        for opcode in [Opcode::Load, Opcode::Store, Opcode::AddressOf] {
            let stack_value = if opcode == Opcode::Store {
                Some(0)
            } else {
                None
            };
            let (result, _, _) = step_place(
                opcode,
                types.clone(),
                alloc_vec(&[0, 2]),
                OperandRef::Const(0),
                0,
                &[Projection::Element(OperandRef::Const(1))],
                stack_value,
                &mut LinearMemory::new(64),
                test_layout(),
                1_000_000,
            );
            assert_eq!(result.unwrap_err().code(), ErrorCode::OutOfBounds);
        }

        // A valid zero-size element access has delta 0 and succeeds.
        let (result, state, gas) = step_place(
            Opcode::Load,
            types,
            alloc_vec(&[0, 1]),
            OperandRef::Const(0),
            0,
            &[Projection::Element(OperandRef::Const(1))],
            None,
            &mut LinearMemory::new(64),
            test_layout(),
            1_000_000,
        );
        assert_eq!(
            result.expect("zero-size element load"),
            StepOutcome::Continue
        );
        assert_eq!(state.stack, alloc_vec(&[0]));
        assert_eq!(gas.consumed(), 21); // load(2) + 19-byte instruction predecode
    }

    #[test]
    fn address_of_returns_computed_address_without_alignment_or_region_checks() {
        let types = alloc_vec(&[
            int_type(4, 4),
            record_fields_type(8, 4, alloc_vec(&[FieldInfo { offset: 4, ty: 0 }])),
        ]);
        let mut memory = LinearMemory::new(8192);
        memory.write_u32(0, 0x1122_3344).expect("preload");
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("exec");
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };

        for addr in [0u64, 1, 8192, u32::MAX as u64] {
            let (result, state, gas) = step_place(
                Opcode::AddressOf,
                types.clone(),
                alloc_vec(&[addr]),
                OperandRef::Const(0),
                0,
                &[],
                None,
                &mut memory,
                layout,
                1_000_000,
            );
            assert_eq!(result.expect("address_of"), StepOutcome::Continue);
            assert_eq!(state.stack, alloc_vec(&[addr]));
            assert_eq!(gas.consumed(), 14); // address_of(1) + 13-byte PlaceEnc
            assert!(!memory.is_warm(memory.logical_page(addr as u32)));
        }

        // Projection result is unaligned (1 + 4 = 5) yet returned unchanged.
        let (result, state, gas) = step_place(
            Opcode::AddressOf,
            types,
            alloc_vec(&[1]),
            OperandRef::Const(0),
            1,
            &[Projection::Field {
                variant: 0,
                field: 0,
            }],
            None,
            &mut memory,
            layout,
            1_000_000,
        );
        assert_eq!(result.expect("address_of field"), StepOutcome::Continue);
        assert_eq!(state.stack, alloc_vec(&[5]));
        assert_eq!(gas.consumed(), 23);
        assert_eq!(memory.read_u32(0), Ok(0x1122_3344));
        assert!(!memory.is_warm(0));
    }

    #[test]
    fn address_of_projection_faults_preserve_out_of_bounds_and_bad_address() {
        let types = alloc_vec(&[
            record_fields_type(8, 4, alloc_vec(&[FieldInfo { offset: 0, ty: 2 }])),
            array_type(2, 2, 4, 8, 4),
            int_type(4, 4),
            record_fields_type(16, 8, alloc_vec(&[FieldInfo { offset: 8, ty: 2 }])),
            unit_type(),
        ]);
        let check =
            |consts: Vec<Word>, ty: u32, projections: &[Projection], expected: ErrorCode| {
                let (result, _, _) = step_place(
                    Opcode::AddressOf,
                    types.clone(),
                    consts,
                    OperandRef::Const(0),
                    ty,
                    projections,
                    None,
                    &mut LinearMemory::new(64),
                    test_layout(),
                    1_000_000,
                );
                assert_eq!(result.unwrap_err().code(), expected);
            };

        check(
            alloc_vec(&[0]),
            0,
            &[Projection::Field {
                variant: 0,
                field: 1,
            }],
            ErrorCode::OutOfBounds,
        );
        check(
            alloc_vec(&[0]),
            0,
            &[Projection::Field {
                variant: 1,
                field: 0,
            }],
            ErrorCode::OutOfBounds,
        );
        check(
            alloc_vec(&[0, 2]),
            1,
            &[Projection::Element(OperandRef::Const(1))],
            ErrorCode::OutOfBounds,
        );
        check(
            alloc_vec(&[0, 1u64 << 32]),
            1,
            &[Projection::Element(OperandRef::Const(1))],
            ErrorCode::OutOfBounds,
        );
        let mut ok_consts = alloc_vec(&[8, 2]);
        let mut memory = LinearMemory::new(64);
        let (result, _, _) = step_place(
            Opcode::AddressOf,
            types.clone(),
            ok_consts.clone(),
            OperandRef::Const(0),
            2,
            &[Projection::Further(OperandRef::Const(1))],
            None,
            &mut memory,
            test_layout(),
            1_000_000,
        );
        assert_eq!(result.expect("positive further"), StepOutcome::Continue);
        ok_consts = alloc_vec(&[16, u64::MAX]);
        let (result, state, _) = step_place(
            Opcode::AddressOf,
            types.clone(),
            ok_consts,
            OperandRef::Const(0),
            2,
            &[Projection::Further(OperandRef::Const(1))],
            None,
            &mut memory,
            test_layout(),
            1_000_000,
        );
        assert_eq!(result.expect("negative further"), StepOutcome::Continue);
        assert_eq!(state.stack, alloc_vec(&[12]));
        for count in [0u64, u32::MAX as u64, u64::MAX] {
            let (result, state, _) = step_place(
                Opcode::AddressOf,
                types.clone(),
                alloc_vec(&[0x1234, count]),
                OperandRef::Const(0),
                4,
                &[Projection::Further(OperandRef::Const(1))],
                None,
                &mut memory,
                test_layout(),
                1_000_000,
            );
            assert_eq!(result.expect("zero-sized further"), StepOutcome::Continue);
            assert_eq!(state.stack, alloc_vec(&[0x1234]));
        }
        for (base, count, expected) in [
            (0u64, u64::MAX, ErrorCode::BadAddress),
            (0u64, 1u64 << 32, ErrorCode::BadAddress),
            (0u64, u64::MAX - (1u64 << 31), ErrorCode::BadAddress),
            (0u64, u32::MAX as u64, ErrorCode::BadAddress),
        ] {
            let (result, _, _) = step_place(
                Opcode::AddressOf,
                types.clone(),
                alloc_vec(&[base, count]),
                OperandRef::Const(0),
                2,
                &[Projection::Further(OperandRef::Const(1))],
                None,
                &mut memory,
                test_layout(),
                1_000_000,
            );
            assert_eq!(result.unwrap_err().code(), expected);
        }
        check(
            alloc_vec(&[0]),
            2,
            &[Projection::Field {
                variant: 0,
                field: 0,
            }],
            ErrorCode::OutOfBounds,
        );
        check(
            alloc_vec(&[0xFFFF_FFF8]),
            3,
            &[Projection::Field {
                variant: 0,
                field: 0,
            }],
            ErrorCode::BadAddress,
        );
        check(
            alloc_vec(&[0xFFFF_FFFC, 1]),
            2,
            &[Projection::Further(OperandRef::Const(1))],
            ErrorCode::BadAddress,
        );
        check(alloc_vec(&[1u64 << 32]), 2, &[], ErrorCode::BadAddress);
    }

    #[test]
    fn store_via_address_of_unaligned_and_unmapped_addresses_faults() {
        let types = alloc_vec(&[int_type(4, 4)]);
        let locals = alloc_vec(&[LocalInfo {
            offset: 0,
            size: 8,
            ty: 0,
        }]);
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let schedule = GasSchedule::v1();

        for (addr, expected) in [
            (1u32, ErrorCode::UnalignedAccess),
            (8192u32, ErrorCode::OutOfRegion),
        ] {
            let mut memory = LinearMemory::new(8192);
            memory
                .set_region(4096, 4096, PageRegion::Stack)
                .expect("stack");
            let mut code = Vec::new();
            op_place(&mut code, Opcode::AddressOf, OperandRef::Const(0), 0, &[]);
            op_local(&mut code, Opcode::SetLocal, 0);
            op_const(&mut code, 1);
            op_place(&mut code, Opcode::Store, OperandRef::Local(0), 0, &[]);
            op_none(&mut code, Opcode::Return);
            let program = program_with(
                code,
                alloc_vec(&[addr as Word, 7]),
                types.clone(),
                locals.clone(),
            );
            let mut state = VmState::new(program, 0, layout).expect("state");
            let mut gas = GasMeter::new(1_000_000);
            let mut syscalls = vm_syscalls::NullSyscallHandler;

            assert_eq!(
                step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
                    .expect("address_of"),
                StepOutcome::Continue
            );
            assert_eq!(state.stack, alloc_vec(&[addr as Word]));
            assert_eq!(
                step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
                    .expect("set_local"),
                StepOutcome::Continue
            );
            assert_eq!(state.locals[0], addr as Word);
            assert_eq!(
                step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
                    .expect("push value"),
                StepOutcome::Continue
            );
            let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
                .expect_err("store fault");
            assert_eq!(err.code(), expected);
            assert_eq!(memory.read_u32(1), Ok(0));
        }

        // The explicit UNALIGNED projection bypasses only the alignment check.
        let mut memory = LinearMemory::new(8192);
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let mut code = Vec::new();
        op_place(&mut code, Opcode::AddressOf, OperandRef::Const(0), 0, &[]);
        op_local(&mut code, Opcode::SetLocal, 0);
        op_const(&mut code, 1);
        op_place(
            &mut code,
            Opcode::Store,
            OperandRef::Local(0),
            0,
            &[Projection::Unaligned],
        );
        op_const(&mut code, 1);
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[1, 0x1122_3344, 0]), types, locals);
        let mut state = VmState::new(program, 0, layout).expect("state");
        let mut gas = GasMeter::new(1_000_000);
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(0x1122_3344));
        assert_eq!(memory.read_u32(1), Ok(0x1122_3344));
    }

    #[test]
    fn nonzero_place_access_at_region_end_and_address_overflow_faults() {
        let types = alloc_vec(&[int_type(4, 4)]);
        let mut memory = LinearMemory::new(4095);
        let layout = MemoryLayout {
            stack_base: 0,
            stack_limit: 4095,
            ..MemoryLayout::default()
        };
        for opcode in [Opcode::Load, Opcode::Store] {
            let stack_value = if opcode == Opcode::Store {
                Some(7)
            } else {
                None
            };
            for (addr, expected) in [
                (4092u32, ErrorCode::OutOfBounds),
                (4096u32, ErrorCode::OutOfRegion),
                (4093u32, ErrorCode::UnalignedAccess),
            ] {
                let (result, state, gas) = step_place(
                    opcode,
                    types.clone(),
                    alloc_vec(&[addr as Word]),
                    OperandRef::Const(0),
                    0,
                    &[],
                    stack_value,
                    &mut memory,
                    layout,
                    1_000_000,
                );
                assert_eq!(result.unwrap_err().code(), expected);
                assert_eq!(gas.consumed(), 15);
                assert_eq!(state.pc, 0);
                if opcode == Opcode::Store {
                    assert_eq!(state.stack, alloc_vec(&[7]));
                } else {
                    assert!(state.stack.is_empty());
                }
            }
        }
        assert_eq!(memory.read_u8(0), Ok(0));
        assert!(!memory.is_warm(0));
        assert!(!memory.is_dirty(0));
    }

    fn op_construct(code: &mut Vec<u8>, ty: u32, variant: u32) {
        enc_u16(code, Opcode::Construct.to_u16());
        enc_u32(code, ty);
        enc_u32(code, variant);
    }

    fn op_extract(code: &mut Vec<u8>, ty: u32, variant: u32, field: u32) {
        enc_u16(code, Opcode::Extract.to_u16());
        enc_u32(code, ty);
        enc_u32(code, variant);
        enc_u32(code, field);
    }

    fn op_variant_of(code: &mut Vec<u8>, ty: u32) {
        enc_u16(code, Opcode::VariantOf.to_u16());
        enc_u32(code, ty);
    }

    fn run_agg_step(
        types: Vec<TypeInfo>,
        code: Vec<u8>,
        stack: Vec<Word>,
        temp_bytes: u32,
        budget: u64,
    ) -> (
        Result<StepOutcome, VmError>,
        VmState,
        GasMeter,
        LinearMemory,
    ) {
        let mut memory = LinearMemory::new(8192);
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut program = program_with(code, vec![], types, vec![]);
        program.functions[0].temp_bytes = temp_bytes;
        let mut state = VmState::new(program, 0, layout).expect("state");
        for value in stack {
            state.stack.push(value);
        }
        let mut gas = GasMeter::new(budget);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let result = step(
            &mut state,
            &mut memory,
            &mut syscalls,
            &mut gas,
            GasSchedule::v1(),
        );
        (result, state, gas, memory)
    }

    fn aggregate_test_types() -> Vec<TypeInfo> {
        vec![
            record_fields_type(
                16,
                8,
                vec![
                    FieldInfo { offset: 0, ty: 2 },
                    FieldInfo { offset: 8, ty: 1 },
                ],
            ),
            record_fields_type(8, 8, vec![FieldInfo { offset: 0, ty: 2 }]),
            int_type(8, 8),
        ]
    }

    #[test]
    fn construct_record_writes_fields_zeroes_padding_and_charges() {
        let types = vec![
            record_fields_type(
                24,
                8,
                vec![
                    FieldInfo { offset: 0, ty: 2 },
                    FieldInfo { offset: 8, ty: 1 },
                ],
            ),
            record_fields_type(8, 8, vec![FieldInfo { offset: 0, ty: 2 }]),
            int_type(8, 8),
        ];
        let mut memory = LinearMemory::new(8192);
        memory
            .copy_into(16, &[9, 8, 7, 6, 5, 4, 3, 2])
            .expect("source");
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        memory
            .internal_copy_into(4096, &[0xAA; 24])
            .expect("prefill");
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut code = Vec::new();
        op_construct(&mut code, 0, 0);
        let code_len = code.len() as u32;
        let mut program = program_with(code, vec![], types, vec![]);
        program.functions[0].temp_bytes = 24;
        let mut state = VmState::new(program, 0, layout).expect("state");
        state.stack.push(0x0102_0304_0506_0708);
        state.stack.push(16);
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let outcome =
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("construct");
        assert_eq!(outcome, StepOutcome::Continue);
        assert_eq!(state.pc, code_len);
        assert_eq!(state.stack, vec![4096]);
        assert_eq!(
            memory.internal_slice(4096, 24).expect("temp"),
            &[8, 7, 6, 5, 4, 3, 2, 1, 9, 8, 7, 6, 5, 4, 3, 2, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert!(memory.is_warm(0) && !memory.is_dirty(0));
        assert!(memory.is_warm(1) && memory.is_dirty(1));
        let touch = schedule.category(GasCategory::PageFaultFirstTouch);
        let dirty = schedule.category(GasCategory::DirtyPageFirstWrite);
        let expected_overlay = schedule.category(GasCategory::StoreWarmStack)
            + touch
            + dirty
            + schedule.category(GasCategory::LoadColdHeapData)
            + touch;
        let zero = vm_gas::words32(24) * schedule.memory("mem_zero_per_32b").expect("zero rate");
        let copy = vm_gas::words32(8) * schedule.category(GasCategory::MemCopyPer32b);
        let item_cost = 2 * schedule.category(GasCategory::MemCopyPer32b);
        let dispatch = u64::from(code_len) * schedule.category(GasCategory::PredecodePerByte)
            + schedule.opcode(Opcode::Construct);
        assert_eq!(
            gas.consumed(),
            dispatch + expected_overlay + zero + copy + item_cost
        );
    }

    #[test]
    fn construct_copies_aggregate_sources_before_zeroing_temp() {
        let types = vec![
            record_fields_type(
                24,
                8,
                vec![
                    FieldInfo { offset: 0, ty: 2 },
                    FieldInfo { offset: 8, ty: 1 },
                ],
            ),
            record_fields_type(8, 8, vec![FieldInfo { offset: 0, ty: 2 }]),
            int_type(8, 8),
        ];
        let mut memory = LinearMemory::new(8192);
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let mut prefill = [0xAAu8; 24];
        prefill[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        memory.internal_copy_into(4096, &prefill).expect("prefill");
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut code = Vec::new();
        op_construct(&mut code, 0, 0);
        let mut program = program_with(code, vec![], types, vec![]);
        program.functions[0].temp_bytes = 24;
        let mut state = VmState::new(program, 0, layout).expect("state");
        state.stack.push(0x0102_0304_0506_0708);
        state.stack.push(4096);
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let outcome =
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("construct");
        assert_eq!(outcome, StepOutcome::Continue);
        assert_eq!(state.stack, vec![4096]);
        assert_eq!(
            memory.internal_slice(4096, 24).expect("temp"),
            &[8, 7, 6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn construct_rejects_bad_layout_indices_and_bad_sources() {
        let mut code = Vec::new();
        op_construct(&mut code, 0, 0);

        let mut bad_ty_code = Vec::new();
        op_construct(&mut bad_ty_code, 99, 0);
        let (res, state, _, _) = run_agg_step(
            aggregate_test_types(),
            bad_ty_code,
            vec![1, 16],
            16,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);
        assert_eq!(state.stack, vec![1, 16]);

        let mut code_bad_variant = Vec::new();
        op_construct(&mut code_bad_variant, 0, 1);
        let (res, _, _, _) = run_agg_step(
            aggregate_test_types(),
            code_bad_variant,
            vec![1, 16],
            16,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);

        let bad_field = record_fields_type(16, 8, vec![FieldInfo { offset: 0, ty: 99 }]);
        let (res, _, _, _) = run_agg_step(vec![bad_field], code.clone(), vec![1], 16, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);
        let bad_offset = record_fields_type(8, 8, vec![FieldInfo { offset: 4, ty: 1 }]);
        let (res, _, _, _) = run_agg_step(
            vec![bad_offset, int_type(8, 8)],
            code.clone(),
            vec![1],
            16,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);

        let (res, state, _, _) =
            run_agg_step(aggregate_test_types(), code.clone(), vec![1], 16, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::InternalError);
        assert_eq!(state.stack, vec![1]);

        let (res, _, _, _) = run_agg_step(
            aggregate_test_types(),
            code.clone(),
            vec![1, 16],
            8,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::InternalError);

        let (res, _, _, _) = run_agg_step(
            aggregate_test_types(),
            code.clone(),
            vec![1, u64::from(u32::MAX) + 1],
            16,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadAddress);
        let (res, _, _, _) = run_agg_step(
            aggregate_test_types(),
            code.clone(),
            vec![1, 8190],
            16,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::OutOfBounds);

        let mut bool_ty = int_type(1, 1);
        bool_ty.kind = vm_spec::bytecode::TypeKind::Bool;
        let bool_record = record_fields_type(1, 1, vec![FieldInfo { offset: 0, ty: 1 }]);
        let (res, _, _, _) = run_agg_step(
            vec![bool_record, bool_ty],
            code.clone(),
            vec![2],
            1,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::InvalidOperand);

        let mut enum_ty = enum_type(8, 4, 4, 1);
        enum_ty.variants = vec![VariantInfo {
            discriminant: 0,
            fields: vec![],
        }];
        let mut bad_enum_code = Vec::new();
        op_construct(&mut bad_enum_code, 0, 1);
        let (res, _, _, _) = run_agg_step(vec![enum_ty], bad_enum_code, vec![], 8, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);
    }

    #[test]
    fn construct_out_of_gas_leaves_fields_and_temp_unchanged() {
        let types = vec![
            record_fields_type(16, 8, vec![FieldInfo { offset: 0, ty: 2 }]),
            record_fields_type(8, 8, vec![FieldInfo { offset: 0, ty: 2 }]),
            int_type(8, 8),
        ];
        let mut code = Vec::new();
        op_construct(&mut code, 0, 0);
        let dispatch = u64::from(code.len() as u32) + 4;
        let (res, state, gas, memory) =
            run_agg_step(types, code.clone(), vec![1], 16, dispatch + 1);
        assert_eq!(res.unwrap_err().code(), ErrorCode::OutOfGas);
        assert_eq!(state.stack, vec![1]);
        assert_eq!(gas.consumed(), dispatch);
        assert!(!memory.is_warm(0) && !memory.is_warm(1));
    }

    #[test]
    fn construct_zero_size_aggregate_pushes_temp_without_memory_access() {
        let zero_record = record_fields_type(0, 1, vec![]);
        let mut code = Vec::new();
        op_construct(&mut code, 0, 0);
        let (res, state, gas, memory) =
            run_agg_step(vec![zero_record], code.clone(), vec![], 0, 1_000_000);
        assert_eq!(res.expect("step"), StepOutcome::Continue);
        assert_eq!(state.stack, vec![4096]);
        assert!(!memory.is_warm(0) && !memory.is_warm(1));
        let schedule = GasSchedule::v1();
        let dispatch = u64::from(code.len() as u32)
            * schedule.category(GasCategory::PredecodePerByte)
            + schedule.opcode(Opcode::Construct);
        assert_eq!(gas.consumed(), dispatch);

        // Zero-size fields still pay the per-field loop overhead.
        let unit_fields = record_fields_type(
            0,
            1,
            vec![
                FieldInfo { offset: 0, ty: 1 },
                FieldInfo { offset: 0, ty: 1 },
            ],
        );
        let (res, state, gas, memory) = run_agg_step(
            vec![unit_fields, unit_type()],
            code,
            alloc_vec(&[0, 0]),
            0,
            1_000_000,
        );
        assert_eq!(res.expect("zero-size fields"), StepOutcome::Continue);
        assert_eq!(state.stack, vec![4096]);
        assert!(!memory.is_warm(0) && !memory.is_warm(1));
        assert_eq!(
            gas.consumed(),
            dispatch + 2 * schedule.category(GasCategory::MemCopyPer32b)
        );
    }

    #[test]
    fn extract_scalar_and_aggregate_fields() {
        let types = aggregate_test_types();
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let schedule = GasSchedule::v1();
        let mut syscalls = vm_syscalls::NullSyscallHandler;

        let mut scalar_code = Vec::new();
        op_extract(&mut scalar_code, 0, 0, 0);
        let mut preloaded = LinearMemory::new(8192);
        preloaded
            .copy_into(32, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])
            .expect("block");
        preloaded
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let mut program = program_with(scalar_code, vec![], types.clone(), vec![]);
        program.functions[0].temp_bytes = 8;
        let mut state = VmState::new(program, 0, layout).expect("state");
        state.stack.push(32);
        let mut gas = GasMeter::new(1_000_000);
        step(
            &mut state,
            &mut preloaded,
            &mut syscalls,
            &mut gas,
            schedule,
        )
        .expect("extract scalar");
        assert_eq!(state.stack, vec![0x0807_0605_0403_0201]);
        assert!(preloaded.is_warm(0) && !preloaded.is_dirty(0));

        let mut agg_code = Vec::new();
        op_extract(&mut agg_code, 0, 0, 1);
        let mut memory = LinearMemory::new(8192);
        memory
            .copy_into(32, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])
            .expect("block");
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let mut program = program_with(agg_code, vec![], types, vec![]);
        program.functions[0].temp_bytes = 8;
        let mut state = VmState::new(program, 0, layout).expect("state");
        state.stack.push(32);
        let mut gas = GasMeter::new(1_000_000);
        step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect("extract aggregate");
        assert_eq!(state.stack, vec![4096]);
        assert_eq!(
            memory.internal_slice(4096, 8).expect("temp"),
            &[9, 10, 11, 12, 13, 14, 15, 16]
        );
        assert!(memory.is_warm(0) && memory.is_warm(1));
        assert!(memory.is_dirty(1));
    }

    #[test]
    fn extract_rejects_bad_layout_pointers_and_noncanonical_bool() {
        let types = aggregate_test_types();

        let mut bad_ty = Vec::new();
        op_extract(&mut bad_ty, 99, 0, 0);
        let (res, _, _, _) = run_agg_step(types.clone(), bad_ty, vec![32], 8, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);

        let mut bad_variant = Vec::new();
        op_extract(&mut bad_variant, 0, 1, 0);
        let (res, _, _, _) = run_agg_step(types.clone(), bad_variant, vec![32], 8, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);

        let mut bad_field = Vec::new();
        op_extract(&mut bad_field, 0, 0, 2);
        let (res, _, _, _) = run_agg_step(types.clone(), bad_field, vec![32], 8, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);

        let mut valid = Vec::new();
        op_extract(&mut valid, 0, 0, 0);
        let (res, _, _, _) = run_agg_step(
            types.clone(),
            valid.clone(),
            vec![u64::from(u32::MAX) + 1],
            8,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadAddress);
        let (res, _, _, _) = run_agg_step(types.clone(), valid.clone(), vec![33], 8, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::UnalignedAccess);
        let (res, _, _, _) = run_agg_step(types.clone(), valid, vec![8184], 8, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::OutOfBounds);

        let mut bool_ty = int_type(1, 1);
        bool_ty.kind = vm_spec::bytecode::TypeKind::Bool;
        let bool_record = record_fields_type(1, 1, vec![FieldInfo { offset: 0, ty: 1 }]);
        let mut code = Vec::new();
        op_extract(&mut code, 0, 0, 0);
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut memory = LinearMemory::new(8192);
        memory.copy_into(32, &[2]).expect("bool byte");
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let program = program_with(code, vec![], vec![bool_record, bool_ty], vec![]);
        let mut state = VmState::new(program, 0, layout).expect("state");
        state.stack.push(32);
        let mut gas = GasMeter::new(1_000_000);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let err = step(
            &mut state,
            &mut memory,
            &mut syscalls,
            &mut gas,
            GasSchedule::v1(),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidOperand);
    }

    #[test]
    fn eight_byte_enum_tags_construct_and_variant_of_cover_widening() {
        let discriminant = (1u64 << 40) + 3;
        let mut enum_ty = enum_type(16, 8, 8, 8);
        enum_ty.variants = vec![
            VariantInfo {
                discriminant: 0,
                fields: vec![],
            },
            VariantInfo {
                discriminant,
                fields: vec![FieldInfo { offset: 0, ty: 1 }],
            },
        ];

        // CONSTRUCT variant 1 writes payload at 0..8 and the full 64-bit tag at 8..16.
        let mut code = Vec::new();
        op_construct(&mut code, 0, 1);
        let (result, state, _, memory) = run_agg_step(
            alloc_vec(&[enum_ty.clone(), int_type(8, 8)]),
            code,
            alloc_vec(&[0x0102_0304_0506_0708]),
            16,
            1_000_000,
        );
        assert_eq!(
            result.expect("construct tagged enum"),
            StepOutcome::Continue
        );
        assert_eq!(state.stack, alloc_vec(&[4096]));
        let bytes = memory.internal_slice(4096, 16).expect("enum temp");
        assert_eq!(&bytes[..8], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(&bytes[8..], &discriminant.to_le_bytes());

        // VARIANT_OF reads the 64-bit tag and zero-extends it.
        let mut variant_code = Vec::new();
        op_variant_of(&mut variant_code, 0);
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut memory = LinearMemory::new(8192);
        memory
            .copy_into(24, &discriminant.to_le_bytes())
            .expect("tag bytes");
        let mut program = program_with(
            variant_code,
            vec![],
            alloc_vec(&[enum_ty, int_type(8, 8)]),
            vec![],
        );
        program.functions[0].temp_bytes = 0;
        let mut state = VmState::new(program, 0, layout).expect("state");
        state.stack.push(16);
        let mut gas = GasMeter::new(1_000_000);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        step(
            &mut state,
            &mut memory,
            &mut syscalls,
            &mut gas,
            GasSchedule::v1(),
        )
        .expect("variant_of 64-bit tag");
        assert_eq!(state.stack, alloc_vec(&[discriminant]));
    }

    #[test]
    fn variant_of_enum_reads_tag_and_checks_layout_and_pointer() {
        let mut enum_ty = enum_type(8, 4, 4, 1);
        enum_ty.variants = vec![
            VariantInfo {
                discriminant: 0,
                fields: vec![],
            },
            VariantInfo {
                discriminant: 2,
                fields: vec![],
            },
        ];
        let mut code = Vec::new();
        op_variant_of(&mut code, 0);
        let code_len = code.len() as u32;
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut memory = LinearMemory::new(8192);
        memory.write_u8(20, 2).expect("tag");
        let mut program = program_with(code, vec![], vec![enum_ty.clone()], vec![]);
        program.functions[0].temp_bytes = 0;
        let mut state = VmState::new(program, 0, layout).expect("state");
        state.stack.push(16);
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("variant_of");
        assert_eq!(state.pc, code_len);
        assert_eq!(state.stack, vec![2]);
        assert!(memory.is_warm(0) && !memory.is_dirty(0));
        let dispatch = u64::from(code_len) * schedule.category(GasCategory::PredecodePerByte)
            + schedule.opcode(Opcode::VariantOf);
        let expected = dispatch
            + schedule.category(GasCategory::LoadColdHeapData)
            + schedule.category(GasCategory::PageFaultFirstTouch);
        assert_eq!(gas.consumed(), expected);

        let mut bad_ty = Vec::new();
        op_variant_of(&mut bad_ty, 99);
        let (res, _, _, _) = run_agg_step(vec![enum_ty.clone()], bad_ty, vec![16], 0, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);

        let mut non_enum = Vec::new();
        op_variant_of(&mut non_enum, 0);
        let (res, _, _, _) = run_agg_step(
            vec![int_type(8, 8)],
            non_enum.clone(),
            vec![16],
            0,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);

        let mut bad_tag_size = enum_type(8, 4, 4, 3);
        bad_tag_size.variants = vec![VariantInfo {
            discriminant: 0,
            fields: vec![],
        }];
        let (res, _, _, _) =
            run_agg_step(vec![bad_tag_size], non_enum.clone(), vec![16], 0, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);

        let mut bad_tag_offset = enum_type(8, 4, 6, 4);
        bad_tag_offset.variants = vec![VariantInfo {
            discriminant: 0,
            fields: vec![],
        }];
        let (res, _, _, _) = run_agg_step(
            vec![bad_tag_offset],
            non_enum.clone(),
            vec![16],
            0,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadLayout);

        let (res, _, _, _) = run_agg_step(
            vec![enum_ty.clone()],
            non_enum.clone(),
            vec![u64::from(u32::MAX) + 1],
            0,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::BadAddress);
        let (res, _, _, _) = run_agg_step(
            vec![enum_ty.clone()],
            non_enum.clone(),
            vec![17],
            0,
            1_000_000,
        );
        assert_eq!(res.unwrap_err().code(), ErrorCode::UnalignedAccess);
        let (res, _, _, _) = run_agg_step(vec![enum_ty], non_enum, vec![8188], 0, 1_000_000);
        assert_eq!(res.unwrap_err().code(), ErrorCode::OutOfRegion);

        let mut tagless = enum_type(0, 1, 0, 0);
        tagless.variants = vec![VariantInfo {
            discriminant: 0,
            fields: vec![],
        }];
        let mut tagless_code = Vec::new();
        op_variant_of(&mut tagless_code, 0);
        let (res, state, gas, memory) = run_agg_step(
            vec![tagless],
            tagless_code.clone(),
            vec![u64::MAX],
            0,
            1_000_000,
        );
        assert_eq!(res.expect("tagless"), StepOutcome::Continue);
        assert_eq!(state.stack, vec![0]);
        assert!(!memory.is_warm(0) && !memory.is_warm(1));
        let dispatch = u64::from(tagless_code.len() as u32)
            * GasSchedule::v1().category(GasCategory::PredecodePerByte)
            + GasSchedule::v1().opcode(Opcode::VariantOf);
        assert_eq!(gas.consumed(), dispatch);
    }

    #[test]
    fn load_and_store_aggregate_round_trip() {
        let types = alloc_vec(&[
            record_fields_type(8, 8, alloc_vec(&[FieldInfo { offset: 0, ty: 1 }])),
            int_type(8, 8),
        ]);
        let mut memory = LinearMemory::new(8192);
        memory
            .copy_into(0, &[1, 2, 3, 4, 5, 6, 7, 8])
            .expect("preload src");
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut code = Vec::new();
        op_place(&mut code, Opcode::Load, OperandRef::Const(0), 0, &[]);
        op_place(&mut code, Opcode::Store, OperandRef::Const(1), 0, &[]);
        op_const(&mut code, 2);
        op_none(&mut code, Opcode::Return);
        let mut program = program_with(code, alloc_vec(&[0, 16, 0]), types, Vec::new());
        program.functions[0].temp_bytes = 8;
        let mut state = VmState::new(program, 0, layout).expect("state");
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(0));
        assert_eq!(memory.slice(16, 8).expect("dst"), &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            memory.internal_slice(4096, 8).expect("temp"),
            &[1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert!(memory.is_warm(0));
        assert!(memory.is_warm(1));
        assert!(memory.is_dirty(0));
        assert!(memory.is_dirty(1));
    }

    #[test]
    fn variant_at_reads_tag_and_prices_overlay() {
        let types = alloc_vec(&[enum_type(8, 4, 4, 1)]);
        let mut memory = LinearMemory::new(8192);
        memory.write_u8(16 + 4, 2).expect("preload tag");
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("data");
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut code = Vec::new();
        op_place(&mut code, Opcode::VariantAt, OperandRef::Const(0), 0, &[]);
        let code_len = code.len() as u32;
        let program = program_with(code, alloc_vec(&[16]), types, Vec::new());
        let mut state = VmState::new(program, 0, layout).expect("state");
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let outcome =
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("variant_at");
        assert_eq!(outcome, StepOutcome::Continue);
        assert_eq!(state.stack, alloc_vec(&[2]));
        assert_eq!(state.pc, code_len);
        assert!(memory.is_warm(0));
        assert!(!memory.is_dirty(0));
        assert!(gas.consumed() > 0);

        let mut state_oog = VmState::new(
            program_with(
                {
                    let mut code = Vec::new();
                    op_place(&mut code, Opcode::VariantAt, OperandRef::Const(0), 0, &[]);
                    code
                },
                alloc_vec(&[16]),
                alloc_vec(&[enum_type(8, 4, 4, 1)]),
                Vec::new(),
            ),
            0,
            layout,
        )
        .expect("state");
        let total = gas.consumed();
        let mut gas_oog = GasMeter::new(total - 1);
        let mut memory_oog = LinearMemory::new(8192);
        memory_oog
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("data");
        memory_oog
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let err = step(
            &mut state_oog,
            &mut memory_oog,
            &mut syscalls,
            &mut gas_oog,
            schedule,
        )
        .expect_err("overlay charge must fail");
        assert_eq!(err.code(), ErrorCode::OutOfGas);
        assert!(state_oog.stack.is_empty());
        assert_eq!(state_oog.pc, 0);
    }

    #[test]
    fn variant_at_rejects_wrong_kind_and_unaligned_tag() {
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut memory = LinearMemory::new(8192);
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("data");
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let schedule = GasSchedule::v1();
        let mut syscalls = vm_syscalls::NullSyscallHandler;

        let mut code = Vec::new();
        op_place(&mut code, Opcode::VariantAt, OperandRef::Const(0), 0, &[]);
        let wrong = program_with(
            code.clone(),
            alloc_vec(&[16]),
            alloc_vec(&[int_type(8, 4)]),
            Vec::new(),
        );
        let mut state = VmState::new(wrong, 0, layout).expect("state");
        let mut gas = GasMeter::new(1_000_000);
        let err =
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect_err("non-enum");
        assert_eq!(err.code(), ErrorCode::BadLayout);

        let unaligned = program_with(
            code,
            alloc_vec(&[17]),
            alloc_vec(&[enum_type(8, 8, 4, 2)]),
            Vec::new(),
        );
        let mut state = VmState::new(unaligned, 0, layout).expect("state");
        let mut gas = GasMeter::new(1_000_000);
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("unaligned tag");
        assert_eq!(err.code(), ErrorCode::UnalignedAccess);
        assert!(state.stack.is_empty());
    }

    #[test]
    fn load_bool_rejects_non_canonical_byte() {
        let bool_type = TypeInfo {
            kind: vm_spec::bytecode::TypeKind::Bool,
            flags: 0,
            size: 1,
            align: 1,
            fields: Vec::new(),
            tag_offset: 0,
            tag_size: 0,
            variants: Vec::new(),
            elem_ty: 0,
            count: 0,
            elem_stride: 0,
        };
        for byte in [0u8, 1] {
            let mut memory = LinearMemory::new(8192);
            memory.write_u8(0, byte).expect("preload");
            memory
                .set_region(0, 4096, PageRegion::ReadOnly)
                .expect("data");
            memory
                .set_region(4096, 4096, PageRegion::Stack)
                .expect("stack");
            let layout = MemoryLayout {
                stack_base: 4096,
                stack_limit: 8192,
                ..MemoryLayout::default()
            };
            let (result, state, _gas) = step_place(
                Opcode::Load,
                alloc_vec(core::slice::from_ref(&bool_type)),
                alloc_vec(&[0]),
                OperandRef::Const(0),
                0,
                &[],
                None,
                &mut memory,
                layout,
                1_000_000,
            );
            assert!(result.is_ok(), "byte {byte}");
            assert_eq!(state.stack, alloc_vec(&[byte as Word]));
        }
        for byte in [2u8, 0xFF] {
            let mut memory = LinearMemory::new(8192);
            memory.write_u8(0, byte).expect("preload");
            memory
                .set_region(0, 4096, PageRegion::ReadOnly)
                .expect("data");
            memory
                .set_region(4096, 4096, PageRegion::Stack)
                .expect("stack");
            let layout = MemoryLayout {
                stack_base: 4096,
                stack_limit: 8192,
                ..MemoryLayout::default()
            };
            let (result, _state, _gas) = step_place(
                Opcode::Load,
                alloc_vec(core::slice::from_ref(&bool_type)),
                alloc_vec(&[0]),
                OperandRef::Const(0),
                0,
                &[],
                None,
                &mut memory,
                layout,
                1_000_000,
            );
            assert_eq!(result.unwrap_err().code(), ErrorCode::InvalidOperand);
        }

        // STORE of Bool likewise refuses a non-canonical slot value.
        for (value, expected_ok) in [(2u64, false), (1, true)] {
            let mut memory = LinearMemory::new(8192);
            memory
                .set_region(4096, 4096, PageRegion::Heap)
                .expect("heap");
            let layout = MemoryLayout {
                stack_base: 4096,
                stack_limit: 8192,
                ..MemoryLayout::default()
            };
            let (result, _state, _gas) = step_place(
                Opcode::Store,
                alloc_vec(core::slice::from_ref(&bool_type)),
                alloc_vec(&[4096]),
                OperandRef::Const(0),
                0,
                &[],
                Some(value),
                &mut memory,
                layout,
                1_000_000,
            );
            if expected_ok {
                assert!(result.is_ok());
                assert_eq!(memory.read_u8(4096), Ok(1));
            } else {
                assert_eq!(result.unwrap_err().code(), ErrorCode::InvalidOperand);
                assert_eq!(memory.read_u8(4096), Ok(0));
            }
        }
    }

    #[test]
    fn get_local_set_local_aggregate() {
        let mut code = Vec::new();
        op_const(&mut code, 0); // pointer 2048
        op_local(&mut code, Opcode::SetLocal, 0); // copy 8 bytes to frame_base + 0
        op_local(&mut code, Opcode::GetLocal, 0); // push frame_base address
        op_none(&mut code, Opcode::Return);
        let types = alloc_vec(&[record_type(8), scalar_u64_type()]);
        let locals = alloc_vec(&[LocalInfo {
            offset: 0,
            size: 8,
            ty: 0,
        }]);
        let program = program_with(code, alloc_vec(&[2048]), types, locals);
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Stack)
            .expect("stack region");
        memory
            .internal_copy_into(2048, &0x1122_3344_5566_7788u64.to_le_bytes())
            .expect("write src");
        let layout = MemoryLayout {
            stack_base: 1024,
            stack_limit: 4096,
            ..MemoryLayout::default()
        };
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, layout).expect("state");
        assert_eq!(state.frame_base, 1024);
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(1024));
        assert_eq!(
            memory.internal_slice(1024, 8).expect("read dst"),
            0x1122_3344_5566_7788u64.to_le_bytes().to_vec()
        );
    }

    #[test]
    fn size_of_align_of() {
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::SizeOf.to_u16());
        enc_u32(&mut code, 0);
        enc_u16(&mut code, Opcode::AlignOf.to_u16());
        enc_u32(&mut code, 0);
        op_binary(
            &mut code,
            Opcode::BinaryAdd,
            ArithType::U64,
            ArithMode::Strict,
        );
        op_none(&mut code, Opcode::Return);
        let mut ty = scalar_u64_type();
        ty.size = 16;
        ty.align = 8;
        let types = alloc_vec(&[ty]);
        let program = program_with(code, Vec::new(), types, Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(24));
    }

    #[test]
    fn abort_and_unreachable_trap() {
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);

        for (kind_code, expected) in [
            (0u8, ErrorCode::UserAbort),
            (1, ErrorCode::StackOverflow),
            (2, ErrorCode::HeapOverflow),
            (3, ErrorCode::TypeOverflow),
            (4, ErrorCode::TableOverflow),
        ] {
            let mut code = Vec::new();
            enc_u16(&mut code, Opcode::Abort.to_u16());
            code.push(kind_code);
            let program = program_with(code, Vec::new(), Vec::new(), Vec::new());
            let mut gas = GasMeter::new(1_000_000);
            let mut state = VmState::new(program, 0, test_layout()).expect("state");
            let mut syscalls = vm_syscalls::NullSyscallHandler;
            let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
                .expect_err("abort traps");
            assert_eq!(err.code(), expected);
            assert!(err.is_trap());
        }

        let mut code = Vec::new();
        op_none(&mut code, Opcode::Unreachable);
        let program = program_with(code, Vec::new(), Vec::new(), Vec::new());
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("unreachable traps");
        assert_eq!(err.code(), ErrorCode::Unreachable);
    }

    #[test]
    fn push_static_uses_readonly_base() {
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::PushStatic.to_u16());
        enc_u32(&mut code, 0);
        op_none(&mut code, Opcode::Return);
        let functions = vec![FunctionInfo {
            code_offset: 0,
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 0,
            local_bytes: 0,
            temp_bytes: 0,
            max_stack: 4,
            max_storage_depth: 0,
            return_ty: 0,
            locals: Vec::new(),
        }];
        let statics = vec![StaticInfo {
            align: 4,
            offset: 16,
            size: 4,
            bytes: alloc_vec(&[1, 2, 3, 4]),
        }];
        let program = Program {
            functions,
            types: Vec::new(),
            consts: Vec::new(),
            statics,
            code: code.clone(),
            boundaries: vec![Program::compute_boundaries(&code).expect("boundaries")],
        };
        let layout = MemoryLayout {
            readonly_base: 4096,
            ..test_layout()
        };
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, layout).expect("state");
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(4096 + 16));
    }

    #[test]
    fn syscall_wiring_pops_args_and_pushes_result() {
        let mask = vm_types::READ_CONTEXT_ALL_FIELDS_V1;
        let mut code = Vec::new();
        op_const(&mut code, 0); // a0 = field_mask
        op_const(&mut code, 1); // a1 = out_ptr 1024
        op_const(&mut code, 2); // a2 = out_len 313
        enc_u16(&mut code, Opcode::Syscall.to_u16());
        enc_u16(&mut code, 2u16); // READ_CONTEXT
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[mask, 1024, 313]), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Heap)
            .expect("heap region");
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        let mut syscalls = TestSyscallHandler::new();
        syscalls.context.predecessor_account_id = AccountIdV1::from_bytes(b"bob").expect("valid");
        syscalls.context.signer_account_id = AccountIdV1::from_bytes(b"alice").expect("valid");
        syscalls.context.current_account_id =
            AccountIdV1::from_bytes(b"contract.near").expect("valid");
        let mut n = 0u32;
        let mut reason = None;
        while n < 100 {
            match step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("step") {
                StepOutcome::Continue => n += 1,
                StepOutcome::Halted(r) => {
                    reason = Some(r);
                    break;
                }
            }
        }
        let reason = reason.expect("halted");
        assert_eq!(syscalls.calls, 1);
        assert_eq!(syscalls.last_id, Some(2 as SyscallId));
        assert_eq!(syscalls.last_arg_count, 3);
        assert_eq!(syscalls.last_args[0], mask);
        assert_eq!(syscalls.last_args[1], 1024);
        assert_eq!(syscalls.last_args[2], 313);
        assert_eq!(
            reason,
            ExitReason::Return(syscalls.context.borsh_len() as Word)
        );
    }

    #[test]
    fn tight_gas_faulting_load_store_syscall_preserve_fault_precedence() {
        let types = alloc_vec(&[int_type(8, 8)]);

        // LOAD from a Null region faults 300 even when only the dispatch charge is affordable.
        let mut ample_memory = LinearMemory::new(4096);
        ample_memory
            .set_region(0, 4096, PageRegion::Null)
            .expect("null");
        let (ample_res, _, ample_gas) = step_place(
            Opcode::Load,
            types.clone(),
            alloc_vec(&[0]),
            OperandRef::Const(0),
            0,
            &[],
            None,
            &mut ample_memory,
            test_layout(),
            1_000_000,
        );
        assert_eq!(ample_res.unwrap_err().code(), ErrorCode::OutOfRegion);
        let dispatch = ample_gas.consumed();
        let mut tight_memory = LinearMemory::new(4096);
        tight_memory
            .set_region(0, 4096, PageRegion::Null)
            .expect("null");
        let (tight_res, tight_state, tight_gas) = step_place(
            Opcode::Load,
            types.clone(),
            alloc_vec(&[0]),
            OperandRef::Const(0),
            0,
            &[],
            None,
            &mut tight_memory,
            test_layout(),
            dispatch,
        );
        assert_eq!(tight_res.unwrap_err().code(), ErrorCode::OutOfRegion);
        assert_eq!(tight_gas.consumed(), dispatch);
        assert!(tight_state.stack.is_empty());

        // STORE to the same faulting address keeps the operand and dispatch gas.
        let mut ample_memory = LinearMemory::new(4096);
        ample_memory
            .set_region(0, 4096, PageRegion::Null)
            .expect("null");
        let (ample_res, ample_state, ample_gas) = step_place(
            Opcode::Store,
            types.clone(),
            alloc_vec(&[0]),
            OperandRef::Const(0),
            0,
            &[],
            Some(7),
            &mut ample_memory,
            test_layout(),
            1_000_000,
        );
        assert_eq!(ample_res.unwrap_err().code(), ErrorCode::OutOfRegion);
        assert_eq!(ample_state.stack, alloc_vec(&[7]));
        assert_eq!(ample_gas.consumed(), dispatch);
        let mut tight_memory = LinearMemory::new(4096);
        tight_memory
            .set_region(0, 4096, PageRegion::Null)
            .expect("null");
        let (tight_res, tight_state, tight_gas) = step_place(
            Opcode::Store,
            types.clone(),
            alloc_vec(&[0]),
            OperandRef::Const(0),
            0,
            &[],
            Some(7),
            &mut tight_memory,
            test_layout(),
            dispatch,
        );
        assert_eq!(tight_res.unwrap_err().code(), ErrorCode::OutOfRegion);
        assert_eq!(tight_state.stack, alloc_vec(&[7]));
        assert_eq!(tight_gas.consumed(), dispatch);

        // SYSCALL argument validation (501) also precedes the syscall charge.
        let mut syscall_code = Vec::new();
        enc_u16(&mut syscall_code, Opcode::Syscall.to_u16());
        enc_u16(&mut syscall_code, 2u16); // READ_CONTEXT
        let program = program_with(syscall_code, Vec::new(), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(4096);
        let mut state = VmState::new(program.clone(), 0, test_layout()).expect("state");
        state.stack.extend_from_slice(&[0, 0, 1025]);
        let mut syscalls = TestSyscallHandler::new();
        let mut ample_gas = GasMeter::new(1_000_000);
        let ample_err = step(
            &mut state,
            &mut memory,
            &mut syscalls,
            &mut ample_gas,
            schedule,
        )
        .expect_err("ample syscall fault");
        assert_eq!(ample_err.code(), ErrorCode::BadSyscallArgument);
        let dispatch = ample_gas.consumed();
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        state.stack.extend_from_slice(&[0, 0, 1025]);
        let mut syscalls = TestSyscallHandler::new();
        let mut tight_gas = GasMeter::new(dispatch);
        let tight_err = step(
            &mut state,
            &mut memory,
            &mut syscalls,
            &mut tight_gas,
            schedule,
        )
        .expect_err("tight syscall fault");
        assert_eq!(tight_err.code(), ErrorCode::BadSyscallArgument);
        assert_eq!(tight_gas.consumed(), dispatch);
    }

    #[test]
    fn syscall_rejects_unassigned_id() {
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::Syscall.to_u16());
        enc_u16(&mut code, 12u16);
        let mut syscalls = TestSyscallHandler::new();
        // NOTE: the opcode cost is charged first, then IllegalSyscall traps.
        let (result, _, _) = run_single_step(code, Vec::new(), 1_000_000, &mut syscalls);
        let err = result.expect_err("illegal syscall");
        assert_eq!(err.code(), ErrorCode::IllegalSyscall);
        assert_eq!(syscalls.calls, 0);
    }

    #[test]
    fn call_depth_and_frame_bytes_abort_with_stack_overflow() {
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::Call.to_u16());
        enc_u32(&mut code, 1);
        op_none(&mut code, Opcode::Return);
        let f0_len = code.len() as u32;
        enc_u16(&mut code, Opcode::Call.to_u16());
        enc_u32(&mut code, 1);
        op_none(&mut code, Opcode::Return);
        let f1_len = code.len() as u32 - f0_len;
        let make_recursive = || {
            let functions = vec![
                FunctionInfo {
                    code_offset: 0,
                    code_len: f0_len,
                    param_count: 0,
                    local_count: 0,
                    local_bytes: 0,
                    temp_bytes: 0,
                    max_stack: 1,
                    max_storage_depth: 0,
                    return_ty: 0,
                    locals: vec![],
                },
                FunctionInfo {
                    code_offset: f0_len,
                    code_len: f1_len,
                    param_count: 0,
                    local_count: 0,
                    local_bytes: 0,
                    temp_bytes: 0,
                    max_stack: 1,
                    max_storage_depth: 0,
                    return_ty: 0,
                    locals: vec![],
                },
            ];
            multi_function_program(code.clone(), functions, alloc_vec(&[int_type(8, 8)]))
        };
        let layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 8192,
            ..MemoryLayout::default()
        };
        let mut state = VmState::new(make_recursive(), 0, layout).expect("state");
        state.max_frames = 1;
        let mut memory = LinearMemory::new(8192);
        memory
            .set_region(4096, 4096, PageRegion::Stack)
            .expect("stack");
        let schedule = GasSchedule::v1();
        let mut gas = GasMeter::new(1_000_000);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        assert_eq!(
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("first call"),
            StepOutcome::Continue
        );
        assert_eq!(state.frames.len(), 1);
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("recursion limit");
        assert_eq!(err.code(), ErrorCode::StackOverflow);

        // A callee frame larger than the remaining Stack region also aborts 200.
        let mut short_code = Vec::new();
        enc_u16(&mut short_code, Opcode::Call.to_u16());
        enc_u32(&mut short_code, 1);
        op_none(&mut short_code, Opcode::Return);
        let short_len = short_code.len() as u32;
        op_none(&mut short_code, Opcode::Return);
        let functions = vec![
            FunctionInfo {
                code_offset: 0,
                code_len: short_len,
                param_count: 0,
                local_count: 0,
                local_bytes: 0,
                temp_bytes: 0,
                max_stack: 0,
                max_storage_depth: 0,
                return_ty: 0,
                locals: vec![],
            },
            FunctionInfo {
                code_offset: short_len,
                code_len: 2,
                param_count: 0,
                local_count: 0,
                local_bytes: 0,
                temp_bytes: 0,
                max_stack: 1,
                max_storage_depth: 0,
                return_ty: 0,
                locals: vec![],
            },
        ];
        let tight_layout = MemoryLayout {
            stack_base: 4096,
            stack_limit: 4096,
            ..MemoryLayout::default()
        };
        let program = multi_function_program(short_code, functions, alloc_vec(&[int_type(8, 8)]));
        let mut state = VmState::new(program, 0, tight_layout).expect("state");
        let mut memory = LinearMemory::new(8192);
        let mut gas = GasMeter::new(1_000_000);
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("frame bytes limit");
        assert_eq!(err.code(), ErrorCode::StackOverflow);
    }

    #[test]
    fn stack_overflow_on_overfull_operand_stack() {
        let mut code = Vec::new();
        op_const(&mut code, 0);
        op_const(&mut code, 0);
        let functions = vec![FunctionInfo {
            code_offset: 0,
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 0,
            local_bytes: 0,
            temp_bytes: 0,
            max_stack: 1,
            max_storage_depth: 0,
            return_ty: 0,
            locals: Vec::new(),
        }];
        let program = Program {
            functions,
            types: Vec::new(),
            consts: alloc_vec(&[0]),
            statics: Vec::new(),
            code: code.clone(),
            boundaries: vec![Program::compute_boundaries(&code).expect("boundaries")],
        };
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let _ =
            step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("first push");
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("second push overflows");
        assert_eq!(err.code(), ErrorCode::StackOverflow);
    }

    // ---- arithmetic unit tests (call the pure helpers directly) -----------

    fn alloc_vec<T: Clone>(items: &[T]) -> Vec<T> {
        let mut v = Vec::new();
        for item in items {
            v.push(item.clone());
        }
        v
    }

    fn alloc_vec2(a: LocalInfo, b: LocalInfo) -> Vec<LocalInfo> {
        vec![a, b]
    }

    #[test]
    fn unsigned_slot_overflow_modes() {
        for (op, left, right, wrapped, saturated) in [
            (Opcode::BinaryAdd, u64::MAX, 1, 0, u64::MAX),
            (Opcode::BinarySub, 0, 1, u64::MAX, 0),
            (Opcode::BinaryMul, u64::MAX, 2, u64::MAX - 1, u64::MAX),
        ] {
            let run = |mode| binary_result(op, ArithType::U64, mode, left, right);
            assert_eq!(run(ArithMode::Strict), Err(ErrorCode::Overflow));
            assert_eq!(run(ArithMode::Wrapping), Ok(wrapped));
            assert_eq!(run(ArithMode::Saturating), Ok(saturated));
        }
    }

    #[test]
    fn unsigned_add_modes() {
        assert_eq!(
            binary_result(
                Opcode::BinaryAdd,
                ArithType::U8,
                ArithMode::Strict,
                200,
                100
            ),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryAdd,
                ArithType::U8,
                ArithMode::Wrapping,
                200,
                100
            ),
            Ok(44)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryAdd,
                ArithType::U8,
                ArithMode::Saturating,
                200,
                100
            ),
            Ok(255)
        );
        assert_eq!(
            binary_result(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict, 5, 7),
            Ok(12)
        );
    }

    #[test]
    fn signed_add_modes() {
        assert_eq!(
            binary_result(Opcode::BinaryAdd, ArithType::I8, ArithMode::Strict, 127, 1),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryAdd,
                ArithType::I8,
                ArithMode::Wrapping,
                127,
                1
            ),
            Ok(0x80)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryAdd,
                ArithType::I8,
                ArithMode::Saturating,
                127,
                1
            ),
            Ok(127)
        );
        assert_eq!(
            binary_result(Opcode::BinaryAdd, ArithType::I8, ArithMode::Strict, 0xFF, 1),
            Ok(0)
        );
    }

    #[test]
    fn unsigned_sub_modes() {
        assert_eq!(
            binary_result(Opcode::BinarySub, ArithType::U64, ArithMode::Strict, 1, 2),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(Opcode::BinarySub, ArithType::U64, ArithMode::Wrapping, 1, 2),
            Ok(u64::MAX)
        );
        assert_eq!(
            binary_result(
                Opcode::BinarySub,
                ArithType::U64,
                ArithMode::Saturating,
                1,
                2
            ),
            Ok(0)
        );
    }

    #[test]
    fn mul_signed_and_unsigned() {
        assert_eq!(
            binary_result(
                Opcode::BinaryMul,
                ArithType::U16,
                ArithMode::Strict,
                0xFFFF,
                0xFFFF
            ),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryMul,
                ArithType::U16,
                ArithMode::Wrapping,
                0xFFFF,
                0xFFFF
            ),
            Ok(1)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryMul,
                ArithType::U16,
                ArithMode::Saturating,
                0xFFFF,
                0xFFFF
            ),
            Ok(0xFFFF)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryMul,
                ArithType::I64,
                ArithMode::Strict,
                3,
                0xFE
            ),
            Ok(762)
        );
    }

    #[test]
    fn div_rem_and_special_cases() {
        assert_eq!(
            binary_result(Opcode::BinaryDiv, ArithType::U32, ArithMode::Strict, 1, 0),
            Err(ErrorCode::DivisionByZero)
        );
        assert_eq!(
            binary_result(Opcode::BinaryRem, ArithType::U32, ArithMode::Strict, 1, 0),
            Err(ErrorCode::DivisionByZero)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryDiv,
                ArithType::I8,
                ArithMode::Strict,
                0x80,
                0xFF
            ),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryDiv,
                ArithType::I8,
                ArithMode::Wrapping,
                0x80,
                0xFF
            ),
            Ok(0x80)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryDiv,
                ArithType::I8,
                ArithMode::Saturating,
                0x80,
                0xFF
            ),
            Ok(0x7F)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryRem,
                ArithType::I8,
                ArithMode::Strict,
                0x80,
                0xFF
            ),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryRem,
                ArithType::I8,
                ArithMode::Wrapping,
                0x80,
                0xFF
            ),
            Ok(0)
        );
        // Truncating division: remainder sign follows dividend.
        assert_eq!(
            binary_result(Opcode::BinaryDiv, ArithType::I8, ArithMode::Strict, 0xFE, 2),
            Ok(0xFF)
        );
        assert_eq!(
            binary_result(Opcode::BinaryRem, ArithType::I8, ArithMode::Strict, 0xFE, 2),
            Ok(0)
        );
        assert_eq!(
            binary_result(Opcode::BinaryRem, ArithType::I8, ArithMode::Strict, 0xFD, 2),
            Ok(0xFF)
        );
    }

    #[test]
    fn min_max_and_bitwise() {
        assert_eq!(
            binary_result(Opcode::BinaryMin, ArithType::I8, ArithMode::Strict, 0xFF, 1),
            Ok(0xFF)
        );
        assert_eq!(
            binary_result(Opcode::BinaryMax, ArithType::I8, ArithMode::Strict, 0xFF, 1),
            Ok(1)
        );
        assert_eq!(
            binary_result(Opcode::BinaryMin, ArithType::U8, ArithMode::Strict, 0xFF, 1),
            Ok(1)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryBitAnd,
                ArithType::U8,
                ArithMode::Strict,
                0x0F,
                0x33
            ),
            Ok(0x03)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryBitOr,
                ArithType::U8,
                ArithMode::Strict,
                0xF0,
                0x0F
            ),
            Ok(0xFF)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryBitXor,
                ArithType::U8,
                ArithMode::Strict,
                0xFF,
                0x0F
            ),
            Ok(0xF0)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryBitNand,
                ArithType::U8,
                ArithMode::Strict,
                0x0F,
                0x03
            ),
            Ok(0xFC)
        );
    }

    #[test]
    fn bit_deposit_extract_and_carryless_mul() {
        assert_eq!(
            binary_result(
                Opcode::BinaryBitDeposit,
                ArithType::U8,
                ArithMode::Strict,
                0x0B,
                0x55
            ),
            Ok(0x45)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryBitExtract,
                ArithType::U8,
                ArithMode::Strict,
                0x45,
                0x55
            ),
            Ok(0x0B)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryBitDeposit,
                ArithType::U8,
                ArithMode::Strict,
                0xFF,
                0
            ),
            Ok(0)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryBitExtract,
                ArithType::U8,
                ArithMode::Strict,
                0xFF,
                0
            ),
            Ok(0)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryCarrylessMul,
                ArithType::U8,
                ArithMode::Strict,
                3,
                3
            ),
            Ok(5)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryCarrylessMul,
                ArithType::U8,
                ArithMode::Strict,
                0x80,
                2
            ),
            Ok(0)
        );
    }

    #[test]
    fn shifts_and_rotates() {
        assert_eq!(
            binary_result(Opcode::BinaryShl, ArithType::U8, ArithMode::Strict, 1, 3),
            Ok(8)
        );
        assert_eq!(
            binary_result(Opcode::BinaryShl, ArithType::U8, ArithMode::Strict, 1, 8),
            Err(ErrorCode::ShiftOutOfRange)
        );
        assert_eq!(
            binary_result(Opcode::BinaryShl, ArithType::U8, ArithMode::Wrapping, 1, 8),
            Ok(1)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryShl,
                ArithType::U8,
                ArithMode::Wrapping,
                0x80,
                1
            ),
            Ok(0)
        );
        assert_eq!(
            binary_result(Opcode::BinaryShr, ArithType::I8, ArithMode::Strict, 0xFF, 1),
            Ok(0xFF)
        );
        assert_eq!(
            binary_result(Opcode::BinaryShr, ArithType::U8, ArithMode::Strict, 0xFF, 1),
            Ok(0x7F)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryRotateLeft,
                ArithType::U8,
                ArithMode::Strict,
                0x81,
                1
            ),
            Ok(0x03)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryRotateRight,
                ArithType::U8,
                ArithMode::Strict,
                0x81,
                1
            ),
            Ok(0xC0)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryRotateRight,
                ArithType::U64,
                ArithMode::Strict,
                1,
                0
            ),
            Ok(1)
        );
    }

    #[test]
    fn comparisons_and_three_way() {
        assert_eq!(
            binary_result(Opcode::BinaryLt, ArithType::I8, ArithMode::Strict, 0xFF, 1),
            Ok(1)
        );
        assert_eq!(
            binary_result(Opcode::BinaryLt, ArithType::U8, ArithMode::Strict, 0xFF, 1),
            Ok(0)
        );
        assert_eq!(
            binary_result(Opcode::BinaryGe, ArithType::U8, ArithMode::Strict, 5, 5),
            Ok(1)
        );
        assert_eq!(
            binary_result(Opcode::BinaryEq, ArithType::U32, ArithMode::Strict, 9, 9),
            Ok(1)
        );
        assert_eq!(
            binary_result(Opcode::BinaryNe, ArithType::U32, ArithMode::Strict, 9, 9),
            Ok(0)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryThreeWay,
                ArithType::U8,
                ArithMode::Strict,
                3,
                5
            ),
            Ok(0xFF)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryThreeWay,
                ArithType::U8,
                ArithMode::Strict,
                5,
                5
            ),
            Ok(0)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryThreeWay,
                ArithType::I8,
                ArithMode::Strict,
                0xFF,
                1
            ),
            Ok(0xFF)
        );
        assert_eq!(
            binary_result(
                Opcode::BinaryThreeWay,
                ArithType::I8,
                ArithMode::Strict,
                1,
                0xFF
            ),
            Ok(1)
        );
    }

    #[test]
    fn unary_ops() {
        assert_eq!(
            unary_result(Opcode::UnaryNeg, ArithType::I8, ArithMode::Strict, 0x80),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            unary_result(Opcode::UnaryNeg, ArithType::I8, ArithMode::Strict, 1),
            Ok(0xFF)
        );
        assert_eq!(
            unary_result(Opcode::UnaryNeg, ArithType::I8, ArithMode::Strict, 0),
            Ok(0)
        );
        assert_eq!(
            unary_result(Opcode::UnaryNot, ArithType::U8, ArithMode::Strict, 0),
            Ok(0xFF)
        );
        assert_eq!(
            unary_result(Opcode::UnaryAbs, ArithType::I8, ArithMode::Strict, 0x80),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            unary_result(Opcode::UnaryAbs, ArithType::I8, ArithMode::Wrapping, 0x80),
            Ok(0x80)
        );
        assert_eq!(
            unary_result(Opcode::UnaryAbs, ArithType::I8, ArithMode::Saturating, 0x80),
            Ok(0x7F)
        );
        assert_eq!(
            unary_result(Opcode::UnaryAbs, ArithType::I8, ArithMode::Strict, 0xFE),
            Ok(2)
        );
        assert_eq!(
            unary_result(
                Opcode::UnaryLeadingZeros,
                ArithType::U16,
                ArithMode::Strict,
                1
            ),
            Ok(15)
        );
        assert_eq!(
            unary_result(
                Opcode::UnaryLeadingZeros,
                ArithType::U8,
                ArithMode::Strict,
                0
            ),
            Ok(8)
        );
        assert_eq!(
            unary_result(
                Opcode::UnaryTrailingZeros,
                ArithType::U16,
                ArithMode::Strict,
                0
            ),
            Ok(16)
        );
        assert_eq!(
            unary_result(
                Opcode::UnaryTrailingZeros,
                ArithType::U16,
                ArithMode::Strict,
                8
            ),
            Ok(3)
        );
        assert_eq!(
            unary_result(
                Opcode::UnaryCountOnes,
                ArithType::U8,
                ArithMode::Strict,
                0xFF
            ),
            Ok(8)
        );
        assert_eq!(
            unary_result(
                Opcode::UnarySwapBytes,
                ArithType::U16,
                ArithMode::Strict,
                0x1234
            ),
            Ok(0x3412)
        );
        assert_eq!(
            unary_result(
                Opcode::UnaryReverseBits,
                ArithType::U8,
                ArithMode::Strict,
                0x01
            ),
            Ok(0x80)
        );
    }

    #[test]
    fn cast_exec_converts_and_replaces_one_stack_slot() {
        for (opcode, from_signed, from_size, to_signed, to_size, value, expected) in [
            (Opcode::Cast, false, 8, true, 8, 0x7f, Ok(0x7f)),
            (
                Opcode::Cast,
                false,
                8,
                true,
                8,
                0x80,
                Err(ErrorCode::Overflow),
            ),
            (
                Opcode::Cast,
                true,
                8,
                false,
                8,
                0x80,
                Err(ErrorCode::Overflow),
            ),
            (Opcode::TruncatingCast, false, 8, true, 8, 0x80, Ok(0x80)),
            (Opcode::SaturatingCast, true, 8, false, 8, 0x80, Ok(0)),
            (
                Opcode::SaturatingCast,
                false,
                64,
                true,
                64,
                u64::MAX,
                Ok(0x7fff_ffff_ffff_ffff),
            ),
            (Opcode::BitCast, true, 64, false, 64, u64::MAX, Ok(u64::MAX)),
        ] {
            let mut source = int_type(from_size / 8, from_size / 8);
            source.flags = u8::from(from_signed);
            let mut target = int_type(to_size / 8, to_size / 8);
            target.flags = u8::from(to_signed);
            let mut code = Vec::new();
            op_cast(&mut code, opcode, 0, 1);
            let program = program_with(code, Vec::new(), alloc_vec(&[source, target]), Vec::new());
            let mut memory = LinearMemory::new(64);
            let mut gas = GasMeter::new(1_000_000);
            let mut state = VmState::new(program, 0, test_layout()).expect("state");
            state.stack.push(value);
            let result = step(
                &mut state,
                &mut memory,
                &mut vm_syscalls::NullSyscallHandler,
                &mut gas,
                GasSchedule::v1(),
            );
            match expected {
                Ok(word) => {
                    assert_eq!(result, Ok(StepOutcome::Continue));
                    assert_eq!(state.stack.as_slice(), &[word]);
                }
                Err(error) => {
                    assert_eq!(result, Err(error.into()));
                    assert_eq!(state.stack.as_slice(), &[value]);
                }
            }
        }
    }

    #[test]
    fn operand_indices_rejected_on_direct_program() {
        let mut call = Vec::new();
        enc_u16(&mut call, Opcode::Call.to_u16());
        enc_u32(&mut call, 7);
        let mut push_const = Vec::new();
        op_const(&mut push_const, 0);
        let mut push_static = Vec::new();
        enc_u16(&mut push_static, Opcode::PushStatic.to_u16());
        enc_u32(&mut push_static, 0);
        let mut get_local = Vec::new();
        op_local(&mut get_local, Opcode::GetLocal, 0);
        let mut set_local = Vec::new();
        op_local(&mut set_local, Opcode::SetLocal, 0);
        for code in [call, push_const, push_static, get_local, set_local] {
            let program = program_with(code, Vec::new(), Vec::new(), Vec::new());
            let mut memory = LinearMemory::new(64);
            let mut gas = GasMeter::new(1_000_000);
            let mut state = VmState::new(program, 0, test_layout()).expect("state");
            let result = step(
                &mut state,
                &mut memory,
                &mut vm_syscalls::NullSyscallHandler,
                &mut gas,
                GasSchedule::v1(),
            );
            assert_eq!(result, Err(ErrorCode::InvalidOperand.into()));
        }
    }

    #[test]
    fn cast_exec_rejects_mismatched_bit_cast_width_without_changing_stack() {
        let mut code = Vec::new();
        op_cast(&mut code, Opcode::BitCast, 1, 2);
        let program = program_with(
            code,
            Vec::new(),
            alloc_vec(&[int_type(4, 4), int_type(8, 8)]),
            Vec::new(),
        );
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, test_layout()).expect("state");
        state.stack.push(7);
        let result = step(
            &mut state,
            &mut memory,
            &mut vm_syscalls::NullSyscallHandler,
            &mut gas,
            GasSchedule::v1(),
        );
        assert_eq!(result, Err(ErrorCode::BadLayout.into()));
        assert_eq!(state.stack.as_slice(), &[7]);
    }
}
