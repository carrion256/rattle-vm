#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::panic, clippy::unwrap_used, clippy::expect_used))]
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
//! slice → charge `schedule.opcode(op)` (before semantics) → execute →
//! `StepOutcome::Continue` or `StepOutcome::Halted(ExitReason::Return(v))`;
//! traps and faults are `VmError`. A trapped run leaves the state untouched
//! beyond what the trapping instruction already changed, and the host reverts
//! the whole call (`docs/design/CONVENTIONS.md` §3).
//!
//! Semantics implemented in this crate (real, tested): control `RETURN`,
//! `JUMP`, `JUMP_IF_ZERO`, `EXIT` (= `JUMP`), `LABEL`, `ABORT`, `UNREACHABLE`;
//! stack/const `PUSH_CONST`, `PUSH_STATIC`, `POP`, `DUP`, `SWAP`; locals
//! `GET_LOCAL`, `SET_LOCAL` (scalar and aggregate); all 0x04xx integer
//! unary/binary ops except `BIT_DEPOSIT`/`BIT_EXTRACT`/`CARRYLESS_MUL`;
//! `SIZE_OF`, `ALIGN_OF`; `SYSCALL` wiring. `todo!("SPEC: ...")` stubs:
//! `SWITCH`, `CALL`, `LOAD`/`STORE`/`ADDRESS_OF`/`VARIANT_AT`,
//! `ALLOC_STORAGE`/`FREE_STORAGE`, `CONSTRUCT`/`EXTRACT`/`VARIANT_OF`, all
//! four casts.
//!
//! Evidence: `rattle: compiler/mir/src/body.rt` (`AbortKind`), `rattle:
//! compiler/interpreter/src/language/operators.rt` (integer operator
//! semantics), `ashen: crates/vm-exec-core/src/lib.rs` (step shape).

extern crate alloc;

#[cfg(test)]
extern crate std;

use vm_gas::{GasMeter, GasSchedule};
use vm_memory::LinearMemory;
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
pub use crate::op::{
    DecodedOp, Operand, OperandRef, PlaceEnc, Projection, SwitchArm, SwitchTable,
};
pub use crate::program::{
    FieldInfo, FunctionInfo, LocalInfo, Program, StaticInfo, TypeInfo, VariantInfo,
};
pub use crate::state::{
    frame_bytes_for, ExitReason, Frame, MemoryLayout, StepOutcome, VmError, VmState,
};

/// Decode the instruction at `state.pc` from the current function's `CODE`
/// slice.
fn fetch_decode(state: &VmState) -> Result<DecodedOp, VmError> {
    let function = state
        .program
        .function(state.fn_index)
        .ok_or(ErrorCode::BadFunctionTable)?;
    let start = function.code_offset as usize;
    let end = start
        .checked_add(function.code_len as usize)
        .ok_or(ErrorCode::BadFunctionTable)?;
    let code = state.program.code.get(start..end).ok_or(ErrorCode::BadFunctionTable)?;
    decode::decode_at(code, state.pc)
}

// ---- value-stack helpers ---------------------------------------------------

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

fn pop_slot(state: &mut VmState) -> Result<Word, ErrorCode> {
    state.stack.pop().ok_or(ErrorCode::InternalError)
}

fn check_target(state: &VmState, target: u32) -> Result<u32, ErrorCode> {
    match state.program.function(state.fn_index) {
        Some(f) if target < f.code_len => Ok(target),
        _ => Err(ErrorCode::BadBranchTarget),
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
        Operand::UnaryArith { ty } => Ok(*ty),
        Operand::UnaryAbs { ty, .. } => Ok(*ty),
        _ => Err(ErrorCode::InvalidOperand),
    }
}

/// `mode` operand of `UNARY_ABS` (`Strict` for the mode-less unary ops).
fn operand_unary_mode(op: &DecodedOp) -> ArithMode {
    match &op.operand {
        Operand::UnaryAbs { mode, .. } => *mode,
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

fn encode_u128(value: u128, width: u32) -> Word {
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
            if !signed {
                // Strict mathematical negation: only 0 negates into range.
                if bits == 0 {
                    return Ok(0);
                }
                return Err(ErrorCode::Overflow);
            }
            let v = sign_extend(bits, width) as i128;
            let neg = -v;
            let lo = signed_min(width);
            let hi = signed_max(width);
            if neg < lo || neg > hi {
                return Err(ErrorCode::Overflow);
            }
            Ok(encode_i128(neg, width))
        }
        Opcode::UnaryNot => Ok((!bits) & mask),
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
            // bits is masked to `width` bits, so at least (64 - width) upper
            // bits are zero; subtract them to count over the type's width.
            let lz = bits.leading_zeros() - (64 - width);
            Ok((lz as Word) & mask)
        }
        Opcode::UnaryTrailingZeros => {
            let tz = if bits == 0 { width } else { bits.trailing_zeros() };
            Ok((tz as Word) & mask)
        }
        Opcode::UnaryCountOnes => Ok((bits.count_ones() as Word) & mask),
        Opcode::UnarySwapBytes => {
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
                if opcode == Opcode::BinarySub && a < b {
                    return match mode {
                        ArithMode::Strict => Err(ErrorCode::Overflow),
                        ArithMode::Wrapping => Ok(a.wrapping_sub(b) & mask),
                        ArithMode::Saturating => Ok(0),
                    };
                }
                let exact: u128 = match opcode {
                    Opcode::BinaryAdd => a as u128 + b as u128,
                    Opcode::BinarySub => a as u128 - b as u128,
                    _ => a as u128 * b as u128,
                };
                let hi = mask as u128;
                match mode {
                    ArithMode::Strict => {
                        if exact > hi {
                            Err(ErrorCode::Overflow)
                        } else {
                            Ok(encode_u128(exact, width))
                        }
                    }
                    ArithMode::Wrapping => Ok(encode_u128(exact, width)),
                    ArithMode::Saturating => {
                        Ok(encode_u128(if exact > hi { hi } else { exact }, width))
                    }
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
                Ok(encode_u128((a as u128) / (b as u128), width))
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
                Ok(encode_u128((a as u128) % (b as u128), width))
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
            // reduced = (low byte of b) & (N - 1); strict requires b == reduced.
            let reduced = ((b & 0xFF) as u32) & (width - 1);
            if matches!(mode, ArithMode::Strict) && b != reduced as Word {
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
            todo!("SPEC: docs/design/bytecode-v1.md §6.4 BIT_DEPOSIT (rattle: compiler/interpreter/src/language/bits.rt deposited)")
        }
        Opcode::BinaryBitExtract => {
            todo!("SPEC: docs/design/bytecode-v1.md §6.4 BIT_EXTRACT (rattle: compiler/interpreter/src/language/bits.rt extracted)")
        }
        Opcode::BinaryCarrylessMul => {
            todo!("SPEC: docs/design/bytecode-v1.md §6.4 CARRYLESS_MUL (rattle: compiler/interpreter/src/language/bits.rt carryless_product)")
        }
        Opcode::BinaryEq | Opcode::BinaryNe | Opcode::BinaryLt | Opcode::BinaryLe
        | Opcode::BinaryGt | Opcode::BinaryGe => {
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

fn exec_set_local(
    state: &mut VmState,
    memory: &mut LinearMemory,
    local_index: u32,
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
    let value = pop_slot(state)?;
    if is_agg {
        if size == 0 {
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
        // Copy through a temporary so overlapping source/destination (e.g.
        // copying aggregate local 0 onto aggregate local 1) is safe.
        let bytes = memory.slice(src, size as usize)?.to_vec();
        memory.copy_into(dst, &bytes)?;
    } else {
        match state.locals.get_mut(local_index as usize) {
            Some(slot) => *slot = value,
            None => return Err(ErrorCode::InvalidOperand.into()),
        }
    }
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

fn exec_return(state: &mut VmState) -> Result<(), VmError> {
    let value = pop_slot(state)?;
    match state.frames.pop() {
        Some(frame) => {
            state.fn_index = frame.fn_index;
            state.pc = frame.pc;
            state.locals = frame.locals;
            state.stack = frame.stack;
            state.frame_base = frame.frame_base;
            state.heap_mark = frame.heap_mark;
            state.storage_marks = frame.storage_marks;
            push_slot(state, value)?;
        }
        None => {
            state.halted = Some(ExitReason::Return(value));
        }
    }
    Ok(())
}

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
            return exec_return(state);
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
            exec_set_local(state, memory, index)?;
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

        // ---- not implemented in the skeleton (see docs/design/interpreter.md) ----
        Opcode::Switch => {
            todo!("SPEC: docs/design/bytecode-v1.md §5.1/§8.2 SWITCH arm table matching (raw 64-bit slot equality, first arm wins)")
        }
        Opcode::Call => {
            todo!("SPEC: docs/design/interpreter.md §CALL protocol (explicit frame stack, arg/result marshalling, heap_mark restore)")
        }
        Opcode::Load | Opcode::Store | Opcode::AddressOf | Opcode::VariantAt => {
            todo!("SPEC: docs/design/bytecode-v1.md §6.1–§6.3,§6.6 place evaluation with projections, alignment and region checks")
        }
        Opcode::AllocStorage | Opcode::FreeStorage => {
            todo!("SPEC: docs/design/bytecode-v1.md §4.4 WithStorage arena bump blocks (ALLOC_STORAGE/FREE_STORAGE)")
        }
        Opcode::Construct | Opcode::Extract | Opcode::VariantOf => {
            todo!("SPEC: docs/design/bytecode-v1.md §6.6 aggregate CONSTRUCT/EXTRACT/VARIANT_OF using TYPES layouts and the temp block")
        }
        Opcode::Cast | Opcode::TruncatingCast | Opcode::SaturatingCast | Opcode::BitCast => {
            todo!("SPEC: docs/design/bytecode-v1.md §6.5 integer casts (strict/truncating/saturating/bit cast)")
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
/// 3. charge `schedule.opcode(op)` **before** executing (`OutOfGas` traps
///    before any semantic effect of the instruction);
/// 4. execute; traps/faults return `Err(VmError)`; `RETURN` of the entry
///    function sets `state.halted` and yields `Halted(ExitReason::Return(v))`.
///
/// All mutable state is passed in — there is no global state
/// (`ashen: crates/vm-exec-core/src/lib.rs` style).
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
    let op = fetch_decode(state)?;
    gas.charge(schedule.opcode(op.opcode))?;
    execute(state, memory, syscalls, gas, schedule, &op)?;
    if let Some(reason) = state.halted {
        Ok(StepOutcome::Halted(reason))
    } else {
        Ok(StepOutcome::Continue)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    extern crate std;

    use alloc::vec::Vec;
    use super::*;
    use vm_memory::PageRegion;
    use vm_syscalls::TestSyscallHandler;
    use vm_types::SyscallId;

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

    fn op_none(code: &mut Vec<u8>, opcode: Opcode) {
        enc_u16(code, opcode.to_u16());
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
        let mut fields = Vec::new();
        fields.push(FieldInfo { offset: 0, ty: 1 });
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
        let mut functions = Vec::new();
        functions.push(FunctionInfo {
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
        });
        Program {
            functions,
            types,
            consts,
            statics: Vec::new(),
            code,
        }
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
        op_binary(&mut code, Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[5, 7]), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state =
            VmState::new(program, 0, MemoryLayout::default()).expect("state");
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(12));
        assert!(state.is_halted());
        // Halted steps are idempotent and free.
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let before = gas.consumed();
        let again = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect("halted step");
        assert_eq!(again, StepOutcome::Halted(ExitReason::Return(12)));
        assert_eq!(gas.consumed(), before);
    }

    #[test]
    fn step_charges_opcode_gas_before_semantics() {
        let mut code = Vec::new();
        op_const(&mut code, 0);
        let program = program_with(code, alloc_vec(&[1]), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let before = gas.consumed();
        let outcome = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect("push_const step");
        assert_eq!(outcome, StepOutcome::Continue);
        assert_eq!(gas.consumed() - before, schedule.opcode(Opcode::PushConst));
        assert_eq!(state.stack.len(), 1);
        assert_eq!(state.stack[0], 1);
        assert_eq!(state.pc, 6);
    }

    #[test]
    fn out_of_gas_traps_before_execution() {
        let mut code = Vec::new();
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, Vec::new(), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(0);
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("must run out of gas");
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

        let mut state_taken =
            VmState::new(build(0), 0, MemoryLayout::default()).expect("state");
        let taken = run_steps(&mut state_taken, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(taken, ExitReason::Return(9));

        let mut gas2 = GasMeter::new(1_000_000);
        let mut state_not_taken =
            VmState::new(build(3), 0, MemoryLayout::default()).expect("state");
        let not_taken = run_steps(&mut state_not_taken, &mut memory, &mut gas2, schedule).expect("run");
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
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
        state.stack.push(77);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        // LABEL: pc -> 6
        let _ = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("label");
        assert_eq!(state.pc, 6);
        // JUMP -> 18
        let _ = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("jump");
        assert_eq!(state.pc, 18);
        // RETURN
        let outcome = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("ret");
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
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
        state.stack.push(3);
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let _ = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("exit");
        assert_eq!(state.pc, 12);
        let outcome = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("ret");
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
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("bad target");
        assert_eq!(err.code(), ErrorCode::BadBranchTarget);
    }

    #[test]
    fn pop_dup_swap() {
        let mut code = Vec::new();
        op_const(&mut code, 1); // 4
        op_const(&mut code, 0); // 9
        op_none(&mut code, Opcode::Swap); // stack [9, 4]
        op_binary(&mut code, Opcode::BinarySub, ArithType::U64, ArithMode::Strict); // 9 - 4 = 5
        op_none(&mut code, Opcode::Dup); // [5, 5]
        op_none(&mut code, Opcode::Pop); // [5]
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[9, 4]), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
        let reason = run_steps(&mut state, &mut memory, &mut gas, schedule).expect("run");
        assert_eq!(reason, ExitReason::Return(5));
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
        let locals = alloc_vec2(LocalInfo { offset: 0, size: 8, ty: 0 }, LocalInfo { offset: 8, size: 8, ty: 0 });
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
    fn get_local_set_local_aggregate() {
        let mut code = Vec::new();
        op_const(&mut code, 0); // pointer 2048
        op_local(&mut code, Opcode::SetLocal, 0); // copy 8 bytes to frame_base + 0
        op_local(&mut code, Opcode::GetLocal, 0); // push frame_base address
        op_none(&mut code, Opcode::Return);
        let types = alloc_vec(&[record_type(8), scalar_u64_type()]);
        let locals = alloc_vec(&[LocalInfo { offset: 0, size: 8, ty: 0 }]);
        let program = program_with(code, alloc_vec(&[2048]), types, locals);
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Stack)
            .expect("stack region");
        memory.write_u64(2048, 0x1122_3344_5566_7788).expect("write src");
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
            memory.read_u64(1024).expect("read dst"),
            0x1122_3344_5566_7788
        );
    }

    #[test]
    fn size_of_align_of() {
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::SizeOf.to_u16());
        enc_u32(&mut code, 0);
        enc_u16(&mut code, Opcode::AlignOf.to_u16());
        enc_u32(&mut code, 0);
        op_binary(&mut code, Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
        op_none(&mut code, Opcode::Return);
        let mut ty = scalar_u64_type();
        ty.size = 16;
        ty.align = 8;
        let types = alloc_vec(&[ty]);
        let program = program_with(code, Vec::new(), types, Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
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
            let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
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
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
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
        let mut functions = Vec::new();
        functions.push(FunctionInfo {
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
        });
        let mut statics = Vec::new();
        statics.push(StaticInfo {
            align: 4,
            offset: 16,
            size: 4,
            bytes: alloc_vec(&[1, 2, 3, 4]),
        });
        let program = Program {
            functions,
            types: Vec::new(),
            consts: Vec::new(),
            statics,
            code,
        };
        let layout = MemoryLayout {
            readonly_base: 4096,
            ..MemoryLayout::default()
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
        let mut code = Vec::new();
        op_const(&mut code, 0); // a0 = out_ptr 1024
        op_const(&mut code, 1); // a1 = out_len 169
        enc_u16(&mut code, Opcode::Syscall.to_u16());
        enc_u16(&mut code, 2u16); // READ_CONTEXT
        op_none(&mut code, Opcode::Return);
        let program = program_with(code, alloc_vec(&[1024, 169]), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Heap)
            .expect("heap region");
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
        let mut syscalls = TestSyscallHandler::new();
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
        assert_eq!(syscalls.last_arg_count, 2);
        assert_eq!(syscalls.last_args[0], 1024);
        assert_eq!(syscalls.last_args[1], 169);
        assert_eq!(reason, ExitReason::Return(syscalls.context.borsh_len() as Word));
    }

    #[test]
    fn syscall_rejects_unassigned_id() {
        let mut code = Vec::new();
        enc_u16(&mut code, Opcode::Syscall.to_u16());
        enc_u16(&mut code, 7u16);
        let program = program_with(code, Vec::new(), Vec::new(), Vec::new());
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
        let mut syscalls = TestSyscallHandler::new();
        // NOTE: the opcode cost is charged first, then IllegalSyscall traps.
        let err = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule)
            .expect_err("illegal syscall");
        assert_eq!(err.code(), ErrorCode::IllegalSyscall);
        assert_eq!(syscalls.calls, 0);
    }

    #[test]
    fn stack_overflow_on_overfull_operand_stack() {
        let mut code = Vec::new();
        op_const(&mut code, 0);
        op_const(&mut code, 0);
        let mut functions = Vec::new();
        functions.push(FunctionInfo {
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
        });
        let program = Program {
            functions,
            types: Vec::new(),
            consts: alloc_vec(&[0]),
            statics: Vec::new(),
            code,
        };
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(64);
        let mut gas = GasMeter::new(1_000_000);
        let mut state = VmState::new(program, 0, MemoryLayout::default()).expect("state");
        let mut syscalls = vm_syscalls::NullSyscallHandler;
        let _ = step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule).expect("first push");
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
        let mut v = Vec::new();
        v.push(a);
        v.push(b);
        v
    }

    #[test]
    fn unsigned_add_modes() {
        assert_eq!(
            binary_result(Opcode::BinaryAdd, ArithType::U8, ArithMode::Strict, 200, 100),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(Opcode::BinaryAdd, ArithType::U8, ArithMode::Wrapping, 200, 100),
            Ok(44)
        );
        assert_eq!(
            binary_result(Opcode::BinaryAdd, ArithType::U8, ArithMode::Saturating, 200, 100),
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
            binary_result(Opcode::BinaryAdd, ArithType::I8, ArithMode::Wrapping, 127, 1),
            Ok(0x80)
        );
        assert_eq!(
            binary_result(Opcode::BinaryAdd, ArithType::I8, ArithMode::Saturating, 127, 1),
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
            binary_result(Opcode::BinarySub, ArithType::U64, ArithMode::Saturating, 1, 2),
            Ok(0)
        );
    }

    #[test]
    fn mul_signed_and_unsigned() {
        assert_eq!(
            binary_result(Opcode::BinaryMul, ArithType::U16, ArithMode::Strict, 0xFFFF, 0xFFFF),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(Opcode::BinaryMul, ArithType::U16, ArithMode::Wrapping, 0xFFFF, 0xFFFF),
            Ok(1)
        );
        assert_eq!(
            binary_result(Opcode::BinaryMul, ArithType::U16, ArithMode::Saturating, 0xFFFF, 0xFFFF),
            Ok(0xFFFF)
        );
        assert_eq!(
            binary_result(Opcode::BinaryMul, ArithType::I64, ArithMode::Strict, 3, 0xFE),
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
            binary_result(Opcode::BinaryDiv, ArithType::I8, ArithMode::Strict, 0x80, 0xFF),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(Opcode::BinaryDiv, ArithType::I8, ArithMode::Wrapping, 0x80, 0xFF),
            Ok(0x80)
        );
        assert_eq!(
            binary_result(Opcode::BinaryDiv, ArithType::I8, ArithMode::Saturating, 0x80, 0xFF),
            Ok(0x7F)
        );
        assert_eq!(
            binary_result(Opcode::BinaryRem, ArithType::I8, ArithMode::Strict, 0x80, 0xFF),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(
            binary_result(Opcode::BinaryRem, ArithType::I8, ArithMode::Wrapping, 0x80, 0xFF),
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
            binary_result(Opcode::BinaryBitAnd, ArithType::U8, ArithMode::Strict, 0x0F, 0x33),
            Ok(0x03)
        );
        assert_eq!(
            binary_result(Opcode::BinaryBitOr, ArithType::U8, ArithMode::Strict, 0xF0, 0x0F),
            Ok(0xFF)
        );
        assert_eq!(
            binary_result(Opcode::BinaryBitXor, ArithType::U8, ArithMode::Strict, 0xFF, 0x0F),
            Ok(0xF0)
        );
        assert_eq!(
            binary_result(Opcode::BinaryBitNand, ArithType::U8, ArithMode::Strict, 0x0F, 0x03),
            Ok(0xFC)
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
            binary_result(Opcode::BinaryShl, ArithType::U8, ArithMode::Wrapping, 0x80, 1),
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
            binary_result(Opcode::BinaryRotateLeft, ArithType::U8, ArithMode::Strict, 0x81, 1),
            Ok(0x03)
        );
        assert_eq!(
            binary_result(Opcode::BinaryRotateRight, ArithType::U8, ArithMode::Strict, 0x81, 1),
            Ok(0xC0)
        );
        assert_eq!(
            binary_result(Opcode::BinaryRotateRight, ArithType::U64, ArithMode::Strict, 1, 0),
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
            binary_result(Opcode::BinaryThreeWay, ArithType::U8, ArithMode::Strict, 3, 5),
            Ok(0xFF)
        );
        assert_eq!(
            binary_result(Opcode::BinaryThreeWay, ArithType::U8, ArithMode::Strict, 5, 5),
            Ok(0)
        );
        assert_eq!(
            binary_result(Opcode::BinaryThreeWay, ArithType::I8, ArithMode::Strict, 0xFF, 1),
            Ok(0xFF)
        );
        assert_eq!(
            binary_result(Opcode::BinaryThreeWay, ArithType::I8, ArithMode::Strict, 1, 0xFF),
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
            unary_result(Opcode::UnaryLeadingZeros, ArithType::U16, ArithMode::Strict, 1),
            Ok(15)
        );
        assert_eq!(
            unary_result(Opcode::UnaryLeadingZeros, ArithType::U8, ArithMode::Strict, 0),
            Ok(8)
        );
        assert_eq!(
            unary_result(Opcode::UnaryTrailingZeros, ArithType::U16, ArithMode::Strict, 0),
            Ok(16)
        );
        assert_eq!(
            unary_result(Opcode::UnaryTrailingZeros, ArithType::U16, ArithMode::Strict, 8),
            Ok(3)
        );
        assert_eq!(
            unary_result(Opcode::UnaryCountOnes, ArithType::U8, ArithMode::Strict, 0xFF),
            Ok(8)
        );
        assert_eq!(
            unary_result(Opcode::UnarySwapBytes, ArithType::U16, ArithMode::Strict, 0x1234),
            Ok(0x3412)
        );
        assert_eq!(
            unary_result(Opcode::UnaryReverseBits, ArithType::U8, ArithMode::Strict, 0x01),
            Ok(0x80)
        );
    }
}
