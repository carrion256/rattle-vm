//! The concrete gate walk over a MirProgram and the trivial numeric
//! validations (docs/design/mir-subset-v1.md §9, docs/design/lowering.md §3-§4).
//!
//! What is trusted here: the MirProgram mirror is untrusted input; this walk
//! returns the first LowerError::Gate or LowerError::LimitExceeded it finds
//! and never panics. vm-validate re-checks the emitted bytecode at deploy
//! (CONVENTIONS §5), so this is defense in depth, not the only check.

use crate::error::LowerError;
use crate::gate::{
    accepts_system_call_name, binary_takes_mode, host_syscall_binding, unary_takes_mode,
    BinaryOpKind, MirKind, RejectionReason, UnaryOpKind, MAX_FUNCTIONS_V1, MAX_LOCALS_V1,
    MAX_STATICS_V1, MAX_TYPES_V1,
};
use crate::mir::{
    canonical_switch_key, canonical_switch_key_for, Body, Constant, DeclarationKind, Entry,
    Function, FunctionRef, GenericArg, Generics, IntTy, Intrinsic, ItemId, MirProgram, Mode,
    Operand, Place, Projection, Rvalue, Statement, TargetProfile, Term, Ty,
};
use vm_spec::limits::MAX_BYTECODE_BYTES_V1;

const MAX_TERM_DEPTH: usize = 64;
const MAX_CONSTANT_DEPTH: usize = 64;

fn reject(reason: RejectionReason, context: impl Into<String>) -> LowerError {
    LowerError::gate(reason, context)
}

fn empty_generics() -> Generics {
    Generics {
        parameter_count: 0,
        terms: Vec::new(),
    }
}

pub fn gate_ty(ty: &Ty, context: &str) -> Result<(), LowerError> {
    ty.gate()
        .map_err(|reason| reject(reason, format!("{context}: type {ty:?}")))
}

fn gate_type_term_at(
    index: crate::mir::TermIndex,
    generics: &Generics,
    depth: usize,
    context: &str,
) -> Result<(), LowerError> {
    if depth > MAX_TERM_DEPTH {
        return Err(reject(
            RejectionReason::GenericNotEliminated,
            format!("{context}: generic term {index} exceeds resolution depth"),
        ));
    }
    let term = generics.term_at(index).ok_or_else(|| {
        reject(
            RejectionReason::GenericNotEliminated,
            format!("{context}: generic term {index} is unresolved (parameter or out of range)"),
        )
    })?;
    match term {
        Term::Type(ty) => gate_ty_ctx(ty, generics, depth + 1, context),
        Term::FixedArray(ty, count) => {
            gate_ty_ctx(ty, generics, depth + 1, context)?;
            if *count > u32::MAX as u64 {
                return Err(LowerError::limit(
                    "fixed_array_len",
                    *count,
                    u32::MAX as u64,
                ));
            }
            Ok(())
        }
        Term::Named(_id, args) => {
            for arg in args {
                gate_term_at(*arg, generics, depth + 1, context)?;
            }
            Ok(())
        }
        Term::Array(elem, len) => {
            gate_type_term_at(*elem, generics, depth + 1, context)?;
            gate_const_term_at(*len, generics, depth + 1, context)?;
            Ok(())
        }
        _ => Err(reject(
            RejectionReason::GenericNotEliminated,
            format!("{context}: generic term {index} is not a concrete type term ({term:?})"),
        )),
    }
}

fn gate_const_term_at(
    index: crate::mir::TermIndex,
    generics: &Generics,
    depth: usize,
    context: &str,
) -> Result<(), LowerError> {
    if depth > MAX_TERM_DEPTH {
        return Err(reject(
            RejectionReason::GenericNotEliminated,
            format!("{context}: generic term {index} exceeds resolution depth"),
        ));
    }
    match generics.term_at(index) {
        Some(Term::Const(_)) => Ok(()),
        _ => Err(reject(
            RejectionReason::GenericNotEliminated,
            format!("{context}: generic term {index} does not resolve to Term::Const"),
        )),
    }
}

fn gate_term_at(
    index: crate::mir::TermIndex,
    generics: &Generics,
    depth: usize,
    context: &str,
) -> Result<(), LowerError> {
    if depth > MAX_TERM_DEPTH {
        return Err(reject(
            RejectionReason::GenericNotEliminated,
            format!("{context}: generic term {index} exceeds resolution depth"),
        ));
    }
    let term = generics.term_at(index).ok_or_else(|| {
        reject(
            RejectionReason::GenericNotEliminated,
            format!("{context}: generic term {index} is unresolved (parameter or out of range)"),
        )
    })?;
    gate_term_in(term, generics, depth + 1, context)
}

fn gate_term_in(
    term: &Term,
    generics: &Generics,
    depth: usize,
    context: &str,
) -> Result<(), LowerError> {
    MirKind::Term(term.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: term {term:?}")))?;
    match term {
        Term::Type(ty) => gate_ty_ctx(ty, generics, depth, context),
        Term::FixedArray(ty, count) => {
            gate_ty_ctx(ty, generics, depth, context)?;
            if *count > u32::MAX as u64 {
                return Err(LowerError::limit(
                    "fixed_array_len",
                    *count,
                    u32::MAX as u64,
                ));
            }
            Ok(())
        }
        Term::Named(_id, args) => {
            for arg in args {
                gate_term_at(*arg, generics, depth + 1, context)?;
            }
            Ok(())
        }
        Term::Const(_) => Ok(()),
        Term::Array(elem, len) => {
            gate_type_term_at(*elem, generics, depth + 1, context)?;
            gate_const_term_at(*len, generics, depth + 1, context)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn gate_ty_ctx(
    ty: &Ty,
    generics: &Generics,
    depth: usize,
    context: &str,
) -> Result<(), LowerError> {
    match ty {
        Ty::Term(index) => gate_type_term_at(*index, generics, depth, context),
        _ => gate_ty(ty, context),
    }
}

fn resolve_scalar_ty(
    ty: Ty,
    generics: &Generics,
    depth: usize,
    context: &str,
) -> Result<Ty, LowerError> {
    if depth > MAX_TERM_DEPTH {
        return Err(reject(
            RejectionReason::GenericNotEliminated,
            format!("{context}: generic type resolution exceeded depth"),
        ));
    }
    match ty {
        Ty::Term(index) => {
            let term = generics.term_at(index).ok_or_else(|| {
                reject(
                    RejectionReason::GenericNotEliminated,
                    format!("{context}: generic term {index} is unresolved"),
                )
            })?;
            match term {
                Term::Type(inner) => resolve_scalar_ty(*inner, generics, depth + 1, context),
                _ => Err(reject(
                    RejectionReason::UnsupportedType,
                    format!("{context}: generic type {index} resolves to a non-scalar term"),
                )),
            }
        }
        Ty::Int(IntTy::U128) | Ty::Int(IntTy::I128) => Err(reject(
            RejectionReason::Int128,
            format!("{context}: 128-bit integer type"),
        )),
        Ty::Float(_) | Ty::MaybeNan(_) => Err(reject(
            RejectionReason::Floats,
            format!("{context}: float type {ty:?}"),
        )),
        _ => Ok(ty),
    }
}

pub fn gate_term(term: &Term, context: &str) -> Result<(), LowerError> {
    gate_term_in(term, &empty_generics(), 0, context)
}

pub fn gate_generic_arg(arg: &GenericArg, context: &str) -> Result<(), LowerError> {
    gate_generic_arg_in(arg, &empty_generics(), context)
}

pub fn gate_generic_arg_in(
    arg: &GenericArg,
    generics: &Generics,
    context: &str,
) -> Result<(), LowerError> {
    MirKind::GenericArg(arg.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: generic argument {arg:?}")))?;
    match arg {
        GenericArg::Known(index) => gate_term_at(*index, generics, 0, context),
        _ => Ok(()),
    }
}

fn check_local(local: u32, local_count: u32, context: &str) -> Result<(), LowerError> {
    if local >= local_count {
        Err(LowerError::malformed(format!(
            "{context}: local {local} out of range (local_count {local_count})"
        )))
    } else {
        Ok(())
    }
}

fn canonical_scalar_bits(
    ty: &Ty,
    bits: u128,
    allow_sign_extension: bool,
    context: &str,
) -> Result<u64, LowerError> {
    match ty {
        Ty::Unit => {
            if bits == 0 {
                Ok(0)
            } else {
                Err(reject(
                    RejectionReason::InvalidConstant,
                    format!("{context}: Unit constant must be 0"),
                ))
            }
        }
        Ty::Bool => {
            if bits <= 1 {
                Ok(bits as u64)
            } else {
                Err(reject(
                    RejectionReason::InvalidConstant,
                    format!("{context}: Bool constant {bits} is not 0 or 1"),
                ))
            }
        }
        Ty::Int(int_ty) => canonical_width(
            bits,
            int_ty.width_bits(),
            int_ty.is_signed(),
            allow_sign_extension,
            context,
        ),
        Ty::Usize => canonical_width(bits, 32, false, allow_sign_extension, context),
        Ty::Isize => canonical_width(bits, 32, true, allow_sign_extension, context),
        Ty::RawPointer => {
            if bits == 0 {
                Ok(0)
            } else {
                Err(reject(
                    RejectionReason::RelocatableStatic,
                    format!("{context}: non-zero pointer scalar constant"),
                ))
            }
        }
        Ty::NonNull => {
            if bits == 0 {
                Err(reject(
                    RejectionReason::InvalidConstant,
                    format!("{context}: zero NonNull scalar constant"),
                ))
            } else {
                Err(reject(
                    RejectionReason::RelocatableStatic,
                    format!("{context}: non-zero pointer scalar constant"),
                ))
            }
        }
        _ => Err(reject(
            RejectionReason::InvalidConstant,
            format!("{context}: scalar constant type {ty:?} is not scalar"),
        )),
    }
}

fn canonical_width(
    bits: u128,
    width: u32,
    signed: bool,
    allow_sign_extension: bool,
    context: &str,
) -> Result<u64, LowerError> {
    if width == 0 || width > 64 {
        return Err(reject(
            RejectionReason::Int128,
            format!("{context}: unsupported scalar width {width}"),
        ));
    }
    let mask: u128 = if width == 64 {
        u64::MAX as u128
    } else {
        (1u128 << width) - 1
    };
    let low = bits & mask;
    if bits == low {
        return Ok(low as u64);
    }
    if allow_sign_extension && signed {
        let negative = (low & (1u128 << (width - 1))) != 0;
        if negative {
            let ext128 = low | (!0u128 << width);
            if bits == ext128 {
                return Ok(low as u64);
            }
            if width < 64 {
                let ext64 = low | (u64::MAX as u128 & !mask);
                if bits == ext64 {
                    return Ok(low as u64);
                }
            }
        }
    }
    Err(reject(
        RejectionReason::InvalidConstant,
        format!("{context}: non-canonical scalar constant bits for {width}-bit type"),
    ))
}

fn scalar_bytes(ty: &Ty) -> u64 {
    match ty {
        Ty::Unit => 0,
        Ty::Bool => 1,
        Ty::Int(int_ty) => (int_ty.width_bits() / 8) as u64,
        Ty::Usize | Ty::Isize | Ty::RawPointer | Ty::NonNull => 4,
        _ => 0,
    }
}

fn round_up_8(value: u64) -> u64 {
    value + ((8 - value % 8) % 8)
}

fn gate_scalar_value(
    ty: Ty,
    bits: u128,
    allow_sign_extension: bool,
    generics: &Generics,
    context: &str,
) -> Result<u64, LowerError> {
    let resolved = match resolve_scalar_ty(ty, generics, 0, context) {
        Ok(ty) => ty,
        Err(LowerError::Gate(failure)) if failure.reason == RejectionReason::UnsupportedType => {
            return Err(reject(
                RejectionReason::InvalidConstant,
                format!("{context}: non-scalar constant type {ty:?}"),
            ));
        }
        Err(other) => return Err(other),
    };
    canonical_scalar_bits(&resolved, bits, allow_sign_extension, context)
}

pub fn gate_operand(operand: &Operand, local_count: u32, context: &str) -> Result<(), LowerError> {
    gate_operand_in(operand, &empty_generics(), local_count, context)
}

fn gate_operand_in(
    operand: &Operand,
    generics: &Generics,
    local_count: u32,
    context: &str,
) -> Result<(), LowerError> {
    MirKind::Operand(operand.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: operand")))?;
    match operand {
        Operand::Copy(local) => check_local(*local, local_count, context),
        Operand::Constant(ty, bits) => {
            let _ = gate_scalar_value(*ty, u128::from(*bits), false, generics, context)?;
            Ok(())
        }
        Operand::WideConstant(_, _) => Ok(()),
    }
}

pub fn gate_place(place: &Place, local_count: u32, context: &str) -> Result<(), LowerError> {
    gate_place_in(place, &empty_generics(), local_count, context)
}

fn gate_place_in(
    place: &Place,
    generics: &Generics,
    local_count: u32,
    context: &str,
) -> Result<(), LowerError> {
    gate_operand_in(&place.pointer, generics, local_count, context)?;
    gate_ty_ctx(&place.ty, generics, 0, context)?;
    for projection in &place.projections {
        MirKind::Projection(projection.kind())
            .accepts_v1()
            .map_err(|reason| reject(reason, format!("{context}: projection")))?;
        match projection {
            Projection::Element(operand) | Projection::Further(operand) => {
                gate_operand_in(operand, generics, local_count, context)?;
            }
            Projection::Field(_, _) | Projection::Unaligned => {}
        }
    }
    Ok(())
}

fn is_int_like(ty: &Ty) -> bool {
    matches!(ty, Ty::Int(_) | Ty::Usize | Ty::Isize)
}

fn is_ref_like(ty: &Ty) -> bool {
    matches!(ty, Ty::RawPointer | Ty::NonNull)
}

fn is_signed_int_like(ty: &Ty) -> bool {
    match ty {
        Ty::Int(int_ty) => int_ty.is_signed(),
        Ty::Isize => true,
        _ => false,
    }
}

fn gate_int_like(ty: &Ty, generics: &Generics, context: &str) -> Result<Ty, LowerError> {
    let resolved = resolve_scalar_ty(*ty, generics, 0, context).map_err(|err| match err {
        LowerError::Gate(failure) if failure.reason == RejectionReason::UnsupportedType => reject(
            RejectionReason::OperatorOnUnsupportedTy,
            format!("{context}: integer operator on non-scalar type {ty:?}"),
        ),
        other => other,
    })?;
    if is_int_like(&resolved) {
        Ok(resolved)
    } else {
        Err(reject(
            RejectionReason::OperatorOnUnsupportedTy,
            format!("{context}: integer operator on type {resolved:?}"),
        ))
    }
}

fn resolve_cast_ty(ty: Ty, generics: &Generics, context: &str) -> Result<Ty, LowerError> {
    resolve_scalar_ty(ty, generics, 0, context).map_err(|err| match err {
        LowerError::Gate(failure) if failure.reason == RejectionReason::UnsupportedType => reject(
            RejectionReason::NonIntCast,
            format!("{context}: cast on non-scalar type {ty:?}"),
        ),
        other => other,
    })
}

fn resolve_operand_ty(ty: Ty, generics: &Generics, context: &str) -> Result<Ty, LowerError> {
    resolve_scalar_ty(ty, generics, 0, context).map_err(|err| match err {
        LowerError::Gate(failure) if failure.reason == RejectionReason::UnsupportedType => reject(
            RejectionReason::OperatorOnUnsupportedTy,
            format!("{context}: operator on non-scalar type {ty:?}"),
        ),
        other => other,
    })
}

fn gate_intrinsic(intrinsic: &Intrinsic, context: &str) -> Result<(), LowerError> {
    MirKind::Intrinsic(intrinsic.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: intrinsic {intrinsic:?}")))?;
    if let Some(name) = intrinsic.system_call_name() {
        accepts_system_call_name(name).map_err(|reason| {
            reject(
                reason,
                format!(
                    "{context}: system call was rejected by the v1 host-ABI allowlist ({})",
                    String::from_utf8_lossy(name)
                ),
            )
        })?;
    }
    Ok(())
}

fn gate_rvalue_in(
    rvalue: &Rvalue,
    generics: &Generics,
    local_count: u32,
    dest_ty: Option<Ty>,
    context: &str,
) -> Result<(), LowerError> {
    MirKind::Rvalue(rvalue.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: rvalue {:?}", rvalue.kind())))?;
    match rvalue {
        Rvalue::Operand(operand) => gate_operand_in(operand, generics, local_count, context),
        Rvalue::Unary(op, ty, operand) => {
            MirKind::Unary(op.kind())
                .accepts_v1()
                .map_err(|reason| reject(reason, format!("{context}: unary operator {op:?}")))?;
            if let Some(mode) = op.mode() {
                MirKind::Mode(mode.kind())
                    .accepts_v1()
                    .map_err(|reason| reject(reason, format!("{context}: mode {mode:?}")))?;
                if !unary_takes_mode(op.kind()) && mode != Mode::Strict {
                    return Err(reject(
                        RejectionReason::OperatorModeNotAllowed,
                        format!(
                            "{context}: unary operator {:?} has no mode operand; mode must be Strict",
                            op.kind()
                        ),
                    ));
                }
            }
            let resolved = resolve_operand_ty(*ty, generics, context)?;
            if matches!(resolved, Ty::Bool) {
                if op.kind() != UnaryOpKind::Not {
                    return Err(reject(
                        RejectionReason::OperatorOnUnsupportedTy,
                        format!("{context}: unary operator on Bool is limited to Not"),
                    ));
                }
            } else {
                if !is_int_like(&resolved) {
                    return Err(reject(
                        RejectionReason::OperatorOnUnsupportedTy,
                        format!("{context}: unary operator on unsupported type {resolved:?}"),
                    ));
                }
                if matches!(op.kind(), UnaryOpKind::Abs) && !is_signed_int_like(&resolved) {
                    return Err(reject(
                        RejectionReason::OperatorOnUnsupportedTy,
                        format!("{context}: Abs on unsigned type {resolved:?}"),
                    ));
                }
            }
            gate_operand_in(operand, generics, local_count, context)
        }
        Rvalue::Binary(op, ty, left, right) => {
            MirKind::Binary(op.kind())
                .accepts_v1()
                .map_err(|reason| reject(reason, format!("{context}: binary operator {op:?}")))?;
            MirKind::Mode(op.mode().kind())
                .accepts_v1()
                .map_err(|reason| reject(reason, format!("{context}: mode {:?}", op.mode())))?;
            if !binary_takes_mode(op.kind()) && op.mode() != Mode::Strict {
                return Err(reject(
                    RejectionReason::OperatorModeNotAllowed,
                    format!(
                        "{context}: operator {:?} has no mode operand; mode byte must be Strict",
                        op.kind()
                    ),
                ));
            }
            if matches!(op.kind(), BinaryOpKind::Shl | BinaryOpKind::Shr)
                && op.mode() == Mode::Saturating
            {
                return Err(reject(
                    RejectionReason::OperatorModeNotAllowed,
                    format!("{context}: Saturating mode is not defined for shifts"),
                ));
            }
            let resolved = resolve_operand_ty(*ty, generics, context)?;
            match resolved {
                Ty::Bool => {
                    let bool_op = matches!(
                        op.kind(),
                        BinaryOpKind::BitAnd
                            | BinaryOpKind::BitOr
                            | BinaryOpKind::BitXor
                            | BinaryOpKind::BitNand
                            | BinaryOpKind::Eq
                            | BinaryOpKind::Ne
                    );
                    if !bool_op {
                        return Err(reject(
                            RejectionReason::OperatorOnUnsupportedTy,
                            format!("{context}: unsupported boolean operator {:?}", op.kind()),
                        ));
                    }
                }
                Ty::RawPointer | Ty::NonNull => {
                    if !matches!(op.kind(), BinaryOpKind::Eq | BinaryOpKind::Ne) {
                        return Err(reject(
                            RejectionReason::OperatorOnUnsupportedTy,
                            format!("{context}: reference operator must be Eq/Ne"),
                        ));
                    }
                }
                _ => {
                    let _ = gate_int_like(&resolved, generics, context)?;
                }
            }
            gate_operand_in(left, generics, local_count, context)?;
            gate_operand_in(right, generics, local_count, context)
        }
        Rvalue::Cast(from, to, operand)
        | Rvalue::TruncatingCast(from, to, operand)
        | Rvalue::SaturatingCast(from, to, operand) => {
            let from = resolve_cast_ty(*from, generics, context)?;
            let to = resolve_cast_ty(*to, generics, context)?;
            let ok = (is_int_like(&from) && is_int_like(&to))
                || (matches!(from, Ty::Bool) && is_int_like(&to))
                || (is_ref_like(&from) && is_ref_like(&to));
            if !ok {
                return Err(reject(
                    RejectionReason::NonIntCast,
                    format!("{context}: cast from {from:?} to {to:?} is not allowed"),
                ));
            }
            gate_operand_in(operand, generics, local_count, context)
        }
        Rvalue::BitCast(from, to, operand) => {
            let from = resolve_cast_ty(*from, generics, context)?;
            let to = resolve_cast_ty(*to, generics, context)?;
            if is_ref_like(&from) && is_ref_like(&to) {
                // Ref-like no-op on the u32 address; no provenance.
            } else if is_int_like(&from) && is_int_like(&to) {
                let from_bits = from.int_width_bits().unwrap_or(0);
                let to_bits = to.int_width_bits().unwrap_or(0);
                if from_bits != to_bits {
                    return Err(reject(
                        RejectionReason::NonIntCast,
                        format!("{context}: BitCast from {from:?} to {to:?} changes size"),
                    ));
                }
            } else {
                return Err(reject(
                    RejectionReason::NonIntCast,
                    format!("{context}: BitCast from {from:?} to {to:?} is not allowed"),
                ));
            }
            gate_operand_in(operand, generics, local_count, context)
        }
        Rvalue::Construct(ty, _variant, fields) => {
            gate_ty_ctx(ty, generics, 0, context)?;
            for field in fields {
                gate_operand_in(field, generics, local_count, context)?;
            }
            Ok(())
        }
        Rvalue::Extract(operand, _variant, _field) => {
            gate_aggregate_operand(operand, generics, local_count, context)
        }
        Rvalue::VariantOf(operand) => {
            gate_aggregate_operand(operand, generics, local_count, context)
        }
        Rvalue::Load(place) | Rvalue::AddressOf(place) | Rvalue::VariantAt(place) => {
            gate_place_in(place, generics, local_count, context)
        }
        Rvalue::SizeOf(ty) | Rvalue::AlignOf(ty) => gate_ty_ctx(ty, generics, 0, context),
        Rvalue::ConstValue(term) => match generics.constant_of(*term) {
            Some(value) => {
                if let Some(dest) = dest_ty {
                    let resolved = match resolve_scalar_ty(dest, generics, 0, context) {
                        Ok(ty) => ty,
                        Err(LowerError::Gate(failure))
                            if failure.reason == RejectionReason::UnsupportedType =>
                        {
                            return Err(reject(
                                RejectionReason::InvalidConstant,
                                format!("{context}: ConstValue destination is non-scalar"),
                            ));
                        }
                        Err(other) => return Err(other),
                    };
                    let _ = canonical_scalar_bits(&resolved, u128::from(value), true, context)?;
                }
                Ok(())
            }
            None => Err(reject(
                RejectionReason::GenericNotEliminated,
                format!("{context}: ConstValue({term}) does not resolve to a Term::Const"),
            )),
        },
        Rvalue::StaticPointer(_) => Ok(()),
        Rvalue::Intrinsic(intrinsic, operands) => {
            gate_intrinsic(intrinsic, context)?;
            if let Some(name) = intrinsic.system_call_name() {
                let binding = host_syscall_binding(name).ok_or_else(|| {
                    reject(
                        RejectionReason::SystemCallIntrinsic,
                        format!("{context}: system call is not allowlisted"),
                    )
                })?;
                if operands.len() != binding.mir_arity {
                    return Err(LowerError::malformed(format!(
                        "{context}: system call expects {} operands, found {} ({})",
                        binding.mir_arity,
                        operands.len(),
                        binding.name
                    )));
                }
            }
            for operand in operands {
                gate_operand_in(operand, generics, local_count, context)?;
            }
            Ok(())
        }
        Rvalue::MulAdd(_, _, _, _, _)
        | Rvalue::RoundingCast(_, _, _, _)
        | Rvalue::ChooseBits(_, _)
        | Rvalue::SizeFrom(_)
        | Rvalue::AlignFrom(_)
        | Rvalue::IsSame(_, _)
        | Rvalue::FunctionPointer(_)
        | Rvalue::CFunctionPointer(_)
        | Rvalue::TablePointer(_)
        | Rvalue::ThreadLocalPointer(_) => Ok(()),
    }
}

pub fn gate_rvalue(
    rvalue: &Rvalue,
    generics: &Generics,
    local_count: u32,
    context: &str,
) -> Result<(), LowerError> {
    gate_rvalue_in(rvalue, generics, local_count, None, context)
}

fn gate_aggregate_operand(
    operand: &Operand,
    generics: &Generics,
    local_count: u32,
    context: &str,
) -> Result<(), LowerError> {
    gate_operand_in(operand, generics, local_count, context)?;
    match operand {
        Operand::Copy(_) => Ok(()),
        _ => Err(reject(
            RejectionReason::UnsupportedType,
            format!("{context}: aggregate operand must be a local copy"),
        )),
    }
}

fn gate_function_ref(
    fref: &FunctionRef,
    generics: &Generics,
    context: &str,
) -> Result<(), LowerError> {
    MirKind::FunctionRef(fref.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: callee reference {fref:?}")))?;
    if let FunctionRef::Function(_id, arguments) = fref {
        for argument in arguments {
            gate_generic_arg_in(argument, generics, context)?;
        }
    }
    Ok(())
}

fn switch_test_ty(
    test: &Operand,
    function: Option<&Function>,
    generics: &Generics,
    context: &str,
) -> Result<Option<Ty>, LowerError> {
    match test {
        Operand::Copy(local) => match function.and_then(|f| f.local_ty(*local)) {
            Some(ty) => Ok(Some(resolve_cast_ty(ty, generics, context)?)),
            None => Ok(None),
        },
        Operand::Constant(ty, _) => Ok(Some(resolve_cast_ty(*ty, generics, context)?)),
        Operand::WideConstant(_, _) => Ok(None),
    }
}

pub fn gate_statement(
    statement: &Statement,
    generics: &Generics,
    local_count: u32,
    scope_depth: usize,
    function_name: &str,
    context: &str,
) -> Result<(), LowerError> {
    gate_statement_in(
        statement,
        generics,
        local_count,
        None,
        scope_depth,
        function_name,
        context,
    )
}

fn gate_statement_in(
    statement: &Statement,
    generics: &Generics,
    local_count: u32,
    function: Option<&Function>,
    scope_depth: usize,
    function_name: &str,
    context: &str,
) -> Result<(), LowerError> {
    MirKind::Statement(statement.kind())
        .accepts_v1()
        .map_err(|reason| {
            reject(
                reason,
                format!("{context}: statement {:?}", statement.kind()),
            )
        })?;
    match statement {
        Statement::Assign(local, rvalue) => {
            check_local(*local, local_count, context)?;
            let dest_ty = function.and_then(|f| f.local_ty(*local));
            gate_rvalue_in(rvalue, generics, local_count, dest_ty, context)
        }
        Statement::Store(place, operand) => {
            gate_place_in(place, generics, local_count, context)?;
            gate_operand_in(operand, generics, local_count, context)
        }
        Statement::Call(destination, callee, arguments) => {
            check_local(*destination, local_count, context)?;
            gate_function_ref(callee, generics, context)?;
            for argument in arguments {
                gate_operand_in(argument, generics, local_count, context)?;
            }
            Ok(())
        }
        Statement::WithStorage(local, ty, body) => {
            check_local(*local, local_count, context)?;
            gate_ty_ctx(ty, generics, 0, context)?;
            gate_body_in(
                body,
                generics,
                local_count,
                function,
                scope_depth,
                function_name,
                context,
            )
        }
        Statement::Cond(test, on_true, on_false) => {
            gate_operand_in(test, generics, local_count, context)?;
            gate_body_in(
                on_true,
                generics,
                local_count,
                function,
                scope_depth,
                function_name,
                context,
            )?;
            gate_body_in(
                on_false,
                generics,
                local_count,
                function,
                scope_depth,
                function_name,
                context,
            )
        }
        Statement::Switch(test, arms, otherwise) => {
            gate_operand_in(test, generics, local_count, context)?;
            let test_ty = switch_test_ty(test, function, generics, context)?;
            for arm in arms {
                for &key in &arm.keys {
                    let valid = match &test_ty {
                        Some(ty) => canonical_switch_key_for(key, ty).is_some(),
                        None => canonical_switch_key(key).is_some(),
                    };
                    if !valid {
                        return Err(LowerError::limit("switch_key_bits", 128, 64));
                    }
                }
                gate_body_in(
                    &arm.body,
                    generics,
                    local_count,
                    function,
                    scope_depth,
                    function_name,
                    context,
                )?;
            }
            gate_body_in(
                otherwise,
                generics,
                local_count,
                function,
                scope_depth,
                function_name,
                context,
            )
        }
        Statement::Block(body) | Statement::Loop(body) => gate_body_in(
            body,
            generics,
            local_count,
            function,
            scope_depth + 1,
            function_name,
            context,
        ),
        Statement::Exit(depth) => {
            if (*depth as usize) >= scope_depth {
                return Err(LowerError::malformed(format!(
                    "{context}: Exit({depth}) names no enclosing block or loop (depth {scope_depth})"
                )));
            }
            Ok(())
        }
        Statement::Return(operand) => gate_operand_in(operand, generics, local_count, context),
        Statement::Label(_) => Ok(()),
        Statement::Abort(kind) => MirKind::Abort(kind.kind())
            .accepts_v1()
            .map_err(|reason| reject(reason, format!("{context}: abort {kind:?}"))),
        Statement::Unreachable => Ok(()),
        Statement::Vector(_, _)
        | Statement::Bulk(_, _, _)
        | Statement::ReadConstant(_, _, _, _)
        | Statement::WithWitness(_, _, _, _, _) => Ok(()),
    }
}

pub fn gate_body(
    body: &Body,
    generics: &Generics,
    local_count: u32,
    scope_depth: usize,
    function_name: &str,
    prefix: &str,
) -> Result<(), LowerError> {
    gate_body_in(
        body,
        generics,
        local_count,
        None,
        scope_depth,
        function_name,
        prefix,
    )
}

fn gate_body_in(
    body: &Body,
    generics: &Generics,
    local_count: u32,
    function: Option<&Function>,
    scope_depth: usize,
    function_name: &str,
    prefix: &str,
) -> Result<(), LowerError> {
    for (index, statement) in body.iter().enumerate() {
        let context = format!(
            "{prefix}#{index} in fn {function_name}: {:?}",
            statement.kind()
        );
        gate_statement_in(
            statement,
            generics,
            local_count,
            function,
            scope_depth,
            function_name,
            &context,
        )?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct SignatureTypeFacts {
    aggregate: bool,
    contains_ref: bool,
}

fn signature_degree_error(context: &str) -> LowerError {
    reject(
        RejectionReason::GenericNotEliminated,
        format!("{context}: type signature resolution exceeded depth"),
    )
}

fn signature_ty_facts(
    ty: Ty,
    generics: &Generics,
    declarations: &[crate::mir::Declaration],
    depth: usize,
    context: &str,
) -> Result<SignatureTypeFacts, LowerError> {
    if depth > MAX_TERM_DEPTH {
        return Err(signature_degree_error(context));
    }
    match ty {
        Ty::RawPointer | Ty::NonNull => Ok(SignatureTypeFacts {
            aggregate: false,
            contains_ref: true,
        }),
        Ty::Term(index) => {
            let term = generics.term_at(index).ok_or_else(|| {
                reject(
                    RejectionReason::GenericNotEliminated,
                    format!("{context}: generic term {index} is unresolved"),
                )
            })?;
            signature_term_facts(term, generics, declarations, depth + 1, context)
        }
        _ => Ok(SignatureTypeFacts {
            aggregate: false,
            contains_ref: false,
        }),
    }
}

fn signature_term_facts(
    term: &Term,
    generics: &Generics,
    declarations: &[crate::mir::Declaration],
    depth: usize,
    context: &str,
) -> Result<SignatureTypeFacts, LowerError> {
    if depth > MAX_TERM_DEPTH {
        return Err(signature_degree_error(context));
    }
    match term {
        Term::Type(ty) => signature_ty_facts(*ty, generics, declarations, depth, context),
        Term::FixedArray(ty, _) => {
            let inner = signature_ty_facts(*ty, generics, declarations, depth + 1, context)?;
            Ok(SignatureTypeFacts {
                aggregate: true,
                contains_ref: inner.contains_ref,
            })
        }
        Term::Array(elem, _) => {
            let elem_term = generics.term_at(*elem).ok_or_else(|| {
                reject(
                    RejectionReason::GenericNotEliminated,
                    format!("{context}: generic term {elem} is unresolved"),
                )
            })?;
            let inner =
                signature_term_facts(elem_term, generics, declarations, depth + 1, context)?;
            Ok(SignatureTypeFacts {
                aggregate: true,
                contains_ref: inner.contains_ref,
            })
        }
        Term::Named(id, args) => {
            let mut contains_ref = false;
            for arg in args {
                let arg_term = generics.term_at(*arg).ok_or_else(|| {
                    reject(
                        RejectionReason::GenericNotEliminated,
                        format!("{context}: generic term {arg} is unresolved"),
                    )
                })?;
                if signature_term_facts(arg_term, generics, declarations, depth + 1, context)?
                    .contains_ref
                {
                    contains_ref = true;
                }
            }
            if let Some(declaration) = declarations
                .iter()
                .find(|declaration| declaration.id == *id)
            {
                if let DeclarationKind::Type(definition) = &declaration.kind {
                    for variant in &definition.variants {
                        for field_ty in variant {
                            if signature_ty_facts(
                                *field_ty,
                                &definition.generics,
                                declarations,
                                depth + 1,
                                context,
                            )?
                            .contains_ref
                            {
                                contains_ref = true;
                            }
                        }
                    }
                }
            }
            Ok(SignatureTypeFacts {
                aggregate: true,
                contains_ref,
            })
        }
        _ => Ok(SignatureTypeFacts {
            aggregate: false,
            contains_ref: false,
        }),
    }
}

fn gate_function_signature(
    function: &Function,
    is_entry: bool,
    declarations: &[crate::mir::Declaration],
) -> Result<(), LowerError> {
    let context = format!("fn {}", function.name);
    for ty in &function.parameters {
        let facts = signature_ty_facts(*ty, &function.generics, declarations, 0, &context)?;
        if is_entry && facts.contains_ref {
            return Err(reject(
                RejectionReason::UnsupportedType,
                format!("{context}: external entry parameter contains Ref"),
            ));
        }
        if facts.aggregate && facts.contains_ref {
            return Err(reject(
                RejectionReason::UnsupportedType,
                format!("{context}: aggregate parameter contains Ref"),
            ));
        }
    }
    if is_entry {
        let facts = signature_ty_facts(
            function.result,
            &function.generics,
            declarations,
            0,
            &context,
        )?;
        if facts.contains_ref {
            return Err(reject(
                RejectionReason::UnsupportedType,
                format!("{context}: external entry result contains Ref"),
            ));
        }
    }
    Ok(())
}

pub fn gate_function(function: &Function) -> Result<(), LowerError> {
    let context = format!("fn {}", function.name);
    if function.generics.parameter_count != 0 {
        return Err(reject(
            RejectionReason::GenericNotEliminated,
            format!(
                "{context}: specialized function still has {} generic parameters",
                function.generics.parameter_count
            ),
        ));
    }
    if matches!(function.entry, Entry::Resume) {
        return Err(reject(
            RejectionReason::Coroutines,
            format!("{context}: coroutine Entry::Resume"),
        ));
    }
    for term in &function.generics.terms {
        gate_term_in(term, &function.generics, 0, &context)?;
    }
    for ty in &function.parameters {
        gate_ty_ctx(ty, &function.generics, 0, &context)?;
    }
    gate_ty_ctx(&function.result, &function.generics, 0, &context)?;
    for ty in &function.variables {
        gate_ty_ctx(ty, &function.generics, 0, &context)?;
    }
    let local_count = function.local_count();
    gate_body_in(
        &function.body,
        &function.generics,
        local_count,
        Some(function),
        0,
        &function.name,
        &format!("{context} statement"),
    )
}

fn gate_constant_ctx(
    constant: &Constant,
    generics: &Generics,
    depth: usize,
    context: &str,
) -> Result<u64, LowerError> {
    if depth > MAX_CONSTANT_DEPTH {
        return Err(LowerError::limit(
            "constant_depth",
            depth as u64,
            MAX_CONSTANT_DEPTH as u64,
        ));
    }
    match constant {
        Constant::Scalar(ty, bits) => {
            gate_ty_ctx(ty, generics, 0, context)?;
            if *bits > u64::MAX as u128 {
                return Err(reject(
                    RejectionReason::Int128,
                    format!("{context}: static scalar constant wider than 64 bits"),
                ));
            }
            let resolved = match resolve_scalar_ty(*ty, generics, 0, context) {
                Ok(ty) => ty,
                Err(LowerError::Gate(failure))
                    if failure.reason == RejectionReason::UnsupportedType =>
                {
                    return Err(reject(
                        RejectionReason::InvalidConstant,
                        format!("{context}: non-scalar static scalar type {ty:?}"),
                    ));
                }
                Err(other) => return Err(other),
            };
            let _ = canonical_scalar_bits(&resolved, *bits, false, context)?;
            Ok(scalar_bytes(&resolved))
        }
        Constant::Aggregate(ty, _variant, fields) => {
            gate_ty_ctx(ty, generics, 0, context)?;
            let mut total: u64 = 8;
            for field in fields {
                let bytes = gate_constant_ctx(field, generics, depth + 1, context)?;
                let padded = round_up_8(bytes);
                total = total.checked_add(padded).ok_or_else(|| {
                    LowerError::limit("static_bytes", u64::MAX, MAX_BYTECODE_BYTES_V1)
                })?;
                if total > MAX_BYTECODE_BYTES_V1 {
                    return Err(LowerError::limit(
                        "static_bytes",
                        total,
                        MAX_BYTECODE_BYTES_V1,
                    ));
                }
            }
            Ok(total)
        }
        Constant::Function(_, _) => Err(reject(
            RejectionReason::FunctionPointer,
            format!("{context}: function pointer in static initializer"),
        )),
        Constant::Table(_) => Err(reject(
            RejectionReason::TablePointer,
            format!("{context}: table pointer in static initializer"),
        )),
        Constant::Static(_, _) => Err(reject(
            RejectionReason::RelocatableStatic,
            format!("{context}: pointer to a static in static initializer"),
        )),
        Constant::Repeat(ty, count, element) => {
            gate_ty_ctx(ty, generics, 0, context)?;
            let field_bytes = gate_constant_ctx(element, generics, depth + 1, context)?;
            let type_bytes = match resolve_scalar_ty(*ty, generics, 0, context) {
                Ok(resolved) => scalar_bytes(&resolved),
                Err(LowerError::Gate(failure))
                    if failure.reason == RejectionReason::UnsupportedType =>
                {
                    0
                }
                Err(other) => return Err(other),
            };
            let elem_bytes = field_bytes.max(type_bytes);
            if elem_bytes == 0 {
                if *count > MAX_BYTECODE_BYTES_V1 {
                    return Err(LowerError::limit(
                        "static_bytes",
                        *count,
                        MAX_BYTECODE_BYTES_V1,
                    ));
                }
                return Ok(0);
            }
            let total = elem_bytes.checked_mul(*count).ok_or_else(|| {
                LowerError::limit("static_bytes", u64::MAX, MAX_BYTECODE_BYTES_V1)
            })?;
            if total > MAX_BYTECODE_BYTES_V1 {
                return Err(LowerError::limit(
                    "static_bytes",
                    total,
                    MAX_BYTECODE_BYTES_V1,
                ));
            }
            Ok(total)
        }
    }
}

pub fn gate_constant(constant: &Constant, context: &str) -> Result<(), LowerError> {
    let _ = gate_constant_ctx(constant, &empty_generics(), 0, context)?;
    Ok(())
}

/// Collect callee function ids from a (possibly nested) body without recursion
/// depth risk on hostile input.
fn collect_callees(body: &[Statement], out: &mut Vec<ItemId>) {
    let mut stack: Vec<&[Statement]> = vec![body];
    while let Some(current) = stack.pop() {
        for statement in current {
            match statement {
                Statement::Call(_, FunctionRef::Function(id, _), _) => out.push(*id),
                Statement::WithStorage(_, _, nested)
                | Statement::WithWitness(_, _, _, _, nested)
                | Statement::Block(nested)
                | Statement::Loop(nested) => stack.push(nested.as_slice()),
                Statement::Cond(_, then_body, else_body) => {
                    stack.push(then_body.as_slice());
                    stack.push(else_body.as_slice());
                }
                Statement::Switch(_, arms, otherwise) => {
                    for arm in arms {
                        stack.push(arm.body.as_slice());
                    }
                    stack.push(otherwise.as_slice());
                }
                _ => {}
            }
        }
    }
}

/// Function ids reachable from `program.roots` through `Call(Function)`
/// (docs/design/lowering.md §3 item 2: requested roots only; no implicit
/// `main`/public functions).
fn reachable_function_ids(program: &MirProgram) -> Vec<ItemId> {
    let mut reachable: Vec<ItemId> = Vec::new();
    let mut work: Vec<ItemId> = program.roots.clone();
    while let Some(id) = work.pop() {
        if reachable.contains(&id) {
            continue;
        }
        let Some(function) = program.functions.iter().find(|f| f.id == id) else {
            continue;
        };
        reachable.push(id);
        let mut callees: Vec<ItemId> = Vec::new();
        collect_callees(&function.body, &mut callees);
        for callee in callees {
            if !reachable.contains(&callee) {
                work.push(callee);
            }
        }
    }
    reachable
}

/// Reject MIR produced under any target other than `rattle-vm-v1`
/// (`docs/design/lowering.md` §3 item 1). This runs before layout resolution so
/// bits64/x86-64 layouts are never reinterpreted as 32-bit guest addresses.
pub fn validate_target_profile(target: &TargetProfile) -> Result<(), LowerError> {
    if *target != TargetProfile::RATTLE_VM_V1 {
        return Err(LowerError::malformed(format!(
            "MIR target profile does not match rattle-vm-v1: expected {:?}, found {:?}",
            TargetProfile::RATTLE_VM_V1,
            target
        )));
    }
    Ok(())
}

pub fn gate_program(program: &MirProgram) -> Result<(), LowerError> {
    validate_target_profile(&program.target)?;
    for declaration in &program.declarations {
        let context = format!("declaration {}", declaration.name);
        match &declaration.kind {
            DeclarationKind::Type(definition) => {
                if definition.generics.parameter_count != 0 {
                    return Err(reject(
                        RejectionReason::GenericNotEliminated,
                        format!(
                            "{context}: specialized type still has {} generic parameters",
                            definition.generics.parameter_count
                        ),
                    ));
                }
                for term in &definition.generics.terms {
                    gate_term_in(term, &definition.generics, 0, &context)?;
                }
                for variant in &definition.variants {
                    for ty in variant {
                        gate_ty_ctx(ty, &definition.generics, 0, &context)?;
                    }
                }
                if let Some(tag) = definition.repr.tag {
                    if tag.width_bits() > 64 {
                        return Err(reject(
                            RejectionReason::Int128,
                            format!("{context}: repr tag wider than 64 bits"),
                        ));
                    }
                }
            }
            DeclarationKind::Impl => {}
            DeclarationKind::ThreadLocal => {
                return Err(reject(
                    RejectionReason::ThreadLocal,
                    format!("{context}: thread-local declaration"),
                ))
            }
            DeclarationKind::Static(static_decl) => {
                let generics = Generics {
                    parameter_count: 0,
                    terms: static_decl.terms.clone(),
                };
                for term in &static_decl.terms {
                    gate_term_in(term, &generics, 0, &context)?;
                }
                gate_ty_ctx(&static_decl.ty, &generics, 0, &context)?;
                if static_decl.writable {
                    return Err(reject(
                        RejectionReason::WritableStatic,
                        format!("{context}: writable static (v1 statics are read-only)"),
                    ));
                }
                let _ = gate_constant_ctx(&static_decl.initial, &generics, 0, &context)?;
            }
        }
    }
    let reachable = reachable_function_ids(program);
    for function in &program.functions {
        if reachable.contains(&function.id) {
            gate_function(function)?;
            let is_entry = program.roots.contains(&function.id);
            gate_function_signature(function, is_entry, &program.declarations)?;
        }
    }
    Ok(())
}

pub fn validate_limits(program: &MirProgram) -> Result<(), LowerError> {
    let function_count = program.functions.len() as u64;
    if function_count > MAX_FUNCTIONS_V1 as u64 {
        return Err(LowerError::limit(
            "functions",
            function_count,
            MAX_FUNCTIONS_V1 as u64,
        ));
    }
    let mut type_count: u64 = 0;
    let mut static_count: u64 = 0;
    for declaration in &program.declarations {
        match &declaration.kind {
            DeclarationKind::Type(_) => type_count += 1,
            DeclarationKind::Static(_) => static_count += 1,
            DeclarationKind::Impl | DeclarationKind::ThreadLocal => {}
        }
    }
    if type_count > MAX_TYPES_V1 as u64 {
        return Err(LowerError::limit("types", type_count, MAX_TYPES_V1 as u64));
    }
    if static_count > MAX_STATICS_V1 as u64 {
        return Err(LowerError::limit(
            "statics",
            static_count,
            MAX_STATICS_V1 as u64,
        ));
    }
    for function in &program.functions {
        let locals = function.parameters.len() as u64 + function.variables.len() as u64;
        if locals > MAX_LOCALS_V1 as u64 {
            return Err(LowerError::limit(
                "locals_per_function",
                locals,
                MAX_LOCALS_V1 as u64,
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn pointer_operand_constants_match_static_gate() {
        for ty in [super::Ty::RawPointer, super::Ty::NonNull] {
            for bits in [0u64, 1, u64::MAX] {
                let operand = super::gate_operand(&super::Operand::Constant(ty, bits), 0, "test");
                let constant =
                    super::gate_constant(&super::Constant::Scalar(ty, u128::from(bits)), "test");
                if ty == super::Ty::RawPointer && bits == 0 {
                    assert_eq!(operand, Ok(()));
                    assert_eq!(constant, Ok(()));
                } else {
                    assert!(operand.is_err(), "{ty:?} {bits}");
                    assert!(constant.is_err(), "{ty:?} {bits}");
                    assert_eq!(operand, constant);
                }
            }
        }
    }
    use super::*;
    use crate::example::add_program;
    use crate::gate::BinaryOpKind;
    use crate::mir::{
        AbortKind, BinaryOp, Declaration, DeclarationKind, Generics, IntTy, Rvalue, Static, Term,
        VectorOp,
    };

    fn base_function() -> Function {
        Function {
            id: 1,
            name: String::from("f"),
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            parameters: vec![Ty::Int(IntTy::U32)],
            result: Ty::Int(IntTy::U32),
            variables: vec![],
            entry: Entry::Start,
            body: vec![Statement::Return(Operand::Copy(0))],
        }
    }

    fn program_with(function: Function) -> MirProgram {
        MirProgram {
            functions: vec![function],
            declarations: vec![],
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        }
    }

    #[test]
    fn add_example_passes_the_gate() {
        assert_eq!(gate_program(&add_program()), Ok(()));
        assert_eq!(validate_limits(&add_program()), Ok(()));
    }

    #[test]
    fn non_v1_target_profiles_are_rejected() {
        let mut bad = Vec::new();
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.pointer_bits = 64;
        bad.push(p);
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.pointer_align = 8;
        bad.push(p);
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.int_max_align = 16;
        bad.push(p);
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.page_size = 4096;
        bad.push(p);
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.max_atomic_size = 8;
        bad.push(p);
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.little_endian = false;
        bad.push(p);
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.has_system_calls = false;
        bad.push(p);
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.has_mapping = true;
        bad.push(p);
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.has_threads = true;
        bad.push(p);
        let mut p = TargetProfile::RATTLE_VM_V1;
        p.has_thread_locals = true;
        bad.push(p);

        for profile in bad {
            let mut program = program_with(base_function());
            program.target = profile;
            let err = gate_program(&program).expect_err("non-v1 target rejected");
            assert!(matches!(err, LowerError::Malformed(_)));
        }
        assert_eq!(
            validate_target_profile(&TargetProfile::RATTLE_VM_V1),
            Ok(())
        );
    }

    #[test]
    fn gate_checks_only_reachable_functions() {
        let exported = base_function();
        let helper = Function {
            id: 2,
            name: String::from("helper"),
            parameters: vec![Ty::Float(crate::mir::Format::Binary32)],
            body: vec![Statement::Return(Operand::Copy(0))],
            ..base_function()
        };
        let mut program = MirProgram {
            functions: vec![exported, helper],
            declarations: vec![],
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        assert_eq!(gate_program(&program), Ok(()));
        program.roots.push(2);
        let err = gate_program(&program).expect_err("rooted float helper rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::Floats);
        }
    }

    #[test]
    fn gate_rejects_remaining_generic_parameters() {
        let mut function = base_function();
        function.generics.parameter_count = 1;
        let err = gate_program(&program_with(function)).expect_err("generic fn rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::GenericNotEliminated);
        }

        let program = MirProgram {
            functions: vec![base_function()],
            target: TargetProfile::RATTLE_VM_V1,
            declarations: vec![Declaration {
                id: 9,
                name: String::from("G"),
                kind: DeclarationKind::Type(crate::mir::TypeDefinition {
                    generics: Generics {
                        parameter_count: 1,
                        terms: Vec::new(),
                    },
                    variants: vec![],
                    repr: crate::mir::Repr::default(),
                    hides_niche: false,
                }),
            }],
            roots: vec![1],
        };
        let err = gate_program(&program).expect_err("generic type rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::GenericNotEliminated);
        }
    }

    #[test]
    fn reject_table_variants() {
        let function = Function {
            body: vec![Statement::Vector(0, VectorOp::LaneIndices)],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("vector rejected");
        match err {
            LowerError::Gate(failure) => assert_eq!(failure.reason, RejectionReason::Vectors),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(validate_limits(&program_with(base_function())), Ok(()));
    }

    #[test]
    fn reject_float_binary() {
        let function = Function {
            body: vec![Statement::Return(Operand::Copy(0))],
            parameters: vec![Ty::Float(crate::mir::Format::Binary32)],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("float param rejected");
        assert!(matches!(err, LowerError::Gate(_)));
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::Floats);
        }

        let function = Function {
            body: vec![Statement::Assign(
                1,
                Rvalue::Binary(
                    BinaryOp::CopySign,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(0),
                    Operand::Copy(0),
                ),
            )],
            variables: vec![Ty::Int(IntTy::U32)],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("float binary rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::Floats);
        }
    }

    #[test]
    fn reject_bool_binary_and_bad_modes() {
        let function = Function {
            body: vec![Statement::Assign(
                1,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Bool,
                    Operand::Copy(0),
                    Operand::Copy(0),
                ),
            )],
            parameters: vec![Ty::Bool],
            variables: vec![Ty::Bool],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("bool Add rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::OperatorOnUnsupportedTy);
        }

        let function = Function {
            body: vec![Statement::Assign(
                1,
                Rvalue::Binary(
                    BinaryOp::Min(Mode::Wrapping),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(0),
                    Operand::Copy(0),
                ),
            )],
            variables: vec![Ty::Int(IntTy::U32)],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("Min mode rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::OperatorModeNotAllowed);
        }

        let function = Function {
            body: vec![Statement::Assign(
                1,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::AnyNan),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(0),
                    Operand::Copy(0),
                ),
            )],
            variables: vec![Ty::Int(IntTy::U32)],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("AnyNan rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::Floats);
        }

        let function = Function {
            body: vec![Statement::Assign(
                1,
                Rvalue::Unary(
                    crate::mir::UnaryOp::Abs(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(0),
                ),
            )],
            variables: vec![Ty::Int(IntTy::U32)],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("Abs on unsigned rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::OperatorOnUnsupportedTy);
        }
        assert_eq!(
            crate::gate::MirKind::Binary(BinaryOpKind::Minimum).accepts_v1(),
            Err(RejectionReason::Floats)
        );
    }

    #[test]
    fn reject_wide_and_int128() {
        let function = Function {
            body: vec![Statement::Assign(
                1,
                Rvalue::Operand(Operand::WideConstant(Ty::Int(IntTy::U64), 1u128 << 70)),
            )],
            variables: vec![Ty::Int(IntTy::U64)],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("WideConstant rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::Int128);
        }

        let function = Function {
            body: vec![Statement::Return(Operand::Copy(0))],
            parameters: vec![Ty::Int(IntTy::U128)],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("u128 rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::Int128);
        }

        // A scalar constant wider than 64 bits in a static initializer.
        let program = MirProgram {
            functions: Vec::new(),
            target: TargetProfile::RATTLE_VM_V1,
            declarations: vec![Declaration {
                id: 2,
                name: String::from("BIG"),
                kind: DeclarationKind::Static(Static {
                    id: 2,
                    name: String::from("BIG"),
                    terms: Vec::new(),
                    ty: Ty::Int(IntTy::U64),
                    initial: Constant::Scalar(Ty::Int(IntTy::U64), 1u128 << 64),
                    writable: false,
                }),
            }],
            roots: vec![2],
        };
        let err = gate_program(&program).expect_err("wide scalar rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::Int128);
        }
    }

    #[test]
    fn reject_generics_and_witness_uses() {
        let mut f = base_function();
        f.body = vec![Statement::Call(
            1,
            FunctionRef::Method(GenericArg::FromTable(Operand::Copy(0)), 7, 0, Vec::new()),
            Vec::new(),
        )];
        f.variables = vec![Ty::Int(IntTy::U32)];
        let err = gate_program(&program_with(f)).expect_err("method rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::MethodCall);
        }

        let mut f = base_function();
        f.body = vec![Statement::Assign(1, Rvalue::ConstValue(4))];
        f.variables = vec![Ty::Int(IntTy::U32)];
        let err = gate_program(&program_with(f)).expect_err("unresolved ConstValue rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::GenericNotEliminated);
        }

        let mut f = base_function();
        f.generics = Generics {
            parameter_count: 0,
            terms: vec![Term::Const(9)],
        };
        f.body = vec![Statement::Assign(1, Rvalue::ConstValue(0))];
        f.variables = vec![Ty::Int(IntTy::U32)];
        assert_eq!(gate_program(&program_with(f)), Ok(()));

        let mut f = base_function();
        f.body = vec![Statement::WithWitness(
            Operand::Copy(0),
            7,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )];
        let err = gate_program(&program_with(f)).expect_err("witness rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::Witness);
        }

        let mut f = base_function();
        f.body = vec![Statement::Assign(1, Rvalue::SizeFrom(GenericArg::Known(0)))];
        f.variables = vec![Ty::Int(IntTy::U32)];
        let err = gate_program(&program_with(f)).expect_err("SizeFrom rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::GenericNotEliminated);
        }
    }

    #[test]
    fn reject_thread_local_and_mutable_statics() {
        let program = MirProgram {
            functions: Vec::new(),
            target: TargetProfile::RATTLE_VM_V1,
            declarations: vec![Declaration {
                id: 3,
                name: String::from("TLS"),
                kind: DeclarationKind::ThreadLocal,
            }],
            roots: Vec::new(),
        };
        let err = gate_program(&program).expect_err("thread local rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::ThreadLocal);
        }

        let program = MirProgram {
            functions: Vec::new(),
            target: TargetProfile::RATTLE_VM_V1,
            declarations: vec![Declaration {
                id: 4,
                name: String::from("COUNTER"),
                kind: DeclarationKind::Static(Static {
                    id: 4,
                    name: String::from("COUNTER"),
                    terms: Vec::new(),
                    ty: Ty::Int(IntTy::U64),
                    initial: Constant::Scalar(Ty::Int(IntTy::U64), 0),
                    writable: true,
                }),
            }],
            roots: vec![4],
        };
        let err = gate_program(&program).expect_err("mutable static rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::WritableStatic);
        }

        let program = MirProgram {
            functions: Vec::new(),
            target: TargetProfile::RATTLE_VM_V1,
            declarations: vec![Declaration {
                id: 5,
                name: String::from("PTR"),
                kind: DeclarationKind::Static(Static {
                    id: 5,
                    name: String::from("PTR"),
                    terms: Vec::new(),
                    ty: Ty::RawPointer,
                    initial: Constant::Static(4, 8),
                    writable: false,
                }),
            }],
            roots: vec![5],
        };
        let err = gate_program(&program).expect_err("relocatable static rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::RelocatableStatic);
        }
    }

    #[test]
    fn reject_indirect_and_unlisted_intrinsics() {
        let mut f = base_function();
        f.body = vec![Statement::Call(
            0,
            FunctionRef::Indirect(Operand::Copy(0)),
            Vec::new(),
        )];
        let err = gate_program(&program_with(f)).expect_err("indirect rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::IndirectCall);
        }

        let mut f = base_function();
        f.body = vec![Statement::Assign(
            1,
            Rvalue::Intrinsic(
                crate::mir::Intrinsic::BlackBox(Ty::Int(IntTy::U32)),
                vec![Operand::Copy(0)],
            ),
        )];
        f.variables = vec![Ty::Int(IntTy::U32)];
        let err = gate_program(&program_with(f)).expect_err("black_box rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::UnlistedIntrinsic);
        }

        let mut f = base_function();
        f.body = vec![Statement::Assign(
            1,
            Rvalue::Intrinsic(
                crate::mir::Intrinsic::SystemCall(b"write".to_vec()),
                vec![Operand::Copy(0)],
            ),
        )];
        f.variables = vec![Ty::Int(IntTy::U32)];
        let err = gate_program(&program_with(f)).expect_err("non-report system call rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::SystemCallIntrinsic);
        }

        let mut f = base_function();
        f.body = vec![Statement::Assign(
            1,
            Rvalue::Intrinsic(
                crate::mir::Intrinsic::SystemCall(b"report".to_vec()),
                vec![Operand::Copy(0), Operand::Constant(Ty::Int(IntTy::U32), 3)],
            ),
        )];
        f.variables = vec![Ty::Int(IntTy::U32)];
        assert_eq!(gate_program(&program_with(f)), Ok(()));
    }

    #[test]
    fn exit_depths_and_locals() {
        let mut f = base_function();
        f.body = vec![Statement::Exit(0)];
        let err = gate_program(&program_with(f)).expect_err("bare Exit rejected");
        assert!(matches!(err, LowerError::Malformed(_)));

        let mut f = base_function();
        f.body = vec![Statement::Block(vec![
            Statement::Exit(0),
            Statement::Loop(vec![Statement::Exit(1)]),
        ])];
        assert_eq!(gate_program(&program_with(f)), Ok(()));

        let mut f = base_function();
        f.body = vec![Statement::Block(vec![Statement::Exit(1)])];
        let err = gate_program(&program_with(f)).expect_err("too deep Exit rejected");
        assert!(matches!(err, LowerError::Malformed(_)));

        let mut f = base_function();
        f.body = vec![Statement::Return(Operand::Copy(5))];
        let err = gate_program(&program_with(f)).expect_err("bad local rejected");
        assert!(matches!(err, LowerError::Malformed(_)));

        let mut f = base_function();
        f.variables = vec![Ty::Bool; 4096];
        let err = validate_limits(&program_with(f)).expect_err("too many locals");
        match err {
            LowerError::LimitExceeded(violation) => {
                assert_eq!(violation.what, "locals_per_function");
                assert_eq!(violation.found, 4097);
                assert_eq!(violation.max, 4096);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn switch_keys_and_switch_body() {
        let mut f = base_function();
        f.body = vec![Statement::Switch(
            Operand::Copy(0),
            vec![crate::mir::Arm {
                keys: vec![0, 1],
                body: vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 7))],
            }],
            vec![Statement::Abort(AbortKind::UserAbort)],
        )];
        assert_eq!(gate_program(&program_with(f)), Ok(()));

        let mut f = base_function();
        f.body = vec![Statement::Switch(
            Operand::Copy(0),
            vec![crate::mir::Arm {
                keys: vec![1u128 << 64],
                body: Vec::new(),
            }],
            Vec::new(),
        )];
        let err = gate_program(&program_with(f)).expect_err("u128 key rejected");
        match err {
            LowerError::LimitExceeded(violation) => {
                assert_eq!(violation.what, "switch_key_bits");
                assert_eq!(violation.max, 64);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn extract_needs_a_local_operand() {
        let mut f = base_function();
        f.body = vec![Statement::Assign(
            1,
            Rvalue::Extract(Operand::Constant(Ty::Int(IntTy::U32), 0), 0, 0),
        )];
        f.variables = vec![Ty::Int(IntTy::U32)];
        let err = gate_program(&program_with(f)).expect_err("constant aggregate rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::UnsupportedType);
        }
    }

    #[test]
    fn bool_and_pointer_ops_are_allowed() {
        let mut f = base_function();
        f.parameters = vec![Ty::Bool, Ty::Bool];
        f.variables = vec![Ty::Bool, Ty::Bool, Ty::Bool];
        f.body = vec![
            Statement::Assign(
                2,
                Rvalue::Unary(crate::mir::UnaryOp::Not, Ty::Bool, Operand::Copy(0)),
            ),
            Statement::Assign(
                3,
                Rvalue::Binary(BinaryOp::Eq, Ty::Bool, Operand::Copy(0), Operand::Copy(1)),
            ),
            Statement::Assign(
                4,
                Rvalue::Binary(
                    BinaryOp::BitAnd,
                    Ty::Bool,
                    Operand::Copy(2),
                    Operand::Copy(3),
                ),
            ),
            Statement::Return(Operand::Copy(4)),
        ];
        assert_eq!(gate_program(&program_with(f)), Ok(()));

        let mut f = base_function();
        f.parameters = vec![];
        f.variables = vec![Ty::RawPointer, Ty::NonNull, Ty::Bool, Ty::NonNull];
        f.body = vec![
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Eq,
                    Ty::RawPointer,
                    Operand::Copy(0),
                    Operand::Copy(1),
                ),
            ),
            Statement::Assign(
                3,
                Rvalue::BitCast(Ty::NonNull, Ty::RawPointer, Operand::Copy(1)),
            ),
            Statement::Return(Operand::Copy(2)),
        ];
        assert_eq!(gate_program(&program_with(f)), Ok(()));

        let mut f = base_function();
        f.body = vec![Statement::Assign(
            1,
            Rvalue::Unary(
                crate::mir::UnaryOp::Neg,
                Ty::Int(IntTy::U32),
                Operand::Copy(0),
            ),
        )];
        f.variables = vec![Ty::Int(IntTy::U32)];
        assert_eq!(gate_program(&program_with(f)), Ok(()));
    }

    #[test]
    fn gate_rejects_ref_in_entry_signatures_and_aggregate_params() {
        fn assert_unsupported(err: LowerError) {
            match err {
                LowerError::Gate(failure) => {
                    assert_eq!(failure.reason, RejectionReason::UnsupportedType)
                }
                other => panic!("unexpected {other:?}"),
            }
        }

        // Direct scalar Ref in an external entry parameter/result.
        let mut f = base_function();
        f.parameters = vec![Ty::RawPointer];
        f.body = vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 0))];
        assert_unsupported(
            gate_program(&program_with(f)).expect_err("entry RawPointer param rejected"),
        );
        let mut f = base_function();
        f.result = Ty::NonNull;
        f.body = vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 0))];
        assert_unsupported(
            gate_program(&program_with(f)).expect_err("entry NonNull result rejected"),
        );
        let mut f = base_function();
        f.generics.terms = vec![Term::Type(Ty::RawPointer)];
        f.parameters = vec![Ty::Term(0)];
        f.body = vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 0))];
        assert_unsupported(
            gate_program(&program_with(f)).expect_err("entry term RawPointer param rejected"),
        );

        // Aggregate parameter/result containing Ref.
        let mut f = base_function();
        f.generics.terms = vec![Term::FixedArray(Ty::NonNull, 2)];
        f.parameters = vec![Ty::Term(0)];
        f.body = vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 0))];
        assert_unsupported(
            gate_program(&program_with(f)).expect_err("entry aggregate Ref param rejected"),
        );
        let mut f = base_function();
        f.generics.terms = vec![Term::FixedArray(Ty::RawPointer, 2)];
        f.result = Ty::Term(0);
        f.body = vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 0))];
        assert_unsupported(
            gate_program(&program_with(f)).expect_err("entry aggregate Ref result rejected"),
        );

        // Non-entry aggregate parameter containing Ref through FixedArray/Named.
        let mut root = base_function();
        root.body = vec![
            Statement::Call(
                0,
                FunctionRef::Function(2, Vec::new()),
                vec![Operand::Copy(0)],
            ),
            Statement::Return(Operand::Copy(0)),
        ];
        let helper = Function {
            id: 2,
            name: String::from("helper"),
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::FixedArray(Ty::RawPointer, 2)],
            },
            parameters: vec![Ty::Term(0)],
            result: Ty::Int(IntTy::U32),
            variables: Vec::new(),
            entry: Entry::Start,
            body: vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 0))],
        };
        let program = MirProgram {
            functions: vec![root.clone(), helper.clone()],
            declarations: Vec::new(),
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        assert_unsupported(
            gate_program(&program).expect_err("non-entry aggregate Ref param rejected"),
        );

        let mut allowed = helper.clone();
        allowed.generics.terms = vec![Term::FixedArray(Ty::Int(IntTy::U32), 2)];
        let program = MirProgram {
            functions: vec![root.clone(), allowed],
            declarations: Vec::new(),
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        assert_eq!(gate_program(&program), Ok(()));

        let pair_id: ItemId = 9;
        let named = Function {
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(pair_id, Vec::new())],
            },
            ..helper.clone()
        };
        let declaration = crate::mir::Declaration {
            id: pair_id,
            name: String::from("Pair"),
            kind: DeclarationKind::Type(crate::mir::TypeDefinition {
                generics: Generics {
                    parameter_count: 0,
                    terms: Vec::new(),
                },
                variants: vec![vec![Ty::Int(IntTy::U32), Ty::RawPointer]],
                repr: crate::mir::Repr::default(),
                hides_niche: false,
            }),
        };
        let program = MirProgram {
            functions: vec![root.clone(), named],
            declarations: vec![declaration],
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        assert_unsupported(
            gate_program(&program).expect_err("non-entry Named aggregate Ref param rejected"),
        );

        // Scalar Ref parameters are still allowed on non-entry helpers.
        let scalar_helper = Function {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            parameters: vec![Ty::RawPointer],
            ..helper
        };
        let program = MirProgram {
            functions: vec![root, scalar_helper],
            declarations: Vec::new(),
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        assert_eq!(gate_program(&program), Ok(()));
    }

    #[test]
    fn shifts_reject_saturating() {
        for op in [
            BinaryOp::Shl(Mode::Saturating),
            BinaryOp::Shr(Mode::Saturating),
        ] {
            let mut f = base_function();
            f.body = vec![Statement::Assign(
                1,
                Rvalue::Binary(op, Ty::Int(IntTy::U32), Operand::Copy(0), Operand::Copy(0)),
            )];
            f.variables = vec![Ty::Int(IntTy::U32)];
            let err = gate_program(&program_with(f)).expect_err("saturating shift rejected");
            if let LowerError::Gate(failure) = err {
                assert_eq!(failure.reason, RejectionReason::OperatorModeNotAllowed);
            }
        }
    }

    #[test]
    fn scalar_constants_are_canonical_and_bounded() {
        for (ty, bits) in [
            (Ty::Bool, 2u128),
            (Ty::Unit, 1),
            (Ty::NonNull, 0),
            (Ty::Int(IntTy::U8), 256),
            (Ty::Int(IntTy::I32), (1u128 << 32) + 1),
            (Ty::Int(IntTy::U32), 1u128 << 40),
        ] {
            let err = gate_constant(&Constant::Scalar(ty, bits), "test")
                .expect_err("non-canonical scalar rejected");
            if let LowerError::Gate(failure) = err {
                assert_eq!(
                    failure.reason,
                    RejectionReason::InvalidConstant,
                    "{ty:?} {bits}"
                );
            }
        }
        assert_eq!(
            gate_constant(&Constant::Scalar(Ty::Bool, 1), "test"),
            Ok(())
        );
        assert_eq!(
            gate_constant(&Constant::Scalar(Ty::Int(IntTy::I8), 255), "test"),
            Ok(())
        );
        assert_eq!(
            gate_constant(
                &Constant::Scalar(Ty::Int(IntTy::U64), u128::from(u64::MAX)),
                "test"
            ),
            Ok(())
        );
    }

    #[test]
    fn repeat_initializers_are_size_bounded() {
        let element = Constant::Scalar(Ty::Int(IntTy::U8), 0);
        let repeat = Constant::Repeat(
            Ty::Int(IntTy::U8),
            2 * MAX_BYTECODE_BYTES_V1 + 1,
            Box::new(element.clone()),
        );
        let err = gate_constant(&repeat, "test").expect_err("repeat bomb rejected");
        match err {
            LowerError::LimitExceeded(violation) => {
                assert_eq!(violation.what, "static_bytes");
                assert!(violation.found > violation.max);
            }
            other => panic!("unexpected {other:?}"),
        }
        let nested = Constant::Repeat(
            Ty::Int(IntTy::U8),
            MAX_BYTECODE_BYTES_V1,
            Box::new(Constant::Repeat(
                Ty::Int(IntTy::U8),
                MAX_BYTECODE_BYTES_V1,
                Box::new(element),
            )),
        );
        assert!(matches!(
            gate_constant(&nested, "test"),
            Err(LowerError::LimitExceeded(_))
        ));
    }

    #[test]
    fn generic_terms_resolve_contextually() {
        let mut f = base_function();
        f.generics = Generics {
            parameter_count: 0,
            terms: vec![Term::Type(Ty::Int(IntTy::U32))],
        };
        f.parameters = vec![Ty::Term(0)];
        f.body = vec![Statement::Return(Operand::Copy(0))];
        assert_eq!(gate_program(&program_with(f.clone())), Ok(()));

        f.parameters = vec![Ty::Term(1)];
        let err = gate_program(&program_with(f)).expect_err("unresolved Ty::Term rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::GenericNotEliminated);
        }

        // A Known generic argument must resolve too.
        let mut f = base_function();
        f.generics = Generics {
            parameter_count: 0,
            terms: vec![Term::Type(Ty::Int(IntTy::U32))],
        };
        f.body = vec![Statement::Call(
            1,
            FunctionRef::Function(2, vec![GenericArg::Known(0)]),
            Vec::new(),
        )];
        f.variables = vec![Ty::Int(IntTy::U32)];
        assert_eq!(gate_program(&program_with(f.clone())), Ok(()));

        f.body = vec![Statement::Call(
            1,
            FunctionRef::Function(2, vec![GenericArg::Known(1)]),
            Vec::new(),
        )];
        let err = gate_program(&program_with(f)).expect_err("unresolved Known rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::GenericNotEliminated);
        }
    }

    #[test]
    fn switch_keys_narrow_signed_and_constvalue_values() {
        let mut f = base_function();
        f.parameters = vec![Ty::Int(IntTy::I32)];
        f.body = vec![Statement::Switch(
            Operand::Copy(0),
            vec![crate::mir::Arm {
                keys: vec![u128::MAX, 0xFFFF_FFFF],
                body: Vec::new(),
            }],
            Vec::new(),
        )];
        assert_eq!(gate_program(&program_with(f)), Ok(()));

        let mut f = base_function();
        f.parameters = vec![Ty::Int(IntTy::I32)];
        f.body = vec![Statement::Switch(
            Operand::Copy(0),
            vec![crate::mir::Arm {
                keys: vec![1u128 << 64],
                body: Vec::new(),
            }],
            Vec::new(),
        )];
        assert!(matches!(
            gate_program(&program_with(f)),
            Err(LowerError::LimitExceeded(_))
        ));

        // A narrow signed const generic carrying sign-extension bits is
        // canonicalised for the destination local.
        let mut f = base_function();
        f.generics = Generics {
            parameter_count: 0,
            terms: vec![Term::Const(u64::MAX)],
        };
        f.variables = vec![Ty::Int(IntTy::I8)];
        f.body = vec![
            Statement::Assign(1, Rvalue::ConstValue(0)),
            Statement::Return(Operand::Copy(0)),
        ];
        assert_eq!(gate_program(&program_with(f)), Ok(()));

        let mut f = base_function();
        f.generics = Generics {
            parameter_count: 0,
            terms: vec![Term::Const(0x1FF)],
        };
        f.variables = vec![Ty::Int(IntTy::I8)];
        f.body = vec![
            Statement::Assign(1, Rvalue::ConstValue(0)),
            Statement::Return(Operand::Copy(0)),
        ];
        let err = gate_program(&program_with(f)).expect_err("non-canonical const rejected");
        if let LowerError::Gate(failure) = err {
            assert_eq!(failure.reason, RejectionReason::InvalidConstant);
        }
    }

    #[test]
    fn host_syscall_intrinsics_check_arity() {
        let mut f = base_function();
        f.variables = vec![Ty::Int(IntTy::U32)];
        f.body = vec![Statement::Assign(
            1,
            Rvalue::Intrinsic(
                crate::mir::Intrinsic::SystemCall(b"rattle_gas_left".to_vec()),
                Vec::new(),
            ),
        )];
        assert_eq!(gate_program(&program_with(f.clone())), Ok(()));

        f.body = vec![Statement::Assign(
            1,
            Rvalue::Intrinsic(
                crate::mir::Intrinsic::SystemCall(b"rattle_gas_left".to_vec()),
                vec![Operand::Copy(0)],
            ),
        )];
        assert!(matches!(
            gate_program(&program_with(f.clone())),
            Err(LowerError::Malformed(_))
        ));

        f.parameters = vec![Ty::Int(IntTy::U32); 4];
        f.body = vec![Statement::Assign(
            4,
            Rvalue::Intrinsic(
                crate::mir::Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Copy(1),
                    Operand::Copy(2),
                    Operand::Copy(3),
                ],
            ),
        )];
        assert_eq!(gate_program(&program_with(f)), Ok(()));
    }
}
