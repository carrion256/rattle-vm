//! The concrete gate walk over a [`MirProgram`] and the trivial numeric
//! validations (`docs/design/mir-subset-v1.md` §9, `docs/design/lowering.md`
//! §3–§4).
//!
//! What is trusted here: the `MirProgram` mirror is untrusted input; this walk
//! returns the first [`LowerError::Gate`] or [`LowerError::LimitExceeded`] it
//! finds and never panics. `vm-validate` re-checks the emitted bytecode at
//! deploy (CONVENTIONS §5), so this is defense in depth, not the only check.

use crate::error::LowerError;
use crate::gate::{
    accepts_system_call_name, binary_takes_mode, MirKind, RejectionReason, UnaryOpKind,
    MAX_FUNCTIONS_V1, MAX_LOCALS_V1, MAX_STATICS_V1, MAX_TYPES_V1,
};
use crate::mir::{
    canonical_switch_key, Body, Constant, DeclarationKind, Entry, Function, FunctionRef,
    GenericArg, Generics, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Rvalue,
    Statement, Term, Ty,
};

fn reject(reason: RejectionReason, context: impl Into<String>) -> LowerError {
    LowerError::gate(reason, context)
}

/// Gate one type (its `Ty` kind and its inner `IntTy`).
pub fn gate_ty(ty: &Ty, context: &str) -> Result<(), LowerError> {
    ty.gate()
        .map_err(|reason| reject(reason, format!("{context}: type {ty:?}")))
}

/// Gate one generic term.
pub fn gate_term(term: &Term, context: &str) -> Result<(), LowerError> {
    MirKind::Term(term.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: term")))?;
    match term {
        Term::Type(ty) => gate_ty(ty, context),
        Term::FixedArray(ty, _) => gate_ty(ty, context),
        // FixedSimd, Simd, MaybeUninit, Impl, Part, Apply are rejected by the
        // kind check; Named/Array/Const need resolution during lowering.
        _ => Ok(()),
    }
}

/// Gate one generic argument: v1 requires every argument to be `Known` (the
/// proved specializer eliminated table-derived arguments).
pub fn gate_generic_arg(arg: &GenericArg, context: &str) -> Result<(), LowerError> {
    MirKind::GenericArg(arg.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: generic argument {arg:?}")))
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

/// Gate one `Operand`; `Copy` checks the local index.
pub fn gate_operand(operand: &Operand, local_count: u32, context: &str) -> Result<(), LowerError> {
    MirKind::Operand(operand.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: operand")))?;
    match operand {
        Operand::Copy(local) => check_local(*local, local_count, context),
        Operand::Constant(ty, bits) => {
            gate_constant(&Constant::Scalar(*ty, u128::from(*bits)), context)
        }
        Operand::WideConstant(_, _) => Ok(()), // rejected above (Int128)
    }
}

/// Gate one `Place`: pointer operand, pointed-to type, projections.
pub fn gate_place(place: &Place, local_count: u32, context: &str) -> Result<(), LowerError> {
    gate_operand(&place.pointer, local_count, context)?;
    gate_ty(&place.ty, context)?;
    for projection in &place.projections {
        MirKind::Projection(projection.kind())
            .accepts_v1()
            .map_err(|reason| reject(reason, format!("{context}: projection")))?;
        match projection {
            Projection::Element(operand) | Projection::Further(operand) => {
                gate_operand(operand, local_count, context)?;
            }
            Projection::Field(_, _) | Projection::Unaligned => {}
        }
    }
    Ok(())
}

fn is_int_like(ty: &Ty) -> bool {
    matches!(ty, Ty::Int(_) | Ty::Usize | Ty::Isize)
}

fn is_signed_int_like(ty: &Ty) -> bool {
    match ty {
        Ty::Int(int_ty) => int_ty.is_signed(),
        Ty::Isize => true,
        _ => false,
    }
}

fn gate_int_like(ty: &Ty, context: &str) -> Result<(), LowerError> {
    gate_ty(ty, context)?;
    if is_int_like(ty) {
        Ok(())
    } else {
        Err(reject(
            RejectionReason::OperatorOnUnsupportedTy,
            format!("{context}: integer operator on type {ty:?}"),
        ))
    }
}

fn gate_int_cast(from: &Ty, to: &Ty, context: &str) -> Result<(), LowerError> {
    gate_ty(from, context)?;
    gate_ty(to, context)?;
    if !is_int_like(from) || !is_int_like(to) {
        return Err(reject(
            RejectionReason::NonIntCast,
            format!("{context}: cast from {from:?} to {to:?} is not an integer cast"),
        ));
    }
    Ok(())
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
                    "{context}: system call `{}` (only `report` is kept)",
                    String::from_utf8_lossy(name)
                ),
            )
        })?;
    }
    Ok(())
}

/// Gate one `Rvalue`. `g` is the enclosing function's `Generics`, used to
/// resolve `ConstValue(term)`.
pub fn gate_rvalue(
    rvalue: &Rvalue,
    generics: &Generics,
    local_count: u32,
    context: &str,
) -> Result<(), LowerError> {
    MirKind::Rvalue(rvalue.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: rvalue {:?}", rvalue.kind())))?;
    match rvalue {
        Rvalue::Operand(operand) => gate_operand(operand, local_count, context),
        Rvalue::Unary(op, ty, operand) => {
            MirKind::Unary(op.kind())
                .accepts_v1()
                .map_err(|reason| reject(reason, format!("{context}: unary operator {op:?}")))?;
            if let Some(mode) = op.mode() {
                MirKind::Mode(mode.kind())
                    .accepts_v1()
                    .map_err(|reason| reject(reason, format!("{context}: mode {mode:?}")))?;
            }
            gate_int_like(ty, context)?;
            if matches!(op.kind(), UnaryOpKind::Abs) && !is_signed_int_like(ty) {
                return Err(reject(
                    RejectionReason::OperatorOnUnsupportedTy,
                    format!("{context}: Abs on unsigned type {ty:?}"),
                ));
            }
            gate_operand(operand, local_count, context)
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
            gate_int_like(ty, context)?;
            gate_operand(left, local_count, context)?;
            gate_operand(right, local_count, context)
        }
        Rvalue::Cast(from, to, operand)
        | Rvalue::TruncatingCast(from, to, operand)
        | Rvalue::SaturatingCast(from, to, operand) => {
            gate_int_cast(from, to, context)?;
            gate_operand(operand, local_count, context)
        }
        Rvalue::BitCast(from, to, operand) => {
            gate_int_cast(from, to, context)?;
            let from_bits = from.int_width_bits().unwrap_or(0);
            let to_bits = to.int_width_bits().unwrap_or(0);
            if from_bits != to_bits {
                return Err(reject(
                    RejectionReason::NonIntCast,
                    format!("{context}: BitCast from {from:?} to {to:?} changes size"),
                ));
            }
            gate_operand(operand, local_count, context)
        }
        Rvalue::Construct(ty, _variant, fields) => {
            gate_ty(ty, context)?;
            for field in fields {
                gate_operand(field, local_count, context)?;
            }
            Ok(())
        }
        Rvalue::Extract(operand, _variant, _field) => {
            gate_aggregate_operand(operand, local_count, context)
        }
        Rvalue::VariantOf(operand) => gate_aggregate_operand(operand, local_count, context),
        Rvalue::Load(place) | Rvalue::AddressOf(place) | Rvalue::VariantAt(place) => {
            gate_place(place, local_count, context)
        }
        Rvalue::SizeOf(ty) | Rvalue::AlignOf(ty) => gate_ty(ty, context),
        Rvalue::ConstValue(term) => match generics.constant_of(*term) {
            Some(_) => Ok(()),
            None => Err(reject(
                RejectionReason::GenericNotEliminated,
                format!("{context}: ConstValue({term}) does not resolve to a Term::Const"),
            )),
        },
        Rvalue::StaticPointer(_) => Ok(()),
        Rvalue::Intrinsic(intrinsic, operands) => {
            gate_intrinsic(intrinsic, context)?;
            for operand in operands {
                gate_operand(operand, local_count, context)?;
            }
            Ok(())
        }
        // Wholesale-rejected forms were refused by the `Rvalue` kind check.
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

/// `Extract` and `VariantOf` read an aggregate from an operand; in v1 the
/// operand must name a local (there are no aggregate constants in the pool).
fn gate_aggregate_operand(
    operand: &Operand,
    local_count: u32,
    context: &str,
) -> Result<(), LowerError> {
    gate_operand(operand, local_count, context)?;
    match operand {
        Operand::Copy(_) => Ok(()),
        _ => Err(reject(
            RejectionReason::UnsupportedType,
            format!("{context}: aggregate operand must be a local copy"),
        )),
    }
}

fn gate_function_ref(fref: &FunctionRef, context: &str) -> Result<(), LowerError> {
    MirKind::FunctionRef(fref.kind())
        .accepts_v1()
        .map_err(|reason| reject(reason, format!("{context}: callee reference {fref:?}")))?;
    if let FunctionRef::Function(_id, arguments) = fref {
        for argument in arguments {
            gate_generic_arg(argument, context)?;
        }
    }
    Ok(())
}

/// Gate one statement; `scope_depth` is the number of enclosing `Block`/`Loop`
/// bodies (0 at function top level). `Exit(depth)` must name one of them
/// (`rattle: compiler/interpreter/src/denotation/frame.rt` `exit_target`).
pub fn gate_statement(
    statement: &Statement,
    generics: &Generics,
    local_count: u32,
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
            gate_rvalue(rvalue, generics, local_count, context)
        }
        Statement::Store(place, operand) => {
            gate_place(place, local_count, context)?;
            gate_operand(operand, local_count, context)
        }
        Statement::Call(destination, callee, arguments) => {
            check_local(*destination, local_count, context)?;
            gate_function_ref(callee, context)?;
            for argument in arguments {
                gate_operand(argument, local_count, context)?;
            }
            Ok(())
        }
        Statement::WithStorage(local, ty, body) => {
            check_local(*local, local_count, context)?;
            gate_ty(ty, context)?;
            gate_body(
                body,
                generics,
                local_count,
                scope_depth,
                function_name,
                context,
            )
        }
        Statement::Cond(test, on_true, on_false) => {
            gate_operand(test, local_count, context)?;
            gate_body(
                on_true,
                generics,
                local_count,
                scope_depth,
                function_name,
                context,
            )?;
            gate_body(
                on_false,
                generics,
                local_count,
                scope_depth,
                function_name,
                context,
            )
        }
        Statement::Switch(test, arms, otherwise) => {
            gate_operand(test, local_count, context)?;
            for arm in arms {
                for &key in &arm.keys {
                    if canonical_switch_key(key).is_none() {
                        return Err(LowerError::limit("switch_key_bits", 128, 64));
                    }
                }
                gate_body(
                    &arm.body,
                    generics,
                    local_count,
                    scope_depth,
                    function_name,
                    context,
                )?;
            }
            gate_body(
                otherwise,
                generics,
                local_count,
                scope_depth,
                function_name,
                context,
            )
        }
        Statement::Block(body) | Statement::Loop(body) => gate_body(
            body,
            generics,
            local_count,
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
        Statement::Return(operand) => gate_operand(operand, local_count, context),
        Statement::Label(_) => Ok(()),
        Statement::Abort(kind) => MirKind::Abort(kind.kind())
            .accepts_v1()
            .map_err(|reason| reject(reason, format!("{context}: abort {kind:?}"))),
        Statement::Unreachable => Ok(()),
        // Rejected by the statement kind check above.
        Statement::Vector(_, _)
        | Statement::Bulk(_, _, _)
        | Statement::ReadConstant(_, _, _, _)
        | Statement::WithWitness(_, _, _, _, _) => Ok(()),
    }
}

/// Gate a statement body at `scope_depth` enclosing block/loop scopes.
pub fn gate_body(
    body: &Body,
    generics: &Generics,
    local_count: u32,
    scope_depth: usize,
    function_name: &str,
    prefix: &str,
) -> Result<(), LowerError> {
    for (index, statement) in body.iter().enumerate() {
        let context = format!(
            "{prefix}#{index} in fn {function_name}: {:?}",
            statement.kind()
        );
        gate_statement(
            statement,
            generics,
            local_count,
            scope_depth,
            function_name,
            &context,
        )?;
    }
    Ok(())
}

/// Gate one function: entry, generics terms, parameter/result/variable types,
/// then the body.
pub fn gate_function(function: &Function) -> Result<(), LowerError> {
    let context = format!("fn {}", function.name);
    if matches!(function.entry, Entry::Resume) {
        return Err(reject(
            RejectionReason::Coroutines,
            format!("{context}: coroutine Entry::Resume"),
        ));
    }
    for term in &function.generics.terms {
        gate_term(term, &context)?;
    }
    for ty in &function.parameters {
        gate_ty(ty, &context)?;
    }
    gate_ty(&function.result, &context)?;
    for ty in &function.variables {
        gate_ty(ty, &context)?;
    }
    let local_count = function.local_count();
    gate_body(
        &function.body,
        &function.generics,
        local_count,
        0,
        &function.name,
        &format!("{context} statement"),
    )
}

/// Gate a static initializer `Constant`.
pub fn gate_constant(constant: &Constant, context: &str) -> Result<(), LowerError> {
    match constant {
        Constant::Scalar(ty, bits) => {
            gate_ty(ty, context)?;
            if *bits > u64::MAX as u128 {
                return Err(reject(
                    RejectionReason::Int128,
                    format!("{context}: static scalar constant wider than 64 bits"),
                ));
            }
            if matches!(ty, Ty::RawPointer | Ty::NonNull) && *bits != 0 {
                return Err(reject(
                    RejectionReason::RelocatableStatic,
                    format!("{context}: non-zero pointer scalar constant"),
                ));
            }
            Ok(())
        }
        Constant::Aggregate(ty, _variant, fields) => {
            gate_ty(ty, context)?;
            for field in fields {
                gate_constant(field, context)?;
            }
            Ok(())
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
        Constant::Repeat(ty, _count, element) => {
            gate_ty(ty, context)?;
            gate_constant(element, context)
        }
    }
}

/// Walk a whole program: every declaration (type/static/thread-local) and every
/// function body. Returns the first rejection. `Impl` declarations are ignored
/// (they carry no runtime data; uses are rejected where they occur).
pub fn gate_program(program: &MirProgram) -> Result<(), LowerError> {
    for declaration in &program.declarations {
        let context = format!("declaration {}", declaration.name);
        match &declaration.kind {
            DeclarationKind::Type(definition) => {
                for term in &definition.generics.terms {
                    gate_term(term, &context)?;
                }
                for variant in &definition.variants {
                    for ty in variant {
                        gate_ty(ty, &context)?;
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
                for term in &static_decl.terms {
                    gate_term(term, &context)?;
                }
                gate_ty(&static_decl.ty, &context)?;
                if static_decl.writable {
                    return Err(reject(
                        RejectionReason::WritableStatic,
                        format!("{context}: writable static (v1 statics are read-only)"),
                    ));
                }
                gate_constant(&static_decl.initial, &context)?;
            }
        }
    }
    for function in &program.functions {
        gate_function(function)?;
    }
    Ok(())
}

/// Trivial numeric validations (`docs/design/mir-subset-v1.md` §9): per-function
/// local count against `MAX_LOCALS_V1` (4096, from `vm-spec` limits), program
/// counts against `MAX_FUNCTIONS_V1` / `MAX_TYPES_V1` / `MAX_STATICS_V1`.
///
/// Const width ≤ 64 bits is enforced by the gate (`WideConstant` and scalars
/// wider than `u64` are rejected as `Int128`).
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
                assert_eq!(operand.is_ok(), bits == 0);
                assert_eq!(operand, constant);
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
        }
    }

    #[test]
    fn add_example_passes_the_gate() {
        assert_eq!(gate_program(&add_program()), Ok(()));
        assert_eq!(validate_limits(&add_program()), Ok(()));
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
                Rvalue::Binary(BinaryOp::Eq, Ty::Bool, Operand::Copy(0), Operand::Copy(0)),
            )],
            parameters: vec![Ty::Bool],
            variables: vec![Ty::Bool],
            ..base_function()
        };
        let err = gate_program(&program_with(function)).expect_err("bool binary rejected");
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
}
