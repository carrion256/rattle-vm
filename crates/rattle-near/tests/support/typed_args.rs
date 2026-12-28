//! Guest MIR decoders for v1 raw entries (local 0: heap address, 1: byte length).
//! Emit these before any guest effects. See abi-and-lifecycle.md §5.

use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, IntTy, Operand, Place, Projection, Rvalue, Statement, Ty,
};

/// Evaluate a guest guard into a bool scratch local and reject on true.
pub(super) fn abort_if(cond: u32, predicate: Rvalue) -> [Statement; 2] {
    [
        Statement::Assign(cond, predicate),
        Statement::Cond(
            Operand::Copy(cond),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
    ]
}

fn exact_len(expected: u64, bad_len: u32) -> Vec<Statement> {
    abort_if(
        bad_len,
        Rvalue::Binary(
            BinaryOp::Ne,
            Ty::Int(IntTy::U32),
            Operand::Copy(1),
            Operand::Constant(Ty::Int(IntTy::U32), expected),
        ),
    )
    .into()
}

/// Require unit input, using a bool scratch local.
pub fn empty(bad_len: u32) -> Vec<Statement> {
    exact_len(0, bad_len)
}

/// Decode one little-endian u64 using RawPointer and bool scratch locals.
pub fn one_u64(dst: u32, ptr: u32, bad_len: u32) -> Vec<Statement> {
    let mut body = exact_len(8, bad_len);
    // Project in bytes to form a Ref without a cross-type cast.
    body.push(Statement::Assign(
        ptr,
        Rvalue::AddressOf(Place {
            pointer: Operand::Constant(Ty::RawPointer, 0),
            ty: Ty::Int(IntTy::U8),
            projections: vec![Projection::Further(Operand::Copy(0))],
        }),
    ));
    body.push(Statement::Assign(
        dst,
        Rvalue::Load(Place {
            pointer: Operand::Copy(ptr),
            ty: Ty::Int(IntTy::U64),
            projections: Vec::new(),
        }),
    ));
    body
}
