//! Validator acceptance and VM execution matrix for kept `rattle-mir-lower`
//! constructs (`docs/design/lowering.md` §5–§11,
//! `docs/design/mir-subset-v1.md` §3–§13).
//!
//! Complements `crates/rattle-mir-lower/tests/golden_lowering_matrix.rs`: every
//! lowered `.rvm` container here is checked for repeated-lowering determinism,
//! canonical 7-section container layout, `vm_interp::validate_bytecode` and
//! `vm_interp::validate_bytecode_manifest_free` acceptance, and concrete
//! execution on `vm-interp` (`ExitReason::Return`, exact trap `ErrorCode`s,
//! `TestSyscallHost` traces, and captured logs).

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, Arm, BinaryOp, Body, Constant, Declaration, DeclarationKind, Entry, Function,
    FunctionRef, GenericArg, Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place,
    Projection, Repr, Rvalue, Statement, Static, TargetProfile, Term, Ty, TypeDefinition, UnaryOp,
};
use vm_conformance::{SyscallStrategy, TestSyscallHost};
use vm_interp::{
    validate_bytecode, validate_bytecode_manifest_free, Interpreter, RunError,
    DEFAULT_MEMORY_SIZE_BYTES_V1,
};
use vm_spec::bytecode::{parse_container, SectionTag};
use vm_spec::syscalls::v1 as syscalls_v1;
use vm_spec::ErrorCode;
use vm_syscalls::storage_read_result;
use vm_types::{Word, READ_CONTEXT_FIELD_BLOCK_HEIGHT};

const GAS_BUDGET: u64 = 5_000_000;
const MAX_STEPS: u64 = 10_000;

const CANONICAL_SECTIONS: [SectionTag; 7] = [
    SectionTag::Functions,
    SectionTag::Types,
    SectionTag::Consts,
    SectionTag::Statics,
    SectionTag::Code,
    SectionTag::Subset,
    SectionTag::Exports,
];

fn empty_generics() -> Generics {
    Generics {
        parameter_count: 0,
        terms: Vec::new(),
    }
}

fn base_fn(id: u64, name: &str, result: Ty, body: Body) -> Function {
    Function {
        id,
        name: name.to_string(),
        generics: empty_generics(),
        parameters: Vec::new(),
        result,
        variables: Vec::new(),
        entry: Entry::Start,
        body,
    }
}

fn single_fn(function: Function, declarations: Vec<Declaration>) -> MirProgram {
    let root = function.id;
    MirProgram {
        functions: vec![function],
        declarations,
        roots: vec![root],
        target: TargetProfile::RATTLE_VM_V1,
    }
}

/// Lower twice (checking deterministic byte equality), verify canonical 7-section
/// layout, and run both `validate_bytecode` and `validate_bytecode_manifest_free`.
fn lower_and_validate(label: &str, program: &MirProgram) -> Vec<u8> {
    let first = lower(program).unwrap_or_else(|e| panic!("{label}: lower failed: {e}"));
    let second = lower(program).unwrap_or_else(|e| panic!("{label}: second lower failed: {e}"));
    assert_eq!(first, second, "{label}: repeated lowering must match");
    let bytes = first.encode();
    assert_eq!(
        bytes,
        second.encode(),
        "{label}: repeated lowering bytes must match"
    );

    let (_, entries) =
        parse_container(&bytes).unwrap_or_else(|e| panic!("{label}: parse_container: {e:?}"));
    let tags: Vec<SectionTag> = entries.iter().map(|e| e.tag).collect();
    assert_eq!(tags, CANONICAL_SECTIONS, "{label}: canonical section order");

    let validated = validate_bytecode(&bytes)
        .unwrap_or_else(|e| panic!("{label}: validate_bytecode rejected: {e:?}"));
    assert_eq!(
        validated.exports.len(),
        first.entry_points.len(),
        "{label}: exports len"
    );
    let mf = validate_bytecode_manifest_free(&bytes)
        .unwrap_or_else(|e| panic!("{label}: validate_bytecode_manifest_free rejected: {e:?}"));
    assert_eq!(mf.function_count, validated.function_count);
    bytes
}

fn run_ok(label: &str, program: &MirProgram, strategy: SyscallStrategy) -> (Word, TestSyscallHost) {
    let bytes = lower_and_validate(label, program);
    let mut interp = Interpreter::new(&bytes, DEFAULT_MEMORY_SIZE_BYTES_V1, GAS_BUDGET)
        .unwrap_or_else(|e| panic!("{label}: interpreter init failed: {e:?}"));
    let mut host = TestSyscallHost::new(strategy);
    let exit = interp
        .run(&mut host, MAX_STEPS)
        .unwrap_or_else(|e| panic!("{label}: execution trapped: {e:?}"));
    (exit.value(), host)
}

fn run_trap(label: &str, program: &MirProgram, strategy: SyscallStrategy) -> ErrorCode {
    let bytes = lower_and_validate(label, program);
    let mut interp = Interpreter::new(&bytes, DEFAULT_MEMORY_SIZE_BYTES_V1, GAS_BUDGET)
        .unwrap_or_else(|e| panic!("{label}: interpreter init failed: {e:?}"));
    let mut host = TestSyscallHost::new(strategy);
    match interp.run(&mut host, MAX_STEPS) {
        Err(RunError::Trap(err)) => err.code(),
        other => panic!("{label}: expected trap, got {other:?}"),
    }
}

#[test]
fn lowered_all_8_unary_ops_validate_and_execute() {
    // Runs every kept UnaryOp and checks exact computed result:
    // - Neg signed: -(5i32) == -5i32 (0xFFFF_FFFB)
    // - Neg unsigned: -(0u32) == 0u32
    // - Not u8: !0x0Fu8 == 0xF0u8
    // - Not bool: !false == true (1)
    // - Abs Strict: |-5i8| == 5i8
    // - Abs Wrapping: |-128i8| == -128i8 (0x80)
    // - Abs Saturating: |-128i8| == 127i8 (0x7F)
    // - LeadingZeros u16: lz(0x0010u16) == 11
    // - TrailingZeros u16: tz(0x0010u16) == 4
    // - CountOnes u32: popcnt(0xF00Fu32) == 8
    // - SwapBytes u32: swap(0x12345678u32) == 0x78563412u32
    // - ReverseBits u8: rev(0b1011_0000u8) == 0b0000_1101u8 (13)
    // Assert each value with Cond + Abort(UserAbort) on mismatch, then return 1.
    let assert_eq_u32 = |local: u32, expected: u64, cond_local: u32| -> Vec<Statement> {
        vec![
            Statement::Assign(
                cond_local,
                Rvalue::Binary(
                    BinaryOp::Eq,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(local),
                    Operand::Constant(Ty::Int(IntTy::U32), expected),
                ),
            ),
            Statement::Cond(
                Operand::Copy(cond_local),
                Vec::new(),
                vec![Statement::Abort(AbortKind::UserAbort)],
            ),
        ]
    };

    // Locals: 0=i32, 1=u32, 2=u8, 3=bool, 4=i8, 5=u16, 6=bool(check), 7=u32(tmp)
    let mut body = vec![
        // Neg signed: -5i32
        Statement::Assign(
            0,
            Rvalue::Unary(
                UnaryOp::Neg,
                Ty::Int(IntTy::I32),
                Operand::Constant(Ty::Int(IntTy::I32), 5),
            ),
        ),
        Statement::Assign(
            7,
            Rvalue::BitCast(Ty::Int(IntTy::I32), Ty::Int(IntTy::U32), Operand::Copy(0)),
        ),
    ];
    body.extend(assert_eq_u32(7, (-5i32) as u32 as u64, 6));

    // Neg unsigned 0 == 0
    body.push(Statement::Assign(
        1,
        Rvalue::Unary(
            UnaryOp::Neg,
            Ty::Int(IntTy::U32),
            Operand::Constant(Ty::Int(IntTy::U32), 0),
        ),
    ));
    body.extend(assert_eq_u32(1, 0, 6));

    // Not u8
    body.push(Statement::Assign(
        2,
        Rvalue::Unary(
            UnaryOp::Not,
            Ty::Int(IntTy::U8),
            Operand::Constant(Ty::Int(IntTy::U8), 0x0F),
        ),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(2)),
    ));
    body.extend(assert_eq_u32(7, 0xF0, 6));

    // Not bool
    body.push(Statement::Assign(
        3,
        Rvalue::Unary(UnaryOp::Not, Ty::Bool, Operand::Constant(Ty::Bool, 0)),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U32), Operand::Copy(3)),
    ));
    body.extend(assert_eq_u32(7, 1, 6));

    // Abs Strict / Wrapping / Saturating on i8
    body.push(Statement::Assign(
        4,
        Rvalue::Unary(
            UnaryOp::Abs(Mode::Strict),
            Ty::Int(IntTy::I8),
            Operand::Constant(Ty::Int(IntTy::I8), (-5i8) as u8 as u64),
        ),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::BitCast(Ty::Int(IntTy::I8), Ty::Int(IntTy::U8), Operand::Copy(4)),
    ));
    // Wait: local 7 is u32, put u8 into local 2 first!
    body.pop();
    body.push(Statement::Assign(
        2,
        Rvalue::BitCast(Ty::Int(IntTy::I8), Ty::Int(IntTy::U8), Operand::Copy(4)),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(2)),
    ));
    body.extend(assert_eq_u32(7, 5, 6));

    body.push(Statement::Assign(
        4,
        Rvalue::Unary(
            UnaryOp::Abs(Mode::Wrapping),
            Ty::Int(IntTy::I8),
            Operand::Constant(Ty::Int(IntTy::I8), 0x80),
        ),
    ));
    body.push(Statement::Assign(
        2,
        Rvalue::BitCast(Ty::Int(IntTy::I8), Ty::Int(IntTy::U8), Operand::Copy(4)),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(2)),
    ));
    body.extend(assert_eq_u32(7, 0x80, 6));

    body.push(Statement::Assign(
        4,
        Rvalue::Unary(
            UnaryOp::Abs(Mode::Saturating),
            Ty::Int(IntTy::I8),
            Operand::Constant(Ty::Int(IntTy::I8), 0x80),
        ),
    ));
    body.push(Statement::Assign(
        2,
        Rvalue::BitCast(Ty::Int(IntTy::I8), Ty::Int(IntTy::U8), Operand::Copy(4)),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(2)),
    ));
    body.extend(assert_eq_u32(7, 0x7F, 6));

    // LeadingZeros & TrailingZeros on u16(0x0010)
    body.push(Statement::Assign(
        5,
        Rvalue::Unary(
            UnaryOp::LeadingZeros,
            Ty::Int(IntTy::U16),
            Operand::Constant(Ty::Int(IntTy::U16), 0x0010),
        ),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::Cast(Ty::Int(IntTy::U16), Ty::Int(IntTy::U32), Operand::Copy(5)),
    ));
    body.extend(assert_eq_u32(7, 11, 6));

    body.push(Statement::Assign(
        5,
        Rvalue::Unary(
            UnaryOp::TrailingZeros,
            Ty::Int(IntTy::U16),
            Operand::Constant(Ty::Int(IntTy::U16), 0x0010),
        ),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::Cast(Ty::Int(IntTy::U16), Ty::Int(IntTy::U32), Operand::Copy(5)),
    ));
    body.extend(assert_eq_u32(7, 4, 6));

    // CountOnes & SwapBytes on u32
    body.push(Statement::Assign(
        1,
        Rvalue::Unary(
            UnaryOp::CountOnes,
            Ty::Int(IntTy::U32),
            Operand::Constant(Ty::Int(IntTy::U32), 0xF00F),
        ),
    ));
    body.extend(assert_eq_u32(1, 8, 6));

    body.push(Statement::Assign(
        1,
        Rvalue::Unary(
            UnaryOp::SwapBytes,
            Ty::Int(IntTy::U32),
            Operand::Constant(Ty::Int(IntTy::U32), 0x1234_5678),
        ),
    ));
    body.extend(assert_eq_u32(1, 0x7856_3412, 6));

    // ReverseBits on u8
    body.push(Statement::Assign(
        2,
        Rvalue::Unary(
            UnaryOp::ReverseBits,
            Ty::Int(IntTy::U8),
            Operand::Constant(Ty::Int(IntTy::U8), 0b1011_0000),
        ),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(2)),
    ));
    body.extend(assert_eq_u32(7, 0b0000_1101, 6));

    body.push(Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 1)));

    let mut f = base_fn(1, "exec_unary", Ty::Int(IntTy::U32), body);
    f.variables = vec![
        Ty::Int(IntTy::I32),
        Ty::Int(IntTy::U32),
        Ty::Int(IntTy::U8),
        Ty::Bool,
        Ty::Int(IntTy::I8),
        Ty::Int(IntTy::U16),
        Ty::Bool,
        Ty::Int(IntTy::U32),
    ];
    let (ret, _) = run_ok(
        "exec_unary",
        &single_fn(f, Vec::new()),
        SyscallStrategy::RejectAll,
    );
    assert_eq!(ret, 1);

    // Unsigned Neg(1) must trap Overflow (207)
    let mut neg_trap = base_fn(
        2,
        "unsigned_neg_trap",
        Ty::Int(IntTy::U32),
        vec![
            Statement::Assign(
                0,
                Rvalue::Unary(
                    UnaryOp::Neg,
                    Ty::Int(IntTy::U32),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
            Statement::Return(Operand::Copy(0)),
        ],
    );
    neg_trap.variables = vec![Ty::Int(IntTy::U32)];
    assert_eq!(
        run_trap(
            "unsigned_neg_trap",
            &single_fn(neg_trap, Vec::new()),
            SyscallStrategy::RejectAll
        ),
        ErrorCode::Overflow
    );
}

#[test]
fn lowered_all_25_binary_ops_validate_and_execute() {
    // Locals: 0=u8, 1=i8, 2=u32, 3=bool, 4=RawPointer, 5=NonNull, 6=bool(chk), 7=u32(tmp)
    let check_u32 = |body: &mut Body, local: u32, expected: u64| {
        body.push(Statement::Assign(
            6,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U32),
                Operand::Copy(local),
                Operand::Constant(Ty::Int(IntTy::U32), expected),
            ),
        ));
        body.push(Statement::Cond(
            Operand::Copy(6),
            Vec::new(),
            vec![Statement::Abort(AbortKind::UserAbort)],
        ));
    };
    let check_u8 = |body: &mut Body, op: BinaryOp, a: u64, b: u64, expected: u64| {
        body.push(Statement::Assign(
            0,
            Rvalue::Binary(
                op,
                Ty::Int(IntTy::U8),
                Operand::Constant(Ty::Int(IntTy::U8), a),
                Operand::Constant(Ty::Int(IntTy::U8), b),
            ),
        ));
        body.push(Statement::Assign(
            7,
            Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(0)),
        ));
        check_u32(body, 7, expected);
    };
    let check_i8 = |body: &mut Body, op: BinaryOp, a: u64, b: u64, expected_u8: u64| {
        body.push(Statement::Assign(
            1,
            Rvalue::Binary(
                op,
                Ty::Int(IntTy::I8),
                Operand::Constant(Ty::Int(IntTy::I8), a),
                Operand::Constant(Ty::Int(IntTy::I8), b),
            ),
        ));
        body.push(Statement::Assign(
            0,
            Rvalue::BitCast(Ty::Int(IntTy::I8), Ty::Int(IntTy::U8), Operand::Copy(1)),
        ));
        body.push(Statement::Assign(
            7,
            Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(0)),
        ));
        check_u32(body, 7, expected_u8);
    };
    let check_bool = |body: &mut Body, rvalue: Rvalue, expected: u64| {
        body.push(Statement::Assign(3, rvalue));
        body.push(Statement::Assign(
            7,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U32), Operand::Copy(3)),
        ));
        check_u32(body, 7, expected);
    };

    let mut body: Body = Vec::new();
    // Add, Sub, Mul (Strict, Wrapping, Saturating)
    check_u8(&mut body, BinaryOp::Add(Mode::Strict), 10, 20, 30);
    check_u8(&mut body, BinaryOp::Add(Mode::Wrapping), 250, 10, 4);
    check_u8(&mut body, BinaryOp::Add(Mode::Saturating), 250, 10, 255);
    check_u8(&mut body, BinaryOp::Sub(Mode::Strict), 30, 12, 18);
    check_u8(&mut body, BinaryOp::Sub(Mode::Wrapping), 5, 10, 251);
    check_u8(&mut body, BinaryOp::Sub(Mode::Saturating), 5, 10, 0);
    check_u8(&mut body, BinaryOp::Mul(Mode::Strict), 7, 9, 63);
    check_u8(&mut body, BinaryOp::Mul(Mode::Wrapping), 20, 20, 144);
    check_u8(&mut body, BinaryOp::Mul(Mode::Saturating), 20, 20, 255);
    // Div, Rem (Strict, Wrapping, Saturating; i8 MIN / -1)
    check_i8(&mut body, BinaryOp::Div(Mode::Strict), 20, 3, 6);
    check_i8(&mut body, BinaryOp::Div(Mode::Wrapping), 0x80, 0xFF, 0x80);
    check_i8(&mut body, BinaryOp::Div(Mode::Saturating), 0x80, 0xFF, 0x7F);
    check_i8(&mut body, BinaryOp::Rem(Mode::Strict), 20, 3, 2);
    check_i8(&mut body, BinaryOp::Rem(Mode::Wrapping), 0x80, 0xFF, 0);
    check_i8(&mut body, BinaryOp::Rem(Mode::Saturating), 0x80, 0xFF, 0);
    // Min, Max
    check_u8(&mut body, BinaryOp::Min(Mode::Strict), 17, 9, 9);
    check_u8(&mut body, BinaryOp::Max(Mode::Strict), 17, 9, 17);
    // BitAnd, BitOr, BitXor, BitNand on u8 and Bool
    check_u8(&mut body, BinaryOp::BitAnd, 0b1100, 0b1010, 0b1000);
    check_u8(&mut body, BinaryOp::BitOr, 0b1100, 0b1010, 0b1110);
    check_u8(&mut body, BinaryOp::BitXor, 0b1100, 0b1010, 0b0110);
    check_u8(&mut body, BinaryOp::BitNand, 0xF0, 0x3C, 0xCF);
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::BitAnd,
            Ty::Bool,
            Operand::Constant(Ty::Bool, 1),
            Operand::Constant(Ty::Bool, 0),
        ),
        0,
    );
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::BitOr,
            Ty::Bool,
            Operand::Constant(Ty::Bool, 1),
            Operand::Constant(Ty::Bool, 0),
        ),
        1,
    );
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::BitXor,
            Ty::Bool,
            Operand::Constant(Ty::Bool, 1),
            Operand::Constant(Ty::Bool, 1),
        ),
        0,
    );
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::BitNand,
            Ty::Bool,
            Operand::Constant(Ty::Bool, 1),
            Operand::Constant(Ty::Bool, 1),
        ),
        0,
    );
    // Shl, Shr (Strict & Wrapping)
    check_u8(&mut body, BinaryOp::Shl(Mode::Strict), 0x03, 2, 0x0C);
    check_u8(&mut body, BinaryOp::Shl(Mode::Wrapping), 0x03, 10, 0x0C); // 10 & 7 == 2
    check_i8(&mut body, BinaryOp::Shr(Mode::Strict), 0x80, 1, 0xC0); // arithmetic shr
    check_u8(&mut body, BinaryOp::Shr(Mode::Wrapping), 0x80, 9, 0x40); // logical shr, 9 & 7 == 1
                                                                       // RotateLeft, RotateRight, BitDeposit, BitExtract, CarrylessMul
    check_u8(&mut body, BinaryOp::RotateLeft, 0x81, 1, 0x03);
    check_u8(&mut body, BinaryOp::RotateRight, 0x81, 1, 0xC0);
    check_u8(
        &mut body,
        BinaryOp::BitDeposit,
        0b0000_0101,
        0b1010_1010,
        0b0010_0010,
    );
    check_u8(
        &mut body,
        BinaryOp::BitExtract,
        0b0010_0010,
        0b1010_1010,
        0b0000_0101,
    );
    check_u8(&mut body, BinaryOp::CarrylessMul, 0b101, 0b11, 0b1111); // (x^2+1)(x+1)=x^3+x^2+x+1
                                                                      // Eq, Ne, Lt, Le, Gt, Ge on ints & Bool
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::Eq,
            Ty::Bool,
            Operand::Constant(Ty::Bool, 1),
            Operand::Constant(Ty::Bool, 1),
        ),
        1,
    );
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::Ne,
            Ty::Bool,
            Operand::Constant(Ty::Bool, 1),
            Operand::Constant(Ty::Bool, 0),
        ),
        1,
    );
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::Lt,
            Ty::Int(IntTy::I8),
            Operand::Constant(Ty::Int(IntTy::I8), 0xFF), // -1
            Operand::Constant(Ty::Int(IntTy::I8), 1),
        ),
        1,
    );
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::Le,
            Ty::Int(IntTy::U8),
            Operand::Constant(Ty::Int(IntTy::U8), 5),
            Operand::Constant(Ty::Int(IntTy::U8), 5),
        ),
        1,
    );
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::Gt,
            Ty::Int(IntTy::U8),
            Operand::Constant(Ty::Int(IntTy::U8), 9),
            Operand::Constant(Ty::Int(IntTy::U8), 2),
        ),
        1,
    );
    check_bool(
        &mut body,
        Rvalue::Binary(
            BinaryOp::Ge,
            Ty::Int(IntTy::U8),
            Operand::Constant(Ty::Int(IntTy::U8), 9),
            Operand::Constant(Ty::Int(IntTy::U8), 9),
        ),
        1,
    );
    // ThreeWay -> i8 (-1 = 0xFF, 0, 1)
    check_i8(&mut body, BinaryOp::ThreeWay, 0xFF, 1, 0xFF);
    check_i8(&mut body, BinaryOp::ThreeWay, 5, 5, 0);
    check_i8(&mut body, BinaryOp::ThreeWay, 7, 2, 1);

    // PTR_EQ / PTR_NE and ref-to-ref Cast/TruncatingCast/SaturatingCast/BitCast
    body.push(Statement::WithStorage(
        4,
        Ty::Int(IntTy::U32),
        vec![
            Statement::Assign(
                5,
                Rvalue::Cast(Ty::RawPointer, Ty::NonNull, Operand::Copy(4)),
            ),
            Statement::Assign(
                4,
                Rvalue::TruncatingCast(Ty::NonNull, Ty::RawPointer, Operand::Copy(5)),
            ),
            Statement::Assign(
                5,
                Rvalue::SaturatingCast(Ty::RawPointer, Ty::NonNull, Operand::Copy(4)),
            ),
            Statement::Assign(
                4,
                Rvalue::BitCast(Ty::NonNull, Ty::RawPointer, Operand::Copy(5)),
            ),
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Eq,
                    Ty::RawPointer,
                    Operand::Copy(4),
                    Operand::Copy(4),
                ),
            ),
            Statement::Cond(
                Operand::Copy(3),
                Vec::new(),
                vec![Statement::Abort(AbortKind::UserAbort)],
            ),
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Ne,
                    Ty::NonNull,
                    Operand::Copy(5),
                    Operand::Copy(5),
                ),
            ),
            Statement::Cond(
                Operand::Copy(3),
                vec![Statement::Abort(AbortKind::UserAbort)],
                Vec::new(),
            ),
        ],
    ));

    // Cast, TruncatingCast, SaturatingCast on ints
    body.push(Statement::Assign(
        2,
        Rvalue::TruncatingCast(
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U32),
            Operand::Constant(Ty::Int(IntTy::U64), 0x1_0000_002A),
        ),
    ));
    check_u32(&mut body, 2, 0x2A);

    body.push(Statement::Assign(
        1,
        Rvalue::SaturatingCast(
            Ty::Int(IntTy::I32),
            Ty::Int(IntTy::I8),
            Operand::Constant(Ty::Int(IntTy::I32), 999),
        ),
    ));
    body.push(Statement::Assign(
        0,
        Rvalue::BitCast(Ty::Int(IntTy::I8), Ty::Int(IntTy::U8), Operand::Copy(1)),
    ));
    body.push(Statement::Assign(
        7,
        Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(0)),
    ));
    check_u32(&mut body, 7, 127);

    body.push(Statement::Return(Operand::Constant(
        Ty::Int(IntTy::U32),
        777,
    )));

    let mut f = base_fn(1, "exec_binary_and_casts", Ty::Int(IntTy::U32), body);
    f.variables = vec![
        Ty::Int(IntTy::U8),
        Ty::Int(IntTy::I8),
        Ty::Int(IntTy::U32),
        Ty::Bool,
        Ty::RawPointer,
        Ty::NonNull,
        Ty::Bool,
        Ty::Int(IntTy::U32),
    ];
    let (ret, _) = run_ok(
        "exec_binary_and_casts",
        &single_fn(f, Vec::new()),
        SyscallStrategy::RejectAll,
    );
    assert_eq!(ret, 777);

    // Strict arithmetic trap checks: Div/0 (206), Add overflow (207), Shl OOB (208).
    let trap_cases: &[(&str, BinaryOp, u64, u64, ErrorCode)] = &[
        (
            "div_zero",
            BinaryOp::Div(Mode::Strict),
            10,
            0,
            ErrorCode::DivisionByZero,
        ),
        (
            "add_ovf",
            BinaryOp::Add(Mode::Strict),
            255,
            1,
            ErrorCode::Overflow,
        ),
        (
            "shl_oob",
            BinaryOp::Shl(Mode::Strict),
            1,
            8,
            ErrorCode::ShiftOutOfRange,
        ),
    ];
    for &(name, op, a, b, expected_code) in trap_cases {
        let mut tf = base_fn(
            1,
            name,
            Ty::Int(IntTy::U8),
            vec![
                Statement::Assign(
                    0,
                    Rvalue::Binary(
                        op,
                        Ty::Int(IntTy::U8),
                        Operand::Constant(Ty::Int(IntTy::U8), a),
                        Operand::Constant(Ty::Int(IntTy::U8), b),
                    ),
                ),
                Statement::Return(Operand::Copy(0)),
            ],
        );
        tf.variables = vec![Ty::Int(IntTy::U8)];
        assert_eq!(
            run_trap(name, &single_fn(tf, Vec::new()), SyscallStrategy::RejectAll),
            expected_code,
            "{name} trap code"
        );
    }
}

#[test]
fn lowered_aggregates_projections_sizeof_constvalue_and_statics_validate_and_execute() {
    // Declarations:
    // 10: Record Pair { a: u16, b: u32 } with repr.orders = [[1, 0]] (b@0, a@4, size 8, align 4)
    // 11: Enum Tag8 { A(u64), B } -> room=8 selects tag_size=8, default discriminants [0, 1]
    //     (size 16, align 8; discriminants fit u32 as required by vm-validate VARIANT_OF/VARIANT_AT)
    // 20: Static S_PAIR: Pair = { 0x0010, 0x0020 }
    // 21: Static S_ENUM: Tag8 = Tag8::B (variant 1, discriminant 1)
    // 22: Static S_REP: [u16; 3] = Repeat(u16, 3, 7)
    let decls = vec![
        Declaration {
            id: 10,
            name: "Pair".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U16), Ty::Int(IntTy::U32)]],
                repr: Repr {
                    orders: vec![vec![1, 0]],
                    ..Repr::default()
                },
                hides_niche: false,
            }),
        },
        Declaration {
            id: 11,
            name: "Tag8".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U64)], Vec::new()],
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        Declaration {
            id: 20,
            name: "S_PAIR".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 20,
                name: "S_PAIR".to_string(),
                terms: vec![Term::Named(10, Vec::new())],
                ty: Ty::Term(0),
                initial: Constant::Aggregate(
                    Ty::Term(0),
                    0,
                    vec![
                        Constant::Scalar(Ty::Int(IntTy::U16), 16),
                        Constant::Scalar(Ty::Int(IntTy::U32), 32),
                    ],
                ),
                writable: false,
            }),
        },
        Declaration {
            id: 21,
            name: "S_ENUM".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 21,
                name: "S_ENUM".to_string(),
                terms: vec![Term::Named(11, Vec::new())],
                ty: Ty::Term(0),
                initial: Constant::Aggregate(Ty::Term(0), 1, Vec::new()),
                writable: false,
            }),
        },
        Declaration {
            id: 22,
            name: "S_REP".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 22,
                name: "S_REP".to_string(),
                terms: vec![Term::FixedArray(Ty::Int(IntTy::U16), 3)],
                ty: Ty::Term(0),
                initial: Constant::Repeat(
                    Ty::Int(IntTy::U16),
                    3,
                    Box::new(Constant::Scalar(Ty::Int(IntTy::U16), 7)),
                ),
                writable: false,
            }),
        },
    ];

    // Terms:
    // 0: Named(10) Pair
    // 1: Named(11) Tag8
    // 2: Type(U16)
    // 3: Const(3)
    // 4: Array(2, 3) -> [u16; 3]
    // 5: Const(u64::MAX) -> narrowed to i8(-1 = 0xFF)
    // 6: FixedArray(Term(0), 2) -> [Pair; 2]
    //
    // Locals:
    // 0: RawPointer, 1: Pair, 2: Tag8, 3: u32(acc), 4: u32(tmp), 5: u16, 6: i8, 7: RawPointer
    let mut f = base_fn(
        1,
        "exec_agg_statics",
        Ty::Int(IntTy::U32),
        vec![
            // 1. Read Pair static via StaticPointer + Load + Extract + VariantOf(Record == 0) + VariantAt(Record == 0)
            Statement::Assign(0, Rvalue::StaticPointer(20)),
            Statement::Assign(
                1,
                Rvalue::Load(Place {
                    pointer: Operand::Copy(0),
                    ty: Ty::Term(0),
                    projections: Vec::new(),
                }),
            ),
            Statement::Assign(3, Rvalue::Extract(Operand::Copy(1), 0, 1)), // 32
            Statement::Assign(5, Rvalue::Extract(Operand::Copy(1), 0, 0)), // 16
            Statement::Assign(
                4,
                Rvalue::Cast(Ty::Int(IntTy::U16), Ty::Int(IntTy::U32), Operand::Copy(5)),
            ),
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ), // acc = 48
            Statement::Assign(4, Rvalue::VariantOf(Operand::Copy(1))), // 0
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ),
            Statement::Assign(
                4,
                Rvalue::VariantAt(Place {
                    pointer: Operand::Copy(0),
                    ty: Ty::Term(0),
                    projections: Vec::new(),
                }),
            ), // 0
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ),
            // 2. Read Enum static via StaticPointer + VariantAt(Enum == 1) + Load + VariantOf(Enum == 1)
            Statement::Assign(0, Rvalue::StaticPointer(21)),
            Statement::Assign(
                4,
                Rvalue::VariantAt(Place {
                    pointer: Operand::Copy(0),
                    ty: Ty::Term(1),
                    projections: Vec::new(),
                }),
            ), // 1
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ), // acc = 49
            Statement::Assign(
                2,
                Rvalue::Load(Place {
                    pointer: Operand::Copy(0),
                    ty: Ty::Term(1),
                    projections: Vec::new(),
                }),
            ),
            Statement::Assign(4, Rvalue::VariantOf(Operand::Copy(2))), // 1
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ), // acc = 50
            // 3. Read Repeat static via Element(2) + Further(0) + Unaligned -> 7
            Statement::Assign(0, Rvalue::StaticPointer(22)),
            Statement::Assign(
                7,
                Rvalue::AddressOf(Place {
                    pointer: Operand::Copy(0),
                    ty: Ty::Term(4),
                    projections: vec![
                        Projection::Element(Operand::Constant(Ty::Usize, 2)),
                        Projection::Further(Operand::Constant(Ty::Usize, 0)),
                        Projection::Unaligned,
                    ],
                }),
            ),
            Statement::Assign(
                5,
                Rvalue::Load(Place {
                    pointer: Operand::Copy(7),
                    ty: Ty::Int(IntTy::U16),
                    projections: vec![Projection::Unaligned],
                }),
            ), // 7
            Statement::Assign(
                4,
                Rvalue::Cast(Ty::Int(IntTy::U16), Ty::Int(IntTy::U32), Operand::Copy(5)),
            ),
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ), // acc = 57
            // 4. WithStorage [Pair; 2]: Construct Pair(10, 100), Store at [1], Load via Field(0, 1) -> 100
            Statement::WithStorage(
                0,
                Ty::Term(6),
                vec![
                    Statement::Assign(
                        1,
                        Rvalue::Construct(
                            Ty::Term(0),
                            0,
                            vec![
                                Operand::Constant(Ty::Int(IntTy::U16), 10),
                                Operand::Constant(Ty::Int(IntTy::U32), 100),
                            ],
                        ),
                    ),
                    Statement::Store(
                        Place {
                            pointer: Operand::Copy(0),
                            ty: Ty::Term(6),
                            projections: vec![Projection::Element(Operand::Constant(Ty::Usize, 1))],
                        },
                        Operand::Copy(1),
                    ),
                    Statement::Assign(
                        4,
                        Rvalue::Load(Place {
                            pointer: Operand::Copy(0),
                            ty: Ty::Term(6),
                            projections: vec![
                                Projection::Element(Operand::Constant(Ty::Usize, 1)),
                                Projection::Field(0, 1),
                            ],
                        }),
                    ), // 100
                ],
            ),
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ), // acc = 157
            // 5. SizeOf(Tag8)=16, AlignOf(Pair)=4, ConstValue(u64::MAX -> i8(-1) -> abs = 1)
            Statement::Assign(4, Rvalue::SizeOf(Ty::Term(1))), // 16
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ), // acc = 173
            Statement::Assign(4, Rvalue::AlignOf(Ty::Term(0))), // 4
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ), // acc = 177
            Statement::Assign(6, Rvalue::ConstValue(5)),       // i8(-1)
            Statement::Assign(
                6,
                Rvalue::Unary(
                    UnaryOp::Abs(Mode::Strict),
                    Ty::Int(IntTy::I8),
                    Operand::Copy(6),
                ),
            ), // 1
            Statement::Assign(
                4,
                Rvalue::Cast(Ty::Int(IntTy::I8), Ty::Int(IntTy::U32), Operand::Copy(6)),
            ), // 1
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(4),
                ),
            ), // acc = 178
            Statement::Return(Operand::Copy(3)),
        ],
    );
    f.generics.terms = vec![
        Term::Named(10, Vec::new()),
        Term::Named(11, Vec::new()),
        Term::Type(Ty::Int(IntTy::U16)),
        Term::Const(3),
        Term::Array(2, 3),
        Term::Const(u64::MAX),
        Term::FixedArray(Ty::Term(0), 2),
    ];
    f.variables = vec![
        Ty::RawPointer,
        Ty::Term(0),
        Ty::Term(1),
        Ty::Int(IntTy::U32),
        Ty::Int(IntTy::U32),
        Ty::Int(IntTy::U16),
        Ty::Int(IntTy::I8),
        Ty::RawPointer,
    ];

    let (ret, _) = run_ok(
        "exec_agg_statics",
        &single_fn(f, decls),
        SyscallStrategy::RejectAll,
    );
    assert_eq!(ret, 178);
}

#[test]
fn lowered_control_flow_calls_and_storage_unwind_validate_and_execute() {
    // Entry "a_entry" (index 0) calls:
    //   "b_loop_sum" (index 1): Block + Loop + WithStorage + Label + Exit(0) continue + Exit(1) break
    //     computes 1 + 2 + 3 + 4 + 5 = 15 with a WithStorage block allocated/freed every iteration!
    //   "c_switch_signed" (index 2): Switch on i8(-1) with u128::MAX key & duplicate first-arm-wins -> 40
    //   "d_unit_noop" (index 3): Unit implicit fallthrough -> ()
    // Total returned: 15 + 40 = 55.
    let mut loop_sum = base_fn(
        2,
        "b_loop_sum",
        Ty::Int(IntTy::U32),
        vec![
            Statement::Assign(
                0,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
            ), // acc
            Statement::Assign(
                1,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
            ), // i
            Statement::Label(1),
            Statement::Block(vec![Statement::Loop(vec![Statement::WithStorage(
                2,
                Ty::Int(IntTy::U32),
                vec![
                    Statement::Assign(
                        1,
                        Rvalue::Binary(
                            BinaryOp::Add(Mode::Strict),
                            Ty::Int(IntTy::U32),
                            Operand::Copy(1),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
                        ),
                    ),
                    Statement::Store(
                        Place {
                            pointer: Operand::Copy(2),
                            ty: Ty::Int(IntTy::U32),
                            projections: Vec::new(),
                        },
                        Operand::Copy(1),
                    ),
                    Statement::Assign(
                        3,
                        Rvalue::Load(Place {
                            pointer: Operand::Copy(2),
                            ty: Ty::Int(IntTy::U32),
                            projections: Vec::new(),
                        }),
                    ),
                    Statement::Assign(
                        0,
                        Rvalue::Binary(
                            BinaryOp::Add(Mode::Strict),
                            Ty::Int(IntTy::U32),
                            Operand::Copy(0),
                            Operand::Copy(3),
                        ),
                    ),
                    Statement::Assign(
                        4,
                        Rvalue::Binary(
                            BinaryOp::Lt,
                            Ty::Int(IntTy::U32),
                            Operand::Copy(1),
                            Operand::Constant(Ty::Int(IntTy::U32), 5),
                        ),
                    ),
                    Statement::Cond(
                        Operand::Copy(4),
                        vec![Statement::Exit(0)], // frees storage and jumps to Loop header
                        vec![Statement::Exit(1)], // frees storage and breaks out of Block
                    ),
                ],
            )])]),
            Statement::Return(Operand::Copy(0)),
        ],
    );
    loop_sum.variables = vec![
        Ty::Int(IntTy::U32),
        Ty::Int(IntTy::U32),
        Ty::RawPointer,
        Ty::Int(IntTy::U32),
        Ty::Bool,
    ];

    let mut sw_fn = base_fn(
        3,
        "c_switch_signed",
        Ty::Int(IntTy::U32),
        vec![Statement::Switch(
            Operand::Copy(0),
            vec![
                Arm {
                    keys: vec![u128::MAX],
                    body: vec![Statement::Return(Operand::Constant(
                        Ty::Int(IntTy::U32),
                        40,
                    ))],
                },
                Arm {
                    keys: vec![u64::MAX as u128], // duplicate of -1i8, shadowed by arm 0!
                    body: vec![Statement::Return(Operand::Constant(
                        Ty::Int(IntTy::U32),
                        999,
                    ))],
                },
            ],
            vec![Statement::Return(Operand::Constant(
                Ty::Int(IntTy::U32),
                888,
            ))],
        )],
    );
    sw_fn.parameters = vec![Ty::Int(IntTy::I8)];

    let unit_fn = base_fn(4, "d_unit_noop", Ty::Unit, Vec::new());

    let mut entry = base_fn(
        1,
        "a_entry",
        Ty::Int(IntTy::U32),
        vec![
            Statement::Call(
                0,
                FunctionRef::Function(2, vec![GenericArg::Known(0)]),
                Vec::new(),
            ),
            Statement::Call(
                1,
                FunctionRef::Function(3, Vec::new()),
                vec![Operand::Constant(Ty::Int(IntTy::I8), 0xFF)],
            ),
            Statement::Call(2, FunctionRef::Function(4, Vec::new()), Vec::new()),
            Statement::Assign(
                0,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(0),
                    Operand::Copy(1),
                ),
            ),
            Statement::Return(Operand::Copy(0)),
        ],
    );
    entry.generics.terms = vec![Term::Type(Ty::Int(IntTy::U32))];
    entry.variables = vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32), Ty::Unit];

    let program = MirProgram {
        functions: vec![unit_fn, sw_fn, loop_sum, entry],
        declarations: Vec::new(),
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let (ret, _) = run_ok(
        "exec_control_flow_calls",
        &program,
        SyscallStrategy::RejectAll,
    );
    assert_eq!(ret, 55);

    // Empty loop validates and hits StepLimit deterministically.
    let empty_loop = single_fn(
        base_fn(1, "empty_loop", Ty::Unit, vec![Statement::Loop(Vec::new())]),
        Vec::new(),
    );
    let bytes = lower_and_validate("empty_loop", &empty_loop);
    let mut interp = Interpreter::new(&bytes, DEFAULT_MEMORY_SIZE_BYTES_V1, GAS_BUDGET)
        .expect("empty_loop init");
    let mut host = TestSyscallHost::new(SyscallStrategy::RejectAll);
    assert_eq!(interp.run(&mut host, 16), Err(RunError::StepLimit));
}

#[test]
fn lowered_all_five_abort_kinds_and_unreachable_validate_and_trap() {
    let cases: &[(&str, Statement, ErrorCode)] = &[
        (
            "abort_user",
            Statement::Abort(AbortKind::UserAbort),
            ErrorCode::UserAbort,
        ),
        (
            "abort_stack",
            Statement::Abort(AbortKind::StackOverflow),
            ErrorCode::StackOverflow,
        ),
        (
            "abort_heap",
            Statement::Abort(AbortKind::HeapOverflow),
            ErrorCode::HeapOverflow,
        ),
        (
            "abort_type",
            Statement::Abort(AbortKind::TypeOverflow),
            ErrorCode::TypeOverflow,
        ),
        (
            "abort_table",
            Statement::Abort(AbortKind::TableOverflow),
            ErrorCode::TableOverflow,
        ),
        (
            "unreachable",
            Statement::Unreachable,
            ErrorCode::Unreachable,
        ),
    ];
    for &(name, ref stmt, expected_code) in cases {
        let program = single_fn(base_fn(1, name, Ty::Unit, vec![stmt.clone()]), Vec::new());
        let got = run_trap(name, &program, SyscallStrategy::RejectAll);
        assert_eq!(got, expected_code, "{name} trap mismatch");
    }
}

#[test]
fn lowered_all_8_host_abi_syscalls_validate_and_execute() {
    // Statics for key ("k1"), value ("abcd"), and log message ("hello"):
    // 10: KEY  = [u8; 2] = Repeat(u8, 2, b'k') -> b"kk"
    // 11: VAL  = u32(0x4443_4241)              -> b"ABCD" LE
    // 12: MSG  = [u8; 5] = Repeat(u8, 5, b'h') -> b"hhhhh"
    let decls = vec![
        Declaration {
            id: 10,
            name: "KEY".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 10,
                name: "KEY".to_string(),
                terms: vec![Term::FixedArray(Ty::Int(IntTy::U8), 2)],
                ty: Ty::Term(0),
                initial: Constant::Repeat(
                    Ty::Int(IntTy::U8),
                    2,
                    Box::new(Constant::Scalar(Ty::Int(IntTy::U8), b'k' as u128)),
                ),
                writable: false,
            }),
        },
        Declaration {
            id: 11,
            name: "VAL".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 11,
                name: "VAL".to_string(),
                terms: Vec::new(),
                ty: Ty::Int(IntTy::U32),
                initial: Constant::Scalar(Ty::Int(IntTy::U32), 0x4443_4241),
                writable: false,
            }),
        },
        Declaration {
            id: 12,
            name: "MSG".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 12,
                name: "MSG".to_string(),
                terms: vec![Term::FixedArray(Ty::Int(IntTy::U8), 5)],
                ty: Ty::Term(0),
                initial: Constant::Repeat(
                    Ty::Int(IntTy::U8),
                    5,
                    Box::new(Constant::Scalar(Ty::Int(IntTy::U8), b'h' as u128)),
                ),
                writable: false,
            }),
        },
    ];

    // Locals:
    // 0: RawPointer (key)
    // 1: RawPointer (val)
    // 2: RawPointer (msg)
    // 3: RawPointer (scratch buffer [u8; 64] via WithStorage)
    // 4: u64 (syscall result)
    // 5: bool (check)
    // 6: u32 (loaded val from scratch)
    let mut f = base_fn(
        1,
        "exec_7_syscalls",
        Ty::Int(IntTy::U32),
        vec![
            Statement::Assign(0, Rvalue::StaticPointer(10)),
            Statement::Assign(1, Rvalue::StaticPointer(11)),
            Statement::Assign(2, Rvalue::StaticPointer(12)),
            Statement::WithStorage(
                3,
                Ty::Term(0), // [u8; 64]
                vec![
                    // 1. rattle_gas_left() -> > 0
                    Statement::Assign(
                        4,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_gas_left".to_vec()),
                            Vec::new(),
                        ),
                    ),
                    Statement::Assign(
                        5,
                        Rvalue::Binary(
                            BinaryOp::Gt,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(4),
                            Operand::Constant(Ty::Int(IntTy::U64), 0),
                        ),
                    ),
                    Statement::Cond(
                        Operand::Copy(5),
                        Vec::new(),
                        vec![Statement::Abort(AbortKind::UserAbort)],
                    ),
                    // 2. rattle_read_context(BLOCK_HEIGHT, scratch, 64) -> > 0
                    Statement::Assign(
                        4,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_read_context".to_vec()),
                            vec![
                                Operand::Constant(
                                    Ty::Int(IntTy::U64),
                                    READ_CONTEXT_FIELD_BLOCK_HEIGHT,
                                ),
                                Operand::Copy(3),
                                Operand::Constant(Ty::Usize, 64),
                            ],
                        ),
                    ),
                    Statement::Assign(
                        5,
                        Rvalue::Binary(
                            BinaryOp::Gt,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(4),
                            Operand::Constant(Ty::Int(IntTy::U64), 0),
                        ),
                    ),
                    Statement::Cond(
                        Operand::Copy(5),
                        Vec::new(),
                        vec![Statement::Abort(AbortKind::UserAbort)],
                    ),
                    // 3. rattle_storage_write(key, 2, val, 4) -> 0
                    Statement::Assign(
                        4,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                            vec![
                                Operand::Copy(0),
                                Operand::Constant(Ty::Usize, 2),
                                Operand::Copy(1),
                                Operand::Constant(Ty::Usize, 4),
                            ],
                        ),
                    ),
                    // 4. rattle_storage_read(key, 2, scratch, 4) -> storage_read_result(true, 4)
                    Statement::Assign(
                        4,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                            vec![
                                Operand::Copy(0),
                                Operand::Constant(Ty::Usize, 2),
                                Operand::Copy(3),
                                Operand::Constant(Ty::Usize, 4),
                            ],
                        ),
                    ),
                    Statement::Assign(
                        5,
                        Rvalue::Binary(
                            BinaryOp::Eq,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(4),
                            Operand::Constant(Ty::Int(IntTy::U64), storage_read_result(true, 4)),
                        ),
                    ),
                    Statement::Cond(
                        Operand::Copy(5),
                        Vec::new(),
                        vec![Statement::Abort(AbortKind::UserAbort)],
                    ),
                    // Load back the written u32 from scratch (unaligned safe) -> 0x4443_4241
                    Statement::Assign(
                        6,
                        Rvalue::Load(Place {
                            pointer: Operand::Copy(3),
                            ty: Ty::Int(IntTy::U32),
                            projections: vec![Projection::Unaligned],
                        }),
                    ),
                    // 5. rattle_storage_remove(key, 2) -> 0
                    Statement::Assign(
                        4,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_storage_remove".to_vec()),
                            vec![Operand::Copy(0), Operand::Constant(Ty::Usize, 2)],
                        ),
                    ),
                    // Read again after remove -> 0 (not found)
                    Statement::Assign(
                        4,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                            vec![
                                Operand::Copy(0),
                                Operand::Constant(Ty::Usize, 2),
                                Operand::Copy(3),
                                Operand::Constant(Ty::Usize, 4),
                            ],
                        ),
                    ),
                    Statement::Assign(
                        5,
                        Rvalue::Binary(
                            BinaryOp::Eq,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(4),
                            Operand::Constant(Ty::Int(IntTy::U64), 0),
                        ),
                    ),
                    Statement::Cond(
                        Operand::Copy(5),
                        Vec::new(),
                        vec![Statement::Abort(AbortKind::UserAbort)],
                    ),
                    // 6. report(msg, 5) -> EMIT_LOG(0, 0, msg, 5)
                    Statement::Assign(
                        4,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"report".to_vec()),
                            vec![Operand::Copy(2), Operand::Constant(Ty::Usize, 5)],
                        ),
                    ),
                    // 7. rattle_emit_log(0, 0, val, 4) -> EMIT_LOG(0, 0, val, 4)
                    Statement::Assign(
                        4,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_emit_log".to_vec()),
                            vec![
                                Operand::Constant(Ty::RawPointer, 0),
                                Operand::Constant(Ty::Usize, 0),
                                Operand::Copy(1),
                                Operand::Constant(Ty::Usize, 4),
                            ],
                        ),
                    ),
                ],
            ),
            Statement::Return(Operand::Copy(6)),
        ],
    );
    f.generics.terms = vec![Term::FixedArray(Ty::Int(IntTy::U8), 64)];
    f.variables = vec![
        Ty::RawPointer,
        Ty::RawPointer,
        Ty::RawPointer,
        Ty::RawPointer,
        Ty::Int(IntTy::U64),
        Ty::Bool,
        Ty::Int(IntTy::U32),
    ];

    let (ret, host) = run_ok(
        "exec_7_syscalls",
        &single_fn(f, decls),
        SyscallStrategy::DeterministicTestHost,
    );
    assert_eq!(ret, 0x4443_4241);
    let ids: Vec<u32> = host.calls().iter().map(|c| c.id).collect();
    assert_eq!(
        ids,
        vec![
            syscalls_v1::GAS_LEFT,
            syscalls_v1::READ_CONTEXT,
            syscalls_v1::STORAGE_WRITE,
            syscalls_v1::STORAGE_READ,
            syscalls_v1::STORAGE_REMOVE,
            syscalls_v1::STORAGE_READ,
            syscalls_v1::EMIT_LOG,
            syscalls_v1::EMIT_LOG,
        ]
    );
    assert_eq!(
        host.logs(),
        &[b"hhhhh".to_vec(), b"ABCD".to_vec()],
        "captured report and rattle_emit_log payloads"
    );

    // 8. rattle_storage_scan_range lowers & validates cleanly, and traps
    //    UnsupportedHostOperation (603) on v1 host.
    let mut scan_fn = base_fn(
        1,
        "exec_scan_range",
        Ty::Int(IntTy::U64),
        vec![
            Statement::WithStorage(
                0,
                Ty::Int(IntTy::U32),
                vec![Statement::Assign(
                    1,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_scan_range".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Constant(Ty::Usize, 1),
                            Operand::Copy(0),
                            Operand::Constant(Ty::Usize, 4),
                        ],
                    ),
                )],
            ),
            Statement::Return(Operand::Copy(1)),
        ],
    );
    scan_fn.variables = vec![Ty::RawPointer, Ty::Int(IntTy::U64)];
    assert_eq!(
        run_trap(
            "exec_scan_range",
            &single_fn(scan_fn, Vec::new()),
            SyscallStrategy::DeterministicTestHost
        ),
        ErrorCode::UnsupportedHostOperation
    );
}

#[test]
fn lowered_aggregate_call_ref_helper_nested_extract_and_all_enum_tags_validate_and_execute() {
    // Declarations:
    // 10: Inner { x: u64, y: u64 } (16B)
    // 11: Outer { tag: u8, inner: Inner } (24B)
    // 12: Never {} (tag_size = 0)
    // 13: Tag1 { A(u8), B } (disc [-1, 2], tag_size = 1)
    // 14: Tag2 { A(u16), B } (repr.tag = I16, disc [-2, 300], tag_size = 2)
    // 15: Tag4 { A(u32), B } (tag_size = 4)
    // 16: Tag8 { A(u64), B } (tag_size = 8)
    // 17: DeclarationKind::Impl (ignored)
    let decls = vec![
        Declaration {
            id: 10,
            name: "Inner".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U64), Ty::Int(IntTy::U64)]],
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        Declaration {
            id: 11,
            name: "Outer".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: Generics {
                    parameter_count: 0,
                    terms: vec![Term::Named(10, Vec::new())],
                },
                variants: vec![vec![Ty::Int(IntTy::U8), Ty::Term(0)]],
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        Declaration {
            id: 12,
            name: "Never".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: Vec::new(),
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        Declaration {
            id: 13,
            name: "Tag1".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U8)], Vec::new()],
                repr: Repr {
                    discriminants: vec![-1, 2],
                    ..Repr::default()
                },
                hides_niche: false,
            }),
        },
        Declaration {
            id: 14,
            name: "Tag2".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U16)], Vec::new()],
                repr: Repr {
                    discriminants: vec![-2, 300],
                    tag: Some(IntTy::I16),
                    ..Repr::default()
                },
                hides_niche: false,
            }),
        },
        Declaration {
            id: 15,
            name: "Tag4".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U32)], Vec::new()],
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        Declaration {
            id: 16,
            name: "Tag8".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U64)], Vec::new()],
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        Declaration {
            id: 17,
            name: "IgnoredImpl".to_string(),
            kind: DeclarationKind::Impl,
        },
    ];

    // Helper b_unwrap_outer(o: Outer) -> Inner { return Extract(o, 0, 1); }
    let mut unwrap_fn = base_fn(
        2,
        "b_unwrap_outer",
        Ty::Term(0),
        vec![
            Statement::Assign(1, Rvalue::Extract(Operand::Copy(0), 0, 1)),
            Statement::Return(Operand::Copy(1)),
        ],
    );
    unwrap_fn.generics.terms = vec![Term::Named(10, Vec::new()), Term::Named(11, Vec::new())];
    unwrap_fn.parameters = vec![Ty::Term(1)];
    unwrap_fn.variables = vec![Ty::Term(0)];

    // Helper c_load_via_ref(p: RawPointer) -> u64 { return Load(*p as u64); }
    let mut ref_fn = base_fn(
        3,
        "c_load_via_ref",
        Ty::Int(IntTy::U64),
        vec![
            Statement::Assign(
                1,
                Rvalue::Load(Place {
                    pointer: Operand::Copy(0),
                    ty: Ty::Int(IntTy::U64),
                    projections: Vec::new(),
                }),
            ),
            Statement::Return(Operand::Copy(1)),
        ],
    );
    ref_fn.parameters = vec![Ty::RawPointer];
    ref_fn.variables = vec![Ty::Int(IntTy::U64)];

    // Entry a_entry() -> u64:
    // - Construct Inner(100, 200), Construct Outer(7, Inner)
    // - Call b_unwrap_outer(Outer) -> Inner; Extract field 1 -> 200
    // - WithStorage u64: store 23, call c_load_via_ref(ptr) -> 23
    // - SizeOf(Never)=0 + SizeOf(Tag1)=2 + SizeOf(Tag2)=4 + SizeOf(Tag4)=8 + SizeOf(Tag8)=16 => 30
    // - Total: 200 + 23 + 30 = 253
    let mut entry = base_fn(
        1,
        "a_entry",
        Ty::Int(IntTy::U64),
        vec![
            Statement::Assign(
                0,
                Rvalue::Construct(
                    Ty::Term(0),
                    0,
                    vec![
                        Operand::Constant(Ty::Int(IntTy::U64), 100),
                        Operand::Constant(Ty::Int(IntTy::U64), 200),
                    ],
                ),
            ),
            Statement::Assign(
                1,
                Rvalue::Construct(
                    Ty::Term(1),
                    0,
                    vec![Operand::Constant(Ty::Int(IntTy::U8), 7), Operand::Copy(0)],
                ),
            ),
            Statement::Call(
                0,
                FunctionRef::Function(2, vec![GenericArg::Known(0)]),
                vec![Operand::Copy(1)],
            ),
            Statement::Assign(2, Rvalue::Extract(Operand::Copy(0), 0, 1)), // 200
            Statement::WithStorage(
                3,
                Ty::Int(IntTy::U64),
                vec![
                    Statement::Store(
                        Place {
                            pointer: Operand::Copy(3),
                            ty: Ty::Int(IntTy::U64),
                            projections: Vec::new(),
                        },
                        Operand::Constant(Ty::Int(IntTy::U64), 23),
                    ),
                    Statement::Call(
                        4,
                        FunctionRef::Function(3, Vec::new()),
                        vec![Operand::Copy(3)],
                    ),
                ],
            ),
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U64),
                    Operand::Copy(2),
                    Operand::Copy(4),
                ),
            ), // 223
            Statement::Assign(5, Rvalue::SizeOf(Ty::Term(2))), // 0
            Statement::Assign(6, Rvalue::SizeOf(Ty::Term(3))), // 2
            Statement::Assign(
                5,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(5),
                    Operand::Copy(6),
                ),
            ),
            Statement::Assign(6, Rvalue::SizeOf(Ty::Term(4))), // 4
            Statement::Assign(
                5,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(5),
                    Operand::Copy(6),
                ),
            ),
            Statement::Assign(6, Rvalue::SizeOf(Ty::Term(5))), // 8
            Statement::Assign(
                5,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(5),
                    Operand::Copy(6),
                ),
            ),
            Statement::Assign(6, Rvalue::SizeOf(Ty::Term(6))), // 16
            Statement::Assign(
                5,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(5),
                    Operand::Copy(6),
                ),
            ), // 30
            Statement::Assign(
                4,
                Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(5)),
            ),
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U64),
                    Operand::Copy(2),
                    Operand::Copy(4),
                ),
            ), // 253
            Statement::Return(Operand::Copy(2)),
        ],
    );
    entry.generics.terms = vec![
        Term::Named(10, Vec::new()),
        Term::Named(11, Vec::new()),
        Term::Named(12, Vec::new()),
        Term::Named(13, Vec::new()),
        Term::Named(14, Vec::new()),
        Term::Named(15, Vec::new()),
        Term::Named(16, Vec::new()),
    ];
    entry.variables = vec![
        Ty::Term(0),
        Ty::Term(1),
        Ty::Int(IntTy::U64),
        Ty::RawPointer,
        Ty::Int(IntTy::U64),
        Ty::Int(IntTy::U32),
        Ty::Int(IntTy::U32),
    ];

    let program = MirProgram {
        functions: vec![ref_fn, unwrap_fn, entry],
        declarations: decls,
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let (ret, _) = run_ok(
        "exec_agg_call_and_tags",
        &program,
        SyscallStrategy::RejectAll,
    );
    assert_eq!(ret, 253);

    // Input-order permutation produces byte-identical validated .rvm.
    let mut permuted = program.clone();
    permuted.functions.reverse();
    permuted.declarations.reverse();
    assert_eq!(
        lower_and_validate("exec_agg_call_and_tags_perm", &permuted),
        lower_and_validate("exec_agg_call_and_tags_orig", &program),
    );
}
