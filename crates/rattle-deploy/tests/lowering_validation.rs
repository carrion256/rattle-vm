use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, Arm, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef, Generics,
    IntTy, Intrinsic, MirProgram, Operand, Place, Repr, Rvalue, Statement, Static, TargetProfile,
    Term, Ty, TypeDefinition,
};

fn base_function(id: u64, name: &str, result: Ty, body: Vec<Statement>) -> Function {
    Function {
        id,
        name: name.to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: Vec::new(),
        result,
        variables: Vec::new(),
        entry: Entry::Start,
        body,
    }
}

fn program(function: Function, declarations: Vec<Declaration>) -> MirProgram {
    let id = function.id;
    MirProgram {
        functions: vec![function],
        declarations,
        roots: vec![id],
        target: TargetProfile::RATTLE_VM_V1,
    }
}

fn validate_lowered(program: &MirProgram) {
    let lowered = lower(program).expect("lowers");
    let bytes = lowered.encode();
    let (_, entries) = vm_spec::bytecode::parse_container(&bytes).expect("container");
    assert_eq!(entries.len(), 7);
    let validated = vm_validate::validate(&bytes).expect("vm-validate accepts");
    assert_eq!(validated.exports.len(), lowered.entry_points.len());
}

#[test]
fn lowered_add_and_control_flow_validate() {
    validate_lowered(&rattle_mir_lower::example::add_program());

    let mut cond = base_function(
        1,
        "cond",
        Ty::Unit,
        vec![Statement::Cond(
            Operand::Copy(0),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        )],
    );
    cond.parameters = vec![Ty::Bool];
    validate_lowered(&program(cond, Vec::new()));

    let mut switch = base_function(
        2,
        "switch",
        Ty::Unit,
        vec![Statement::Switch(
            Operand::Copy(0),
            vec![
                Arm {
                    keys: vec![1, 2],
                    body: vec![Statement::Abort(AbortKind::TypeOverflow)],
                },
                Arm {
                    keys: vec![2],
                    body: vec![Statement::Unreachable],
                },
            ],
            Vec::new(),
        )],
    );
    switch.parameters = vec![Ty::Int(IntTy::U32)];
    validate_lowered(&program(switch, Vec::new()));
}

#[test]
fn lowered_records_and_storage_validate() {
    let pair = Declaration {
        id: 9,
        name: "Pair".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U16), Ty::Int(IntTy::U32)]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let mut record = base_function(
        1,
        "record",
        Ty::Int(IntTy::U16),
        vec![
            Statement::Assign(
                0,
                Rvalue::Construct(
                    Ty::Term(0),
                    0,
                    vec![
                        Operand::Constant(Ty::Int(IntTy::U16), 0x1234),
                        Operand::Constant(Ty::Int(IntTy::U32), 0xDEADBEEF),
                    ],
                ),
            ),
            Statement::Assign(1, Rvalue::Extract(Operand::Copy(0), 0, 0)),
            Statement::Return(Operand::Copy(1)),
        ],
    );
    record.generics.terms = vec![Term::Named(9, Vec::new())];
    record.variables = vec![Ty::Term(0), Ty::Int(IntTy::U16)];
    validate_lowered(&program(record, vec![pair]));

    let mut storage = base_function(
        2,
        "storage",
        Ty::Unit,
        vec![Statement::WithStorage(
            0,
            Ty::Usize,
            vec![Statement::Store(
                Place {
                    pointer: Operand::Copy(0),
                    ty: Ty::Usize,
                    projections: Vec::new(),
                },
                Operand::Constant(Ty::Usize, 5),
            )],
        )],
    );
    storage.variables = vec![Ty::RawPointer];
    validate_lowered(&program(storage, Vec::new()));
}

#[test]
fn lowered_syscalls_and_statics_validate() {
    let mut gas = base_function(
        1,
        "gas",
        Ty::Int(IntTy::U64),
        vec![
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_gas_left".to_vec()),
                    Vec::new(),
                ),
            ),
            Statement::Return(Operand::Copy(0)),
        ],
    );
    gas.variables = vec![Ty::Int(IntTy::U64)];
    validate_lowered(&program(gas, Vec::new()));

    let mut report = base_function(
        2,
        "report",
        Ty::Int(IntTy::U64),
        vec![
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"report".to_vec()),
                    vec![
                        Operand::Constant(Ty::RawPointer, 0),
                        Operand::Constant(Ty::Usize, 0),
                    ],
                ),
            ),
            Statement::Return(Operand::Copy(0)),
        ],
    );
    report.variables = vec![Ty::Int(IntTy::U64)];
    validate_lowered(&program(report, Vec::new()));

    let mut static_user = base_function(
        3,
        "statics",
        Ty::Usize,
        vec![
            Statement::Assign(0, Rvalue::StaticPointer(2)),
            Statement::Return(Operand::Constant(Ty::Usize, 0)),
        ],
    );
    static_user.variables = vec![Ty::RawPointer];
    let data = Static {
        id: 2,
        name: "DATA".to_string(),
        terms: Vec::new(),
        ty: Ty::Int(IntTy::U32),
        initial: Constant::Scalar(Ty::Int(IntTy::U32), 7),
        writable: false,
    };
    let declaration = Declaration {
        id: data.id,
        name: data.name.clone(),
        kind: DeclarationKind::Static(data),
    };
    validate_lowered(&program(static_user, vec![declaration]));
}

#[test]
fn call_between_functions_validates() {
    let helper = base_function(
        2,
        "a_helper",
        Ty::Int(IntTy::U32),
        vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 9))],
    );
    let mut root = base_function(
        1,
        "b_root",
        Ty::Int(IntTy::U32),
        vec![
            Statement::Call(0, FunctionRef::Function(2, Vec::new()), Vec::new()),
            Statement::Return(Operand::Copy(0)),
        ],
    );
    root.variables = vec![Ty::Int(IntTy::U32)];
    let prog = MirProgram {
        functions: vec![root, helper],
        declarations: Vec::new(),
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    validate_lowered(&prog);
}
