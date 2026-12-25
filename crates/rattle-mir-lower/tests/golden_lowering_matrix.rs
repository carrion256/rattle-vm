//! Exhaustive kept-construct golden lowering matrix for `rattle-mir-lower`
//! (`docs/design/lowering.md` §5–§11, `docs/design/mir-subset-v1.md` §3–§13).
//!
//! Every kept MIR construct in `SUBSET_V1` and `HOST_SYSCALL_ALLOWLIST` is
//! lowered through `rattle_mir_lower::lower` and verified against:
//! 1. Exact canonical container structure: 28-byte header, 7-section directory
//!    in tag order `FUNCTIONS..EXPORTS`, 4-byte aligned offsets, zero padding,
//!    no trailing bytes, and valid v1 `SUBSET` payload.
//! 2. Exact golden `ProgramImage` and raw section bytes (`FUNCTIONS`, `TYPES`,
//!    `CONSTS`, `STATICS`, `CODE`, `SUBSET`, `EXPORTS`).
//! 3. Deterministic repeated-lowering equality and input-order invariance
//!    (permuting functions, declarations, and roots produces byte-identical
//!    `.rvm` output).
//! 4. Programmatic exhaustiveness over `SUBSET_V1`, `HOST_SYSCALL_ALLOWLIST`,
//!    kept `Constant`/`Declaration`/`Entry` forms, and all 7 `TypeKind`s
//!    (including `Enum` tag sizes 0, 1, 2, 4, and 8).

use std::collections::BTreeSet;

use rattle_mir_lower::encode::{
    align_up_4, ins_abort, ins_address_of, ins_align_of, ins_alloc_storage, ins_call,
    ins_construct, ins_exit, ins_extract, ins_free_storage, ins_get_local, ins_jump,
    ins_jump_if_zero, ins_load, ins_op, ins_op_u32_u32, ins_pop, ins_push_const, ins_push_static,
    ins_return, ins_set_local, ins_size_of, ins_store, ins_switch, ins_syscall, ins_ty_mode,
    ins_unreachable, ins_variant_at, ins_variant_of, OperandRef, PlaceEnc, PlaceProjection,
    SwitchArm,
};
use rattle_mir_lower::gate::{
    AbortKind as AbortKindTag, BinaryOpKind, FunctionRefKind, GenericArgKind, IntTyKind,
    IntrinsicKind, ModeKind, OperandKind, ProjectionKind, RvalueKind, StatementKind, TermKind,
    TyKind, UnaryOpKind, HOST_SYSCALL_ALLOWLIST, SUBSET_V1,
};
use rattle_mir_lower::layout::{
    subset_v1, ConstEntry, EnumLayout, FieldLayout, FunctionMeta, LocalLayout, ProgramImage,
    StaticEntry, TypeDetail, TypeLayout, VariantLayout,
};
use rattle_mir_lower::mir::{
    AbortKind, Arm, BinaryOp, Body, Constant, Declaration, DeclarationKind, Entry, Function,
    FunctionRef, GenericArg, Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place,
    Projection, Repr, Rvalue, Statement, Static, TargetProfile, Term, Ty, TypeDefinition, UnaryOp,
};
use rattle_mir_lower::{lower, LoweredProgram};
use vm_spec::bytecode::{
    parse_container, parse_exports, section_slice, ExportEntry, SectionTag, SubsetInfoV1, TypeKind,
    DIRECTORY_ENTRIES_OFFSET, DIRECTORY_ENTRY_LEN, HEADER_LEN, SUBSET_SECTION_LEN,
};
use vm_spec::manifest::ProofStatus;
use vm_spec::opcodes::{AbortKind as VmAbortKind, ArithMode, ArithType, Opcode};
use vm_spec::{BYTECODE_MAGIC, BYTECODE_VERSION_V1, CONTRACT_ABI_VERSION_V1};

const CANONICAL_SECTION_ORDER: [SectionTag; 7] = [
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

fn single_fn_program(function: Function, declarations: Vec<Declaration>) -> MirProgram {
    let root = function.id;
    MirProgram {
        functions: vec![function],
        declarations,
        roots: vec![root],
        target: TargetProfile::RATTLE_VM_V1,
    }
}

fn assert_canonical_container(label: &str, bytes: &[u8]) {
    assert!(
        bytes.len() >= HEADER_LEN + 4,
        "{label}: container too short"
    );
    assert_eq!(&bytes[0..4], &BYTECODE_MAGIC, "{label}: magic");
    let (header, entries) =
        parse_container(bytes).unwrap_or_else(|err| panic!("{label}: parse_container: {err:?}"));
    assert_eq!(header.bytecode_version, BYTECODE_VERSION_V1, "{label}: ver");
    assert_eq!(header.abi_version, CONTRACT_ABI_VERSION_V1, "{label}: abi");
    assert_eq!(&header.profile_id[..12], b"rattle-vm-v1", "{label}: prof");
    assert_eq!(&header.profile_id[12..], &[0u8; 4], "{label}: prof pad");
    assert_eq!(header.flags, 0, "{label}: header flags");

    assert_eq!(
        entries.len(),
        CANONICAL_SECTION_ORDER.len(),
        "{label}: mandatory 7 sections"
    );
    let mut expected_cursor = DIRECTORY_ENTRIES_OFFSET + entries.len() * DIRECTORY_ENTRY_LEN;
    for (entry, expected_tag) in entries.iter().zip(CANONICAL_SECTION_ORDER.iter()) {
        assert_eq!(entry.tag, *expected_tag, "{label}: section tag order");
        let expected_offset = align_up_4(expected_cursor);
        assert_eq!(
            entry.offset as usize, expected_offset,
            "{label}: canonical 4-aligned offset for {expected_tag:?}"
        );
        assert_eq!(entry.offset % 4, 0, "{label}: 4-byte alignment");
        assert!(
            bytes[expected_cursor..expected_offset]
                .iter()
                .all(|&b| b == 0),
            "{label}: non-zero inter-section padding before {expected_tag:?}"
        );
        expected_cursor = expected_offset + entry.len as usize;
    }
    assert_eq!(
        expected_cursor,
        bytes.len(),
        "{label}: no trailing bytes after EXPORTS"
    );

    let subset = section_slice(bytes, &entries, SectionTag::Subset).expect("SUBSET slice");
    assert_eq!(subset.len(), SUBSET_SECTION_LEN, "{label}: SUBSET len");
    assert_eq!(
        subset,
        &[0, 0, 0, 0, 32, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
        "{label}: exact SUBSET bytes"
    );
    let info = SubsetInfoV1::parse_valid(subset).expect("valid v1 subset");
    assert_eq!(info, subset_v1(), "{label}: parsed subset");
}

fn assert_golden_lowering(
    label: &str,
    program: &MirProgram,
    expected_image: &ProgramImage,
    expected_entries: &[u32],
) -> LoweredProgram {
    let first = lower(program).unwrap_or_else(|err| panic!("{label}: lower failed: {err}"));
    let second = lower(program).unwrap_or_else(|err| panic!("{label}: second lower failed: {err}"));
    assert_eq!(first, second, "{label}: repeated lowering must be equal");
    let bytes = first.encode();
    assert_eq!(
        bytes,
        second.encode(),
        "{label}: repeated lowering must be byte-identical"
    );

    assert_eq!(first.proof_status, ProofStatus::Unproven, "{label}: status");
    assert_eq!(
        first.entry_points.as_slice(),
        expected_entries,
        "{label}: entry_points"
    );
    assert_eq!(first.image, *expected_image, "{label}: ProgramImage");

    let expected_bytes = expected_image.encode();
    assert_eq!(bytes, expected_bytes, "{label}: exact container bytes");
    assert_canonical_container(label, &bytes);

    let (_, entries) = parse_container(&bytes).expect("parse container");
    let (_, expected_dir) = parse_container(&expected_bytes).expect("parse expected");
    assert_eq!(entries, expected_dir, "{label}: directory entries");
    for tag in CANONICAL_SECTION_ORDER {
        assert_eq!(
            section_slice(&bytes, &entries, tag),
            section_slice(&expected_bytes, &expected_dir, tag),
            "{label}: section {tag:?} bytes"
        );
    }
    let exports_slice = section_slice(&bytes, &entries, SectionTag::Exports).expect("EXPORTS");
    assert_eq!(
        parse_exports(exports_slice).expect("parse exports"),
        expected_image.exports,
        "{label}: parsed EXPORTS"
    );

    // Input-order invariance: reversing functions, declarations, and roots
    // must produce byte-identical output.
    let mut permuted = program.clone();
    permuted.functions.reverse();
    permuted.declarations.reverse();
    permuted.roots.reverse();
    let permuted_lowered =
        lower(&permuted).unwrap_or_else(|err| panic!("{label}: permuted lower failed: {err}"));
    assert_eq!(
        permuted_lowered.encode(),
        bytes,
        "{label}: input-order permutation must produce byte-identical .rvm"
    );
    assert_eq!(
        permuted_lowered.entry_points, first.entry_points,
        "{label}: permuted entry_points"
    );

    first
}

fn single_export(func_idx: u32) -> Vec<ExportEntry> {
    vec![ExportEntry {
        selector_id: 0,
        func_idx,
        flags: 0,
    }]
}

fn scalar_locals(tys: &[u32]) -> Vec<LocalLayout> {
    tys.iter()
        .enumerate()
        .map(|(i, &ty)| LocalLayout {
            offset: (i as u32) * 8,
            size: 8,
            ty,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Control-flow & statement matrix builders (all 13 kept Statement kinds)
// ---------------------------------------------------------------------------

fn cond_variants_program() -> (MirProgram, ProgramImage) {
    // fn cond_mix(flag: bool) -> u32:
    //   Cond(flag, [Assign(1, 10)], [Assign(1, 20)])          // both fallthrough
    //   Cond(flag, [Return(Copy(1))], [Assign(1, 30)])        // then diverges, else falls
    //   Cond(flag, [Assign(1, 40)], [Return(Copy(1))])        // then falls, else diverges
    //   Cond(flag, [Return(Copy(1))], [Return(Const(99))])    // all-diverging (no L_end jump)
    let mut f = base_fn(
        1,
        "cond_mix",
        Ty::Int(IntTy::U32),
        vec![
            Statement::Cond(
                Operand::Copy(0),
                vec![Statement::Assign(
                    1,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 10)),
                )],
                vec![Statement::Assign(
                    1,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 20)),
                )],
            ),
            Statement::Cond(
                Operand::Copy(0),
                vec![Statement::Return(Operand::Copy(1))],
                vec![Statement::Assign(
                    1,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 30)),
                )],
            ),
            Statement::Cond(
                Operand::Copy(0),
                vec![Statement::Assign(
                    1,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 40)),
                )],
                vec![Statement::Return(Operand::Copy(1))],
            ),
            Statement::Cond(
                Operand::Copy(0),
                vec![Statement::Return(Operand::Copy(1))],
                vec![Statement::Return(Operand::Constant(
                    Ty::Int(IntTy::U32),
                    99,
                ))],
            ),
        ],
    );
    f.parameters = vec![Ty::Bool];
    f.variables = vec![Ty::Int(IntTy::U32)];

    let mut code = Vec::new();
    // Cond 1 (both fallthrough):
    // 0: GET_LOCAL 0 (6)
    // 6: JUMP_IF_ZERO 30 (6)
    // 12: PUSH_CONST 0 (6) ; SET_LOCAL 1 (6) ; JUMP 42 (6)
    // 30: PUSH_CONST 1 (6) ; SET_LOCAL 1 (6)
    // 42: ...
    ins_get_local(&mut code, 0);
    ins_jump_if_zero(&mut code, 30);
    ins_push_const(&mut code, 0);
    ins_set_local(&mut code, 1);
    ins_jump(&mut code, 42);
    ins_push_const(&mut code, 1);
    ins_set_local(&mut code, 1);
    assert_eq!(code.len(), 42);

    // Cond 2 (then diverges, else falls — NO jump after then):
    // 42: GET_LOCAL 0 (6)
    // 48: JUMP_IF_ZERO 62 (6)
    // 54: GET_LOCAL 1 (6) ; RETURN (2)
    // 62: PUSH_CONST 2 (6) ; SET_LOCAL 1 (6)
    // 74: ...
    ins_get_local(&mut code, 0);
    ins_jump_if_zero(&mut code, 62);
    ins_get_local(&mut code, 1);
    ins_return(&mut code);
    ins_push_const(&mut code, 2);
    ins_set_local(&mut code, 1);
    assert_eq!(code.len(), 74);

    // Cond 3 (then falls, else diverges):
    // 74: GET_LOCAL 0 (6)
    // 80: JUMP_IF_ZERO 104 (6)
    // 86: PUSH_CONST 3 (6) ; SET_LOCAL 1 (6) ; JUMP 112 (6)
    // 104: GET_LOCAL 1 (6) ; RETURN (2)
    // 112: ...
    ins_get_local(&mut code, 0);
    ins_jump_if_zero(&mut code, 104);
    ins_push_const(&mut code, 3);
    ins_set_local(&mut code, 1);
    ins_jump(&mut code, 112);
    ins_get_local(&mut code, 1);
    ins_return(&mut code);
    assert_eq!(code.len(), 112);

    // Cond 4 (both diverge — no end jump):
    // 112: GET_LOCAL 0 (6)
    // 118: JUMP_IF_ZERO 132 (6)
    // 124: GET_LOCAL 1 (6) ; RETURN (2)
    // 132: PUSH_CONST 4 (6) ; RETURN (2)
    ins_get_local(&mut code, 0);
    ins_jump_if_zero(&mut code, 132);
    ins_get_local(&mut code, 1);
    ins_return(&mut code);
    ins_push_const(&mut code, 4);
    ins_return(&mut code);
    assert_eq!(code.len(), 140);

    let image = ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: 140,
            param_count: 1,
            local_count: 2,
            local_bytes: 16,
            temp_bytes: 0,
            max_stack: 1,
            max_storage_depth: 0,
            return_ty: 1,
            locals: scalar_locals(&[0, 1]),
        }],
        types: vec![TypeLayout::bool_ty(), TypeLayout::int(32, false)],
        consts: vec![
            ConstEntry { ty: 1, value: 10 },
            ConstEntry { ty: 1, value: 20 },
            ConstEntry { ty: 1, value: 30 },
            ConstEntry { ty: 1, value: 40 },
            ConstEntry { ty: 1, value: 99 },
        ],
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: single_export(0),
    };
    (single_fn_program(f, Vec::new()), image)
}

fn switch_canonical_program() -> (MirProgram, ProgramImage) {
    // Tests:
    // - unsorted keys (5, -1 via u128::MAX, 0) sorted ascending in wire format (0, 5, 0xFF)
    // - duplicate key across arms (5 in arm 0 & arm 1 -> first-arm-wins)
    // - signed narrow i8 key canonicalization (u128::MAX -> 0xFF, u64::MAX -> 0xFF, 0xFE -> 0xFE)
    // - empty-key arm (never matched)
    // - mixed fallthrough & diverging arms
    let mut f = base_fn(
        1,
        "switch_i8",
        Ty::Int(IntTy::U32),
        vec![
            Statement::Switch(
                Operand::Copy(0),
                vec![
                    Arm {
                        keys: vec![5, u128::MAX],
                        body: vec![Statement::Assign(
                            1,
                            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 100)),
                        )],
                    },
                    Arm {
                        keys: vec![5, u64::MAX as u128, 0, 0xFE],
                        body: vec![Statement::Return(Operand::Constant(
                            Ty::Int(IntTy::U32),
                            200,
                        ))],
                    },
                    Arm {
                        keys: Vec::new(),
                        body: vec![Statement::Unreachable],
                    },
                ],
                vec![Statement::Assign(
                    1,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 300)),
                )],
            ),
            Statement::Return(Operand::Copy(1)),
        ],
    );
    f.parameters = vec![Ty::Int(IntTy::I8)];
    f.variables = vec![Ty::Int(IntTy::U32)];

    let mut code = Vec::new();
    // 0: GET_LOCAL 0 (6)
    // 6: SWITCH with 4 unique sorted keys:
    //    0 -> arm1 (82)
    //    5 -> arm0 (64) (first-arm-wins!)
    //    0xFE (254) -> arm1 (82)
    //    0xFF (255) -> arm0 (64) (first-arm-wins: u128::MAX beat u64::MAX!)
    //    otherwise -> 92
    //    SWITCH length = 2 + 2 + 4*12 + 4 = 56 bytes (6..62? Wait: 6 + 56 = 62)
    // 62: arm0: PUSH_CONST 0 (6) ; SET_LOCAL 1 (6) ; JUMP 104 (6) -> ends at 80
    // 80: arm1: PUSH_CONST 1 (6) ; RETURN (2) -> ends at 88
    // 88: arm2 (empty keys): UNREACHABLE (2) -> ends at 90
    // 90: otherwise: PUSH_CONST 2 (6) ; SET_LOCAL 1 (6) -> ends at 102
    // 102: end: GET_LOCAL 1 (6) ; RETURN (2) -> ends at 110
    ins_get_local(&mut code, 0);
    let arms = vec![
        SwitchArm {
            keys: vec![5, 0xFF],
            target: 62,
        },
        SwitchArm {
            keys: vec![5, 0xFF, 0, 0xFE],
            target: 80,
        },
    ];
    assert_eq!(ins_switch(&mut code, &arms, 90), Some(()));
    assert_eq!(code.len(), 62);
    ins_push_const(&mut code, 0);
    ins_set_local(&mut code, 1);
    ins_jump(&mut code, 102);
    assert_eq!(code.len(), 80);
    ins_push_const(&mut code, 1);
    ins_return(&mut code);
    assert_eq!(code.len(), 88);
    ins_unreachable(&mut code);
    assert_eq!(code.len(), 90);
    ins_push_const(&mut code, 2);
    ins_set_local(&mut code, 1);
    assert_eq!(code.len(), 102);
    ins_get_local(&mut code, 1);
    ins_return(&mut code);
    assert_eq!(code.len(), 110);

    let image = ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: 110,
            param_count: 1,
            local_count: 2,
            local_bytes: 16,
            temp_bytes: 0,
            max_stack: 1,
            max_storage_depth: 0,
            return_ty: 1,
            locals: scalar_locals(&[0, 1]),
        }],
        types: vec![TypeLayout::int(8, true), TypeLayout::int(32, false)],
        consts: vec![
            ConstEntry { ty: 1, value: 100 },
            ConstEntry { ty: 1, value: 200 },
            ConstEntry { ty: 1, value: 300 },
        ],
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: single_export(0),
    };
    (single_fn_program(f, Vec::new()), image)
}

fn block_loop_exit_label_storage_program() -> (MirProgram, ProgramImage) {
    // Covers: Block, Loop, Exit(0) to loop header, Exit(1) out of outer Block across nested
    // WithStorage (emitting innermost-first FREE_STORAGE), Label(id) emitting 0 bytes,
    // Return inside WithStorage emitting FREE_STORAGE before RETURN, plus empty Loop(vec![]).
    let mut main_fn = base_fn(
        1,
        "a_flow",
        Ty::Int(IntTy::U32),
        vec![
            Statement::Label(7),
            Statement::Block(vec![Statement::WithStorage(
                1,
                Ty::Int(IntTy::U32),
                vec![Statement::Loop(vec![Statement::WithStorage(
                    2,
                    Ty::Int(IntTy::U32),
                    vec![
                        Statement::Label(99),
                        Statement::Cond(
                            Operand::Copy(0),
                            vec![Statement::Exit(1)], // crosses 2 WithStorages -> Block end
                            vec![Statement::Exit(0)], // crosses 1 WithStorage -> Loop header
                        ),
                    ],
                )])],
            )]),
            Statement::WithStorage(
                1,
                Ty::Int(IntTy::U32),
                vec![Statement::Return(Operand::Constant(
                    Ty::Int(IntTy::U32),
                    42,
                ))],
            ),
        ],
    );
    main_fn.parameters = vec![Ty::Bool];
    main_fn.variables = vec![Ty::RawPointer, Ty::RawPointer];

    let empty_loop_fn = base_fn(2, "b_empty_loop", Ty::Unit, vec![Statement::Loop(vec![])]);

    let mut code0 = Vec::new();
    // 0: ALLOC_STORAGE ty=1(u32), local=1 (10)
    // 10: [loop header] ALLOC_STORAGE ty=1(u32), local=2 (10)
    // 20: GET_LOCAL 0 (6)
    // 26: JUMP_IF_ZERO 42 (6)
    // 32: FREE_STORAGE (2) ; FREE_STORAGE (2) ; EXIT 50 (6) -> ends at 42
    // 42: FREE_STORAGE (2) ; EXIT 10 (6) -> ends at 50
    //     (note: Cond diverges, so Loop body diverges -> no trailing JUMP to header;
    //      outer WithStorage body diverges -> no trailing FREE_STORAGE)
    // 50: [block end] ALLOC_STORAGE ty=1(u32), local=1 (10)
    // 60: PUSH_CONST 0 (6)
    // 66: FREE_STORAGE (2)
    // 68: RETURN (2) -> ends at 70
    ins_alloc_storage(&mut code0, 1, 1);
    ins_alloc_storage(&mut code0, 1, 2);
    ins_get_local(&mut code0, 0);
    ins_jump_if_zero(&mut code0, 42);
    ins_free_storage(&mut code0);
    ins_free_storage(&mut code0);
    ins_exit(&mut code0, 50);
    assert_eq!(code0.len(), 42);
    ins_free_storage(&mut code0);
    ins_exit(&mut code0, 10);
    assert_eq!(code0.len(), 50);
    ins_alloc_storage(&mut code0, 1, 1);
    ins_push_const(&mut code0, 0);
    ins_free_storage(&mut code0);
    ins_return(&mut code0);
    assert_eq!(code0.len(), 70);

    let mut code1 = Vec::new();
    // Empty loop: single 6-byte JUMP targeting offset 0 of its own slice.
    ins_jump(&mut code1, 0);
    assert_eq!(code1.len(), 6);

    let mut code = code0;
    code.extend_from_slice(&code1);

    let image = ProgramImage {
        functions: vec![
            FunctionMeta {
                code_offset: 0,
                code_len: 70,
                param_count: 1,
                local_count: 3,
                local_bytes: 24,
                temp_bytes: 0,
                max_stack: 1,
                max_storage_depth: 2,
                return_ty: 1,
                locals: scalar_locals(&[0, 2, 2]),
            },
            FunctionMeta {
                code_offset: 70,
                code_len: 6,
                param_count: 0,
                local_count: 0,
                local_bytes: 0,
                temp_bytes: 0,
                max_stack: 0,
                max_storage_depth: 0,
                return_ty: 3,
                locals: Vec::new(),
            },
        ],
        types: vec![
            TypeLayout::bool_ty(),
            TypeLayout::int(32, false),
            TypeLayout::ref_ty(),
            TypeLayout::unit(),
        ],
        consts: vec![ConstEntry { ty: 1, value: 42 }],
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: vec![
            ExportEntry {
                selector_id: 0,
                func_idx: 0,
                flags: 0,
            },
            ExportEntry {
                selector_id: 1,
                func_idx: 1,
                flags: 0,
            },
        ],
    };
    let program = MirProgram {
        functions: vec![empty_loop_fn, main_fn],
        declarations: Vec::new(),
        roots: vec![2, 1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    (program, image)
}

fn aborts_and_unreachable_program() -> (MirProgram, ProgramImage) {
    // Switch dispatching to all 5 AbortKinds and Unreachable.
    let mut f = base_fn(
        1,
        "traps",
        Ty::Unit,
        vec![Statement::Switch(
            Operand::Copy(0),
            vec![
                Arm {
                    keys: vec![0],
                    body: vec![Statement::Abort(AbortKind::UserAbort)],
                },
                Arm {
                    keys: vec![1],
                    body: vec![Statement::Abort(AbortKind::StackOverflow)],
                },
                Arm {
                    keys: vec![2],
                    body: vec![Statement::Abort(AbortKind::HeapOverflow)],
                },
                Arm {
                    keys: vec![3],
                    body: vec![Statement::Abort(AbortKind::TypeOverflow)],
                },
                Arm {
                    keys: vec![4],
                    body: vec![Statement::Abort(AbortKind::TableOverflow)],
                },
            ],
            vec![Statement::Unreachable],
        )],
    );
    f.parameters = vec![Ty::Int(IntTy::U8)];

    let mut code = Vec::new();
    // 0: GET_LOCAL 0 (6)
    // 6: SWITCH 5 entries -> 2 + 2 + 60 + 4 = 68 bytes -> ends at 74
    // 74: ABORT 0 (3) -> 77
    // 77: ABORT 1 (3) -> 80
    // 80: ABORT 2 (3) -> 83
    // 83: ABORT 3 (3) -> 86
    // 86: ABORT 4 (3) -> 89
    // 89: UNREACHABLE (2) -> 91
    ins_get_local(&mut code, 0);
    let arms = vec![
        SwitchArm {
            keys: vec![0],
            target: 74,
        },
        SwitchArm {
            keys: vec![1],
            target: 77,
        },
        SwitchArm {
            keys: vec![2],
            target: 80,
        },
        SwitchArm {
            keys: vec![3],
            target: 83,
        },
        SwitchArm {
            keys: vec![4],
            target: 86,
        },
    ];
    assert_eq!(ins_switch(&mut code, &arms, 89), Some(()));
    assert_eq!(code.len(), 74);
    ins_abort(&mut code, VmAbortKind::UserAbort);
    ins_abort(&mut code, VmAbortKind::StackOverflow);
    ins_abort(&mut code, VmAbortKind::HeapOverflow);
    ins_abort(&mut code, VmAbortKind::TypeOverflow);
    ins_abort(&mut code, VmAbortKind::TableOverflow);
    ins_unreachable(&mut code);
    assert_eq!(code.len(), 91);

    let image = ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: 91,
            param_count: 1,
            local_count: 1,
            local_bytes: 8,
            temp_bytes: 0,
            max_stack: 1,
            max_storage_depth: 0,
            return_ty: 1,
            locals: scalar_locals(&[0]),
        }],
        types: vec![TypeLayout::int(8, false), TypeLayout::unit()],
        consts: Vec::new(),
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: single_export(0),
    };
    (single_fn_program(f, Vec::new()), image)
}

fn calls_generics_and_unit_fallthrough_program() -> (MirProgram, ProgramImage) {
    // Covers:
    // - Call with GenericArg::Known(term_idx) (dropped after resolution)
    // - Canonical function sorting: "aaa_agg" (id 20) -> 0, "bbb_ref_helper" (id 10) -> 1,
    //   "zzz_entry" (id 5) -> 2 (root); "dead_fn" (id 99) pruned; DeclarationKind::Impl ignored
    // - Aggregate parameter + aggregate return updating caller temp_bytes
    // - Internal non-entry helper taking/returning scalar RawPointer (Ref allowed on non-entry)
    // - Unit implicit fallthrough emitting PUSH_CONST Unit(0); RETURN
    let pair_decl = Declaration {
        id: 50,
        name: "Pair".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: empty_generics(),
            variants: vec![vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let impl_decl = Declaration {
        id: 51,
        name: "IgnoredImpl".to_string(),
        kind: DeclarationKind::Impl,
    };

    // fn aaa_agg(p: Pair) -> Pair { return p; }
    let mut agg_fn = base_fn(
        20,
        "aaa_agg",
        Ty::Term(0),
        vec![Statement::Return(Operand::Copy(0))],
    );
    agg_fn.generics.terms = vec![Term::Named(50, Vec::new())];
    agg_fn.parameters = vec![Ty::Term(0)];

    // fn bbb_ref_helper(p: RawPointer) -> RawPointer { return p; }
    let mut ref_fn = base_fn(
        10,
        "bbb_ref_helper",
        Ty::RawPointer,
        vec![Statement::Return(Operand::Copy(0))],
    );
    ref_fn.parameters = vec![Ty::RawPointer];

    // fn zzz_entry() -> Unit (implicit fallthrough!)
    let mut entry = base_fn(
        5,
        "zzz_entry",
        Ty::Unit,
        vec![
            Statement::Assign(
                0,
                Rvalue::Construct(
                    Ty::Term(0),
                    0,
                    vec![
                        Operand::Constant(Ty::Int(IntTy::U32), 3),
                        Operand::Constant(Ty::Int(IntTy::U32), 4),
                    ],
                ),
            ),
            Statement::Call(
                1,
                FunctionRef::Function(20, vec![GenericArg::Known(1)]),
                vec![Operand::Copy(0)],
            ),
            Statement::Call(
                2,
                FunctionRef::Function(10, Vec::new()),
                vec![Operand::Constant(Ty::RawPointer, 0)],
            ),
        ],
    );
    entry.generics.terms = vec![Term::Named(50, Vec::new()), Term::Type(Ty::Int(IntTy::U32))];
    entry.variables = vec![Ty::Term(0), Ty::Term(0), Ty::RawPointer];

    // Unreachable function — pruned during lowering.
    let dead_fn = base_fn(99, "dead_fn", Ty::Unit, Vec::new());

    // Types in canonical first-use order over sorted functions [aaa_agg(0), bbb_ref_helper(1), zzz_entry(2)]:
    //   0: u32 (field of Pair)
    //   1: Record Pair { (0, 0), (4, 0) } size=8 align=4
    //   2: Ref
    //   3: Unit
    let mut code0 = Vec::new();
    ins_get_local(&mut code0, 0);
    ins_return(&mut code0);
    assert_eq!(code0.len(), 8);

    let mut code1 = Vec::new();
    ins_get_local(&mut code1, 0);
    ins_return(&mut code1);
    assert_eq!(code1.len(), 8);

    let mut code2 = Vec::new();
    ins_push_const(&mut code2, 0); // u32(3)
    ins_push_const(&mut code2, 1); // u32(4)
    ins_construct(&mut code2, 1, 0); // Pair
    ins_set_local(&mut code2, 0);
    ins_get_local(&mut code2, 0);
    ins_call(&mut code2, 0); // aaa_agg
    ins_set_local(&mut code2, 1);
    ins_push_const(&mut code2, 2); // RawPointer(0)
    ins_call(&mut code2, 1); // bbb_ref_helper
    ins_set_local(&mut code2, 2);
    ins_push_const(&mut code2, 3); // Unit(0) implicit fallthrough
    ins_return(&mut code2);
    assert_eq!(code2.len(), 72);

    let mut code = Vec::new();
    code.extend_from_slice(&code0);
    code.extend_from_slice(&code1);
    code.extend_from_slice(&code2);

    let pair_layout = TypeLayout {
        kind: TypeKind::Record,
        flags: 0,
        size: 8,
        align: 4,
        detail: TypeDetail::Record(vec![
            FieldLayout { offset: 0, ty: 0 },
            FieldLayout { offset: 4, ty: 0 },
        ]),
    };

    let image = ProgramImage {
        functions: vec![
            FunctionMeta {
                code_offset: 0,
                code_len: 8,
                param_count: 1,
                local_count: 1,
                local_bytes: 8,
                temp_bytes: 0,
                max_stack: 1,
                max_storage_depth: 0,
                return_ty: 1,
                locals: vec![LocalLayout {
                    offset: 0,
                    size: 8,
                    ty: 1,
                }],
            },
            FunctionMeta {
                code_offset: 8,
                code_len: 8,
                param_count: 1,
                local_count: 1,
                local_bytes: 8,
                temp_bytes: 0,
                max_stack: 1,
                max_storage_depth: 0,
                return_ty: 2,
                locals: scalar_locals(&[2]),
            },
            FunctionMeta {
                code_offset: 16,
                code_len: 72,
                param_count: 0,
                local_count: 3,
                local_bytes: 24,
                temp_bytes: 8,
                max_stack: 2,
                max_storage_depth: 0,
                return_ty: 3,
                locals: vec![
                    LocalLayout {
                        offset: 0,
                        size: 8,
                        ty: 1,
                    },
                    LocalLayout {
                        offset: 8,
                        size: 8,
                        ty: 1,
                    },
                    LocalLayout {
                        offset: 16,
                        size: 8,
                        ty: 2,
                    },
                ],
            },
        ],
        types: vec![
            TypeLayout::int(32, false),
            pair_layout,
            TypeLayout::ref_ty(),
            TypeLayout::unit(),
        ],
        consts: vec![
            ConstEntry { ty: 0, value: 3 },
            ConstEntry { ty: 0, value: 4 },
            ConstEntry { ty: 2, value: 0 },
            ConstEntry { ty: 3, value: 0 },
        ],
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: single_export(2),
    };
    let program = MirProgram {
        functions: vec![entry, dead_fn, ref_fn, agg_fn],
        declarations: vec![impl_decl, pair_decl],
        roots: vec![5, 5], // duplicate root deduped
        target: TargetProfile::RATTLE_VM_V1,
    };
    (program, image)
}

// ---------------------------------------------------------------------------
// 2. All scalar, reference, resolved Term types, SizeOf/AlignOf, ConstValue
// ---------------------------------------------------------------------------

fn scalars_terms_sizeof_constvalue_program() -> (MirProgram, ProgramImage) {
    // Covers:
    // - All 7 kept TyKind: Unit, Bool, Usize, Isize, RawPointer, NonNull, Int + Ty::Term
    // - All 8 kept IntTyKind: U8, U16, U32, U64, I8, I16, I32, I64
    // - All 5 kept TermKind: Type, FixedArray, Named, Const, Array
    // - Rvalue::Operand (Copy + Constant), SizeOf, AlignOf, ConstValue (narrow signed
    //   sign-extension canonicalization + unsigned + Bool + Unit)
    let rec_decl = Declaration {
        id: 10,
        name: "Rec".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: empty_generics(),
            variants: vec![vec![Ty::Int(IntTy::U8), Ty::Int(IntTy::U64)]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };

    // Terms:
    // 0: Type(U16)
    // 1: FixedArray(U16, 3)
    // 2: Const(4)
    // 3: Array(0, 2)  -> [u16; 4]
    // 4: Named(10, []) -> Rec { u8@0, u64@8 } size 16 align 8
    // 5: Const(0xFFFF_FFFF_FFFF_FFFF) -> narrowed to 0xFF for i8 ConstValue
    // 6: Const(1) -> Bool ConstValue
    // 7: Const(0) -> Unit ConstValue
    let mut f = base_fn(
        1,
        "scalars_terms",
        Ty::Int(IntTy::U32),
        vec![
            // ConstValue into i8 (narrowed from 64-bit sign-extension), Bool, Unit, u64
            Statement::Assign(7, Rvalue::ConstValue(5)),
            Statement::Assign(1, Rvalue::ConstValue(6)),
            Statement::Assign(0, Rvalue::ConstValue(7)),
            Statement::Assign(6, Rvalue::ConstValue(2)),
            // Operand::Constant across scalar types + Operand::Copy
            Statement::Assign(2, Rvalue::Operand(Operand::Constant(Ty::Usize, 11))),
            Statement::Assign(
                3,
                Rvalue::Operand(Operand::Constant(Ty::Isize, 0xFFFF_FFFF)),
            ),
            Statement::Assign(4, Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U8), 7))),
            Statement::Assign(
                5,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U16), 0x1234)),
            ),
            Statement::Assign(
                8,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::I16), 0xFFFE)),
            ),
            Statement::Assign(
                9,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::I32), 0xFFFF_FFFC)),
            ),
            Statement::Assign(
                10,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::I64), u64::MAX)),
            ),
            Statement::Assign(11, Rvalue::Operand(Operand::Constant(Ty::RawPointer, 0))),
            Statement::Assign(13, Rvalue::Operand(Operand::Copy(2))),
            // SizeOf and AlignOf on FixedArray, Term::Array, Named Rec, NonNull
            Statement::Assign(13, Rvalue::SizeOf(Ty::Term(1))),
            Statement::Assign(13, Rvalue::AlignOf(Ty::Term(3))),
            Statement::Assign(13, Rvalue::SizeOf(Ty::Term(4))),
            Statement::Assign(13, Rvalue::AlignOf(Ty::NonNull)),
            Statement::Return(Operand::Copy(13)),
        ],
    );
    f.generics.terms = vec![
        Term::Type(Ty::Int(IntTy::U16)),
        Term::FixedArray(Ty::Int(IntTy::U16), 3),
        Term::Const(4),
        Term::Array(0, 2),
        Term::Named(10, Vec::new()),
        Term::Const(u64::MAX),
        Term::Const(1),
        Term::Const(0),
    ];
    // Locals:
    // 0: Unit, 1: Bool, 2: Usize, 3: Isize, 4: U8, 5: Term(0)=U16, 6: U64,
    // 7: I8, 8: I16, 9: I32, 10: I64, 11: RawPointer, 12: NonNull, 13: U32
    f.variables = vec![
        Ty::Unit,
        Ty::Bool,
        Ty::Usize,
        Ty::Isize,
        Ty::Int(IntTy::U8),
        Ty::Term(0),
        Ty::Int(IntTy::U64),
        Ty::Int(IntTy::I8),
        Ty::Int(IntTy::I16),
        Ty::Int(IntTy::I32),
        Ty::Int(IntTy::I64),
        Ty::RawPointer,
        Ty::NonNull,
        Ty::Int(IntTy::U32),
    ];

    // TYPES in first-use order:
    // Signature result: 0 = U32
    // Variables:
    //   1 = Unit
    //   2 = Bool
    //   3 = Usize (distinct Rty::Usize from Rty::Int(32, false), same layout Int(32, false))
    //   4 = Isize
    //   5 = U8
    //   6 = U16
    //   7 = U64
    //   8 = I8
    //   9 = I16
    //   10 = I32
    //   11 = I64
    //   12 = RawPointer (Ref)
    //   13 = NonNull (Ref)
    //   (U32 already at 0)
    // Body SizeOf/AlignOf:
    //   14 = Array(U16=6, 3, stride 2, size 6, align 2)
    //   15 = Array(U16=6, 4, stride 2, size 8, align 2)
    //   16 = Record Rec { (0, U8=5), (8, U64=7) } size 16, align 8
    let mut code = Vec::new();
    ins_push_const(&mut code, 0);
    ins_set_local(&mut code, 7);
    ins_push_const(&mut code, 1);
    ins_set_local(&mut code, 1);
    ins_push_const(&mut code, 2);
    ins_set_local(&mut code, 0);
    ins_push_const(&mut code, 3);
    ins_set_local(&mut code, 6);
    ins_push_const(&mut code, 4);
    ins_set_local(&mut code, 2);
    ins_push_const(&mut code, 5);
    ins_set_local(&mut code, 3);
    ins_push_const(&mut code, 6);
    ins_set_local(&mut code, 4);
    ins_push_const(&mut code, 7);
    ins_set_local(&mut code, 5);
    ins_push_const(&mut code, 8);
    ins_set_local(&mut code, 8);
    ins_push_const(&mut code, 9);
    ins_set_local(&mut code, 9);
    ins_push_const(&mut code, 10);
    ins_set_local(&mut code, 10);
    ins_push_const(&mut code, 11);
    ins_set_local(&mut code, 11);
    ins_get_local(&mut code, 2);
    ins_set_local(&mut code, 13);
    ins_size_of(&mut code, 14);
    ins_set_local(&mut code, 13);
    ins_align_of(&mut code, 15);
    ins_set_local(&mut code, 13);
    ins_size_of(&mut code, 16);
    ins_set_local(&mut code, 13);
    ins_align_of(&mut code, 13);
    ins_set_local(&mut code, 13);
    ins_get_local(&mut code, 13);
    ins_return(&mut code);

    let image = ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 14,
            local_bytes: 14 * 8,
            temp_bytes: 0,
            max_stack: 1,
            max_storage_depth: 0,
            return_ty: 0,
            locals: scalar_locals(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 0]),
        }],
        types: vec![
            TypeLayout::int(32, false),
            TypeLayout::unit(),
            TypeLayout::bool_ty(),
            TypeLayout::int(32, false),
            TypeLayout::int(32, true),
            TypeLayout::int(8, false),
            TypeLayout::int(16, false),
            TypeLayout::int(64, false),
            TypeLayout::int(8, true),
            TypeLayout::int(16, true),
            TypeLayout::int(32, true),
            TypeLayout::int(64, true),
            TypeLayout::ref_ty(),
            TypeLayout::ref_ty(),
            TypeLayout::array(6, 3, 2, 2),
            TypeLayout::array(6, 4, 2, 2),
            TypeLayout {
                kind: TypeKind::Record,
                flags: 0,
                size: 16,
                align: 8,
                detail: TypeDetail::Record(vec![
                    FieldLayout { offset: 0, ty: 5 },
                    FieldLayout { offset: 8, ty: 7 },
                ]),
            },
        ],
        consts: vec![
            ConstEntry { ty: 8, value: 0xFF },
            ConstEntry { ty: 2, value: 1 },
            ConstEntry { ty: 1, value: 0 },
            ConstEntry { ty: 7, value: 4 },
            ConstEntry { ty: 3, value: 11 },
            ConstEntry {
                ty: 4,
                value: 0xFFFF_FFFF,
            },
            ConstEntry { ty: 5, value: 7 },
            ConstEntry {
                ty: 6,
                value: 0x1234,
            },
            ConstEntry {
                ty: 9,
                value: 0xFFFE,
            },
            ConstEntry {
                ty: 10,
                value: 0xFFFF_FFFC,
            },
            ConstEntry {
                ty: 11,
                value: u64::MAX,
            },
            ConstEntry { ty: 12, value: 0 },
        ],
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: single_export(0),
    };
    (single_fn_program(f, vec![rec_decl]), image)
}

// ---------------------------------------------------------------------------
// 3. Aggregate layouts (Record, Enum tags 0/1/2/4/8, Array) + Place/Projections
// ---------------------------------------------------------------------------

fn aggregates_enum_tags_and_places_program() -> (MirProgram, ProgramImage) {
    // Declarations:
    // 100: Record Reordered { f0: u8, f1: u32 } with repr.orders = [[1, 0]], repr.align = 8,
    //      repr.valid = Some((0, 1)), hides_niche = true
    //      -> f1 at offset 0, f0 at offset 4, size = 8, align = 8
    // 101: Enum Never {} (0 variants -> tag_size = 0, size = 0, align = 1)
    // 102: Enum Tag1 { V0(u8), V1 } with discriminants [-1, 2] -> tag_size = 1, disc [0xFF, 2], size = 2, align = 1
    // 103: Enum Tag2 { V0(u16), V1 } with repr.tag = Some(I16), discriminants [-2, 300]
    //      -> tag_size = 2, disc [0xFFFE, 300], size = 4, align = 2
    // 104: Enum Tag4 { V0(u32), V1 } -> room = 4 -> tag_size = 4, disc [0, 1], size = 8, align = 4
    // 105: Enum Tag8 { V0(u64), V1 } with repr.tag = Some(I64), discriminants [0x1_0000_0007, -1]
    //      -> tag_size = 8, disc [0x1_0000_0007, u64::MAX], size = 16, align = 8
    let decls = vec![
        Declaration {
            id: 100,
            name: "Reordered".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U8), Ty::Int(IntTy::U32)]],
                repr: Repr {
                    orders: vec![vec![1, 0]],
                    discriminants: Vec::new(),
                    tag: None,
                    align: 8,
                    valid: Some((0, 1)),
                },
                hides_niche: true,
            }),
        },
        Declaration {
            id: 101,
            name: "Never".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: Vec::new(),
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        Declaration {
            id: 102,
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
            id: 103,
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
            id: 104,
            name: "Tag4".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U32)], Vec::new()],
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        Declaration {
            id: 105,
            name: "Tag8".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U64)], Vec::new()],
                repr: Repr {
                    discriminants: vec![0x1_0000_0007i64, -1],
                    tag: Some(IntTy::I64),
                    ..Repr::default()
                },
                hides_niche: false,
            }),
        },
    ];

    // Terms:
    // 0: Named(100) Reordered
    // 1: Named(101) Never
    // 2: Named(102) Tag1
    // 3: Named(103) Tag2
    // 4: Named(104) Tag4
    // 5: Named(105) Tag8
    // 6: FixedArray(Term(0), 2) -> [Reordered; 2]
    let mut f = base_fn(
        1,
        "agg_places",
        Ty::Int(IntTy::U32),
        vec![
            // Construct Record & Enum (Tag8 updates temp_bytes to 16)
            Statement::Assign(
                0,
                Rvalue::Construct(
                    Ty::Term(0),
                    0,
                    vec![
                        Operand::Constant(Ty::Int(IntTy::U8), 9),
                        Operand::Constant(Ty::Int(IntTy::U32), 77),
                    ],
                ),
            ),
            Statement::Assign(
                1,
                Rvalue::Construct(
                    Ty::Term(5),
                    0,
                    vec![Operand::Constant(
                        Ty::Int(IntTy::U64),
                        0x1122_3344_5566_7788,
                    )],
                ),
            ),
            // Extract from Record and Enum
            Statement::Assign(2, Rvalue::Extract(Operand::Copy(0), 0, 1)),
            Statement::Assign(3, Rvalue::Extract(Operand::Copy(1), 0, 0)),
            // VariantOf on Enum (emits VARIANT_OF) and Record (emits PUSH_CONST u32(0))
            Statement::Assign(2, Rvalue::VariantOf(Operand::Copy(1))),
            Statement::Assign(2, Rvalue::VariantOf(Operand::Copy(0))),
            // SizeOf on Never/Tag1/Tag2/Tag4 to intern all enum tag sizes
            Statement::Assign(2, Rvalue::SizeOf(Ty::Term(1))),
            Statement::Assign(2, Rvalue::SizeOf(Ty::Term(2))),
            Statement::Assign(2, Rvalue::SizeOf(Ty::Term(3))),
            Statement::Assign(2, Rvalue::SizeOf(Ty::Term(4))),
            // WithStorage of [Reordered; 2] -> Store, Load, AddressOf, VariantAt(Record)
            // exercising all 4 Projection kinds: Element, Field, Further, Unaligned
            Statement::WithStorage(
                4,
                Ty::Term(6),
                vec![
                    Statement::Store(
                        Place {
                            pointer: Operand::Copy(4),
                            ty: Ty::Term(6),
                            projections: vec![Projection::Element(Operand::Constant(Ty::Usize, 0))],
                        },
                        Operand::Copy(0),
                    ),
                    Statement::Assign(
                        0,
                        Rvalue::Load(Place {
                            pointer: Operand::Copy(4),
                            ty: Ty::Term(6),
                            projections: vec![Projection::Element(Operand::Constant(Ty::Usize, 0))],
                        }),
                    ),
                    Statement::Assign(
                        5,
                        Rvalue::AddressOf(Place {
                            pointer: Operand::Copy(4),
                            ty: Ty::Term(6),
                            projections: vec![
                                Projection::Element(Operand::Constant(Ty::Usize, 0)),
                                Projection::Field(0, 1),
                                Projection::Further(Operand::Constant(Ty::Usize, 0)),
                                Projection::Unaligned,
                            ],
                        }),
                    ),
                    Statement::Assign(
                        2,
                        Rvalue::Load(Place {
                            pointer: Operand::Copy(5),
                            ty: Ty::Int(IntTy::U32),
                            projections: vec![Projection::Unaligned],
                        }),
                    ),
                    // VariantAt on Record -> ADDRESS_OF; POP; PUSH_CONST u32(0)
                    Statement::Assign(
                        2,
                        Rvalue::VariantAt(Place {
                            pointer: Operand::Copy(4),
                            ty: Ty::Term(6),
                            projections: vec![Projection::Element(Operand::Constant(Ty::Usize, 0))],
                        }),
                    ),
                ],
            ),
            // WithStorage of Tag8 -> Store + VariantAt(Enum) -> VARIANT_AT
            Statement::WithStorage(
                4,
                Ty::Term(5),
                vec![
                    Statement::Store(
                        Place {
                            pointer: Operand::Copy(4),
                            ty: Ty::Term(5),
                            projections: Vec::new(),
                        },
                        Operand::Copy(1),
                    ),
                    Statement::Assign(
                        2,
                        Rvalue::VariantAt(Place {
                            pointer: Operand::Copy(4),
                            ty: Ty::Term(5),
                            projections: Vec::new(),
                        }),
                    ),
                ],
            ),
            Statement::Return(Operand::Copy(2)),
        ],
    );
    f.generics.terms = vec![
        Term::Named(100, Vec::new()),
        Term::Named(101, Vec::new()),
        Term::Named(102, Vec::new()),
        Term::Named(103, Vec::new()),
        Term::Named(104, Vec::new()),
        Term::Named(105, Vec::new()),
        Term::FixedArray(Ty::Term(0), 2),
    ];
    // Locals:
    // 0: Reordered (8B), 1: Tag8 (16B), 2: u32 (8B), 3: u64 (8B), 4: RawPointer (8B), 5: RawPointer (8B)
    f.variables = vec![
        Ty::Term(0),
        Ty::Term(5),
        Ty::Int(IntTy::U32),
        Ty::Int(IntTy::U64),
        Ty::RawPointer,
        Ty::RawPointer,
    ];

    // TYPES in first-use order:
    // Signature result: 0 = U32
    // Variables:
    //   1 = U8 (field of Reordered)
    //   2 = Record Reordered { (4, U8=1), (0, U32=0) } size=8 align=8
    //   3 = U64 (field of Tag8)
    //   4 = Enum Tag8 { tag_offset=0, tag_size=8, [0x1_0000_0007: (8, U64=3), u64::MAX: []] } size=16 align=8
    //   (U32=0, U64=3 already interned)
    //   5 = Ref (RawPointer)
    // Body:
    //   6 = Enum Never { tag_offset=0, tag_size=0, [] } size=0 align=1
    //   7 = Enum Tag1 { tag_offset=0, tag_size=1, [0xFF: (1, U8=1), 2: []] } size=2 align=1
    //   8 = U16 (field of Tag2)
    //   9 = Enum Tag2 { tag_offset=0, tag_size=2, [0xFFFE: (2, U16=8), 300: []] } size=4 align=2
    //   10 = Enum Tag4 { tag_offset=0, tag_size=4, [0: (4, U32=0), 1: []] } size=8 align=4
    //   11 = Array(Reordered=2, count=2, stride=8, size=16, align=8)
    //   12 = Usize (index constant in Element/Further)
    let mut code = Vec::new();
    // Construct Reordered
    ins_push_const(&mut code, 0); // u8(9)
    ins_push_const(&mut code, 1); // u32(77)
    ins_construct(&mut code, 2, 0);
    ins_set_local(&mut code, 0);
    // Construct Tag8
    ins_push_const(&mut code, 2); // u64(0x1122...)
    ins_construct(&mut code, 4, 0);
    ins_set_local(&mut code, 1);
    // Extract
    ins_get_local(&mut code, 0);
    ins_extract(&mut code, 2, 0, 1);
    ins_set_local(&mut code, 2);
    ins_get_local(&mut code, 1);
    ins_extract(&mut code, 4, 0, 0);
    ins_set_local(&mut code, 3);
    // VariantOf Enum & Record
    ins_get_local(&mut code, 1);
    ins_variant_of(&mut code, 4);
    ins_set_local(&mut code, 2);
    ins_push_const(&mut code, 3); // u32(0)
    ins_set_local(&mut code, 2);
    // SizeOf Never/Tag1/Tag2/Tag4
    ins_size_of(&mut code, 6);
    ins_set_local(&mut code, 2);
    ins_size_of(&mut code, 7);
    ins_set_local(&mut code, 2);
    ins_size_of(&mut code, 9);
    ins_set_local(&mut code, 2);
    ins_size_of(&mut code, 10);
    ins_set_local(&mut code, 2);
    // WithStorage [Reordered; 2]
    ins_alloc_storage(&mut code, 11, 4);
    let elem0_place = PlaceEnc {
        ptr: OperandRef::local(4),
        ty: 11,
        projections: vec![PlaceProjection::Element(OperandRef::constant(4))],
    };
    ins_get_local(&mut code, 0);
    ins_store(&mut code, &elem0_place);
    ins_load(&mut code, &elem0_place);
    ins_set_local(&mut code, 0);
    let chained_place = PlaceEnc {
        ptr: OperandRef::local(4),
        ty: 11,
        projections: vec![
            PlaceProjection::Element(OperandRef::constant(4)),
            PlaceProjection::Field {
                variant: 0,
                field: 1,
            },
            PlaceProjection::Further(OperandRef::constant(4)),
            PlaceProjection::Unaligned,
        ],
    };
    ins_address_of(&mut code, &chained_place);
    ins_set_local(&mut code, 5);
    let unaligned_load_place = PlaceEnc {
        ptr: OperandRef::local(5),
        ty: 0,
        projections: vec![PlaceProjection::Unaligned],
    };
    ins_load(&mut code, &unaligned_load_place);
    ins_set_local(&mut code, 2);
    // VariantAt(Record) -> ADDRESS_OF; POP; PUSH_CONST u32(0)
    ins_address_of(&mut code, &elem0_place);
    ins_pop(&mut code);
    ins_push_const(&mut code, 3); // reuses u32(0) const!
    ins_set_local(&mut code, 2);
    ins_free_storage(&mut code);
    // WithStorage Tag8
    ins_alloc_storage(&mut code, 4, 4);
    let tag8_place = PlaceEnc {
        ptr: OperandRef::local(4),
        ty: 4,
        projections: Vec::new(),
    };
    ins_get_local(&mut code, 1);
    ins_store(&mut code, &tag8_place);
    ins_variant_at(&mut code, &tag8_place);
    ins_set_local(&mut code, 2);
    ins_free_storage(&mut code);
    ins_get_local(&mut code, 2);
    ins_return(&mut code);

    let image = ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 6,
            local_bytes: 56,
            temp_bytes: 16,
            max_stack: 2,
            max_storage_depth: 1,
            return_ty: 0,
            locals: vec![
                LocalLayout {
                    offset: 0,
                    size: 8,
                    ty: 2,
                },
                LocalLayout {
                    offset: 8,
                    size: 16,
                    ty: 4,
                },
                LocalLayout {
                    offset: 24,
                    size: 8,
                    ty: 0,
                },
                LocalLayout {
                    offset: 32,
                    size: 8,
                    ty: 3,
                },
                LocalLayout {
                    offset: 40,
                    size: 8,
                    ty: 5,
                },
                LocalLayout {
                    offset: 48,
                    size: 8,
                    ty: 5,
                },
            ],
        }],
        types: vec![
            TypeLayout::int(32, false),
            TypeLayout::int(8, false),
            TypeLayout {
                kind: TypeKind::Record,
                flags: 0,
                size: 8,
                align: 8,
                detail: TypeDetail::Record(vec![
                    FieldLayout { offset: 4, ty: 1 },
                    FieldLayout { offset: 0, ty: 0 },
                ]),
            },
            TypeLayout::int(64, false),
            TypeLayout {
                kind: TypeKind::Enum,
                flags: 0,
                size: 16,
                align: 8,
                detail: TypeDetail::Enum(EnumLayout {
                    tag_offset: 0,
                    tag_size: 8,
                    variants: vec![
                        VariantLayout {
                            discriminant: 0x1_0000_0007,
                            fields: vec![FieldLayout { offset: 8, ty: 3 }],
                        },
                        VariantLayout {
                            discriminant: u64::MAX,
                            fields: Vec::new(),
                        },
                    ],
                }),
            },
            TypeLayout::ref_ty(),
            TypeLayout {
                kind: TypeKind::Enum,
                flags: 0,
                size: 0,
                align: 1,
                detail: TypeDetail::Enum(EnumLayout {
                    tag_offset: 0,
                    tag_size: 0,
                    variants: Vec::new(),
                }),
            },
            TypeLayout {
                kind: TypeKind::Enum,
                flags: 0,
                size: 2,
                align: 1,
                detail: TypeDetail::Enum(EnumLayout {
                    tag_offset: 0,
                    tag_size: 1,
                    variants: vec![
                        VariantLayout {
                            discriminant: 0xFF,
                            fields: vec![FieldLayout { offset: 1, ty: 1 }],
                        },
                        VariantLayout {
                            discriminant: 2,
                            fields: Vec::new(),
                        },
                    ],
                }),
            },
            TypeLayout::int(16, false),
            TypeLayout {
                kind: TypeKind::Enum,
                flags: 0,
                size: 4,
                align: 2,
                detail: TypeDetail::Enum(EnumLayout {
                    tag_offset: 0,
                    tag_size: 2,
                    variants: vec![
                        VariantLayout {
                            discriminant: 0xFFFE,
                            fields: vec![FieldLayout { offset: 2, ty: 8 }],
                        },
                        VariantLayout {
                            discriminant: 300,
                            fields: Vec::new(),
                        },
                    ],
                }),
            },
            TypeLayout {
                kind: TypeKind::Enum,
                flags: 0,
                size: 8,
                align: 4,
                detail: TypeDetail::Enum(EnumLayout {
                    tag_offset: 0,
                    tag_size: 4,
                    variants: vec![
                        VariantLayout {
                            discriminant: 0,
                            fields: vec![FieldLayout { offset: 4, ty: 0 }],
                        },
                        VariantLayout {
                            discriminant: 1,
                            fields: Vec::new(),
                        },
                    ],
                }),
            },
            TypeLayout::array(2, 2, 8, 8),
            TypeLayout::int(32, false),
        ],
        consts: vec![
            ConstEntry { ty: 1, value: 9 },
            ConstEntry { ty: 0, value: 77 },
            ConstEntry {
                ty: 3,
                value: 0x1122_3344_5566_7788,
            },
            ConstEntry { ty: 0, value: 0 },
            ConstEntry { ty: 12, value: 0 },
        ],
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: single_export(0),
    };
    (single_fn_program(f, decls), image)
}

// ---------------------------------------------------------------------------
// 4. All 8 UnaryOps, all 25 BinaryOps (with modes & Bool/Ref), and all 4 Casts
// ---------------------------------------------------------------------------

fn all_operators_and_casts_program() -> (MirProgram, ProgramImage) {
    // Locals:
    // 0: i32, 1: u32, 2: bool, 3: i8, 4: RawPointer, 5: NonNull, 6: u64
    let mut body: Body = Vec::new();
    let mut code: Vec<u8> = Vec::new();

    // --- All 8 kept UnaryOps (with all 3 modes on Abs, unsigned Neg, Bool Not) ---
    let unary_specs: &[(u32, UnaryOp, Ty, u32, Opcode, ArithType, ArithMode)] = &[
        (
            0,
            UnaryOp::Neg,
            Ty::Int(IntTy::I32),
            0,
            Opcode::UnaryNeg,
            ArithType::I32,
            ArithMode::Strict,
        ),
        (
            1,
            UnaryOp::Neg,
            Ty::Int(IntTy::U32),
            1,
            Opcode::UnaryNeg,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            UnaryOp::Not,
            Ty::Int(IntTy::U32),
            1,
            Opcode::UnaryNot,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            UnaryOp::Not,
            Ty::Bool,
            2,
            Opcode::UnaryNot,
            ArithType::Bool,
            ArithMode::Strict,
        ),
        (
            0,
            UnaryOp::Abs(Mode::Strict),
            Ty::Int(IntTy::I32),
            0,
            Opcode::UnaryAbs,
            ArithType::I32,
            ArithMode::Strict,
        ),
        (
            0,
            UnaryOp::Abs(Mode::Wrapping),
            Ty::Int(IntTy::I32),
            0,
            Opcode::UnaryAbs,
            ArithType::I32,
            ArithMode::Wrapping,
        ),
        (
            0,
            UnaryOp::Abs(Mode::Saturating),
            Ty::Int(IntTy::I32),
            0,
            Opcode::UnaryAbs,
            ArithType::I32,
            ArithMode::Saturating,
        ),
        (
            1,
            UnaryOp::LeadingZeros,
            Ty::Int(IntTy::U32),
            1,
            Opcode::UnaryLeadingZeros,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            UnaryOp::TrailingZeros,
            Ty::Int(IntTy::U32),
            1,
            Opcode::UnaryTrailingZeros,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            UnaryOp::CountOnes,
            Ty::Int(IntTy::U32),
            1,
            Opcode::UnaryCountOnes,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            UnaryOp::SwapBytes,
            Ty::Int(IntTy::U32),
            1,
            Opcode::UnarySwapBytes,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            UnaryOp::ReverseBits,
            Ty::Int(IntTy::U32),
            1,
            Opcode::UnaryReverseBits,
            ArithType::U32,
            ArithMode::Strict,
        ),
    ];
    for &(dst, op, ty, src, opcode, aty, amode) in unary_specs {
        body.push(Statement::Assign(
            dst,
            Rvalue::Unary(op, ty, Operand::Copy(src)),
        ));
        ins_get_local(&mut code, src);
        ins_ty_mode(&mut code, opcode, aty, amode);
        ins_set_local(&mut code, dst);
    }

    // --- All 25 kept BinaryOps (all allowed modes + Bool bitwise/Eq/Ne + Ref Eq/Ne) ---
    type BinarySpec = (u32, BinaryOp, Ty, u32, u32, Opcode, ArithType, ArithMode);
    let binary_specs: &[BinarySpec] = &[
        (
            1,
            BinaryOp::Add(Mode::Strict),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryAdd,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::Add(Mode::Wrapping),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryAdd,
            ArithType::U32,
            ArithMode::Wrapping,
        ),
        (
            1,
            BinaryOp::Add(Mode::Saturating),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryAdd,
            ArithType::U32,
            ArithMode::Saturating,
        ),
        (
            1,
            BinaryOp::Sub(Mode::Strict),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinarySub,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::Sub(Mode::Wrapping),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinarySub,
            ArithType::U32,
            ArithMode::Wrapping,
        ),
        (
            1,
            BinaryOp::Sub(Mode::Saturating),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinarySub,
            ArithType::U32,
            ArithMode::Saturating,
        ),
        (
            1,
            BinaryOp::Mul(Mode::Strict),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryMul,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::Mul(Mode::Wrapping),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryMul,
            ArithType::U32,
            ArithMode::Wrapping,
        ),
        (
            1,
            BinaryOp::Mul(Mode::Saturating),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryMul,
            ArithType::U32,
            ArithMode::Saturating,
        ),
        (
            0,
            BinaryOp::Div(Mode::Strict),
            Ty::Int(IntTy::I32),
            0,
            0,
            Opcode::BinaryDiv,
            ArithType::I32,
            ArithMode::Strict,
        ),
        (
            0,
            BinaryOp::Div(Mode::Wrapping),
            Ty::Int(IntTy::I32),
            0,
            0,
            Opcode::BinaryDiv,
            ArithType::I32,
            ArithMode::Wrapping,
        ),
        (
            0,
            BinaryOp::Div(Mode::Saturating),
            Ty::Int(IntTy::I32),
            0,
            0,
            Opcode::BinaryDiv,
            ArithType::I32,
            ArithMode::Saturating,
        ),
        (
            0,
            BinaryOp::Rem(Mode::Strict),
            Ty::Int(IntTy::I32),
            0,
            0,
            Opcode::BinaryRem,
            ArithType::I32,
            ArithMode::Strict,
        ),
        (
            0,
            BinaryOp::Rem(Mode::Wrapping),
            Ty::Int(IntTy::I32),
            0,
            0,
            Opcode::BinaryRem,
            ArithType::I32,
            ArithMode::Wrapping,
        ),
        (
            0,
            BinaryOp::Rem(Mode::Saturating),
            Ty::Int(IntTy::I32),
            0,
            0,
            Opcode::BinaryRem,
            ArithType::I32,
            ArithMode::Saturating,
        ),
        (
            1,
            BinaryOp::Min(Mode::Strict),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryMin,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::Max(Mode::Strict),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryMax,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::BitAnd,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryBitAnd,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::BitAnd,
            Ty::Bool,
            2,
            2,
            Opcode::BinaryBitAnd,
            ArithType::Bool,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::BitOr,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryBitOr,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::BitOr,
            Ty::Bool,
            2,
            2,
            Opcode::BinaryBitOr,
            ArithType::Bool,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::BitXor,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryBitXor,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::BitXor,
            Ty::Bool,
            2,
            2,
            Opcode::BinaryBitXor,
            ArithType::Bool,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::BitNand,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryBitNand,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::BitNand,
            Ty::Bool,
            2,
            2,
            Opcode::BinaryBitNand,
            ArithType::Bool,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::Shl(Mode::Strict),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryShl,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::Shl(Mode::Wrapping),
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryShl,
            ArithType::U32,
            ArithMode::Wrapping,
        ),
        (
            0,
            BinaryOp::Shr(Mode::Strict),
            Ty::Int(IntTy::I32),
            0,
            0,
            Opcode::BinaryShr,
            ArithType::I32,
            ArithMode::Strict,
        ),
        (
            0,
            BinaryOp::Shr(Mode::Wrapping),
            Ty::Int(IntTy::I32),
            0,
            0,
            Opcode::BinaryShr,
            ArithType::I32,
            ArithMode::Wrapping,
        ),
        (
            1,
            BinaryOp::RotateLeft,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryRotateLeft,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::RotateRight,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryRotateRight,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::BitDeposit,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryBitDeposit,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::BitExtract,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryBitExtract,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            1,
            BinaryOp::CarrylessMul,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryCarrylessMul,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::Eq,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryEq,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::Eq,
            Ty::Bool,
            2,
            2,
            Opcode::BinaryEq,
            ArithType::Bool,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::Ne,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryNe,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::Ne,
            Ty::Bool,
            2,
            2,
            Opcode::BinaryNe,
            ArithType::Bool,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::Lt,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryLt,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::Le,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryLe,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::Gt,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryGt,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            2,
            BinaryOp::Ge,
            Ty::Int(IntTy::U32),
            1,
            1,
            Opcode::BinaryGe,
            ArithType::U32,
            ArithMode::Strict,
        ),
        (
            3,
            BinaryOp::ThreeWay,
            Ty::Int(IntTy::I32),
            0,
            0,
            Opcode::BinaryThreeWay,
            ArithType::I32,
            ArithMode::Strict,
        ),
    ];
    for &(dst, op, ty, lhs, rhs, opcode, aty, amode) in binary_specs {
        body.push(Statement::Assign(
            dst,
            Rvalue::Binary(op, ty, Operand::Copy(lhs), Operand::Copy(rhs)),
        ));
        ins_get_local(&mut code, lhs);
        ins_get_local(&mut code, rhs);
        ins_ty_mode(&mut code, opcode, aty, amode);
        ins_set_local(&mut code, dst);
    }

    // Reference Eq/Ne -> PTR_EQ / PTR_NE (2-byte opcodes, no type/mode bytes)
    body.push(Statement::Assign(
        2,
        Rvalue::Binary(
            BinaryOp::Eq,
            Ty::RawPointer,
            Operand::Copy(4),
            Operand::Copy(4),
        ),
    ));
    ins_get_local(&mut code, 4);
    ins_get_local(&mut code, 4);
    ins_op(&mut code, Opcode::PtrEq);
    ins_set_local(&mut code, 2);

    body.push(Statement::Assign(
        2,
        Rvalue::Binary(
            BinaryOp::Ne,
            Ty::NonNull,
            Operand::Copy(5),
            Operand::Copy(5),
        ),
    ));
    ins_get_local(&mut code, 5);
    ins_get_local(&mut code, 5);
    ins_op(&mut code, Opcode::PtrNe);
    ins_set_local(&mut code, 2);

    // --- All 4 kept Cast rvalues (int->int, Bool->int, ref->ref BitCast, same-size int BitCast) ---
    // TYPES indices (signature order: result=U32(0); vars: I32(1), U32(0), Bool(2), I8(3), RawPtr(4), NonNull(5), U64(6)):
    // 1. Cast: Bool(2) -> U32(0)
    body.push(Statement::Assign(
        1,
        Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U32), Operand::Copy(2)),
    ));
    ins_get_local(&mut code, 2);
    ins_op_u32_u32(&mut code, Opcode::Cast, 2, 0);
    ins_set_local(&mut code, 1);

    // 2. Cast: U32(0) -> U64(6)
    body.push(Statement::Assign(
        6,
        Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(1)),
    ));
    ins_get_local(&mut code, 1);
    ins_op_u32_u32(&mut code, Opcode::Cast, 0, 6);
    ins_set_local(&mut code, 6);

    // 3. TruncatingCast: U64(6) -> U32(0)
    body.push(Statement::Assign(
        1,
        Rvalue::TruncatingCast(Ty::Int(IntTy::U64), Ty::Int(IntTy::U32), Operand::Copy(6)),
    ));
    ins_get_local(&mut code, 6);
    ins_op_u32_u32(&mut code, Opcode::TruncatingCast, 6, 0);
    ins_set_local(&mut code, 1);

    // 4. SaturatingCast: I32(1) -> I8(3)
    body.push(Statement::Assign(
        3,
        Rvalue::SaturatingCast(Ty::Int(IntTy::I32), Ty::Int(IntTy::I8), Operand::Copy(0)),
    ));
    ins_get_local(&mut code, 0);
    ins_op_u32_u32(&mut code, Opcode::SaturatingCast, 1, 3);
    ins_set_local(&mut code, 3);

    // 5. BitCast: I32(1) -> U32(0) (same size)
    body.push(Statement::Assign(
        1,
        Rvalue::BitCast(Ty::Int(IntTy::I32), Ty::Int(IntTy::U32), Operand::Copy(0)),
    ));
    ins_get_local(&mut code, 0);
    ins_op_u32_u32(&mut code, Opcode::BitCast, 1, 0);
    ins_set_local(&mut code, 1);

    // 6. Ref-to-Ref Cast / TruncatingCast / SaturatingCast / BitCast all lower to BIT_CAST!
    for rvalue in [
        Rvalue::Cast(Ty::RawPointer, Ty::NonNull, Operand::Copy(4)),
        Rvalue::TruncatingCast(Ty::RawPointer, Ty::NonNull, Operand::Copy(4)),
        Rvalue::SaturatingCast(Ty::RawPointer, Ty::NonNull, Operand::Copy(4)),
        Rvalue::BitCast(Ty::RawPointer, Ty::NonNull, Operand::Copy(4)),
    ] {
        body.push(Statement::Assign(5, rvalue));
        ins_get_local(&mut code, 4);
        ins_op_u32_u32(&mut code, Opcode::BitCast, 4, 5);
        ins_set_local(&mut code, 5);
    }

    body.push(Statement::Return(Operand::Copy(1)));
    ins_get_local(&mut code, 1);
    ins_return(&mut code);

    let mut f = base_fn(1, "ops_and_casts", Ty::Int(IntTy::U32), body);
    f.variables = vec![
        Ty::Int(IntTy::I32),
        Ty::Int(IntTy::U32),
        Ty::Bool,
        Ty::Int(IntTy::I8),
        Ty::RawPointer,
        Ty::NonNull,
        Ty::Int(IntTy::U64),
    ];

    let image = ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 7,
            local_bytes: 56,
            temp_bytes: 0,
            max_stack: 2,
            max_storage_depth: 0,
            return_ty: 0,
            locals: scalar_locals(&[1, 0, 2, 3, 4, 5, 6]),
        }],
        types: vec![
            TypeLayout::int(32, false),
            TypeLayout::int(32, true),
            TypeLayout::bool_ty(),
            TypeLayout::int(8, true),
            TypeLayout::ref_ty(),
            TypeLayout::ref_ty(),
            TypeLayout::int(64, false),
        ],
        consts: Vec::new(),
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: single_export(0),
    };
    (single_fn_program(f, Vec::new()), image)
}

// ---------------------------------------------------------------------------
// 5. All 12 host-ABI SystemCall intrinsics (HOST_SYSCALL_ALLOWLIST)
// ---------------------------------------------------------------------------

fn all_12_host_syscalls_program() -> (MirProgram, ProgramImage) {
    // Locals: 0: u64 (result), 1: RawPointer (buf), 2: Usize (len/flag), 3: u64 (mask)
    let mut f = base_fn(
        1,
        "all_syscalls",
        Ty::Int(IntTy::U64),
        vec![
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"report".to_vec()),
                    vec![Operand::Copy(1), Operand::Copy(2)],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_gas_left".to_vec()),
                    Vec::new(),
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_read_context".to_vec()),
                    vec![Operand::Copy(3), Operand::Copy(1), Operand::Copy(2)],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                    vec![
                        Operand::Copy(1),
                        Operand::Copy(2),
                        Operand::Copy(1),
                        Operand::Copy(2),
                    ],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                    vec![
                        Operand::Copy(1),
                        Operand::Copy(2),
                        Operand::Copy(1),
                        Operand::Copy(2),
                    ],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_scan_range".to_vec()),
                    vec![
                        Operand::Copy(1),
                        Operand::Copy(2),
                        Operand::Copy(1),
                        Operand::Copy(2),
                    ],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_emit_log".to_vec()),
                    vec![
                        Operand::Copy(1),
                        Operand::Copy(2),
                        Operand::Copy(1),
                        Operand::Copy(2),
                    ],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_remove".to_vec()),
                    vec![Operand::Copy(1), Operand::Copy(2)],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_kernel_call".to_vec()),
                    vec![
                        Operand::Copy(1),
                        Operand::Copy(2),
                        Operand::Copy(1),
                        Operand::Copy(2),
                    ],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_keccak256".to_vec()),
                    vec![Operand::Copy(1), Operand::Copy(2), Operand::Copy(1)],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_ecrecover".to_vec()),
                    vec![Operand::Copy(1), Operand::Copy(2), Operand::Copy(1)],
                ),
            ),
            Statement::Assign(
                0,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_muldiv256".to_vec()),
                    vec![
                        Operand::Copy(1),
                        Operand::Copy(2),
                        Operand::Copy(1),
                        Operand::Copy(2),
                    ],
                ),
            ),
            Statement::Return(Operand::Copy(0)),
        ],
    );
    f.variables = vec![
        Ty::Int(IntTy::U64),
        Ty::RawPointer,
        Ty::Usize,
        Ty::Int(IntTy::U64),
    ];

    // TYPES: 0=u64, 1=Ref, 2=Usize, 3=u32 (interned by report's push_u32_zero)
    // CONSTS: 0=(ty=3, val=0)
    let mut code = Vec::new();
    // 1. report -> PUSH_CONST 0, PUSH_CONST 0, local 1, local 2, SYSCALL 6, SET_LOCAL 0
    ins_push_const(&mut code, 0);
    ins_push_const(&mut code, 0);
    ins_get_local(&mut code, 1);
    ins_get_local(&mut code, 2);
    ins_syscall(&mut code, 6);
    ins_set_local(&mut code, 0);
    // 2. rattle_gas_left -> SYSCALL 1, SET_LOCAL 0
    ins_syscall(&mut code, 1);
    ins_set_local(&mut code, 0);
    // 3. rattle_read_context -> local 3, 1, 2, SYSCALL 2, SET_LOCAL 0
    ins_get_local(&mut code, 3);
    ins_get_local(&mut code, 1);
    ins_get_local(&mut code, 2);
    ins_syscall(&mut code, 2);
    ins_set_local(&mut code, 0);
    // 4..=7. storage_read/write/scan_range/emit_log -> 1, 2, 1, 2, SYSCALL 3..=6, SET_LOCAL 0
    for id in [3u16, 4, 5, 6] {
        ins_get_local(&mut code, 1);
        ins_get_local(&mut code, 2);
        ins_get_local(&mut code, 1);
        ins_get_local(&mut code, 2);
        ins_syscall(&mut code, id);
        ins_set_local(&mut code, 0);
    }
    // 8. rattle_storage_remove -> 1, 2, SYSCALL 7, SET_LOCAL 0
    ins_get_local(&mut code, 1);
    ins_get_local(&mut code, 2);
    ins_syscall(&mut code, 7);
    ins_set_local(&mut code, 0);
    // 9. rattle_kernel_call -> 1, 2, 1, 2, SYSCALL 8, SET_LOCAL 0
    for _ in 0..2 {
        ins_get_local(&mut code, 1);
        ins_get_local(&mut code, 2);
    }
    ins_syscall(&mut code, 8);
    ins_set_local(&mut code, 0);
    // 10. rattle_keccak256 -> 1, 2, 1, SYSCALL 9, SET_LOCAL 0 (arity 3)
    ins_get_local(&mut code, 1);
    ins_get_local(&mut code, 2);
    ins_get_local(&mut code, 1);
    ins_syscall(&mut code, 9);
    ins_set_local(&mut code, 0);
    // 11. rattle_ecrecover -> 1, 2, 1, SYSCALL 10, SET_LOCAL 0 (arity 3)
    ins_get_local(&mut code, 1);
    ins_get_local(&mut code, 2);
    ins_get_local(&mut code, 1);
    ins_syscall(&mut code, 10);
    ins_set_local(&mut code, 0);
    // 12. rattle_muldiv256 -> 1, 2, 1, 2, SYSCALL 11, SET_LOCAL 0 (arity 4)
    ins_get_local(&mut code, 1);
    ins_get_local(&mut code, 2);
    ins_get_local(&mut code, 1);
    ins_get_local(&mut code, 2);
    ins_syscall(&mut code, 11);
    ins_set_local(&mut code, 0);
    ins_get_local(&mut code, 0);
    ins_return(&mut code);

    let image = ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 4,
            local_bytes: 32,
            temp_bytes: 0,
            max_stack: 4,
            max_storage_depth: 0,
            return_ty: 0,
            locals: scalar_locals(&[0, 1, 2, 0]),
        }],
        types: vec![
            TypeLayout::int(64, false),
            TypeLayout::ref_ty(),
            TypeLayout::int(32, false),
            TypeLayout::int(32, false),
        ],
        consts: vec![ConstEntry { ty: 3, value: 0 }],
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: single_export(0),
    };
    (single_fn_program(f, Vec::new()), image)
}

// ---------------------------------------------------------------------------
// 6. Statics (all 3 kept Constant forms + canonical ordering/alignment packing)
// ---------------------------------------------------------------------------

fn all_static_constants_and_packing_program() -> (MirProgram, ProgramImage) {
    // Declarations:
    // Type 10: Record Item { a: u8, b: u32 } -> size 8, align 4, offsets [0, 4]
    // Type 11: Enum Choice { A(u16), B } with discriminants [5, 9] -> tag_size 2, size 4, align 2,
    //          variant 0 field offset 2
    // Statics (intentionally unsorted in input, with a same-name tiebreak by id and an unreferenced static):
    //   "A_SCALAR" id=1 -> u8(0x7F)                 align=1 offset=0  size=1  bytes=[0x7F]
    //   "A_SCALAR" id=2 -> RawPointer(0)            align=4 offset=4  size=4  bytes=[0,0,0,0]
    //   "B_ENUM"   id=3 -> Choice::A(0x1234)        align=2 offset=8  size=4  bytes=[5,0,0x34,0x12]
    //   "C_REC"    id=4 -> Item { 0xAA, 0x11223344} align=4 offset=12 size=8  bytes=[0xAA,0,0,0,0x44,0x33,0x22,0x11]
    //   "D_REPEAT" id=5 -> Repeat(u16, 3, 0xBEEF)   align=2 offset=20 size=6  bytes=[0xEF,0xBE,0xEF,0xBE,0xEF,0xBE]
    //   "E_EMPTY"  id=6 -> Repeat(u8, 0, 0)         align=1 offset=26 size=0  bytes=[]
    //   "Z_UNUSED" id=99 -> pruned!
    let decls = vec![
        Declaration {
            id: 10,
            name: "Item".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U8), Ty::Int(IntTy::U32)]],
                repr: Repr::default(),
                hides_niche: false,
            }),
        },
        Declaration {
            id: 11,
            name: "Choice".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: empty_generics(),
                variants: vec![vec![Ty::Int(IntTy::U16)], Vec::new()],
                repr: Repr {
                    discriminants: vec![5, 9],
                    ..Repr::default()
                },
                hides_niche: false,
            }),
        },
        Declaration {
            id: 99,
            name: "Z_UNUSED".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 99,
                name: "Z_UNUSED".to_string(),
                terms: Vec::new(),
                ty: Ty::Int(IntTy::U64),
                initial: Constant::Scalar(Ty::Int(IntTy::U64), 12345),
                writable: false,
            }),
        },
        Declaration {
            id: 5,
            name: "D_REPEAT".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 5,
                name: "D_REPEAT".to_string(),
                terms: vec![Term::FixedArray(Ty::Int(IntTy::U16), 3)],
                ty: Ty::Term(0),
                initial: Constant::Repeat(
                    Ty::Int(IntTy::U16),
                    3,
                    Box::new(Constant::Scalar(Ty::Int(IntTy::U16), 0xBEEF)),
                ),
                writable: false,
            }),
        },
        Declaration {
            id: 4,
            name: "C_REC".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 4,
                name: "C_REC".to_string(),
                terms: vec![Term::Named(10, Vec::new())],
                ty: Ty::Term(0),
                initial: Constant::Aggregate(
                    Ty::Term(0),
                    0,
                    vec![
                        Constant::Scalar(Ty::Int(IntTy::U8), 0xAA),
                        Constant::Scalar(Ty::Int(IntTy::U32), 0x1122_3344),
                    ],
                ),
                writable: false,
            }),
        },
        Declaration {
            id: 3,
            name: "B_ENUM".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 3,
                name: "B_ENUM".to_string(),
                terms: vec![Term::Named(11, Vec::new())],
                ty: Ty::Term(0),
                initial: Constant::Aggregate(
                    Ty::Term(0),
                    0,
                    vec![Constant::Scalar(Ty::Int(IntTy::U16), 0x1234)],
                ),
                writable: false,
            }),
        },
        Declaration {
            id: 2,
            name: "A_SCALAR".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 2,
                name: "A_SCALAR".to_string(),
                terms: Vec::new(),
                ty: Ty::RawPointer,
                initial: Constant::Scalar(Ty::RawPointer, 0),
                writable: false,
            }),
        },
        Declaration {
            id: 1,
            name: "A_SCALAR".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 1,
                name: "A_SCALAR".to_string(),
                terms: Vec::new(),
                ty: Ty::Int(IntTy::U8),
                initial: Constant::Scalar(Ty::Int(IntTy::U8), 0x7F),
                writable: false,
            }),
        },
        Declaration {
            id: 6,
            name: "E_EMPTY".to_string(),
            kind: DeclarationKind::Static(Static {
                id: 6,
                name: "E_EMPTY".to_string(),
                terms: vec![Term::FixedArray(Ty::Int(IntTy::U8), 0)],
                ty: Ty::Term(0),
                initial: Constant::Repeat(
                    Ty::Int(IntTy::U8),
                    0,
                    Box::new(Constant::Scalar(Ty::Int(IntTy::U8), 0)),
                ),
                writable: false,
            }),
        },
    ];

    let mut f = base_fn(
        1,
        "statics_root",
        Ty::Int(IntTy::U32),
        vec![
            Statement::Assign(0, Rvalue::StaticPointer(6)),
            Statement::Assign(0, Rvalue::StaticPointer(5)),
            Statement::Assign(0, Rvalue::StaticPointer(4)),
            Statement::Assign(0, Rvalue::StaticPointer(3)),
            Statement::Assign(0, Rvalue::StaticPointer(2)),
            Statement::Assign(0, Rvalue::StaticPointer(1)),
            Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ],
    );
    f.variables = vec![Ty::RawPointer];

    // Sorted static indices:
    // 0: A_SCALAR(id=1), 1: A_SCALAR(id=2), 2: B_ENUM(id=3), 3: C_REC(id=4), 4: D_REPEAT(id=5), 5: E_EMPTY(id=6)
    let mut code = Vec::new();
    for static_idx in [5u32, 4, 3, 2, 1, 0] {
        ins_push_static(&mut code, static_idx);
        ins_set_local(&mut code, 0);
    }
    ins_push_const(&mut code, 0);
    ins_return(&mut code);

    // TYPES in first-use order:
    // Function signature: 0=u32, 1=Ref
    // Statics in canonical order:
    //   static 0 (A_SCALAR id=1): 2=u8
    //   static 1 (A_SCALAR id=2): Ref (already 1)
    //   static 2 (B_ENUM id=3): 3=u16, 4=Enum Choice
    //   static 3 (C_REC id=4): 5=Record Item (uses u8=2, u32=0)
    //   static 4 (D_REPEAT id=5): 6=Array(u16=3, count=3, stride=2)
    //   static 5 (E_EMPTY id=6): 7=Array(u8=2, count=0, stride=1)
    let image = ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 1,
            local_bytes: 8,
            temp_bytes: 0,
            max_stack: 1,
            max_storage_depth: 0,
            return_ty: 0,
            locals: scalar_locals(&[1]),
        }],
        types: vec![
            TypeLayout::int(32, false),
            TypeLayout::ref_ty(),
            TypeLayout::int(8, false),
            TypeLayout::int(16, false),
            TypeLayout {
                kind: TypeKind::Enum,
                flags: 0,
                size: 4,
                align: 2,
                detail: TypeDetail::Enum(EnumLayout {
                    tag_offset: 0,
                    tag_size: 2,
                    variants: vec![
                        VariantLayout {
                            discriminant: 5,
                            fields: vec![FieldLayout { offset: 2, ty: 3 }],
                        },
                        VariantLayout {
                            discriminant: 9,
                            fields: Vec::new(),
                        },
                    ],
                }),
            },
            TypeLayout {
                kind: TypeKind::Record,
                flags: 0,
                size: 8,
                align: 4,
                detail: TypeDetail::Record(vec![
                    FieldLayout { offset: 0, ty: 2 },
                    FieldLayout { offset: 4, ty: 0 },
                ]),
            },
            TypeLayout::array(3, 3, 2, 2),
            TypeLayout::array(2, 0, 1, 1),
        ],
        consts: vec![ConstEntry { ty: 0, value: 0 }],
        statics: vec![
            StaticEntry {
                align: 1,
                offset: 0,
                size: 1,
                bytes: vec![0x7F],
            },
            StaticEntry {
                align: 4,
                offset: 4,
                size: 4,
                bytes: vec![0, 0, 0, 0],
            },
            StaticEntry {
                align: 2,
                offset: 8,
                size: 4,
                bytes: vec![5, 0, 0x34, 0x12],
            },
            StaticEntry {
                align: 4,
                offset: 12,
                size: 8,
                bytes: vec![0xAA, 0, 0, 0, 0x44, 0x33, 0x22, 0x11],
            },
            StaticEntry {
                align: 2,
                offset: 20,
                size: 6,
                bytes: vec![0xEF, 0xBE, 0xEF, 0xBE, 0xEF, 0xBE],
            },
            StaticEntry {
                align: 1,
                offset: 26,
                size: 0,
                bytes: Vec::new(),
            },
        ],
        code,
        subset: subset_v1(),
        exports: single_export(0),
    };
    (single_fn_program(f, decls), image)
}

// ---------------------------------------------------------------------------
// Exhaustive matrix tests
// ---------------------------------------------------------------------------

#[test]
fn golden_cond_branch_and_divergence_matrix() {
    let (program, image) = cond_variants_program();
    assert_golden_lowering("cond_variants", &program, &image, &[0]);
}

#[test]
fn golden_switch_canonical_keys_dedup_and_signed_narrowing() {
    let (program, image) = switch_canonical_program();
    let lowered = assert_golden_lowering("switch_canonical", &program, &image, &[0]);
    // Pin exact SWITCH wire bytes at code[6..62]: opcode 0x0003, n_entries 4,
    // strictly ascending keys (0, 5, 254, 255) with first-arm-wins targets.
    let sw = &lowered.image.code[6..62];
    assert_eq!(&sw[0..4], &[0x03, 0x00, 0x04, 0x00]);
    assert_eq!(&sw[4..12], &0u64.to_le_bytes());
    assert_eq!(&sw[12..16], &80u32.to_le_bytes());
    assert_eq!(&sw[16..24], &5u64.to_le_bytes());
    assert_eq!(&sw[24..28], &62u32.to_le_bytes());
    assert_eq!(&sw[28..36], &254u64.to_le_bytes());
    assert_eq!(&sw[36..40], &80u32.to_le_bytes());
    assert_eq!(&sw[40..48], &255u64.to_le_bytes());
    assert_eq!(&sw[48..52], &62u32.to_le_bytes());
    assert_eq!(&sw[52..56], &90u32.to_le_bytes());
}

#[test]
fn golden_block_loop_exit_label_and_with_storage_matrix() {
    let (program, image) = block_loop_exit_label_storage_program();
    let lowered =
        assert_golden_lowering("block_loop_exit_label_storage", &program, &image, &[0, 1]);
    // Verify Label(id) never emits 0x0005 LABEL opcode bytes and empty loop is self-JUMP 0.
    assert_eq!(
        &lowered.image.code[70..76],
        &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
    );
}

#[test]
fn golden_all_five_abort_kinds_and_unreachable() {
    let (program, image) = aborts_and_unreachable_program();
    let lowered = assert_golden_lowering("aborts_and_unreachable", &program, &image, &[0]);
    assert_eq!(
        &lowered.image.code[74..91],
        &[
            0x06, 0x00, 0x00, // UserAbort
            0x06, 0x00, 0x01, // StackOverflow
            0x06, 0x00, 0x02, // HeapOverflow
            0x06, 0x00, 0x03, // TypeOverflow
            0x06, 0x00, 0x04, // TableOverflow
            0x07, 0x00, // Unreachable
        ]
    );
}

#[test]
fn golden_calls_generic_known_canonical_order_and_unit_fallthrough() {
    let (program, image) = calls_generics_and_unit_fallthrough_program();
    assert_golden_lowering("calls_and_unit_fallthrough", &program, &image, &[2]);
}

#[test]
fn golden_all_scalars_refs_terms_sizeof_alignof_and_constvalue() {
    let (program, image) = scalars_terms_sizeof_constvalue_program();
    assert_golden_lowering("scalars_terms_constvalue", &program, &image, &[0]);
}

#[test]
fn golden_aggregates_all_enum_tag_widths_and_all_four_projections() {
    let (program, image) = aggregates_enum_tags_and_places_program();
    assert_golden_lowering("aggregates_and_places", &program, &image, &[0]);
}

#[test]
fn golden_all_8_unary_25_binary_ops_modes_and_4_casts() {
    let (program, image) = all_operators_and_casts_program();
    assert_golden_lowering("all_ops_and_casts", &program, &image, &[0]);
}

#[test]
fn golden_all_12_host_abi_syscalls() {
    let (program, image) = all_12_host_syscalls_program();
    assert_golden_lowering("all_host_syscalls", &program, &image, &[0]);
}

#[test]
fn golden_all_3_static_constant_forms_and_canonical_packing() {
    let (program, image) = all_static_constants_and_packing_program();
    assert_golden_lowering("statics_and_packing", &program, &image, &[0]);
}

fn arith_types_nested_extract_and_dynamic_projections_program() -> (MirProgram, ProgramImage) {
    // Covers:
    // - Every ArithType byte 0..=8 (U8, U16, U32, U64, I8, I16, I32, I64, Bool) + Usize->U32(2)
    //   and Isize->I32(6) in emitted 0x04xx instruction bytes
    // - Term::Named with non-empty concrete generic arg list (Term::Named(20, vec![0]))
    // - Nested aggregate Extract updating temp_bytes (Outer { inner: Inner(16B) })
    // - Dynamic Operand::Copy indices in Projection::Element and Projection::Further
    // - Nested Constant::Repeat of a Record static
    let inner_decl = Declaration {
        id: 20,
        name: "Inner".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: empty_generics(),
            variants: vec![vec![Ty::Int(IntTy::U64), Ty::Int(IntTy::U64)]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let outer_decl = Declaration {
        id: 21,
        name: "Outer".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(20, Vec::new())],
            },
            variants: vec![vec![Ty::Int(IntTy::U8), Ty::Term(0)]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let repeat_rec_static = Declaration {
        id: 22,
        name: "INNER_ARR".to_string(),
        kind: DeclarationKind::Static(Static {
            id: 22,
            name: "INNER_ARR".to_string(),
            terms: vec![
                Term::Named(20, Vec::new()),
                Term::FixedArray(Ty::Term(0), 2),
            ],
            ty: Ty::Term(1),
            initial: Constant::Repeat(
                Ty::Term(0),
                2,
                Box::new(Constant::Aggregate(
                    Ty::Term(0),
                    0,
                    vec![
                        Constant::Scalar(Ty::Int(IntTy::U64), 1),
                        Constant::Scalar(Ty::Int(IntTy::U64), 2),
                    ],
                )),
            ),
            writable: false,
        }),
    };

    // Locals:
    // 0: U8, 1: U16, 2: U32, 3: U64, 4: I8, 5: I16, 6: I32, 7: I64, 8: Bool,
    // 9: Usize, 10: Isize, 11: Outer (24B), 12: Inner (16B), 13: RawPointer
    let mut body: Body = Vec::new();
    let mut code: Vec<u8> = Vec::new();

    let add_cases: &[(u32, Ty, ArithType)] = &[
        (0, Ty::Int(IntTy::U8), ArithType::U8),
        (1, Ty::Int(IntTy::U16), ArithType::U16),
        (2, Ty::Int(IntTy::U32), ArithType::U32),
        (3, Ty::Int(IntTy::U64), ArithType::U64),
        (4, Ty::Int(IntTy::I8), ArithType::I8),
        (5, Ty::Int(IntTy::I16), ArithType::I16),
        (6, Ty::Int(IntTy::I32), ArithType::I32),
        (7, Ty::Int(IntTy::I64), ArithType::I64),
        (9, Ty::Usize, ArithType::U32),
        (10, Ty::Isize, ArithType::I32),
    ];
    for &(loc, ty, aty) in add_cases {
        body.push(Statement::Assign(
            loc,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                ty,
                Operand::Copy(loc),
                Operand::Copy(loc),
            ),
        ));
        ins_get_local(&mut code, loc);
        ins_get_local(&mut code, loc);
        ins_ty_mode(&mut code, Opcode::BinaryAdd, aty, ArithMode::Wrapping);
        ins_set_local(&mut code, loc);
    }
    // Bool ArithType(8)
    body.push(Statement::Assign(
        8,
        Rvalue::Unary(UnaryOp::Not, Ty::Bool, Operand::Copy(8)),
    ));
    ins_get_local(&mut code, 8);
    ins_ty_mode(
        &mut code,
        Opcode::UnaryNot,
        ArithType::Bool,
        ArithMode::Strict,
    );
    ins_set_local(&mut code, 8);

    // Extract nested aggregate field (Outer.1 -> Inner, size 16 -> temp_bytes = 16)
    body.push(Statement::Assign(
        12,
        Rvalue::Extract(Operand::Copy(11), 0, 1),
    ));
    ins_get_local(&mut code, 11);
    ins_extract(&mut code, 12, 0, 1);
    ins_set_local(&mut code, 12);

    // Dynamic Copy indices on Element and Further reading from INNER_ARR static
    body.push(Statement::Assign(13, Rvalue::StaticPointer(22)));
    ins_push_static(&mut code, 0);
    ins_set_local(&mut code, 13);

    body.push(Statement::Assign(
        3,
        Rvalue::Load(Place {
            pointer: Operand::Copy(13),
            ty: Ty::Term(3),
            projections: vec![
                Projection::Element(Operand::Copy(9)),
                Projection::Field(0, 1),
                Projection::Further(Operand::Copy(9)),
            ],
        }),
    ));
    let dyn_place = PlaceEnc {
        ptr: OperandRef::local(13),
        ty: 15,
        projections: vec![
            PlaceProjection::Element(OperandRef::local(9)),
            PlaceProjection::Field {
                variant: 0,
                field: 1,
            },
            PlaceProjection::Further(OperandRef::local(9)),
        ],
    };
    ins_load(&mut code, &dyn_place);
    ins_set_local(&mut code, 3);

    // Operand::Constant with Ty::Term(0) (resolves to U32)
    body.push(Statement::Assign(
        2,
        Rvalue::Operand(Operand::Constant(Ty::Term(0), 123)),
    ));
    ins_push_const(&mut code, 0);
    ins_set_local(&mut code, 2);

    body.push(Statement::Return(Operand::Copy(2)));
    ins_get_local(&mut code, 2);
    ins_return(&mut code);

    // Terms:
    // 0: Type(U32)
    // 1: Named(21, [0])  -> Outer with non-empty concrete arg
    // 2: Named(20, [])   -> Inner
    // 3: FixedArray(Term(2), 2) -> [Inner; 2]
    let mut f = base_fn(1, "arith_and_nested", Ty::Int(IntTy::U32), body);
    f.generics.terms = vec![
        Term::Type(Ty::Int(IntTy::U32)),
        Term::Named(21, vec![0]),
        Term::Named(20, Vec::new()),
        Term::FixedArray(Ty::Term(2), 2),
    ];
    f.variables = vec![
        Ty::Int(IntTy::U8),
        Ty::Int(IntTy::U16),
        Ty::Int(IntTy::U32),
        Ty::Int(IntTy::U64),
        Ty::Int(IntTy::I8),
        Ty::Int(IntTy::I16),
        Ty::Int(IntTy::I32),
        Ty::Int(IntTy::I64),
        Ty::Bool,
        Ty::Usize,
        Ty::Isize,
        Ty::Term(1),
        Ty::Term(2),
        Ty::RawPointer,
    ];

    // TYPES in first-use order:
    // Result: 0=U32
    // Vars:
    //   1=U8, 2=U16, (0=U32), 3=U64, 4=I8, 5=I16, 6=I32, 7=I64, 8=Bool, 9=Usize, 10=Isize,
    //   11=Record Inner { (0, 3), (8, 3) } size=16 align=8
    //   12=Record Outer { (0, 1), (8, 11) } size=24 align=8
    //   (11=Inner already interned)
    //   13=Ref (RawPointer)
    // Body:
    //   14=Inner? No, already at 11!
    //   Wait: Term(1) is Named(21, [Type(U32)]), whose inner field is Named(20, []) -> 11.
    //   Then Place ty Term(3) is FixedArray(Named(20, []), 2) -> Array(11, count=2, stride=16) -> 14!
    // Fix dyn_place ty index to 14!
    let mut fixed_code = code.clone();
    // Rebuild dyn_place with ty=14 cleanly by replacing the 4 bytes of ty inside LOAD.
    // Better yet, patch the code directly by rebuilding cleanly:
    fixed_code.clear();
    for &(loc, _, aty) in add_cases {
        ins_get_local(&mut fixed_code, loc);
        ins_get_local(&mut fixed_code, loc);
        ins_ty_mode(&mut fixed_code, Opcode::BinaryAdd, aty, ArithMode::Wrapping);
        ins_set_local(&mut fixed_code, loc);
    }
    ins_get_local(&mut fixed_code, 8);
    ins_ty_mode(
        &mut fixed_code,
        Opcode::UnaryNot,
        ArithType::Bool,
        ArithMode::Strict,
    );
    ins_set_local(&mut fixed_code, 8);
    ins_get_local(&mut fixed_code, 11);
    ins_extract(&mut fixed_code, 12, 0, 1);
    ins_set_local(&mut fixed_code, 12);
    ins_push_static(&mut fixed_code, 0);
    ins_set_local(&mut fixed_code, 13);
    let dyn_place = PlaceEnc {
        ptr: OperandRef::local(13),
        ty: 14,
        projections: vec![
            PlaceProjection::Element(OperandRef::local(9)),
            PlaceProjection::Field {
                variant: 0,
                field: 1,
            },
            PlaceProjection::Further(OperandRef::local(9)),
        ],
    };
    ins_load(&mut fixed_code, &dyn_place);
    ins_set_local(&mut fixed_code, 3);
    ins_push_const(&mut fixed_code, 0);
    ins_set_local(&mut fixed_code, 2);
    ins_get_local(&mut fixed_code, 2);
    ins_return(&mut fixed_code);

    let mut inner_bytes = Vec::new();
    for _ in 0..2 {
        inner_bytes.extend_from_slice(&1u64.to_le_bytes());
        inner_bytes.extend_from_slice(&2u64.to_le_bytes());
    }

    let image = ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: fixed_code.len() as u32,
            param_count: 0,
            local_count: 14,
            local_bytes: 11 * 8 + 24 + 16 + 8,
            temp_bytes: 16,
            max_stack: 2,
            max_storage_depth: 0,
            return_ty: 0,
            locals: vec![
                LocalLayout {
                    offset: 0,
                    size: 8,
                    ty: 1,
                },
                LocalLayout {
                    offset: 8,
                    size: 8,
                    ty: 2,
                },
                LocalLayout {
                    offset: 16,
                    size: 8,
                    ty: 0,
                },
                LocalLayout {
                    offset: 24,
                    size: 8,
                    ty: 3,
                },
                LocalLayout {
                    offset: 32,
                    size: 8,
                    ty: 4,
                },
                LocalLayout {
                    offset: 40,
                    size: 8,
                    ty: 5,
                },
                LocalLayout {
                    offset: 48,
                    size: 8,
                    ty: 6,
                },
                LocalLayout {
                    offset: 56,
                    size: 8,
                    ty: 7,
                },
                LocalLayout {
                    offset: 64,
                    size: 8,
                    ty: 8,
                },
                LocalLayout {
                    offset: 72,
                    size: 8,
                    ty: 9,
                },
                LocalLayout {
                    offset: 80,
                    size: 8,
                    ty: 10,
                },
                LocalLayout {
                    offset: 88,
                    size: 24,
                    ty: 12,
                },
                LocalLayout {
                    offset: 112,
                    size: 16,
                    ty: 11,
                },
                LocalLayout {
                    offset: 128,
                    size: 8,
                    ty: 13,
                },
            ],
        }],
        types: vec![
            TypeLayout::int(32, false),
            TypeLayout::int(8, false),
            TypeLayout::int(16, false),
            TypeLayout::int(64, false),
            TypeLayout::int(8, true),
            TypeLayout::int(16, true),
            TypeLayout::int(32, true),
            TypeLayout::int(64, true),
            TypeLayout::bool_ty(),
            TypeLayout::int(32, false),
            TypeLayout::int(32, true),
            TypeLayout {
                kind: TypeKind::Record,
                flags: 0,
                size: 16,
                align: 8,
                detail: TypeDetail::Record(vec![
                    FieldLayout { offset: 0, ty: 3 },
                    FieldLayout { offset: 8, ty: 3 },
                ]),
            },
            TypeLayout {
                kind: TypeKind::Record,
                flags: 0,
                size: 24,
                align: 8,
                detail: TypeDetail::Record(vec![
                    FieldLayout { offset: 0, ty: 1 },
                    FieldLayout { offset: 8, ty: 11 },
                ]),
            },
            TypeLayout::ref_ty(),
            TypeLayout::array(11, 2, 16, 8),
        ],
        consts: vec![ConstEntry { ty: 0, value: 123 }],
        statics: vec![StaticEntry {
            align: 8,
            offset: 0,
            size: 32,
            bytes: inner_bytes,
        }],
        code: fixed_code,
        subset: subset_v1(),
        exports: single_export(0),
    };
    (
        single_fn_program(f, vec![inner_decl, outer_decl, repeat_rec_static]),
        image,
    )
}

#[test]
fn golden_every_arith_type_byte_nested_extract_and_dynamic_projections() {
    let (program, image) = arith_types_nested_extract_and_dynamic_projections_program();
    let lowered = assert_golden_lowering("arith_and_nested", &program, &image, &[0]);

    // Also verify optional MANIFEST (tag 8) embeds last without changing manifest-less encode().
    let mut manifest = rattle_mir_lower::deploy::build_manifest(
        "163b03906d4975a2dda42ca4547afa9171dc99f6",
        rattle_mir_lower::MIR_ENCODING_V1,
        lowered.entry_points.clone(),
        ProofStatus::Unproven,
        rattle_mir_lower::AxiomProfile::Unspecified,
        [0u8; 32],
        [0u8; 32],
    )
    .expect("build manifest");
    rattle_mir_lower::deploy::set_bytecode_hash(&mut manifest, [0x42; 32]);
    let with_manifest = lowered
        .image
        .encode_with_manifest(&manifest)
        .expect("encode with manifest");
    let (_, entries) = parse_container(&with_manifest).expect("parse 8-section container");
    assert_eq!(entries.len(), 8);
    assert_eq!(entries[7].tag, SectionTag::Manifest);
    assert_eq!(
        lowered.encode(),
        image.encode(),
        "manifest-less encode() unaffected"
    );
}

// ---------------------------------------------------------------------------
// Programmatic exhaustiveness guard over SUBSET_V1 + HOST_SYSCALL_ALLOWLIST
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Coverage {
    statements: BTreeSet<String>,
    rvalues: BTreeSet<String>,
    unary_ops: BTreeSet<String>,
    binary_ops: BTreeSet<String>,
    modes: BTreeSet<String>,
    intrinsics: BTreeSet<String>,
    syscall_names: BTreeSet<String>,
    abort_kinds: BTreeSet<String>,
    ty_kinds: BTreeSet<String>,
    int_ty_kinds: BTreeSet<String>,
    term_kinds: BTreeSet<String>,
    operand_kinds: BTreeSet<String>,
    projection_kinds: BTreeSet<String>,
    function_ref_kinds: BTreeSet<String>,
    generic_arg_kinds: BTreeSet<String>,
    constant_kinds: BTreeSet<String>,
    declaration_kinds: BTreeSet<String>,
    entry_start_seen: bool,
    emitted_type_kinds: BTreeSet<u8>,
    emitted_enum_tag_sizes: BTreeSet<u8>,
}

impl Coverage {
    fn record_ty(&mut self, ty: &Ty) {
        self.ty_kinds.insert(format!("{:?}", ty.kind()));
        if let Ty::Int(int_ty) = ty {
            self.int_ty_kinds.insert(format!("{:?}", int_ty.kind()));
        }
    }

    fn record_term(&mut self, term: &Term) {
        self.term_kinds.insert(format!("{:?}", term.kind()));
        match term {
            Term::Type(ty)
            | Term::FixedArray(ty, _)
            | Term::FixedSimd(ty, _)
            | Term::MaybeUninit(ty) => {
                self.record_ty(ty);
            }
            _ => {}
        }
    }

    fn record_operand(&mut self, operand: &Operand) {
        self.operand_kinds.insert(format!("{:?}", operand.kind()));
        if let Operand::Constant(ty, _) | Operand::WideConstant(ty, _) = operand {
            self.record_ty(ty);
        }
    }

    fn record_place(&mut self, place: &Place) {
        self.record_operand(&place.pointer);
        self.record_ty(&place.ty);
        for projection in &place.projections {
            self.projection_kinds
                .insert(format!("{:?}", projection.kind()));
            if let Projection::Element(op) | Projection::Further(op) = projection {
                self.record_operand(op);
            }
        }
    }

    fn record_rvalue(&mut self, rvalue: &Rvalue) {
        self.rvalues.insert(format!("{:?}", rvalue.kind()));
        match rvalue {
            Rvalue::Operand(op) => self.record_operand(op),
            Rvalue::Unary(op, ty, arg) => {
                self.unary_ops.insert(format!("{:?}", op.kind()));
                if let Some(mode) = op.mode() {
                    self.modes.insert(format!("{:?}", mode.kind()));
                }
                self.record_ty(ty);
                self.record_operand(arg);
            }
            Rvalue::Binary(op, ty, lhs, rhs) => {
                self.binary_ops.insert(format!("{:?}", op.kind()));
                self.modes.insert(format!("{:?}", op.mode().kind()));
                self.record_ty(ty);
                self.record_operand(lhs);
                self.record_operand(rhs);
            }
            Rvalue::Cast(from, to, op)
            | Rvalue::TruncatingCast(from, to, op)
            | Rvalue::SaturatingCast(from, to, op)
            | Rvalue::BitCast(from, to, op) => {
                self.record_ty(from);
                self.record_ty(to);
                self.record_operand(op);
            }
            Rvalue::Construct(ty, _, fields) => {
                self.record_ty(ty);
                for field in fields {
                    self.record_operand(field);
                }
            }
            Rvalue::Extract(op, _, _) | Rvalue::VariantOf(op) => self.record_operand(op),
            Rvalue::Load(place) | Rvalue::AddressOf(place) | Rvalue::VariantAt(place) => {
                self.record_place(place);
            }
            Rvalue::SizeOf(ty) | Rvalue::AlignOf(ty) => self.record_ty(ty),
            Rvalue::Intrinsic(intrinsic, operands) => {
                self.intrinsics.insert(format!("{:?}", intrinsic.kind()));
                if let Some(name) = intrinsic.system_call_name() {
                    self.syscall_names
                        .insert(String::from_utf8_lossy(name).into_owned());
                }
                for op in operands {
                    self.record_operand(op);
                }
            }
            _ => {}
        }
    }

    fn record_body(&mut self, body: &Body) {
        for stmt in body {
            self.statements.insert(format!("{:?}", stmt.kind()));
            match stmt {
                Statement::Assign(_, rv) => self.record_rvalue(rv),
                Statement::Store(place, op) => {
                    self.record_place(place);
                    self.record_operand(op);
                }
                Statement::Call(_, fref, args) => {
                    self.function_ref_kinds.insert(format!("{:?}", fref.kind()));
                    if let FunctionRef::Function(_, gargs) = fref {
                        for garg in gargs {
                            self.generic_arg_kinds.insert(format!("{:?}", garg.kind()));
                        }
                    }
                    for arg in args {
                        self.record_operand(arg);
                    }
                }
                Statement::WithStorage(_, ty, inner) => {
                    self.record_ty(ty);
                    self.record_body(inner);
                }
                Statement::Cond(test, then_body, else_body) => {
                    self.record_operand(test);
                    self.record_body(then_body);
                    self.record_body(else_body);
                }
                Statement::Switch(test, arms, otherwise) => {
                    self.record_operand(test);
                    for arm in arms {
                        self.record_body(&arm.body);
                    }
                    self.record_body(otherwise);
                }
                Statement::Block(inner) | Statement::Loop(inner) => self.record_body(inner),
                Statement::Return(op) => self.record_operand(op),
                Statement::Abort(kind) => {
                    self.abort_kinds.insert(format!("{:?}", kind.kind()));
                }
                Statement::Exit(_) | Statement::Label(_) | Statement::Unreachable => {}
                _ => {}
            }
        }
    }

    fn record_constant(&mut self, constant: &Constant) {
        self.constant_kinds.insert(constant.kind().to_string());
        match constant {
            Constant::Scalar(ty, _) => self.record_ty(ty),
            Constant::Aggregate(ty, _, fields) => {
                self.record_ty(ty);
                for field in fields {
                    self.record_constant(field);
                }
            }
            Constant::Repeat(ty, _, elem) => {
                self.record_ty(ty);
                self.record_constant(elem);
            }
            _ => {}
        }
    }

    fn record_program(&mut self, program: &MirProgram, lowered: &LoweredProgram) {
        for decl in &program.declarations {
            match &decl.kind {
                DeclarationKind::Type(def) => {
                    self.declaration_kinds.insert("Type".to_string());
                    for term in &def.generics.terms {
                        self.record_term(term);
                    }
                    for variant in &def.variants {
                        for ty in variant {
                            self.record_ty(ty);
                        }
                    }
                }
                DeclarationKind::Impl => {
                    self.declaration_kinds.insert("Impl".to_string());
                }
                DeclarationKind::Static(st) => {
                    self.declaration_kinds.insert("Static".to_string());
                    for term in &st.terms {
                        self.record_term(term);
                    }
                    self.record_ty(&st.ty);
                    self.record_constant(&st.initial);
                }
                DeclarationKind::ThreadLocal => {
                    self.declaration_kinds.insert("ThreadLocal".to_string());
                }
            }
        }
        for function in &program.functions {
            if function.entry == Entry::Start {
                self.entry_start_seen = true;
            }
            for term in &function.generics.terms {
                self.record_term(term);
            }
            for ty in &function.parameters {
                self.record_ty(ty);
            }
            self.record_ty(&function.result);
            for ty in &function.variables {
                self.record_ty(ty);
            }
            self.record_body(&function.body);
        }
        for ty in &lowered.image.types {
            self.emitted_type_kinds.insert(ty.kind.as_u8());
            if let TypeDetail::Enum(e) = &ty.detail {
                self.emitted_enum_tag_sizes.insert(e.tag_size);
            }
        }
    }
}

fn names_of<T: core::fmt::Debug>(slice: &[T]) -> BTreeSet<String> {
    slice.iter().map(|v| format!("{v:?}")).collect()
}

#[test]
fn golden_matrix_exhaustively_covers_every_kept_subset_v1_construct() {
    let cases = [
        (
            "add",
            rattle_mir_lower::example::add_program(),
            rattle_mir_lower::example::add_image(),
            vec![0u32],
        ),
        {
            let (p, i) = cond_variants_program();
            ("cond_variants", p, i, vec![0])
        },
        {
            let (p, i) = switch_canonical_program();
            ("switch_canonical", p, i, vec![0])
        },
        {
            let (p, i) = block_loop_exit_label_storage_program();
            ("block_loop_exit_label_storage", p, i, vec![0, 1])
        },
        {
            let (p, i) = aborts_and_unreachable_program();
            ("aborts_and_unreachable", p, i, vec![0])
        },
        {
            let (p, i) = calls_generics_and_unit_fallthrough_program();
            ("calls_generics_and_unit_fallthrough", p, i, vec![2])
        },
        {
            let (p, i) = scalars_terms_sizeof_constvalue_program();
            ("scalars_terms_constvalue", p, i, vec![0])
        },
        {
            let (p, i) = aggregates_enum_tags_and_places_program();
            ("aggregates_and_places", p, i, vec![0])
        },
        {
            let (p, i) = all_operators_and_casts_program();
            ("all_ops_and_casts", p, i, vec![0])
        },
        {
            let (p, i) = all_12_host_syscalls_program();
            ("all_host_syscalls", p, i, vec![0])
        },
        {
            let (p, i) = all_static_constants_and_packing_program();
            ("statics_and_packing", p, i, vec![0])
        },
        {
            let (p, i) = arith_types_nested_extract_and_dynamic_projections_program();
            ("arith_and_nested", p, i, vec![0])
        },
    ];

    let mut cov = Coverage::default();
    for (label, program, image, entries) in &cases {
        let lowered = assert_golden_lowering(label, program, image, entries);
        cov.record_program(program, &lowered);
    }

    // Statements: 13/13 kept
    assert_eq!(
        cov.statements,
        names_of::<StatementKind>(SUBSET_V1.statements)
    );
    // Rvalues: 18/18 kept
    assert_eq!(cov.rvalues, names_of::<RvalueKind>(SUBSET_V1.rvalues));
    // UnaryOps: 8/8 kept
    assert_eq!(cov.unary_ops, names_of::<UnaryOpKind>(SUBSET_V1.unary_ops));
    // BinaryOps: 25/25 kept
    assert_eq!(
        cov.binary_ops,
        names_of::<BinaryOpKind>(SUBSET_V1.binary_ops)
    );
    // Modes: 3/3 kept
    assert_eq!(cov.modes, names_of::<ModeKind>(SUBSET_V1.modes));
    // Intrinsics: 1/1 kept form + 12/12 allowlisted host-ABI syscall names
    assert_eq!(
        cov.intrinsics,
        names_of::<IntrinsicKind>(SUBSET_V1.intrinsics)
    );
    let expected_syscalls: BTreeSet<String> = HOST_SYSCALL_ALLOWLIST
        .iter()
        .map(|b| b.name.to_string())
        .collect();
    assert_eq!(expected_syscalls.len(), 12);
    assert!(expected_syscalls.contains("rattle_keccak256"));
    assert!(expected_syscalls.contains("rattle_ecrecover"));
    assert!(expected_syscalls.contains("rattle_muldiv256"));
    assert_eq!(cov.syscall_names, expected_syscalls);
    // AbortKinds: 5/5 kept
    assert_eq!(
        cov.abort_kinds,
        names_of::<AbortKindTag>(SUBSET_V1.abort_kinds)
    );
    // TyKinds: all 7 kept scalars/refs + contextually resolved Ty::Term
    let mut expected_tys = names_of::<TyKind>(SUBSET_V1.ty_kinds);
    expected_tys.insert("Term".to_string());
    assert_eq!(cov.ty_kinds, expected_tys);
    // IntTyKinds: 8/8 kept
    assert_eq!(
        cov.int_ty_kinds,
        names_of::<IntTyKind>(SUBSET_V1.int_ty_kinds)
    );
    // TermKinds: 5/5 kept
    assert_eq!(cov.term_kinds, names_of::<TermKind>(SUBSET_V1.term_kinds));
    // OperandKinds: 2/2 kept
    assert_eq!(
        cov.operand_kinds,
        names_of::<OperandKind>(SUBSET_V1.operand_kinds)
    );
    // ProjectionKinds: 4/4 kept
    assert_eq!(
        cov.projection_kinds,
        names_of::<ProjectionKind>(SUBSET_V1.projection_kinds)
    );
    // FunctionRefKinds: 1/1 kept
    assert_eq!(
        cov.function_ref_kinds,
        names_of::<FunctionRefKind>(SUBSET_V1.function_ref_kinds)
    );
    // GenericArgKinds: 1/1 kept
    assert_eq!(
        cov.generic_arg_kinds,
        names_of::<GenericArgKind>(SUBSET_V1.generic_arg_kinds)
    );
    // Kept Constant kinds: Scalar, Aggregate, Repeat
    let expected_constants: BTreeSet<String> = ["Scalar", "Aggregate", "Repeat"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(cov.constant_kinds, expected_constants);
    // Kept + ignored Declaration kinds: Type, Impl, Static
    let expected_decls: BTreeSet<String> = ["Type", "Impl", "Static"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(cov.declaration_kinds, expected_decls);
    assert!(cov.entry_start_seen);
    // All 7 TypeKinds emitted into TYPES (0..=6) and all 5 Enum tag_size values (0, 1, 2, 4, 8)
    let expected_type_kinds: BTreeSet<u8> = (0u8..=6u8).collect();
    assert_eq!(cov.emitted_type_kinds, expected_type_kinds);
    let expected_tag_sizes: BTreeSet<u8> = [0u8, 1, 2, 4, 8].into_iter().collect();
    assert_eq!(cov.emitted_enum_tag_sizes, expected_tag_sizes);
}
