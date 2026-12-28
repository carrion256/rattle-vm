//! Deterministically generate Rattle-free prebuilt-lowering `.rvm` + `.manifest`
//! fixtures under `crates/rattle-near/tests/fixtures/` for real `wasm32` cdylib
//! replay (`scripts/wasm_near_replay.cjs`).
//!
//! Run with:
//!   cargo run -p rattle-near --example build_lifecycle_fixtures
//! Append `-- --recovery OUTPUT_DIR` for the local sandbox install/call pair
//! (docs/design/syscalls-v1.md, ECRECOVER). No source attestation.

use std::fs;
use std::path::PathBuf;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, Arm, BinaryOp, Declaration, DeclarationKind, Entry, Function, FunctionRef, Generics,
    IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue, Statement,
    TargetProfile, Term, Ty, TypeDefinition,
};
use rattle_near::abi_wire::canonical_bytecode_hash;
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_ALLOW_DEPOSIT_V1, EXPORT_FLAG_VIEW_V1};
use vm_spec::limits::{MAX_STORAGE_KEY_BYTES_V1, MAX_STORAGE_VALUE_BYTES_V1};
use vm_spec::manifest::ContractDeployManifestV1;
use vm_types::{
    READ_CONTEXT_FIELD_ATTACHED_DEPOSIT, READ_CONTEXT_FIELD_BLOCK_HEIGHT,
    READ_CONTEXT_FIELD_CURRENT_ACCOUNT, READ_CONTEXT_FIELD_PREDECESSOR, READ_CONTEXT_FIELD_SIGNER,
};

const TEST_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

const CALL_CTX_MASK: u64 = READ_CONTEXT_FIELD_PREDECESSOR
    | READ_CONTEXT_FIELD_BLOCK_HEIGHT
    | READ_CONTEXT_FIELD_ATTACHED_DEPOSIT;
const VIEW_CTX_MASK: u64 = READ_CONTEXT_FIELD_BLOCK_HEIGHT | READ_CONTEXT_FIELD_CURRENT_ACCOUNT;

fn raw_fn(id: u64, name: &str, vars: Vec<Ty>, body: Vec<Statement>) -> Function {
    Function {
        id,
        name: name.to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vars,
        entry: Entry::Start,
        body,
    }
}

fn pack_desc(ptr: u32, len_u64: u32, t1: u32, t2: u32, t3: u32) -> Vec<Statement> {
    vec![
        Statement::Assign(
            t1,
            Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(ptr)),
        ),
        Statement::Assign(
            t2,
            Rvalue::Binary(
                BinaryOp::Shl(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(len_u64),
                Operand::Constant(Ty::Int(IntTy::U64), 32),
            ),
        ),
        Statement::Assign(
            t3,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(t1),
                Operand::Copy(t2),
            ),
        ),
        Statement::Return(Operand::Copy(t3)),
    ]
}

fn build_lifecycle_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let pair_decl = Declaration {
        id: 99,
        name: "GasPair".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U64), Ty::Int(IntTy::U64)]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };

    // fn 0 (0x11223344): raw echo + report log + internal helper call
    let mut echo_body = vec![
        Statement::Call(
            7,
            FunctionRef::Function(10, Vec::new()),
            vec![Operand::Copy(0), Operand::Copy(1)],
        ),
        Statement::Assign(
            2,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"report".to_vec()),
                vec![Operand::Copy(0), Operand::Copy(1)],
            ),
        ),
        Statement::Assign(
            3,
            Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(1)),
        ),
    ];
    echo_body.extend(pack_desc(0, 3, 4, 5, 6));
    let fn_echo = raw_fn(1, "a_echo_log", vec![Ty::Int(IntTy::U64); 6], echo_body);

    // fn 1 (0x22334455): GAS_LEFT + non-zero Heap.base input_ptr logged via WithStorage pair
    let mut gas_body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U32),
                Operand::Copy(0),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(2),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        Statement::Assign(
            3,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_gas_left".to_vec()),
                Vec::new(),
            ),
        ),
        Statement::Assign(
            4,
            Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(0)),
        ),
        Statement::WithStorage(
            5,
            Ty::Term(0),
            vec![
                Statement::Store(
                    Place {
                        pointer: Operand::Copy(5),
                        ty: Ty::Term(0),
                        projections: vec![Projection::Field(0, 0)],
                    },
                    Operand::Copy(3),
                ),
                Statement::Store(
                    Place {
                        pointer: Operand::Copy(5),
                        ty: Ty::Term(0),
                        projections: vec![Projection::Field(0, 1)],
                    },
                    Operand::Copy(4),
                ),
                Statement::Assign(
                    6,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"report".to_vec()),
                        vec![Operand::Copy(5), Operand::Constant(Ty::Int(IntTy::U32), 16)],
                    ),
                ),
            ],
        ),
        Statement::Assign(
            7,
            Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(1)),
        ),
    ];
    gas_body.extend(pack_desc(0, 7, 8, 9, 10));
    let mut fn_gas = raw_fn(
        2,
        "b_gas_ptr",
        vec![
            Ty::Bool,
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
        ],
        gas_body,
    );
    fn_gas.generics.terms = vec![Term::Named(99, Vec::new())];

    // fn 2 (0x33445566): call READ_CONTEXT
    let mut call_ctx_body = vec![Statement::Assign(
        2,
        Rvalue::Intrinsic(
            Intrinsic::SystemCall(b"rattle_read_context".to_vec()),
            vec![
                Operand::Constant(Ty::Int(IntTy::U64), CALL_CTX_MASK),
                Operand::Copy(0),
                Operand::Copy(1),
            ],
        ),
    )];
    call_ctx_body.extend(pack_desc(0, 2, 3, 4, 5));
    let fn_call_ctx = raw_fn(3, "c_call_ctx", vec![Ty::Int(IntTy::U64); 4], call_ctx_body);

    // fn 3 (0x44556677, VIEW): view READ_CONTEXT (len 128=view-ok, 129=+pred, 130=+signer, 131=+deposit)
    let mut view_ctx_body = vec![
        Statement::Switch(
            Operand::Copy(1),
            vec![
                Arm {
                    keys: vec![129],
                    body: vec![Statement::Assign(
                        2,
                        Rvalue::Operand(Operand::Constant(
                            Ty::Int(IntTy::U64),
                            VIEW_CTX_MASK | READ_CONTEXT_FIELD_PREDECESSOR,
                        )),
                    )],
                },
                Arm {
                    keys: vec![130],
                    body: vec![Statement::Assign(
                        2,
                        Rvalue::Operand(Operand::Constant(
                            Ty::Int(IntTy::U64),
                            VIEW_CTX_MASK | READ_CONTEXT_FIELD_SIGNER,
                        )),
                    )],
                },
                Arm {
                    keys: vec![131],
                    body: vec![Statement::Assign(
                        2,
                        Rvalue::Operand(Operand::Constant(
                            Ty::Int(IntTy::U64),
                            VIEW_CTX_MASK | READ_CONTEXT_FIELD_ATTACHED_DEPOSIT,
                        )),
                    )],
                },
            ],
            vec![Statement::Assign(
                2,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U64), VIEW_CTX_MASK)),
            )],
        ),
        Statement::Assign(
            3,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_read_context".to_vec()),
                vec![Operand::Copy(2), Operand::Copy(0), Operand::Copy(1)],
            ),
        ),
    ];
    view_ctx_body.extend(pack_desc(0, 3, 4, 5, 6));
    let fn_view_ctx = raw_fn(4, "d_view_ctx", vec![Ty::Int(IntTy::U64); 5], view_ctx_body);

    // fn 4 (0x55667788, VIEW): report + STORAGE_WRITE (must trap 503, 0 logs)
    let fn_view_write = raw_fn(
        5,
        "e_view_write",
        vec![Ty::Int(IntTy::U64); 2],
        vec![
            Statement::Assign(
                2,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"report".to_vec()),
                    vec![Operand::Copy(0), Operand::Copy(1)],
                ),
            ),
            Statement::Assign(
                3,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                    vec![
                        Operand::Copy(0),
                        Operand::Copy(1),
                        Operand::Copy(0),
                        Operand::Copy(1),
                    ],
                ),
            ),
            Statement::Return(Operand::Copy(3)),
        ],
    );

    // fn 5 (0x66778899): STORAGE_WRITE (key=args[0..4], val=args[4..len])
    let fn_store_write = raw_fn(
        6,
        "f_store_write",
        vec![
            Ty::Int(IntTy::U32),
            Ty::Int(IntTy::U32),
            Ty::Int(IntTy::U64),
        ],
        vec![
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(0),
                    Operand::Constant(Ty::Int(IntTy::U32), 4),
                ),
            ),
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Sub(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(1),
                    Operand::Constant(Ty::Int(IntTy::U32), 4),
                ),
            ),
            Statement::Assign(
                4,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                    vec![
                        Operand::Copy(0),
                        Operand::Constant(Ty::Int(IntTy::U32), 4),
                        Operand::Copy(2),
                        Operand::Copy(3),
                    ],
                ),
            ),
            Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ],
    );

    // fn 6 (0x778899AA): STORAGE_REMOVE (key=args[0..len])
    let fn_store_remove = raw_fn(
        7,
        "g_store_remove",
        vec![Ty::Int(IntTy::U64)],
        vec![
            Statement::Assign(
                2,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_remove".to_vec()),
                    vec![Operand::Copy(0), Operand::Copy(1)],
                ),
            ),
            Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ],
    );

    // fn 7 (0x8899AABB): STORAGE_READ loop (`len` reads to test 2 MiB per-call cap)
    let fn_read_loop = raw_fn(
        8,
        "h_read_loop",
        vec![Ty::Int(IntTy::U32), Ty::Bool, Ty::Int(IntTy::U64)],
        vec![
            Statement::Assign(2, Rvalue::Operand(Operand::Copy(1))),
            Statement::Block(vec![Statement::Loop(vec![
                Statement::Assign(
                    3,
                    Rvalue::Binary(
                        BinaryOp::Eq,
                        Ty::Int(IntTy::U32),
                        Operand::Copy(2),
                        Operand::Constant(Ty::Int(IntTy::U32), 0),
                    ),
                ),
                Statement::Cond(Operand::Copy(3), vec![Statement::Exit(1)], Vec::new()),
                Statement::Assign(
                    4,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Constant(Ty::Int(IntTy::U32), 4),
                            Operand::Copy(0),
                            Operand::Constant(Ty::Int(IntTy::U32), 0),
                        ],
                    ),
                ),
                Statement::Assign(
                    2,
                    Rvalue::Binary(
                        BinaryOp::Sub(Mode::Strict),
                        Ty::Int(IntTy::U32),
                        Operand::Copy(2),
                        Operand::Constant(Ty::Int(IntTy::U32), 1),
                    ),
                ),
            ])]),
            Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ],
    );

    // fn 8 (0x99AABBCC, ALLOW_DEPOSIT): payable no-op + oversized key/value probe when len == 1 or 2
    let fn_payable_and_caps = raw_fn(
        9,
        "i_payable_caps",
        vec![Ty::Int(IntTy::U64)],
        vec![
            Statement::Switch(
                Operand::Copy(1),
                vec![
                    Arm {
                        keys: vec![1],
                        body: vec![Statement::Assign(
                            2,
                            Rvalue::Intrinsic(
                                Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                                vec![
                                    Operand::Copy(0),
                                    Operand::Constant(
                                        Ty::Int(IntTy::U32),
                                        MAX_STORAGE_KEY_BYTES_V1 + 1,
                                    ),
                                    Operand::Copy(0),
                                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                                ],
                            ),
                        )],
                    },
                    Arm {
                        keys: vec![2],
                        body: vec![Statement::Assign(
                            2,
                            Rvalue::Intrinsic(
                                Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                                vec![
                                    Operand::Copy(0),
                                    Operand::Constant(Ty::Int(IntTy::U32), 4),
                                    Operand::Copy(0),
                                    Operand::Constant(
                                        Ty::Int(IntTy::U32),
                                        MAX_STORAGE_VALUE_BYTES_V1 + 1,
                                    ),
                                ],
                            ),
                        )],
                    },
                ],
                Vec::new(),
            ),
            Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ],
    );

    // fn 9 (id 10): unexported internal helper
    let fn_internal = raw_fn(
        10,
        "j_internal",
        Vec::new(),
        vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0))],
    );

    let program = MirProgram {
        functions: vec![
            fn_echo,
            fn_gas,
            fn_call_ctx,
            fn_view_ctx,
            fn_view_write,
            fn_store_write,
            fn_store_remove,
            fn_read_loop,
            fn_payable_and_caps,
            fn_internal,
        ],
        declarations: vec![pair_decl],
        roots: vec![1, 2, 3, 4, 5, 6, 7, 8, 9],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("lowers");
    lowered.image.exports = vec![
        ExportEntry {
            selector_id: 0x1122_3344,
            func_idx: 0,
            flags: 0,
        },
        ExportEntry {
            selector_id: 0x2233_4455,
            func_idx: 1,
            flags: 0,
        },
        ExportEntry {
            selector_id: 0x3344_5566,
            func_idx: 2,
            flags: 0,
        },
        ExportEntry {
            selector_id: 0x4455_6677,
            func_idx: 3,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: 0x5566_7788,
            func_idx: 4,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: 0x6677_8899,
            func_idx: 5,
            flags: 0,
        },
        ExportEntry {
            selector_id: 0x7788_99AA,
            func_idx: 6,
            flags: 0,
        },
        ExportEntry {
            selector_id: 0x8899_AABB,
            func_idx: 7,
            flags: 0,
        },
        ExportEntry {
            selector_id: 0x99AA_BBCC,
            func_idx: 8,
            flags: EXPORT_FLAG_ALLOW_DEPOSIT_V1,
        },
    ];
    let bytecode = lowered.encode();
    vm_interp::validate_bytecode_manifest_free(&bytecode).expect("validates");
    let digest = canonical_bytecode_hash(&bytecode).expect("digest");
    let manifest = ContractDeployManifestV1 {
        rattle_commit: TEST_COMMIT.to_string(),
        mir_encoding: 1,
        bytecode_hash: digest,
        entry_points: lowered.image.exports.iter().map(|e| e.func_idx).collect(),
        ..ContractDeployManifestV1::default()
    };
    let manifest_bytes = manifest.encode().expect("manifest encodes");
    let embedded = lowered
        .image
        .encode_with_manifest(&manifest)
        .expect("embedded");
    (bytecode, manifest_bytes, embedded)
}

#[path = "../tests/support/recovery_vector.rs"]
mod recovery_vector;

// Both precompiles read the entire input before overwriting its first word.
#[derive(Clone, Copy)]
enum Fixture {
    Recover,
    Keccak,
    KeccakEmpty,
    MulDiv(bool),
}

fn precompile_requests(fixture: Fixture) -> (Vec<u8>, Vec<u8>) {
    let word = Ty::Int(IntTy::U64);
    let (syscall, len) = match fixture {
        Fixture::Recover => ("rattle_ecrecover", Operand::Copy(1)),
        Fixture::Keccak => ("rattle_keccak256", Operand::Copy(1)),
        Fixture::MulDiv(_) => ("rattle_muldiv256", Operand::Copy(1)),
        // Hold transaction and guest input size fixed but hash zero bytes.
        Fixture::KeccakEmpty => (
            "rattle_keccak256",
            Operand::Constant(Ty::Int(IntTy::U32), 0),
        ),
    };
    let mut args = vec![Operand::Copy(0), len, Operand::Copy(0)];
    let result_len = match fixture {
        Fixture::MulDiv(round_up) => {
            args.push(Operand::Constant(Ty::Int(IntTy::U32), u64::from(round_up)));
            // Expose status via length: 32 quotient bytes or 33/34 unchanged input bytes.
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                word,
                Operand::Copy(2),
                Operand::Constant(word, 32),
            )
        }
        Fixture::Recover => Rvalue::Binary(
            BinaryOp::Shl(Mode::Wrapping),
            word,
            Operand::Copy(2),
            Operand::Constant(word, 5),
        ),
        _ => Rvalue::Operand(Operand::Constant(word, 32)),
    };
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Intrinsic(Intrinsic::SystemCall(syscall.as_bytes().to_vec()), args),
        ),
        Statement::Assign(3, result_len),
    ];
    body.extend(pack_desc(0, 3, 4, 5, 6));
    benchmark_requests(raw_fn(1, "precompile", vec![word; 5], body))
}

fn log_requests() -> (Vec<u8>, Vec<u8>) {
    let addr = Ty::Int(IntTy::U32);
    let word = Ty::Int(IntTy::U64);
    // Two length-prefixed 32-byte topics followed by the data payload.
    let topics_len = Operand::Constant(addr, 4 + 2 * (4 + 32));
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                addr,
                Operand::Copy(0),
                topics_len.clone(),
            ),
        ),
        Statement::Assign(
            3,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Strict),
                addr,
                Operand::Copy(1),
                topics_len.clone(),
            ),
        ),
    ];
    for _ in 0..4 {
        body.push(Statement::Assign(
            4,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_emit_log".to_vec()),
                vec![
                    Operand::Copy(0),
                    topics_len.clone(),
                    Operand::Copy(2),
                    Operand::Copy(3),
                ],
            ),
        ));
    }
    body.push(Statement::Return(Operand::Constant(word, 0)));
    benchmark_requests(raw_fn(1, "emit_log", vec![addr, addr, word], body))
}

fn write_kernel_caller(out: PathBuf) {
    let word = Ty::Int(IntTy::U64);
    let mut body = vec![Statement::WithStorage(2, Ty::Term(0), Vec::new())];
    for _ in 0..4 {
        body.push(Statement::Assign(
            3,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_kernel_call".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Copy(1),
                    Operand::Copy(2),
                    Operand::Constant(word, 64),
                ],
            ),
        ));
        body.push(Statement::Assign(
            4,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"report".to_vec()),
                vec![Operand::Copy(2), Operand::Copy(3)],
            ),
        ));
    }
    body.push(Statement::Return(Operand::Constant(word, 0)));
    let mut caller = raw_fn(1, "kernel_caller", vec![Ty::RawPointer, word, word], body);
    caller
        .generics
        .terms
        .push(Term::FixedArray(Ty::Int(IntTy::U8), 64));
    fs::write(out.join("caller.rvm"), benchmark_code(caller)).unwrap();
}

fn benchmark_code(entry: Function) -> Vec<u8> {
    let mut lowered = lower(&MirProgram {
        functions: vec![entry],
        declarations: vec![],
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    })
    .unwrap();
    lowered.image.exports = vec![ExportEntry {
        selector_id: 1,
        func_idx: 0,
        flags: 0,
    }];
    lowered.encode()
}

fn benchmark_requests(entry: Function) -> (Vec<u8>, Vec<u8>) {
    use vm_spec::CONTRACT_ABI_VERSION_V1;
    let selector = 1u32;
    let code = benchmark_code(entry);
    let id = canonical_bytecode_hash(&code).unwrap();
    let manifest = ContractDeployManifestV1 {
        rattle_commit: TEST_COMMIT.into(),
        mir_encoding: rattle_mir_lower::MIR_ENCODING_V1,
        bytecode_hash: id,
        entry_points: vec![0],
        ..Default::default()
    }
    .encode()
    .unwrap();
    let mut install = CONTRACT_ABI_VERSION_V1.to_le_bytes().to_vec();
    for bytes in [code, manifest] {
        install.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_le_bytes());
        install.extend(bytes);
    }
    let mut call = CONTRACT_ABI_VERSION_V1.to_le_bytes().to_vec();
    call.extend(id);
    call.extend(selector.to_le_bytes());
    (install, call)
}

fn recovery_requests() -> (Vec<u8>, Vec<u8>) {
    let (install, mut call) = precompile_requests(Fixture::Recover);
    let (digest, v, r, s, address) = recovery_vector::known_eth_vector();
    assert_eq!(
        rattle_morpho_v2::crypto::ecrecover(&digest, v, &r, &s),
        Some(address)
    );
    call.extend(128u32.to_le_bytes());
    call.extend(digest);
    call.extend([0; 31]);
    call.push(v);
    call.extend(r);
    call.extend(s);
    (install, call)
}

#[test]
fn recovery_wire_matches_known_vector() {
    use rattle_near::abi_wire::{CallRequestV1, InstallRequestV1};
    let requests = recovery_requests();
    assert_eq!(requests, recovery_requests());
    let (install, call) = requests;
    let install = InstallRequestV1::decode(&install).unwrap();
    install.validate().unwrap();
    let call = CallRequestV1::decode(&call).unwrap();
    assert_eq!(
        call.program_id,
        canonical_bytecode_hash(install.bytecode).unwrap()
    );
    let program = vm_interp::validate_bytecode_manifest_free(install.bytecode).unwrap();
    assert_eq!(program.exports[0].selector_id, call.entry_selector);
    let (digest, v, r, s, _) = recovery_vector::known_eth_vector();
    assert_eq!(&call.args[..32], &digest);
    assert_eq!(&call.args[32..63], &[0; 31]);
    assert_eq!(call.args[63], v);
    assert_eq!(&call.args[64..96], &r);
    assert_eq!(&call.args[96..], &s);
}

fn write_log_fixture(out: PathBuf) {
    fs::create_dir_all(&out).unwrap();
    let (install, header) = log_requests();
    fs::write(out.join("log.install"), install).unwrap();
    fs::write(out.join("log.header"), header).unwrap();
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    if let Some(mode) = args.next() {
        if mode == "--kernel-call" {
            return write_kernel_caller(args.next().expect("--kernel-call OUTPUT_DIR").into());
        }
        if mode == "--emit-log" {
            return write_log_fixture(args.next().expect("--emit-log OUTPUT_DIR").into());
        }
        if mode == "--muldiv" {
            let out = PathBuf::from(args.next().expect("--muldiv OUTPUT_DIR"));
            fs::create_dir_all(&out).unwrap();
            for (name, round_up) in [("floor", false), ("ceil", true)] {
                let (install, header) = precompile_requests(Fixture::MulDiv(round_up));
                fs::write(out.join(format!("{name}.install")), install).unwrap();
                fs::write(out.join(format!("{name}.header")), header).unwrap();
            }
            return;
        }
        if mode == "--keccak" {
            let out = PathBuf::from(args.next().expect("--keccak OUTPUT_DIR"));
            let (install, header) = precompile_requests(Fixture::Keccak);
            fs::create_dir_all(&out).unwrap();
            fs::write(out.join("install.bin"), install).unwrap();
            // Match tests/precompile_replay.rs::keccak256_known_vectors_and_page_overlay.
            let max = vec![0x42; vm_spec::limits::MAX_PRECOMPILE_INPUT_BYTES_V1 as usize];
            let (control, control_header) = precompile_requests(Fixture::KeccakEmpty);
            fs::write(out.join("control-install.bin"), control).unwrap();
            for (name, input, mut call) in [
                ("empty", &[][..], header.clone()),
                ("abc", b"abc", header.clone()),
                ("max", max.as_slice(), header),
                ("padded", max.as_slice(), control_header),
            ] {
                call.extend(u32::try_from(input.len()).unwrap().to_le_bytes());
                call.extend(input);
                fs::write(out.join(format!("{name}.bin")), call).unwrap();
            }
            return;
        }
        assert_eq!(mode, "--recovery");
        let out = PathBuf::from(args.next().expect("--recovery OUTPUT_DIR"));
        let (install, call) = recovery_requests();
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("install.bin"), install).unwrap();
        fs::write(out.join("call.bin"), call).unwrap();
        return;
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let (bytecode, manifest, embedded) = build_lifecycle_fixture();
    fs::write(dir.join("lifecycle_lowered.rvm"), &bytecode).expect("write rvm");
    fs::write(dir.join("lifecycle_lowered.manifest"), &manifest).expect("write manifest");
    fs::write(dir.join("lifecycle_lowered_embedded.rvm"), &embedded).expect("write embedded");
    println!(
        "wrote lifecycle_lowered.rvm ({} B), .manifest ({} B), _embedded.rvm ({} B)",
        bytecode.len(),
        manifest.len(),
        embedded.len()
    );
}
