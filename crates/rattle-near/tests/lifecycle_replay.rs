//! Rattle-free prebuilt-lowering integration replay tests for Covey #3330.
//!
//! Lowers MIR programs directly via `rattle-mir-lower` (no external `rattle`
//! binary) and replays the full `rattle-near` state-mode lifecycle:
//! - `__vm_validate` / `__vm_install` full `vm-validate` ordering before any
//!   durable write, plus embedded `MANIFEST` rejection
//! - hashed/sparse `EXPORTS` selector resolution and unexported helper blocking
//! - raw-bytes entry `(input_ptr: u32, input_len: u32) -> u64` (empty & non-empty)
//! - `GAS_LEFT`, `EMIT_LOG` (flush-on-success / discard-on-trap), `READ_CONTEXT`
//! - dedicated view mode mutation prohibition (`ReadOnlyMode` 503), call-only
//!   context rejection (`ContextFault` 600), and zero `prepaid_gas` calls.

use std::cell::RefCell;
use std::rc::Rc;

use rattle_mir_lower::mir::{
    AbortKind, Arm, BinaryOp, Declaration, DeclarationKind, Entry, Function, FunctionRef, Generics,
    IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue, Statement,
    TargetProfile, Term, Ty, TypeDefinition,
};
use rattle_mir_lower::{lower, LoweredProgram};
use rattle_near::abi_wire::{
    canonical_bytecode_hash, encode_host_error_message, encode_vm_error_message,
};
use rattle_near::lifecycle::{
    handle_call, handle_install, handle_program_info, handle_validate, CallFailure,
};
use rattle_near::near_host::{encode_log_frame, NearHostBackend};
use rattle_near::state_store::StateStore;
use rattle_near::storage_keys::{manifest_record_key, program_record_key};
use rattle_near::VIEW_VM_BUDGET_V1;
use vm_interp::abi::HostCode;
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_VIEW_V1};
use vm_spec::manifest::{AxiomProfile, ContractDeployManifestV1, ProofStatus};
use vm_spec::{ErrorCode, CONTRACT_ABI_VERSION_V1};
use vm_types::{
    AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1,
    READ_CONTEXT_FIELD_ATTACHED_DEPOSIT, READ_CONTEXT_FIELD_BLOCK_HEIGHT,
    READ_CONTEXT_FIELD_CURRENT_ACCOUNT, READ_CONTEXT_FIELD_PREDECESSOR, READ_CONTEXT_FIELD_SIGNER,
    READ_CONTEXT_VERSION_V1,
};

const TEST_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

const SEL_CALL_ECHO_LOG: u32 = 0x1122_3344;
const SEL_CALL_GAS_AND_PTR: u32 = 0x2233_4455;
const SEL_CALL_READ_CTX: u32 = 0x3344_5566;
const SEL_VIEW_READ_CTX: u32 = 0x4455_6677;
const SEL_VIEW_WRITE_MUTATION: u32 = 0x5566_7788;
const SEL_VIEW_REMOVE_MUTATION: u32 = 0x6677_8899;
const SEL_CALL_LOG_THEN_ABORT: u32 = 0x7788_99AA;

const CALL_CTX_MASK: u64 = READ_CONTEXT_FIELD_PREDECESSOR
    | READ_CONTEXT_FIELD_BLOCK_HEIGHT
    | READ_CONTEXT_FIELD_ATTACHED_DEPOSIT;
const VIEW_CTX_MASK: u64 = READ_CONTEXT_FIELD_BLOCK_HEIGHT | READ_CONTEXT_FIELD_CURRENT_ACCOUNT;

#[derive(Default)]
struct RecordingStore {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    writes: Vec<Vec<u8>>,
}

impl StateStore for RecordingStore {
    fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, HostCode> {
        Ok(self
            .entries
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .map(|(_, v)| v.clone()))
    }

    fn write(&mut self, key: &[u8], value: &[u8]) -> Result<(), HostCode> {
        self.writes.push(key.to_vec());
        for (k, v) in &mut self.entries {
            if k.as_slice() == key {
                *v = value.to_vec();
                return Ok(());
            }
        }
        self.entries.push((key.to_vec(), value.to_vec()));
        Ok(())
    }

    fn remove(&mut self, key: &[u8]) -> Result<(), HostCode> {
        self.entries.retain(|(k, _)| k.as_slice() != key);
        Ok(())
    }
}

#[derive(Default)]
struct ReplayHostState {
    storage: Vec<(Vec<u8>, Vec<u8>)>,
    storage_writes: u32,
    storage_removes: u32,
    prepaid_calls: u32,
    context_masks: Vec<u64>,
    logs: Vec<Vec<u8>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
    context: Option<ReadContextV1>,
}

struct ReplayBackend {
    state: Rc<RefCell<ReplayHostState>>,
    view_mode_guard: bool,
}

impl ReplayBackend {
    fn new(context: ReadContextV1, view_mode_guard: bool) -> (Self, Rc<RefCell<ReplayHostState>>) {
        let state = Rc::new(RefCell::new(ReplayHostState {
            context: Some(context),
            ..Default::default()
        }));
        (
            Self {
                state: state.clone(),
                view_mode_guard,
            },
            state,
        )
    }
}

impl NearHostBackend for ReplayBackend {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        self.state.borrow_mut().prepaid_calls += 1;
        assert!(
            !self.view_mode_guard,
            "ProhibitedInView: env::prepaid_gas() must never be called in view mode"
        );
        Ok(300_000_000_000_000)
    }

    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        let st = self.state.borrow();
        for (k, v) in &st.storage {
            if k.as_slice() == key {
                if v.len() as u64 > max_len {
                    return Err(ErrorCode::StorageFault);
                }
                return Ok(Some(v.clone()));
            }
        }
        Ok(None)
    }

    fn storage_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), ErrorCode> {
        assert!(
            !self.view_mode_guard,
            "ProhibitedInView: env::storage_write() must never be called in view mode"
        );
        let mut st = self.state.borrow_mut();
        st.storage_writes += 1;
        for (k, v) in &mut st.storage {
            if k.as_slice() == key {
                *v = value.to_vec();
                return Ok(());
            }
        }
        st.storage.push((key.to_vec(), value.to_vec()));
        Ok(())
    }

    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
        assert!(
            !self.view_mode_guard,
            "ProhibitedInView: env::storage_remove() must never be called in view mode"
        );
        let mut st = self.state.borrow_mut();
        st.storage_removes += 1;
        st.storage.retain(|(k, _)| k.as_slice() != key);
        Ok(())
    }

    fn context(&mut self, mask: u64) -> Result<ReadContextV1, ErrorCode> {
        if self.view_mode_guard {
            assert_eq!(
                mask & !READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1,
                0,
                "ProhibitedInView: call-only context bits requested from backend"
            );
        }
        let mut st = self.state.borrow_mut();
        st.context_masks.push(mask);
        st.context.ok_or(ErrorCode::ContextFault)
    }

    fn log_utf8(&mut self, bytes: &[u8]) {
        self.state.borrow_mut().logs.push(bytes.to_vec());
    }

    fn value_return(&mut self, bytes: &[u8]) {
        self.state.borrow_mut().returned = Some(bytes.to_vec());
    }

    fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode {
        self.state.borrow_mut().failure = Some(bytes.to_vec());
        ErrorCode::HostError
    }
}

fn sample_context() -> ReadContextV1 {
    ReadContextV1 {
        version: READ_CONTEXT_VERSION_V1,
        predecessor_account_id: AccountIdV1::from_bytes(b"alice.near").expect("alice"),
        signer_account_id: AccountIdV1::from_bytes(b"alice.near").expect("signer"),
        attached_deposit: 42_000,
        block_height: 123_456,
        block_timestamp: 1_700_000_000,
        block_index: 123_456,
        epoch_height: 77,
        random_seed: [0x5Au8; 32],
        current_account_id: AccountIdV1::from_bytes(b"vm.near").expect("current"),
        storage_usage: 9_001,
        account_balance: 5_000_000,
    }
}

fn raw_entry_fn(id: u64, name: &str, vars: Vec<Ty>, body: Vec<Statement>) -> Function {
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

/// Pack `(ptr: u32 in ptr_local, len_u64 in len_u64_local)` into `(ptr as u64) | (len << 32)`.
fn pack_descriptor_stmts(
    ptr_local: u32,
    len_u64_local: u32,
    tmp_ptr64: u32,
    tmp_shifted: u32,
    tmp_desc: u32,
) -> Vec<Statement> {
    vec![
        Statement::Assign(
            tmp_ptr64,
            Rvalue::Cast(
                Ty::Int(IntTy::U32),
                Ty::Int(IntTy::U64),
                Operand::Copy(ptr_local),
            ),
        ),
        Statement::Assign(
            tmp_shifted,
            Rvalue::Binary(
                BinaryOp::Shl(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(len_u64_local),
                Operand::Constant(Ty::Int(IntTy::U64), 32),
            ),
        ),
        Statement::Assign(
            tmp_desc,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(tmp_ptr64),
                Operand::Copy(tmp_shifted),
            ),
        ),
        Statement::Return(Operand::Copy(tmp_desc)),
    ]
}

fn build_lowered_lifecycle_program() -> (LoweredProgram, Vec<u8>, ContractDeployManifestV1) {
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

    // fn 0: calls internal helper `h_internal_only`, then echoes raw input bytes + EMIT_LOG via `report(ptr, len)`.
    let mut echo_body = vec![
        Statement::Call(
            7,
            FunctionRef::Function(8, Vec::new()),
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
    echo_body.extend(pack_descriptor_stmts(0, 3, 4, 5, 6));
    let fn_echo = raw_entry_fn(
        1,
        "a_echo_log",
        vec![
            Ty::Int(IntTy::U64), // 2
            Ty::Int(IntTy::U64), // 3
            Ty::Int(IntTy::U64), // 4
            Ty::Int(IntTy::U64), // 5
            Ty::Int(IntTy::U64), // 6
            Ty::Int(IntTy::U64), // 7: internal helper return
        ],
        echo_body,
    );

    // fn 1: checks `input_ptr != 0`, reads `GAS_LEFT`, stores `[gas_left, input_ptr]`
    // in a `WithStorage` pair and emits those 16 bytes via `report`, then echoes `(ptr, len)`.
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
    gas_body.extend(pack_descriptor_stmts(0, 7, 8, 9, 10));
    let mut fn_gas = raw_entry_fn(
        2,
        "b_gas_and_ptr",
        vec![
            Ty::Bool,            // 2: ptr == 0
            Ty::Int(IntTy::U64), // 3: gas_left
            Ty::Int(IntTy::U64), // 4: ptr as u64
            Ty::RawPointer,      // 5: WithStorage GasPair*
            Ty::Int(IntTy::U64), // 6: report result
            Ty::Int(IntTy::U64), // 7: len as u64
            Ty::Int(IntTy::U64), // 8
            Ty::Int(IntTy::U64), // 9
            Ty::Int(IntTy::U64), // 10
        ],
        gas_body,
    );
    fn_gas.generics.terms = vec![Term::Named(99, Vec::new())];

    // fn 2: call-mode READ_CONTEXT(CALL_CTX_MASK, ptr, len) -> returns encoded bytes.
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
    call_ctx_body.extend(pack_descriptor_stmts(0, 2, 3, 4, 5));
    let fn_call_ctx = raw_entry_fn(
        3,
        "c_call_ctx",
        vec![
            Ty::Int(IntTy::U64), // 2: written len
            Ty::Int(IntTy::U64), // 3
            Ty::Int(IntTy::U64), // 4
            Ty::Int(IntTy::U64), // 5
        ],
        call_ctx_body,
    );

    // fn 3: view-mode READ_CONTEXT: selects mask by `len` (128 = view-allowed,
    // 129 = +predecessor, 130 = +signer, 131 = +attached_deposit).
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
    view_ctx_body.extend(pack_descriptor_stmts(0, 3, 4, 5, 6));
    let fn_view_ctx = raw_entry_fn(
        4,
        "d_view_ctx",
        vec![
            Ty::Int(IntTy::U64), // 2: selected mask
            Ty::Int(IntTy::U64), // 3: written len
            Ty::Int(IntTy::U64), // 4
            Ty::Int(IntTy::U64), // 5
            Ty::Int(IntTy::U64), // 6
        ],
        view_ctx_body,
    );

    // fn 4 (id 5): view entry that buffers a log then tries STORAGE_WRITE (must trap 503).
    let fn_view_write = raw_entry_fn(
        5,
        "e_view_write",
        vec![Ty::Int(IntTy::U64), Ty::Int(IntTy::U64)],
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

    // fn 5 (id 6): view entry that tries STORAGE_REMOVE (must trap 503).
    let fn_view_remove = raw_entry_fn(
        6,
        "f_view_remove",
        vec![Ty::Int(IntTy::U64)],
        vec![
            Statement::Assign(
                2,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_remove".to_vec()),
                    vec![Operand::Copy(0), Operand::Copy(1)],
                ),
            ),
            Statement::Return(Operand::Copy(2)),
        ],
    );

    // fn 6 (id 7): call entry that emits log then aborts (must flush 0 logs).
    let fn_log_abort = raw_entry_fn(
        7,
        "g_log_abort",
        vec![Ty::Int(IntTy::U64)],
        vec![
            Statement::Assign(
                2,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"report".to_vec()),
                    vec![Operand::Copy(0), Operand::Copy(1)],
                ),
            ),
            Statement::Abort(AbortKind::UserAbort),
        ],
    );

    // fn 7 (id 8): internal helper, called by fn 0, NOT exported in EXPORTS.
    let fn_internal = Function {
        id: 8,
        name: "h_internal_only".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: Vec::new(),
        entry: Entry::Start,
        body: vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0))],
    };

    let program = MirProgram {
        functions: vec![
            fn_echo,
            fn_gas,
            fn_call_ctx,
            fn_view_ctx,
            fn_view_write,
            fn_view_remove,
            fn_log_abort,
            fn_internal,
        ],
        declarations: vec![pair_decl],
        roots: vec![1, 2, 3, 4, 5, 6, 7],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("MIR program lowers cleanly");
    assert_eq!(lowered.image.functions.len(), 8);
    assert_eq!(lowered.entry_points, vec![0, 1, 2, 3, 4, 5, 6]);

    // Assign hashed/sparse strictly increasing selector IDs and explicit view flags.
    lowered.image.exports = vec![
        ExportEntry {
            selector_id: SEL_CALL_ECHO_LOG,
            func_idx: 0,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_CALL_GAS_AND_PTR,
            func_idx: 1,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_CALL_READ_CTX,
            func_idx: 2,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_VIEW_READ_CTX,
            func_idx: 3,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_VIEW_WRITE_MUTATION,
            func_idx: 4,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_VIEW_REMOVE_MUTATION,
            func_idx: 5,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_CALL_LOG_THEN_ABORT,
            func_idx: 6,
            flags: 0,
        },
    ];

    let bytecode = lowered.encode();
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered fixture must pass canonical vm-validate");
    let digest = canonical_bytecode_hash(&bytecode).expect("canonical digest");
    let manifest = ContractDeployManifestV1 {
        rattle_commit: TEST_COMMIT.to_string(),
        mir_encoding: 1,
        bytecode_hash: digest,
        entry_points: lowered.image.exports.iter().map(|e| e.func_idx).collect(),
        proof_status: ProofStatus::Unproven,
        allowed_axiom_profile: AxiomProfile::Unspecified,
        axiom_manifest_hash: [0u8; 32],
        mir_hash: [0u8; 32],
        ..ContractDeployManifestV1::default()
    };
    (lowered, bytecode, manifest)
}

fn encode_install_req(bytecode: &[u8], manifest_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
    out.extend_from_slice(&(bytecode.len() as u32).to_le_bytes());
    out.extend_from_slice(bytecode);
    out.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(manifest_bytes);
    out
}

fn encode_call_req(program_id: [u8; 32], selector: u32, args: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
    out.extend_from_slice(&program_id);
    out.extend_from_slice(&selector.to_le_bytes());
    out.extend_from_slice(&(args.len() as u32).to_le_bytes());
    out.extend_from_slice(args);
    out
}

fn encode_info_req(program_id: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
    out.extend_from_slice(&program_id);
    out
}

fn decode_hex_bytes(hex: &[u8]) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    let nibble = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => panic!("unexpected hex byte {b}"),
    };
    hex.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

#[test]
fn validate_and_install_reject_invalid_and_embedded_manifest_before_any_durable_write() {
    let (lowered, bytecode, manifest) = build_lowered_lifecycle_program();
    let manifest_bytes = manifest.encode().expect("manifest encodes");
    let valid_req = encode_install_req(&bytecode, &manifest_bytes);

    // Dry-run __vm_validate succeeds and touches no storage.
    assert_eq!(handle_validate(&valid_req), Ok(()));

    // Embedded MANIFEST container must be rejected before hashing/storage.
    let embedded = lowered
        .image
        .encode_with_manifest(&manifest)
        .expect("embedded container");
    let embedded_req = encode_install_req(&embedded, &manifest_bytes);
    assert_eq!(
        handle_validate(&embedded_req),
        Err(HostCode::InstallRejected)
    );

    let mut store = RecordingStore::default();
    assert_eq!(
        handle_install(&mut store, &embedded_req),
        Err(HostCode::InstallRejected)
    );
    assert!(
        store.writes.is_empty(),
        "embedded MANIFEST install must perform zero durable writes"
    );

    // Corrupt opcode inside CODE must be caught by full vm_validate before any write.
    let mut bad_code_image = lowered.image.clone();
    bad_code_image.code[0] = 0xFF;
    bad_code_image.code[1] = 0xFF;
    let bad_code = bad_code_image.encode();
    let mut bad_manifest = manifest.clone();
    bad_manifest.bytecode_hash = canonical_bytecode_hash(&bad_code).expect("hash");
    let bad_manifest_bytes = bad_manifest.encode().expect("encode");
    let bad_code_req = encode_install_req(&bad_code, &bad_manifest_bytes);
    assert_eq!(
        handle_validate(&bad_code_req),
        Err(HostCode::InstallRejected)
    );
    assert_eq!(
        handle_install(&mut store, &bad_code_req),
        Err(HostCode::InstallRejected)
    );
    assert!(
        store.writes.is_empty(),
        "invalid bytecode install must perform zero durable writes"
    );

    // Valid install succeeds and writes only the two domain-separated control keys.
    assert_eq!(handle_install(&mut store, &valid_req), Ok(()));
    assert_eq!(
        store.writes,
        vec![
            manifest_record_key(&manifest.bytecode_hash).to_vec(),
            program_record_key(&manifest.bytecode_hash).to_vec(),
        ]
    );
    assert_eq!(
        handle_program_info(&store, &encode_info_req(manifest.bytecode_hash)),
        Ok(manifest.clone())
    );
}

#[test]
fn lowered_raw_bytes_entry_emit_log_and_gas_left_replay_deterministically() {
    let (_, bytecode, manifest) = build_lowered_lifecycle_program();
    let manifest_bytes = manifest.encode().expect("manifest encodes");
    let mut store = RecordingStore::default();
    handle_install(&mut store, &encode_install_req(&bytecode, &manifest_bytes)).expect("install");

    // 1. Raw-bytes echo + EMIT_LOG (flush-on-success) via hashed selector 0x11223344.
    let payload = b"hello-rattle-near";
    let call = encode_call_req(manifest.bytecode_hash, SEL_CALL_ECHO_LOG, payload);
    let (backend, state) = ReplayBackend::new(sample_context(), false);
    let out = handle_call(&store, backend, &call, false, 5_000_000).expect("echo call");
    assert_eq!(out, payload);
    assert_eq!(state.borrow().returned.as_deref(), Some(payload.as_slice()));
    assert_eq!(state.borrow().logs, vec![encode_log_frame(&[], payload)]);
    assert!(state.borrow().failure.is_none());

    // 2. Buffered log is discarded on UserAbort (204).
    let abort_call = encode_call_req(manifest.bytecode_hash, SEL_CALL_LOG_THEN_ABORT, b"secret");
    let (backend, state) = ReplayBackend::new(sample_context(), false);
    let err = handle_call(&store, backend, &abort_call, false, 5_000_000).unwrap_err();
    assert_eq!(err, CallFailure::Vm(ErrorCode::UserAbort));
    assert!(
        state.borrow().logs.is_empty(),
        "aborted call must emit zero logs"
    );
    assert!(state.borrow().returned.is_none());
    let expected_err = encode_vm_error_message(ErrorCode::UserAbort);
    assert_eq!(
        state.borrow().failure.as_deref(),
        Some(&expected_err.0[..expected_err.1])
    );

    // 3. GAS_LEFT + raw-bytes non-zero Heap.base input_ptr across empty & non-empty args.
    let mut observations = Vec::new();
    for args in [b"".as_slice(), b"ping".as_slice()] {
        let req = encode_call_req(manifest.bytecode_hash, SEL_CALL_GAS_AND_PTR, args);
        let mut pair_runs = Vec::new();
        for _ in 0..2 {
            let (backend, state) = ReplayBackend::new(sample_context(), false);
            let returned = handle_call(&store, backend, &req, false, 5_000_000).expect("gas call");
            assert_eq!(returned, args);
            let logs = state.borrow().logs.clone();
            assert_eq!(logs.len(), 1);
            let frame = &logs[0];
            assert!(frame.starts_with(b"RVM-LOG :"));
            let raw = decode_hex_bytes(&frame[b"RVM-LOG :".len()..]);
            assert_eq!(raw.len(), 16);
            let gas_left = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
            let input_ptr = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
            assert!(gas_left > 0 && gas_left < 5_000_000);
            assert_eq!(input_ptr, vm_spec::limits::NULL_PAGE_BYTES_V1);
            pair_runs.push((gas_left, input_ptr));
        }
        assert_eq!(
            pair_runs[0], pair_runs[1],
            "GAS_LEFT and input_ptr must be deterministic across replays"
        );
        observations.push(pair_runs[0]);
    }
    // Empty and non-empty raw-bytes invocations both start at Heap.base.
    assert_eq!(observations[0].1, observations[1].1);
}

#[test]
fn lowered_read_context_and_view_mode_prohibitions_and_hashed_selectors_hold() {
    let (_, bytecode, manifest) = build_lowered_lifecycle_program();
    let manifest_bytes = manifest.encode().expect("manifest encodes");
    let mut store = RecordingStore::default();
    handle_install(&mut store, &encode_install_req(&bytecode, &manifest_bytes)).expect("install");

    // 1. Call-mode READ_CONTEXT with predecessor + block_height + attached_deposit.
    let call_args = vec![0u8; 128];
    let ctx_call = encode_call_req(manifest.bytecode_hash, SEL_CALL_READ_CTX, &call_args);
    let (backend, state) = ReplayBackend::new(sample_context(), false);
    let ctx_bytes = handle_call(&store, backend, &ctx_call, false, 5_000_000).expect("call ctx");
    assert_eq!(state.borrow().context_masks, vec![CALL_CTX_MASK]);
    assert_eq!(ctx_bytes[0], READ_CONTEXT_VERSION_V1);
    let mut expected_buf = [0u8; 512];
    let expected_len = sample_context()
        .encode_selected(CALL_CTX_MASK, &mut expected_buf)
        .expect("encode expected");
    assert_eq!(ctx_bytes, expected_buf[..expected_len]);

    // 2. View-mode READ_CONTEXT with view-allowed mask succeeds without touching prepaid_gas.
    let view_args = vec![0u8; 128];
    let view_ctx_req = encode_call_req(manifest.bytecode_hash, SEL_VIEW_READ_CTX, &view_args);
    let (backend, state) = ReplayBackend::new(sample_context(), true);
    let view_bytes =
        handle_call(&store, backend, &view_ctx_req, true, VIEW_VM_BUDGET_V1).expect("view ctx ok");
    assert_eq!(state.borrow().prepaid_calls, 0);
    assert_eq!(state.borrow().context_masks, vec![VIEW_CTX_MASK]);
    let expected_view_len = sample_context()
        .encode_selected(VIEW_CTX_MASK, &mut expected_buf)
        .expect("encode view expected");
    assert_eq!(view_bytes, expected_buf[..expected_view_len]);

    // 3. View-mode READ_CONTEXT rejects call-only fields (predecessor/signer/attached_deposit) with 600.
    for len_selector in [129usize, 130, 131] {
        let bad_view_args = vec![0u8; len_selector];
        let req = encode_call_req(manifest.bytecode_hash, SEL_VIEW_READ_CTX, &bad_view_args);
        let (backend, state) = ReplayBackend::new(sample_context(), true);
        let err = handle_call(&store, backend, &req, true, VIEW_VM_BUDGET_V1).unwrap_err();
        assert_eq!(err, CallFailure::Vm(ErrorCode::ContextFault));
        assert_eq!(state.borrow().prepaid_calls, 0);
        assert!(state.borrow().context_masks.is_empty());
    }

    // 4. View-mode STORAGE_WRITE and STORAGE_REMOVE trap ReadOnlyMode (503), emit 0 logs, never touch prepaid_gas or storage.
    for sel in [SEL_VIEW_WRITE_MUTATION, SEL_VIEW_REMOVE_MUTATION] {
        let req = encode_call_req(manifest.bytecode_hash, sel, b"k123");
        let (backend, state) = ReplayBackend::new(sample_context(), true);
        let err = handle_call(&store, backend, &req, true, VIEW_VM_BUDGET_V1).unwrap_err();
        assert_eq!(err, CallFailure::Vm(ErrorCode::ReadOnlyMode));
        assert_eq!(state.borrow().prepaid_calls, 0);
        assert_eq!(state.borrow().storage_writes, 0);
        assert_eq!(state.borrow().storage_removes, 0);
        assert!(state.borrow().logs.is_empty());
        let expected_err = encode_vm_error_message(ErrorCode::ReadOnlyMode);
        assert_eq!(
            state.borrow().failure.as_deref(),
            Some(&expected_err.0[..expected_err.1])
        );
    }

    // 5. Hashed EXPORTS selector semantics: dense indices (0, 7), wrong mode, and unexported helper reject with 702.
    for (selector, view_mode) in [
        (0u32, false),                  // dense index not in hashed EXPORTS
        (7u32, false),                  // unexported internal function index
        (SEL_CALL_ECHO_LOG, true),      // call selector called via view
        (SEL_VIEW_READ_CTX, false),     // view selector called via call
        (SEL_CALL_ECHO_LOG + 1, false), // unknown selector
    ] {
        let req = encode_call_req(manifest.bytecode_hash, selector, &[]);
        let (backend, state) = ReplayBackend::new(sample_context(), view_mode);
        let err = handle_call(&store, backend, &req, view_mode, VIEW_VM_BUDGET_V1).unwrap_err();
        assert_eq!(err, CallFailure::Host(HostCode::BadSelector));
        assert_eq!(state.borrow().prepaid_calls, 0);
        let expected_err = encode_host_error_message(HostCode::BadSelector);
        assert_eq!(
            state.borrow().failure.as_deref(),
            Some(&expected_err.0[..expected_err.1])
        );
    }

    // 6. All-zero program_id is rejected in state mode with 701 UnknownProgram.
    let zero_req = encode_call_req([0u8; 32], SEL_CALL_ECHO_LOG, &[]);
    let (backend, _) = ReplayBackend::new(sample_context(), false);
    assert_eq!(
        handle_call(&store, backend, &zero_req, false, 5_000_000),
        Err(CallFailure::Host(HostCode::UnknownProgram))
    );
}

#[test]
fn non_raw_entry_signature_rejects_with_bad_entry_args_703() {
    // 1-parameter entry function does not satisfy v1 raw-bytes `(u32, u32) -> u64`.
    let bad_sig_fn = Function {
        id: 1,
        name: "one_arg".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: Vec::new(),
        entry: Entry::Start,
        body: vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0))],
    };
    let program = MirProgram {
        functions: vec![bad_sig_fn],
        declarations: Vec::new(),
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let lowered = lower(&program).expect("lowers");
    let bytecode = lowered.encode();
    let digest = canonical_bytecode_hash(&bytecode).expect("digest");
    let manifest = ContractDeployManifestV1 {
        rattle_commit: TEST_COMMIT.to_string(),
        mir_encoding: 1,
        bytecode_hash: digest,
        entry_points: vec![0],
        ..ContractDeployManifestV1::default()
    };
    let manifest_bytes = manifest.encode().expect("encode");
    let mut store = RecordingStore::default();
    handle_install(&mut store, &encode_install_req(&bytecode, &manifest_bytes)).expect("install");

    let call = encode_call_req(digest, 0, b"hi");
    let (backend, state) = ReplayBackend::new(sample_context(), false);
    assert_eq!(
        handle_call(&store, backend, &call, false, 5_000_000),
        Err(CallFailure::Host(HostCode::BadEntryArgs))
    );
    let expected = encode_host_error_message(HostCode::BadEntryArgs);
    assert_eq!(
        state.borrow().failure.as_deref(),
        Some(&expected.0[..expected.1])
    );
}
