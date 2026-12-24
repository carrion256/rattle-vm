//! Pre-deployment security policy, storage-stake, squatting/mismatch, and
//! per-call storage/view bounds replay tests for Covey #3331.
//!
//! Uses Rattle-free MIR lowering (`rattle-mir-lower`) and replays receipts and
//! atomic reverts across a stateful NEAR-equivalent backend tracking live
//! `storage_usage`, `attached_deposit`, `account_balance`, and durable writes.

use std::cell::RefCell;
use std::rc::Rc;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    Arm, BinaryOp, Entry, Function, Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Rvalue,
    Statement, TargetProfile, Ty,
};
use rattle_near::abi_wire::{
    canonical_bytecode_hash, encode_host_error_message, encode_vm_error_message,
};
use rattle_near::lifecycle::{
    handle_call, handle_call_with_store, handle_install_with_context, handle_set_install_policy,
    CallFailure,
};
use rattle_near::near_host::NearHostBackend;
use rattle_near::policy::{
    required_install_deposit, required_install_storage_bytes, InstallCallerContext,
    InstallPolicyV1, ProgramStakeRecordV1, NEAR_STORAGE_BYTE_COST_V1,
    STORAGE_RECORD_OVERHEAD_BYTES_V1,
};
use rattle_near::state_store::{
    read_install_policy, read_program_stake, store_manifest, store_program, StateStore,
};
use rattle_near::VIEW_VM_BUDGET_V1;
use vm_interp::abi::HostCode;
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_ALLOW_DEPOSIT_V1, EXPORT_FLAG_VIEW_V1};
use vm_spec::limits::{
    MAX_STORAGE_IO_BYTES_PER_CALL_V1, MAX_STORAGE_KEY_BYTES_V1, MAX_STORAGE_VALUE_BYTES_V1,
};
use vm_spec::manifest::{
    AxiomProfile, ContractDeployManifestV1, ProofStatus, AXIOM_MANIFEST_EMPTY_HASH_V1,
};
use vm_spec::{ErrorCode, CONTRACT_ABI_VERSION_V1};
use vm_syscalls::storage_read_result;
use vm_types::{AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_VERSION_V1};

const TEST_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const ALT_COMMIT: &str = "fedcba9876543210fedcba9876543210fedcba98";

const SEL_STORAGE_WRITE: u32 = 0x1001;
const SEL_STORAGE_READ: u32 = 0x1002;
const SEL_STORAGE_REMOVE: u32 = 0x1003;
const SEL_STORAGE_READ_LOOP: u32 = 0x1004;
const SEL_STORAGE_CAP_PROBE: u32 = 0x1005;
const SEL_STORAGE_SCAN: u32 = 0x1006;
const SEL_PAYABLE_NOOP: u32 = 0x1007;
const SEL_VIEW_WRITE: u32 = 0x2001;
const SEL_VIEW_REMOVE: u32 = 0x2002;

/// Shared NEAR-like KV storage that also tracks live `storage_usage` bytes
/// identically to NEAR's per-entry accounting (`key.len() + val.len() + 40`).
#[derive(Default)]
struct SharedKv {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    writes: Vec<Vec<u8>>,
    reads: u32,
    storage_writes: u32,
    storage_removes: u32,
    storage_usage: u64,
}

impl SharedKv {
    fn entry_bytes(key: &[u8], val: &[u8]) -> u64 {
        key.len() as u64 + val.len() as u64 + STORAGE_RECORD_OVERHEAD_BYTES_V1
    }

    fn write_kv(&mut self, key: &[u8], value: &[u8]) {
        self.writes.push(key.to_vec());
        for (k, v) in &mut self.entries {
            if k.as_slice() == key {
                let old = Self::entry_bytes(k, v);
                let new = Self::entry_bytes(key, value);
                self.storage_usage = self.storage_usage.saturating_sub(old).saturating_add(new);
                *v = value.to_vec();
                return;
            }
        }
        self.storage_usage = self
            .storage_usage
            .saturating_add(Self::entry_bytes(key, value));
        self.entries.push((key.to_vec(), value.to_vec()));
    }

    fn remove_kv(&mut self, key: &[u8]) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k.as_slice() == key) {
            let (k, v) = self.entries.remove(pos);
            let old = Self::entry_bytes(&k, &v);
            self.storage_usage = self.storage_usage.saturating_sub(old);
        }
    }

    fn read_kv(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.entries
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .map(|(_, v)| v.clone())
    }
}

#[derive(Clone, Default)]
struct SharedStore {
    kv: Rc<RefCell<SharedKv>>,
}

impl SharedStore {
    fn usage(&self) -> u64 {
        self.kv.borrow().storage_usage
    }

    fn write_count(&self) -> usize {
        self.kv.borrow().writes.len()
    }
}

impl StateStore for SharedStore {
    fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, HostCode> {
        Ok(self.kv.borrow().read_kv(key))
    }

    fn write(&mut self, key: &[u8], value: &[u8]) -> Result<(), HostCode> {
        self.kv.borrow_mut().write_kv(key, value);
        Ok(())
    }

    fn remove(&mut self, key: &[u8]) -> Result<(), HostCode> {
        self.kv.borrow_mut().remove_kv(key);
        Ok(())
    }
}

#[derive(Default)]
struct CallReceipt {
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
    logs: Vec<Vec<u8>>,
    prepaid_calls: u32,
    deposit_calls: u32,
}

struct PolicyReplayBackend {
    kv: Rc<RefCell<SharedKv>>,
    receipt: Rc<RefCell<CallReceipt>>,
    attached_deposit: u128,
    view_mode: bool,
}

impl PolicyReplayBackend {
    fn new(
        store: &SharedStore,
        attached_deposit: u128,
        view_mode: bool,
    ) -> (Self, Rc<RefCell<CallReceipt>>) {
        let receipt = Rc::new(RefCell::new(CallReceipt::default()));
        (
            Self {
                kv: store.kv.clone(),
                receipt: receipt.clone(),
                attached_deposit,
                view_mode,
            },
            receipt,
        )
    }
}

impl NearHostBackend for PolicyReplayBackend {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        self.receipt.borrow_mut().prepaid_calls += 1;
        assert!(!self.view_mode, "ProhibitedInView: prepaid_gas");
        Ok(300_000_000_000_000)
    }

    fn attached_deposit(&mut self) -> Result<u128, HostCode> {
        self.receipt.borrow_mut().deposit_calls += 1;
        assert!(!self.view_mode, "ProhibitedInView: attached_deposit");
        Ok(self.attached_deposit)
    }

    fn storage_usage_bytes(&mut self) -> Option<u64> {
        Some(self.kv.borrow().storage_usage)
    }

    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        let mut kv = self.kv.borrow_mut();
        kv.reads += 1;
        match kv.read_kv(key) {
            None => Ok(None),
            Some(v) => {
                if v.len() as u64 > max_len {
                    Err(ErrorCode::StorageFault)
                } else {
                    Ok(Some(v))
                }
            }
        }
    }

    fn storage_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), ErrorCode> {
        assert!(!self.view_mode, "ProhibitedInView: storage_write");
        let mut kv = self.kv.borrow_mut();
        kv.storage_writes += 1;
        kv.write_kv(key, value);
        Ok(())
    }

    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
        assert!(!self.view_mode, "ProhibitedInView: storage_remove");
        let mut kv = self.kv.borrow_mut();
        kv.storage_removes += 1;
        kv.remove_kv(key);
        Ok(())
    }

    fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
        Ok(ReadContextV1 {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: AccountIdV1::from_bytes(b"alice.near").expect("alice"),
            signer_account_id: AccountIdV1::from_bytes(b"alice.near").expect("alice"),
            attached_deposit: self.attached_deposit,
            block_height: 100,
            block_timestamp: 1_700_000_000,
            block_index: 100,
            epoch_height: 1,
            random_seed: [0u8; 32],
            current_account_id: AccountIdV1::from_bytes(b"registry.near").expect("reg"),
            storage_usage: self.kv.borrow().storage_usage,
            account_balance: 1_000_000_000,
        })
    }

    fn log_utf8(&mut self, bytes: &[u8]) {
        self.receipt.borrow_mut().logs.push(bytes.to_vec());
    }

    fn value_return(&mut self, bytes: &[u8]) {
        self.receipt.borrow_mut().returned = Some(bytes.to_vec());
    }

    fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode {
        self.receipt.borrow_mut().failure = Some(bytes.to_vec());
        ErrorCode::HostError
    }
}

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

fn build_storage_policy_program() -> (Vec<u8>, ContractDeployManifestV1) {
    // fn 0: STORAGE_WRITE where key = args[0..4], value = args[4..len] (allows val_len == 0 when len == 4).
    let fn_write = raw_fn(
        1,
        "a_write",
        vec![
            Ty::Int(IntTy::U32), // 2: val_ptr = ptr + 4
            Ty::Int(IntTy::U32), // 3: val_len = len - 4
            Ty::Int(IntTy::U64), // 4: syscall res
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

    // fn 1: STORAGE_READ key = args[0..4], output written into args[4..len];
    // returns empty if absent, or the value bytes (if present & non-empty),
    // and logs the raw 8-byte descriptor via `report`? Simpler: write value at ptr+4 and
    // return `(ptr + 4, actual_len)` if found & actual_len > 0, else return `(ptr, 1)` for present-empty,
    // else `(0, 0)` for absent!
    let mut read_body = vec![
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
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Constant(Ty::Int(IntTy::U32), 4),
                    Operand::Copy(2),
                    Operand::Copy(3),
                ],
            ),
        ),
        // Check if found (desc == 0 means absent).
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
            vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0))],
            Vec::new(),
        ),
        // Found: check if empty value (`desc == (1 << 63)`).
        Statement::Assign(
            6,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U64), storage_read_result(true, 0)),
            ),
        ),
        Statement::Cond(
            Operand::Copy(6),
            vec![
                Statement::Assign(
                    7,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U64), 1)),
                ),
                // Return first byte of key (1 byte marker) when found-empty.
                Statement::Assign(
                    8,
                    Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(0)),
                ),
                Statement::Assign(
                    9,
                    Rvalue::Binary(
                        BinaryOp::Shl(Mode::Wrapping),
                        Ty::Int(IntTy::U64),
                        Operand::Copy(7),
                        Operand::Constant(Ty::Int(IntTy::U64), 32),
                    ),
                ),
                Statement::Assign(
                    10,
                    Rvalue::Binary(
                        BinaryOp::BitOr,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(8),
                        Operand::Copy(9),
                    ),
                ),
                Statement::Return(Operand::Copy(10)),
            ],
            Vec::new(),
        ),
        // Mask out bit 63 to extract actual_len.
        Statement::Assign(
            7,
            Rvalue::Binary(
                BinaryOp::BitAnd,
                Ty::Int(IntTy::U64),
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U64), 0xFFFF_FFFF),
            ),
        ),
    ];
    read_body.extend(pack_desc(2, 7, 8, 9, 10));
    let fn_read = raw_fn(
        2,
        "b_read",
        vec![
            Ty::Int(IntTy::U32), // 2: out_ptr
            Ty::Int(IntTy::U32), // 3: out_len
            Ty::Int(IntTy::U64), // 4: desc
            Ty::Bool,            // 5: absent
            Ty::Bool,            // 6: found_empty
            Ty::Int(IntTy::U64), // 7: actual_len
            Ty::Int(IntTy::U64), // 8
            Ty::Int(IntTy::U64), // 9
            Ty::Int(IntTy::U64), // 10
        ],
        read_body,
    );

    // fn 2: STORAGE_REMOVE key = args[0..len].
    let fn_remove = raw_fn(
        3,
        "c_remove",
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

    // fn 3: Perform `len` sequential STORAGE_READ calls on 4-byte key `args[0..4]`
    // to exercise the 2 MiB per-call cumulative storage I/O bound.
    // (`args` length is the repeat count, >= 4; e.g. 31 succeeds, 32 traps 501).
    let fn_read_loop = raw_fn(
        4,
        "d_read_loop",
        vec![
            Ty::Int(IntTy::U32), // 2: remaining
            Ty::Bool,            // 3: remaining == 0
            Ty::Int(IntTy::U64), // 4: read result
        ],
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

    // fn 4: Cap probes selected by `len`:
    //   1 => STORAGE_WRITE with empty key (len 0) -> 501
    //   2 => STORAGE_WRITE with key_len = MAX_STORAGE_KEY_BYTES_V1 + 1 -> 501
    //   3 => STORAGE_WRITE with val_len = MAX_STORAGE_VALUE_BYTES_V1 + 1 -> 501
    //   4 => STORAGE_READ  with out_len = MAX_STORAGE_VALUE_BYTES_V1 + 1 -> 501
    let fn_cap_probe = raw_fn(
        5,
        "e_cap_probe",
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
                                    Operand::Constant(Ty::Int(IntTy::U32), 0),
                                    Operand::Copy(0),
                                    Operand::Constant(Ty::Int(IntTy::U32), 0),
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
                        keys: vec![3],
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
                vec![Statement::Assign(
                    2,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Constant(Ty::Int(IntTy::U32), 4),
                            Operand::Copy(0),
                            Operand::Constant(Ty::Int(IntTy::U32), MAX_STORAGE_VALUE_BYTES_V1 + 1),
                        ],
                    ),
                )],
            ),
            Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ],
    );

    // fn 5: STORAGE_SCAN_RANGE -> must return 603 UnsupportedHostOperation.
    let fn_scan = raw_fn(
        6,
        "f_scan",
        vec![Ty::Int(IntTy::U64)],
        vec![
            Statement::Assign(
                2,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_scan_range".to_vec()),
                    vec![
                        Operand::Copy(0),
                        Operand::Copy(1),
                        Operand::Copy(0),
                        Operand::Copy(1),
                    ],
                ),
            ),
            Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ],
    );

    // fn 6: Payable no-op (`EXPORT_FLAG_ALLOW_DEPOSIT_V1` set).
    let fn_payable = raw_fn(
        7,
        "g_payable",
        Vec::new(),
        vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0))],
    );

    // fn 7 & 8: View-flagged write / remove (must trap 503 ReadOnlyMode).
    let fn_view_write = raw_fn(
        8,
        "h_view_write",
        vec![Ty::Int(IntTy::U64)],
        vec![
            Statement::Assign(
                2,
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
            Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ],
    );

    let fn_view_remove = raw_fn(
        9,
        "i_view_remove",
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

    let program = MirProgram {
        functions: vec![
            fn_write,
            fn_read,
            fn_remove,
            fn_read_loop,
            fn_cap_probe,
            fn_scan,
            fn_payable,
            fn_view_write,
            fn_view_remove,
        ],
        declarations: Vec::new(),
        roots: vec![1, 2, 3, 4, 5, 6, 7, 8, 9],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("storage policy MIR lowers");
    lowered.image.exports = vec![
        ExportEntry {
            selector_id: SEL_STORAGE_WRITE,
            func_idx: 0,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_STORAGE_READ,
            func_idx: 1,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_STORAGE_REMOVE,
            func_idx: 2,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_STORAGE_READ_LOOP,
            func_idx: 3,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_STORAGE_CAP_PROBE,
            func_idx: 4,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_STORAGE_SCAN,
            func_idx: 5,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_PAYABLE_NOOP,
            func_idx: 6,
            flags: EXPORT_FLAG_ALLOW_DEPOSIT_V1,
        },
        ExportEntry {
            selector_id: SEL_VIEW_WRITE,
            func_idx: 7,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_VIEW_REMOVE,
            func_idx: 8,
            flags: EXPORT_FLAG_VIEW_V1,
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
    (bytecode, manifest)
}

fn encode_install(bytecode: &[u8], manifest_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
    out.extend_from_slice(&(bytecode.len() as u32).to_le_bytes());
    out.extend_from_slice(bytecode);
    out.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(manifest_bytes);
    out
}

fn encode_call(program_id: [u8; 32], selector: u32, args: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
    out.extend_from_slice(&program_id);
    out.extend_from_slice(&selector.to_le_bytes());
    out.extend_from_slice(&(args.len() as u32).to_le_bytes());
    out.extend_from_slice(args);
    out
}

fn make_caller(pred: &[u8], deposit: u128, usage: u64, balance: u128) -> InstallCallerContext {
    InstallCallerContext {
        current_account_id: AccountIdV1::from_bytes(b"registry.near").expect("reg"),
        predecessor_account_id: AccountIdV1::from_bytes(pred).expect("pred"),
        attached_deposit: deposit,
        storage_usage: usage,
        account_balance: balance,
    }
}

#[test]
fn owner_only_and_open_deposit_policies_reject_unauthorized_underfunded_duplicate_and_squatting() {
    let (bytecode, manifest) = build_storage_policy_program();
    let manifest_bytes = manifest.encode().expect("encode");
    let req = encode_install(&bytecode, &manifest_bytes);

    let mut store = SharedStore::default();
    assert_eq!(
        read_install_policy(&store),
        Ok(InstallPolicyV1::OwnerOnly { owner: None })
    );

    // 1. Default owner-only rejects non-owner even with large deposit (zero writes).
    let attacker = make_caller(b"attacker.near", 10u128.pow(24), 0, 10u128.pow(25));
    assert_eq!(
        handle_install_with_context(&mut store, &attacker, &req),
        Err(HostCode::InstallRejected)
    );
    assert_eq!(store.write_count(), 0);

    // Non-owner cannot change the install policy.
    let open_policy = InstallPolicyV1::OpenDeposit {
        storage_byte_cost: NEAR_STORAGE_BYTE_COST_V1,
        min_balance_buffer: 500 * NEAR_STORAGE_BYTE_COST_V1,
    };
    assert_eq!(
        handle_set_install_policy(&mut store, &attacker, &open_policy.encode()),
        Err(HostCode::InstallRejected)
    );
    assert_eq!(store.write_count(), 0);

    // 2. Owner installs cleanly; identical owner re-install is idempotent (0 new writes);
    //    non-identical manifest for existing program_id is rejected (manifest squatting).
    let owner = make_caller(b"registry.near", 0, 0, 0);
    assert_eq!(
        handle_install_with_context(&mut store, &owner, &req),
        Ok(())
    );
    let writes_after_install = store.write_count();
    assert_eq!(
        handle_install_with_context(&mut store, &owner, &req),
        Ok(())
    );
    assert_eq!(
        store.write_count(),
        writes_after_install,
        "idempotent owner re-install must not rewrite state"
    );

    let mut squatter_manifest = manifest.clone();
    squatter_manifest.rattle_commit = ALT_COMMIT.to_string();
    let squatter_req = encode_install(&bytecode, &squatter_manifest.encode().expect("enc"));
    assert_eq!(
        handle_install_with_context(&mut store, &owner, &squatter_req),
        Err(HostCode::InstallRejected)
    );
    assert_eq!(store.write_count(), writes_after_install);

    // Attempt to upgrade Unproven -> VerifiedSource on existing program_id also rejected.
    let mut inflated = manifest.clone();
    inflated.proof_status = ProofStatus::VerifiedSource;
    inflated.allowed_axiom_profile = AxiomProfile::Empty;
    inflated.axiom_manifest_hash = AXIOM_MANIFEST_EMPTY_HASH_V1;
    inflated.mir_hash = [9u8; 32];
    let inflated_req = encode_install(&bytecode, &inflated.encode().expect("enc"));
    assert_eq!(
        handle_install_with_context(&mut store, &owner, &inflated_req),
        Err(HostCode::InstallRejected)
    );
    assert_eq!(store.write_count(), writes_after_install);

    // 3. Partial/squatted slot (only bytecode or only manifest stored) is rejected.
    let mut partial_store = SharedStore::default();
    store_program(&mut partial_store, &manifest.bytecode_hash, &bytecode).expect("seed");
    assert_eq!(
        handle_install_with_context(&mut partial_store, &owner, &req),
        Err(HostCode::InstallRejected)
    );
    let mut partial_store2 = SharedStore::default();
    store_manifest(
        &mut partial_store2,
        &manifest.bytecode_hash,
        &manifest_bytes,
    )
    .expect("seed");
    assert_eq!(
        handle_install_with_context(&mut partial_store2, &owner, &req),
        Err(HostCode::InstallRejected)
    );

    // 4. OpenDeposit policy: enforces exact rent, balance buffer, and rejects duplicate install.
    let mut open_store = SharedStore::default();
    assert_eq!(
        handle_set_install_policy(&mut open_store, &owner, &open_policy.encode()),
        Ok(())
    );
    let min_deposit = required_install_deposit(
        bytecode.len(),
        manifest_bytes.len(),
        NEAR_STORAGE_BYTE_COST_V1,
    )
    .expect("deposit");
    let install_bytes =
        required_install_storage_bytes(bytecode.len(), manifest_bytes.len(), true).expect("bytes");
    let min_balance =
        u128::from(open_store.usage() + install_bytes + 500) * NEAR_STORAGE_BYTE_COST_V1;
    let writes_before = open_store.write_count();

    // Underfunded by 1 yocto -> rejected, 0 writes.
    let short_caller = make_caller(
        b"bob.near",
        min_deposit - 1,
        open_store.usage(),
        min_balance,
    );
    assert_eq!(
        handle_install_with_context(&mut open_store, &short_caller, &req),
        Err(HostCode::InstallRejected)
    );
    assert_eq!(open_store.write_count(), writes_before);

    // Balance below headroom threshold -> rejected, 0 writes.
    let low_bal = make_caller(
        b"bob.near",
        min_deposit,
        open_store.usage(),
        min_balance - 1,
    );
    assert_eq!(
        handle_install_with_context(&mut open_store, &low_bal, &req),
        Err(HostCode::InstallRejected)
    );
    assert_eq!(open_store.write_count(), writes_before);

    // Funded with rent + 200 bytes surplus guest storage stake -> succeeds!
    let extra = 200 * NEAR_STORAGE_BYTE_COST_V1;
    let funded = make_caller(
        b"bob.near",
        min_deposit + extra,
        open_store.usage(),
        min_balance + extra,
    );
    assert_eq!(
        handle_install_with_context(&mut open_store, &funded, &req),
        Ok(())
    );
    assert_eq!(
        read_program_stake(&open_store, &manifest.bytecode_hash),
        Ok(Some(ProgramStakeRecordV1 {
            covered_bytes: 200,
            used_bytes: 0,
        }))
    );

    // Duplicate install in OpenDeposit mode (even with identical bytes & deposit) is rejected!
    let writes_after = open_store.write_count();
    let dup = make_caller(
        b"carol.near",
        min_deposit + extra,
        open_store.usage(),
        min_balance + extra * 2,
    );
    assert_eq!(
        handle_install_with_context(&mut open_store, &dup, &req),
        Err(HostCode::InstallRejected)
    );
    assert_eq!(open_store.write_count(), writes_after);
}

#[test]
fn runtime_storage_stake_blocks_overrun_before_write_and_storage_remove_releases_stake() {
    let (bytecode, manifest) = build_storage_policy_program();
    let manifest_bytes = manifest.encode().expect("encode");
    let req = encode_install(&bytecode, &manifest_bytes);

    let mut store = SharedStore::default();
    let owner = make_caller(b"registry.near", 0, 0, 0);
    let open_policy = InstallPolicyV1::OpenDeposit {
        storage_byte_cost: NEAR_STORAGE_BYTE_COST_V1,
        min_balance_buffer: 0,
    };
    handle_set_install_policy(&mut store, &owner, &open_policy.encode()).expect("policy");

    // One guest entry with 4-byte key + 8-byte value uses:
    // prefixed key (33 + 4 = 37) + value (8) + overhead (40) = 85 bytes.
    // Fund 120 bytes of covered runtime stake -> fits 1 entry (85 <= 120), blocks 2nd (170 > 120).
    let min_deposit = required_install_deposit(
        bytecode.len(),
        manifest_bytes.len(),
        NEAR_STORAGE_BYTE_COST_V1,
    )
    .expect("deposit");
    let surplus = 120 * NEAR_STORAGE_BYTE_COST_V1;
    let installer = make_caller(
        b"bob.near",
        min_deposit + surplus,
        store.usage(),
        10u128.pow(27),
    );
    handle_install_with_context(&mut store, &installer, &req).expect("install");
    assert_eq!(
        read_program_stake(&store, &manifest.bytecode_hash),
        Ok(Some(ProgramStakeRecordV1 {
            covered_bytes: 120,
            used_bytes: 0,
        }))
    );

    // 1. Write key "k001" -> "abcdefgh" (85 bytes) succeeds and updates persisted stake ledger.
    let write1 = encode_call(manifest.bytecode_hash, SEL_STORAGE_WRITE, b"k001abcdefgh");
    let (backend, receipt) = PolicyReplayBackend::new(&store, 0, false);
    handle_call_with_store(&mut store, backend, &write1, false, 10_000_000).expect("write 1");
    assert!(receipt.borrow().failure.is_none());
    assert_eq!(
        read_program_stake(&store, &manifest.bytecode_hash),
        Ok(Some(ProgramStakeRecordV1 {
            covered_bytes: 120,
            used_bytes: 85,
        }))
    );

    // Read back confirms stored value.
    let mut read1_args = b"k001".to_vec();
    read1_args.resize(64, 0);
    let read1 = encode_call(manifest.bytecode_hash, SEL_STORAGE_READ, &read1_args);
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    let got = handle_call(&store, backend, &read1, false, 10_000_000).expect("read 1");
    assert_eq!(got, b"abcdefgh");

    // 2. Write key "k002" -> "12345678" (+85 bytes => 170 > 120) MUST trap 601 StorageFault
    //    BEFORE calling backend.storage_write!
    let writes_before = store.kv.borrow().storage_writes;
    let write2 = encode_call(manifest.bytecode_hash, SEL_STORAGE_WRITE, b"k00212345678");
    let (backend, receipt) = PolicyReplayBackend::new(&store, 0, false);
    let err = handle_call_with_store(&mut store, backend, &write2, false, 10_000_000).unwrap_err();
    assert_eq!(err, CallFailure::Vm(ErrorCode::StorageFault));
    assert_eq!(
        store.kv.borrow().storage_writes,
        writes_before,
        "uncovered STORAGE_WRITE must fail before host storage_write effect"
    );
    let expected_err = encode_vm_error_message(ErrorCode::StorageFault);
    assert_eq!(
        receipt.borrow().failure.as_deref(),
        Some(&expected_err.0[..expected_err.1])
    );

    // 3. STORAGE_REMOVE("k001") releases the 85 bytes of stake (`used_bytes` returns to 0).
    let rem1 = encode_call(manifest.bytecode_hash, SEL_STORAGE_REMOVE, b"k001");
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    handle_call_with_store(&mut store, backend, &rem1, false, 10_000_000).expect("remove 1");
    assert_eq!(
        read_program_stake(&store, &manifest.bytecode_hash),
        Ok(Some(ProgramStakeRecordV1 {
            covered_bytes: 120,
            used_bytes: 0,
        }))
    );

    // Reading removed key returns absent (empty).
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    let after_rem = handle_call(&store, backend, &read1, false, 10_000_000).expect("read absent");
    assert!(after_rem.is_empty());

    // 4. Now "k002" write succeeds within the released stake!
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    handle_call_with_store(&mut store, backend, &write2, false, 10_000_000)
        .expect("write 2 succeeds after remove");
    assert_eq!(
        read_program_stake(&store, &manifest.bytecode_hash),
        Ok(Some(ProgramStakeRecordV1 {
            covered_bytes: 120,
            used_bytes: 85,
        }))
    );

    // 5. Empty value (`val_len == 0`) is stored as a present empty value, NOT a delete.
    let rem2 = encode_call(manifest.bytecode_hash, SEL_STORAGE_REMOVE, b"k002");
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    handle_call_with_store(&mut store, backend, &rem2, false, 10_000_000).expect("remove 2");

    let empty_write = encode_call(manifest.bytecode_hash, SEL_STORAGE_WRITE, b"k003");
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    handle_call_with_store(&mut store, backend, &empty_write, false, 10_000_000)
        .expect("empty val write");
    let mut read3_args = b"k003".to_vec();
    read3_args.resize(16, 0);
    let read3 = encode_call(manifest.bytecode_hash, SEL_STORAGE_READ, &read3_args);
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    let found_marker = handle_call(&store, backend, &read3, false, 10_000_000).expect("read empty");
    assert_eq!(
        found_marker, b"k",
        "present empty value must return found-empty descriptor (not absent)"
    );
}

#[test]
fn per_call_storage_io_2mib_cap_key_value_caps_deposit_gate_and_view_bounds_hold() {
    let (bytecode, manifest) = build_storage_policy_program();
    let manifest_bytes = manifest.encode().expect("encode");
    let mut store = SharedStore::default();
    let owner = make_caller(b"registry.near", 0, 0, 0);
    handle_install_with_context(
        &mut store,
        &owner,
        &encode_install(&bytecode, &manifest_bytes),
    )
    .expect("install");

    // 1. Per-call cumulative storage I/O <= 2 MiB (below NEAR's 4 MB RecordedStorageExceeded cap).
    // Each 4-byte key STORAGE_READ accounts `4 + 65_536 = 65_540` bytes:
    //   31 reads = 2_031_740 <= 2_097_152 (MAX_STORAGE_IO_BYTES_PER_CALL_V1) -> succeeds.
    //   32 reads = 2_097_280 >  2_097_152 -> traps 501 BadSyscallArgument before 32nd backend read!
    const {
        assert!(31 * (4 + MAX_STORAGE_VALUE_BYTES_V1) <= MAX_STORAGE_IO_BYTES_PER_CALL_V1);
        assert!(32 * (4 + MAX_STORAGE_VALUE_BYTES_V1) > MAX_STORAGE_IO_BYTES_PER_CALL_V1);
    }

    store.kv.borrow_mut().reads = 0;
    let ok_31 = encode_call(manifest.bytecode_hash, SEL_STORAGE_READ_LOOP, &[b'a'; 31]);
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    handle_call(&store, backend, &ok_31, false, 50_000_000).expect("31 reads fit 2 MiB");
    assert_eq!(store.kv.borrow().reads, 31);

    store.kv.borrow_mut().reads = 0;
    let over_32 = encode_call(manifest.bytecode_hash, SEL_STORAGE_READ_LOOP, &[b'a'; 32]);
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    assert_eq!(
        handle_call(&store, backend, &over_32, false, 50_000_000),
        Err(CallFailure::Vm(ErrorCode::BadSyscallArgument))
    );
    assert_eq!(
        store.kv.borrow().reads,
        31,
        "32nd read must be rejected before calling host storage_read"
    );

    // 2. Key/value/read_out caps: empty key (1), key > 1024 (2), value > 64 KiB (3), read out > 64 KiB (4).
    for probe_len in [1usize, 2, 3, 4] {
        let writes_before = store.kv.borrow().storage_writes;
        let reads_before = store.kv.borrow().reads;
        let probe = encode_call(
            manifest.bytecode_hash,
            SEL_STORAGE_CAP_PROBE,
            &vec![b'x'; probe_len],
        );
        let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
        assert_eq!(
            handle_call(&store, backend, &probe, false, 10_000_000),
            Err(CallFailure::Vm(ErrorCode::BadSyscallArgument)),
            "probe {probe_len} must trap 501"
        );
        assert_eq!(store.kv.borrow().storage_writes, writes_before);
        assert_eq!(store.kv.borrow().reads, reads_before);
    }

    // 3. STORAGE_SCAN_RANGE is unsupported in v1 -> 603 UnsupportedHostOperation.
    let scan_req = encode_call(manifest.bytecode_hash, SEL_STORAGE_SCAN, b"pfx");
    let (backend, _) = PolicyReplayBackend::new(&store, 0, false);
    assert_eq!(
        handle_call(&store, backend, &scan_req, false, 10_000_000),
        Err(CallFailure::Vm(ErrorCode::UnsupportedHostOperation))
    );

    // 4. allow_deposit flag: non-payable selector rejects nonzero deposit (705); payable accepts.
    let non_payable = encode_call(manifest.bytecode_hash, SEL_STORAGE_WRITE, b"k001val");
    let (backend, receipt) = PolicyReplayBackend::new(&store, 1, false);
    assert_eq!(
        handle_call(&store, backend, &non_payable, false, 10_000_000),
        Err(CallFailure::Host(HostCode::InstallRejected))
    );
    let expected_705 = encode_host_error_message(HostCode::InstallRejected);
    assert_eq!(
        receipt.borrow().failure.as_deref(),
        Some(&expected_705.0[..expected_705.1])
    );

    let payable = encode_call(manifest.bytecode_hash, SEL_PAYABLE_NOOP, &[]);
    let (backend, receipt) = PolicyReplayBackend::new(&store, 1_000, false);
    assert_eq!(
        handle_call(&store, backend, &payable, false, 10_000_000),
        Ok(Vec::new())
    );
    assert!(receipt.borrow().failure.is_none());

    // 5. View-mode mutation prohibition & zero prepaid_gas / attached_deposit calls.
    for sel in [SEL_VIEW_WRITE, SEL_VIEW_REMOVE] {
        let req = encode_call(manifest.bytecode_hash, sel, b"k001");
        let (backend, receipt) = PolicyReplayBackend::new(&store, 0, true);
        assert_eq!(
            handle_call(&store, backend, &req, true, VIEW_VM_BUDGET_V1),
            Err(CallFailure::Vm(ErrorCode::ReadOnlyMode))
        );
        assert_eq!(receipt.borrow().prepaid_calls, 0);
        assert_eq!(receipt.borrow().deposit_calls, 0);
    }

    // 6. Stored manifest-hash mismatch at call time rejects with 704 ProgramMismatch.
    let mut bad_manifest = manifest.clone();
    bad_manifest.bytecode_hash[0] ^= 0xFF;
    store_manifest(
        &mut store,
        &manifest.bytecode_hash,
        &bad_manifest.encode().expect("enc"),
    )
    .expect("corrupt stored manifest");
    let call_corrupt = encode_call(manifest.bytecode_hash, SEL_PAYABLE_NOOP, &[]);
    let (backend, receipt) = PolicyReplayBackend::new(&store, 0, false);
    assert_eq!(
        handle_call(&store, backend, &call_corrupt, false, 10_000_000),
        Err(CallFailure::Host(HostCode::ProgramMismatch))
    );
    let expected_704 = encode_host_error_message(HostCode::ProgramMismatch);
    assert_eq!(
        receipt.borrow().failure.as_deref(),
        Some(&expected_704.0[..expected_704.1])
    );
}
