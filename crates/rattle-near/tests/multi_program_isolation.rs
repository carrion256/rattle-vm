//! Multi-program isolation and cross-call storage persistence tests for a
//! single `rattle-near` contract.
//!
//! Verifies:
//! 1. Installing two distinct `.rvm` programs (Program A and Program B) into
//!    the same `StateStore`.
//! 2. Cross-call `STORAGE_WRITE` persistence for Program A, invisibility to
//!    Program B's `STORAGE_READ` on the same logical key, and immunity to
//!    Program B's `STORAGE_REMOVE` and `STORAGE_WRITE` on that key.
//! 3. Independent `program_info` manifests and independent `storage_stake`
//!    ledgers (exhausting Program A's stake does not block Program B).

use std::cell::RefCell;
use std::rc::Rc;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    BinaryOp, Entry, Function, Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Rvalue,
    Statement, TargetProfile, Ty,
};
use rattle_near::abi_wire::canonical_bytecode_hash;
use rattle_near::lifecycle::{
    handle_call_with_store, handle_install, handle_install_with_context, handle_program_info,
    handle_set_install_policy, CallFailure,
};
use rattle_near::near_host::NearHostBackend;
use rattle_near::policy::{
    required_install_deposit, InstallCallerContext, InstallPolicyV1, NEAR_STORAGE_BYTE_COST_V1,
    STORAGE_RECORD_OVERHEAD_BYTES_V1,
};
use rattle_near::state_store::{read_program_stake, StateStore};
use rattle_near::storage_keys::guest_storage_key;
use vm_interp::abi::HostCode;
use vm_spec::bytecode::ExportEntry;
use vm_spec::manifest::ContractDeployManifestV1;
use vm_spec::{ErrorCode, CONTRACT_ABI_VERSION_V1};
use vm_types::{AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_VERSION_V1};

const COMMIT_A: &str = "1111111111111111111111111111111111111111";
const COMMIT_B: &str = "2222222222222222222222222222222222222222";

const SEL_WRITE: u32 = 0x1001;
const SEL_READ: u32 = 0x1002;
const SEL_REMOVE: u32 = 0x1003;

const CALL_BUDGET: Gas = 1_000_000;

/// Single-contract KV store shared by `StateStore` and `NearHostBackend`.
#[derive(Default)]
struct SharedKv {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    storage_usage: u64,
}

impl SharedKv {
    fn entry_bytes(key: &[u8], val: &[u8]) -> u64 {
        key.len() as u64 + val.len() as u64 + STORAGE_RECORD_OVERHEAD_BYTES_V1
    }

    fn read_kv(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.entries
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .map(|(_, v)| v.clone())
    }

    fn write_kv(&mut self, key: &[u8], value: &[u8]) {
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
}

#[derive(Clone, Default)]
struct SharedStore {
    kv: Rc<RefCell<SharedKv>>,
}

impl SharedStore {
    fn usage(&self) -> u64 {
        self.kv.borrow().storage_usage
    }

    fn raw_read(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.kv.borrow().read_kv(key)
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

struct IsolationBackend {
    kv: Rc<RefCell<SharedKv>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
}

impl IsolationBackend {
    fn new(store: &SharedStore) -> Self {
        Self {
            kv: store.kv.clone(),
            returned: None,
            failure: None,
        }
    }
}

impl NearHostBackend for IsolationBackend {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        Ok(300_000_000_000_000)
    }

    fn attached_deposit(&mut self) -> Result<u128, HostCode> {
        Ok(0)
    }

    fn storage_usage_bytes(&mut self) -> Option<u64> {
        Some(self.kv.borrow().storage_usage)
    }

    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        match self.kv.borrow().read_kv(key) {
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
        self.kv.borrow_mut().write_kv(key, value);
        Ok(())
    }

    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
        self.kv.borrow_mut().remove_kv(key);
        Ok(())
    }

    fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
        Ok(ReadContextV1 {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: AccountIdV1::from_bytes(b"alice.near").expect("alice"),
            signer_account_id: AccountIdV1::from_bytes(b"alice.near").expect("alice"),
            attached_deposit: 0,
            block_height: 100,
            block_timestamp: 1_700_000_000,
            block_index: 100,
            epoch_height: 1,
            random_seed: [0u8; 32],
            current_account_id: AccountIdV1::from_bytes(b"registry.near").expect("registry"),
            storage_usage: self.kv.borrow().storage_usage,
            account_balance: 100_000_000_000_000_000_000_000_000,
        })
    }

    fn log_utf8(&mut self, _bytes: &[u8]) {}

    fn value_return(&mut self, bytes: &[u8]) {
        self.returned = Some(bytes.to_vec());
    }

    fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode {
        self.failure = Some(bytes.to_vec());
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

/// Build a valid storage-capable `.rvm` program parameterized by `variant_tag`
/// (so Program A and Program B have distinct bytecode and `program_id`s) and
/// `source_commit` (so their manifests are distinct).
///
/// Exports:
/// - `SEL_WRITE`:  args = `key[4] || value[..]` -> writes `key -> value`, returns empty
/// - `SEL_READ`:   args = `key[4] || out_buf[..]` -> reads `key` into `out_buf`, returns value bytes (empty if absent)
/// - `SEL_REMOVE`: args = `key[4]` -> removes `key`, returns empty
fn build_storage_program(
    variant_tag: u64,
    source_commit: &str,
) -> (Vec<u8>, ContractDeployManifestV1) {
    let fn_write = raw_fn(
        1,
        "a_write",
        vec![
            Ty::Int(IntTy::U32), // 2: val_ptr = ptr + 4
            Ty::Int(IntTy::U32), // 3: val_len = len - 4
            Ty::Int(IntTy::U64), // 4: syscall result
            Ty::Int(IntTy::U64), // 5: variant discriminator
        ],
        vec![
            Statement::Assign(
                5,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U64), variant_tag)),
            ),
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

    let fn_read = raw_fn(
        2,
        "b_read",
        vec![
            Ty::Int(IntTy::U32), // 2: out_ptr = ptr + 4
            Ty::Int(IntTy::U32), // 3: out_cap = len - 4
            Ty::Int(IntTy::U64), // 4: raw read descriptor
            Ty::Bool,            // 5: is_absent
            Ty::Int(IntTy::U64), // 6: actual_len
            Ty::Int(IntTy::U64), // 7: out_ptr_u64
            Ty::Int(IntTy::U64), // 8: shifted_len
            Ty::Int(IntTy::U64), // 9: packed return desc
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
                    Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                    vec![
                        Operand::Copy(0),
                        Operand::Constant(Ty::Int(IntTy::U32), 4),
                        Operand::Copy(2),
                        Operand::Copy(3),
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
                vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0))],
                Vec::new(),
            ),
            Statement::Assign(
                6,
                Rvalue::Binary(
                    BinaryOp::BitAnd,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U64), 0xFFFF_FFFF),
                ),
            ),
            Statement::Assign(
                7,
                Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(2)),
            ),
            Statement::Assign(
                8,
                Rvalue::Binary(
                    BinaryOp::Shl(Mode::Wrapping),
                    Ty::Int(IntTy::U64),
                    Operand::Copy(6),
                    Operand::Constant(Ty::Int(IntTy::U64), 32),
                ),
            ),
            Statement::Assign(
                9,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(7),
                    Operand::Copy(8),
                ),
            ),
            Statement::Return(Operand::Copy(9)),
        ],
    );

    let fn_remove = raw_fn(
        3,
        "c_remove",
        vec![Ty::Int(IntTy::U64)],
        vec![
            Statement::Assign(
                2,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_remove".to_vec()),
                    vec![Operand::Copy(0), Operand::Constant(Ty::Int(IntTy::U32), 4)],
                ),
            ),
            Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ],
    );

    let program = MirProgram {
        functions: vec![fn_write, fn_read, fn_remove],
        declarations: Vec::new(),
        roots: vec![1, 2, 3],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("lower storage program");
    lowered.image.exports = vec![
        ExportEntry {
            selector_id: SEL_WRITE,
            func_idx: 0,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_READ,
            func_idx: 1,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_REMOVE,
            func_idx: 2,
            flags: 0,
        },
    ];

    let bytecode = lowered.encode();
    vm_interp::validate_bytecode_manifest_free(&bytecode).expect("validates");
    let bytecode_hash = canonical_bytecode_hash(&bytecode).expect("canonical bytecode hash");
    let manifest = ContractDeployManifestV1 {
        rattle_commit: source_commit.to_string(),
        mir_encoding: 1,
        bytecode_hash,
        entry_points: lowered.image.exports.iter().map(|e| e.func_idx).collect(),
        ..ContractDeployManifestV1::default()
    };
    (bytecode, manifest)
}

fn encode_install_request(bytecode: &[u8], manifest: &ContractDeployManifestV1) -> Vec<u8> {
    let manifest_bytes = manifest.encode().expect("encode manifest");
    let mut out = Vec::with_capacity(12 + bytecode.len() + manifest_bytes.len());
    out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
    out.extend_from_slice(&(bytecode.len() as u32).to_le_bytes());
    out.extend_from_slice(bytecode);
    out.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&manifest_bytes);
    out
}

fn encode_call_request(program_id: &[u8; 32], selector: u32, args: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32 + 4 + 4 + args.len());
    out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
    out.extend_from_slice(program_id);
    out.extend_from_slice(&selector.to_le_bytes());
    out.extend_from_slice(&(args.len() as u32).to_le_bytes());
    out.extend_from_slice(args);
    out
}

fn encode_program_info_request(program_id: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 32);
    out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
    out.extend_from_slice(program_id);
    out
}

fn call_write(
    store: &mut SharedStore,
    program_id: &[u8; 32],
    key: &[u8; 4],
    value: &[u8],
) -> Result<Vec<u8>, CallFailure> {
    let mut args = Vec::with_capacity(4 + value.len());
    args.extend_from_slice(key);
    args.extend_from_slice(value);
    let req = encode_call_request(program_id, SEL_WRITE, &args);
    let backend = IsolationBackend::new(store);
    handle_call_with_store(store, backend, &req, false, CALL_BUDGET)
}

fn call_read(
    store: &mut SharedStore,
    program_id: &[u8; 32],
    key: &[u8; 4],
    buf_cap: usize,
) -> Result<Vec<u8>, CallFailure> {
    let mut args = Vec::with_capacity(4 + buf_cap);
    args.extend_from_slice(key);
    args.resize(4 + buf_cap, 0);
    let req = encode_call_request(program_id, SEL_READ, &args);
    let backend = IsolationBackend::new(store);
    handle_call_with_store(store, backend, &req, false, CALL_BUDGET)
}

fn call_remove(
    store: &mut SharedStore,
    program_id: &[u8; 32],
    key: &[u8; 4],
) -> Result<Vec<u8>, CallFailure> {
    let req = encode_call_request(program_id, SEL_REMOVE, key);
    let backend = IsolationBackend::new(store);
    handle_call_with_store(store, backend, &req, false, CALL_BUDGET)
}

#[test]
fn multi_program_storage_persistence_and_isolation() {
    let (bytecode_a, manifest_a) = build_storage_program(0xAAAA, COMMIT_A);
    let (bytecode_b, manifest_b) = build_storage_program(0xBBBB, COMMIT_B);
    let pid_a = manifest_a.bytecode_hash;
    let pid_b = manifest_b.bytecode_hash;
    assert_ne!(
        pid_a, pid_b,
        "Program A and Program B must have distinct program_ids"
    );

    let mut store = SharedStore::default();
    handle_install(
        &mut store,
        &encode_install_request(&bytecode_a, &manifest_a),
    )
    .expect("install Program A");
    handle_install(
        &mut store,
        &encode_install_request(&bytecode_b, &manifest_b),
    )
    .expect("install Program B");

    let logical_key = b"acct";

    // 1. Program A writes a value; a subsequent call to Program A reads it back.
    call_write(&mut store, &pid_a, logical_key, b"alpha-v1").expect("Program A write");
    let read_a_1 = call_read(&mut store, &pid_a, logical_key, 32).expect("Program A read");
    assert_eq!(read_a_1, b"alpha-v1");

    // 2. Program B reading the same logical key sees nothing.
    let read_b_1 = call_read(&mut store, &pid_b, logical_key, 32).expect("Program B read");
    assert!(
        read_b_1.is_empty(),
        "Program A's storage must be invisible to Program B"
    );

    // 3. Program B attempting to remove the same logical key does not affect Program A.
    call_remove(&mut store, &pid_b, logical_key).expect("Program B remove");
    let read_a_2 =
        call_read(&mut store, &pid_a, logical_key, 32).expect("Program A read after B remove");
    assert_eq!(read_a_2, b"alpha-v1");

    // 4. Program B writing the same logical key writes only to its own namespace.
    call_write(&mut store, &pid_b, logical_key, b"beta-v1").expect("Program B write");
    let read_b_2 =
        call_read(&mut store, &pid_b, logical_key, 32).expect("Program B read own value");
    assert_eq!(read_b_2, b"beta-v1");
    let read_a_3 =
        call_read(&mut store, &pid_a, logical_key, 32).expect("Program A read after B write");
    assert_eq!(read_a_3, b"alpha-v1");

    // 5. Underlying storage keys are strictly separated by `0x01 || program_id || guest_key`.
    assert_eq!(
        store.raw_read(&guest_storage_key(&pid_a, logical_key)),
        Some(b"alpha-v1".to_vec())
    );
    assert_eq!(
        store.raw_read(&guest_storage_key(&pid_b, logical_key)),
        Some(b"beta-v1".to_vec())
    );
}

#[test]
fn multi_program_independent_manifests_and_storage_stake_ledgers() {
    let (bytecode_a, manifest_a) = build_storage_program(0x1111, COMMIT_A);
    let (bytecode_b, manifest_b) = build_storage_program(0x2222, COMMIT_B);
    let pid_a = manifest_a.bytecode_hash;
    let pid_b = manifest_b.bytecode_hash;
    assert_ne!(pid_a, pid_b);

    let mut store = SharedStore::default();
    let owner = InstallCallerContext::self_owner();
    let policy = InstallPolicyV1::OpenDeposit {
        storage_byte_cost: NEAR_STORAGE_BYTE_COST_V1,
        min_balance_buffer: 0,
    };
    handle_set_install_policy(&mut store, &owner, &policy.encode())
        .expect("switch to OpenDeposit policy");

    let registry = AccountIdV1::from_bytes(b"registry.near").expect("registry");
    let deployer_a = AccountIdV1::from_bytes(b"alice.near").expect("alice");
    let deployer_b = AccountIdV1::from_bytes(b"bob.near").expect("bob");

    // Program A gets 100 bytes of runtime storage-stake headroom.
    // One entry with 4-byte key + 8-byte value + 33-byte prefix + 40-byte overhead = 85 bytes.
    // A second entry of 4-byte key + 16-byte value + 33 + 40 = 93 bytes exceeds 100 bytes.
    let manifest_a_bytes = manifest_a.encode().expect("encode manifest A");
    let base_dep_a = required_install_deposit(
        bytecode_a.len(),
        manifest_a_bytes.len(),
        NEAR_STORAGE_BYTE_COST_V1,
    )
    .expect("base deposit A");
    let extra_bytes_a: u64 = 100;
    let dep_a = base_dep_a + u128::from(extra_bytes_a) * NEAR_STORAGE_BYTE_COST_V1;
    let caller_a = InstallCallerContext {
        current_account_id: registry,
        predecessor_account_id: deployer_a,
        attached_deposit: dep_a,
        storage_usage: store.usage(),
        account_balance: dep_a * 10,
    };
    handle_install_with_context(
        &mut store,
        &caller_a,
        &encode_install_request(&bytecode_a, &manifest_a),
    )
    .expect("install Program A under OpenDeposit");

    // Program B gets 256 bytes of runtime storage-stake headroom.
    let manifest_b_bytes = manifest_b.encode().expect("encode manifest B");
    let base_dep_b = required_install_deposit(
        bytecode_b.len(),
        manifest_b_bytes.len(),
        NEAR_STORAGE_BYTE_COST_V1,
    )
    .expect("base deposit B");
    let extra_bytes_b: u64 = 256;
    let dep_b = base_dep_b + u128::from(extra_bytes_b) * NEAR_STORAGE_BYTE_COST_V1;
    let caller_b = InstallCallerContext {
        current_account_id: registry,
        predecessor_account_id: deployer_b,
        attached_deposit: dep_b,
        storage_usage: store.usage(),
        account_balance: dep_a * 10 + dep_b * 10,
    };
    handle_install_with_context(
        &mut store,
        &caller_b,
        &encode_install_request(&bytecode_b, &manifest_b),
    )
    .expect("install Program B under OpenDeposit");

    // 1. Independent `program_info` manifests.
    let info_a =
        handle_program_info(&store, &encode_program_info_request(&pid_a)).expect("program_info A");
    let info_b =
        handle_program_info(&store, &encode_program_info_request(&pid_b)).expect("program_info B");
    assert_eq!(info_a, manifest_a);
    assert_eq!(info_b, manifest_b);
    assert_ne!(info_a.bytecode_hash, info_b.bytecode_hash);
    assert_ne!(info_a.rattle_commit, info_b.rattle_commit);

    // 2. Independent initial `storage_stake` ledgers.
    let stake_a_init = read_program_stake(&store, &pid_a)
        .expect("read stake A")
        .expect("stake A present");
    let stake_b_init = read_program_stake(&store, &pid_b)
        .expect("read stake B")
        .expect("stake B present");
    assert_eq!(stake_a_init.covered_bytes, extra_bytes_a);
    assert_eq!(stake_a_init.used_bytes, 0);
    assert_eq!(stake_b_init.covered_bytes, extra_bytes_b);
    assert_eq!(stake_b_init.used_bytes, 0);

    // 3. Program A consumes most of its stake on key1 (85 bytes <= 100).
    call_write(&mut store, &pid_a, b"key1", b"12345678").expect("Program A first write fits");
    let stake_a_after_1 = read_program_stake(&store, &pid_a)
        .expect("read stake A")
        .expect("stake A present");
    assert!(stake_a_after_1.used_bytes > 0);
    assert!(stake_a_after_1.used_bytes <= stake_a_after_1.covered_bytes);
    let stake_b_untouched = read_program_stake(&store, &pid_b)
        .expect("read stake B")
        .expect("stake B present");
    assert_eq!(stake_b_untouched.used_bytes, 0);

    // 4. Program A exhausts its stake on key2 -> StorageFault.
    let err = call_write(&mut store, &pid_a, b"key2", b"0123456789abcdef")
        .expect_err("Program A second write must exceed stake");
    assert_eq!(err, CallFailure::Vm(ErrorCode::StorageFault));

    // Program A's stake ledger is unchanged after the failed call.
    let stake_a_after_fail = read_program_stake(&store, &pid_a)
        .expect("read stake A")
        .expect("stake A present");
    assert_eq!(stake_a_after_fail, stake_a_after_1);

    // 5. Exhausting Program A's stake does not block Program B.
    call_write(&mut store, &pid_b, b"key2", b"0123456789abcdef")
        .expect("Program B write succeeds despite Program A stake exhaustion");
    let read_b = call_read(&mut store, &pid_b, b"key2", 32).expect("Program B read");
    assert_eq!(read_b, b"0123456789abcdef");

    let stake_b_after = read_program_stake(&store, &pid_b)
        .expect("read stake B")
        .expect("stake B present");
    assert!(stake_b_after.used_bytes > 0);
    assert!(stake_b_after.used_bytes <= stake_b_after.covered_bytes);
}
