//! End-to-end operator workflow test: `rattle-deploy` CLI -> `rattle-near::lifecycle`.
//!
//! Exercises the off-chain deploy CLI (`hash`, `manifest`, `verify`, `dossier`) on
//! the checked-in `lifecycle_lowered.rvm` fixture, then feeds the generated
//! `ContractDeployManifestV1` and `.rvm` container through `rattle-near`'s
//! `handle_validate`, `handle_install`, `handle_program_info`, and
//! `handle_call_result` (both mutable call and read-only view modes).

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

use rattle_near::abi_wire::canonical_bytecode_hash;
use rattle_near::lifecycle::{
    handle_call_result, handle_install, handle_program_info, handle_validate, CallFailure,
};
use rattle_near::near_host::NearHostBackend;
use rattle_near::state_store::StateStore;
use rattle_near::VIEW_VM_BUDGET_V1;
use vm_interp::abi::HostCode;
use vm_spec::manifest::{ContractDeployManifestV1, ProofStatus};
use vm_spec::{ErrorCode, CONTRACT_ABI_VERSION_V1};
use vm_types::{
    AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1,
    READ_CONTEXT_FIELD_BLOCK_HEIGHT, READ_CONTEXT_FIELD_CURRENT_ACCOUNT, READ_CONTEXT_VERSION_V1,
};

const TEST_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

const SEL_CALL_ECHO_LOG: u32 = 0x1122_3344;
const SEL_VIEW_READ_CTX: u32 = 0x4455_6677;
const SEL_VIEW_WRITE_MUTATION: u32 = 0x5566_7788;

const VIEW_CTX_MASK: u64 = READ_CONTEXT_FIELD_BLOCK_HEIGHT | READ_CONTEXT_FIELD_CURRENT_ACCOUNT;

#[derive(Default)]
struct MemoryStore {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
}

impl StateStore for MemoryStore {
    fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, HostCode> {
        Ok(self
            .entries
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .map(|(_, v)| v.clone()))
    }

    fn write(&mut self, key: &[u8], value: &[u8]) -> Result<(), HostCode> {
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
struct MockHostState {
    storage: Vec<(Vec<u8>, Vec<u8>)>,
    storage_writes: u32,
    prepaid_calls: u32,
    context_masks: Vec<u64>,
    logs: Vec<Vec<u8>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
    context: Option<ReadContextV1>,
}

struct MockNearBackend {
    state: Rc<RefCell<MockHostState>>,
    view_mode_guard: bool,
}

impl MockNearBackend {
    fn new(context: ReadContextV1, view_mode_guard: bool) -> (Self, Rc<RefCell<MockHostState>>) {
        let state = Rc::new(RefCell::new(MockHostState {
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

impl NearHostBackend for MockNearBackend {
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
        self.state
            .borrow_mut()
            .storage
            .retain(|(k, _)| k.as_slice() != key);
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

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rattle-near-e2e-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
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

fn encode_info_req(program_id: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
    out.extend_from_slice(&program_id);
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

fn run_rattle_deploy(workspace_root: &Path, args: &[&str]) -> std::process::Output {
    Command::new("cargo")
        .current_dir(workspace_root)
        .args(["run", "--quiet", "-p", "rattle-deploy", "--"])
        .args(args)
        .output()
        .expect("invoke rattle-deploy via cargo run")
}

#[test]
fn deploy_cli_to_near_lifecycle_e2e() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = crate_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let fixture_path = crate_dir.join("tests/fixtures/lifecycle_lowered.rvm");
    let fixture_str = fixture_path.to_str().expect("utf-8 fixture path");
    let bytecode = fs::read(&fixture_path).expect("read lifecycle_lowered.rvm");

    let expected_hash = canonical_bytecode_hash(&bytecode).expect("canonical hash");
    let expected_hash_hex = hex_encode(&expected_hash);

    let dir = temp_dir();
    let manifest_path = dir.join("lifecycle_lowered.manifest");
    let manifest_str = manifest_path.to_str().expect("utf-8 manifest path");

    // 1a. `rattle-deploy hash` computes the canonical bytecode hash.
    let hash_out = run_rattle_deploy(workspace_root, &["hash", fixture_str]);
    assert!(
        hash_out.status.success(),
        "rattle-deploy hash failed: {}",
        String::from_utf8_lossy(&hash_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&hash_out.stdout).trim(),
        expected_hash_hex
    );

    // 1b. `rattle-deploy manifest` emits a canonical ContractDeployManifestV1.
    let manifest_out = run_rattle_deploy(
        workspace_root,
        &[
            "manifest",
            fixture_str,
            manifest_str,
            "--commit",
            TEST_COMMIT,
            "--entry-point",
            "0",
            "--entry-point",
            "1",
            "--entry-point",
            "2",
            "--entry-point",
            "3",
            "--entry-point",
            "4",
            "--entry-point",
            "5",
            "--entry-point",
            "6",
            "--entry-point",
            "7",
            "--entry-point",
            "8",
        ],
    );
    assert!(
        manifest_out.status.success(),
        "rattle-deploy manifest failed: {}",
        String::from_utf8_lossy(&manifest_out.stderr)
    );
    let manifest_bytes = fs::read(&manifest_path).expect("read generated manifest");
    let decoded_manifest =
        ContractDeployManifestV1::decode_valid(&manifest_bytes).expect("manifest decodes");
    assert_eq!(decoded_manifest.bytecode_hash, expected_hash);
    assert_eq!(
        decoded_manifest.entry_points,
        vec![0, 1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(decoded_manifest.proof_status, ProofStatus::Unproven);

    // 1c. `rattle-deploy verify` confirms the artifact and manifest agree.
    let verify_out = run_rattle_deploy(workspace_root, &["verify", fixture_str, manifest_str]);
    assert!(
        verify_out.status.success(),
        "rattle-deploy verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(verify_stdout.contains("ok"));
    assert!(verify_stdout.contains(&expected_hash_hex));

    // 1d. `rattle-deploy dossier` renders the operator attestation dossier.
    let source_hash_hex = "ab".repeat(32);
    let dossier_out = run_rattle_deploy(
        workspace_root,
        &[
            "dossier",
            fixture_str,
            manifest_str,
            "--program",
            "lifecycle_lowered",
            "--source-hash",
            &source_hash_hex,
            "--theorem",
            "main.ensures",
        ],
    );
    assert!(
        dossier_out.status.success(),
        "rattle-deploy dossier failed: {}",
        String::from_utf8_lossy(&dossier_out.stderr)
    );
    let dossier_stdout = String::from_utf8_lossy(&dossier_out.stdout);
    assert!(dossier_stdout.contains("program:        lifecycle_lowered"));
    assert!(dossier_stdout.contains("proof_status:   Unproven"));
    assert!(dossier_stdout.contains(&expected_hash_hex));

    // 2a. Feed `.rvm` + generated manifest into `handle_validate` and `handle_install`.
    let install_req = encode_install_req(&bytecode, &manifest_bytes);
    assert_eq!(handle_validate(&install_req), Ok(()));

    let mut store = MemoryStore::default();
    assert_eq!(handle_install(&mut store, &install_req), Ok(()));

    // 2b. `handle_program_info` returns the installed manifest.
    let info_req = encode_info_req(expected_hash);
    let info_manifest = handle_program_info(&store, &info_req).expect("program info");
    assert_eq!(info_manifest, decoded_manifest);

    // 2c. Mutable call via `handle_call_result` echoes input and emits a log frame.
    let payload = b"deploy-to-near-e2e";
    let call_req = encode_call_req(expected_hash, SEL_CALL_ECHO_LOG, payload);
    let (backend, state) = MockNearBackend::new(sample_context(), false);
    let call_result =
        handle_call_result(&store, backend, &call_req, false, 5_000_000).expect("echo call");
    assert_eq!(call_result.returned, payload);
    assert_eq!(call_result.change_set.logs.len(), 1);
    assert_eq!(state.borrow().returned.as_deref(), Some(payload.as_slice()));
    assert_eq!(state.borrow().logs.len(), 1);

    // 2d. View call via `handle_call_result(..., view_mode = true, VIEW_VM_BUDGET_V1)`
    // reads allowed context without touching `prepaid_gas`.
    let view_args = vec![0u8; 128];
    let view_req = encode_call_req(expected_hash, SEL_VIEW_READ_CTX, &view_args);
    let (backend, state) = MockNearBackend::new(sample_context(), true);
    let view_result =
        handle_call_result(&store, backend, &view_req, true, VIEW_VM_BUDGET_V1).expect("view call");
    assert_eq!(state.borrow().prepaid_calls, 0);
    assert_eq!(state.borrow().context_masks, vec![VIEW_CTX_MASK]);
    let mut expected_ctx_buf = [0u8; 512];
    let expected_ctx_len = sample_context()
        .encode_selected(VIEW_CTX_MASK, &mut expected_ctx_buf)
        .expect("encode view context");
    assert_eq!(view_result.returned, expected_ctx_buf[..expected_ctx_len]);

    // 2e. View call attempting storage mutation traps `ReadOnlyMode` (503).
    let view_mut_req = encode_call_req(expected_hash, SEL_VIEW_WRITE_MUTATION, b"k123");
    let (backend, state) = MockNearBackend::new(sample_context(), true);
    let err = handle_call_result(&store, backend, &view_mut_req, true, VIEW_VM_BUDGET_V1)
        .expect_err("view mutation must trap");
    assert_eq!(err, CallFailure::Vm(ErrorCode::ReadOnlyMode));
    assert_eq!(state.borrow().prepaid_calls, 0);
    assert_eq!(state.borrow().storage_writes, 0);

    let _ = fs::remove_dir_all(&dir);
}
