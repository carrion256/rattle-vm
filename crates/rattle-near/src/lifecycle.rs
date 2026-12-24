//! State-mode NEAR entrypoint lifecycle (install/call/view/info).

use alloc::vec::Vec;
use vm_exec_core::ExitReason;
use vm_interp::abi::HostCode;
use vm_interp::{Interpreter, RunError};
use vm_spec::limits::ResourceLimits;
use vm_spec::manifest::ContractDeployManifestV1;
use vm_types::Gas;

use crate::abi_wire::{
    copy_return_bytes_from_guest, CallRequestV1, InstallRequestV1, ProgramInfoRequestV1,
    ReturnCopyError,
};
use crate::dispatch::resolve_call_target;
use crate::near_host::{HostChangeSetV1, NearHost, NearHostBackend};
use crate::policy::{InstallCallerContext, InstallPolicyV1};
use crate::state_store::{
    load_installed_program, read_install_policy, read_manifest, read_program, read_program_stake,
    store_install_policy, store_program_and_manifest, store_program_stake, StateStore,
};

/// Result of a finished call/view: the VM error code when the guest failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallFailure {
    /// Host/ABI failure (7xx) already finished via `finish_host_failure`.
    Host(HostCode),
    /// Guest VM fault (1xx-6xx) already finished via `finish_vm_failure`.
    Vm(vm_spec::ErrorCode),
}

/// Validate an install request without persisting anything.
pub fn handle_validate(input: &[u8]) -> Result<(), HostCode> {
    InstallRequestV1::decode(input)?.validate()
}

/// Update the contract's install policy (`0x00 || 0xFE || "install_policy"`).
/// Strictly owner-only under the currently active policy.
pub fn handle_set_install_policy<S: StateStore>(
    store: &mut S,
    caller: &InstallCallerContext,
    input: &[u8],
) -> Result<(), HostCode> {
    let current = read_install_policy(store)?;
    if !current.is_owner(caller) {
        return Err(HostCode::InstallRejected);
    }
    let next = InstallPolicyV1::decode(input)?;
    store_install_policy(store, &next)
}

/// Install a program after policy, deposit/rent, request/manifest/hash,
/// canonical `vm-validate`, and duplicate/squatting/manifest-mismatch checks.
pub fn handle_install_with_context<S: StateStore>(
    store: &mut S,
    caller: &InstallCallerContext,
    input: &[u8],
) -> Result<(), HostCode> {
    let req = InstallRequestV1::decode(input)?;
    let policy = read_install_policy(store)?;
    let admission = policy.check_install(caller, req.bytecode.len(), req.manifest.len())?;
    req.validate()?;
    let manifest = ContractDeployManifestV1::decode_valid(req.manifest)
        .map_err(|_| HostCode::InstallRejected)?;
    let program_id = manifest.bytecode_hash;
    match (
        read_manifest(store, &program_id)?,
        read_program(store, &program_id)?,
    ) {
        (Some(existing_manifest), Some(existing_bytecode)) => {
            if existing_manifest.as_slice() != req.manifest
                || existing_bytecode.as_slice() != req.bytecode
            {
                return Err(HostCode::InstallRejected);
            }
            if matches!(policy, InstallPolicyV1::OpenDeposit { .. }) {
                return Err(HostCode::InstallRejected);
            }
            return Ok(());
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(HostCode::InstallRejected);
        }
        (None, None) => {}
    }
    store_program_and_manifest(store, &program_id, req.bytecode, req.manifest)?;
    if let Some(stake) = admission.runtime_stake {
        store_program_stake(store, &program_id, &stake)?;
    }
    Ok(())
}

/// Install a program as the default self-owner caller (for host unit callers).
pub fn handle_install<S: StateStore>(store: &mut S, input: &[u8]) -> Result<(), HostCode> {
    handle_install_with_context(store, &InstallCallerContext::self_owner(), input)
}

/// Program info metadata for a stored program.
pub fn handle_program_info<S: StateStore>(
    store: &S,
    input: &[u8],
) -> Result<ContractDeployManifestV1, HostCode> {
    let req = ProgramInfoRequestV1::decode(input)?;
    let manifest_bytes = read_manifest(store, &req.program_id)?.ok_or(HostCode::UnknownProgram)?;
    ContractDeployManifestV1::decode_valid(&manifest_bytes).map_err(|_| HostCode::ProgramMismatch)
}

/// A successful call at the host boundary: the return bytes plus the
/// transaction-scoped storage/log/stake change set applied by the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallResultV1 {
    pub returned: Vec<u8>,
    pub change_set: HostChangeSetV1,
}

struct CompletedCall<B: NearHostBackend> {
    host: NearHost<B>,
    program_id: [u8; 32],
    bytes: Vec<u8>,
    change_set: HostChangeSetV1,
}

/// Execute a call/view request against a read-only store handle; always
/// finishes through the NEAR backend.
pub fn handle_call<S: StateStore, B: NearHostBackend>(
    store: &S,
    backend: B,
    input: &[u8],
    view_mode: bool,
    budget: Gas,
) -> Result<Vec<u8>, CallFailure> {
    Ok(handle_call_result(store, backend, input, view_mode, budget)?.returned)
}

/// Execute a call/view request and return its typed change set alongside the
/// return bytes. The host applies storage changes atomically here.
pub fn handle_call_result<S: StateStore, B: NearHostBackend>(
    store: &S,
    backend: B,
    input: &[u8],
    view_mode: bool,
    budget: Gas,
) -> Result<CallResultV1, CallFailure> {
    let loaded = load_call_context(store, backend, input, view_mode, budget)?;
    let mut done = run_loaded_call(loaded)?;
    let mut change_set = done.change_set;
    if let Err(code) = done.host.commit_storage_changes(&mut change_set) {
        done.host.finish_vm_failure(code);
        return Err(CallFailure::Vm(code));
    }
    let returned = done.bytes;
    done.host.finish_change_set(&change_set);
    Ok(CallResultV1 {
        returned,
        change_set,
    })
}

/// Execute a mutable call request and persist any updated per-program
/// storage-stake ledger before emitting logs/value_return. Storage writes and
/// the stake record belong to the same transaction; host failure rolls the
/// whole transaction back at the NEAR boundary.
pub fn handle_call_with_store<S: StateStore, B: NearHostBackend>(
    store: &mut S,
    backend: B,
    input: &[u8],
    view_mode: bool,
    budget: Gas,
) -> Result<Vec<u8>, CallFailure> {
    Ok(handle_call_result_with_store(store, backend, input, view_mode, budget)?.returned)
}

/// Mutable-store variant that returns the applied `CallResultV1` change set.
pub fn handle_call_result_with_store<S: StateStore, B: NearHostBackend>(
    store: &mut S,
    backend: B,
    input: &[u8],
    view_mode: bool,
    budget: Gas,
) -> Result<CallResultV1, CallFailure> {
    let loaded = load_call_context(&*store, backend, input, view_mode, budget)?;
    let mut done = run_loaded_call(loaded)?;
    let mut change_set = done.change_set;
    if let Err(code) = done.host.commit_storage_changes(&mut change_set) {
        done.host.finish_vm_failure(code);
        return Err(CallFailure::Vm(code));
    }
    if let Some(updated) = change_set.storage_stake {
        if let Err(code) = store_program_stake(store, &done.program_id, &updated) {
            done.host.finish_host_failure(code);
            return Err(CallFailure::Host(code));
        }
    }
    let returned = done.bytes;
    done.host.finish_change_set(&change_set);
    Ok(CallResultV1 {
        returned,
        change_set,
    })
}

struct LoadedCall<B: NearHostBackend> {
    host: NearHost<B>,
    program_id: [u8; 32],
    interp: Interpreter,
}

fn load_call_context<S: StateStore, B: NearHostBackend>(
    store: &S,
    backend: B,
    input: &[u8],
    view_mode: bool,
    budget: Gas,
) -> Result<LoadedCall<B>, CallFailure> {
    let req = match CallRequestV1::decode(input) {
        Ok(req) => req,
        Err(code) => {
            let mut host = NearHost::new(backend, [0u8; 32], view_mode);
            host.finish_host_failure(code);
            return Err(CallFailure::Host(code));
        }
    };
    let mut host = NearHost::new(backend, req.program_id, view_mode);
    if req.program_id == [0u8; 32] {
        let code = HostCode::UnknownProgram;
        host.finish_host_failure(code);
        return Err(CallFailure::Host(code));
    }
    let (bytecode, manifest_bytes) = match load_installed_program(store, &req.program_id) {
        Ok(pair) => pair,
        Err(code) => {
            host.finish_host_failure(code);
            return Err(CallFailure::Host(code));
        }
    };
    let manifest = match ContractDeployManifestV1::decode_valid(&manifest_bytes) {
        Ok(m) => m,
        Err(_) => {
            let code = HostCode::ProgramMismatch;
            host.finish_host_failure(code);
            return Err(CallFailure::Host(code));
        }
    };
    if manifest.bytecode_hash != req.program_id
        || vm_interp::validate_manifest_fields(&manifest).is_err()
    {
        let code = HostCode::ProgramMismatch;
        host.finish_host_failure(code);
        return Err(CallFailure::Host(code));
    }
    let target = match resolve_call_target(&bytecode, &manifest, req.entry_selector, view_mode) {
        Ok(target) => target,
        Err(code) => {
            host.finish_host_failure(code);
            return Err(CallFailure::Host(code));
        }
    };
    if !view_mode && !target.entry.allow_deposit() {
        let deposit = match host.backend_mut().attached_deposit() {
            Ok(d) => d,
            Err(code) => {
                host.finish_host_failure(code);
                return Err(CallFailure::Host(code));
            }
        };
        if deposit > 0 {
            let code = HostCode::InstallRejected;
            host.finish_host_failure(code);
            return Err(CallFailure::Host(code));
        }
    }
    if !view_mode {
        match read_program_stake(store, &req.program_id) {
            Ok(Some(stake)) => host.set_storage_stake(stake),
            Ok(None) => {}
            Err(code) => {
                host.finish_host_failure(code);
                return Err(CallFailure::Host(code));
            }
        }
    }
    let limits = ResourceLimits::default_limits();
    let memory_size = match u32::try_from(limits.max_memory_bytes) {
        Ok(size) => size,
        Err(_) => {
            let code = HostCode::UnsupportedOperation;
            host.finish_host_failure(code);
            return Err(CallFailure::Host(code));
        }
    };
    let loaded = if target.param_count == 2 {
        match Interpreter::new_with_entry(
            &bytecode,
            memory_size,
            budget,
            target.entry.func_idx,
            req.args,
        ) {
            Ok(interp) => Ok(interp),
            Err(err)
                if matches!(
                    err.code(),
                    vm_spec::ErrorCode::InvalidOperand | vm_spec::ErrorCode::HeapOverflow
                ) =>
            {
                let code = HostCode::BadEntryArgs;
                host.finish_host_failure(code);
                return Err(CallFailure::Host(code));
            }
            Err(err) => Err(err),
        }
    } else if target.param_count == 0 && req.args.is_empty() && target.entry.func_idx == 0 {
        // Phase 0 zero-arg smoke fixture (`return42.rvm`) compatibility.
        Interpreter::new(&bytecode, memory_size, budget)
    } else {
        let code = HostCode::BadEntryArgs;
        host.finish_host_failure(code);
        return Err(CallFailure::Host(code));
    };
    let interp = match loaded {
        Ok(interp) => interp,
        Err(err) => {
            let code = err.code();
            host.finish_vm_failure(code);
            return Err(CallFailure::Vm(code));
        }
    };
    Ok(LoadedCall {
        host,
        program_id: req.program_id,
        interp,
    })
}

fn run_loaded_call<B: NearHostBackend>(
    loaded: LoadedCall<B>,
) -> Result<CompletedCall<B>, CallFailure> {
    let LoadedCall {
        mut host,
        program_id,
        mut interp,
    } = loaded;
    match interp.run(&mut host, u64::MAX) {
        Ok(ExitReason::Return(descriptor)) => {
            match copy_return_bytes_from_guest(descriptor, &interp.memory) {
                Ok(bytes) => {
                    let change_set = host.take_change_set(&bytes);
                    Ok(CompletedCall {
                        host,
                        program_id,
                        bytes,
                        change_set,
                    })
                }
                Err(ReturnCopyError::Host(h)) => {
                    host.finish_host_failure(h);
                    Err(CallFailure::Host(h))
                }
                Err(ReturnCopyError::Vm(e)) => {
                    host.finish_vm_failure(e);
                    Err(CallFailure::Vm(e))
                }
            }
        }
        Err(RunError::Trap(err)) => {
            let code = err.code();
            host.finish_vm_failure(code);
            Err(CallFailure::Vm(code))
        }
        Err(RunError::StepLimit) => {
            host.finish_plain_failure();
            Err(CallFailure::Vm(vm_spec::ErrorCode::OutOfGas))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use vm_spec::manifest::ContractDeployManifestV1;
    use vm_spec::CONTRACT_ABI_VERSION_V1;

    const BYTECODE: &[u8] = include_bytes!("../tests/fixtures/return42.rvm");

    struct MemoryStore {
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    }

    impl MemoryStore {
        fn new() -> Self {
            Self {
                entries: Vec::new(),
            }
        }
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
    struct BackendState {
        returned: Option<Vec<u8>>,
        failure: Option<Vec<u8>>,
        prepaid_calls: u32,
    }

    struct MockBackend {
        state: alloc::rc::Rc<core::cell::RefCell<BackendState>>,
    }

    impl MockBackend {
        fn new() -> (Self, alloc::rc::Rc<core::cell::RefCell<BackendState>>) {
            let state = alloc::rc::Rc::new(core::cell::RefCell::new(BackendState::default()));
            (
                Self {
                    state: state.clone(),
                },
                state,
            )
        }
    }

    impl NearHostBackend for MockBackend {
        fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
            Err(HostCode::UnsupportedOperation)
        }

        fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
            self.state.borrow_mut().prepaid_calls += 1;
            Ok(0)
        }

        fn storage_read(
            &mut self,
            _key: &[u8],
            _max_len: u64,
        ) -> Result<Option<Vec<u8>>, vm_spec::ErrorCode> {
            Err(vm_spec::ErrorCode::StorageFault)
        }

        fn storage_write(&mut self, _key: &[u8], _value: &[u8]) -> Result<(), vm_spec::ErrorCode> {
            Err(vm_spec::ErrorCode::StorageFault)
        }

        fn storage_remove(&mut self, _key: &[u8]) -> Result<(), vm_spec::ErrorCode> {
            Err(vm_spec::ErrorCode::StorageFault)
        }

        fn context(&mut self, _mask: u64) -> Result<vm_types::ReadContextV1, vm_spec::ErrorCode> {
            Err(vm_spec::ErrorCode::ContextFault)
        }

        fn log_utf8(&mut self, _bytes: &[u8]) {}

        fn value_return(&mut self, bytes: &[u8]) {
            self.state.borrow_mut().returned = Some(bytes.to_vec());
        }

        fn fail_utf8(&mut self, bytes: &[u8]) -> vm_spec::ErrorCode {
            self.state.borrow_mut().failure = Some(bytes.to_vec());
            vm_spec::ErrorCode::HostError
        }
    }

    fn manifest(bytecode: &[u8]) -> ContractDeployManifestV1 {
        let mut entry_points = Vec::new();
        entry_points.push(0u32);
        ContractDeployManifestV1 {
            rattle_commit: String::from("0123456789abcdef0123456789abcdef01234567"),
            mir_encoding: 1,
            bytecode_hash: crate::abi_wire::canonical_bytecode_hash(bytecode).expect("hash"),
            entry_points,
            ..ContractDeployManifestV1::default()
        }
    }

    fn install_request(bytecode: &[u8], manifest_bytes: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
        v.extend_from_slice(&(bytecode.len() as u32).to_le_bytes());
        v.extend_from_slice(bytecode);
        v.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
        v.extend_from_slice(manifest_bytes);
        v
    }

    fn call_request(program_id: [u8; 32], selector: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
        v.extend_from_slice(&program_id);
        v.extend_from_slice(&selector.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v
    }

    #[test]
    fn install_and_program_info_roundtrip() {
        let m = manifest(BYTECODE);
        let manifest_bytes = m.encode().expect("manifest encodes");
        let req = install_request(BYTECODE, &manifest_bytes);
        assert_eq!(handle_validate(&req), Ok(()));

        let mut store = MemoryStore::new();
        assert_eq!(handle_install(&mut store, &req), Ok(()));
        let mut info_req = Vec::new();
        info_req.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
        info_req.extend_from_slice(&m.bytecode_hash);
        assert_eq!(handle_program_info(&store, &info_req), Ok(m.clone()));
        assert_eq!(handle_install(&mut store, &req), Ok(()));
    }

    #[test]
    fn call_returns_guest_value_and_reports_unknown_program() {
        let m = manifest(BYTECODE);
        let manifest_bytes = m.encode().expect("manifest encodes");
        let req = install_request(BYTECODE, &manifest_bytes);
        let mut store = MemoryStore::new();
        assert_eq!(handle_install(&mut store, &req), Ok(()));
        let (backend, state) = MockBackend::new();
        let call = call_request(m.bytecode_hash, 0);
        let result = handle_call(&store, backend, &call, false, 10_000_000);
        assert_eq!(result, Ok(Vec::new()));
        assert_eq!(state.borrow().returned, Some(Vec::new()));
        assert_eq!(state.borrow().failure, None);
        assert_eq!(state.borrow().prepaid_calls, 0);

        let missing = call_request([0xAA; 32], 0);
        let (backend, state) = MockBackend::new();
        let result = handle_call(&store, backend, &missing, false, 10_000_000);
        assert_eq!(result, Err(CallFailure::Host(HostCode::UnknownProgram)));
        assert!(state.borrow().returned.is_none());
        let expected = crate::abi_wire::encode_host_error_message(HostCode::UnknownProgram);
        assert_eq!(
            state.borrow().failure.as_deref(),
            Some(&expected.0[..expected.1])
        );
    }
}
