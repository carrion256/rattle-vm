//! State-mode NEAR entrypoint lifecycle (install/call/view/info).

use alloc::vec::Vec;
use vm_exec_core::ExitReason;
use vm_interp::abi::HostCode;
use vm_interp::{Interpreter, RunError};
use vm_spec::limits::ResourceLimits;
use vm_spec::manifest::{ContractDeployManifestV1, ProofStatus};
use vm_types::Gas;

use crate::abi_wire::{
    copy_return_bytes_from_guest, CallRequestV1, InstallRequestV1, ProgramInfoRequestV1,
    ReturnCopyError,
};
use crate::dispatch::resolve_call_target;
use crate::near_host::{HostChangeSetV1, NearHost, NearHostBackend};
use crate::policy::{
    AttesterRegistryV1, InstallAdmission, InstallCallerContext, InstallPolicyV1, ProgramQuotaV1,
    QUOTA_RECORD_ENCODED_LEN,
};
use crate::state_store::{
    load_installed_program, read_attesters, read_install_policy, read_manifest, read_program,
    read_program_quota, read_program_stake, remove_program_and_manifest, store_attesters,
    store_install_policy, store_program_and_manifest, store_program_quota, store_program_stake,
    StateStore,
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
/// canonical `vm-validate`, attestation, and duplicate/squatting checks.
pub fn handle_install_with_context<S: StateStore>(
    store: &mut S,
    caller: &InstallCallerContext,
    input: &[u8],
) -> Result<(), HostCode> {
    let req = InstallRequestV1::decode(input)?;
    let mut verify = |_pk: &[u8; 32], _msg: &[u8], _sig: &[u8; 64]| Err(HostCode::InstallRejected);
    let (admission, is_new) = verify_install(store, caller, &req, &mut verify)?;
    if admission.protocol_fee_transfer.is_some() {
        return Err(HostCode::InstallRejected);
    }
    if is_new {
        persist_install(store, &req, &admission)?;
    }
    Ok(())
}

/// Install with backend-authenticated caller context, fee transfer, and
/// ed25519 `VerifiedSource` attestation verification.
pub fn handle_install_with_backend<S: StateStore, B: NearHostBackend>(
    store: &mut S,
    backend: &mut B,
    input: &[u8],
) -> Result<(), HostCode> {
    let caller = InstallCallerContext::from_backend(backend)?;
    let req = InstallRequestV1::decode(input)?;
    let mut verify =
        |pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]| backend.verify_ed25519(pk, msg, sig);
    let (admission, is_new) = verify_install(store, &caller, &req, &mut verify)?;
    if is_new {
        persist_install(store, &req, &admission)?;
    }
    if let Some((treasury, fee)) = admission.protocol_fee_transfer {
        backend.transfer(&treasury, fee)?;
    }
    Ok(())
}

fn verify_install<S: StateStore>(
    store: &mut S,
    caller: &InstallCallerContext,
    req: &InstallRequestV1<'_>,
    verify: &mut impl FnMut(&[u8; 32], &[u8], &[u8; 64]) -> Result<bool, HostCode>,
) -> Result<(InstallAdmission, bool), HostCode> {
    req.validate()?;
    let policy = read_install_policy(store)?;
    let mut admission = policy.check_install(caller, req.bytecode.len(), req.manifest.len())?;
    let manifest = ContractDeployManifestV1::decode_valid(req.manifest)
        .map_err(|_| HostCode::InstallRejected)?;
    let program_id = manifest.bytecode_hash;
    let existing_manifest = read_manifest(store, &program_id)?;
    let existing_bytecode = read_program(store, &program_id)?;
    match (existing_manifest, existing_bytecode) {
        (Some(existing_manifest), Some(existing_bytecode)) => {
            if existing_manifest.as_slice() != req.manifest
                || existing_bytecode.as_slice() != req.bytecode
            {
                return Err(HostCode::InstallRejected);
            }
            if matches!(policy, InstallPolicyV1::OpenDeposit { .. }) {
                return Err(HostCode::InstallRejected);
            }
            admission.protocol_fee_transfer = None;
            admission.runtime_stake = None;
            return Ok((admission, false));
        }
        (Some(_), None) | (None, Some(_)) => return Err(HostCode::InstallRejected),
        (None, None) => {}
    }
    match manifest.proof_status {
        ProofStatus::Unproven => {}
        ProofStatus::VerifiedSource => {
            let trailer = req.attestation.ok_or(HostCode::InstallRejected)?;
            let mut signature = [0u8; 64];
            signature.copy_from_slice(&trailer[..64]);
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(&trailer[64..]);
            let registry = read_attesters(store)?;
            if !registry.contains(&pubkey) {
                return Err(HostCode::InstallRejected);
            }
            let preimage = AttesterRegistryV1::attestation_preimage(&program_id, req.manifest);
            if !verify(&pubkey, &preimage, &signature)? {
                return Err(HostCode::InstallRejected);
            }
        }
        ProofStatus::VerifiedRuntime => return Err(HostCode::InstallRejected),
    }
    Ok((admission, true))
}

fn persist_install<S: StateStore>(
    store: &mut S,
    req: &InstallRequestV1<'_>,
    admission: &InstallAdmission,
) -> Result<(), HostCode> {
    let manifest = ContractDeployManifestV1::decode_valid(req.manifest)
        .map_err(|_| HostCode::InstallRejected)?;
    let program_id = manifest.bytecode_hash;
    store_program_and_manifest(store, &program_id, req.bytecode, req.manifest)?;
    if let Some(stake) = admission.runtime_stake {
        store_program_stake(store, &program_id, &stake)?;
    }
    Ok(())
}

/// Owner-only update of the ed25519 attester registry.
pub fn handle_set_attesters<S: StateStore>(
    store: &mut S,
    caller: &InstallCallerContext,
    registry: AttesterRegistryV1,
) -> Result<(), HostCode> {
    let policy = read_install_policy(store)?;
    if !policy.is_owner(caller) {
        return Err(HostCode::InstallRejected);
    }
    store_attesters(store, &registry)
}

/// Owner-only update of one program's subscription/call quota.
pub fn handle_set_program_quota<S: StateStore>(
    store: &mut S,
    caller: &InstallCallerContext,
    program_id: &[u8; 32],
    quota: ProgramQuotaV1,
) -> Result<(), HostCode> {
    let policy = read_install_policy(store)?;
    if !policy.is_owner(caller) {
        return Err(HostCode::InstallRejected);
    }
    if read_manifest(store, program_id)?.is_none() {
        return Err(HostCode::UnknownProgram);
    }
    store_program_quota(store, program_id, &quota)
}

/// Decode and apply a canonical owner-only attester registry update.
pub fn handle_set_attesters_input<S: StateStore>(
    store: &mut S,
    caller: &InstallCallerContext,
    input: &[u8],
) -> Result<(), HostCode> {
    let registry = AttesterRegistryV1::decode(input)?;
    handle_set_attesters(store, caller, registry)
}

/// Decode and apply an owner-only per-program call-quota update.
/// Wire form: `program_id[32] || remaining_calls(u64 LE) || expires_at_ns(u64 LE)`.
pub fn handle_set_program_quota_input<S: StateStore>(
    store: &mut S,
    caller: &InstallCallerContext,
    input: &[u8],
) -> Result<(), HostCode> {
    if input.len() != 32 + QUOTA_RECORD_ENCODED_LEN {
        return Err(HostCode::BadRequest);
    }
    let mut program_id = [0u8; 32];
    program_id.copy_from_slice(&input[..32]);
    let quota = ProgramQuotaV1::decode(&input[32..])?;
    handle_set_program_quota(store, caller, &program_id, quota)
}

/// Install a program as the default self-owner caller (for host unit callers).
pub fn handle_install<S: StateStore>(store: &mut S, input: &[u8]) -> Result<(), HostCode> {
    handle_install_with_context(store, &InstallCallerContext::self_owner(), input)
}

/// Owner-only removal of an installed program, manifest, stake, and quota record.
pub fn handle_uninstall<S: StateStore>(
    store: &mut S,
    caller: &InstallCallerContext,
    input: &[u8],
) -> Result<(), HostCode> {
    let policy = read_install_policy(store)?;
    if !policy.is_owner(caller) {
        return Err(HostCode::InstallRejected);
    }
    let req = ProgramInfoRequestV1::decode(input)?;
    if read_manifest(store, &req.program_id)?.is_none() {
        return Err(HostCode::UnknownProgram);
    }
    remove_program_and_manifest(store, &req.program_id)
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
    /// VM gas consumed by this call/view, including load-time mem_init.
    pub gas_used: Gas,
}

struct CompletedCall<B: NearHostBackend> {
    host: NearHost<B>,
    program_id: [u8; 32],
    bytes: Vec<u8>,
    change_set: HostChangeSetV1,
    gas_used: Gas,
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
        gas_used: done.gas_used,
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
    if !view_mode {
        let quota = match read_program_quota(store, &done.program_id) {
            Ok(quota) => quota,
            Err(code) => {
                done.host.finish_host_failure(code);
                return Err(CallFailure::Host(code));
            }
        };
        if let Some(mut quota) = quota {
            let now_ns = match done.host.backend_mut().block_timestamp_ns() {
                Ok(ts) => ts,
                Err(code) => {
                    done.host.finish_host_failure(code);
                    return Err(CallFailure::Host(code));
                }
            };
            if let Err(code) = quota.consume_call(now_ns) {
                done.host.finish_host_failure(code);
                return Err(CallFailure::Host(code));
            }
            if let Err(code) = store_program_quota(store, &done.program_id, &quota) {
                done.host.finish_host_failure(code);
                return Err(CallFailure::Host(code));
            }
        }
    }
    let returned = done.bytes;
    done.host.finish_change_set(&change_set);
    Ok(CallResultV1 {
        returned,
        change_set,
        gas_used: done.gas_used,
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
    if !view_mode {
        let quota = match read_program_quota(store, &req.program_id) {
            Ok(quota) => quota,
            Err(code) => {
                host.finish_host_failure(code);
                return Err(CallFailure::Host(code));
            }
        };
        if let Some(mut quota) = quota {
            let now_ns = match host.backend_mut().block_timestamp_ns() {
                Ok(ts) => ts,
                Err(code) => {
                    host.finish_host_failure(code);
                    return Err(CallFailure::Host(code));
                }
            };
            if quota.consume_call(now_ns).is_err() {
                let code = HostCode::InstallRejected;
                host.finish_host_failure(code);
                return Err(CallFailure::Host(code));
            }
        }
    }
    let (bytecode, manifest_bytes) = match load_installed_program(store, &req.program_id) {
        Ok(pair) => pair,
        Err(code) => {
            host.finish_host_failure(code);
            return Err(CallFailure::Host(code));
        }
    };
    // validate_manifest_fields below checks both v1 constants and deployment policy.
    let manifest = match ContractDeployManifestV1::decode(&manifest_bytes) {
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
    let outcome = interp.run(&mut host, u64::MAX);
    let gas_used = interp.gas.consumed();
    match outcome {
        Ok(ExitReason::Return(descriptor)) => {
            match copy_return_bytes_from_guest(descriptor, &interp.memory) {
                Ok(bytes) => {
                    let change_set = host.take_change_set(&bytes);
                    Ok(CompletedCall {
                        host,
                        program_id,
                        bytes,
                        change_set,
                        gas_used,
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
    use vm_spec::manifest::{AxiomProfile, ContractDeployManifestV1, AXIOM_MANIFEST_EMPTY_HASH_V1};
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
        context: Option<vm_types::ReadContextV1>,
        transfers: Vec<(vm_types::AccountIdV1, u128)>,
        verify_ok: bool,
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
            self.state
                .borrow()
                .context
                .ok_or(vm_spec::ErrorCode::ContextFault)
        }

        fn verify_ed25519(
            &mut self,
            _pubkey: &[u8; 32],
            _message: &[u8],
            _signature: &[u8; 64],
        ) -> Result<bool, HostCode> {
            Ok(self.state.borrow().verify_ok)
        }

        fn transfer(
            &mut self,
            treasury: &vm_types::AccountIdV1,
            amount: u128,
        ) -> Result<(), HostCode> {
            self.state.borrow_mut().transfers.push((*treasury, amount));
            Ok(())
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
        let entry_points = alloc::vec![0u32];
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
    fn call_rejects_decodable_manifest_with_wrong_schema() {
        let m = manifest(BYTECODE);
        let mut bytes = m.encode().unwrap();
        bytes[..2].copy_from_slice(&0u16.to_le_bytes());
        assert!(ContractDeployManifestV1::decode(&bytes).is_ok());
        let mut store = MemoryStore::new();
        crate::state_store::store_program_and_manifest(
            &mut store,
            &m.bytecode_hash,
            BYTECODE,
            &bytes,
        )
        .unwrap();
        let (backend, state) = MockBackend::new();
        let call = call_request(m.bytecode_hash, 0);
        assert_eq!(
            handle_call(&store, backend, &call, false, 10_000_000),
            Err(CallFailure::Host(HostCode::ProgramMismatch))
        );
        assert!(state.borrow().returned.is_none());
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

    #[test]
    fn verified_source_requires_registered_attester_and_valid_trailer() {
        let mut m = manifest(BYTECODE);
        m.proof_status = ProofStatus::VerifiedSource;
        m.allowed_axiom_profile = AxiomProfile::Empty;
        m.axiom_manifest_hash = AXIOM_MANIFEST_EMPTY_HASH_V1;
        m.mir_hash[0] = 1;
        let manifest_bytes = m.encode().expect("manifest encodes");
        let base_request = install_request(BYTECODE, &manifest_bytes);
        let req = InstallRequestV1::decode(&base_request).expect("request");
        let mut store = MemoryStore::new();
        let caller = InstallCallerContext::self_owner();
        let mut verify_ok = |_: &[u8; 32], _: &[u8], _: &[u8; 64]| Ok(true);

        // Missing trailer and empty registry both reject.
        assert_eq!(
            verify_install(&mut store, &caller, &req, &mut verify_ok),
            Err(HostCode::InstallRejected)
        );
        let pubkey = [7u8; 32];
        let registry = AttesterRegistryV1::new(alloc::vec![pubkey]).expect("sorted registry");
        store_attesters(&mut store, &registry).expect("store attesters");
        assert_eq!(
            verify_install(&mut store, &caller, &req, &mut verify_ok),
            Err(HostCode::InstallRejected)
        );

        // Valid canonical trailer with authorized key succeeds; invalid signature rejects.
        let mut with_trailer = install_request(BYTECODE, &manifest_bytes);
        with_trailer.extend_from_slice(&[3u8; 64]);
        with_trailer.extend_from_slice(&pubkey);
        let req = InstallRequestV1::decode(&with_trailer).expect("trailer decodes");
        assert_eq!(
            verify_install(&mut store, &caller, &req, &mut verify_ok),
            Ok((
                InstallAdmission {
                    runtime_stake: None,
                    protocol_fee_transfer: None,
                },
                true
            ))
        );
        let mut reject = |_: &[u8; 32], _: &[u8], _: &[u8; 64]| Ok(false);
        assert_eq!(
            verify_install(&mut store, &caller, &req, &mut reject),
            Err(HostCode::InstallRejected)
        );
        let mut unauthorized = [0u8; 32];
        unauthorized[0] = 1;
        let mut bad_key = install_request(BYTECODE, &manifest_bytes);
        bad_key.extend_from_slice(&[3u8; 64]);
        bad_key.extend_from_slice(&unauthorized);
        let req = InstallRequestV1::decode(&bad_key).expect("bad key trailer decodes");
        assert_eq!(
            verify_install(&mut store, &caller, &req, &mut verify_ok),
            Err(HostCode::InstallRejected)
        );
    }

    #[test]
    fn fee_transfer_and_quota_are_enforced_by_lifecycle() {
        let m = manifest(BYTECODE);
        let manifest_bytes = m.encode().expect("manifest encodes");
        let template = install_request(BYTECODE, &manifest_bytes);
        let payload_len = 2usize + 4 + BYTECODE.len() + 4 + manifest_bytes.len();
        assert_eq!(template.len(), payload_len);

        let policy = InstallPolicyV1::OpenDepositWithFee {
            storage_byte_cost: 10_000_000_000_000_000_000,
            min_balance_buffer: 10u128.pow(21),
            protocol_fee_yocto: 500_000,
            treasury: vm_types::AccountIdV1::from_bytes(b"treasury.near").expect("treasury"),
        };
        let mut store = MemoryStore::new();
        store_install_policy(&mut store, &policy).expect("policy");
        let context = vm_types::ReadContextV1 {
            predecessor_account_id: vm_types::AccountIdV1::from_bytes(b"alice.near")
                .expect("alice"),
            current_account_id: vm_types::AccountIdV1::from_bytes(b"registry.near").expect("reg"),
            attached_deposit: 10u128.pow(27),
            storage_usage: 0,
            account_balance: 10u128.pow(28),
            ..vm_types::ReadContextV1::default()
        };
        let (mut backend, state) = MockBackend::new();
        state.borrow_mut().context = Some(context);
        handle_install_with_backend(&mut store, &mut backend, &template).expect("paid install");
        assert_eq!(state.borrow().transfers.len(), 1);
        assert_eq!(state.borrow().transfers[0].1, 500_000);

        let owner = InstallCallerContext::self_owner();
        handle_set_program_quota(
            &mut store,
            &owner,
            &m.bytecode_hash,
            ProgramQuotaV1 {
                remaining_calls: 1,
                expires_at_ns: 0,
            },
        )
        .expect("set quota");
        let call = call_request(m.bytecode_hash, 0);
        let (backend, _) = MockBackend::new();
        handle_call_result_with_store(&mut store, backend, &call, false, 10_000_000)
            .expect("first call consumes quota");
        let (backend, state) = MockBackend::new();
        assert_eq!(
            handle_call_result(&store, backend, &call, false, 10_000_000).unwrap_err(),
            CallFailure::Host(HostCode::InstallRejected)
        );
        assert!(state.borrow().returned.is_none());
        assert_eq!(
            read_program_quota(&store, &m.bytecode_hash).expect("quota read"),
            Some(ProgramQuotaV1 {
                remaining_calls: 0,
                expires_at_ns: 0
            })
        );
    }

    #[test]
    fn uninstall_is_owner_only_and_removes_all_program_records() {
        let m = manifest(BYTECODE);
        let manifest_bytes = m.encode().expect("manifest encodes");
        let mut store = MemoryStore::new();
        handle_install(&mut store, &install_request(BYTECODE, &manifest_bytes)).expect("install");
        let mut info = Vec::new();
        info.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
        info.extend_from_slice(&m.bytecode_hash);

        let foreign = InstallCallerContext {
            current_account_id: vm_types::AccountIdV1::from_bytes(b"registry.near").expect("acct"),
            predecessor_account_id: vm_types::AccountIdV1::from_bytes(b"alice.near")
                .expect("foreign"),
            attached_deposit: 0,
            storage_usage: 0,
            account_balance: 0,
        };
        assert_eq!(
            handle_uninstall(&mut store, &foreign, &info),
            Err(HostCode::InstallRejected)
        );
        assert!(read_manifest(&store, &m.bytecode_hash)
            .expect("manifest")
            .is_some());

        handle_uninstall(&mut store, &InstallCallerContext::self_owner(), &info)
            .expect("owner uninstall");
        assert!(read_manifest(&store, &m.bytecode_hash)
            .expect("manifest")
            .is_none());
        assert!(read_program(&store, &m.bytecode_hash)
            .expect("program")
            .is_none());
        assert!(read_program_stake(&store, &m.bytecode_hash)
            .expect("stake")
            .is_none());
        assert_eq!(
            handle_uninstall(&mut store, &InstallCallerContext::self_owner(), &info),
            Err(HostCode::UnknownProgram)
        );
    }
}
