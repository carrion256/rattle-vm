//! NEAR wasm host backend and v1 syscall adapter
//! (`docs/design/abi-and-lifecycle.md` §§2.3, 3.1, 4, 6, 7.4;
//! `docs/design/syscalls-v1.md` §§4, 7; `docs/design/architecture.md` §5).
//!
//! What is trusted here: the thin `env` import wrappers and the host-adapter
//! policy. The VM core remains responsible for memory bounds, gas charging,
//! stack discipline and traps. `NearHost` implements
//! `vm_syscalls::SyscallHandler` over a pluggable `NearHostBackend` so the
//! adapter rules are host-testable; `WasmNearBackend` is the production
//! `wasm32` backend over NEAR's `env` imports.
//!
//! Log framing is pinned as `RVM-LOG <topics_hex>:<data_hex>` (ASCII) and
//! flushed via `log_utf8` only immediately before a successful
//! `value_return`; failures discard buffered logs and call `panic_utf8` with
//! the canonical `RVM-ERR` / `RVM-HOST-ERR` / `RVM-FAIL` message
//! (`docs/design/abi-and-lifecycle.md` §3.1).

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use vm_gas::{GasMeter, GasSchedule};
use vm_memory::LinearMemory;
use vm_spec::limits::{MAX_CALL_ARGS_BYTES_V1, MAX_PRECOMPILE_INPUT_BYTES_V1, MAX_RETURN_BYTES_V1};
use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;
use vm_syscalls::{
    charge_syscall, charge_syscall_cost, emit_log_topic_input_bytes, read_guest_bytes,
    storage_read_charge_bytes, storage_read_result, storage_write_charge_bytes,
    validate_guest_output_capacity, validate_log_topics_blob_count, validate_muldiv256_round_up,
    validate_read_context_out_len, validate_storage_key_len, write_guest_bytes,
    CumulativeLogBudget, CumulativeStorageIoBudget, SyscallHandler,
};
use vm_types::{
    AccountIdV1, Gas, ReadContextV1, SyscallId, READ_CONTEXT_BORSH_MAX_LEN,
    READ_CONTEXT_FIELDS_KNOWN_V1,
};
#[cfg(target_arch = "wasm32")]
use vm_types::{
    READ_CONTEXT_FIELD_ACCOUNT_BALANCE, READ_CONTEXT_FIELD_ATTACHED_DEPOSIT,
    READ_CONTEXT_FIELD_BLOCK_HEIGHT, READ_CONTEXT_FIELD_BLOCK_INDEX,
    READ_CONTEXT_FIELD_BLOCK_TIMESTAMP, READ_CONTEXT_FIELD_CURRENT_ACCOUNT,
    READ_CONTEXT_FIELD_EPOCH_HEIGHT, READ_CONTEXT_FIELD_PREDECESSOR,
    READ_CONTEXT_FIELD_RANDOM_SEED, READ_CONTEXT_FIELD_SIGNER, READ_CONTEXT_FIELD_STORAGE_USAGE,
    READ_CONTEXT_VERSION_V1,
};

use crate::abi_wire::{encode_host_error_message, encode_vm_error_message};
use crate::kernels::{required_capability_v1, KernelCapabilitiesV1, PendingKernelCallV1};
use crate::policy::ProgramStakeRecordV1;
use crate::storage_keys::guest_storage_key;
use crate::view_policy::validate_view_syscall;
use vm_interp::abi::HostCode;

/// Host backend abstraction used by `NearHost`; `WasmNearBackend` is the
/// production `wasm32` implementation and tests provide a deterministic mock.
pub trait NearHostBackend {
    /// Read the current NEAR call input (bounded by `max_len`; oversize is
    /// `HostCode::BadRequest`).
    fn input(&mut self, max_len: u64) -> Result<Vec<u8>, HostCode>;
    /// Current NEAR `prepaid_gas` (call mode only; the adapter guards view mode
    /// before reaching the backend).
    fn prepaid_gas(&mut self) -> Result<Gas, HostCode>;
    /// Current block timestamp in nanoseconds (0 if unavailable in tests).
    fn block_timestamp_ns(&mut self) -> Result<u64, HostCode> {
        Ok(0)
    }
    /// Current call's attached deposit in yoctoNEAR (call mode only; never
    /// invoked in view mode). Default returns `Ok(0)` for test backends that do
    /// not model deposits; `WasmNearBackend` reads `env::attached_deposit`.
    fn attached_deposit(&mut self) -> Result<u128, HostCode> {
        Ok(0)
    }
    /// Current contract storage usage in bytes, when available from the host
    /// (`env::storage_usage`). Used for runtime per-program storage-stake delta
    /// accounting on `STORAGE_WRITE`/`STORAGE_REMOVE`.
    fn storage_usage_bytes(&mut self) -> Option<u64> {
        None
    }
    /// NEAR `storage_read` a raw key; `None` means absent. `max_len` bounds the
    /// readable value (oversize/register failures map to `StorageFault` 601).
    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode>;
    /// NEAR `storage_write` a raw key/value pair; host failure maps to 601.
    fn storage_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), ErrorCode>;
    /// NEAR `storage_remove` a raw key; host failure maps to 601.
    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode>;
    /// Read selected `READ_CONTEXT` fields using only the selected host imports.
    fn context(&mut self, mask: u64) -> Result<ReadContextV1, ErrorCode>;
    /// Verify one ed25519 signature over `message` with `pubkey` (host import
    /// on wasm32; test backends override deterministically).
    fn verify_ed25519(
        &mut self,
        _pubkey: &[u8; 32],
        _message: &[u8],
        _signature: &[u8; 64],
    ) -> Result<bool, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }
    /// Route one NEAR attached-deposit fee transfer to `treasury`.
    fn transfer(&mut self, _treasury: &AccountIdV1, _amount: u128) -> Result<(), HostCode> {
        Err(HostCode::UnsupportedOperation)
    }
    /// Compute the 32-byte Ethereum/EVM Keccak-256 digest of `data`.
    fn keccak256(&mut self, _data: &[u8]) -> Result<[u8; 32], HostCode> {
        Err(HostCode::UnsupportedOperation)
    }
    /// Recover the 20-byte EVM signer address for `(digest, v, r, s)`.
    fn ecrecover(
        &mut self,
        _digest: &[u8; 32],
        _v: u8,
        _r: &[u8; 32],
        _s: &[u8; 32],
    ) -> Result<Option<[u8; 20]>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }
    /// Compute checked 256-bit `floor(a * y / d)` or `ceil(a * y / d)` over
    /// big-endian operands, returning `(quotient_be, status)` where status is
    /// `0` (success), `1` (division by zero), or `2` (arithmetic overflow).
    fn mul_div_u256(
        &mut self,
        _a: &[u8; 32],
        _y: &[u8; 32],
        _d: &[u8; 32],
        _round_up: bool,
    ) -> Result<([u8; 32], u8), HostCode> {
        Err(HostCode::UnsupportedOperation)
    }
    /// Emit one UTF-8-safe log line via NEAR `log_utf8`.
    fn log_utf8(&mut self, bytes: &[u8]);
    /// Return the successful call value via NEAR `value_return`.
    fn value_return(&mut self, bytes: &[u8]);
    /// Fail the NEAR call with a fixed short ASCII message via `panic_utf8`;
    /// the wasm backend diverges and never returns.
    fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode;
}

#[cfg(target_arch = "wasm32")]
const REGISTER_INPUT: u64 = 0;
#[cfg(target_arch = "wasm32")]
const REGISTER_CONTEXT: u64 = 1;
#[cfg(target_arch = "wasm32")]
const REGISTER_STORAGE: u64 = 2;
#[cfg(target_arch = "wasm32")]
const REGISTER_RANDOM_SEED: u64 = 3;

/// Production `wasm32` backend over NEAR `env` host imports.
///
/// On non-wasm targets the same type exists as an inert stub so lifecycle and
/// export code compile-check without linking the NEAR `env` module.
#[derive(Debug, Clone, Copy, Default)]
pub struct WasmNearBackend;

#[cfg(not(target_arch = "wasm32"))]
impl NearHostBackend for WasmNearBackend {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn storage_read(&mut self, _key: &[u8], _max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        Err(ErrorCode::StorageFault)
    }

    fn storage_write(&mut self, _key: &[u8], _value: &[u8]) -> Result<(), ErrorCode> {
        Err(ErrorCode::StorageFault)
    }

    fn storage_remove(&mut self, _key: &[u8]) -> Result<(), ErrorCode> {
        Err(ErrorCode::StorageFault)
    }

    fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
        Err(ErrorCode::ContextFault)
    }

    fn log_utf8(&mut self, _bytes: &[u8]) {}

    fn value_return(&mut self, _bytes: &[u8]) {}

    fn fail_utf8(&mut self, _bytes: &[u8]) -> ErrorCode {
        ErrorCode::UnsupportedHostOperation
    }
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
extern "C" {
    fn read_register(register_id: u64, ptr: u64);
    fn register_len(register_id: u64) -> u64;
    fn current_account_id(register_id: u64);
    fn signer_account_id(register_id: u64);
    fn predecessor_account_id(register_id: u64);
    fn input(register_id: u64);
    fn block_index() -> u64;
    fn block_timestamp() -> u64;
    fn epoch_height() -> u64;
    fn storage_usage() -> u64;
    fn account_balance(balance_ptr: u64);
    fn attached_deposit(balance_ptr: u64);
    fn prepaid_gas() -> u64;
    fn random_seed(register_id: u64);
    fn storage_read(key_len: u64, key_ptr: u64, register_id: u64) -> u64;
    fn storage_write(
        key_len: u64,
        key_ptr: u64,
        value_len: u64,
        value_ptr: u64,
        register_id: u64,
    ) -> u64;
    fn storage_remove(key_len: u64, key_ptr: u64, register_id: u64) -> u64;
    fn log_utf8(len: u64, ptr: u64);
    fn value_return(value_len: u64, value_ptr: u64);
    fn panic_utf8(len: u64, ptr: u64) -> !;
    fn ed25519_verify(
        sig_len: u64,
        sig_ptr: u64,
        msg_len: u64,
        msg_ptr: u64,
        pk_len: u64,
        pk_ptr: u64,
    ) -> u64;
    fn promise_batch_create(account_id_len: u64, account_id_ptr: u64) -> u64;
    fn promise_batch_action_transfer(promise_index: u64, amount_ptr: u64);
}

#[cfg(target_arch = "wasm32")]
fn read_register_limited(register_id: u64, max_len: u64) -> Option<Vec<u8>> {
    let len = unsafe { register_len(register_id) };
    if len == u64::MAX || len > max_len {
        return None;
    }
    let size = usize::try_from(len).ok()?;
    let mut buf = Vec::new();
    buf.resize(size, 0);
    if size > 0 {
        unsafe { read_register(register_id, buf.as_mut_ptr() as u64) };
    }
    Some(buf)
}

#[cfg(target_arch = "wasm32")]
fn read_context_account(register_id: u64, which: u8) -> Result<AccountIdV1, ErrorCode> {
    unsafe {
        match which {
            0 => current_account_id(register_id),
            1 => predecessor_account_id(register_id),
            _ => signer_account_id(register_id),
        }
    }
    let bytes = read_register_limited(register_id, 64).ok_or(ErrorCode::ContextFault)?;
    AccountIdV1::from_host_bytes(&bytes).map_err(|_| ErrorCode::ContextFault)
}

#[cfg(target_arch = "wasm32")]
impl NearHostBackend for WasmNearBackend {
    fn input(&mut self, max_len: u64) -> Result<Vec<u8>, HostCode> {
        unsafe { input(REGISTER_INPUT) };
        read_register_limited(REGISTER_INPUT, max_len).ok_or(HostCode::BadRequest)
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        Ok(unsafe { prepaid_gas() })
    }

    fn block_timestamp_ns(&mut self) -> Result<u64, HostCode> {
        Ok(unsafe { block_timestamp() })
    }

    fn attached_deposit(&mut self) -> Result<u128, HostCode> {
        let mut buf = [0u8; 16];
        unsafe { attached_deposit(buf.as_mut_ptr() as u64) };
        Ok(u128::from_le_bytes(buf))
    }

    fn storage_usage_bytes(&mut self) -> Option<u64> {
        Some(unsafe { storage_usage() })
    }

    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        let found =
            unsafe { storage_read(key.len() as u64, key.as_ptr() as u64, REGISTER_STORAGE) };
        if found == 0 {
            return Ok(None);
        }
        read_register_limited(REGISTER_STORAGE, max_len)
            .map(Some)
            .ok_or(ErrorCode::StorageFault)
    }

    fn storage_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), ErrorCode> {
        // Returns 0/1 to report whether the key existed; host failures panic.
        let _ = unsafe {
            storage_write(
                key.len() as u64,
                key.as_ptr() as u64,
                value.len() as u64,
                value.as_ptr() as u64,
                REGISTER_STORAGE,
            )
        };
        Ok(())
    }

    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
        // Returns 0/1 to report whether the key existed; host failures panic.
        let _ = unsafe { storage_remove(key.len() as u64, key.as_ptr() as u64, REGISTER_STORAGE) };
        Ok(())
    }

    fn verify_ed25519(
        &mut self,
        pubkey: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<bool, HostCode> {
        let valid = unsafe {
            ed25519_verify(
                64,
                signature.as_ptr() as u64,
                message.len() as u64,
                message.as_ptr() as u64,
                32,
                pubkey.as_ptr() as u64,
            )
        };
        Ok(valid != 0)
    }

    fn transfer(&mut self, treasury: &AccountIdV1, amount: u128) -> Result<(), HostCode> {
        let account = treasury.as_bytes();
        let promise =
            unsafe { promise_batch_create(account.len() as u64, account.as_ptr() as u64) };
        let amount_bytes = amount.to_le_bytes();
        unsafe { promise_batch_action_transfer(promise, amount_bytes.as_ptr() as u64) };
        Ok(())
    }

    fn keccak256(&mut self, data: &[u8]) -> Result<[u8; 32], HostCode> {
        Ok(rattle_morpho_v2::crypto::keccak256(data))
    }

    fn ecrecover(
        &mut self,
        digest: &[u8; 32],
        v: u8,
        r: &[u8; 32],
        s: &[u8; 32],
    ) -> Result<Option<[u8; 20]>, HostCode> {
        Ok(rattle_morpho_v2::crypto::ecrecover(digest, v, r, s))
    }

    fn mul_div_u256(
        &mut self,
        a: &[u8; 32],
        y: &[u8; 32],
        d: &[u8; 32],
        round_up: bool,
    ) -> Result<([u8; 32], u8), HostCode> {
        compute_mul_div_u256(a, y, d, round_up)
    }

    fn context(&mut self, mask: u64) -> Result<ReadContextV1, ErrorCode> {
        let mut ctx = ReadContextV1 {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: AccountIdV1::empty(),
            signer_account_id: AccountIdV1::empty(),
            attached_deposit: 0,
            block_height: 0,
            block_timestamp: 0,
            block_index: 0,
            epoch_height: 0,
            random_seed: [0u8; 32],
            current_account_id: AccountIdV1::empty(),
            storage_usage: 0,
            account_balance: 0,
        };
        if mask & READ_CONTEXT_FIELD_PREDECESSOR != 0 {
            ctx.predecessor_account_id = read_context_account(REGISTER_CONTEXT, 1)?;
        }
        if mask & READ_CONTEXT_FIELD_SIGNER != 0 {
            ctx.signer_account_id = read_context_account(REGISTER_CONTEXT, 2)?;
        }
        if mask & READ_CONTEXT_FIELD_ATTACHED_DEPOSIT != 0 {
            let mut buf = [0u8; 16];
            unsafe { attached_deposit(buf.as_mut_ptr() as u64) };
            ctx.attached_deposit = u128::from_le_bytes(buf);
        }
        if mask & READ_CONTEXT_FIELD_BLOCK_HEIGHT != 0 {
            // NEAR exposes block height only through `env::block_index`.
            ctx.block_height = unsafe { block_index() };
        }
        if mask & READ_CONTEXT_FIELD_BLOCK_TIMESTAMP != 0 {
            ctx.block_timestamp = unsafe { block_timestamp() };
        }
        if mask & READ_CONTEXT_FIELD_BLOCK_INDEX != 0 {
            ctx.block_index = unsafe { block_index() };
        }
        if mask & READ_CONTEXT_FIELD_EPOCH_HEIGHT != 0 {
            ctx.epoch_height = unsafe { epoch_height() };
        }
        if mask & READ_CONTEXT_FIELD_RANDOM_SEED != 0 {
            unsafe { random_seed(REGISTER_RANDOM_SEED) };
            let seed =
                read_register_limited(REGISTER_RANDOM_SEED, 32).ok_or(ErrorCode::ContextFault)?;
            if seed.len() != 32 {
                return Err(ErrorCode::ContextFault);
            }
            ctx.random_seed.copy_from_slice(&seed);
        }
        if mask & READ_CONTEXT_FIELD_CURRENT_ACCOUNT != 0 {
            ctx.current_account_id = read_context_account(REGISTER_CONTEXT, 0)?;
        }
        if mask & READ_CONTEXT_FIELD_STORAGE_USAGE != 0 {
            ctx.storage_usage = unsafe { storage_usage() };
        }
        if mask & READ_CONTEXT_FIELD_ACCOUNT_BALANCE != 0 {
            let mut buf = [0u8; 16];
            unsafe { account_balance(buf.as_mut_ptr() as u64) };
            ctx.account_balance = u128::from_le_bytes(buf);
        }
        Ok(ctx)
    }

    fn log_utf8(&mut self, bytes: &[u8]) {
        unsafe { log_utf8(bytes.len() as u64, bytes.as_ptr() as u64) };
    }

    fn value_return(&mut self, bytes: &[u8]) {
        unsafe { value_return(bytes.len() as u64, bytes.as_ptr() as u64) };
    }

    fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode {
        unsafe { panic_utf8(bytes.len() as u64, bytes.as_ptr() as u64) }
    }
}

/// `wasm32` `value_return` helper for existing smoke/benchmark exports.
#[cfg(target_arch = "wasm32")]
pub fn near_value_return(bytes: &[u8]) {
    let mut backend = WasmNearBackend;
    backend.value_return(bytes);
}

/// One guest-visible storage mutation buffered until the call succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageChangeV1 {
    Write { key: Vec<u8>, value: Vec<u8> },
    Remove { key: Vec<u8> },
}

/// One buffered guest log event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLogEventV1 {
    pub topics: Vec<u8>,
    pub data: Vec<u8>,
}

/// Host-boundary result of a successful guest call. The host applies the
/// storage changes atomically with the surrounding NEAR transaction; VM
/// faults and host failures never return this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostChangeSetV1 {
    pub storage_changes: Vec<StorageChangeV1>,
    pub logs: Vec<HostLogEventV1>,
    pub returned: Vec<u8>,
    pub storage_stake: Option<ProgramStakeRecordV1>,
}

/// One active kernel execution scope on the host frame stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostKernelScopeV1 {
    program_id: [u8; 32],
    capabilities: KernelCapabilitiesV1,
    static_mode: bool,
}

/// Transactional host savepoint for one synchronous kernel frame: pending
/// storage changes, provisional stake state, and the log high-water mark.
#[derive(Debug, Clone)]
pub struct HostSavepointV1 {
    pending_changes: Vec<StorageChangeV1>,
    pending_stake: Option<ProgramStakeRecordV1>,
    storage_stake: Option<ProgramStakeRecordV1>,
    storage_stake_dirty: bool,
    logs_len: usize,
}

enum KernelDispatch {
    Disabled,
    Ready,
    Pending(PendingKernelCallV1),
}

/// `value_return` / log / error-path adapter policy for a v1 NEAR call.
pub struct NearHost<B: NearHostBackend> {
    backend: B,
    program_id: [u8; 32],
    view_mode: bool,
    capabilities: KernelCapabilitiesV1,
    static_mode: bool,
    kernel_scopes: Vec<HostKernelScopeV1>,
    dispatch: KernelDispatch,
    warm_keys: BTreeSet<Vec<u8>>,
    log_budget: CumulativeLogBudget,
    storage_io_budget: CumulativeStorageIoBudget,
    storage_stake: Option<ProgramStakeRecordV1>,
    storage_stake_dirty: bool,
    pending_changes: Vec<StorageChangeV1>,
    pending_stake: Option<ProgramStakeRecordV1>,
    logs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl<B: NearHostBackend> NearHost<B> {
    /// Fresh per-call adapter state: empty storage warm set, empty log/storage
    /// budgets, and an explicit program namespace for guest storage.
    pub fn new(backend: B, program_id: [u8; 32], view_mode: bool) -> Self {
        Self {
            backend,
            program_id,
            view_mode,
            capabilities: KernelCapabilitiesV1::ALL,
            static_mode: false,
            kernel_scopes: Vec::new(),
            dispatch: KernelDispatch::Disabled,
            warm_keys: BTreeSet::new(),
            log_budget: CumulativeLogBudget::new(),
            storage_io_budget: CumulativeStorageIoBudget::new(),
            storage_stake: None,
            storage_stake_dirty: false,
            pending_changes: Vec::new(),
            pending_stake: None,
            logs: Vec::new(),
        }
    }

    /// Only the synchronous frame loop consumes requests between guest steps.
    pub(crate) fn new_scheduled(backend: B, program_id: [u8; 32]) -> Self {
        Self {
            dispatch: KernelDispatch::Ready,
            ..Self::new(backend, program_id, false)
        }
    }

    /// Restrict host syscalls to a kernel capability mask (603 on denial).
    pub fn set_capabilities(&mut self, capabilities: KernelCapabilitiesV1) {
        self.capabilities = capabilities;
    }

    /// Enable static-call mode: mutating storage and log syscalls reject with
    /// `ReadOnlyMode` (503) before charging or side effects.
    pub fn set_static_mode(&mut self, static_mode: bool) {
        self.static_mode = static_mode;
    }

    /// Push an active kernel scope: storage namespace, capability mask, and
    /// static-call flag apply to all syscalls until the matching pop.
    pub fn push_kernel_scope(
        &mut self,
        program_id: [u8; 32],
        capabilities: KernelCapabilitiesV1,
        static_mode: bool,
    ) {
        self.kernel_scopes.push(HostKernelScopeV1 {
            program_id,
            capabilities,
            static_mode,
        });
    }

    /// Pop the active kernel scope; returns false when the stack is empty.
    pub fn pop_kernel_scope(&mut self) -> bool {
        self.kernel_scopes.pop().is_some()
    }

    /// Take one queued `KERNEL_CALL` request for the interpreter loop to
    /// dispatch synchronously.
    pub fn take_pending_kernel_call(&mut self) -> Option<PendingKernelCallV1> {
        match core::mem::replace(&mut self.dispatch, KernelDispatch::Ready) {
            KernelDispatch::Pending(request) => Some(request),
            other => {
                self.dispatch = other;
                None
            }
        }
    }

    fn current_program_id(&self) -> [u8; 32] {
        self.kernel_scopes
            .last()
            .map(|scope| scope.program_id)
            .unwrap_or(self.program_id)
    }

    fn current_capabilities(&self) -> KernelCapabilitiesV1 {
        self.kernel_scopes
            .last()
            .map(|scope| scope.capabilities)
            .unwrap_or(self.capabilities)
    }

    fn current_static_mode(&self) -> bool {
        self.kernel_scopes
            .last()
            .map(|scope| scope.static_mode)
            .unwrap_or(self.static_mode)
    }

    /// Capture a transactional restore point for nested kernel execution.
    pub fn savepoint(&self) -> HostSavepointV1 {
        HostSavepointV1 {
            pending_changes: self.pending_changes.clone(),
            pending_stake: self.pending_stake,
            storage_stake: self.storage_stake,
            storage_stake_dirty: self.storage_stake_dirty,
            logs_len: self.logs.len(),
        }
    }

    /// Restore all buffered effects to `mark`; already-spent gas and host
    /// budgets remain spent.
    pub fn rollback_to(&mut self, mark: HostSavepointV1) {
        self.pending_changes = mark.pending_changes;
        self.pending_stake = mark.pending_stake;
        self.storage_stake = mark.storage_stake;
        self.storage_stake_dirty = mark.storage_stake_dirty;
        self.logs.truncate(mark.logs_len);
    }

    /// Attach a per-program runtime storage-stake ledger (multi-tenant open
    /// registries); `STORAGE_WRITE` growth beyond `covered_bytes` traps
    /// `StorageFault` (601) before the host write, and `STORAGE_REMOVE`
    /// releases freed bytes.
    pub fn set_storage_stake(&mut self, stake: ProgramStakeRecordV1) {
        self.storage_stake = Some(stake);
        self.storage_stake_dirty = false;
        self.pending_stake = None;
    }

    /// Return the updated storage-stake ledger if a write or remove mutated it.
    pub fn updated_storage_stake(&self) -> Option<ProgramStakeRecordV1> {
        if self.storage_stake_dirty {
            self.storage_stake
        } else {
            None
        }
    }

    /// Inspect the current storage-stake ledger, if attached.
    pub fn storage_stake(&self) -> Option<ProgramStakeRecordV1> {
        self.storage_stake
    }

    /// Backend accessor for host-side callers/tests.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutable backend accessor.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Read the NEAR call input into host memory, capped at `max_len` bytes.
    pub fn input(&mut self, max_len: u64) -> Result<Vec<u8>, HostCode> {
        self.backend.input(max_len)
    }

    /// Read NEAR `prepaid_gas` in call mode; view mode refuses before calling
    /// the host import (it must use a pinned view ceiling instead).
    pub fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        if self.view_mode {
            return Err(HostCode::BudgetUnavailable);
        }
        self.backend.prepaid_gas()
    }

    fn overlay_lookup(&self, key: &[u8]) -> Option<Option<Vec<u8>>> {
        for change in self.pending_changes.iter().rev() {
            match change {
                StorageChangeV1::Write { key: k, value } if k.as_slice() == key => {
                    return Some(Some(value.clone()));
                }
                StorageChangeV1::Remove { key: k } if k.as_slice() == key => return Some(None),
                _ => {}
            }
        }
        None
    }

    fn reset_uncommitted(&mut self) {
        self.logs.clear();
        self.pending_changes.clear();
        self.pending_stake = None;
    }

    fn upsert_pending_write(&mut self, prefixed: Vec<u8>, value: Vec<u8>) -> Result<(), ErrorCode> {
        let existing_idx = self.pending_changes.iter().position(|change| match change {
            StorageChangeV1::Write { key, .. } | StorageChangeV1::Remove { key } => {
                key.as_slice() == prefixed.as_slice()
            }
        });
        let mut provisional = self.pending_stake.or(self.storage_stake);
        match existing_idx {
            Some(idx) => match &mut self.pending_changes[idx] {
                StorageChangeV1::Write { value: old, .. } => {
                    if let Some(stake) = provisional.as_mut() {
                        if value.len() > old.len() {
                            let delta = u64::try_from(value.len() - old.len())
                                .map_err(|_| ErrorCode::StorageFault)?;
                            stake.check_write_growth(delta)?;
                            stake.record_write_delta(delta)?;
                        } else if old.len() > value.len() {
                            let freed = u64::try_from(old.len() - value.len()).unwrap_or(u64::MAX);
                            stake.release_removed_bytes(freed);
                        }
                        self.pending_stake = Some(*stake);
                    }
                    *old = value;
                }
                slot @ StorageChangeV1::Remove { .. } => {
                    if let Some(stake) = provisional.as_mut() {
                        let added = ProgramStakeRecordV1::worst_case_write_bytes(
                            prefixed.len(),
                            value.len(),
                        )?;
                        stake.check_write_growth(added)?;
                        stake.record_write_delta(added)?;
                        self.pending_stake = Some(*stake);
                    }
                    *slot = StorageChangeV1::Write {
                        key: prefixed,
                        value,
                    };
                }
            },
            None => {
                if let Some(stake) = provisional.as_mut() {
                    let added =
                        ProgramStakeRecordV1::worst_case_write_bytes(prefixed.len(), value.len())?;
                    stake.check_write_growth(added)?;
                    stake.record_write_delta(added)?;
                    self.pending_stake = Some(*stake);
                }
                self.pending_changes.push(StorageChangeV1::Write {
                    key: prefixed,
                    value,
                });
            }
        }
        Ok(())
    }

    fn upsert_pending_remove(&mut self, prefixed: Vec<u8>) {
        let existing_idx = self.pending_changes.iter().position(|change| match change {
            StorageChangeV1::Write { key, .. } | StorageChangeV1::Remove { key } => {
                key.as_slice() == prefixed.as_slice()
            }
        });
        match existing_idx {
            Some(idx) => {
                if let StorageChangeV1::Write { key, value } = &self.pending_changes[idx] {
                    let mut provisional = self.pending_stake.or(self.storage_stake);
                    if let Some(stake) = provisional.as_mut() {
                        if let Ok(freed) =
                            ProgramStakeRecordV1::worst_case_write_bytes(key.len(), value.len())
                        {
                            stake.release_removed_bytes(freed);
                            self.pending_stake = Some(*stake);
                        }
                    }
                    self.pending_changes[idx] = StorageChangeV1::Remove { key: prefixed };
                }
            }
            None => {
                self.pending_changes
                    .push(StorageChangeV1::Remove { key: prefixed });
            }
        }
    }

    /// Drain buffered guest effects into a change set. No host mutation is
    /// applied until [`Self::commit_storage_changes`] succeeds.
    pub fn take_change_set(&mut self, value: &[u8]) -> HostChangeSetV1 {
        let storage_changes = core::mem::take(&mut self.pending_changes);
        let logs = core::mem::take(&mut self.logs)
            .into_iter()
            .map(|(topics, data)| HostLogEventV1 { topics, data })
            .collect();
        self.pending_stake = None;
        HostChangeSetV1 {
            storage_changes,
            logs,
            returned: value.to_vec(),
            storage_stake: None,
        }
    }

    /// Apply buffered storage writes/removes to the host backend and recompute
    /// the runtime storage-stake ledger. Logs and return bytes stay buffered
    /// until [`Self::finish_change_set`].
    pub fn commit_storage_changes(
        &mut self,
        change_set: &mut HostChangeSetV1,
    ) -> Result<(), ErrorCode> {
        if let Some(mut check_stake) = self.storage_stake {
            for change in &change_set.storage_changes {
                if let StorageChangeV1::Write { key, value } = change {
                    let added =
                        ProgramStakeRecordV1::worst_case_write_bytes(key.len(), value.len())?;
                    check_stake.check_write_growth(added)?;
                    check_stake.record_write_delta(added)?;
                }
            }
        }
        for change in &change_set.storage_changes {
            match change {
                StorageChangeV1::Write { key, value } => {
                    let worst_case_growth = if let Some(stake) = self.storage_stake {
                        let added =
                            ProgramStakeRecordV1::worst_case_write_bytes(key.len(), value.len())?;
                        stake.check_write_growth(added)?;
                        Some(added)
                    } else {
                        None
                    };
                    let usage_before = self.backend.storage_usage_bytes();
                    self.backend.storage_write(key, value)?;
                    if let (Some(stake), Some(worst_case)) =
                        (self.storage_stake.as_mut(), worst_case_growth)
                    {
                        let usage_after = self.backend.storage_usage_bytes();
                        match (usage_before, usage_after) {
                            (Some(before), Some(after)) if after >= before => {
                                stake.record_write_delta(after - before)?;
                            }
                            (Some(before), Some(after)) => {
                                stake.release_removed_bytes(before - after);
                            }
                            _ => stake.record_write_delta(worst_case)?,
                        }
                        self.storage_stake_dirty = true;
                    }
                }
                StorageChangeV1::Remove { key } => {
                    let usage_before = self.backend.storage_usage_bytes();
                    self.backend.storage_remove(key)?;
                    if let Some(stake) = self.storage_stake.as_mut() {
                        let usage_after = self.backend.storage_usage_bytes();
                        if let (Some(before), Some(after)) = (usage_before, usage_after) {
                            if before > after {
                                stake.release_removed_bytes(before - after);
                                self.storage_stake_dirty = true;
                            }
                        }
                    }
                }
            }
        }
        change_set.storage_stake = self.updated_storage_stake();
        Ok(())
    }

    /// Emit committed log frames and the successful return value.
    pub fn finish_change_set(&mut self, change_set: &HostChangeSetV1) {
        for event in &change_set.logs {
            let frame = encode_log_frame(&event.topics, &event.data);
            self.backend.log_utf8(&frame);
        }
        self.backend.value_return(&change_set.returned);
    }

    /// Buffered-write finishing path for construction/install handlers.
    pub fn finish_success(&mut self, value: &[u8]) {
        let mut change_set = self.take_change_set(value);
        if let Err(code) = self.commit_storage_changes(&mut change_set) {
            let _ = self.finish_vm_failure(code);
            return;
        }
        self.finish_change_set(&change_set);
    }

    /// Discard buffered effects and fail the NEAR call with `RVM-ERR <code>`.
    /// Never calls `value_return` (that would commit a failed call).
    pub fn finish_vm_failure(&mut self, code: ErrorCode) -> ErrorCode {
        self.reset_uncommitted();
        let (buf, len) = encode_vm_error_message(code);
        self.backend.fail_utf8(&buf[..len])
    }

    /// Discard buffered effects and fail the NEAR call with `RVM-HOST-ERR <code>`.
    pub fn finish_host_failure(&mut self, code: HostCode) -> ErrorCode {
        self.reset_uncommitted();
        let (buf, len) = encode_host_error_message(code);
        self.backend.fail_utf8(&buf[..len])
    }

    /// Discard buffered effects and fail the NEAR call with `RVM-FAIL`.
    pub fn finish_plain_failure(&mut self) -> ErrorCode {
        self.reset_uncommitted();
        self.backend.fail_utf8(b"RVM-FAIL")
    }
}

fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize]);
        out.push(HEX[(byte & 0x0f) as usize]);
    }
}

/// Pinned UTF-8-safe log framing: `RVM-LOG <topics_hex>:<data_hex>`.
pub fn encode_log_frame(topics: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 2 * (topics.len() + data.len()) + 1);
    out.extend_from_slice(b"RVM-LOG ");
    push_hex(&mut out, topics);
    out.push(b':');
    push_hex(&mut out, data);
    out
}

fn arg(args: &[u64], index: usize) -> Result<u64, ErrorCode> {
    args.get(index)
        .copied()
        .ok_or(ErrorCode::BadSyscallArgument)
}

/// Compute checked 256-bit `floor(a * y / d)` or `ceil(a * y / d)` using an
/// exact 512-bit intermediate product (`rattle_morpho_v2::u256::U256`).
///
/// Maps `Ok(q)` to `(q.to_be_bytes(), 0)`, `DivisionByZero` to `([0; 32], 1)`,
/// and `ArithmeticOverflow` to `([0; 32], 2)`.
pub fn compute_mul_div_u256(
    a: &[u8; 32],
    y: &[u8; 32],
    d: &[u8; 32],
    round_up: bool,
) -> Result<([u8; 32], u8), HostCode> {
    let a_u256 = rattle_morpho_v2::u256::U256::from_be_bytes(*a);
    let y_u256 = rattle_morpho_v2::u256::U256::from_be_bytes(*y);
    let d_u256 = rattle_morpho_v2::u256::U256::from_be_bytes(*d);
    let res = if round_up {
        a_u256.mul_div_up(y_u256, d_u256)
    } else {
        a_u256.mul_div_down(y_u256, d_u256)
    };
    match res {
        Ok(q) => Ok((q.to_be_bytes(), 0)),
        Err(rattle_morpho_v2::types::VaultError::DivisionByZero) => Ok(([0u8; 32], 1)),
        Err(rattle_morpho_v2::types::VaultError::ArithmeticOverflow) => Ok(([0u8; 32], 2)),
        Err(_) => Err(HostCode::BadRequest),
    }
}

fn map_precompile_host_error(code: HostCode) -> ErrorCode {
    match code {
        HostCode::UnsupportedOperation => ErrorCode::UnsupportedHostOperation,
        _ => ErrorCode::HostError,
    }
}

impl<B: NearHostBackend> SyscallHandler for NearHost<B> {
    fn ecall(
        &mut self,
        id: SyscallId,
        args: &[u64],
        memory: &mut LinearMemory,
        gas: &mut GasMeter,
        schedule: &GasSchedule,
    ) -> Result<u64, ErrorCode> {
        let arity = vm_syscalls::arity(id).ok_or(ErrorCode::IllegalSyscall)?;
        if args.len() != usize::from(arity) {
            return Err(ErrorCode::BadSyscallArgument);
        }
        if id == v1::STORAGE_SCAN_RANGE
            || (id == v1::KERNEL_CALL && matches!(self.dispatch, KernelDispatch::Disabled))
        {
            return Err(ErrorCode::UnsupportedHostOperation);
        }
        if self.current_static_mode()
            && matches!(id, v1::STORAGE_WRITE | v1::STORAGE_REMOVE | v1::EMIT_LOG)
        {
            return Err(ErrorCode::ReadOnlyMode);
        }
        if let Some(required) = required_capability_v1(id) {
            if !self.current_capabilities().contains(required) {
                return Err(ErrorCode::UnsupportedHostOperation);
            }
        }
        if self.view_mode && matches!(id, v1::STORAGE_WRITE | v1::STORAGE_REMOVE) {
            return Err(ErrorCode::ReadOnlyMode);
        }
        let limits = vm_spec::limits::ResourceLimits::default_limits();

        match id {
            v1::GAS_LEFT => {
                charge_syscall(gas, schedule, id, 0, 0)?;
                Ok(gas.remaining())
            }
            v1::READ_CONTEXT => {
                let mask = arg(args, 0)?;
                let out_ptr = arg(args, 1)?;
                let out_len = arg(args, 2)?;
                if mask & !READ_CONTEXT_FIELDS_KNOWN_V1 != 0 {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                validate_read_context_out_len(out_len)?;
                validate_guest_output_capacity(memory, out_ptr, out_len)?;
                charge_syscall(gas, schedule, id, 0, out_len)?;
                if self.view_mode {
                    validate_view_syscall(id, mask)?;
                }
                let ctx = self.backend.context(mask)?;
                let mut buf = [0u8; READ_CONTEXT_BORSH_MAX_LEN];
                let needed = ctx
                    .encode_selected(mask, &mut buf)
                    .map_err(|_| ErrorCode::ContextFault)?;
                if out_len < needed as u64 {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                write_guest_bytes(memory, out_ptr, out_len, &buf[..needed])?;
                Ok(needed as u64)
            }
            v1::STORAGE_READ => {
                let key_ptr = arg(args, 0)?;
                let key_len = arg(args, 1)?;
                let out_ptr = arg(args, 2)?;
                let out_len = arg(args, 3)?;
                validate_storage_key_len(key_len)?;
                let key = read_guest_bytes(memory, key_ptr, key_len)?;
                validate_guest_output_capacity(memory, out_ptr, out_len)?;
                let output = storage_read_charge_bytes(out_len, &limits)?;
                let io = key_len
                    .checked_add(limits.max_storage_value_bytes)
                    .ok_or(ErrorCode::BadSyscallArgument)?;
                self.storage_io_budget.check_io(io)?;
                let prefixed = guest_storage_key(&self.current_program_id(), &key);
                let warm = self.warm_keys.contains(&prefixed);
                charge_syscall_cost(gas, schedule, schedule.storage_read(warm), key_len, output)?;
                self.storage_io_budget.commit_io(io)?;
                // read_guest_bytes checked the nonempty key before charging.
                memory.mark_range_warm(key_ptr as u32, key.len())?;
                let value = match self.overlay_lookup(&prefixed) {
                    Some(value) => value,
                    None => self
                        .backend
                        .storage_read(&prefixed, limits.max_storage_value_bytes)?,
                };
                match value {
                    None => Ok(0),
                    Some(bytes) => {
                        let actual_len =
                            u32::try_from(bytes.len()).map_err(|_| ErrorCode::StorageFault)?;
                        if bytes.len() as u64 <= out_len {
                            write_guest_bytes(memory, out_ptr, out_len, &bytes)?;
                        }
                        if !warm {
                            self.warm_keys.insert(prefixed);
                        }
                        Ok(storage_read_result(true, actual_len))
                    }
                }
            }
            v1::STORAGE_WRITE => {
                let key_ptr = arg(args, 0)?;
                let key_len = arg(args, 1)?;
                let val_ptr = arg(args, 2)?;
                let val_len = arg(args, 3)?;
                let input = storage_write_charge_bytes(key_len, val_len, &limits)?;
                let key = read_guest_bytes(memory, key_ptr, key_len)?;
                let value = read_guest_bytes(memory, val_ptr, val_len)?;
                self.storage_io_budget.check_io(input)?;
                charge_syscall(gas, schedule, id, input, 0)?;
                self.storage_io_budget.commit_io(input)?;
                // read_guest_bytes validated both ranges before charging.
                memory.mark_range_warm(key_ptr as u32, key.len())?;
                if !value.is_empty() {
                    memory.mark_range_warm(val_ptr as u32, value.len())?;
                }
                let prefixed = guest_storage_key(&self.current_program_id(), &key);
                self.upsert_pending_write(prefixed.clone(), value)?;
                self.warm_keys.insert(prefixed);
                Ok(0)
            }
            v1::STORAGE_REMOVE => {
                let key_ptr = arg(args, 0)?;
                let key_len = arg(args, 1)?;
                validate_storage_key_len(key_len)?;
                let key = read_guest_bytes(memory, key_ptr, key_len)?;
                let io = key_len
                    .checked_add(limits.max_storage_value_bytes)
                    .ok_or(ErrorCode::BadSyscallArgument)?;
                self.storage_io_budget.check_io(io)?;
                charge_syscall(gas, schedule, id, key_len, 0)?;
                self.storage_io_budget.commit_io(io)?;
                // read_guest_bytes checked the nonempty key before charging.
                memory.mark_range_warm(key_ptr as u32, key.len())?;
                let prefixed = guest_storage_key(&self.current_program_id(), &key);
                self.warm_keys.remove(&prefixed);
                self.upsert_pending_remove(prefixed);
                Ok(0)
            }
            v1::EMIT_LOG => {
                let topics_ptr = arg(args, 0)?;
                let topics_len = arg(args, 1)?;
                let data_ptr = arg(args, 2)?;
                let data_len = arg(args, 3)?;
                let topics = read_guest_bytes(memory, topics_ptr, topics_len)?;
                let topic_count = validate_log_topics_blob_count(&topics)?;
                let data = read_guest_bytes(memory, data_ptr, data_len)?;
                self.log_budget.check_log(topics_len, data_len)?;
                let input = emit_log_topic_input_bytes(topic_count);
                charge_syscall(gas, schedule, id, input, data_len)?;
                self.log_budget.commit_log(topics_len, data_len)?;
                // read_guest_bytes validated both ranges before charging.
                if !topics.is_empty() {
                    memory.mark_range_warm(topics_ptr as u32, topics.len())?;
                }
                if !data.is_empty() {
                    memory.mark_range_warm(data_ptr as u32, data.len())?;
                }
                self.logs.push((topics, data));
                Ok(0)
            }
            v1::KERNEL_CALL => {
                let req_ptr = arg(args, 0)?;
                let req_len = arg(args, 1)?;
                let out_ptr = arg(args, 2)?;
                let out_len = arg(args, 3)?;
                let header = v1::KERNEL_CALL_REQUEST_HEADER_BYTES_V1;
                if req_len < header
                    || req_len - header > MAX_CALL_ARGS_BYTES_V1
                    || out_len > MAX_RETURN_BYTES_V1
                    || req_ptr > u32::MAX as u64
                {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                let request = read_guest_bytes(memory, req_ptr, req_len)?;
                let mut kernel_hash = [0u8; 32];
                kernel_hash.copy_from_slice(&request[..32]);
                let selector =
                    u32::from_le_bytes([request[32], request[33], request[34], request[35]]);
                let flags =
                    u32::from_le_bytes([request[36], request[37], request[38], request[39]]);
                let input_len =
                    u32::from_le_bytes([request[40], request[41], request[42], request[43]]);
                if flags & !v1::KERNEL_CALL_FLAG_STATIC_V1 != 0
                    || u64::from(input_len) != req_len - header
                {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                let static_call = flags & v1::KERNEL_CALL_FLAG_STATIC_V1 != 0;
                if self.current_static_mode() && !static_call {
                    return Err(ErrorCode::ReadOnlyMode);
                }
                validate_guest_output_capacity(memory, out_ptr, out_len)?;
                if matches!(self.dispatch, KernelDispatch::Pending(_)) {
                    return Err(ErrorCode::InternalError);
                }
                charge_syscall(gas, schedule, v1::KERNEL_CALL, req_len, out_len)?;
                // read_guest_bytes validated the entire request, including the mandatory header.
                memory.mark_range_warm(req_ptr as u32, request.len())?;
                self.dispatch = KernelDispatch::Pending(PendingKernelCallV1 {
                    kernel_hash,
                    selector,
                    static_call,
                    input: request[header as usize..].to_vec(),
                    out_ptr,
                    out_len,
                });
                Ok(0)
            }
            v1::KECCAK256 => {
                let in_ptr = arg(args, 0)?;
                let in_len = arg(args, 1)?;
                let out_ptr = arg(args, 2)?;
                if in_ptr > u32::MAX as u64
                    || out_ptr > u32::MAX as u64
                    || in_len > MAX_PRECOMPILE_INPUT_BYTES_V1
                {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                let input = read_guest_bytes(memory, in_ptr, in_len)?;
                validate_guest_output_capacity(memory, out_ptr, v1::KECCAK256_OUTPUT_BYTES_V1)?;
                charge_syscall(gas, schedule, id, in_len, v1::KECCAK256_OUTPUT_BYTES_V1)?;
                // read_guest_bytes already checked permissions. Empty reads touch no pages.
                if !input.is_empty() {
                    memory.mark_range_warm(in_ptr as u32, input.len())?;
                }
                let digest = self
                    .backend
                    .keccak256(&input)
                    .map_err(map_precompile_host_error)?;
                write_guest_bytes(memory, out_ptr, v1::KECCAK256_OUTPUT_BYTES_V1, &digest)?;
                Ok(0)
            }
            v1::ECRECOVER => {
                let in_ptr = arg(args, 0)?;
                let in_len = arg(args, 1)?;
                let out_ptr = arg(args, 2)?;
                if in_ptr > u32::MAX as u64
                    || out_ptr > u32::MAX as u64
                    || in_len != v1::ECRECOVER_INPUT_BYTES_V1
                    || in_len > MAX_PRECOMPILE_INPUT_BYTES_V1
                {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                let input = read_guest_bytes(memory, in_ptr, in_len)?;
                validate_guest_output_capacity(memory, out_ptr, v1::ECRECOVER_OUTPUT_BYTES_V1)?;
                if input.len() != v1::ECRECOVER_INPUT_BYTES_V1 as usize
                    || input[32..63].iter().any(|&byte| byte != 0)
                {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&input[0..32]);
                let v = input[63];
                let mut r = [0u8; 32];
                r.copy_from_slice(&input[64..96]);
                let mut s = [0u8; 32];
                s.copy_from_slice(&input[96..128]);
                charge_syscall(gas, schedule, id, in_len, v1::ECRECOVER_OUTPUT_BYTES_V1)?;
                // read_guest_bytes checked permissions before charging.
                memory.mark_range_warm(in_ptr as u32, input.len())?;
                let recovered = self
                    .backend
                    .ecrecover(&digest, v, &r, &s)
                    .map_err(map_precompile_host_error)?;
                let mut out = [0u8; 32];
                let status = match recovered {
                    Some(address) if v == 27 || v == 28 => {
                        out[12..32].copy_from_slice(&address);
                        1
                    }
                    _ => 0,
                };
                // The backend cannot change guest memory after capacity validation.
                vm_syscalls::write_prevalidated_guest_bytes(
                    memory,
                    out_ptr as u32,
                    v1::ECRECOVER_OUTPUT_BYTES_V1,
                    &out,
                )?;
                Ok(status)
            }
            v1::MULDIV256 => {
                let in_ptr = arg(args, 0)?;
                let in_len = arg(args, 1)?;
                let out_ptr = arg(args, 2)?;
                let round_up = arg(args, 3)?;
                if in_ptr > u32::MAX as u64
                    || out_ptr > u32::MAX as u64
                    || in_len != v1::MULDIV256_INPUT_BYTES_V1
                    || in_len > MAX_PRECOMPILE_INPUT_BYTES_V1
                {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                let round_up_bool = validate_muldiv256_round_up(round_up)?;
                let input = read_guest_bytes(memory, in_ptr, in_len)?;
                validate_guest_output_capacity(memory, out_ptr, v1::MULDIV256_OUTPUT_BYTES_V1)?;
                if input.len() != v1::MULDIV256_INPUT_BYTES_V1 as usize {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                let mut a = [0u8; 32];
                a.copy_from_slice(&input[0..32]);
                let mut y = [0u8; 32];
                y.copy_from_slice(&input[32..64]);
                let mut d = [0u8; 32];
                d.copy_from_slice(&input[64..96]);
                charge_syscall(gas, schedule, id, in_len, v1::MULDIV256_OUTPUT_BYTES_V1)?;
                // read_guest_bytes checked permissions before charging.
                memory.mark_range_warm(in_ptr as u32, input.len())?;
                let (quotient, status) = self
                    .backend
                    .mul_div_u256(&a, &y, &d, round_up_bool)
                    .map_err(map_precompile_host_error)?;
                if status > 2 {
                    return Err(ErrorCode::HostError);
                }
                if status == 0 {
                    // The backend receives copied operands, not guest memory.
                    vm_syscalls::write_prevalidated_guest_bytes(
                        memory,
                        out_ptr as u32,
                        v1::MULDIV256_OUTPUT_BYTES_V1,
                        &quotient,
                    )?;
                }
                Ok(u64::from(status))
            }
            _ => Err(ErrorCode::IllegalSyscall),
        }
    }
}

/// Pack the canonical max-length `RVM-ERR`/`RVM-HOST-ERR` framing tests.
#[cfg(test)]
mod tests {
    mod emit_log;
    mod kernel_call;
    mod storage_remove;
    mod storage_write;

    use super::*;
    use alloc::vec;
    use vm_memory::PageRegion;
    use vm_types::{
        AccountIdV1, READ_CONTEXT_FIELD_BLOCK_HEIGHT, READ_CONTEXT_FIELD_PREDECESSOR,
        READ_CONTEXT_VERSION_V1,
    };

    struct MockBackend {
        input: Vec<u8>,
        prepaid: Gas,
        storage: Vec<(Vec<u8>, Vec<u8>)>,
        context_mask: u64,
        context: ReadContextV1,
        logs: Vec<Vec<u8>>,
        returned: Option<Vec<u8>>,
        failure: Option<Vec<u8>>,
        prepaid_calls: u32,
        storage_reads: u32,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                input: Vec::new(),
                prepaid: 1_000_000,
                storage: Vec::new(),
                context_mask: 0,
                context: ReadContextV1 {
                    version: READ_CONTEXT_VERSION_V1,
                    predecessor_account_id: AccountIdV1::empty(),
                    signer_account_id: AccountIdV1::empty(),
                    attached_deposit: 0,
                    block_height: 0,
                    block_timestamp: 0,
                    block_index: 0,
                    epoch_height: 0,
                    random_seed: [0u8; 32],
                    current_account_id: AccountIdV1::empty(),
                    storage_usage: 0,
                    account_balance: 0,
                },
                logs: Vec::new(),
                returned: None,
                failure: None,
                prepaid_calls: 0,
                storage_reads: 0,
            }
        }
    }

    impl NearHostBackend for MockBackend {
        fn input(&mut self, max_len: u64) -> Result<Vec<u8>, HostCode> {
            if self.input.len() as u64 > max_len {
                return Err(HostCode::BadRequest);
            }
            Ok(self.input.clone())
        }

        fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
            self.prepaid_calls += 1;
            Ok(self.prepaid)
        }

        fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
            self.storage_reads += 1;
            for (k, v) in &self.storage {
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
            for (k, v) in &mut self.storage {
                if k.as_slice() == key {
                    *v = value.to_vec();
                    return Ok(());
                }
            }
            self.storage.push((key.to_vec(), value.to_vec()));
            Ok(())
        }

        fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
            self.storage.retain(|(k, _)| k.as_slice() != key);
            Ok(())
        }

        fn context(&mut self, mask: u64) -> Result<ReadContextV1, ErrorCode> {
            self.context_mask = mask;
            Ok(self.context)
        }

        fn log_utf8(&mut self, bytes: &[u8]) {
            self.logs.push(bytes.to_vec());
        }

        fn value_return(&mut self, bytes: &[u8]) {
            self.returned = Some(bytes.to_vec());
        }

        fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode {
            self.failure = Some(bytes.to_vec());
            ErrorCode::HostError
        }
    }

    fn make_host(view_mode: bool) -> NearHost<MockBackend> {
        let pid = [0x11u8; 32];
        NearHost::new(MockBackend::new(), pid, view_mode)
    }

    fn mem() -> LinearMemory {
        let mut memory = LinearMemory::new(1024);
        memory.set_region(0, 4096, PageRegion::Heap).ok();
        memory
    }

    #[test]
    fn input_and_prepaid_gas_adapters_guard_modes_and_caps() {
        let mut host = make_host(false);
        host.backend_mut().input = vec![1, 2, 3];
        assert_eq!(host.input(3), Ok(vec![1, 2, 3]));
        assert_eq!(host.input(2), Err(HostCode::BadRequest));
        assert_eq!(host.prepaid_gas(), Ok(1_000_000));
        assert_eq!(host.backend().prepaid_calls, 1);

        let mut view = make_host(true);
        assert_eq!(view.prepaid_gas(), Err(HostCode::BudgetUnavailable));
        assert_eq!(view.backend().prepaid_calls, 0);
    }

    #[test]
    fn kernel_call_requires_a_scheduler() {
        let mut host = make_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let header = v1::KERNEL_CALL_REQUEST_HEADER_BYTES_V1;
        memory
            .copy_into(0, &[0; v1::KERNEL_CALL_REQUEST_HEADER_BYTES_V1 as usize])
            .expect("empty request");
        for scoped in [false, true] {
            if scoped {
                host.push_kernel_scope([2; 32], KernelCapabilitiesV1::ALL, false);
            }
            assert_eq!(
                host.ecall(
                    v1::KERNEL_CALL,
                    &[0, header, 64, 8],
                    &mut memory,
                    &mut gas,
                    GasSchedule::v1()
                ),
                Err(ErrorCode::UnsupportedHostOperation)
            );
            assert!(host.take_pending_kernel_call().is_none());
            assert_eq!(gas.remaining(), 1_000_000);
            assert!(!memory.is_warm(0));
        }
    }

    #[test]
    fn storage_warmth_tracks_kernel_namespace() {
        let mut host = make_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        memory.copy_into(0, b"k").expect("key");
        host.backend_mut()
            .storage_write(&guest_storage_key(&[2; 32], b"k"), b"x")
            .expect("seed");
        host.ecall(
            v1::STORAGE_WRITE,
            &[0, 1, 0, 1],
            &mut memory,
            &mut gas,
            schedule,
        )
        .expect("parent write");

        let read = |host: &mut NearHost<MockBackend>,
                    gas: &mut GasMeter,
                    memory: &mut LinearMemory,
                    warm| {
            let mut expected = GasMeter::new(gas.remaining());
            let output =
                storage_read_charge_bytes(1, &vm_spec::limits::ResourceLimits::default_limits())
                    .expect("charge");
            charge_syscall_cost(
                &mut expected,
                schedule,
                schedule.storage_read(warm),
                1,
                output,
            )
            .expect("gas");
            assert_eq!(
                host.ecall(v1::STORAGE_READ, &[0, 1, 8, 1], memory, gas, schedule),
                Ok(storage_read_result(true, 1))
            );
            assert_eq!(gas.remaining(), expected.remaining());
        };
        host.push_kernel_scope([2; 32], KernelCapabilitiesV1::ALL, false);
        read(&mut host, &mut gas, &mut memory, false);
        read(&mut host, &mut gas, &mut memory, true);
        host.ecall(v1::STORAGE_REMOVE, &[0, 1], &mut memory, &mut gas, schedule)
            .expect("child remove");
        assert!(host.pop_kernel_scope());
        read(&mut host, &mut gas, &mut memory, true);
        assert_eq!(memory.slice(8, 1).expect("parent value"), b"k");
    }

    #[test]
    fn storage_read_rejects_bad_ranges_before_charging() {
        let mut host = make_host(false);
        let mut memory = LinearMemory::new(3 * 4096);
        memory.set_region(0, 4096, PageRegion::Stack).unwrap();
        memory.copy_into(8192, b"keep").unwrap();
        let mut gas = GasMeter::new(0);
        for args in [
            [4096, 0, 8192, 4],
            [4095, 2, 8192, 4],
            [1 << 32, 1, 8192, 4],
            [8191, 2, 1, 4],
            [8191, 2, 12287, 4],
        ] {
            assert_eq!(
                host.ecall(
                    v1::STORAGE_READ,
                    &args,
                    &mut memory,
                    &mut gas,
                    GasSchedule::v1()
                ),
                Err(ErrorCode::BadSyscallArgument)
            );
        }
        assert_eq!(host.backend().storage_reads, 0);
        assert_eq!(host.storage_io_budget.used_bytes(), 0);
        assert_eq!(memory.slice(8192, 4).unwrap(), b"keep");
        for page in 0..memory.page_count() {
            assert!(!memory.is_warm(page));
            assert!(!memory.is_dirty(page));
        }
    }

    #[test]
    fn storage_read_cross_page_key_warms_only_after_charge() {
        let schedule = GasSchedule::v1();
        let limits = vm_spec::limits::ResourceLimits::default_limits();
        let output = storage_read_charge_bytes(8, &limits).unwrap();
        for hit in [false, true] {
            let mut host = make_host(false);
            let key = guest_storage_key(&host.current_program_id(), b"abc");
            if hit {
                host.backend_mut().storage_write(&key, b"xyz").unwrap();
            }
            // Retry with fresh pages: only a previous hit warms the storage slot.
            for previous_reads in 0..2 {
                let mut memory = LinearMemory::new(4 * 4096);
                memory.copy_into(4095, b"abc").unwrap();
                memory.copy_into(12284, b"........").unwrap();
                let args = &[4095, 3, 12284, 8];
                let warm = hit && previous_reads == 1;
                let mut expected = GasMeter::new(1_000_000);
                charge_syscall_cost(
                    &mut expected,
                    schedule,
                    schedule.storage_read(warm),
                    3,
                    output,
                )
                .unwrap();
                let cost = expected.consumed();
                let io = host.storage_io_budget.used_bytes();
                let mut short = GasMeter::new(cost - 1);
                assert_eq!(
                    host.ecall(v1::STORAGE_READ, args, &mut memory, &mut short, schedule),
                    Err(ErrorCode::OutOfGas)
                );
                assert_eq!(short.remaining(), cost - 1);
                assert_eq!(host.storage_io_budget.used_bytes(), io);
                assert_eq!(host.backend().storage_reads, previous_reads);
                assert_eq!(host.warm_keys.contains(&key), warm);
                assert_eq!(memory.slice(12284, 8).unwrap(), b"........");
                for page in 0..4 {
                    assert!(!memory.is_warm(page));
                    assert!(!memory.is_dirty(page));
                }

                let mut exact = GasMeter::new(cost);
                assert_eq!(
                    host.ecall(v1::STORAGE_READ, args, &mut memory, &mut exact, schedule),
                    Ok(if hit { storage_read_result(true, 3) } else { 0 })
                );
                assert_eq!(exact.remaining(), 0);
                assert_eq!(host.backend().storage_reads, previous_reads + 1);
                assert_eq!(host.warm_keys.contains(&key), hit);
                let bytes = if hit { b"xyz....." } else { b"........" };
                assert_eq!(memory.slice(12284, 8).unwrap(), bytes);
                assert_eq!(
                    [0, 1, 2, 3].map(|p| memory.is_warm(p)),
                    [true, true, hit, false]
                );
                assert_eq!(
                    [0, 1, 2, 3].map(|p| memory.is_dirty(p)),
                    [false, false, hit, false]
                );
            }
        }
    }

    #[test]
    fn storage_is_program_namespaced_warm_and_reads_descriptors() {
        let mut h = make_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        memory.copy_into(0, b"key").expect("key");
        memory.copy_into(8, b"value").expect("value");

        assert_eq!(
            h.ecall(
                v1::STORAGE_WRITE,
                &[0, 3, 8, 5],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert!(h.backend().storage.is_empty());
        let key = guest_storage_key(&h.current_program_id(), b"key");
        assert!(h.warm_keys.contains(&key));

        let read_result = h
            .ecall(
                v1::STORAGE_READ,
                &[0, 3, 16, 5],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("read");
        assert_eq!(read_result, storage_read_result(true, 5));
        assert_eq!(memory.slice(16, 5).expect("out"), b"value");

        // Oversized output capacity still returns descriptor and writes nothing.
        let read_result = h
            .ecall(
                v1::STORAGE_READ,
                &[0, 3, 64, 2],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("probe read");
        assert_eq!(read_result, storage_read_result(true, 5));
        assert_eq!(memory.slice(64, 2).expect("unwritten"), [0, 0]);

        assert_eq!(
            h.ecall(v1::STORAGE_REMOVE, &[0, 3], &mut memory, &mut gas, schedule),
            Ok(0)
        );
        assert!(h.backend().storage.is_empty());
        assert!(!h.warm_keys.contains(&key));
    }

    #[test]
    fn change_set_is_applied_once_on_success_and_discarded_on_failure() {
        let mut h = make_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        memory.copy_into(0, b"key").expect("key");
        memory.copy_into(8, b"value").expect("value");
        memory.copy_into(128, b"hello").expect("payload");

        h.ecall(
            v1::STORAGE_WRITE,
            &[0, 3, 8, 5],
            &mut memory,
            &mut gas,
            schedule,
        )
        .expect("buffer storage write");
        h.ecall(
            v1::EMIT_LOG,
            &[0, 0, 128, 5],
            &mut memory,
            &mut gas,
            schedule,
        )
        .expect("buffer log");
        assert!(h.backend().storage.is_empty());
        assert!(h.backend().logs.is_empty());

        h.ecall(
            v1::STORAGE_READ,
            &[0, 3, 16, 5],
            &mut memory,
            &mut gas,
            schedule,
        )
        .expect("read the pending overlay");
        assert_eq!(memory.slice(16, 5).expect("out"), b"value");

        let mut change_set = h.take_change_set(b"done");
        assert_eq!(change_set.storage_changes.len(), 1);
        assert_eq!(change_set.logs.len(), 1);
        assert_eq!(change_set.returned, b"done");
        h.commit_storage_changes(&mut change_set)
            .expect("apply buffered storage");
        h.finish_change_set(&change_set);
        assert_eq!(h.backend().storage.len(), 1);
        assert!(h.backend().storage[0].0.ends_with(b"key"));
        assert_eq!(h.backend().storage[0].1, b"value");
        assert_eq!(h.backend().logs.len(), 1);
        assert_eq!(h.backend().returned.as_deref(), Some(b"done".as_slice()));

        let mut aborted = make_host(false);
        aborted
            .ecall(
                v1::STORAGE_WRITE,
                &[0, 3, 8, 5],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("buffer another write");
        aborted
            .ecall(
                v1::EMIT_LOG,
                &[0, 0, 128, 5],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("buffer another log");
        aborted.finish_vm_failure(ErrorCode::UserAbort);
        assert!(aborted.backend().storage.is_empty());
        assert!(aborted.backend().logs.is_empty());
        let discarded = aborted.take_change_set(b"ignored");
        assert!(discarded.storage_changes.is_empty());
        assert!(discarded.logs.is_empty());
    }

    #[test]
    fn change_set_coalesces_writes_and_releases_provisional_stake_on_remove() {
        let mut h = make_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        memory.copy_into(0, b"key").expect("key");
        memory.copy_into(8, b"val01").expect("val1");
        memory.copy_into(16, b"val02").expect("val2");

        // Exact stake for one write of key(36 bytes prefixed) + value(5 bytes).
        let one_write =
            ProgramStakeRecordV1::worst_case_write_bytes(33 + 3, 5).expect("worst case");
        h.set_storage_stake(ProgramStakeRecordV1 {
            covered_bytes: one_write,
            used_bytes: 0,
        });

        // Two same-size writes to the same key must coalesce and not double-charge stake.
        h.ecall(
            v1::STORAGE_WRITE,
            &[0, 3, 8, 5],
            &mut memory,
            &mut gas,
            schedule,
        )
        .expect("first write");
        h.ecall(
            v1::STORAGE_WRITE,
            &[0, 3, 16, 5],
            &mut memory,
            &mut gas,
            schedule,
        )
        .expect("overwrite same key within stake");

        // Remove releases provisional stake so a subsequent write fits again.
        h.ecall(v1::STORAGE_REMOVE, &[0, 3], &mut memory, &mut gas, schedule)
            .expect("remove pending key");
        let after_remove = h
            .ecall(
                v1::STORAGE_READ,
                &[0, 3, 32, 5],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("read after remove");
        assert_eq!(after_remove, 0);

        h.ecall(
            v1::STORAGE_WRITE,
            &[0, 3, 16, 5],
            &mut memory,
            &mut gas,
            schedule,
        )
        .expect("re-write after remove fits in stake");

        let mut cs = h.take_change_set(b"ok");
        assert_eq!(cs.storage_changes.len(), 1);
        match &cs.storage_changes[0] {
            StorageChangeV1::Write { value, .. } => assert_eq!(value, b"val02"),
            other => panic!("expected coalesced write, got {other:?}"),
        }
        h.commit_storage_changes(&mut cs).expect("commit coalesced");
        assert_eq!(h.backend().storage.len(), 1);
        assert_eq!(h.backend().storage[0].1, b"val02");
    }

    #[test]
    fn view_mode_rejects_storage_mutation_before_charge_or_effect() {
        let mut h = make_host(true);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        memory.copy_into(0, b"key").expect("key");
        memory.copy_into(8, b"value").expect("value");
        let start = gas.remaining();
        assert_eq!(
            h.ecall(
                v1::STORAGE_WRITE,
                &[0, 3, 8, 5],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::ReadOnlyMode)
        );
        assert_eq!(gas.remaining(), start);
        assert!(h.backend().storage.is_empty());
        assert_eq!(
            h.ecall(v1::STORAGE_REMOVE, &[0, 3], &mut memory, &mut gas, schedule),
            Err(ErrorCode::ReadOnlyMode)
        );
    }

    #[test]
    fn context_selects_host_imports_and_view_mode_rejects_call_only_after_charge() {
        let mut h = make_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        h.backend_mut().context.predecessor_account_id =
            AccountIdV1::from_bytes(b"bob").expect("id");
        h.backend_mut().context.block_height = 42;
        let mask = READ_CONTEXT_FIELD_PREDECESSOR | READ_CONTEXT_FIELD_BLOCK_HEIGHT;
        let needed = h
            .ecall(
                v1::READ_CONTEXT,
                &[mask, 0, 64],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("context");
        assert_eq!(h.backend().context_mask, mask);
        assert!(needed > 0);
        assert_eq!(memory.read_u8(0), Ok(1));

        let mut view = make_host(true);
        let mut vgas = GasMeter::new(1_000_000);
        let start = vgas.remaining();
        assert_eq!(
            view.ecall(
                v1::READ_CONTEXT,
                &[READ_CONTEXT_FIELD_PREDECESSOR, 0, 64],
                &mut memory,
                &mut vgas,
                schedule
            ),
            Err(ErrorCode::ContextFault)
        );
        assert!(vgas.remaining() < start);
        assert_eq!(view.backend().context_mask, 0);

        // Static unknown bits / bad capacity are 501 before charge.
        let mut gas2 = GasMeter::new(1_000_000);
        let start2 = gas2.remaining();
        assert_eq!(
            view.ecall(
                v1::READ_CONTEXT,
                &[1u64 << 63, 0, 64],
                &mut memory,
                &mut gas2,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(gas2.remaining(), start2);
    }

    #[test]
    fn logs_are_buffered_until_success_and_failures_use_canonical_messages() {
        let mut h = make_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        memory.copy_into(0, b"abc").expect("data");
        assert_eq!(
            h.ecall(v1::EMIT_LOG, &[0, 0, 0, 3], &mut memory, &mut gas, schedule),
            Ok(0)
        );
        assert!(h.backend().logs.is_empty());
        h.finish_success(b"ok");
        assert_eq!(h.backend().logs, vec![b"RVM-LOG :616263".to_vec()]);
        assert_eq!(h.backend().returned.as_deref(), Some(&b"ok"[..]));

        let mut vm_fail = make_host(false);
        assert_eq!(
            vm_fail.ecall(v1::EMIT_LOG, &[0, 0, 0, 3], &mut memory, &mut gas, schedule),
            Ok(0)
        );
        assert_eq!(
            vm_fail.finish_vm_failure(ErrorCode::OutOfGas),
            ErrorCode::HostError
        );
        assert!(vm_fail.backend().logs.is_empty());
        assert_eq!(
            vm_fail.backend().failure.as_deref(),
            Some(&b"RVM-ERR 400"[..])
        );
        assert!(vm_fail.backend().returned.is_none());

        let mut host_fail = make_host(false);
        assert_eq!(
            host_fail.ecall(v1::EMIT_LOG, &[0, 0, 0, 3], &mut memory, &mut gas, schedule),
            Ok(0)
        );
        assert_eq!(
            host_fail.finish_host_failure(HostCode::InstallRejected),
            ErrorCode::HostError
        );
        assert!(host_fail.backend().logs.is_empty());
        assert!(host_fail.backend().returned.is_none());
        assert_eq!(
            host_fail.backend().failure.as_deref(),
            Some(&b"RVM-HOST-ERR 705"[..])
        );
        let mut plain = make_host(false);
        assert_eq!(
            plain.ecall(v1::EMIT_LOG, &[0, 0, 0, 3], &mut memory, &mut gas, schedule),
            Ok(0)
        );
        assert_eq!(plain.finish_plain_failure(), ErrorCode::HostError);
        assert!(plain.backend().logs.is_empty());
        assert!(plain.backend().returned.is_none());
        assert_eq!(plain.backend().failure.as_deref(), Some(&b"RVM-FAIL"[..]));
    }

    #[test]
    fn log_frame_is_pinned_ascii_hex_and_unknown_syscalls_fail_before_charge() {
        assert_eq!(encode_log_frame(&[], &[]), b"RVM-LOG :".to_vec());
        assert_eq!(
            encode_log_frame(&[0xFF], &[0, 1]),
            b"RVM-LOG ff:0001".to_vec()
        );
        let mut h = make_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let start = gas.remaining();
        let schedule = GasSchedule::v1();
        assert_eq!(
            h.ecall(0, &[], &mut memory, &mut gas, schedule),
            Err(ErrorCode::IllegalSyscall)
        );
        assert_eq!(gas.remaining(), start);
    }

    struct PrecompileMockBackend {
        inner: MockBackend,
        precompile_error: Option<HostCode>,
        keccak_calls: u32,
        ecrecover_calls: u32,
        muldiv_calls: u32,
    }

    impl PrecompileMockBackend {
        fn software() -> Self {
            Self {
                inner: MockBackend::new(),
                precompile_error: None,
                keccak_calls: 0,
                ecrecover_calls: 0,
                muldiv_calls: 0,
            }
        }

        fn failing(code: HostCode) -> Self {
            Self {
                inner: MockBackend::new(),
                precompile_error: Some(code),
                keccak_calls: 0,
                ecrecover_calls: 0,
                muldiv_calls: 0,
            }
        }
    }

    impl NearHostBackend for PrecompileMockBackend {
        fn input(&mut self, max_len: u64) -> Result<Vec<u8>, HostCode> {
            self.inner.input(max_len)
        }

        fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
            self.inner.prepaid_gas()
        }

        fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
            self.inner.storage_read(key, max_len)
        }

        fn storage_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), ErrorCode> {
            self.inner.storage_write(key, value)
        }

        fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
            self.inner.storage_remove(key)
        }

        fn context(&mut self, mask: u64) -> Result<ReadContextV1, ErrorCode> {
            self.inner.context(mask)
        }

        fn keccak256(&mut self, data: &[u8]) -> Result<[u8; 32], HostCode> {
            self.keccak_calls += 1;
            if let Some(err) = self.precompile_error {
                return Err(err);
            }
            let mut port = rattle_morpho_v2::crypto::SoftwarePrecompile;
            Ok(rattle_morpho_v2::crypto::PrecompilePort::keccak256(
                &mut port, data,
            ))
        }

        fn ecrecover(
            &mut self,
            digest: &[u8; 32],
            v: u8,
            r: &[u8; 32],
            s: &[u8; 32],
        ) -> Result<Option<[u8; 20]>, HostCode> {
            self.ecrecover_calls += 1;
            if let Some(err) = self.precompile_error {
                return Err(err);
            }
            let mut port = rattle_morpho_v2::crypto::SoftwarePrecompile;
            Ok(rattle_morpho_v2::crypto::PrecompilePort::ecrecover(
                &mut port, digest, v, r, s,
            ))
        }

        fn mul_div_u256(
            &mut self,
            a: &[u8; 32],
            y: &[u8; 32],
            d: &[u8; 32],
            round_up: bool,
        ) -> Result<([u8; 32], u8), HostCode> {
            self.muldiv_calls += 1;
            if let Some(err) = self.precompile_error {
                return Err(err);
            }
            compute_mul_div_u256(a, y, d, round_up)
        }

        fn log_utf8(&mut self, bytes: &[u8]) {
            self.inner.log_utf8(bytes);
        }

        fn value_return(&mut self, bytes: &[u8]) {
            self.inner.value_return(bytes);
        }

        fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode {
            self.inner.fail_utf8(bytes)
        }
    }

    fn make_precompile_host(view_mode: bool) -> NearHost<PrecompileMockBackend> {
        NearHost::new(PrecompileMockBackend::software(), [0x22u8; 32], view_mode)
    }

    fn known_eth_signature() -> ([u8; 32], u8, [u8; 32], [u8; 32], [u8; 20]) {
        // Independent Ethereum signing vector (privkey 0x4c08...2318).
        let msg: [u8; 42] = [
            0xe9, 0x80, 0x85, 0x04, 0xe3, 0xb2, 0x92, 0x00, 0x83, 0x1e, 0x84, 0x80, 0x94, 0xf0,
            0x10, 0x9f, 0xc8, 0xdf, 0x28, 0x30, 0x27, 0xb6, 0x28, 0x5c, 0xc8, 0x89, 0xf5, 0xaa,
            0x62, 0x4e, 0xac, 0x1f, 0x55, 0x84, 0x3b, 0x9a, 0xca, 0x00, 0x80, 0x01, 0x80, 0x80,
        ];
        let digest = rattle_morpho_v2::crypto::keccak256(&msg);
        let r: [u8; 32] = [
            0xc9, 0xcf, 0x86, 0x33, 0x3b, 0xcb, 0x06, 0x5d, 0x14, 0x00, 0x32, 0xec, 0xaa, 0xb5,
            0xd9, 0x28, 0x1b, 0xde, 0x80, 0xf2, 0x1b, 0x96, 0x87, 0xb3, 0xe9, 0x41, 0x61, 0xde,
            0x42, 0xd5, 0x18, 0x95,
        ];
        let s: [u8; 32] = [
            0x72, 0x7a, 0x10, 0x8a, 0x0b, 0x8d, 0x10, 0x14, 0x65, 0x41, 0x40, 0x33, 0xc3, 0xf7,
            0x05, 0xa9, 0xc7, 0xb8, 0x26, 0xe5, 0x96, 0x76, 0x60, 0x46, 0xee, 0x11, 0x83, 0xdb,
            0xc8, 0xae, 0xaa, 0x68,
        ];
        let expected_addr: [u8; 20] = [
            0x2c, 0x75, 0x36, 0xe3, 0x60, 0x5d, 0x9c, 0x16, 0xa7, 0xa3, 0xd7, 0xb1, 0x89, 0x8e,
            0x52, 0x93, 0x96, 0xa6, 0x5c, 0x23,
        ];
        (digest, 27, r, s, expected_addr)
    }

    fn encode_ecrecover_input(
        digest: &[u8; 32],
        v_word: &[u8; 32],
        r: &[u8; 32],
        s: &[u8; 32],
    ) -> [u8; 128] {
        let mut buf = [0u8; 128];
        buf[0..32].copy_from_slice(digest);
        buf[32..64].copy_from_slice(v_word);
        buf[64..96].copy_from_slice(r);
        buf[96..128].copy_from_slice(s);
        buf
    }

    #[test]
    fn keccak_warms_only_after_charging_and_hashes_before_overwrite() {
        let mut host = make_precompile_host(true);
        let mut memory = LinearMemory::new(4 * 4096);
        memory.copy_into(8191, b"abc").unwrap();
        let args = &[8191, 3, 8192];
        let mut short = GasMeter::new(2035);
        assert_eq!(
            host.ecall(
                v1::KECCAK256,
                args,
                &mut memory,
                &mut short,
                GasSchedule::v1()
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(short.remaining(), 2035);
        assert!(!memory.is_warm(1));
        assert!(!memory.is_warm(2));
        assert_eq!(host.backend().keccak_calls, 0);

        let mut exact = GasMeter::new(2036); // dispatch + base + one input word
        assert_eq!(
            host.ecall(
                v1::KECCAK256,
                args,
                &mut memory,
                &mut exact,
                GasSchedule::v1()
            ),
            Ok(0)
        );
        assert_eq!(exact.remaining(), 0);
        assert_eq!(
            memory.slice(8192, 32).unwrap(),
            rattle_morpho_v2::crypto::keccak256(b"abc")
        );
        assert!(memory.is_warm(1));
        assert!(!memory.is_dirty(1));
        assert!(memory.is_warm(2));
        assert!(memory.is_dirty(2));
        assert!(!memory.is_warm(3));
    }

    #[test]
    fn precompile_keccak256_known_vectors() {
        let mut h = make_precompile_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();

        let expected_empty: [u8; 32] = [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70,
        ];
        assert_eq!(
            h.ecall(v1::KECCAK256, &[0, 0, 128], &mut memory, &mut gas, schedule),
            Ok(0)
        );
        assert_eq!(memory.slice(128, 32).expect("empty hash"), expected_empty);

        memory.copy_into(64, b"abc").expect("input");
        let expected_abc: [u8; 32] = [
            0x4e, 0x03, 0x65, 0x7a, 0xea, 0x45, 0xa9, 0x4f, 0xc7, 0xd4, 0x7b, 0xa8, 0x26, 0xc8,
            0xd6, 0x67, 0xc0, 0xd1, 0xe6, 0xe3, 0x3a, 0x64, 0xa0, 0x36, 0xec, 0x44, 0xf5, 0x8f,
            0xa1, 0x2d, 0x6c, 0x45,
        ];
        assert_eq!(
            h.ecall(
                v1::KECCAK256,
                &[64, 3, 256],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(memory.slice(256, 32).expect("abc hash"), expected_abc);
        assert_eq!(h.backend().keccak_calls, 2);
    }

    #[test]
    fn precompile_ecrecover_valid_invalid_and_framing_errors() {
        let mut h = make_precompile_host(false);
        let mut memory = mem();
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();

        let (digest, v, r, s, expected_addr) = known_eth_signature();
        let mut v_word = [0u8; 32];
        v_word[31] = v;
        let payload = encode_ecrecover_input(&digest, &v_word, &r, &s);
        memory.copy_into(0, &payload).expect("ecrecover payload");
        memory.copy_into(256, &[0xAAu8; 32]).expect("sentinel");

        assert_eq!(
            h.ecall(
                v1::ECRECOVER,
                &[0, 128, 256],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(1)
        );
        let mut expected_out = [0u8; 32];
        expected_out[12..32].copy_from_slice(&expected_addr);
        assert_eq!(memory.slice(256, 32).expect("recovered"), expected_out);

        // Invalid v (26) with zero high bytes: returns 0 and overwrites output with 32 zeros.
        v_word[31] = 26;
        let bad_v_payload = encode_ecrecover_input(&digest, &v_word, &r, &s);
        memory.copy_into(0, &bad_v_payload).expect("bad v payload");
        memory.copy_into(256, &[0xBBu8; 32]).expect("sentinel");
        let before = gas.remaining();
        assert_eq!(
            h.ecall(
                v1::ECRECOVER,
                &[0, 128, 256],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert!(gas.remaining() < before);
        assert_eq!(memory.slice(256, 32).expect("zeroed"), [0u8; 32]);

        // Non-zero high byte in v_word: traps 501 before charge and leaves output untouched.
        let mut bad_high = [0u8; 32];
        bad_high[0] = 1;
        bad_high[31] = 27;
        let bad_high_payload = encode_ecrecover_input(&digest, &bad_high, &r, &s);
        memory
            .copy_into(0, &bad_high_payload)
            .expect("bad high payload");
        memory.copy_into(256, &[0xCCu8; 32]).expect("sentinel");
        let before_err = gas.remaining();
        let calls_before = h.backend().ecrecover_calls;
        assert_eq!(
            h.ecall(
                v1::ECRECOVER,
                &[0, 128, 256],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(gas.remaining(), before_err);
        assert_eq!(h.backend().ecrecover_calls, calls_before);
        assert_eq!(memory.slice(256, 32).expect("untouched"), [0xCCu8; 32]);

        // Wrong in_len traps 501 before charge.
        assert_eq!(
            h.ecall(
                v1::ECRECOVER,
                &[0, 127, 256],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(gas.remaining(), before_err);
        assert_eq!(h.backend().ecrecover_calls, calls_before);
    }

    #[test]
    fn precompile_oog_static_mode_caps_and_backend_errors() {
        let mut h = make_precompile_host(false);
        h.set_static_mode(true);
        h.set_capabilities(KernelCapabilitiesV1::from_bits(0).expect("empty caps"));
        let mut memory = mem();
        let schedule = GasSchedule::v1();

        memory.copy_into(0, b"abc").expect("input");
        memory.copy_into(256, &[0xDDu8; 32]).expect("sentinel");

        // Static mode + zero capabilities permits KECCAK256.
        let mut gas = GasMeter::new(1_000_000);
        assert_eq!(
            h.ecall(v1::KECCAK256, &[0, 3, 256], &mut memory, &mut gas, schedule),
            Ok(0)
        );
        let exact_keccak_cost = 1_000_000 - gas.remaining();

        // Malformed in_len > MAX_PRECOMPILE_INPUT_BYTES_V1 traps 501 before charge.
        let mut cap_gas = GasMeter::new(1_000_000);
        assert_eq!(
            h.ecall(
                v1::KECCAK256,
                &[0, MAX_PRECOMPILE_INPUT_BYTES_V1 + 1, 256],
                &mut memory,
                &mut cap_gas,
                schedule,
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(cap_gas.remaining(), 1_000_000);

        // OOG leaves gas untouched and writes no output.
        memory.copy_into(256, &[0xEEu8; 32]).expect("sentinel");
        let mut oog_gas = GasMeter::new(exact_keccak_cost.saturating_sub(1));
        let calls_before = h.backend().keccak_calls;
        assert_eq!(
            h.ecall(
                v1::KECCAK256,
                &[0, 3, 256],
                &mut memory,
                &mut oog_gas,
                schedule
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(oog_gas.remaining(), exact_keccak_cost.saturating_sub(1));
        assert_eq!(h.backend().keccak_calls, calls_before);
        assert_eq!(memory.slice(256, 32).expect("untouched"), [0xEEu8; 32]);

        // HostCode::UnsupportedOperation maps to UnsupportedHostOperation (603),
        // other HostCodes map to HostError (502).
        let mut unsupported = NearHost::new(
            PrecompileMockBackend::failing(HostCode::UnsupportedOperation),
            [0x33u8; 32],
            false,
        );
        let mut err_gas = GasMeter::new(1_000_000);
        assert_eq!(
            unsupported.ecall(
                v1::KECCAK256,
                &[0, 3, 256],
                &mut memory,
                &mut err_gas,
                schedule
            ),
            Err(ErrorCode::UnsupportedHostOperation)
        );
        assert_eq!(memory.slice(256, 32).expect("untouched"), [0xEEu8; 32]);

        let mut host_err = NearHost::new(
            PrecompileMockBackend::failing(HostCode::BadRequest),
            [0x44u8; 32],
            false,
        );
        let mut err_gas2 = GasMeter::new(1_000_000);
        assert_eq!(
            host_err.ecall(
                v1::KECCAK256,
                &[0, 3, 256],
                &mut memory,
                &mut err_gas2,
                schedule
            ),
            Err(ErrorCode::HostError)
        );
        assert_eq!(memory.slice(256, 32).expect("untouched"), [0xEEu8; 32]);
    }

    fn u256_be_from_u64(v: u64) -> [u8; 32] {
        rattle_morpho_v2::u256::U256::from_u64(v).to_be_bytes()
    }

    fn encode_muldiv_input(a: &[u8; 32], y: &[u8; 32], d: &[u8; 32]) -> [u8; 96] {
        let mut buf = [0u8; 96];
        buf[0..32].copy_from_slice(a);
        buf[32..64].copy_from_slice(y);
        buf[64..96].copy_from_slice(d);
        buf
    }

    #[test]
    fn precompile_muldiv256_arithmetic_rounding_divzero_and_overflow() {
        let mut h = make_precompile_host(false);
        let mut memory = LinearMemory::new(16 * 1024);
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("ro");
        memory
            .set_region(4096, 12 * 1024, PageRegion::Heap)
            .expect("heap");
        let schedule = GasSchedule::v1();
        let mut gas = GasMeter::new(1_000_000);
        let exact_cost = 30 + 5_000 + 3 * 8; // 5054
        let in_ptr = 4096u32;
        let out_ptr = 8192u32;

        // 1. Exact division: 6 * 7 / 3 = 14 for both floor and ceil.
        let payload = encode_muldiv_input(
            &u256_be_from_u64(6),
            &u256_be_from_u64(7),
            &u256_be_from_u64(3),
        );
        memory.copy_into(in_ptr, &payload).expect("in");
        for round_up in [0u64, 1] {
            memory.copy_into(out_ptr, &[0xAAu8; 32]).expect("sentinel");
            let before = gas.remaining();
            assert_eq!(
                h.ecall(
                    v1::MULDIV256,
                    &[u64::from(in_ptr), 96, u64::from(out_ptr), round_up],
                    &mut memory,
                    &mut gas,
                    schedule,
                ),
                Ok(0)
            );
            assert_eq!(before - gas.remaining(), exact_cost);
            assert_eq!(
                memory.slice(out_ptr, 32).expect("quotient"),
                u256_be_from_u64(14)
            );
        }

        // 2. Rounding: 1 * 1 / 2 => floor 0, ceil 1.
        let payload_half = encode_muldiv_input(
            &u256_be_from_u64(1),
            &u256_be_from_u64(1),
            &u256_be_from_u64(2),
        );
        memory.copy_into(in_ptr, &payload_half).expect("half");
        assert_eq!(
            h.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 0],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(0)
        );
        assert_eq!(
            memory.slice(out_ptr, 32).expect("floor 0"),
            u256_be_from_u64(0)
        );
        assert_eq!(
            h.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 1],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(0)
        );
        assert_eq!(
            memory.slice(out_ptr, 32).expect("ceil 1"),
            u256_be_from_u64(1)
        );

        // 3. 512-bit intermediate product that fits in U256: MAX * MAX / MAX = MAX.
        let max_bytes = rattle_morpho_v2::u256::U256::MAX.to_be_bytes();
        let payload_wide = encode_muldiv_input(&max_bytes, &max_bytes, &max_bytes);
        memory.copy_into(in_ptr, &payload_wide).expect("wide");
        assert_eq!(
            h.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 1],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(0)
        );
        assert_eq!(memory.slice(out_ptr, 32).expect("max"), max_bytes);

        // 4. Division by zero -> status 1, gas charged, read page warm, output untouched/undirtied.
        let payload_divzero = encode_muldiv_input(
            &u256_be_from_u64(6),
            &u256_be_from_u64(7),
            &u256_be_from_u64(0),
        );
        memory.reset_for_call();
        memory.copy_into(in_ptr, &payload_divzero).expect("divzero");
        memory.copy_into(out_ptr, &[0xBBu8; 32]).expect("sentinel");
        let before = gas.remaining();
        assert_eq!(
            h.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 0],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(1)
        );
        assert_eq!(before - gas.remaining(), exact_cost);
        assert!(memory.is_warm(in_ptr / 4096));
        assert!(!memory.is_dirty(out_ptr / 4096));
        assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0xBBu8; 32]);

        // 5. Arithmetic overflow -> status 2, gas charged, read page warm, output untouched/undirtied.
        let payload_overflow =
            encode_muldiv_input(&max_bytes, &u256_be_from_u64(2), &u256_be_from_u64(1));
        memory.reset_for_call();
        memory
            .copy_into(in_ptr, &payload_overflow)
            .expect("overflow");
        memory.copy_into(out_ptr, &[0xCCu8; 32]).expect("sentinel");
        let before = gas.remaining();
        assert_eq!(
            h.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 0],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(2)
        );
        assert_eq!(before - gas.remaining(), exact_cost);
        assert!(memory.is_warm(in_ptr / 4096));
        assert!(!memory.is_dirty(out_ptr / 4096));
        assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0xCCu8; 32]);

        // 6. Ceil-only overflow: (MAX - 1)^2 / (MAX - 2) = MAX rem 1 -> floor 0/MAX, ceil 2/no write.
        let mut max_m1 = max_bytes;
        max_m1[31] = 0xFE;
        let mut max_m2 = max_bytes;
        max_m2[31] = 0xFD;
        let payload_ceil_ovf = encode_muldiv_input(&max_m1, &max_m1, &max_m2);
        memory
            .copy_into(in_ptr, &payload_ceil_ovf)
            .expect("ceil ovf");
        assert_eq!(
            h.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 0],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(0)
        );
        assert_eq!(memory.slice(out_ptr, 32).expect("floor max"), max_bytes);
        memory.reset_for_call();
        memory
            .copy_into(in_ptr, &payload_ceil_ovf)
            .expect("ceil ovf");
        memory.copy_into(out_ptr, &[0xDDu8; 32]).expect("sentinel");
        assert_eq!(
            h.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 1],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(2)
        );
        assert!(!memory.is_dirty(out_ptr / 4096));
        assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0xDDu8; 32]);
    }

    #[test]
    fn precompile_muldiv256_bad_args_oog_static_view_and_backend_errors() {
        let mut memory = LinearMemory::new(16 * 1024);
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("ro");
        memory
            .set_region(4096, 12 * 1024, PageRegion::Heap)
            .expect("heap");
        let schedule = GasSchedule::v1();
        let exact_cost = 30 + 5_000 + 3 * 8;
        let in_ptr = 4096u32;
        let out_ptr = 8192u32;

        let payload = encode_muldiv_input(
            &u256_be_from_u64(6),
            &u256_be_from_u64(7),
            &u256_be_from_u64(3),
        );
        memory.copy_into(in_ptr, &payload).expect("payload");
        memory.copy_into(out_ptr, &[0xEEu8; 32]).expect("sentinel");

        // Static mode + view mode + empty capabilities permit MULDIV256.
        for view_mode in [false, true] {
            let mut h = make_precompile_host(view_mode);
            h.set_static_mode(true);
            h.set_capabilities(KernelCapabilitiesV1::from_bits(0).expect("empty caps"));
            let mut gas = GasMeter::new(1_000_000);
            assert_eq!(
                h.ecall(
                    v1::MULDIV256,
                    &[u64::from(in_ptr), 96, u64::from(out_ptr), 0],
                    &mut memory,
                    &mut gas,
                    schedule,
                ),
                Ok(0)
            );
            assert_eq!(
                memory.slice(out_ptr, 32).expect("quotient"),
                u256_be_from_u64(14)
            );
        }

        // Bad args trap 501 before charge, 0 backend calls, output untouched.
        let mut h = make_precompile_host(false);
        memory.copy_into(out_ptr, &[0xEEu8; 32]).expect("sentinel");
        let mut gas = GasMeter::new(1_000_000);
        for bad_args in [
            [u64::from(in_ptr), 95, u64::from(out_ptr), 0],
            [u64::from(in_ptr), 97, u64::from(out_ptr), 0],
            [u64::from(in_ptr), 96, u64::from(out_ptr), 2],
            [u64::from(in_ptr), 96, u64::from(out_ptr), u64::MAX],
            [u64::from(in_ptr), 96, 0, 0], // ReadOnly output
            [u64::from(in_ptr) | (1u64 << 32), 96, u64::from(out_ptr), 0],
            [u64::from(in_ptr), 96, u64::from(out_ptr) | (1u64 << 32), 0],
        ] {
            assert_eq!(
                h.ecall(v1::MULDIV256, &bad_args, &mut memory, &mut gas, schedule),
                Err(ErrorCode::BadSyscallArgument)
            );
        }
        assert_eq!(
            h.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr)],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(gas.remaining(), 1_000_000);
        assert_eq!(h.backend().muldiv_calls, 0);
        assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0xEEu8; 32]);

        // OOG at exact_cost - 1 leaves gas, backend, and output untouched.
        let mut oog_gas = GasMeter::new(exact_cost - 1);
        assert_eq!(
            h.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 0],
                &mut memory,
                &mut oog_gas,
                schedule,
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(oog_gas.remaining(), exact_cost - 1);
        assert_eq!(h.backend().muldiv_calls, 0);
        assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0xEEu8; 32]);

        // Backend error mapping: UnsupportedOperation -> 603, BadRequest -> 502.
        let mut unsupported = NearHost::new(
            PrecompileMockBackend::failing(HostCode::UnsupportedOperation),
            [0x55u8; 32],
            false,
        );
        let mut err_gas = GasMeter::new(1_000_000);
        assert_eq!(
            unsupported.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 0],
                &mut memory,
                &mut err_gas,
                schedule,
            ),
            Err(ErrorCode::UnsupportedHostOperation)
        );
        assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0xEEu8; 32]);

        let mut host_err = NearHost::new(
            PrecompileMockBackend::failing(HostCode::BadRequest),
            [0x66u8; 32],
            false,
        );
        let mut err_gas2 = GasMeter::new(1_000_000);
        assert_eq!(
            host_err.ecall(
                v1::MULDIV256,
                &[u64::from(in_ptr), 96, u64::from(out_ptr), 0],
                &mut memory,
                &mut err_gas2,
                schedule,
            ),
            Err(ErrorCode::HostError)
        );
        assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0xEEu8; 32]);
    }
}
