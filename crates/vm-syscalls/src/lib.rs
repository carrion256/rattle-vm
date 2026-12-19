#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Syscall ABI v1 host boundary for **rattle-vm**
//! (`docs/design/CONVENTIONS.md` §7, `docs/design/syscalls-v1.md`).
//!
//! What is trusted here: nothing executes and no concrete chain host lives in
//! this crate. [`SyscallHandler::ecall`] is the single door out of the VM; the
//! trait shape mirrors `ashen: crates/vm-syscalls/src/lib.rs` (synchronous,
//! continuation style: arguments in, one result value out), but arguments are
//! the popped VM value-stack slots `a0..a{arity-1}` (see the stack convention
//! in `vm_spec::syscalls` and `docs/design/bytecode-v1.md` §6.7) rather than
//! register indices. A concrete host adapter (NEAR in production, a test host
//! in conformance) implements the trait.
//!
//! This crate owns: the trait, ID→arity and ID→cost-name helpers, the
//! gas-charging helper used by handlers, pointer/length argument helpers, and
//! two allocation-free handlers for tests ([`NullSyscallHandler`],
//! [`TestSyscallHandler`]). It does **not** own the numeric IDs/anities
//! (`vm_spec::syscalls::v1`), the gas numbers (`vm-gas`), or the exact
//! argument/output byte encodings (`docs/design/syscalls-v1.md`).
//!
//! Reference checkout (not vendored): `ashen: crates/vm-syscalls/src/lib.rs`
//! (`SyscallHandler`, `gas_cost_name_v1`).

use vm_gas::{words32, GasMeter, GasSchedule, SyscallCost};
use vm_memory::LinearMemory;
use vm_spec::limits::{
    MAX_LOG_BYTES_PER_CALL_V1, MAX_LOG_DATA_BYTES_V1, MAX_LOG_TOPICS_BYTES_V1, MAX_LOG_TOPICS_V1,
    MAX_LOG_TOPIC_BYTES_V1, MAX_STORAGE_KEY_BYTES_V1, MAX_STORAGE_SCAN_OUT_BYTES_V1,
    MAX_STORAGE_VALUE_BYTES_V1,
};
use vm_spec::ErrorCode;
use vm_types::{
    AccountIdV1, ReadContextV1, SyscallId, READ_CONTEXT_BORSH_MAX_LEN, READ_CONTEXT_VERSION_V1,
};

/// Re-export of the stable v1 syscall ID table (`vm_spec::syscalls::v1`).
///
/// IDs 1..=6 are assigned; `0` and `>= 64` are reserved; `7..=63` are
/// unassigned in v1. IDs are fresh assignments for rattle-vm, not ashen's
/// numeric values (`docs/design/CONVENTIONS.md` §14).
pub mod v1 {
    pub use vm_spec::syscalls::v1::*;
}

/// Maximum argument slots any v1 syscall pops from the VM value stack
/// (largest v1 arity is 4: `STORAGE_READ`, `STORAGE_WRITE`,
/// `STORAGE_SCAN_RANGE`, `EMIT_LOG`; `vm_spec::syscalls::v1::arity`).
pub const MAX_SYSCALL_ARGS_V1: usize = 4;

/// Host-side syscall handler — the VM's only interface to the outside world.
///
/// `args` holds `a0..a{arity(id)-1}` in argument order (argument 0 first, the
/// top-of-stack slot last), exactly as popped by the interpreter from the
/// guest's value stack. The handler validates its arguments, charges gas
/// through [`charge_syscall`] / [`charge_syscall_cost`], performs the
/// operation on `memory` / its own host state, and returns the single result
/// slot value on success (`Ok(result)` becomes the pushed stack slot,
/// zero-extended to 64 bits by the handler).
///
/// Errors must be `5xx` syscall faults (`IllegalSyscall` 500,
/// `BadSyscallArgument` 501, `HostError` 502) or `6xx` host/runtime faults
/// (`ContextFault` 600, `StorageFault` 601, `InternalError` 602,
/// `UnsupportedHostOperation` 603); the interpreter traps with the returned
/// code and the whole call fails (the NEAR host reverts atomically).
/// Gas-charging helpers can also return `OutOfGas` (400) /
/// `GasOverflow` (402) / `GasScheduleMismatch` (401).
///
/// Evidence: `ashen: crates/vm-syscalls/src/lib.rs` (`SyscallHandler::ecall`,
/// `gas_cost_name_v1`); `docs/design/bytecode-v1.md` §6.7.
pub trait SyscallHandler {
    fn ecall(
        &mut self,
        id: SyscallId,
        args: &[u64],
        memory: &mut LinearMemory,
        gas: &mut GasMeter,
        schedule: &GasSchedule,
    ) -> Result<u64, ErrorCode>;
}

/// Number of argument slots a v1 syscall pops from the value stack.
///
/// Returns `None` for unassigned/reserved IDs (0, 7..=63, >= 64). The result
/// is a `u8` because v1 arities are 0, 2 or 4 and never exceed
/// [`MAX_SYSCALL_ARGS_V1`].
pub fn arity(id: SyscallId) -> Option<u8> {
    match vm_spec::syscalls::v1::arity(id) {
        Some(a) if a <= MAX_SYSCALL_ARGS_V1 as u32 => Some(a as u8),
        _ => None,
    }
}

/// Canonical uppercase syscall name (`GAS_LEFT`, ...), or `None` for
/// unassigned/reserved IDs.
pub fn syscall_name_v1(id: SyscallId) -> Option<&'static str> {
    vm_spec::syscalls::v1::name(id)
}

/// Map a v1 syscall ID to its canonical `gas-v1` cost-table entry name.
///
/// Mirrors `ashen: crates/vm-syscalls/src/lib.rs` `gas_cost_name_v1`:
/// `STORAGE_READ` depends on warm/cold status and therefore maps to `None`
/// here — callers select between [`storage_read_cost_name`]`(true)` and
/// [`storage_read_cost_name`]`(false)` using their own deterministic warm set
/// (`docs/design/syscalls-v1.md` §Gas).
pub fn gas_cost_name_v1(id: SyscallId) -> Option<&'static str> {
    match id {
        v1::STORAGE_READ => None,
        v1::STORAGE_WRITE => Some("storage_write"),
        v1::EMIT_LOG => Some("emit_log"),
        v1::READ_CONTEXT => Some("read_context"),
        v1::GAS_LEFT => Some("gas_left"),
        v1::STORAGE_SCAN_RANGE => Some("storage_scan_range"),
        _ => None,
    }
}

/// `gas-v1` cost entry name for `STORAGE_READ` given the warm-set verdict
/// (`storage_read_warm` / `storage_read_cold`, `docs/design/CONVENTIONS.md`
/// §7).
pub const fn storage_read_cost_name(warm: bool) -> &'static str {
    if warm {
        "storage_read_warm"
    } else {
        "storage_read_cold"
    }
}

/// Charge a syscall using the schedule entry `schedule.syscall(id)`.
///
/// Charges, in one gas-meter call:
/// `syscall_dispatch_base + entry.base + words32(input_bytes) * entry.per_32b_input + words32(output_bytes) * entry.per_32b_output`.
///
/// `words32(bytes) = ceil(bytes / 32)` (`ashen: crates/vm-gas/src/lib.rs`
/// `words32`), so a zero-length input/output costs nothing in the per-32B
/// component. Arithmetic is checked; an overflow maps to
/// `ErrorCode::GasOverflow` (402). A missing schedule entry maps to
/// `ErrorCode::GasScheduleMismatch` (401). Gas exhaustion from
/// `GasMeter::charge` maps to `ErrorCode::OutOfGas` (400).
///
/// Handlers must call this **before** performing memory side effects (output
/// writes, logs, storage writes) so a failing charge leaves no side effect.
pub fn charge_syscall(
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    id: SyscallId,
    input_bytes: u64,
    output_bytes: u64,
) -> Result<(), ErrorCode> {
    let entry = schedule.syscall(id).ok_or(ErrorCode::GasScheduleMismatch)?;
    charge_syscall_cost(gas, schedule, entry, input_bytes, output_bytes)
}

/// Charge a syscall with an explicitly selected schedule entry.
///
/// Same formula as [`charge_syscall`]; use this when the entry is not
/// `schedule.syscall(id)` directly — e.g. `STORAGE_READ` warm vs cold (pass
/// the entry obtained for [`storage_read_cost_name`]`(warm)`).
pub fn charge_syscall_cost(
    gas: &mut GasMeter,
    schedule: &GasSchedule,
    entry: &SyscallCost,
    input_bytes: u64,
    output_bytes: u64,
) -> Result<(), ErrorCode> {
    let input_words = words32(input_bytes);
    let output_words = words32(output_bytes);
    let input_cost = entry
        .per_32b_input
        .checked_mul(input_words)
        .ok_or(ErrorCode::GasOverflow)?;
    let output_cost = entry
        .per_32b_output
        .checked_mul(output_words)
        .ok_or(ErrorCode::GasOverflow)?;
    let total = schedule
        .syscall_dispatch_base()
        .checked_add(entry.base)
        .and_then(|v| v.checked_add(input_cost))
        .and_then(|v| v.checked_add(output_cost))
        .ok_or(ErrorCode::GasOverflow)?;
    gas.charge(total)
}

/// Validate a guest `(ptr, len)` argument pair and return the guest bytes.
///
/// `ptr` and `len` arrive as 64-bit slots; the canonical slot invariant says
/// low 32 bits only (`vm_types::Value`), so a value above `u32::MAX` is a bad
/// argument. Any memory fault (out-of-region, bounds, permission) or invalid
/// argument maps to `ErrorCode::BadSyscallArgument` (501), per
/// `docs/design/bytecode-v1.md` §6.7. A zero length yields an empty slice
/// without touching memory.
pub fn read_guest_bytes<'a>(
    memory: &'a LinearMemory,
    ptr: u64,
    len: u64,
) -> Result<&'a [u8], ErrorCode> {
    if ptr > u32::MAX as u64 || len > u32::MAX as u64 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    if len == 0 {
        return Ok(&[]);
    }
    let addr = ptr as u32;
    let len_usize = len as usize;
    memory
        .slice(addr, len_usize)
        .map_err(|_| ErrorCode::BadSyscallArgument)
}

/// Validate a guest output-buffer argument pair and write `bytes` into it.
///
/// Requires `bytes.len() <= len` (the caller-supplied buffer must be large
/// enough; an undersized buffer is `BadSyscallArgument` 501 and **nothing**
/// is written), `ptr`/`len` fit `u32`, and the guest memory write succeeds.
/// Memory faults map to `BadSyscallArgument` 501 (bad pointer argument).
/// The full declared capacity is checked even when the result is empty.
/// Zero capacity performs no memory access.
pub fn write_guest_bytes(
    memory: &mut LinearMemory,
    ptr: u64,
    len: u64,
    bytes: &[u8],
) -> Result<(), ErrorCode> {
    if ptr > u32::MAX as u64 || len > u32::MAX as u64 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    if bytes.len() as u64 > len {
        return Err(ErrorCode::BadSyscallArgument);
    }
    validate_output_capacity(memory, ptr, len)?;
    if bytes.is_empty() {
        return Ok(());
    }
    memory
        .copy_into(ptr as u32, bytes)
        .map_err(|_| ErrorCode::BadSyscallArgument)?;
    Ok(())
}

fn validate_output_capacity(
    memory: &mut LinearMemory,
    ptr: u64,
    len: u64,
) -> Result<(), ErrorCode> {
    if ptr > u32::MAX as u64 || len > u32::MAX as u64 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    if len != 0 {
        memory
            .slice_mut(ptr as u32, len as usize)
            .map_err(|_| ErrorCode::BadSyscallArgument)?;
    }
    Ok(())
}

/// Reject a storage key length above [`MAX_STORAGE_KEY_BYTES_V1`] (501).
pub fn validate_storage_key_len(key_len: u64) -> Result<(), ErrorCode> {
    if key_len > MAX_STORAGE_KEY_BYTES_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    Ok(())
}

/// Reject a storage value length above [`MAX_STORAGE_VALUE_BYTES_V1`] (501).
pub fn validate_storage_value_len(value_len: u64) -> Result<(), ErrorCode> {
    if value_len > MAX_STORAGE_VALUE_BYTES_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    Ok(())
}

/// Reject a declared scan output capacity above [`MAX_STORAGE_SCAN_OUT_BYTES_V1`] (501).
pub fn validate_storage_scan_out_len(out_len: u64) -> Result<(), ErrorCode> {
    if out_len > MAX_STORAGE_SCAN_OUT_BYTES_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    Ok(())
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Result<u32, ErrorCode> {
    let end = pos.checked_add(4).ok_or(ErrorCode::BadSyscallArgument)?;
    let raw = bytes.get(*pos..end).ok_or(ErrorCode::BadSyscallArgument)?;
    *pos = end;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// Validate the canonical topics blob: `u32 count`, then `count` pairs of
/// `u32 len` + bytes, consuming the buffer exactly. Caps: at most
/// [`MAX_LOG_TOPICS_V1`] topics of at most [`MAX_LOG_TOPIC_BYTES_V1`] bytes
/// each; any violation is 501.
pub fn validate_log_topics_blob(bytes: &[u8]) -> Result<(), ErrorCode> {
    if bytes.len() as u64 > MAX_LOG_TOPICS_BYTES_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    let mut pos = 0usize;
    let count = read_u32_le(bytes, &mut pos)?;
    if count > MAX_LOG_TOPICS_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    for _ in 0..count {
        let len = read_u32_le(bytes, &mut pos)? as u64;
        if len > MAX_LOG_TOPIC_BYTES_V1 {
            return Err(ErrorCode::BadSyscallArgument);
        }
        let next = pos
            .checked_add(len as usize)
            .ok_or(ErrorCode::BadSyscallArgument)?;
        if next > bytes.len() {
            return Err(ErrorCode::BadSyscallArgument);
        }
        pos = next;
    }
    if pos != bytes.len() {
        return Err(ErrorCode::BadSyscallArgument);
    }
    Ok(())
}

/// Per-call cumulative log accounting owned by a syscall adapter.
/// `account_log` validates per-event caps and the running sum before adding;
/// failure is 501 and leaves the budget unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CumulativeLogBudget {
    used_bytes: u64,
}

impl CumulativeLogBudget {
    pub const fn new() -> Self {
        Self { used_bytes: 0 }
    }

    pub const fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    pub fn account_log(&mut self, topics_len: u64, data_len: u64) -> Result<(), ErrorCode> {
        if topics_len > MAX_LOG_TOPICS_BYTES_V1 || data_len > MAX_LOG_DATA_BYTES_V1 {
            return Err(ErrorCode::BadSyscallArgument);
        }
        let event = topics_len
            .checked_add(data_len)
            .ok_or(ErrorCode::BadSyscallArgument)?;
        let next = self
            .used_bytes
            .checked_add(event)
            .ok_or(ErrorCode::BadSyscallArgument)?;
        if next > MAX_LOG_BYTES_PER_CALL_V1 {
            return Err(ErrorCode::BadSyscallArgument);
        }
        self.used_bytes = next;
        Ok(())
    }
}

fn arg(args: &[u64], index: usize) -> Result<u64, ErrorCode> {
    args.get(index)
        .copied()
        .ok_or(ErrorCode::BadSyscallArgument)
}

/// A host with no capabilities: every syscall fails with
/// `ErrorCode::UnsupportedHostOperation` (603) without charging gas.
///
/// Useful as the handler in decode/arithmetic tests where no syscall is
/// expected, and as a fail-closed default for adapters that are not wired up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NullSyscallHandler;

impl SyscallHandler for NullSyscallHandler {
    fn ecall(
        &mut self,
        _id: SyscallId,
        _args: &[u64],
        _memory: &mut LinearMemory,
        _gas: &mut GasMeter,
        _schedule: &GasSchedule,
    ) -> Result<u64, ErrorCode> {
        Err(ErrorCode::UnsupportedHostOperation)
    }
}

/// Allocation-free test handler.
///
/// Records the last call (`calls`, `last_id`, `last_args`, `last_arg_count`)
/// and implements the two syscalls that need no host state:
///
/// - `GAS_LEFT` (1): charges schedule cost, returns `gas.remaining()`.
/// - `READ_CONTEXT` (2): encodes [`ReadContextV1`] from `self.context` and
///   writes the Borsh bytes to `(out_ptr, out_len)`, returning the byte count;
///   an empty predecessor/sender account (including the default context) is
///   `ContextFault` (600) and an undersized buffer is `BadSyscallArgument` (501).
///
/// `STORAGE_READ`/`STORAGE_WRITE`/`STORAGE_SCAN_RANGE`/`EMIT_LOG` charge their
/// schedule cost and fail with `UnsupportedHostOperation` (603).
/// Unassigned/reserved IDs fail with `IllegalSyscall` (500).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestSyscallHandler {
    /// Number of `ecall` invocations seen (saturating).
    pub calls: u32,
    /// ID of the most recent call, if any.
    pub last_id: Option<SyscallId>,
    /// Argument slots of the most recent call (zero-filled past its arity).
    pub last_args: [u64; MAX_SYSCALL_ARGS_V1],
    /// Number of argument slots passed to the most recent call.
    pub last_arg_count: usize,
    /// Context returned by `READ_CONTEXT`.
    pub context: ReadContextV1,
}

impl TestSyscallHandler {
    /// Fresh handler: no calls seen, default (empty) context.
    pub const fn new() -> Self {
        Self {
            calls: 0,
            last_id: None,
            last_args: [0; MAX_SYSCALL_ARGS_V1],
            last_arg_count: 0,
            context: ReadContextV1 {
                version: READ_CONTEXT_VERSION_V1,
                predecessor_account_id: AccountIdV1::empty(),
                sender_account_id: AccountIdV1::empty(),
                attached_deposit: 0,
                block_height: 0,
                block_timestamp: 0,
            },
        }
    }
}

impl Default for TestSyscallHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl SyscallHandler for TestSyscallHandler {
    fn ecall(
        &mut self,
        id: SyscallId,
        args: &[u64],
        memory: &mut LinearMemory,
        gas: &mut GasMeter,
        schedule: &GasSchedule,
    ) -> Result<u64, ErrorCode> {
        self.calls = self.calls.saturating_add(1);
        self.last_id = Some(id);
        let n = if args.len() > MAX_SYSCALL_ARGS_V1 {
            MAX_SYSCALL_ARGS_V1
        } else {
            args.len()
        };
        self.last_arg_count = args.len();
        self.last_args = [0; MAX_SYSCALL_ARGS_V1];
        let mut i = 0usize;
        while i < n {
            self.last_args[i] = args[i];
            i += 1;
        }

        if !vm_spec::syscalls::v1::is_valid_id(id) {
            return Err(ErrorCode::IllegalSyscall);
        }

        match id {
            v1::GAS_LEFT => {
                charge_syscall(gas, schedule, id, 0, 0)?;
                Ok(gas.remaining())
            }
            v1::READ_CONTEXT => {
                let out_ptr = arg(args, 0)?;
                let out_len = arg(args, 1)?;
                let mut buf = [0u8; READ_CONTEXT_BORSH_MAX_LEN];
                let needed = self
                    .context
                    .encode_borsh(&mut buf)
                    .map_err(|_| ErrorCode::ContextFault)?;
                if out_len < needed as u64 {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                validate_output_capacity(memory, out_ptr, out_len)?;
                charge_syscall(gas, schedule, id, 0, out_len)?;
                write_guest_bytes(memory, out_ptr, out_len, &buf[..needed])?;
                Ok(needed as u64)
            }
            _ => {
                charge_syscall(gas, schedule, id, 0, 0)?;
                Err(ErrorCode::UnsupportedHostOperation)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    extern crate std;

    use super::*;
    use alloc::vec::Vec;
    use vm_memory::PageRegion;

    #[test]
    fn arity_and_names_match_vm_spec() {
        assert_eq!(arity(v1::GAS_LEFT), Some(0));
        assert_eq!(arity(v1::READ_CONTEXT), Some(2));
        assert_eq!(arity(v1::STORAGE_READ), Some(4));
        assert_eq!(arity(v1::STORAGE_WRITE), Some(4));
        assert_eq!(arity(v1::STORAGE_SCAN_RANGE), Some(4));
        assert_eq!(arity(v1::EMIT_LOG), Some(4));
        assert_eq!(arity(0), None);
        assert_eq!(arity(7), None);
        assert_eq!(arity(64), None);
        assert_eq!(syscall_name_v1(v1::GAS_LEFT), Some("GAS_LEFT"));
        assert_eq!(syscall_name_v1(9), None);
    }

    #[test]
    fn gas_cost_names() {
        assert_eq!(gas_cost_name_v1(v1::STORAGE_READ), None);
        assert_eq!(gas_cost_name_v1(v1::STORAGE_WRITE), Some("storage_write"));
        assert_eq!(gas_cost_name_v1(v1::EMIT_LOG), Some("emit_log"));
        assert_eq!(gas_cost_name_v1(v1::READ_CONTEXT), Some("read_context"));
        assert_eq!(gas_cost_name_v1(v1::GAS_LEFT), Some("gas_left"));
        assert_eq!(
            gas_cost_name_v1(v1::STORAGE_SCAN_RANGE),
            Some("storage_scan_range")
        );
        assert_eq!(gas_cost_name_v1(0), None);
        assert_eq!(gas_cost_name_v1(7), None);
        assert_eq!(gas_cost_name_v1(64), None);
        assert_eq!(storage_read_cost_name(true), "storage_read_warm");
        assert_eq!(storage_read_cost_name(false), "storage_read_cold");
    }

    #[test]
    fn null_handler_rejects_everything() {
        let mut memory = LinearMemory::new(256);
        let mut gas = GasMeter::new(1_000);
        let schedule = GasSchedule::v1();
        let mut h = NullSyscallHandler;
        assert_eq!(
            h.ecall(v1::GAS_LEFT, &[], &mut memory, &mut gas, schedule),
            Err(ErrorCode::UnsupportedHostOperation)
        );
        assert_eq!(gas.consumed(), 0);
    }

    #[test]
    fn test_handler_gas_left_and_charge() {
        let mut memory = LinearMemory::new(256);
        let mut gas = GasMeter::new(10_000);
        let schedule = GasSchedule::v1();
        let mut h = TestSyscallHandler::new();
        let result = h
            .ecall(v1::GAS_LEFT, &[], &mut memory, &mut gas, schedule)
            .expect("gas_left succeeds");
        assert_eq!(result, gas.remaining());
        assert_eq!(h.calls, 1);
        assert_eq!(h.last_id, Some(v1::GAS_LEFT));
        assert_eq!(h.last_arg_count, 0);
    }

    #[test]
    fn test_handler_read_context_writes_borsh_bytes() {
        let mut memory = LinearMemory::new(512);
        memory
            .set_region(0, 512, PageRegion::Heap)
            .expect("set heap region");
        let mut gas = GasMeter::new(100_000);
        let schedule = GasSchedule::v1();
        let mut h = TestSyscallHandler::new();
        h.context.predecessor_account_id = AccountIdV1::from_bytes(b"bob").expect("valid");
        h.context.sender_account_id = AccountIdV1::from_bytes(b"alice").expect("valid");
        let result = h
            .ecall(
                v1::READ_CONTEXT,
                &[16, 169],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("read_context succeeds");
        assert_eq!(result, h.context.borsh_len() as u64);
        assert_eq!(h.last_args[0], 16);
        assert_eq!(h.last_args[1], 169);
        let written: Vec<u8> = memory
            .slice(16, result as usize)
            .expect("slice output")
            .to_vec();
        assert_eq!(written[0], 1);
        assert_eq!(written.len(), result as usize);
    }

    #[test]
    fn test_handler_read_context_rejects_small_buffer() {
        let mut memory = LinearMemory::new(512);
        memory
            .set_region(0, 512, PageRegion::Heap)
            .expect("set heap region");
        let mut gas = GasMeter::new(100_000);
        let schedule = GasSchedule::v1();
        let mut h = TestSyscallHandler::new();
        h.context.predecessor_account_id = AccountIdV1::from_bytes(b"bob").expect("valid");
        h.context.sender_account_id = AccountIdV1::from_bytes(b"alice").expect("valid");
        assert_eq!(
            h.ecall(v1::READ_CONTEXT, &[0, 4], &mut memory, &mut gas, schedule),
            Err(ErrorCode::BadSyscallArgument)
        );
    }

    #[test]
    fn test_handler_read_context_rejects_empty_accounts_as_context_fault() {
        let mut memory = LinearMemory::new(512);
        memory
            .set_region(0, 512, PageRegion::Heap)
            .expect("set heap region");
        let schedule = GasSchedule::v1();
        let mut h = TestSyscallHandler::new();
        let mut gas = GasMeter::new(100_000);

        // Default context: both accounts empty.
        assert_eq!(
            h.ecall(
                v1::READ_CONTEXT,
                &[16, 169],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::ContextFault)
        );
        assert_eq!(gas.consumed(), 0);
        assert_eq!(memory.read_u8(16), Ok(0));

        // Empty predecessor, valid sender.
        h.context.sender_account_id = AccountIdV1::from_bytes(b"alice").expect("valid");
        assert_eq!(
            h.ecall(
                v1::READ_CONTEXT,
                &[16, 169],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::ContextFault)
        );
        assert_eq!(gas.consumed(), 0);
        assert_eq!(memory.read_u8(16), Ok(0));

        // Valid predecessor, empty sender.
        h.context.predecessor_account_id = AccountIdV1::from_bytes(b"bob").expect("valid");
        h.context.sender_account_id = AccountIdV1::empty();
        assert_eq!(
            h.ecall(
                v1::READ_CONTEXT,
                &[16, 169],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::ContextFault)
        );
        assert_eq!(gas.consumed(), 0);
        assert_eq!(memory.read_u8(16), Ok(0));
    }

    #[test]
    fn test_handler_rejects_illegal_ids_and_unsupported_calls() {
        let mut memory = LinearMemory::new(512);
        let mut gas = GasMeter::new(100_000);
        let schedule = GasSchedule::v1();
        let mut h = TestSyscallHandler::new();
        assert_eq!(
            h.ecall(0, &[], &mut memory, &mut gas, schedule),
            Err(ErrorCode::IllegalSyscall)
        );
        assert_eq!(
            h.ecall(
                v1::STORAGE_WRITE,
                &[0, 0, 0, 0],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::UnsupportedHostOperation)
        );
    }

    #[test]
    fn output_capacity_is_checked_before_charge_and_across_regions() {
        let mut memory = LinearMemory::new(8192);
        memory.set_region(4096, 4096, PageRegion::Stack).unwrap();
        assert_eq!(
            write_guest_bytes(&mut memory, 4095, 2, &[9]),
            Err(ErrorCode::BadSyscallArgument)
        );
        memory.set_region(4096, 4096, PageRegion::ReadOnly).unwrap();
        assert_eq!(
            write_guest_bytes(&mut memory, 4096, 1, &[]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            write_guest_bytes(&mut memory, u32::MAX as u64, 2, &[9]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(memory.read_u8(4095), Ok(0));
        let mut handler = TestSyscallHandler::new();
        handler.context.predecessor_account_id = AccountIdV1::from_bytes(b"bob").expect("valid");
        handler.context.sender_account_id = AccountIdV1::from_bytes(b"alice").expect("valid");
        let mut gas = GasMeter::new(0);
        assert_eq!(
            handler.ecall(
                v1::READ_CONTEXT,
                &[4095, 169],
                &mut memory,
                &mut gas,
                GasSchedule::v1()
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(gas.consumed(), 0);
    }

    #[test]
    fn guest_byte_helpers_validate_pointers() {
        let mut memory = LinearMemory::new(256);
        memory
            .set_region(0, 256, PageRegion::Heap)
            .expect("set heap region");
        assert_eq!(
            read_guest_bytes(&memory, 1, 0).expect("empty"),
            &[] as &[u8]
        );
        assert_eq!(
            read_guest_bytes(&memory, 1u64 << 33, 4),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            write_guest_bytes(&mut memory, 0, 3, &[1, 2, 3, 4]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            write_guest_bytes(&mut memory, 255, 2, &[9]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            write_guest_bytes(&mut memory, 255, 2, &[]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(memory.read_u8(255), Ok(0));
        write_guest_bytes(&mut memory, 8, 4, &[1, 2, 3, 4]).expect("write");
        assert_eq!(
            read_guest_bytes(&memory, 8, 4).expect("read"),
            &[1, 2, 3, 4]
        );
    }

    #[test]
    fn zero_length_guest_buffers_are_noops() {
        let mut memory = LinearMemory::new(256);
        memory.write_u8(0, 0xAA).expect("preload");
        memory
            .set_region(0, 256, PageRegion::Executable)
            .expect("set exec region");
        for ptr in [0u64, 256, 4096, u32::MAX as u64] {
            assert_eq!(
                read_guest_bytes(&memory, ptr, 0).expect("empty read"),
                &[] as &[u8]
            );
            write_guest_bytes(&mut memory, ptr, 0, &[]).expect("empty write");
        }
        // A pointer slot above u32::MAX is still a noncanonical argument.
        assert_eq!(
            read_guest_bytes(&memory, 1u64 << 33, 0),
            Err(ErrorCode::BadSyscallArgument)
        );
        // Nonzero accesses at/past the region end still fault.
        assert_eq!(
            read_guest_bytes(&memory, 256, 1),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            write_guest_bytes(&mut memory, 256, 1, &[1]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(memory.read_u8(0), Ok(0xAA));
    }

    #[test]
    fn storage_and_scan_caps_accept_exact_and_reject_plus_one() {
        for (validate, max) in [
            (
                validate_storage_key_len as fn(u64) -> Result<(), ErrorCode>,
                MAX_STORAGE_KEY_BYTES_V1,
            ),
            (validate_storage_value_len, MAX_STORAGE_VALUE_BYTES_V1),
            (validate_storage_scan_out_len, MAX_STORAGE_SCAN_OUT_BYTES_V1),
        ] {
            assert_eq!(validate(max), Ok(()));
            assert_eq!(validate(max + 1), Err(ErrorCode::BadSyscallArgument));
            assert_eq!(validate(u64::MAX), Err(ErrorCode::BadSyscallArgument));
        }
    }

    #[test]
    fn log_topics_blob_validates_count_lengths_and_exact_consumption() {
        let empty = [0u8; 4];
        assert_eq!(validate_log_topics_blob(&empty), Ok(()));
        assert_eq!(
            validate_log_topics_blob(&[0, 0, 0]),
            Err(ErrorCode::BadSyscallArgument)
        );

        let five = [5u8, 0, 0, 0];
        assert_eq!(
            validate_log_topics_blob(&five),
            Err(ErrorCode::BadSyscallArgument)
        );

        let oversized = [1u8, 0, 0, 0, 33, 0, 0, 0];
        assert_eq!(
            validate_log_topics_blob(&oversized),
            Err(ErrorCode::BadSyscallArgument)
        );
        let truncated = [1u8, 0, 0, 0, 1, 0, 0, 0];
        assert_eq!(
            validate_log_topics_blob(&truncated),
            Err(ErrorCode::BadSyscallArgument)
        );
        let trailing = [0u8, 0, 0, 0, 1];
        assert_eq!(
            validate_log_topics_blob(&trailing),
            Err(ErrorCode::BadSyscallArgument)
        );
        let over_cap = [0u8; MAX_LOG_TOPICS_BYTES_V1 as usize + 1];
        assert_eq!(
            validate_log_topics_blob(&over_cap),
            Err(ErrorCode::BadSyscallArgument)
        );

        let mut max_topics = Vec::new();
        max_topics.extend_from_slice(&MAX_LOG_TOPICS_V1.to_le_bytes());
        for _ in 0..MAX_LOG_TOPICS_V1 {
            max_topics.extend_from_slice(&(MAX_LOG_TOPIC_BYTES_V1 as u32).to_le_bytes());
            max_topics.extend_from_slice(&[7u8; 32]);
        }
        assert_eq!(max_topics.len(), MAX_LOG_TOPICS_BYTES_V1 as usize);
        assert_eq!(validate_log_topics_blob(&max_topics), Ok(()));
    }

    #[test]
    fn cumulative_log_budget_enforces_per_event_and_call_caps() {
        let mut budget = CumulativeLogBudget::new();
        assert_eq!(budget.account_log(4, 100), Ok(()));
        assert_eq!(budget.used_bytes(), 104);

        assert_eq!(
            budget.account_log(4, MAX_LOG_DATA_BYTES_V1 + 1),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(budget.used_bytes(), 104);
        assert_eq!(
            budget.account_log(u64::MAX, u64::MAX),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(budget.used_bytes(), 104);

        let mut full = CumulativeLogBudget::new();
        let remaining = MAX_LOG_BYTES_PER_CALL_V1 - MAX_LOG_TOPICS_BYTES_V1;
        assert_eq!(full.account_log(MAX_LOG_TOPICS_BYTES_V1, remaining), Ok(()));
        assert_eq!(full.used_bytes(), MAX_LOG_BYTES_PER_CALL_V1);
        assert_eq!(full.account_log(4, 0), Err(ErrorCode::BadSyscallArgument));
        assert_eq!(full.used_bytes(), MAX_LOG_BYTES_PER_CALL_V1);
    }
}
