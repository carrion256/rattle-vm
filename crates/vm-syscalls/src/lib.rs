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

extern crate alloc;

#[cfg(kani)]
mod kani;

use alloc::vec::Vec;
use vm_gas::{words32, GasMeter, GasSchedule, SyscallCost};
use vm_memory::{LinearMemory, PageRegion};
use vm_spec::limits::{
    ResourceLimits, LOGICAL_PAGE_BYTES_V1, MAX_LOG_BYTES_PER_CALL_V1, MAX_LOG_DATA_BYTES_V1,
    MAX_LOG_TOPICS_BYTES_V1, MAX_LOG_TOPICS_V1, MAX_LOG_TOPIC_BYTES_V1,
    MAX_PRECOMPILE_INPUT_BYTES_V1, MAX_READ_CONTEXT_OUT_BYTES_V1, MAX_STORAGE_IO_BYTES_PER_CALL_V1,
    MAX_STORAGE_KEY_BYTES_V1, MAX_STORAGE_SCAN_OUT_BYTES_V1, MAX_STORAGE_VALUE_BYTES_V1,
};
use vm_spec::ErrorCode;
use vm_types::{
    AccountIdV1, ReadContextV1, SyscallId, READ_CONTEXT_BORSH_MAX_LEN,
    READ_CONTEXT_FIELDS_KNOWN_V1, READ_CONTEXT_VERSION_V1,
};

/// Re-export of the stable v1 syscall ID table (`vm_spec::syscalls::v1`).
///
/// IDs 1..=11 are assigned; `0` and `>= 64` are reserved; `12..=63` are
/// unassigned in v1. IDs are fresh assignments for rattle-vm, not ashen's
/// numeric values (`docs/design/CONVENTIONS.md` §14).
pub mod v1 {
    pub use vm_spec::syscalls::v1::*;
}

/// Maximum argument slots any v1 syscall pops from the VM value stack
/// (largest v1 arity is 4: `STORAGE_READ`, `STORAGE_WRITE`,
/// `STORAGE_SCAN_RANGE`, `EMIT_LOG`, `KERNEL_CALL`, `MULDIV256`;
/// `vm_spec::syscalls::v1::arity`).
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
/// Errors may be `4xx` gas/schedule failures from the charging helpers
/// (`OutOfGas` 400, `GasScheduleMismatch` 401, `GasOverflow` 402), `5xx`
/// syscall faults (`IllegalSyscall` 500, `BadSyscallArgument` 501,
/// `HostError` 502, `ReadOnlyMode` 503), or `6xx` host/runtime faults
/// (`ContextFault` 600, `StorageFault` 601, `InternalError` 602,
/// `UnsupportedHostOperation` 603); the interpreter traps with the returned
/// code and the whole call fails (the NEAR host reverts atomically).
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
/// Returns `None` for unassigned/reserved IDs (0, 12..=63, >= 64). The result
/// is a `u8` because v1 arities are 0, 2, 3 or 4 and never exceed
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
/// (`docs/design/syscalls-v1.md` §Gas). `STORAGE_SCAN_RANGE` also maps to
/// `None`: v1 does not schedule it, and the NEAR adapter returns
/// `UnsupportedHostOperation` (603) without charging.
pub fn gas_cost_name_v1(id: SyscallId) -> Option<&'static str> {
    match id {
        v1::STORAGE_READ => None,
        v1::STORAGE_WRITE => Some("storage_write"),
        v1::EMIT_LOG => Some("emit_log"),
        v1::READ_CONTEXT => Some("read_context"),
        v1::GAS_LEFT => Some("gas_left"),
        v1::STORAGE_REMOVE => Some("storage_remove"),
        v1::KERNEL_CALL => Some("kernel_call"),
        v1::KECCAK256 => Some("keccak256"),
        v1::ECRECOVER => Some("ecrecover"),
        v1::MULDIV256 => Some("muldiv256"),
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

/// Validate a guest `(ptr, len)` input-buffer argument pair and return a
/// copy of the guest bytes.
///
/// `ptr` and `len` arrive as 64-bit slots; the canonical slot invariant says
/// low 32 bits only (`vm_types::Value`), so a value above `u32::MAX` is a bad
/// argument. A nonzero range must lie in one readable guest region
/// (`ReadOnly`, `Heap`, or `StorageStack`; VM frame `Stack` is never
/// guest-addressable). A zero-length argument is valid only when `ptr == 0`
/// or `ptr` lies in a mapped guest-readable region; any other raw pointer is
/// a bad argument. Memory faults map to `ErrorCode::BadSyscallArgument`
/// (501), per `docs/design/syscalls-v1.md` §2. This helper is pure (it does
/// not mark pages warm); callers mark the actual read range warm after the
/// gas charge succeeds via [`mark_guest_read_pages`].
pub fn read_guest_bytes(memory: &LinearMemory, ptr: u64, len: u64) -> Result<Vec<u8>, ErrorCode> {
    if ptr > u32::MAX as u64 || len > u32::MAX as u64 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    let addr = ptr as u32;
    if len == 0 {
        if ptr == 0 {
            return Ok(Vec::new());
        }
        if !memory
            .page_region(addr)
            .is_some_and(PageRegion::guest_allows_read)
        {
            return Err(ErrorCode::BadSyscallArgument);
        }
        return Ok(Vec::new());
    }
    let len_usize = len as usize;
    memory
        .slice(addr, len_usize)
        .map_err(|_| ErrorCode::BadSyscallArgument)
}

/// Validate a guest output-buffer argument pair and write `bytes` into it.
///
/// Writable syscall buffers are restricted to `Heap`/`StorageStack`:
/// VM frame `Stack` is never a syscall output target (so `Unproven` bytecode
/// cannot corrupt caller locals via `STORAGE_READ`/`READ_CONTEXT`).
/// Requires `bytes.len() <= len` (the full declared capacity is validated even
/// when the result is empty; an undersized buffer is 501 and **nothing** is
/// written), `ptr`/`len` fit `u32`, and zero-capacity pointers must be `0`
/// or lie inside `Heap`/`StorageStack`. On success only the
/// `bytes.len()` actually-written range is marked warm (and dirty) in the
/// logical-page overlay — never the unused declared capacity.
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
    let addr = ptr as u32;
    memory
        .copy_into(addr, bytes)
        .map_err(|_| ErrorCode::BadSyscallArgument)?;
    mark_guest_range(memory, addr, bytes.len(), true)?;
    Ok(())
}

/// Write after [`validate_guest_output_capacity`] and a successful charge.
/// The caller must keep the same memory mapping, pointer and capacity throughout.
pub fn write_prevalidated_guest_bytes(
    memory: &mut LinearMemory,
    addr: u32,
    capacity: u64,
    bytes: &[u8],
) -> Result<(), ErrorCode> {
    if bytes.len() as u64 > capacity {
        return Err(ErrorCode::BadSyscallArgument);
    }
    if bytes.is_empty() {
        return Ok(());
    }
    let last = addr
        .checked_add(u32::try_from(bytes.len() - 1).map_err(|_| ErrorCode::BadSyscallArgument)?)
        .ok_or(ErrorCode::BadSyscallArgument)?;
    memory
        .copy_into(addr, bytes)
        .map_err(|_| ErrorCode::BadSyscallArgument)?;
    for page in memory.logical_page(addr)..=memory.logical_page(last) {
        memory.mark_warm(page);
        memory.mark_dirty(page);
    }
    Ok(())
}

/// Validate an output-buffer argument pair without writing it.
///
/// Same rules as [`write_guest_bytes`]: `ptr`/`len` must fit `u32`, writable
/// buffers are restricted to `Heap`/`StorageStack`, and the full declared
/// capacity must be writable. Adapters call this in step 2 before charging gas
/// so failed charges/bad arguments leave no side effect.
pub fn validate_guest_output_capacity(
    memory: &LinearMemory,
    ptr: u64,
    len: u64,
) -> Result<(), ErrorCode> {
    validate_output_capacity(memory, ptr, len)
}

fn validate_output_capacity(memory: &LinearMemory, ptr: u64, len: u64) -> Result<(), ErrorCode> {
    if ptr > u32::MAX as u64 || len > u32::MAX as u64 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    let addr = ptr as u32;
    if len == 0 {
        if ptr == 0
            || matches!(
                memory.page_region(addr),
                Some(PageRegion::Heap) | Some(PageRegion::StorageStack)
            )
        {
            return Ok(());
        }
        return Err(ErrorCode::BadSyscallArgument);
    }
    if !matches!(
        memory.page_region(addr),
        Some(PageRegion::Heap) | Some(PageRegion::StorageStack)
    ) {
        return Err(ErrorCode::BadSyscallArgument);
    }
    memory
        .check_write(addr, len as usize)
        .map_err(|_| ErrorCode::BadSyscallArgument)?;
    Ok(())
}

/// Mark logical pages intersecting a guest read range warm (pricing overlay
/// only, never a fault). Call after the syscall gas charge succeeds.
pub fn mark_guest_read_pages(
    memory: &mut LinearMemory,
    addr: u32,
    len: usize,
) -> Result<(), ErrorCode> {
    if len == 0 {
        return Ok(());
    }
    mark_guest_range(memory, addr, len, false)
}

/// Mark logical pages intersecting a guest written range warm and dirty.
/// Only the bytes actually written are marked, never the declared capacity.
pub fn mark_guest_write_pages(
    memory: &mut LinearMemory,
    addr: u32,
    len: usize,
) -> Result<(), ErrorCode> {
    if len == 0 {
        return Ok(());
    }
    mark_guest_range(memory, addr, len, true)
}

fn mark_guest_range(
    memory: &mut LinearMemory,
    addr: u32,
    len: usize,
    dirty: bool,
) -> Result<(), ErrorCode> {
    if dirty {
        memory
            .check_write(addr, len)
            .map_err(|_| ErrorCode::BadSyscallArgument)?;
    } else {
        memory
            .check_read(addr, len)
            .map_err(|_| ErrorCode::BadSyscallArgument)?;
    }
    let start = addr as u64 / LOGICAL_PAGE_BYTES_V1;
    let end = ((addr as u64) + (len as u64) - 1) / LOGICAL_PAGE_BYTES_V1;
    let mut page = start;
    while page <= end {
        if page <= u32::MAX as u64 {
            let p = page as u32;
            memory.mark_warm(p);
            if dirty {
                memory.mark_dirty(p);
            }
        }
        page += 1;
    }
    Ok(())
}

/// Reject an empty or oversized storage key (`key_len` outside
/// 1..=MAX_STORAGE_KEY_BYTES_V1) with `BadSyscallArgument` (501).
/// Empty storage keys are not part of v1 guest storage; empty scan prefixes
/// remain allowed.
pub fn validate_storage_key_len(key_len: u64) -> Result<(), ErrorCode> {
    if key_len == 0 || key_len > MAX_STORAGE_KEY_BYTES_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    Ok(())
}

/// Reject a declared `READ_CONTEXT` output length above
/// [`MAX_READ_CONTEXT_OUT_BYTES_V1`] (501).
pub fn validate_read_context_out_len(out_len: u64) -> Result<(), ErrorCode> {
    if out_len > MAX_READ_CONTEXT_OUT_BYTES_V1 {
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

/// Charge input bytes for `STORAGE_WRITE`: declared key + value lengths plus
/// the worst-case evicted prior value bound from `limits`.
///
/// NEAR's `storage_write` copies the evicted value and charges
/// `storage_write_evicted_byte * old_len` plus trie-node touches; pricing
/// only the written value would let a tiny overwrite burn unbounded outer gas
/// against a fixed inner charge (architecture §5 gas inequality). The bound is
/// deterministic and guest-independent so the outer/inner ratio stays pinned.
pub fn storage_write_charge_bytes(
    key_len: u64,
    value_len: u64,
    limits: &ResourceLimits,
) -> Result<u64, ErrorCode> {
    validate_storage_key_len(key_len)?;
    if key_len > limits.max_storage_key_bytes || value_len > limits.max_storage_value_bytes {
        return Err(ErrorCode::BadSyscallArgument);
    }
    key_len
        .checked_add(value_len)
        .and_then(|bytes| bytes.checked_add(limits.max_storage_value_bytes))
        .ok_or(ErrorCode::BadSyscallArgument)
}

/// Charge output bytes for `STORAGE_READ`: declared `out_len` plus the
/// worst-case full-value read bound from `limits`.
///
/// NEAR protocol 88 exposes whole-key `storage_read` (no range read), so the
/// host pulls the entire prior value before the guest sees it; charging only
/// the declared capacity would underprice large stored values.
pub fn storage_read_charge_bytes(out_len: u64, limits: &ResourceLimits) -> Result<u64, ErrorCode> {
    if out_len > limits.max_storage_value_bytes {
        return Err(ErrorCode::BadSyscallArgument);
    }
    out_len
        .checked_add(limits.max_storage_value_bytes)
        .ok_or(ErrorCode::BadSyscallArgument)
}

/// Reject a declared scan output capacity above [`MAX_STORAGE_SCAN_OUT_BYTES_V1`] (501).
/// (`STORAGE_SCAN_RANGE` itself is unsupported in v1 NEAR and returns 603;
/// the cap stays defined for the frozen ABI/other hosts.)
pub fn validate_storage_scan_out_len(out_len: u64) -> Result<(), ErrorCode> {
    if out_len > MAX_STORAGE_SCAN_OUT_BYTES_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    Ok(())
}

/// Reject a `KECCAK256` input length above [`MAX_PRECOMPILE_INPUT_BYTES_V1`] (501).
pub fn validate_precompile_input_len(in_len: u64) -> Result<(), ErrorCode> {
    if in_len > MAX_PRECOMPILE_INPUT_BYTES_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    Ok(())
}

/// Reject an `ECRECOVER` input length other than [`v1::ECRECOVER_INPUT_BYTES_V1`] (128 bytes) with 501.
pub fn validate_ecrecover_input_len(in_len: u64) -> Result<(), ErrorCode> {
    if in_len != v1::ECRECOVER_INPUT_BYTES_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    Ok(())
}

/// Reject a `MULDIV256` input length other than [`v1::MULDIV256_INPUT_BYTES_V1`] (96 bytes) with 501.
pub fn validate_muldiv256_input_len(in_len: u64) -> Result<(), ErrorCode> {
    if in_len != v1::MULDIV256_INPUT_BYTES_V1 {
        return Err(ErrorCode::BadSyscallArgument);
    }
    Ok(())
}

/// Reject a `MULDIV256` rounding flag other than `0` (floor) or `1` (ceil) with 501.
pub fn validate_muldiv256_round_up(round_up: u64) -> Result<bool, ErrorCode> {
    match round_up {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ErrorCode::BadSyscallArgument),
    }
}

/// `STORAGE_READ` result encoding: bit 63 is `found`; bits 0..=31 are the
/// actual stored value length (zero-extended); bits 32..=62 are zero. Absent
/// keys return `0`; present empty values return `1 << 63`. A value longer than
/// `out_len` writes nothing and returns its descriptor instead of trapping 501,
/// so callers can probe the exact length without allocating a worst-case 64 KiB
/// buffer and retry with an exact-size buffer.
pub const STORAGE_READ_FOUND_FLAG_V1: u64 = 1 << 63;
/// Mask of the actual-length field in a `STORAGE_READ` result.
pub const STORAGE_READ_LEN_MASK_V1: u64 = u32::MAX as u64;

/// Encode a `STORAGE_READ` result descriptor.
pub const fn storage_read_result(found: bool, actual_len: u32) -> u64 {
    if found {
        STORAGE_READ_FOUND_FLAG_V1 | (actual_len as u64)
    } else {
        0
    }
}

/// Decode a `STORAGE_READ` result descriptor; `None` for a malformed
/// descriptor (reserved bits set, or `found == false` with nonzero length).
pub const fn decode_storage_read_result(result: u64) -> Option<(bool, u32)> {
    let found = result & STORAGE_READ_FOUND_FLAG_V1 != 0;
    let len = result & STORAGE_READ_LEN_MASK_V1;
    let reserved = result & !(STORAGE_READ_FOUND_FLAG_V1 | STORAGE_READ_LEN_MASK_V1);
    if reserved != 0 || (!found && len != 0) {
        None
    } else {
        Some((found, len as u32))
    }
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Result<u32, ErrorCode> {
    let end = pos.checked_add(4).ok_or(ErrorCode::BadSyscallArgument)?;
    let raw = bytes.get(*pos..end).ok_or(ErrorCode::BadSyscallArgument)?;
    *pos = end;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// Validate the canonical topics blob and return its topic count:
/// `u32 count`, then `count` pairs of `u32 len` + bytes, consuming the
/// buffer exactly. An empty blob (`topics_len == 0`) is accepted as zero
/// topics so MIR `report(ptr, len)` lowers to `EMIT_LOG(0, 0, ptr, len)`
/// without synthesizing a dummy static. Caps: at most [`MAX_LOG_TOPICS_V1`]
/// topics of at most [`MAX_LOG_TOPIC_BYTES_V1`] bytes each; any violation
/// is 501.
pub fn validate_log_topics_blob_count(bytes: &[u8]) -> Result<u32, ErrorCode> {
    if bytes.is_empty() {
        return Ok(0);
    }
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
    Ok(count)
}

/// Validate the canonical topics blob without exposing its count.
pub fn validate_log_topics_blob(bytes: &[u8]) -> Result<(), ErrorCode> {
    validate_log_topics_blob_count(bytes).map(|_| ())
}

/// Input byte count for `EMIT_LOG` gas: one 32-byte word per topic.
///
/// Callers pass the validated count from [`validate_log_topics_blob_count`]
/// (0..=[`MAX_LOG_TOPICS_V1`]). Because each topic is at most
/// [`MAX_LOG_TOPIC_BYTES_V1`] bytes, `words32(topic_count * 32) == topic_count`,
/// so the compiled schedule charges `per_32b_input` per topic regardless of the
/// length-prefixed blob encoding, with zero topics costing zero input words.
pub const fn emit_log_topic_input_bytes(topic_count: u32) -> u64 {
    (topic_count as u64) * MAX_LOG_TOPIC_BYTES_V1
}

/// Per-call cumulative log accounting owned by a syscall adapter.
///
/// Two-phase: `check_log` validates per-event caps and the running sum in
/// step 2 (before gas charging/host effects) without mutating; `commit_log`
/// adds the running sum only after the step-3 gas charge succeeds. Failure is
/// 501 and leaves the budget unchanged.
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

    fn event_bytes(topics_len: u64, data_len: u64) -> Result<u64, ErrorCode> {
        if topics_len > MAX_LOG_TOPICS_BYTES_V1 || data_len > MAX_LOG_DATA_BYTES_V1 {
            return Err(ErrorCode::BadSyscallArgument);
        }
        topics_len
            .checked_add(data_len)
            .ok_or(ErrorCode::BadSyscallArgument)
    }

    /// Check caps and available budget without mutating (step 2).
    pub fn check_log(&self, topics_len: u64, data_len: u64) -> Result<(), ErrorCode> {
        let event = Self::event_bytes(topics_len, data_len)?;
        let next = self
            .used_bytes
            .checked_add(event)
            .ok_or(ErrorCode::BadSyscallArgument)?;
        if next > MAX_LOG_BYTES_PER_CALL_V1 {
            return Err(ErrorCode::BadSyscallArgument);
        }
        Ok(())
    }

    /// Commit after the gas charge succeeded (step 3 -> step 4 boundary).
    pub fn commit_log(&mut self, topics_len: u64, data_len: u64) -> Result<(), ErrorCode> {
        self.check_log(topics_len, data_len)?;
        let event = Self::event_bytes(topics_len, data_len)?;
        let next = self
            .used_bytes
            .checked_add(event)
            .ok_or(ErrorCode::BadSyscallArgument)?;
        self.used_bytes = next;
        Ok(())
    }
    /// Compatibility single-call helper: validate and commit atomically.
    ///
    /// Prefer the two-phase `check_log`/`commit_log` in new adapters so a
    /// failed gas charge leaves the budget untouched; this wrapper preserves
    /// the earlier `account_log` export for existing callers.
    pub fn account_log(&mut self, topics_len: u64, data_len: u64) -> Result<(), ErrorCode> {
        self.check_log(topics_len, data_len)?;
        self.commit_log(topics_len, data_len)
    }
}

/// Per-call cumulative storage I/O budget owned by a syscall adapter.
///
/// NEAR protocol 88 aborts a receipt with `RecordedStorageExceeded` once its
/// cumulative trie/storage reads+writes cross 4 MB, independent of TGas
/// (docs/design/architecture.md §5). Two-phase `check_io`/`commit_io`
/// mirrors the log budget: check in step 2, commit only after step 3's gas
/// charge succeeds, before any host effect. Failure is 501 and leaves the
/// budget unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CumulativeStorageIoBudget {
    used_bytes: u64,
}

impl CumulativeStorageIoBudget {
    pub const fn new() -> Self {
        Self { used_bytes: 0 }
    }

    pub const fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    /// Check the cumulative cap without mutating (step 2).
    pub fn check_io(&self, bytes: u64) -> Result<(), ErrorCode> {
        if bytes > MAX_STORAGE_IO_BYTES_PER_CALL_V1 {
            return Err(ErrorCode::BadSyscallArgument);
        }
        let next = self
            .used_bytes
            .checked_add(bytes)
            .ok_or(ErrorCode::BadSyscallArgument)?;
        if next > MAX_STORAGE_IO_BYTES_PER_CALL_V1 {
            return Err(ErrorCode::BadSyscallArgument);
        }
        Ok(())
    }

    /// Commit after the gas charge succeeded (step 3 -> step 4 boundary).
    pub fn commit_io(&mut self, bytes: u64) -> Result<(), ErrorCode> {
        self.check_io(bytes)?;
        let next = self
            .used_bytes
            .checked_add(bytes)
            .ok_or(ErrorCode::BadSyscallArgument)?;
        self.used_bytes = next;
        Ok(())
    }
}

fn arg(args: &[u64], index: usize) -> Result<u64, ErrorCode> {
    args.get(index)
        .copied()
        .ok_or(ErrorCode::BadSyscallArgument)
}

/// Deterministic non-cryptographic 32-byte placeholder digest used by
/// [`TestSyscallHandler`] (`DeterministicTestHost` mode) for `KECCAK256`
/// conformance coverage. Concrete cryptographic Keccak-256 is implemented and
/// verified in concrete host adapters (e.g. `rattle-near`).
fn test_placeholder_keccak256(input: &[u8]) -> [u8; 32] {
    let mut state = [
        0x6a09_e667_f3bc_c908u64,
        0xbb67_ae85_84ca_a73bu64,
        0x3c6e_f372_fe94_f82bu64,
        0xa54f_f53a_5f1d_36f1u64,
    ];
    state[0] ^= input.len() as u64;
    for (idx, &byte) in input.iter().enumerate() {
        let lane = idx & 3;
        let mixed = state[lane]
            ^ u64::from(byte).wrapping_add((idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        state[lane] = mixed.rotate_left(13).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        state[(lane + 1) & 3] = state[(lane + 1) & 3].wrapping_add(state[lane]);
    }
    let mut lane = 0usize;
    while lane < 4 {
        let mut z = state[lane];
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        state[lane] = z ^ (z >> 31);
        lane += 1;
    }
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&state[0].to_le_bytes());
    out[8..16].copy_from_slice(&state[1].to_le_bytes());
    out[16..24].copy_from_slice(&state[2].to_le_bytes());
    out[24..32].copy_from_slice(&state[3].to_le_bytes());
    out
}

/// Deterministic non-cryptographic placeholder used by [`TestSyscallHandler`]
/// (`DeterministicTestHost` mode) for `ECRECOVER` conformance coverage.
/// Enforces the EVM input layout `digest[32] || v_word[32] || r[32] || s[32]`
/// (`v_word` high 31 bytes zero and last byte 27 or 28; non-zero `r` and `s`):
/// returns `([0; 12] || placeholder_addr[20], 1)` on valid signature inputs and
/// `([0; 32], 0)` otherwise. Concrete secp256k1 recovery lives in concrete host
/// adapters (e.g. `rattle-near`).
fn test_placeholder_ecrecover(input: &[u8]) -> ([u8; 32], u64) {
    if input.len() != v1::ECRECOVER_INPUT_BYTES_V1 as usize {
        return ([0u8; 32], 0);
    }
    let v_high_zero = input[32..63].iter().all(|&b| b == 0);
    let v_byte = input[63];
    let r_nonzero = input[64..96].iter().any(|&b| b != 0);
    let s_nonzero = input[96..128].iter().any(|&b| b != 0);
    if !v_high_zero || (v_byte != 27 && v_byte != 28) || !r_nonzero || !s_nonzero {
        return ([0u8; 32], 0);
    }
    let digest = test_placeholder_keccak256(input);
    let mut out = [0u8; 32];
    out[12..32].copy_from_slice(&digest[12..32]);
    (out, 1)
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

/// Test syscall handler with reference-rejection and deterministic modes.
///
/// Records the last call (`calls`, `last_id`, `last_args`, `last_arg_count`).
///
/// - `GAS_LEFT` (1): charges schedule cost, returns `gas.remaining()`.
/// - `READ_CONTEXT` (2, arity 3): validates static arguments (mask bits,
///   `out_len` cap, declared output buffer), charges `out_len` declared
///   bytes, then encodes the selected fields from `self.context` and writes
///   the actual encoded bytes (marking only those pages warm/dirty). Unknown
///   mask/undersized output is 501; a context/account encode failure is 600
///   after the charge.
///
/// In `Reference` mode, `STORAGE_READ`/`STORAGE_WRITE`/`STORAGE_REMOVE`/
/// `EMIT_LOG` perform static argument/cap validation and charge their declared
/// schedule cost, then fail with `UnsupportedHostOperation` (603);
/// `KECCAK256`, `ECRECOVER`, and `MULDIV256` reject with
/// `UnsupportedHostOperation` (603) without charging.
/// `DeterministicTestHost` mode serves a state-backed in-memory KV store,
/// records emitted log payloads (matching `syscalls-v1` §4.2–§4.6 semantics),
/// and provides deterministic documented placeholder `KECCAK256`/`ECRECOVER`/
/// `MULDIV256` precompile responses (matching `syscalls-v1` §4.9–§4.11
/// argument/gas/output contracts).
/// `STORAGE_SCAN_RANGE` is unsupported in v1 and returns 603 without charging
/// (no `gas-v1` entry). Unassigned/reserved IDs fail with `IllegalSyscall`
/// (500).
/// Behavior mode for the built-in test syscall handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestSyscallMode {
    /// Validate arguments, charge scheduled syscalls, then reject storage/log
    /// effects with 603; `READ_CONTEXT` and `GAS_LEFT` succeed.
    Reference,
    /// Record the call and reject everything with 500.
    RejectAll,
    /// Record the call, validate/charge, and serve state-backed deterministic
    /// in-memory KV/context values, warm keys, and captured log payloads.
    DeterministicTestHost,
}

/// One recorded syscall call (ID and argument slots in `a0..` order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestSyscallCall {
    /// Numeric syscall ID.
    pub id: SyscallId,
    /// Argument slots in `a0..` order.
    pub args: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
    mode: TestSyscallMode,
    trace: Vec<TestSyscallCall>,
    warm_keys: Vec<Vec<u8>>,
    log_budget: CumulativeLogBudget,
    storage_io_budget: CumulativeStorageIoBudget,
    logs: Vec<Vec<u8>>,
    storage: Vec<(Vec<u8>, Vec<u8>)>,
}

impl TestSyscallHandler {
    /// Fresh reference handler: no calls seen, default (empty) context.
    pub const fn new() -> Self {
        Self::new_with_mode(TestSyscallMode::Reference)
    }

    /// Fresh handler with an explicit behavior mode.
    pub const fn new_with_mode(mode: TestSyscallMode) -> Self {
        Self {
            calls: 0,
            last_id: None,
            last_args: [0; MAX_SYSCALL_ARGS_V1],
            last_arg_count: 0,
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
            mode,
            trace: Vec::new(),
            warm_keys: Vec::new(),
            log_budget: CumulativeLogBudget::new(),
            storage_io_budget: CumulativeStorageIoBudget::new(),
            logs: Vec::new(),
            storage: Vec::new(),
        }
    }

    /// Start a fresh invocation with the same mode and only the persisted ledger.
    pub fn next_call(self) -> Self {
        Self {
            storage: self.storage,
            ..Self::new_with_mode(self.mode)
        }
    }

    /// Every recorded syscall call so far, in order.
    pub fn trace(&self) -> &[TestSyscallCall] {
        self.trace.as_slice()
    }

    /// Captured `EMIT_LOG` data payloads in call order (deterministic mode).
    pub fn logs(&self) -> &[Vec<u8>] {
        self.logs.as_slice()
    }

    /// In-memory `(key, value)` entries in insertion order (deterministic mode).
    pub fn storage(&self) -> &[(Vec<u8>, Vec<u8>)] {
        self.storage.as_slice()
    }

    fn ecall_deterministic(
        &mut self,
        id: SyscallId,
        args: &[u64],
        memory: &mut LinearMemory,
        gas: &mut GasMeter,
        schedule: &GasSchedule,
    ) -> Result<u64, ErrorCode> {
        let arity = arity(id).ok_or(ErrorCode::IllegalSyscall)?;
        if args.len() != usize::from(arity) {
            return Err(ErrorCode::BadSyscallArgument);
        }
        let limits = ResourceLimits::default_limits();

        // STORAGE_SCAN_RANGE is unsupported in v1 NEAR: 603, no charge, no
        // schedule entry. The generic reference host does not implement
        // synchronous kernel dispatch; deterministic conformance mode validates
        // and charges the request without running a child kernel.
        if id == v1::STORAGE_SCAN_RANGE
            || (id == v1::KERNEL_CALL && self.mode != TestSyscallMode::DeterministicTestHost)
        {
            return Err(ErrorCode::UnsupportedHostOperation);
        }
        if id == v1::KERNEL_CALL {
            let req_ptr = args[0];
            let req_len = args[1];
            let out_ptr = args[2];
            let out_len = args[3];
            let header = v1::KERNEL_CALL_REQUEST_HEADER_BYTES_V1;
            if req_len < header
                || req_len - header > vm_spec::limits::MAX_CALL_ARGS_BYTES_V1
                || out_len > vm_spec::limits::MAX_RETURN_BYTES_V1
                || req_ptr > u32::MAX as u64
            {
                return Err(ErrorCode::BadSyscallArgument);
            }
            let request = read_guest_bytes(memory, req_ptr, req_len)?;
            let flags = u32::from_le_bytes([request[36], request[37], request[38], request[39]]);
            let input_len =
                u32::from_le_bytes([request[40], request[41], request[42], request[43]]);
            if flags & !v1::KERNEL_CALL_FLAG_STATIC_V1 != 0
                || u64::from(input_len) != req_len - header
            {
                return Err(ErrorCode::BadSyscallArgument);
            }
            validate_output_capacity(memory, out_ptr, out_len)?;
            charge_syscall(gas, schedule, id, req_len, out_len)?;
            mark_guest_read_pages(memory, req_ptr as u32, req_len as usize)?;
            return Ok(0);
        }
        if id == v1::KECCAK256 {
            let in_ptr = args[0];
            let in_len = args[1];
            let out_ptr = args[2];
            validate_precompile_input_len(in_len)?;
            let input = read_guest_bytes(memory, in_ptr, in_len)?;
            validate_output_capacity(memory, out_ptr, v1::KECCAK256_OUTPUT_BYTES_V1)?;
            charge_syscall(gas, schedule, id, in_len, v1::KECCAK256_OUTPUT_BYTES_V1)?;
            mark_guest_read_pages(memory, in_ptr as u32, in_len as usize)?;
            let digest = test_placeholder_keccak256(&input);
            write_guest_bytes(memory, out_ptr, v1::KECCAK256_OUTPUT_BYTES_V1, &digest)?;
            return Ok(0);
        }
        if id == v1::ECRECOVER {
            let in_ptr = args[0];
            let in_len = args[1];
            let out_ptr = args[2];
            validate_ecrecover_input_len(in_len)?;
            let input = read_guest_bytes(memory, in_ptr, in_len)?;
            validate_output_capacity(memory, out_ptr, v1::ECRECOVER_OUTPUT_BYTES_V1)?;
            charge_syscall(gas, schedule, id, in_len, v1::ECRECOVER_OUTPUT_BYTES_V1)?;
            mark_guest_read_pages(memory, in_ptr as u32, in_len as usize)?;
            let (out, recovered) = test_placeholder_ecrecover(&input);
            write_guest_bytes(memory, out_ptr, v1::ECRECOVER_OUTPUT_BYTES_V1, &out)?;
            return Ok(recovered);
        }
        if id == v1::MULDIV256 {
            let in_ptr = args[0];
            let in_len = args[1];
            let out_ptr = args[2];
            let round_up = args[3];
            validate_muldiv256_input_len(in_len)?;
            let _ = validate_muldiv256_round_up(round_up)?;
            let _input = read_guest_bytes(memory, in_ptr, in_len)?;
            validate_output_capacity(memory, out_ptr, v1::MULDIV256_OUTPUT_BYTES_V1)?;
            charge_syscall(gas, schedule, id, in_len, v1::MULDIV256_OUTPUT_BYTES_V1)?;
            mark_guest_read_pages(memory, in_ptr as u32, in_len as usize)?;
            let out = [0u8; v1::MULDIV256_OUTPUT_BYTES_V1 as usize];
            write_guest_bytes(memory, out_ptr, v1::MULDIV256_OUTPUT_BYTES_V1, &out)?;
            return Ok(0);
        }

        let (input, output, key, topics, log_data, stored_value) = match id {
            v1::GAS_LEFT => (0, 0, None, None, None, None),
            v1::READ_CONTEXT => {
                if args[0] & !READ_CONTEXT_FIELDS_KNOWN_V1 != 0 {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                validate_read_context_out_len(args[2])?;
                validate_output_capacity(memory, args[1], args[2])?;
                (0, args[2], None, None, None, None)
            }
            v1::STORAGE_READ => {
                validate_storage_key_len(args[1])?;
                let key = read_guest_bytes(memory, args[0], args[1])?;
                validate_output_capacity(memory, args[2], args[3])?;
                let output = storage_read_charge_bytes(args[3], &limits)?;
                self.storage_io_budget
                    .check_io(args[1] + limits.max_storage_value_bytes)?;
                (args[1], output, Some(key), None, None, None)
            }
            v1::STORAGE_WRITE => {
                let input = storage_write_charge_bytes(args[1], args[3], &limits)?;
                let key = read_guest_bytes(memory, args[0], args[1])?;
                let value = read_guest_bytes(memory, args[2], args[3])?;
                self.storage_io_budget.check_io(input)?;
                (input, 0, Some(key), None, None, Some(value.to_vec()))
            }
            v1::STORAGE_REMOVE => {
                validate_storage_key_len(args[1])?;
                let key = read_guest_bytes(memory, args[0], args[1])?;
                self.storage_io_budget
                    .check_io(args[1] + limits.max_storage_value_bytes)?;
                (args[1], 0, Some(key), None, None, None)
            }
            v1::EMIT_LOG => {
                let topics = read_guest_bytes(memory, args[0], args[1])?;
                let topic_count = validate_log_topics_blob_count(&topics)?;
                let data = read_guest_bytes(memory, args[2], args[3])?;
                self.log_budget.check_log(args[1], args[3])?;
                let input = emit_log_topic_input_bytes(topic_count);
                (
                    input,
                    args[3],
                    None,
                    Some(topics),
                    Some(data.to_vec()),
                    None,
                )
            }
            _ => return Err(ErrorCode::IllegalSyscall),
        };

        if id == v1::STORAGE_READ {
            let warm = key.as_ref().is_some_and(|key| {
                self.warm_keys
                    .iter()
                    .any(|seen| seen.as_slice() == key.as_slice())
            });
            charge_syscall_cost(gas, schedule, schedule.storage_read(warm), input, output)?;
        } else {
            charge_syscall(gas, schedule, id, input, output)?;
        }

        match id {
            v1::STORAGE_READ => {
                self.storage_io_budget
                    .commit_io(args[1] + limits.max_storage_value_bytes)?;
                if let Some(key) = key.as_ref() {
                    if let Some((_, value)) = self
                        .storage
                        .iter()
                        .find(|(k, _)| k.as_slice() == key.as_slice())
                    {
                        if value.len() <= args[3] as usize {
                            write_guest_bytes(memory, args[2], args[3], value)?;
                        }
                        let len = u32::try_from(value.len())
                            .map_err(|_| ErrorCode::BadSyscallArgument)?;
                        return Ok(storage_read_result(true, len));
                    }
                }
                Ok(0)
            }
            v1::STORAGE_REMOVE => {
                self.storage_io_budget
                    .commit_io(args[1] + limits.max_storage_value_bytes)?;
                if let Some(key) = key.as_ref() {
                    self.warm_keys
                        .retain(|seen| seen.as_slice() != key.as_slice());
                    self.storage.retain(|(k, _)| k.as_slice() != key.as_slice());
                }
                Ok(0)
            }
            v1::STORAGE_WRITE => {
                self.storage_io_budget.commit_io(input)?;
                if let (Some(key), Some(value)) = (key, stored_value) {
                    if let Some(entry) = self
                        .storage
                        .iter_mut()
                        .find(|(k, _)| k.as_slice() == key.as_slice())
                    {
                        entry.1 = value;
                    } else {
                        self.storage.push((key.clone(), value));
                    }
                    if !self
                        .warm_keys
                        .iter()
                        .any(|seen| seen.as_slice() == key.as_slice())
                    {
                        self.warm_keys.push(key);
                    }
                }
                Ok(0)
            }
            v1::READ_CONTEXT => {
                let mut buf = [0u8; READ_CONTEXT_BORSH_MAX_LEN];
                let needed = self
                    .context
                    .encode_selected(args[0], &mut buf)
                    .map_err(|_| ErrorCode::ContextFault)?;
                if args[2] < needed as u64 {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                write_guest_bytes(memory, args[1], args[2], &buf[..needed])?;
                Ok(needed as u64)
            }
            v1::EMIT_LOG => {
                self.log_budget.commit_log(args[1], args[3])?;
                if let Some(data) = log_data {
                    self.logs.push(data);
                }
                let _ = topics;
                Ok(0)
            }
            v1::GAS_LEFT => Ok(gas.remaining()),
            _ => Ok(0),
        }
    }
}

impl Default for TestSyscallHandler {
    fn default() -> Self {
        Self::new_with_mode(TestSyscallMode::Reference)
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
        self.trace.push(TestSyscallCall {
            id,
            args: args.to_vec(),
        });
        match self.mode {
            TestSyscallMode::RejectAll => return Err(ErrorCode::IllegalSyscall),
            TestSyscallMode::DeterministicTestHost => {
                return self.ecall_deterministic(id, args, memory, gas, schedule);
            }
            TestSyscallMode::Reference => {}
        }

        if !vm_spec::syscalls::v1::is_valid_id(id) {
            return Err(ErrorCode::IllegalSyscall);
        }
        let expected_arity = vm_spec::syscalls::v1::arity(id).unwrap_or(0) as usize;
        if args.len() != expected_arity {
            return Err(ErrorCode::BadSyscallArgument);
        }
        let limits = ResourceLimits::default_limits();

        match id {
            v1::GAS_LEFT => {
                charge_syscall(gas, schedule, id, 0, 0)?;
                Ok(gas.remaining())
            }
            v1::READ_CONTEXT => {
                let field_mask = arg(args, 0)?;
                let out_ptr = arg(args, 1)?;
                let out_len = arg(args, 2)?;
                if field_mask & !READ_CONTEXT_FIELDS_KNOWN_V1 != 0 {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                validate_read_context_out_len(out_len)?;
                validate_output_capacity(memory, out_ptr, out_len)?;
                // Charge before any host/context lookup (step 3 before step 4).
                charge_syscall(gas, schedule, id, 0, out_len)?;
                let mut buf = [0u8; READ_CONTEXT_BORSH_MAX_LEN];
                let needed = self
                    .context
                    .encode_selected(field_mask, &mut buf)
                    .map_err(|_| ErrorCode::ContextFault)?;
                if out_len < needed as u64 {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                // write_guest_bytes marks only the actual written bytes warm
                // and dirty; declared capacity is for validation/charging only.
                write_guest_bytes(memory, out_ptr, out_len, &buf[..needed])?;
                Ok(needed as u64)
            }
            v1::STORAGE_READ => {
                let key_ptr = arg(args, 0)?;
                let key_len = arg(args, 1)?;
                let out_ptr = arg(args, 2)?;
                let out_len = arg(args, 3)?;
                validate_storage_key_len(key_len)?;
                let _ = read_guest_bytes(memory, key_ptr, key_len)?;
                validate_output_capacity(memory, out_ptr, out_len)?;
                let output = storage_read_charge_bytes(out_len, &limits)?;
                let entry = schedule.storage_read(false);
                charge_syscall_cost(gas, schedule, entry, key_len, output)?;
                Err(ErrorCode::UnsupportedHostOperation)
            }
            v1::STORAGE_WRITE => {
                let key_ptr = arg(args, 0)?;
                let key_len = arg(args, 1)?;
                let val_ptr = arg(args, 2)?;
                let val_len = arg(args, 3)?;
                let input = storage_write_charge_bytes(key_len, val_len, &limits)?;
                let _ = read_guest_bytes(memory, key_ptr, key_len)?;
                let _ = read_guest_bytes(memory, val_ptr, val_len)?;
                charge_syscall(gas, schedule, id, input, 0)?;
                Err(ErrorCode::UnsupportedHostOperation)
            }
            v1::STORAGE_REMOVE => {
                let key_ptr = arg(args, 0)?;
                let key_len = arg(args, 1)?;
                validate_storage_key_len(key_len)?;
                let _ = read_guest_bytes(memory, key_ptr, key_len)?;
                charge_syscall(gas, schedule, id, key_len, 0)?;
                Err(ErrorCode::UnsupportedHostOperation)
            }
            v1::STORAGE_SCAN_RANGE => {
                let prefix_ptr = arg(args, 0)?;
                let prefix_len = arg(args, 1)?;
                let out_ptr = arg(args, 2)?;
                let out_len = arg(args, 3)?;
                if prefix_len > MAX_STORAGE_KEY_BYTES_V1 {
                    return Err(ErrorCode::BadSyscallArgument);
                }
                let _ = read_guest_bytes(memory, prefix_ptr, prefix_len)?;
                validate_output_capacity(memory, out_ptr, out_len)?;
                validate_storage_scan_out_len(out_len)?;
                // v1 does not schedule/ship prefix scan; 603 before any charge.
                Err(ErrorCode::UnsupportedHostOperation)
            }
            v1::EMIT_LOG => {
                let topics_ptr = arg(args, 0)?;
                let topics_len = arg(args, 1)?;
                let data_ptr = arg(args, 2)?;
                let data_len = arg(args, 3)?;
                let topics = read_guest_bytes(memory, topics_ptr, topics_len)?;
                let topic_count = validate_log_topics_blob_count(&topics)?;
                let _ = read_guest_bytes(memory, data_ptr, data_len)?;
                CumulativeLogBudget::new().check_log(topics_len, data_len)?;
                charge_syscall(
                    gas,
                    schedule,
                    id,
                    emit_log_topic_input_bytes(topic_count),
                    data_len,
                )?;
                Err(ErrorCode::UnsupportedHostOperation)
            }
            v1::KECCAK256 | v1::ECRECOVER | v1::MULDIV256 => {
                Err(ErrorCode::UnsupportedHostOperation)
            }
            _ => Err(ErrorCode::IllegalSyscall),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    extern crate std;

    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use vm_memory::PageRegion;

    #[test]
    fn arity_and_names_match_vm_spec() {
        assert_eq!(arity(v1::GAS_LEFT), Some(0));
        assert_eq!(arity(v1::READ_CONTEXT), Some(3));
        assert_eq!(arity(v1::STORAGE_READ), Some(4));
        assert_eq!(arity(v1::STORAGE_WRITE), Some(4));
        assert_eq!(arity(v1::STORAGE_SCAN_RANGE), Some(4));
        assert_eq!(arity(v1::EMIT_LOG), Some(4));
        assert_eq!(arity(v1::STORAGE_REMOVE), Some(2));
        assert_eq!(arity(v1::KERNEL_CALL), Some(4));
        assert_eq!(arity(v1::KECCAK256), Some(3));
        assert_eq!(arity(v1::ECRECOVER), Some(3));
        assert_eq!(arity(v1::MULDIV256), Some(4));
        assert_eq!(arity(0), None);
        assert_eq!(arity(12), None);
        assert_eq!(arity(64), None);
        assert_eq!(syscall_name_v1(v1::GAS_LEFT), Some("GAS_LEFT"));
        assert_eq!(syscall_name_v1(v1::KECCAK256), Some("KECCAK256"));
        assert_eq!(syscall_name_v1(v1::ECRECOVER), Some("ECRECOVER"));
        assert_eq!(syscall_name_v1(v1::MULDIV256), Some("MULDIV256"));
        assert_eq!(syscall_name_v1(12), None);
    }

    #[test]
    fn gas_cost_names() {
        assert_eq!(gas_cost_name_v1(v1::STORAGE_READ), None);
        assert_eq!(gas_cost_name_v1(v1::STORAGE_WRITE), Some("storage_write"));
        assert_eq!(gas_cost_name_v1(v1::EMIT_LOG), Some("emit_log"));
        assert_eq!(gas_cost_name_v1(v1::READ_CONTEXT), Some("read_context"));
        assert_eq!(gas_cost_name_v1(v1::GAS_LEFT), Some("gas_left"));
        assert_eq!(gas_cost_name_v1(v1::STORAGE_SCAN_RANGE), None);
        assert_eq!(gas_cost_name_v1(v1::STORAGE_REMOVE), Some("storage_remove"));
        assert_eq!(gas_cost_name_v1(v1::KERNEL_CALL), Some("kernel_call"));
        assert_eq!(gas_cost_name_v1(v1::KECCAK256), Some("keccak256"));
        assert_eq!(gas_cost_name_v1(v1::ECRECOVER), Some("ecrecover"));
        assert_eq!(gas_cost_name_v1(v1::MULDIV256), Some("muldiv256"));
        assert_eq!(gas_cost_name_v1(0), None);
        assert_eq!(gas_cost_name_v1(12), None);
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
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Heap)
            .expect("set heap region");
        let mut gas = GasMeter::new(100_000);
        let schedule = GasSchedule::v1();
        let mut h = TestSyscallHandler::new();
        h.context.predecessor_account_id = AccountIdV1::from_bytes(b"bob").expect("valid");
        h.context.signer_account_id = AccountIdV1::from_bytes(b"alice").expect("valid");
        h.context.current_account_id = AccountIdV1::from_bytes(b"contract.near").expect("valid");
        let mask = vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT
            | vm_types::READ_CONTEXT_FIELD_PREDECESSOR
            | vm_types::READ_CONTEXT_FIELD_CURRENT_ACCOUNT;
        let result = h
            .ecall(
                v1::READ_CONTEXT,
                &[mask, 16, 169],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("read_context succeeds");
        assert_eq!(result, h.context.encoded_len(mask) as u64);
        assert_eq!(h.last_args[0], mask);
        assert_eq!(h.last_args[1], 16);
        assert_eq!(h.last_args[2], 169);
        let written: Vec<u8> = memory
            .slice(16, result as usize)
            .expect("slice output")
            .to_vec();
        assert_eq!(written[0], 1);
        assert_eq!(written.len(), result as usize);
    }

    #[test]
    fn test_handler_read_context_rejects_small_buffer() {
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Heap)
            .expect("set heap region");
        let mut gas = GasMeter::new(100_000);
        let schedule = GasSchedule::v1();
        let mut h = TestSyscallHandler::new();
        h.context.predecessor_account_id = AccountIdV1::from_bytes(b"bob").expect("valid");
        h.context.signer_account_id = AccountIdV1::from_bytes(b"alice").expect("valid");
        h.context.current_account_id = AccountIdV1::from_bytes(b"contract.near").expect("valid");
        let mask = vm_types::READ_CONTEXT_ALL_FIELDS_V1;
        assert_eq!(
            h.ecall(
                v1::READ_CONTEXT,
                &[mask, 0, 4],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
    }

    #[test]
    fn test_handler_read_context_rejects_empty_accounts_as_context_fault() {
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Heap)
            .expect("set heap region");
        let schedule = GasSchedule::v1();
        let mut h = TestSyscallHandler::new();
        let mut gas = GasMeter::new(100_000);

        let mask = vm_types::READ_CONTEXT_ALL_FIELDS_V1;
        // Default context: all accounts empty.
        assert_eq!(
            h.ecall(
                v1::READ_CONTEXT,
                &[mask, 16, 169],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::ContextFault)
        );
        assert_eq!(gas.consumed(), 50);
        assert_eq!(memory.read_u8(16), Ok(0));

        // Empty predecessor, valid other accounts.
        h.context.signer_account_id = AccountIdV1::from_bytes(b"alice").expect("valid");
        h.context.current_account_id = AccountIdV1::from_bytes(b"contract.near").expect("valid");
        assert_eq!(
            h.ecall(
                v1::READ_CONTEXT,
                &[mask, 16, 169],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::ContextFault)
        );
        assert_eq!(gas.consumed(), 100);
        assert_eq!(memory.read_u8(16), Ok(0));

        // Valid predecessor, empty signer.
        h.context.predecessor_account_id = AccountIdV1::from_bytes(b"bob").expect("valid");
        h.context.signer_account_id = AccountIdV1::empty();
        assert_eq!(
            h.ecall(
                v1::READ_CONTEXT,
                &[mask, 16, 169],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::ContextFault)
        );
        assert_eq!(gas.consumed(), 150);
        assert_eq!(memory.read_u8(16), Ok(0));
    }

    #[test]
    fn test_handler_rejects_illegal_ids_and_unsupported_calls() {
        let mut memory = LinearMemory::new(4096);
        memory.set_region(0, 4096, PageRegion::Heap).unwrap();
        let mut gas = GasMeter::new(100_000);
        let schedule = GasSchedule::v1();
        let mut h = TestSyscallHandler::new();
        assert_eq!(
            h.ecall(0, &[], &mut memory, &mut gas, schedule),
            Err(ErrorCode::IllegalSyscall)
        );
        // Empty keys are rejected (501) before the unsupported-host path.
        assert_eq!(
            h.ecall(
                v1::STORAGE_WRITE,
                &[8, 0, 16, 0],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        let before = gas.consumed();
        assert_eq!(
            h.ecall(
                v1::STORAGE_WRITE,
                &[8, 1, 16, 0],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::UnsupportedHostOperation)
        );
        assert!(gas.consumed() > before);
        // STORAGE_SCAN_RANGE returns 603 before any charge (no gas-v1 entry).
        let before_scan = gas.consumed();
        assert_eq!(
            h.ecall(
                v1::STORAGE_SCAN_RANGE,
                &[0, 0, 16, 0],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::UnsupportedHostOperation)
        );
        assert_eq!(gas.consumed(), before_scan);
    }

    #[test]
    fn output_capacity_is_checked_before_charge_and_across_regions() {
        let mut memory = LinearMemory::new(8192);
        memory.set_region(4096, 4096, PageRegion::Stack).unwrap();
        assert_eq!(
            write_guest_bytes(&mut memory, 4095, 2, &[9]),
            Err(ErrorCode::BadSyscallArgument)
        );
        // VM-internal Stack is not guest-addressable for syscall buffers.
        assert_eq!(
            read_guest_bytes(&memory, 4096, 1),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            write_guest_bytes(&mut memory, 4096, 1, &[9]),
            Err(ErrorCode::BadSyscallArgument)
        );
        memory
            .set_region(4096, 4096, PageRegion::StorageStack)
            .unwrap();
        assert_eq!(read_guest_bytes(&memory, 4096, 1), Ok(vec![0]));
        write_guest_bytes(&mut memory, 4096, 1, &[9]).expect("StorageStack write");
        assert_eq!(read_guest_bytes(&memory, 4096, 1), Ok(vec![9]));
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
        handler.context.signer_account_id = AccountIdV1::from_bytes(b"alice").expect("valid");
        handler.context.current_account_id =
            AccountIdV1::from_bytes(b"contract.near").expect("valid");
        let mut gas = GasMeter::new(0);
        let mask = vm_types::READ_CONTEXT_ALL_FIELDS_V1;
        assert_eq!(
            handler.ecall(
                v1::READ_CONTEXT,
                &[mask, 4095, 313],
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
        let mut memory = LinearMemory::new(4096);
        memory
            .set_region(0, 4096, PageRegion::Heap)
            .expect("set heap region");
        assert!(read_guest_bytes(&memory, 1, 0).expect("empty").is_empty());
        assert_eq!(
            read_guest_bytes(&memory, 1u64 << 33, 4),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            write_guest_bytes(&mut memory, 0, 3, &[1, 2, 3, 4]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            write_guest_bytes(&mut memory, 4095, 2, &[9]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            write_guest_bytes(&mut memory, 4095, 2, &[]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(memory.read_u8(4095), Ok(0));
        write_guest_bytes(&mut memory, 8, 4, &[1, 2, 3, 4]).expect("write");
        assert_eq!(
            read_guest_bytes(&memory, 8, 4).expect("read").as_slice(),
            &[1, 2, 3, 4]
        );
    }

    #[test]
    fn zero_length_guest_buffers_require_zero_or_valid_region() {
        let mut memory = LinearMemory::new(8192);
        memory.write_u8(0, 0xAA).expect("preload");
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("ro");
        memory
            .set_region(4096, 4096, PageRegion::Heap)
            .expect("heap");

        // Input len == 0: 0 or anywhere in a mapped readable region is valid;
        // unmapped/past-end pointers are rejected.
        for ptr in [0u64, 1, 4095, 4096, 8191] {
            assert!(read_guest_bytes(&memory, ptr, 0)
                .expect("empty read")
                .is_empty());
        }
        for ptr in [8192u64, 8193, u32::MAX as u64] {
            assert_eq!(
                read_guest_bytes(&memory, ptr, 0),
                Err(ErrorCode::BadSyscallArgument)
            );
        }
        // Output len == 0: 0 or inside Heap; ReadOnly/Stack/past-end invalid.
        for ptr in [0u64, 4096, 8191] {
            write_guest_bytes(&mut memory, ptr, 0, &[]).expect("empty write");
        }
        for ptr in [1u64, 4095, 8192, u32::MAX as u64] {
            assert_eq!(
                write_guest_bytes(&mut memory, ptr, 0, &[]),
                Err(ErrorCode::BadSyscallArgument)
            );
        }
        // A pointer slot above u32::MAX is still a noncanonical argument.
        assert_eq!(
            read_guest_bytes(&memory, 1u64 << 33, 0),
            Err(ErrorCode::BadSyscallArgument)
        );
        // Nonzero accesses at/past the region end still fault.
        assert_eq!(read_guest_bytes(&memory, 4096, 1).expect("read heap")[0], 0);
        assert_eq!(
            write_guest_bytes(&mut memory, 8192, 1, &[1]),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(memory.read_u8(0), Ok(0xAA));
    }

    #[test]
    fn storage_and_scan_caps_accept_exact_and_reject_out_of_range() {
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
        assert_eq!(
            validate_storage_key_len(0),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(
            validate_read_context_out_len(MAX_READ_CONTEXT_OUT_BYTES_V1),
            Ok(())
        );
        assert_eq!(
            validate_read_context_out_len(MAX_READ_CONTEXT_OUT_BYTES_V1 + 1),
            Err(ErrorCode::BadSyscallArgument)
        );
    }

    #[test]
    fn storage_write_charge_includes_key_and_evicted_value() {
        let limits = ResourceLimits::default_limits();
        let key_len = 33u64;
        let value_len = 64u64;
        assert_eq!(
            storage_write_charge_bytes(key_len, value_len, &limits),
            Ok(key_len + value_len + limits.max_storage_value_bytes)
        );
        // Declared input covers key + value + worst-case eviction bound.
        let schedule = GasSchedule::v1();
        let entry = schedule.syscall(v1::STORAGE_WRITE).expect("entry");
        let input = storage_write_charge_bytes(key_len, value_len, &limits).expect("bytes");
        let mut gas = GasMeter::new(1_000_000);
        charge_syscall_cost(&mut gas, schedule, entry, input, 0).expect("charge");
        assert_eq!(
            gas.consumed(),
            30 + entry.base + words32(input) * entry.per_32b_input
        );
        assert_eq!(
            storage_write_charge_bytes(0, value_len, &limits),
            Err(ErrorCode::BadSyscallArgument)
        );
    }

    #[test]
    fn log_topics_blob_validates_count_lengths_and_exact_consumption() {
        // Empty topics are valid zero topics (MIR report(ptr,len) lowering).
        assert_eq!(validate_log_topics_blob(&[]), Ok(()));
        assert_eq!(validate_log_topics_blob_count(&[]), Ok(0));
        assert_eq!(
            validate_log_topics_blob(&[0, 0, 0]),
            Err(ErrorCode::BadSyscallArgument)
        );
        let empty_header = [0u8; 4];
        assert_eq!(validate_log_topics_blob(&empty_header), Ok(()));
        assert_eq!(validate_log_topics_blob_count(&empty_header), Ok(0));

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
        assert_eq!(validate_log_topics_blob_count(&max_topics), Ok(4));
        assert_eq!(emit_log_topic_input_bytes(0), 0);
        assert_eq!(emit_log_topic_input_bytes(1), 32);
        assert_eq!(emit_log_topic_input_bytes(4), 128);
    }

    #[test]
    fn deterministic_host_captures_emit_log_data_payloads() {
        let mut memory = LinearMemory::new(4096);
        memory.copy_into(0, b"hello").expect("log bytes");
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        host.ecall(v1::EMIT_LOG, &[0, 0, 0, 5], &mut memory, &mut gas, schedule)
            .expect("emit log");
        host.ecall(v1::EMIT_LOG, &[0, 0, 0, 0], &mut memory, &mut gas, schedule)
            .expect("empty log");
        assert_eq!(host.logs().len(), 2);
        assert_eq!(host.logs()[0], b"hello");
        assert_eq!(host.logs()[1], b"");
    }

    #[test]
    fn cumulative_log_budget_checks_before_commit_and_commits_after_charge() {
        let mut budget = CumulativeLogBudget::new();
        // Check in step 2 does not mutate; commit after the step-3 charge does.
        assert_eq!(budget.check_log(4, 100), Ok(()));
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(budget.commit_log(4, 100), Ok(()));
        assert_eq!(budget.used_bytes(), 104);

        assert_eq!(
            budget.check_log(4, MAX_LOG_DATA_BYTES_V1 + 1),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(budget.used_bytes(), 104);
        assert_eq!(
            budget.check_log(u64::MAX, u64::MAX),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(budget.used_bytes(), 104);

        let mut full = CumulativeLogBudget::new();
        let remaining = MAX_LOG_BYTES_PER_CALL_V1 - MAX_LOG_TOPICS_BYTES_V1;
        assert_eq!(full.check_log(MAX_LOG_TOPICS_BYTES_V1, remaining), Ok(()));
        assert_eq!(full.commit_log(MAX_LOG_TOPICS_BYTES_V1, remaining), Ok(()));
        assert_eq!(full.used_bytes(), MAX_LOG_BYTES_PER_CALL_V1);
        assert_eq!(full.check_log(4, 0), Err(ErrorCode::BadSyscallArgument));
        assert_eq!(full.commit_log(4, 0), Err(ErrorCode::BadSyscallArgument));
        assert_eq!(full.used_bytes(), MAX_LOG_BYTES_PER_CALL_V1);
    }

    #[test]
    fn cumulative_storage_io_budget_checks_before_commit() {
        let mut budget = CumulativeStorageIoBudget::new();
        assert_eq!(budget.check_io(MAX_STORAGE_IO_BYTES_PER_CALL_V1), Ok(()));
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(budget.commit_io(MAX_STORAGE_IO_BYTES_PER_CALL_V1), Ok(()));
        assert_eq!(budget.used_bytes(), MAX_STORAGE_IO_BYTES_PER_CALL_V1);
        assert_eq!(budget.check_io(1), Err(ErrorCode::BadSyscallArgument));
        assert_eq!(budget.commit_io(1), Err(ErrorCode::BadSyscallArgument));
        assert_eq!(budget.used_bytes(), MAX_STORAGE_IO_BYTES_PER_CALL_V1);
        assert_eq!(
            budget.check_io(u64::MAX),
            Err(ErrorCode::BadSyscallArgument)
        );
    }

    #[test]
    fn storage_read_result_descriptor_round_trips() {
        assert_eq!(storage_read_result(false, 0), 0);
        assert_eq!(decode_storage_read_result(0), Some((false, 0)));
        assert_eq!(storage_read_result(true, 0), STORAGE_READ_FOUND_FLAG_V1);
        assert_eq!(
            decode_storage_read_result(STORAGE_READ_FOUND_FLAG_V1),
            Some((true, 0))
        );
        let desc = storage_read_result(true, 65_536);
        assert_eq!(decode_storage_read_result(desc), Some((true, 65_536)));
        assert_eq!(decode_storage_read_result(1), None);
        assert_eq!(decode_storage_read_result(1 << 40), None);
        assert_eq!(decode_storage_read_result(u64::MAX), None);
    }

    #[test]
    fn prevalidated_write_respects_capacity_and_marks_only_result_pages() {
        for len in [0, 2, 3, 5] {
            let mut memory = LinearMemory::new(8192);
            memory.copy_into(4093, &[0xaa; 7]).unwrap();
            validate_guest_output_capacity(&memory, 4094, 4).unwrap();
            let result = write_prevalidated_guest_bytes(&mut memory, 4094, 4, &[7; 5][..len]);
            let mut expected = [0xaa; 7];
            if len > 4 {
                assert_eq!(result, Err(ErrorCode::BadSyscallArgument));
            } else {
                result.unwrap();
                expected[1..1 + len].fill(7);
            }
            assert_eq!(memory.slice(4093, 7).unwrap(), expected);
            for (page, touched) in [(0, matches!(len, 2 | 3)), (1, len == 3)] {
                assert_eq!(memory.is_warm(page), touched);
                assert_eq!(memory.is_dirty(page), touched);
            }
        }
    }

    #[test]
    fn write_guest_bytes_warms_and_dirties_only_written_bytes() {
        let mut memory = LinearMemory::new(8192);
        memory.set_region(0, 8192, PageRegion::Heap).unwrap();
        // Declared capacity spans two pages, actual write stays in page 0.
        write_guest_bytes(&mut memory, 3000, 4096, &[1u8; 10]).expect("write");
        assert!(memory.is_warm(0));
        assert!(memory.is_dirty(0));
        assert!(!memory.is_warm(1));
        assert!(!memory.is_dirty(1));

        // A read helper call can mark read pages warm but never dirty.
        mark_guest_read_pages(&mut memory, 4096, 10).expect("mark read");
        assert!(memory.is_warm(1));
        assert!(!memory.is_dirty(1));

        // Empty writes mark nothing.
        let mut memory2 = LinearMemory::new(8192);
        memory2.set_region(0, 8192, PageRegion::Heap).unwrap();
        write_guest_bytes(&mut memory2, 3000, 4096, &[]).expect("empty write");
        assert!(!memory2.is_warm(0));
        assert!(!memory2.is_dirty(0));
    }

    #[test]
    fn account_log_compat_validates_and_commits_atomically() {
        let mut budget = CumulativeLogBudget::new();
        assert_eq!(budget.account_log(4, 10), Ok(()));
        assert_eq!(budget.used_bytes(), 14);
        assert_eq!(
            budget.account_log(4, MAX_LOG_BYTES_PER_CALL_V1),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(budget.used_bytes(), 14);
    }

    #[test]
    fn deterministic_host_serves_stateful_storage_roundtrip() {
        let mut memory = LinearMemory::new(4096);
        memory.copy_into(100, b"key").expect("key bytes");
        memory.copy_into(200, b"value").expect("value bytes");
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);

        assert_eq!(
            host.ecall(
                v1::STORAGE_WRITE,
                &[100, 3, 200, 5],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(host.storage().len(), 1);
        assert_eq!(host.storage()[0], (b"key".to_vec(), b"value".to_vec()));

        let read = host
            .ecall(
                v1::STORAGE_READ,
                &[100, 3, 300, 16],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("storage read");
        assert_eq!(decode_storage_read_result(read), Some((true, 5)));
        assert_eq!(memory.internal_slice(300, 5).expect("out bytes"), b"value");

        assert_eq!(
            host.ecall(
                v1::STORAGE_REMOVE,
                &[100, 3],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert!(host.storage().is_empty());
        let missing = host
            .ecall(
                v1::STORAGE_READ,
                &[100, 3, 300, 16],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("missing read");
        assert_eq!(decode_storage_read_result(missing), Some((false, 0)));
    }

    #[test]
    fn deterministic_host_encodes_context_and_checks_output_before_charge() {
        let mut memory = LinearMemory::new(4096);
        let mut gas = GasMeter::new(1_000_000);
        let schedule = GasSchedule::v1();
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        host.context.predecessor_account_id =
            AccountIdV1::from_bytes(b"bob").expect("valid precedence");
        host.context.signer_account_id = AccountIdV1::from_bytes(b"alice").expect("valid signer");
        host.context.current_account_id =
            AccountIdV1::from_bytes(b"contract.near").expect("valid account");
        let mask = vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT
            | vm_types::READ_CONTEXT_FIELD_PREDECESSOR
            | vm_types::READ_CONTEXT_FIELD_CURRENT_ACCOUNT;

        let before = gas.consumed();
        assert_eq!(
            host.ecall(
                v1::READ_CONTEXT,
                &[1u64 << 63, 0, 1024],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(gas.consumed(), before);

        let needed = host
            .ecall(
                v1::READ_CONTEXT,
                &[mask, 0, READ_CONTEXT_BORSH_MAX_LEN as u64],
                &mut memory,
                &mut gas,
                schedule,
            )
            .expect("read context");
        let mut expected = [0u8; READ_CONTEXT_BORSH_MAX_LEN];
        let encoded = host
            .context
            .encode_selected(mask, &mut expected)
            .expect("encode");
        assert_eq!(needed, encoded as u64);
        assert_eq!(
            memory.internal_slice(0, encoded).expect("context bytes"),
            &expected[..encoded]
        );

        let before = gas.consumed();
        assert_eq!(
            host.ecall(
                v1::READ_CONTEXT,
                &[mask, 0, 1],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert!(gas.consumed() > before);
    }

    #[test]
    fn deterministic_host_keccak256_validates_charges_and_writes_output() {
        let mut memory = LinearMemory::new(32 * 1024);
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("ro");
        memory
            .set_region(4096, 28 * 1024, PageRegion::Heap)
            .expect("heap");
        memory.copy_into(4096, b"hello").expect("input");
        let schedule = GasSchedule::v1();
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let mut gas = GasMeter::new(100_000);

        // Normal 5-byte input -> 1 word -> 30 + 2000 + 6 = 2036.
        assert_eq!(
            host.ecall(
                v1::KECCAK256,
                &[4096, 5, 8192],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(gas.consumed(), 30 + 2_000 + 6);
        let digest_a = memory.slice(8192, 32).expect("digest");
        assert_eq!(digest_a.as_slice(), &test_placeholder_keccak256(b"hello"));
        assert!(memory.is_warm(1));
        assert!(memory.is_warm(2));
        assert!(memory.is_dirty(2));

        // Empty input with null pointer succeeds: 30 + 2000 = 2030.
        let before = gas.consumed();
        assert_eq!(
            host.ecall(
                v1::KECCAK256,
                &[0, 0, 8192],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(gas.consumed() - before, 30 + 2_000);
        assert_eq!(
            memory.slice(8192, 32).expect("empty digest").as_slice(),
            &test_placeholder_keccak256(b"")
        );

        // Exact 16 KiB input succeeds: 30 + 2000 + 512*6 = 5102.
        let before = gas.consumed();
        assert_eq!(
            host.ecall(
                v1::KECCAK256,
                &[4096, MAX_PRECOMPILE_INPUT_BYTES_V1, 24_576],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(gas.consumed() - before, 30 + 2_000 + 512 * 6);

        // Oversized input (> 16 KiB) traps 501 with 0 gas.
        let before = gas.consumed();
        assert_eq!(
            host.ecall(
                v1::KECCAK256,
                &[4096, MAX_PRECOMPILE_INPUT_BYTES_V1 + 1, 24_576],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(gas.consumed(), before);

        // ReadOnly output traps 501 with 0 gas.
        assert_eq!(
            host.ecall(
                v1::KECCAK256,
                &[4096, 5, 0],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(gas.consumed(), before);

        // OOG leaves output and gas untouched.
        let sentinel = [0xAAu8; 32];
        memory.copy_into(8192, &sentinel).expect("sentinel");
        let mut oog_gas = GasMeter::new(2_035);
        assert_eq!(
            host.ecall(
                v1::KECCAK256,
                &[4096, 5, 8192],
                &mut memory,
                &mut oog_gas,
                schedule
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(oog_gas.consumed(), 0);
        assert_eq!(
            memory.slice(8192, 32).expect("sentinel").as_slice(),
            &sentinel
        );
    }

    #[test]
    fn deterministic_host_ecrecover_handles_valid_invalid_and_malformed_calls() {
        let mut memory = LinearMemory::new(16 * 1024);
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("ro");
        memory
            .set_region(4096, 12 * 1024, PageRegion::Heap)
            .expect("heap");

        let mut valid_input = [0u8; 128];
        valid_input[0..32].fill(0x11);
        valid_input[63] = 27;
        valid_input[64..96].fill(0x22);
        valid_input[96..128].fill(0x33);
        memory.copy_into(4096, &valid_input).expect("valid input");

        let schedule = GasSchedule::v1();
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let mut gas = GasMeter::new(100_000);

        // Valid input with v = 27 recovers deterministic 12-zero-padded address and returns 1.
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[4096, 128, 8192],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(1)
        );
        assert_eq!(gas.consumed(), 30 + 3_000 + 4 * 4);
        let out = memory.slice(8192, 32).expect("out");
        assert_eq!(&out[0..12], &[0u8; 12]);
        assert_eq!(out.as_slice(), &test_placeholder_ecrecover(&valid_input).0);

        // Invalid signature (bad v_word high byte) charges gas, writes 32 zero bytes, returns 0.
        let mut bad_v_high = valid_input;
        bad_v_high[32] = 1;
        memory.copy_into(4096, &bad_v_high).expect("bad v high");
        memory.copy_into(8192, &[0xFFu8; 32]).expect("dirty out");
        let before = gas.consumed();
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[4096, 128, 8192],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(gas.consumed() - before, 30 + 3_000 + 4 * 4);
        assert_eq!(
            memory.slice(8192, 32).expect("zero out").as_slice(),
            &[0u8; 32]
        );

        // Invalid signature (v = 26) also returns 0 and writes 32 zero bytes.
        let mut bad_v_byte = valid_input;
        bad_v_byte[63] = 26;
        memory.copy_into(4096, &bad_v_byte).expect("bad v byte");
        let before = gas.consumed();
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[4096, 128, 8192],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(gas.consumed() - before, 30 + 3_000 + 4 * 4);
        assert_eq!(
            memory.slice(8192, 32).expect("zero out").as_slice(),
            &[0u8; 32]
        );

        // Wrong input length (127 or 129) or unwritable output traps 501 with 0 gas.
        let before = gas.consumed();
        for args in [
            [4096u64, 127, 8192],
            [4096, 129, 8192],
            [4096, 128, 0], // ReadOnly output
        ] {
            assert_eq!(
                host.ecall(v1::ECRECOVER, &args, &mut memory, &mut gas, schedule),
                Err(ErrorCode::BadSyscallArgument)
            );
            assert_eq!(gas.consumed(), before);
        }
    }

    #[test]
    fn deterministic_host_muldiv256_validates_charges_and_writes_zero_output() {
        let mut memory = LinearMemory::new(16 * 1024);
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("ro");
        memory
            .set_region(4096, 12 * 1024, PageRegion::Heap)
            .expect("heap");
        memory.copy_into(4096, &[0x11u8; 96]).expect("input");
        memory.copy_into(8192, &[0xFFu8; 32]).expect("sentinel");

        let schedule = GasSchedule::v1();
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let mut gas = GasMeter::new(100_000);
        let exact_cost = 30 + 5_000 + 3 * 8; // 5054

        // round_up = 0 succeeds, charges exact cost, marks pages, writes 32 zero bytes.
        assert_eq!(
            host.ecall(
                v1::MULDIV256,
                &[4096, 96, 8192, 0],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(gas.consumed(), exact_cost);
        assert_eq!(
            memory.slice(8192, 32).expect("zero out").as_slice(),
            &[0u8; 32]
        );
        assert!(memory.is_warm(1));
        assert!(memory.is_warm(2));
        assert!(memory.is_dirty(2));

        // round_up = 1 also succeeds and writes 32 zero bytes.
        memory.copy_into(8192, &[0xEEu8; 32]).expect("sentinel");
        let before = gas.consumed();
        assert_eq!(
            host.ecall(
                v1::MULDIV256,
                &[4096, 96, 8192, 1],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(gas.consumed() - before, exact_cost);
        assert_eq!(
            memory.slice(8192, 32).expect("zero out").as_slice(),
            &[0u8; 32]
        );

        // Malformed requests trap 501 with 0 gas and leave output untouched.
        let sentinel = [0xAAu8; 32];
        memory.copy_into(8192, &sentinel).expect("sentinel");
        let before = gas.consumed();
        for args in [
            [4096u64, 95, 8192, 0],        // in_len < 96
            [4096, 97, 8192, 0],           // in_len > 96
            [4096, 96, 8192, 2],           // bad round_up
            [4096, 96, 8192, u64::MAX],    // bad round_up
            [4096, 96, 0, 0],              // ReadOnly output
            [1u64 << 32, 96, 8192, 0],     // in_ptr > u32::MAX
            [4096, 96, 1u64 << 32, 0],     // out_ptr > u32::MAX
            [16 * 1024 - 32, 96, 8192, 0], // input OOB
            [4096, 96, 16 * 1024 - 16, 0], // output OOB
        ] {
            assert_eq!(
                host.ecall(v1::MULDIV256, &args, &mut memory, &mut gas, schedule),
                Err(ErrorCode::BadSyscallArgument)
            );
            assert_eq!(gas.consumed(), before);
        }
        assert_eq!(
            host.ecall(
                v1::MULDIV256,
                &[4096, 96, 8192],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::BadSyscallArgument)
        );
        assert_eq!(gas.consumed(), before);
        assert_eq!(
            memory.slice(8192, 32).expect("untouched").as_slice(),
            &sentinel
        );

        // OOG at exact_cost - 1 traps 400 with 0 gas and leaves output untouched.
        let mut oog_gas = GasMeter::new(exact_cost - 1);
        assert_eq!(
            host.ecall(
                v1::MULDIV256,
                &[4096, 96, 8192, 0],
                &mut memory,
                &mut oog_gas,
                schedule
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(oog_gas.consumed(), 0);
        assert_eq!(
            memory.slice(8192, 32).expect("untouched").as_slice(),
            &sentinel
        );
    }

    #[test]
    fn reference_mode_rejects_precompiles_with_603_and_zero_gas() {
        let mut memory = LinearMemory::new(8192);
        memory.set_region(0, 8192, PageRegion::Heap).expect("heap");
        let schedule = GasSchedule::v1();
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::Reference);
        let mut gas = GasMeter::new(100_000);

        for (id, args) in [
            (v1::KECCAK256, [0u64, 32, 64].as_slice()),
            (v1::ECRECOVER, [0u64, 128, 256].as_slice()),
            (v1::MULDIV256, [0u64, 96, 256, 0].as_slice()),
        ] {
            assert_eq!(
                host.ecall(id, args, &mut memory, &mut gas, schedule),
                Err(ErrorCode::UnsupportedHostOperation)
            );
            assert_eq!(gas.consumed(), 0);
        }

        let mut null_host = NullSyscallHandler;
        assert_eq!(
            null_host.ecall(
                v1::MULDIV256,
                &[0, 96, 256, 0],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::UnsupportedHostOperation)
        );
        assert_eq!(gas.consumed(), 0);

        let mut reject_host = TestSyscallHandler::new_with_mode(TestSyscallMode::RejectAll);
        assert_eq!(
            reject_host.ecall(
                v1::MULDIV256,
                &[0, 96, 256, 0],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::IllegalSyscall)
        );
        assert_eq!(gas.consumed(), 0);
    }
}
