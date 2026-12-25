//! Executable opcode and syscall coverage inventory for **rattle-vm v1**.
//!
//! Instead of static regex/source scans, [`audit_vectors_v1`] executes every
//! vector in [`crate::corpus::vectors_v1`] step-by-step and decodes each
//! executed instruction at `(fn_index, pc)` via [`vm_exec_core::decode_at`].
//! That proves every opcode in [`vm_spec::opcodes::ALL_OPCODES`] (all 67) and
//! every v1 syscall ID (`1..=11`) is actually dispatched at runtime by at least
//! one validated, deterministic conformance vector.
//!
//! Additional boundary audits verify reserved/unassigned syscall IDs
//! (`0`, `5`, `12..=63`, `>= 64`), argument length caps, region/buffer
//! permissions, storage warm/cold ordering, cumulative log and storage I/O
//! budgets, and charge-before-effect gas limits.

use crate::corpus::{
    build_rvm, int_type, CodeBuilder, FnSpec, DEFAULT_GAS_LIMIT, DEFAULT_MEMORY_SIZE,
};
use crate::{ConformanceVector, ExpectedExit, SyscallStrategy, TestSyscallHost};
use vm_exec_core::op::Operand;
use vm_exec_core::ExitReason;
use vm_gas::{words32, GasMeter, GasSchedule};
use vm_interp::{Interpreter, RunError};
use vm_memory::{LinearMemory, PageRegion};
use vm_spec::limits::{
    ResourceLimits, MAX_LOG_BYTES_PER_CALL_V1, MAX_LOG_DATA_BYTES_V1, MAX_LOG_TOPICS_V1,
    MAX_LOG_TOPIC_BYTES_V1, MAX_PRECOMPILE_INPUT_BYTES_V1, MAX_READ_CONTEXT_OUT_BYTES_V1,
    MAX_STORAGE_IO_BYTES_PER_CALL_V1, MAX_STORAGE_KEY_BYTES_V1, MAX_STORAGE_READ_OUT_BYTES_V1,
    MAX_STORAGE_VALUE_BYTES_V1,
};
use vm_spec::opcodes::{Opcode, ALL_OPCODES};
use vm_spec::syscalls::v1 as syscall_v1;
use vm_spec::ErrorCode;
use vm_syscalls::{SyscallHandler, TestSyscallHandler, TestSyscallMode};
use vm_types::{Gas, SyscallId};

/// All assigned v1 syscall IDs (`1..=11`), ascending.
pub const ALL_V1_SYSCALL_IDS: [SyscallId; 11] = [
    syscall_v1::GAS_LEFT,
    syscall_v1::READ_CONTEXT,
    syscall_v1::STORAGE_READ,
    syscall_v1::STORAGE_WRITE,
    syscall_v1::STORAGE_SCAN_RANGE,
    syscall_v1::EMIT_LOG,
    syscall_v1::STORAGE_REMOVE,
    syscall_v1::KERNEL_CALL,
    syscall_v1::KECCAK256,
    syscall_v1::ECRECOVER,
    syscall_v1::MULDIV256,
];

/// Active (non-deferred) v1 syscall IDs that must have both success and trap coverage.
pub const ACTIVE_V1_SYSCALL_IDS: [SyscallId; 10] = [
    syscall_v1::GAS_LEFT,
    syscall_v1::READ_CONTEXT,
    syscall_v1::STORAGE_READ,
    syscall_v1::STORAGE_WRITE,
    syscall_v1::EMIT_LOG,
    syscall_v1::STORAGE_REMOVE,
    syscall_v1::KERNEL_CALL,
    syscall_v1::KECCAK256,
    syscall_v1::ECRECOVER,
    syscall_v1::MULDIV256,
];

/// Documented reserved and unassigned syscall IDs tested at both validator and runtime boundaries.
pub const RESERVED_AND_UNASSIGNED_SYSCALL_IDS: [SyscallId; 6] = [
    syscall_v1::RESERVED_ID_ZERO,
    syscall_v1::MAX_SYSCALL_ID_V1 + 1,
    syscall_v1::ABI_WINDOW_MAX,
    syscall_v1::RESERVED_ID_MIN,
    syscall_v1::RESERVED_ID_MIN + 1,
    u16::MAX as SyscallId,
];

/// Executed coverage record for one assigned v1 opcode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcodeCoverageRow {
    /// Assigned opcode from `vm_spec::opcodes::ALL_OPCODES`.
    pub opcode: Opcode,
    /// Names of `vectors_v1()` entries that executed this opcode at runtime.
    pub vectors: Vec<&'static str>,
}

/// Executed coverage record for one assigned v1 syscall ID (`1..=11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallCoverageRow {
    /// Assigned v1 syscall ID (`1..=11`).
    pub id: SyscallId,
    /// Canonical uppercase syscall name.
    pub name: &'static str,
    /// Vectors in which a call to this syscall completed with `Ok`.
    pub success_vectors: Vec<&'static str>,
    /// Vectors in which a call to this syscall trapped with the given `ErrorCode`.
    pub trap_vectors: Vec<(&'static str, ErrorCode)>,
}

/// Complete executable coverage inventory produced by running `vectors_v1()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageInventory {
    /// Total vectors audited.
    pub vector_count: usize,
    /// Total VM instruction steps executed across all audited vectors.
    pub total_steps_executed: u64,
    /// Per-opcode executed coverage rows, in `ALL_OPCODES` order.
    pub opcodes: Vec<OpcodeCoverageRow>,
    /// Per-syscall executed coverage rows, in `1..=11` order.
    pub syscalls: Vec<SyscallCoverageRow>,
}

impl CoverageInventory {
    /// Number of assigned opcodes executed by at least one vector.
    pub fn covered_opcode_count(&self) -> usize {
        self.opcodes
            .iter()
            .filter(|row| !row.vectors.is_empty())
            .count()
    }

    /// Assigned opcodes with zero runtime executions.
    pub fn missing_opcodes(&self) -> Vec<Opcode> {
        self.opcodes
            .iter()
            .filter(|row| row.vectors.is_empty())
            .map(|row| row.opcode)
            .collect()
    }

    /// Number of v1 syscall IDs (`1..=11`) dispatched by at least one vector.
    pub fn covered_syscall_count(&self) -> usize {
        self.syscalls
            .iter()
            .filter(|row| !row.success_vectors.is_empty() || !row.trap_vectors.is_empty())
            .count()
    }

    /// Assigned v1 syscall IDs (`1..=11`) never dispatched by any vector.
    pub fn missing_syscalls(&self) -> Vec<SyscallId> {
        self.syscalls
            .iter()
            .filter(|row| row.success_vectors.is_empty() && row.trap_vectors.is_empty())
            .map(|row| row.id)
            .collect()
    }

    /// Active v1 syscall IDs (`1, 2, 3, 4, 6, 7, 8, 9, 10, 11`) missing a successful execution vector.
    pub fn missing_active_syscall_successes(&self) -> Vec<SyscallId> {
        ACTIVE_V1_SYSCALL_IDS
            .iter()
            .copied()
            .filter(|&id| {
                self.syscalls
                    .iter()
                    .find(|row| row.id == id)
                    .is_none_or(|row| row.success_vectors.is_empty())
            })
            .collect()
    }

    /// Assigned v1 syscall IDs (`1..=11`) missing a trapping execution vector.
    pub fn missing_syscall_traps(&self) -> Vec<SyscallId> {
        self.syscalls
            .iter()
            .filter(|row| row.trap_vectors.is_empty())
            .map(|row| row.id)
            .collect()
    }
}

fn push_unique<T: PartialEq>(list: &mut Vec<T>, value: T) {
    if !list.contains(&value) {
        list.push(value);
    }
}

fn trace_vector(
    vector: &ConformanceVector,
    opcodes: &mut [OpcodeCoverageRow],
    syscalls: &mut [SyscallCoverageRow],
) -> Result<u64, String> {
    vm_interp::validate_bytecode(&vector.bytecode)
        .map_err(|err| format!("vector {} failed validation: {err:?}", vector.name))?;

    let mut interp = match &vector.raw_input {
        Some(input) => Interpreter::new_with_entry(
            &vector.bytecode,
            vector.initial_memory_size,
            vector.gas_limit,
            vector.entry_fn,
            input,
        ),
        None => {
            if vector.entry_fn != 0 {
                return Err(format!(
                    "vector {}: non-zero entry_fn requires raw_input",
                    vector.name
                ));
            }
            Interpreter::new(
                &vector.bytecode,
                vector.initial_memory_size,
                vector.gas_limit,
            )
        }
    }
    .map_err(|err| format!("vector {}: interpreter init failed: {err:?}", vector.name))?;

    let mut host = TestSyscallHost::new(vector.syscall_strategy);
    let mut steps: u64 = 0;
    let outcome: Result<ExitReason, RunError> = loop {
        if let Some(reason) = interp.state.halted {
            break Ok(reason);
        }
        if steps >= vector.max_steps {
            break Err(RunError::StepLimit);
        }

        let func = interp
            .state
            .program
            .function(interp.state.fn_index)
            .ok_or_else(|| format!("vector {}: invalid fn_index", vector.name))?;
        let start = func.code_offset as usize;
        let end = start + func.code_len as usize;
        let slice = interp
            .state
            .program
            .code
            .get(start..end)
            .ok_or_else(|| format!("vector {}: invalid function code slice", vector.name))?;
        let decoded = vm_exec_core::decode_at(slice, interp.state.pc).map_err(|err| {
            format!(
                "vector {}: decode failed at pc {}: {err:?}",
                vector.name, interp.state.pc
            )
        })?;

        let op_idx = ALL_OPCODES
            .iter()
            .position(|&op| op == decoded.opcode)
            .ok_or_else(|| {
                format!(
                    "vector {}: decoded opcode {:?} absent from ALL_OPCODES",
                    vector.name, decoded.opcode
                )
            })?;
        push_unique(&mut opcodes[op_idx].vectors, vector.name);

        steps += 1;
        let step_result = interp.step(&mut host);

        if let (Opcode::Syscall, Operand::Syscall(raw_id)) = (decoded.opcode, &decoded.operand) {
            let id = u32::from(*raw_id);
            if let Some(row) = syscalls.iter_mut().find(|row| row.id == id) {
                match &step_result {
                    Ok(()) => push_unique(&mut row.success_vectors, vector.name),
                    Err(err) => push_unique(&mut row.trap_vectors, (vector.name, err.code())),
                }
            }
        }

        if let Err(err) = step_result {
            break Err(RunError::Trap(err));
        }
    };

    let (exit, returned) = match outcome {
        Ok(reason) => (ExpectedExit::Ok, Some(reason.value())),
        Err(RunError::StepLimit) => (ExpectedExit::StepLimit, None),
        Err(RunError::Trap(err)) => (ExpectedExit::Trap(err.code()), None),
    };

    if exit != vector.expected_exit {
        return Err(format!(
            "vector {}: exit {:?}, expected {:?}",
            vector.name, exit, vector.expected_exit
        ));
    }
    if let Some(expected_gas) = vector.expected_gas_remaining {
        let actual_gas = interp.gas_remaining();
        if actual_gas != expected_gas {
            let load = crate::corpus::load_cost_for(&vector.bytecode, vector.entry_fn);
            let exec_cost = vector
                .gas_limit
                .saturating_sub(actual_gas)
                .saturating_sub(load);
            return Err(format!(
                "vector {}: gas remaining {actual_gas}, expected {expected_gas} (load={load}, exec_cost={exec_cost})",
                vector.name,
            ));
        }
    }
    if let Some(expected_ret) = vector.expected_return {
        if returned != Some(expected_ret) {
            return Err(format!(
                "vector {}: returned {:?}, expected Some({expected_ret})",
                vector.name, returned
            ));
        }
    }
    if !vector.expected_host_events.is_empty() && host.calls() != vector.expected_host_events {
        return Err(format!(
            "vector {}: syscall trace {:?}, expected {:?}",
            vector.name,
            host.calls(),
            vector.expected_host_events
        ));
    }
    if !vector.expected_logs.is_empty() && host.logs() != vector.expected_logs {
        return Err(format!(
            "vector {}: logs {:?}, expected {:?}",
            vector.name,
            host.logs(),
            vector.expected_logs
        ));
    }

    Ok(steps)
}

/// Execute every vector in [`crate::corpus::vectors_v1`] and return the
/// runtime-verified opcode and syscall coverage inventory.
pub fn audit_vectors_v1() -> Result<CoverageInventory, String> {
    let vectors = crate::corpus::vectors_v1();
    let mut opcodes: Vec<OpcodeCoverageRow> = ALL_OPCODES
        .iter()
        .map(|&opcode| OpcodeCoverageRow {
            opcode,
            vectors: Vec::new(),
        })
        .collect();
    let mut syscalls: Vec<SyscallCoverageRow> = ALL_V1_SYSCALL_IDS
        .iter()
        .map(|&id| SyscallCoverageRow {
            id,
            name: syscall_v1::name(id).expect("v1 syscall id has canonical name"),
            success_vectors: Vec::new(),
            trap_vectors: Vec::new(),
        })
        .collect();

    let mut total_steps_executed: u64 = 0;
    let mut errors: Vec<String> = Vec::new();
    for vector in &vectors {
        match trace_vector(vector, &mut opcodes, &mut syscalls) {
            Ok(steps) => total_steps_executed += steps,
            Err(err) => errors.push(err),
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }

    Ok(CoverageInventory {
        vector_count: vectors.len(),
        total_steps_executed,
        opcodes,
        syscalls,
    })
}

/// Summary of the reserved/unassigned syscall boundary audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservedSyscallAuditReport {
    /// Count of reserved/unassigned IDs verified (`0, 12, 63, 64, 65, 65535`).
    pub reserved_ids_checked: usize,
    /// Count of deferred ID 5 (`STORAGE_SCAN_RANGE`) boundary checks verified.
    pub scan_range_checks: usize,
}

fn single_syscall_container(id: u16, push_count: usize) -> Vec<u8> {
    let mut cb = CodeBuilder::new();
    for _ in 0..push_count {
        cb.push_const(0);
    }
    cb.syscall(id);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, push_count.max(1) as u32, 0, 0, &[]);
    build_rvm(&[int_type(8, false)], &[(0, 0)], &[spec], code)
}

/// Verify reserved (`0`, `>= 64`), unassigned (`12..=63`), and deferred (`5`)
/// syscall IDs across `vm-spec`, `vm-validate`, `vm-interp`, and `vm-syscalls`.
pub fn audit_reserved_and_unassigned_syscalls() -> Result<ReservedSyscallAuditReport, String> {
    let schedule = GasSchedule::v1();
    let mut memory = LinearMemory::new(8192);
    memory
        .set_region(0, 4096, PageRegion::Null)
        .map_err(|e| format!("set null region: {e:?}"))?;
    memory
        .set_region(4096, 4096, PageRegion::Heap)
        .map_err(|e| format!("set heap region: {e:?}"))?;

    for &id in &RESERVED_AND_UNASSIGNED_SYSCALL_IDS {
        if syscall_v1::is_valid_id(id) || !syscall_v1::is_unassigned_id(id) {
            return Err(format!("id {id} must be rejected as unassigned/reserved"));
        }
        if vm_syscalls::arity(id).is_some() || vm_syscalls::gas_cost_name_v1(id).is_some() {
            return Err(format!("id {id} must have no arity or gas schedule entry"));
        }

        // Layer 1: validator rejects the container with BadOpcode.
        let container = single_syscall_container(id as u16, 0);
        match vm_interp::validate_bytecode(&container) {
            Err(ErrorCode::BadOpcode) => {}
            other => {
                return Err(format!(
                    "reserved/unassigned syscall {id}: expected validator Err(BadOpcode), got {other:?}"
                ));
            }
        }

        // Layer 2: runtime defense-in-depth rejects with IllegalSyscall (500) and 0 handler gas.
        let load = crate::corpus::load_cost(&container);
        let mut interp = Interpreter::new(&container, DEFAULT_MEMORY_SIZE, DEFAULT_GAS_LIMIT)
            .map_err(|e| format!("runtime load for id {id}: {e:?}"))?;
        let mut host = TestSyscallHost::new(SyscallStrategy::DeterministicTestHost);
        match interp.run(&mut host, 16) {
            Err(RunError::Trap(err)) if err.code() == ErrorCode::IllegalSyscall => {}
            other => {
                return Err(format!(
                    "reserved/unassigned syscall {id}: expected runtime IllegalSyscall, got {other:?}"
                ));
            }
        }
        // Only SYSCALL opcode base (1) + predecode (4 bytes) = 5 cycles charged.
        let expected_rem = DEFAULT_GAS_LIMIT - load - 5;
        if interp.gas_remaining() != expected_rem {
            return Err(format!(
                "reserved/unassigned syscall {id}: gas remaining {}, expected {expected_rem}",
                interp.gas_remaining()
            ));
        }

        // Layer 3: direct SyscallHandler::ecall rejects with IllegalSyscall (500) and 0 gas.
        for mode in [
            TestSyscallMode::DeterministicTestHost,
            TestSyscallMode::Reference,
            TestSyscallMode::RejectAll,
        ] {
            let mut handler = TestSyscallHandler::new_with_mode(mode);
            let mut gas = GasMeter::new(10_000);
            let err = handler
                .ecall(id, &[], &mut memory, &mut gas, schedule)
                .err()
                .ok_or_else(|| format!("id {id} in mode {mode:?} unexpectedly succeeded"))?;
            if err != ErrorCode::IllegalSyscall {
                return Err(format!(
                    "id {id} in mode {mode:?}: expected IllegalSyscall, got {err:?}"
                ));
            }
            if gas.consumed() != 0 {
                return Err(format!(
                    "id {id} in mode {mode:?}: consumed {} gas on IllegalSyscall",
                    gas.consumed()
                ));
            }
        }
    }

    // ID 5 (STORAGE_SCAN_RANGE): assigned in ABI, valid container, no gas entry, always 603.
    let mut scan_checks = 0usize;
    if !syscall_v1::is_valid_id(syscall_v1::STORAGE_SCAN_RANGE) {
        return Err("STORAGE_SCAN_RANGE (5) must remain assigned in v1 ABI".into());
    }
    if vm_syscalls::gas_cost_name_v1(syscall_v1::STORAGE_SCAN_RANGE).is_some()
        || schedule.syscall(syscall_v1::STORAGE_SCAN_RANGE).is_some()
    {
        return Err("STORAGE_SCAN_RANGE (5) must have no gas-v1 schedule entry".into());
    }
    scan_checks += 1;

    let scan_container = single_syscall_container(syscall_v1::STORAGE_SCAN_RANGE as u16, 4);
    vm_interp::validate_bytecode(&scan_container)
        .map_err(|e| format!("STORAGE_SCAN_RANGE container must validate: {e:?}"))?;
    let load = crate::corpus::load_cost(&scan_container);
    let mut interp = Interpreter::new(&scan_container, DEFAULT_MEMORY_SIZE, DEFAULT_GAS_LIMIT)
        .map_err(|e| format!("STORAGE_SCAN_RANGE load: {e:?}"))?;
    let mut host = TestSyscallHost::new(SyscallStrategy::DeterministicTestHost);
    match interp.run(&mut host, 16) {
        Err(RunError::Trap(err)) if err.code() == ErrorCode::UnsupportedHostOperation => {}
        other => {
            return Err(format!(
                "STORAGE_SCAN_RANGE: expected UnsupportedHostOperation (603), got {other:?}"
            ));
        }
    }
    if interp.gas_remaining() != DEFAULT_GAS_LIMIT - load - 33 {
        return Err("STORAGE_SCAN_RANGE must charge 0 handler gas".into());
    }
    scan_checks += 1;

    // Reference mode checks static validation before 603 on ID 5.
    let mut ref_handler = TestSyscallHandler::new_with_mode(TestSyscallMode::Reference);
    let mut gas = GasMeter::new(100_000);
    if ref_handler.ecall(
        syscall_v1::STORAGE_SCAN_RANGE,
        &[4096, MAX_STORAGE_KEY_BYTES_V1 + 1, 4096, 0],
        &mut memory,
        &mut gas,
        schedule,
    ) != Err(ErrorCode::BadSyscallArgument)
        || gas.consumed() != 0
    {
        return Err("STORAGE_SCAN_RANGE oversized prefix must return 501 with 0 gas".into());
    }
    if ref_handler.ecall(
        syscall_v1::STORAGE_SCAN_RANGE,
        &[4096, 1, 4096, 16],
        &mut memory,
        &mut gas,
        schedule,
    ) != Err(ErrorCode::UnsupportedHostOperation)
        || gas.consumed() != 0
    {
        return Err("STORAGE_SCAN_RANGE valid args must return 603 with 0 gas".into());
    }
    scan_checks += 1;

    Ok(ReservedSyscallAuditReport {
        reserved_ids_checked: RESERVED_AND_UNASSIGNED_SYSCALL_IDS.len(),
        scan_range_checks: scan_checks,
    })
}

/// Summary of the syscall boundary checks (lengths, buffers, storage order, logs, gas).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallBoundaryAuditReport {
    /// Number of argument-length / arity boundary assertions passed.
    pub length_and_arity_checks: usize,
    /// Number of region / buffer permission assertions passed.
    pub buffer_region_checks: usize,
    /// Number of storage ordering & warm/cold lifecycle assertions passed.
    pub storage_order_checks: usize,
    /// Number of log format & cumulative budget assertions passed.
    pub log_limit_checks: usize,
    /// Number of gas charge-before-effect / OOG-no-effect assertions passed.
    pub gas_limit_checks: usize,
}

fn syscall_cost_total(
    schedule: &GasSchedule,
    entry: &vm_gas::SyscallCost,
    input_bytes: u64,
    output_bytes: u64,
) -> Gas {
    schedule.syscall_dispatch_base()
        + entry.base
        + words32(input_bytes) * entry.per_32b_input
        + words32(output_bytes) * entry.per_32b_output
}

fn build_topics_blob(topics: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(topics.len() as u32).to_le_bytes());
    for topic in topics {
        out.extend_from_slice(&(topic.len() as u32).to_le_bytes());
        out.extend_from_slice(topic);
    }
    out
}

/// Audit all v1 syscall boundaries directly against `TestSyscallHandler`:
/// argument lengths, arity, buffer region permissions, storage insertion/overwrite/
/// removal/warmth order, cumulative log & storage I/O caps, and gas OOG atomicity.
pub fn audit_syscall_boundaries() -> Result<SyscallBoundaryAuditReport, String> {
    let schedule = GasSchedule::v1();
    let limits = ResourceLimits::default_limits();

    // Layout:
    //   [0, 4096)             Null
    //   [4096, 8192)          ReadOnly (contains static bytes)
    //   [8192, 8192 + 131072) Heap (128 KiB: holds 64 KiB values + buffers)
    //   [139264, 147456)      StorageStack (8 KiB)
    //   [147456, 151552)      Stack (4 KiB; forbidden to syscalls)
    const RO: u32 = 4096;
    const HEAP: u32 = 8192;
    const HEAP_OUT: u32 = HEAP + 65_536;
    const STORAGE: u32 = 139_264;
    const STACK: u32 = 147_456;
    const TOTAL: u32 = 151_552;

    let mut memory = LinearMemory::new(TOTAL);
    memory
        .copy_into(RO, b"ro_key_val_data")
        .map_err(|e| format!("init ro: {e:?}"))?;
    memory
        .set_region(0, 4096, PageRegion::Null)
        .map_err(|e| format!("null: {e:?}"))?;
    memory
        .set_region(RO, 4096, PageRegion::ReadOnly)
        .map_err(|e| format!("ro: {e:?}"))?;
    memory
        .set_region(HEAP, 131_072, PageRegion::Heap)
        .map_err(|e| format!("heap: {e:?}"))?;
    memory
        .set_region(STORAGE, 8192, PageRegion::StorageStack)
        .map_err(|e| format!("storage: {e:?}"))?;
    memory
        .set_region(STACK, 4096, PageRegion::Stack)
        .map_err(|e| format!("stack: {e:?}"))?;

    memory
        .copy_into(HEAP, b"alpha")
        .map_err(|e| format!("write key1: {e:?}"))?;
    memory
        .copy_into(HEAP + 64, b"beta")
        .map_err(|e| format!("write key2: {e:?}"))?;
    memory
        .copy_into(HEAP + 128, b"payload_one")
        .map_err(|e| format!("write val1: {e:?}"))?;
    memory
        .copy_into(HEAP + 256, b"payload_two_longer")
        .map_err(|e| format!("write val2: {e:?}"))?;
    memory
        .copy_into(HEAP + 512, &[0u8; 44])
        .map_err(|e| format!("write kernel request: {e:?}"))?;

    let mut length_and_arity_checks = 0usize;
    let mut buffer_region_checks = 0usize;
    let mut storage_order_checks = 0usize;
    let mut log_limit_checks = 0usize;
    let mut gas_limit_checks = 0usize;

    let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);

    // 1. Arity mismatch rejected with 501 and 0 gas.
    for &id in &ACTIVE_V1_SYSCALL_IDS {
        let arity = vm_syscalls::arity(id).ok_or_else(|| format!("missing arity for {id}"))?;
        let wrong_args = vec![0u64; usize::from(arity) + 1];
        let mut gas = GasMeter::new(1_000_000);
        if host.ecall(id, &wrong_args, &mut memory, &mut gas, schedule)
            != Err(ErrorCode::BadSyscallArgument)
            || gas.consumed() != 0
        {
            return Err(format!("syscall {id}: wrong arity must return 501/0 gas"));
        }
        length_and_arity_checks += 1;
    }

    // 2. Argument length caps: exact cap passes (or validates), cap + 1 rejects 501 with 0 gas.
    {
        let mut h = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let mut gas = GasMeter::new(10_000_000);
        // Empty storage key rejected for read/write/remove.
        for (id, args) in [
            (
                syscall_v1::STORAGE_READ,
                vec![u64::from(HEAP), 0, u64::from(HEAP_OUT), 8],
            ),
            (
                syscall_v1::STORAGE_WRITE,
                vec![u64::from(HEAP), 0, u64::from(HEAP), 1],
            ),
            (syscall_v1::STORAGE_REMOVE, vec![u64::from(HEAP), 0]),
        ] {
            let before = gas.consumed();
            if h.ecall(id, &args, &mut memory, &mut gas, schedule)
                != Err(ErrorCode::BadSyscallArgument)
                || gas.consumed() != before
            {
                return Err(format!("syscall {id}: empty key must trap 501 with 0 gas"));
            }
            length_and_arity_checks += 1;
        }

        // Exact max key (1024B) succeeds; 1025B rejects 501/0 gas.
        if h.ecall(
            syscall_v1::STORAGE_WRITE,
            &[
                u64::from(HEAP),
                MAX_STORAGE_KEY_BYTES_V1,
                u64::from(HEAP),
                MAX_STORAGE_VALUE_BYTES_V1,
            ],
            &mut memory,
            &mut gas,
            schedule,
        ) != Ok(0)
        {
            return Err("STORAGE_WRITE at exact 1024B key + 64 KiB value must succeed".into());
        }
        length_and_arity_checks += 1;

        for (label, id, args) in [
            (
                "write key > 1024",
                syscall_v1::STORAGE_WRITE,
                vec![
                    u64::from(HEAP),
                    MAX_STORAGE_KEY_BYTES_V1 + 1,
                    u64::from(HEAP),
                    1,
                ],
            ),
            (
                "write val > 64KiB",
                syscall_v1::STORAGE_WRITE,
                vec![
                    u64::from(HEAP),
                    1,
                    u64::from(HEAP),
                    MAX_STORAGE_VALUE_BYTES_V1 + 1,
                ],
            ),
            (
                "read key > 1024",
                syscall_v1::STORAGE_READ,
                vec![
                    u64::from(HEAP),
                    MAX_STORAGE_KEY_BYTES_V1 + 1,
                    u64::from(HEAP_OUT),
                    1,
                ],
            ),
            (
                "read out > 64KiB",
                syscall_v1::STORAGE_READ,
                vec![
                    u64::from(HEAP),
                    1,
                    u64::from(HEAP_OUT),
                    MAX_STORAGE_READ_OUT_BYTES_V1 + 1,
                ],
            ),
            (
                "remove key > 1024",
                syscall_v1::STORAGE_REMOVE,
                vec![u64::from(HEAP), MAX_STORAGE_KEY_BYTES_V1 + 1],
            ),
            (
                "read_context out > 1024",
                syscall_v1::READ_CONTEXT,
                vec![
                    vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT,
                    u64::from(HEAP_OUT),
                    MAX_READ_CONTEXT_OUT_BYTES_V1 + 1,
                ],
            ),
        ] {
            let before = gas.consumed();
            if h.ecall(id, &args, &mut memory, &mut gas, schedule)
                != Err(ErrorCode::BadSyscallArgument)
                || gas.consumed() != before
            {
                return Err(format!("{label} must trap 501 with 0 gas"));
            }
            length_and_arity_checks += 1;
        }

        // READ_CONTEXT at exact max 1024B succeeds.
        let rc = h.ecall(
            syscall_v1::READ_CONTEXT,
            &[
                vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT,
                u64::from(HEAP_OUT),
                MAX_READ_CONTEXT_OUT_BYTES_V1,
            ],
            &mut memory,
            &mut gas,
            schedule,
        );
        if rc != Ok(13) {
            return Err(format!("READ_CONTEXT at 1024B cap failed: {rc:?}"));
        }
        length_and_arity_checks += 1;

        // KECCAK256 exact 16 KiB input succeeds; 16 KiB + 1 traps 501/0 gas.
        if h.ecall(
            syscall_v1::KECCAK256,
            &[
                u64::from(HEAP),
                MAX_PRECOMPILE_INPUT_BYTES_V1,
                u64::from(HEAP_OUT),
            ],
            &mut memory,
            &mut gas,
            schedule,
        ) != Ok(0)
        {
            return Err("KECCAK256 at exact 16 KiB cap must succeed".into());
        }
        length_and_arity_checks += 1;

        let before = gas.consumed();
        if h.ecall(
            syscall_v1::KECCAK256,
            &[
                u64::from(HEAP),
                MAX_PRECOMPILE_INPUT_BYTES_V1 + 1,
                u64::from(HEAP_OUT),
            ],
            &mut memory,
            &mut gas,
            schedule,
        ) != Err(ErrorCode::BadSyscallArgument)
            || gas.consumed() != before
        {
            return Err("KECCAK256 input > 16 KiB must trap 501 with 0 gas".into());
        }
        length_and_arity_checks += 1;

        // ECRECOVER requires exact 128-byte input; 127 and 129 trap 501/0 gas.
        for bad_len in [127u64, 129u64] {
            let before = gas.consumed();
            if h.ecall(
                syscall_v1::ECRECOVER,
                &[u64::from(HEAP), bad_len, u64::from(HEAP_OUT)],
                &mut memory,
                &mut gas,
                schedule,
            ) != Err(ErrorCode::BadSyscallArgument)
                || gas.consumed() != before
            {
                return Err(format!(
                    "ECRECOVER input len {bad_len} must trap 501 with 0 gas"
                ));
            }
            length_and_arity_checks += 1;
        }

        // MULDIV256 requires exact 96-byte input and round_up in {0, 1}.
        for (label, args) in [
            ("len 95", [u64::from(HEAP), 95u64, u64::from(HEAP_OUT), 0]),
            ("len 97", [u64::from(HEAP), 97u64, u64::from(HEAP_OUT), 0]),
            (
                "round_up 2",
                [u64::from(HEAP), 96u64, u64::from(HEAP_OUT), 2],
            ),
        ] {
            let before = gas.consumed();
            if h.ecall(
                syscall_v1::MULDIV256,
                &args,
                &mut memory,
                &mut gas,
                schedule,
            ) != Err(ErrorCode::BadSyscallArgument)
                || gas.consumed() != before
            {
                return Err(format!("MULDIV256 {label} must trap 501 with 0 gas"));
            }
            length_and_arity_checks += 1;
        }
    }

    // 3. Buffer & region permissions: ReadOnly/Heap/StorageStack inputs OK;
    //    Heap/StorageStack outputs OK; ReadOnly/Null/Stack outputs rejected;
    //    Stack/Null/high-bit pointers rejected; zero-len pointer rule enforced.
    {
        let mut h = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let mut gas = GasMeter::new(10_000_000);

        // ReadOnly key input + StorageStack output allowed for STORAGE_READ.
        if h.ecall(
            syscall_v1::STORAGE_READ,
            &[u64::from(RO), 4, u64::from(STORAGE), 16],
            &mut memory,
            &mut gas,
            schedule,
        ) != Ok(0)
        {
            return Err("ReadOnly input + StorageStack output must succeed".into());
        }
        buffer_region_checks += 1;

        // Forbidden buffers: all must return 501 with 0 gas consumed.
        let bad_buffers: &[(&str, SyscallId, [u64; 4], usize)] = &[
            (
                "Null input",
                syscall_v1::STORAGE_WRITE,
                [0, 1, u64::from(HEAP), 1],
                4,
            ),
            (
                "Stack input",
                syscall_v1::STORAGE_WRITE,
                [u64::from(STACK), 1, u64::from(HEAP), 1],
                4,
            ),
            (
                "ReadOnly output (STORAGE_READ)",
                syscall_v1::STORAGE_READ,
                [u64::from(RO), 2, u64::from(RO), 8],
                4,
            ),
            (
                "Stack output (STORAGE_READ)",
                syscall_v1::STORAGE_READ,
                [u64::from(RO), 2, u64::from(STACK), 8],
                4,
            ),
            (
                "Null output (READ_CONTEXT)",
                syscall_v1::READ_CONTEXT,
                [vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT, 0, 16, 0],
                3,
            ),
            (
                "ReadOnly output (READ_CONTEXT)",
                syscall_v1::READ_CONTEXT,
                [
                    vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT,
                    u64::from(RO),
                    16,
                    0,
                ],
                3,
            ),
            (
                "Stack output (READ_CONTEXT)",
                syscall_v1::READ_CONTEXT,
                [
                    vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT,
                    u64::from(STACK),
                    16,
                    0,
                ],
                3,
            ),
            (
                "ptr > u32::MAX",
                syscall_v1::STORAGE_REMOVE,
                [u64::from(u32::MAX) + 1, 1, 0, 0],
                2,
            ),
            (
                "len > u32::MAX",
                syscall_v1::STORAGE_REMOVE,
                [u64::from(HEAP), u64::from(u32::MAX) + 1, 0, 0],
                2,
            ),
            (
                "zero-len in Null (nonzero ptr)",
                syscall_v1::EMIT_LOG,
                [0, 0, 16, 0],
                4,
            ),
            (
                "zero-len output in ReadOnly",
                syscall_v1::STORAGE_READ,
                [u64::from(RO), 2, u64::from(RO), 0],
                4,
            ),
            (
                "zero-len output in Stack",
                syscall_v1::STORAGE_READ,
                [u64::from(RO), 2, u64::from(STACK), 0],
                4,
            ),
            (
                "ReadOnly output (KECCAK256)",
                syscall_v1::KECCAK256,
                [u64::from(RO), 4, u64::from(RO), 0],
                3,
            ),
            (
                "Stack output (ECRECOVER)",
                syscall_v1::ECRECOVER,
                [u64::from(HEAP), 128, u64::from(STACK), 0],
                3,
            ),
            (
                "ReadOnly output (MULDIV256)",
                syscall_v1::MULDIV256,
                [u64::from(HEAP), 96, u64::from(RO), 0],
                4,
            ),
            (
                "Stack output (MULDIV256)",
                syscall_v1::MULDIV256,
                [u64::from(HEAP), 96, u64::from(STACK), 1],
                4,
            ),
        ];
        for &(label, id, args, arity) in bad_buffers {
            let before = gas.consumed();
            if h.ecall(id, &args[..arity], &mut memory, &mut gas, schedule)
                != Err(ErrorCode::BadSyscallArgument)
                || gas.consumed() != before
            {
                return Err(format!("buffer check '{label}' must trap 501 with 0 gas"));
            }
            buffer_region_checks += 1;
        }
    }

    // 4. Storage order & warm/cold lifecycle.
    {
        let mut h = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let mut gas = GasMeter::new(10_000_000);
        let read_out = vm_syscalls::storage_read_charge_bytes(32, &limits)
            .map_err(|e| format!("read_out: {e:?}"))?;
        let cold_k1 = syscall_cost_total(schedule, schedule.storage_read(false), 5, read_out);
        let warm_k1 = syscall_cost_total(schedule, schedule.storage_read(true), 5, read_out);

        // Absent read of "alpha" is cold and does not warm it.
        let before = gas.consumed();
        if h.ecall(
            syscall_v1::STORAGE_READ,
            &[u64::from(HEAP), 5, u64::from(HEAP_OUT), 32],
            &mut memory,
            &mut gas,
            schedule,
        ) != Ok(0)
            || gas.consumed() - before != cold_k1
        {
            return Err("first absent read must be cold".into());
        }
        storage_order_checks += 1;

        // Second absent read of "alpha" stays cold.
        let before = gas.consumed();
        if h.ecall(
            syscall_v1::STORAGE_READ,
            &[u64::from(HEAP), 5, u64::from(HEAP_OUT), 32],
            &mut memory,
            &mut gas,
            schedule,
        ) != Ok(0)
            || gas.consumed() - before != cold_k1
        {
            return Err("second absent read must remain cold".into());
        }
        storage_order_checks += 1;

        // Write "alpha" -> "payload_one", then "beta" -> "payload_two_longer".
        h.ecall(
            syscall_v1::STORAGE_WRITE,
            &[u64::from(HEAP), 5, u64::from(HEAP + 128), 11],
            &mut memory,
            &mut gas,
            schedule,
        )
        .map_err(|e| format!("write alpha: {e:?}"))?;
        h.ecall(
            syscall_v1::STORAGE_WRITE,
            &[u64::from(HEAP + 64), 4, u64::from(HEAP + 256), 18],
            &mut memory,
            &mut gas,
            schedule,
        )
        .map_err(|e| format!("write beta: {e:?}"))?;

        // Overwrite "alpha" -> "beta" preserves insertion order [alpha, beta].
        h.ecall(
            syscall_v1::STORAGE_WRITE,
            &[u64::from(HEAP), 5, u64::from(HEAP + 64), 4],
            &mut memory,
            &mut gas,
            schedule,
        )
        .map_err(|e| format!("overwrite alpha: {e:?}"))?;
        if h.storage()
            != [
                (b"alpha".to_vec(), b"beta".to_vec()),
                (b"beta".to_vec(), b"payload_two_longer".to_vec()),
            ]
        {
            return Err(format!("unexpected storage order: {:?}", h.storage()));
        }
        storage_order_checks += 1;

        // Reading "alpha" now is warm and returns descriptor (true, 4).
        let before = gas.consumed();
        if h.ecall(
            syscall_v1::STORAGE_READ,
            &[u64::from(HEAP), 5, u64::from(HEAP_OUT), 32],
            &mut memory,
            &mut gas,
            schedule,
        ) != Ok(vm_syscalls::storage_read_result(true, 4))
            || gas.consumed() - before != warm_k1
        {
            return Err("read after write must be warm with updated value".into());
        }
        let read_back = memory
            .slice(HEAP_OUT, 4)
            .map_err(|e| format!("slice read_back: {e:?}"))?;
        if read_back.as_slice() != b"beta" {
            return Err(format!("read_back mismatch: {read_back:?}"));
        }
        storage_order_checks += 1;

        // Remove "alpha": storage keeps ["beta"], next read of "alpha" is absent + cold.
        h.ecall(
            syscall_v1::STORAGE_REMOVE,
            &[u64::from(HEAP), 5],
            &mut memory,
            &mut gas,
            schedule,
        )
        .map_err(|e| format!("remove alpha: {e:?}"))?;
        if h.storage() != [(b"beta".to_vec(), b"payload_two_longer".to_vec())] {
            return Err(format!("storage after remove mismatch: {:?}", h.storage()));
        }
        let before = gas.consumed();
        if h.ecall(
            syscall_v1::STORAGE_READ,
            &[u64::from(HEAP), 5, u64::from(HEAP_OUT), 32],
            &mut memory,
            &mut gas,
            schedule,
        ) != Ok(0)
            || gas.consumed() - before != cold_k1
        {
            return Err("read after remove must be absent and cold".into());
        }
        storage_order_checks += 1;
    }

    // 5. Log format, topic caps, and cumulative log + storage I/O budgets.
    {
        let mut h = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let mut gas = GasMeter::new(10_000_000);

        // Max valid topics: 4 topics of 32 bytes each (148 bytes total).
        let t32 = [0xABu8; MAX_LOG_TOPIC_BYTES_V1 as usize];
        let valid_blob = build_topics_blob(&[&t32, &t32, &t32, &t32]);
        memory
            .copy_into(HEAP + 1024, &valid_blob)
            .map_err(|e| format!("copy valid topics: {e:?}"))?;
        let emit_entry = schedule
            .syscall(syscall_v1::EMIT_LOG)
            .ok_or("missing emit_log schedule")?;
        let expected_cost = syscall_cost_total(schedule, emit_entry, 4 * 32, 4);
        let before = gas.consumed();
        if h.ecall(
            syscall_v1::EMIT_LOG,
            &[
                u64::from(HEAP + 1024),
                valid_blob.len() as u64,
                u64::from(HEAP + 64),
                4,
            ],
            &mut memory,
            &mut gas,
            schedule,
        ) != Ok(0)
            || gas.consumed() - before != expected_cost
        {
            return Err("max valid 4x32B topics blob must succeed at exact topic cost".into());
        }
        log_limit_checks += 1;

        // Invalid topic blobs: 5 topics, 33B topic, truncated blob, trailing byte.
        let too_many = build_topics_blob(&[b"a", b"b", b"c", b"d", b"e"]);
        let t33 = [0xCDu8; (MAX_LOG_TOPIC_BYTES_V1 as usize) + 1];
        let too_long_topic = build_topics_blob(&[&t33]);
        let mut trailing = build_topics_blob(&[b"x"]);
        trailing.push(0);
        let truncated = &valid_blob[..valid_blob.len() - 1];
        for (label, blob) in [
            ("5 topics > MAX_LOG_TOPICS_V1", too_many.as_slice()),
            (
                "33B topic > MAX_LOG_TOPIC_BYTES_V1",
                too_long_topic.as_slice(),
            ),
            ("trailing byte in topics blob", trailing.as_slice()),
            ("truncated topics blob", truncated),
        ] {
            memory
                .copy_into(HEAP + 2048, blob)
                .map_err(|e| format!("copy bad blob: {e:?}"))?;
            let before = gas.consumed();
            if h.ecall(
                syscall_v1::EMIT_LOG,
                &[u64::from(HEAP + 2048), blob.len() as u64, 0, 0],
                &mut memory,
                &mut gas,
                schedule,
            ) != Err(ErrorCode::BadSyscallArgument)
                || gas.consumed() != before
            {
                return Err(format!("bad topics '{label}' must trap 501 with 0 gas"));
            }
            log_limit_checks += 1;
        }

        // Single event data_len > MAX_LOG_DATA_BYTES_V1 rejected 501/0 gas.
        let before = gas.consumed();
        if h.ecall(
            syscall_v1::EMIT_LOG,
            &[0, 0, u64::from(HEAP), MAX_LOG_DATA_BYTES_V1 + 1],
            &mut memory,
            &mut gas,
            schedule,
        ) != Err(ErrorCode::BadSyscallArgument)
            || gas.consumed() != before
        {
            return Err("oversized log data must trap 501 with 0 gas".into());
        }
        log_limit_checks += 1;

        // Cumulative log budget: exact MAX_LOG_BYTES_PER_CALL_V1 succeeds, +1B traps 501.
        let mut h_cum = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let mut g_cum = GasMeter::new(10_000_000);
        h_cum
            .ecall(
                syscall_v1::EMIT_LOG,
                &[0, 0, u64::from(HEAP), MAX_LOG_BYTES_PER_CALL_V1],
                &mut memory,
                &mut g_cum,
                schedule,
            )
            .map_err(|e| format!("exact cumulative log cap failed: {e:?}"))?;
        let before = g_cum.consumed();
        if h_cum.ecall(
            syscall_v1::EMIT_LOG,
            &[0, 0, u64::from(HEAP), 1],
            &mut memory,
            &mut g_cum,
            schedule,
        ) != Err(ErrorCode::BadSyscallArgument)
            || g_cum.consumed() != before
            || h_cum.logs().len() != 1
        {
            return Err(
                "crossing cumulative log cap must trap 501 with 0 gas and no extra log".into(),
            );
        }
        log_limit_checks += 1;

        // Cumulative storage I/O cap: crossing MAX_STORAGE_IO_BYTES_PER_CALL_V1 traps 501/0 gas.
        let mut h_io = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let mut g_io = GasMeter::new(10_000_000);
        let per_write = vm_syscalls::storage_write_charge_bytes(1, 1, &limits)
            .map_err(|e| format!("write charge: {e:?}"))?;
        let max_writes = MAX_STORAGE_IO_BYTES_PER_CALL_V1 / per_write;
        for _ in 0..max_writes {
            h_io.ecall(
                syscall_v1::STORAGE_WRITE,
                &[u64::from(HEAP), 1, u64::from(HEAP), 1],
                &mut memory,
                &mut g_io,
                schedule,
            )
            .map_err(|e| format!("in-budget write failed: {e:?}"))?;
        }
        let before = g_io.consumed();
        if h_io.ecall(
            syscall_v1::STORAGE_WRITE,
            &[u64::from(HEAP), 1, u64::from(HEAP), 1],
            &mut memory,
            &mut g_io,
            schedule,
        ) != Err(ErrorCode::BadSyscallArgument)
            || g_io.consumed() != before
        {
            return Err("crossing cumulative storage I/O cap must trap 501 with 0 gas".into());
        }
        log_limit_checks += 1;
    }

    // 6. Gas limits (charge-before-effect): exact_cost - 1 traps OutOfGas with ZERO side effects.
    {
        let sentinel = [0xEEu8; 32];
        memory
            .copy_into(HEAP_OUT, &sentinel)
            .map_err(|e| format!("write sentinel: {e:?}"))?;
        let mut ecrecover_in = [0u8; 128];
        ecrecover_in[0..32].fill(0x11);
        ecrecover_in[63] = 27;
        ecrecover_in[64..96].fill(0x22);
        ecrecover_in[96..128].fill(0x33);
        memory
            .copy_into(HEAP + 3072, &ecrecover_in)
            .map_err(|e| format!("write ecrecover input: {e:?}"))?;

        let read_out = vm_syscalls::storage_read_charge_bytes(32, &limits)
            .map_err(|e| format!("read_out: {e:?}"))?;
        let write_in = vm_syscalls::storage_write_charge_bytes(5, 11, &limits)
            .map_err(|e| format!("write_in: {e:?}"))?;

        let oog_cases: [(SyscallId, Vec<u64>, Gas); 10] = [
            (
                syscall_v1::GAS_LEFT,
                vec![],
                syscall_cost_total(
                    schedule,
                    schedule.syscall(syscall_v1::GAS_LEFT).expect("gas_left"),
                    0,
                    0,
                ),
            ),
            (
                syscall_v1::READ_CONTEXT,
                vec![
                    vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT,
                    u64::from(HEAP_OUT),
                    32,
                ],
                syscall_cost_total(
                    schedule,
                    schedule
                        .syscall(syscall_v1::READ_CONTEXT)
                        .expect("read_context"),
                    0,
                    32,
                ),
            ),
            (
                syscall_v1::STORAGE_READ,
                vec![u64::from(HEAP), 5, u64::from(HEAP_OUT), 32],
                syscall_cost_total(schedule, schedule.storage_read(false), 5, read_out),
            ),
            (
                syscall_v1::STORAGE_WRITE,
                vec![u64::from(HEAP), 5, u64::from(HEAP + 128), 11],
                syscall_cost_total(
                    schedule,
                    schedule
                        .syscall(syscall_v1::STORAGE_WRITE)
                        .expect("storage_write"),
                    write_in,
                    0,
                ),
            ),
            (
                syscall_v1::EMIT_LOG,
                vec![0, 0, u64::from(HEAP + 128), 11],
                syscall_cost_total(
                    schedule,
                    schedule.syscall(syscall_v1::EMIT_LOG).expect("emit_log"),
                    0,
                    11,
                ),
            ),
            (
                syscall_v1::STORAGE_REMOVE,
                vec![u64::from(HEAP), 5],
                syscall_cost_total(
                    schedule,
                    schedule
                        .syscall(syscall_v1::STORAGE_REMOVE)
                        .expect("storage_remove"),
                    5,
                    0,
                ),
            ),
            (
                syscall_v1::KERNEL_CALL,
                vec![u64::from(HEAP + 512), 44, u64::from(HEAP_OUT), 0],
                syscall_cost_total(
                    schedule,
                    schedule
                        .syscall(syscall_v1::KERNEL_CALL)
                        .expect("kernel_call"),
                    44,
                    0,
                ),
            ),
            (
                syscall_v1::KECCAK256,
                vec![u64::from(HEAP), 5, u64::from(HEAP_OUT)],
                syscall_cost_total(
                    schedule,
                    schedule.syscall(syscall_v1::KECCAK256).expect("keccak256"),
                    5,
                    syscall_v1::KECCAK256_OUTPUT_BYTES_V1,
                ),
            ),
            (
                syscall_v1::ECRECOVER,
                vec![u64::from(HEAP + 3072), 128, u64::from(HEAP_OUT)],
                syscall_cost_total(
                    schedule,
                    schedule.syscall(syscall_v1::ECRECOVER).expect("ecrecover"),
                    syscall_v1::ECRECOVER_INPUT_BYTES_V1,
                    syscall_v1::ECRECOVER_OUTPUT_BYTES_V1,
                ),
            ),
            (
                syscall_v1::MULDIV256,
                vec![u64::from(HEAP), 96, u64::from(HEAP_OUT), 0],
                syscall_cost_total(
                    schedule,
                    schedule.syscall(syscall_v1::MULDIV256).expect("muldiv256"),
                    syscall_v1::MULDIV256_INPUT_BYTES_V1,
                    syscall_v1::MULDIV256_OUTPUT_BYTES_V1,
                ),
            ),
        ];

        for (id, args, exact_cost) in oog_cases {
            let mut h = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
            // Seed a key for STORAGE_REMOVE so we prove OOG leaves it intact.
            if id == syscall_v1::STORAGE_REMOVE {
                let mut seed_gas = GasMeter::new(10_000_000);
                h.ecall(
                    syscall_v1::STORAGE_WRITE,
                    &[u64::from(HEAP), 5, u64::from(HEAP + 128), 11],
                    &mut memory,
                    &mut seed_gas,
                    schedule,
                )
                .map_err(|e| format!("seed remove key: {e:?}"))?;
            }
            let storage_before = h.storage().to_vec();
            let logs_before = h.logs().to_vec();
            let mut gas = GasMeter::new(exact_cost - 1);
            let res = h.ecall(id, &args, &mut memory, &mut gas, schedule);
            if res != Err(ErrorCode::OutOfGas) {
                return Err(format!("syscall {id}: expected OutOfGas, got {res:?}"));
            }
            if gas.remaining() != exact_cost - 1 || gas.consumed() != 0 {
                return Err(format!("syscall {id}: OOG must leave gas untouched"));
            }
            if h.storage() != storage_before.as_slice() {
                return Err(format!("syscall {id}: OOG mutated storage"));
            }
            if h.logs() != logs_before.as_slice() {
                return Err(format!("syscall {id}: OOG emitted a log"));
            }
            let out_after = memory
                .slice(HEAP_OUT, 32)
                .map_err(|e| format!("slice out_after: {e:?}"))?;
            if out_after.as_slice() != sentinel {
                return Err(format!("syscall {id}: OOG wrote guest output memory"));
            }
            gas_limit_checks += 1;
        }
    }

    assert_eq!(MAX_LOG_TOPICS_V1, 4);
    Ok(SyscallBoundaryAuditReport {
        length_and_arity_checks,
        buffer_region_checks,
        storage_order_checks,
        log_limit_checks,
        gas_limit_checks,
    })
}
