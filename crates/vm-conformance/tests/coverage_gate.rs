//! Executable opcode and syscall coverage gate (Covey #3339).
//!
//! Fails if any `vm_spec::opcodes::ALL_OPCODES` entry (67/67) is not executed
//! at runtime by at least one validated `corpus::vectors_v1()` program, or if
//! any v1 syscall ID (`1..=11`), reserved/unassigned ID (`0`, `5`, `12..=63`,
//! `>= 64`), or syscall argument/buffer/storage/log/gas boundary is uncovered.

use vm_conformance::coverage::{
    audit_reserved_and_unassigned_syscalls, audit_syscall_boundaries, audit_vectors_v1,
    ACTIVE_V1_SYSCALL_IDS, ALL_V1_SYSCALL_IDS, RESERVED_AND_UNASSIGNED_SYSCALL_IDS,
};
use vm_spec::opcodes::ALL_OPCODES;
use vm_spec::syscalls::v1 as syscall_v1;
use vm_spec::ErrorCode;

#[test]
fn executable_opcode_coverage_maps_every_assigned_opcode() {
    let inventory = audit_vectors_v1().expect("all v1 conformance vectors must pass audit");

    assert_eq!(
        inventory.opcodes.len(),
        ALL_OPCODES.len(),
        "inventory must track every assigned opcode"
    );
    assert_eq!(
        inventory.missing_opcodes(),
        Vec::new(),
        "every vm-spec::opcodes::ALL_OPCODES entry must be executed by at least one conformance vector"
    );
    assert_eq!(
        inventory.covered_opcode_count(),
        ALL_OPCODES.len(),
        "expected 100% ({}/{}) executable opcode coverage",
        ALL_OPCODES.len(),
        ALL_OPCODES.len()
    );
    assert!(inventory.total_steps_executed > 0);
    println!(
        "coverage_gate: vectors={} opcodes={}/{} syscalls={}/{} total_steps={}",
        inventory.vector_count,
        inventory.covered_opcode_count(),
        ALL_OPCODES.len(),
        inventory.covered_syscall_count(),
        ALL_V1_SYSCALL_IDS.len(),
        inventory.total_steps_executed,
    );
}

#[test]
fn executable_syscall_coverage_maps_every_v1_id_success_and_trap() {
    let inventory = audit_vectors_v1().expect("all v1 conformance vectors must pass audit");

    assert_eq!(inventory.syscalls.len(), ALL_V1_SYSCALL_IDS.len());
    assert_eq!(
        inventory.missing_syscalls(),
        Vec::new(),
        "every v1 syscall ID (1..=11) must be dispatched by at least one vector"
    );
    assert_eq!(
        inventory.missing_active_syscall_successes(),
        Vec::new(),
        "every active v1 syscall ID ({ACTIVE_V1_SYSCALL_IDS:?}) must have a succeeding vector"
    );
    assert_eq!(
        inventory.missing_syscall_traps(),
        Vec::new(),
        "every v1 syscall ID (1..=11) must have a trapping vector"
    );

    let scan = inventory
        .syscalls
        .iter()
        .find(|row| row.id == syscall_v1::STORAGE_SCAN_RANGE)
        .expect("STORAGE_SCAN_RANGE row present");
    assert!(
        scan.success_vectors.is_empty(),
        "STORAGE_SCAN_RANGE (5) is deferred in v1 and must never succeed"
    );
    assert!(
        scan.trap_vectors
            .iter()
            .any(|&(_, code)| code == ErrorCode::UnsupportedHostOperation),
        "STORAGE_SCAN_RANGE (5) must be observed trapping UnsupportedHostOperation (603)"
    );
}

#[test]
fn reserved_unassigned_and_deferred_syscall_boundaries_are_enforced() {
    let report = audit_reserved_and_unassigned_syscalls()
        .expect("reserved/unassigned/deferred syscall boundary audit must pass");
    assert_eq!(
        report.reserved_ids_checked,
        RESERVED_AND_UNASSIGNED_SYSCALL_IDS.len()
    );
    assert!(report.scan_range_checks >= 3);
}

#[test]
fn syscall_lengths_buffers_storage_order_logs_and_gas_limits_hold() {
    let report = audit_syscall_boundaries().expect("syscall boundary audit must pass");
    assert!(report.length_and_arity_checks >= 24);
    assert!(report.buffer_region_checks >= 15);
    assert!(report.storage_order_checks >= 5);
    assert!(report.log_limit_checks >= 8);
    assert_eq!(report.gas_limit_checks, ACTIVE_V1_SYSCALL_IDS.len());
    println!(
        "syscall_boundaries: lengths_arity={} buffers={} storage_order={} log_limits={} gas_limits={}",
        report.length_and_arity_checks,
        report.buffer_region_checks,
        report.storage_order_checks,
        report.log_limit_checks,
        report.gas_limit_checks,
    );
}
