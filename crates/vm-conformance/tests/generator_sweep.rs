//! Deterministic Rattle-free valid-program generator & invariant sweep (Covey #3334).
//!
//! Covers control, operands/literals, arithmetic/casts, aggregates, memory/projections,
//! calls/recursion, syscalls, and raw-entry ABI. Asserts validator acceptance,
//! expected trap/gas behavior, zero VM divergence under gas/memory/call-depth
//! variations, no post-OOG effects, and deterministic reruns.

use vm_conformance::generator::{
    generate_programs, run_invariant_sweep, verify_store_oog_leaves_guest_memory_untouched,
    GeneratorConfig, ALL_FAMILIES, DEFAULT_CASES_PER_FAMILY, DEFAULT_GENERATOR_SEED,
};

#[test]
fn deterministic_generator_sweep_holds_all_vm_invariants() {
    let config = GeneratorConfig::default();
    let summary = run_invariant_sweep(config).expect("generator invariant sweep must pass");

    assert_eq!(summary.seed, DEFAULT_GENERATOR_SEED);
    assert_eq!(
        summary.total_cases,
        ALL_FAMILIES.len() * DEFAULT_CASES_PER_FAMILY
    );
    assert_eq!(summary.ok_cases + summary.trap_cases, summary.total_cases);
    assert!(summary.ok_cases > 0);
    assert!(summary.trap_cases > 0);
    assert!(summary.reference_steps > summary.total_cases as u64);
    assert_eq!(summary.gas_variation_runs, summary.total_cases * 3);
    assert_eq!(summary.memory_variation_runs, summary.total_cases * 3);
    assert!(summary.call_depth_variation_runs > summary.total_cases * 3);
    assert!(summary.oog_no_effect_checks >= summary.total_cases * 2);
    assert!(
        summary.distinct_opcodes_executed >= 40,
        "generator must exercise a broad opcode surface, saw {}",
        summary.distinct_opcodes_executed
    );
    println!(
        "generator_sweep: seed=0x{:016X} cases={} ok={} trap={} ref_steps={} gas_vars={} mem_vars={} depth_vars={} oog_checks={} distinct_opcodes={}",
        summary.seed,
        summary.total_cases,
        summary.ok_cases,
        summary.trap_cases,
        summary.reference_steps,
        summary.gas_variation_runs,
        summary.memory_variation_runs,
        summary.call_depth_variation_runs,
        summary.oog_no_effect_checks,
        summary.distinct_opcodes_executed,
    );
}

#[test]
fn generator_covers_every_family_and_reproduces_identically_across_seeds() {
    let cfg_a = GeneratorConfig {
        seed: DEFAULT_GENERATOR_SEED,
        cases_per_family: 6,
        ..GeneratorConfig::default()
    };
    let cfg_b = GeneratorConfig {
        seed: 0xA11C_E5ED_1234_5678,
        cases_per_family: 6,
        ..GeneratorConfig::default()
    };

    let run_a1 = generate_programs(cfg_a);
    let run_a2 = generate_programs(cfg_a);
    assert_eq!(
        run_a1, run_a2,
        "same seed must reproduce identical programs"
    );

    for &family in &ALL_FAMILIES {
        let count = run_a1.iter().filter(|p| p.family == family).count();
        assert_eq!(count, 6, "family {family:?} count mismatch");
    }

    let summary_b = run_invariant_sweep(cfg_b).expect("alternate seed sweep must pass");
    assert_eq!(summary_b.total_cases, ALL_FAMILIES.len() * 6);
}

#[test]
fn store_oog_leaves_guest_memory_untouched() {
    verify_store_oog_leaves_guest_memory_untouched()
        .expect("starved STORE must not mutate guest memory");
}
