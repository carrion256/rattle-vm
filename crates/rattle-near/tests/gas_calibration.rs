use rattle_near::CALL_ADAPTER_GAS_CONTRACT_V1;
use vm_exec_core::ExitReason;
use vm_interp::Interpreter;
use vm_spec::limits::{ResourceLimits, MAX_BYTECODE_BYTES_V1};
use vm_syscalls::{TestSyscallHandler, TestSyscallMode};
use vm_types::Gas;

const NEAR_MAX_TGAS: Gas = 1_000_000_000_000_000;
const BENCH_MEMORY_SIZE: u32 = 4 * 1024 * 1024;
const BENCH_LOOP_BUDGET_V1: Gas = 2_000_000;
const BENCH_STORAGE_BUDGET_V1: Gas = 10_000_000;

struct BenchFixture {
    name: &'static str,
    bytes: &'static [u8],
    budget: Gas,
}

const BENCH_FIXTURES: &[BenchFixture] = &[
    BenchFixture {
        name: "empty_loop",
        bytes: include_bytes!("fixtures/gas/empty_loop.rvm"),
        budget: BENCH_LOOP_BUDGET_V1,
    },
    BenchFixture {
        name: "arith_loop",
        bytes: include_bytes!("fixtures/gas/arith_loop.rvm"),
        budget: BENCH_LOOP_BUDGET_V1,
    },
    BenchFixture {
        name: "call_loop",
        bytes: include_bytes!("fixtures/gas/call_loop.rvm"),
        budget: BENCH_LOOP_BUDGET_V1,
    },
    BenchFixture {
        name: "memory_loop",
        bytes: include_bytes!("fixtures/gas/memory_loop.rvm"),
        budget: BENCH_LOOP_BUDGET_V1,
    },
    BenchFixture {
        name: "storage_read_loop",
        bytes: include_bytes!("fixtures/gas/storage_read_loop.rvm"),
        budget: BENCH_STORAGE_BUDGET_V1,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BenchRun {
    return_word: u64,
    load_gas: Gas,
    exec_gas: Gas,
    total_gas: Gas,
    steps: u64,
}

fn run_fixture(bytes: &[u8], budget: Gas) -> BenchRun {
    let mut interp =
        Interpreter::new(bytes, BENCH_MEMORY_SIZE, budget).expect("fixture must load cleanly");
    let load_gas = budget.saturating_sub(interp.gas_remaining());
    let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
    let mut steps = 0u64;
    loop {
        if let Some(ExitReason::Return(return_word)) = interp.state.halted.as_ref() {
            let total_gas = interp.gas.consumed();
            let exec_gas = total_gas.saturating_sub(load_gas);
            return BenchRun {
                return_word: *return_word,
                load_gas,
                exec_gas,
                total_gas,
                steps,
            };
        }
        interp
            .step(&mut host)
            .expect("benchmark fixture must complete without trapping");
        steps += 1;
    }
}

#[test]
fn benchmark_fixtures_complete_deterministically_with_positive_inner_gas() {
    for fixture in BENCH_FIXTURES {
        let first = run_fixture(fixture.bytes, fixture.budget);
        let second = run_fixture(fixture.bytes, fixture.budget);

        assert_eq!(
            first, second,
            "{}: repeated runs must be deterministic",
            fixture.name
        );
        assert_eq!(
            first.return_word, 0,
            "{}: expected return word 0",
            fixture.name
        );
        assert!(
            first.total_gas > 0,
            "{}: total inner gas must be positive",
            fixture.name
        );
        assert!(
            first.exec_gas > 0,
            "{}: execution inner gas must be positive",
            fixture.name
        );
        assert_eq!(
            first.total_gas,
            first.load_gas + first.exec_gas,
            "{}: total gas must equal load + exec gas",
            fixture.name
        );
        assert!(
            first.steps > 0,
            "{}: step count must be positive",
            fixture.name
        );
    }
}

#[test]
fn call_adapter_gas_contract_stays_within_near_1000_tgas_ceiling() {
    assert_eq!(
        CALL_ADAPTER_GAS_CONTRACT_V1.k_outer_gas_per_vm_cycle, 400_000_000,
        "CALL_ADAPTER_GAS_CONTRACT_V1 must use calibrated k = 400M"
    );
    assert_eq!(
        CALL_ADAPTER_GAS_CONTRACT_V1.base_overhead, 2_000_000_000_000,
        "CALL_ADAPTER_GAS_CONTRACT_V1 must use calibrated 2 Tgas base overhead"
    );

    let default_limits = ResourceLimits::default_limits();
    let max_call_vm_budget = CALL_ADAPTER_GAS_CONTRACT_V1
        .derive_vm_budget(
            NEAR_MAX_TGAS,
            MAX_BYTECODE_BYTES_V1,
            0,
            default_limits.max_memory_bytes,
        )
        .expect("1000 TGas must derive a positive VM budget under default call limits");

    for fixture in BENCH_FIXTURES {
        let run = run_fixture(fixture.bytes, fixture.budget);

        let fixture_overhead = CALL_ADAPTER_GAS_CONTRACT_V1
            .pinned_overhead(fixture.bytes.len() as u64, 0, u64::from(BENCH_MEMORY_SIZE))
            .expect("fixture pinned overhead must not overflow");
        let exec_outer_gas = run
            .total_gas
            .checked_mul(CALL_ADAPTER_GAS_CONTRACT_V1.k_outer_gas_per_vm_cycle)
            .expect("outer gas conversion must not overflow");
        let total_outer_gas = fixture_overhead
            .checked_add(exec_outer_gas)
            .expect("total outer gas must not overflow");

        assert!(
            total_outer_gas < NEAR_MAX_TGAS,
            "{}: converted outer gas {} must stay below 1000 TGas ({})",
            fixture.name,
            total_outer_gas,
            NEAR_MAX_TGAS
        );
        let outer_headroom = NEAR_MAX_TGAS - total_outer_gas;
        assert!(
            outer_headroom > 0,
            "{}: must retain positive outer-gas headroom under 1000 TGas",
            fixture.name
        );

        let fixture_vm_budget = CALL_ADAPTER_GAS_CONTRACT_V1
            .derive_vm_budget(
                NEAR_MAX_TGAS,
                fixture.bytes.len() as u64,
                0,
                u64::from(BENCH_MEMORY_SIZE),
            )
            .expect("1000 TGas must derive a positive VM budget for fixture");
        assert!(
            run.total_gas < fixture_vm_budget,
            "{}: inner gas {} must stay below 1000-TGas-derived budget {}",
            fixture.name,
            run.total_gas,
            fixture_vm_budget
        );
        assert!(
            run.total_gas < max_call_vm_budget,
            "{}: inner gas {} must stay below worst-case call() budget {}",
            fixture.name,
            run.total_gas,
            max_call_vm_budget
        );

        let under_contract = run_fixture(fixture.bytes, max_call_vm_budget);
        assert_eq!(
            under_contract, run,
            "{}: execution under 1000-TGas-derived budget must match baseline",
            fixture.name
        );
    }
}
