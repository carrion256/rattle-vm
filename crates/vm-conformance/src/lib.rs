#![forbid(unsafe_code)]

//! Conformance harness for **rattle-vm v1**.
//!
//! What is trusted here: nothing at runtime. This crate is test-only and is not
//! linked into the deployed interpreter. It holds three independent checks:
//!
//! 1. **Deterministic vectors** ([`corpus`]) executed by `vm-interp`: exact
//!    exit classification and remaining gas under the pinned `gas-v1` schedule
//!    are spelled out literally and checked. `expected_return` asserts the
//!    actual `ExitReason::Return(Word)` value; `expected_host_events` checks
//!    the recorded syscall trace. Logs are not yet captured by the reference
//!    host, so full semantic coverage is still incremental.
//! 2. **Gas snapshot test** (`gas_tests`, `cfg(test)`): parses
//!    `docs/gas-schedules/gas-v1.json` and asserts every category/cost matches
//!    the compiled-in `vm-gas` tables (`docs/design/CONVENTIONS.md` §9).
//! 3. **Differential harness** ([`differential`]): runs the same Rattle source
//!    crate through `rattle interpret --seed N` and through the lowerer +
//!    `vm-interp`, comparing observable behavior. Design and oracle contract:
//!    `docs/design/conformance.md`.
//!
//! Fidelity caveat that every differential result inherits: Rattle's reference
//! interpreter is proved safe but **not proved to agree with the MIR semantics**
//! (`rattle: compiler/interpreter/README.md`), so it is an oracle, never a
//! proof. See `docs/design/trust-model.md`.

use vm_exec_core::ExitReason;
use vm_gas::{GasMeter, GasSchedule};
use vm_interp::{Interpreter, RunError};
use vm_memory::LinearMemory;
use vm_spec::ErrorCode;
use vm_syscalls::SyscallHandler;
use vm_types::{Gas, GuestAddr, SyscallId, Word};

pub mod corpus;
pub mod coverage;
pub mod differential;
#[cfg(test)]
pub mod gas_tests;
pub mod generator;

/// Expected terminal outcome of a vector run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedExit {
    /// The entry function returned normally (`RETURN`).
    Ok,
    /// The run ended with a trap/abort/gas/syscall status (`2xx`..`6xx`).
    Trap(ErrorCode),
    /// The run hit `max_steps` before terminating.
    StepLimit,
}

/// How the reference host (`vm-syscalls::SyscallHandler`) answers guest
/// syscalls for a vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallStrategy {
    /// Any syscall traps `IllegalSyscall`; vectors with no host interaction.
    RejectAll,
    /// Fixed deterministic host: `GAS_LEFT` returns the meter's remainder, all
    /// other calls return an empty result (0), and every call is recorded.
    DeterministicTestHost,
}

/// One deterministic conformance vector.
///
/// Fields are spelled out literally (no derivation from `gas-v1.json`), so this
/// catches exit-classification and gas changes. The returned `Word` is not
/// captured or compared yet, so semantic changes that preserve exit
/// classification and gas are not detected; return-value assertions are required
/// before claiming full semantic coverage. `expected_gas_remaining` is `Some`
/// for every v1 corpus vector (including the load-time `mem_init` charge), checked
/// against the pinned schedule in `docs/gas-schedules/gas-v1.json` and `vm-gas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceVector {
    /// Stable vector name (appears in failure messages and docs).
    pub name: &'static str,
    /// Complete `.rvm` container bytes (built by helpers from `vm-spec`
    /// encodings; see [`corpus`]).
    pub bytecode: Vec<u8>,
    /// Linear-memory size passed to `vm-interp::Interpreter::new`.
    pub initial_memory_size: GuestAddr,
    /// VM gas budget (`gas-v1` abstract cycles).
    pub gas_limit: Gas,
    /// Maximum interpreter steps allowed before the harness itself stops.
    pub max_steps: u64,
    /// Host behavior for syscalls.
    pub syscall_strategy: SyscallStrategy,
    /// Expected terminal outcome.
    pub expected_exit: ExpectedExit,
    /// Expected remaining gas (`Some` for every v1 corpus vector).
    pub expected_gas_remaining: Option<Gas>,
    /// Expected returned `Word` for a normal `RETURN` (None if not asserted).
    pub expected_return: Option<Word>,
    /// Expected log payloads (empty when no assertion or no logs expected).
    pub expected_logs: Vec<Vec<u8>>,
    /// Expected ordered syscall calls (empty when no assertion).
    pub expected_host_events: Vec<SyscallCall>,
    /// `FUNCTIONS` index entered (default 0). Non-zero zero-argument functions
    /// initialize through `VmState::new`; argument-taking entries require
    /// `raw_input` and the v1 raw-bytes entry signature `(ptr, len)`.
    pub entry_fn: u32,
    /// Raw entry input bytes: when `Some`, `run_vector` uses
    /// `vm_interp::Interpreter::new_with_entry` to copy these bytes into the
    /// entry Heap buffer and set locals `(ptr = heap_base, len = input.len())`.
    pub raw_input: Option<Vec<u8>>,
}

impl ConformanceVector {
    /// Lower-case hex rendering of the container bytes, for docs and failure
    /// messages.
    pub fn bytecode_hex(&self) -> String {
        let mut out = String::with_capacity(self.bytecode.len() * 2);
        for byte in self.bytecode.iter() {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}

/// One observed syscall call (recorded by [`TestSyscallHost`]).
pub type SyscallCall = vm_syscalls::TestSyscallCall;

/// Deterministic reference host for vector execution.
///
/// Thin wrapper over `vm_syscalls::TestSyscallHandler` so conformance and
/// interpreter tests share one state-backed mock implementation.
#[derive(Debug, Clone)]
pub struct TestSyscallHost(vm_syscalls::TestSyscallHandler);

impl TestSyscallHost {
    /// Create a host with a fixed syscall strategy.
    pub fn new(strategy: SyscallStrategy) -> Self {
        let mode = match strategy {
            SyscallStrategy::RejectAll => vm_syscalls::TestSyscallMode::RejectAll,
            SyscallStrategy::DeterministicTestHost => {
                vm_syscalls::TestSyscallMode::DeterministicTestHost
            }
        };
        Self(vm_syscalls::TestSyscallHandler::new_with_mode(mode))
    }

    /// Every syscall call recorded so far, in order.
    pub fn calls(&self) -> &[SyscallCall] {
        self.0.trace()
    }

    /// Captured `EMIT_LOG` data payloads in order.
    pub fn logs(&self) -> &[Vec<u8>] {
        self.0.logs()
    }
}

impl SyscallHandler for TestSyscallHost {
    fn ecall(
        &mut self,
        id: SyscallId,
        args: &[u64],
        memory: &mut LinearMemory,
        gas: &mut GasMeter,
        schedule: &GasSchedule,
    ) -> Result<u64, ErrorCode> {
        self.0.ecall(id, args, memory, gas, schedule)
    }
}

/// Result of executing one vector on `vm-interp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    /// Classified terminal outcome.
    pub exit: ExpectedExit,
    /// Returned slot value when the run halted normally.
    pub returned: Option<Word>,
    /// Gas left after the run.
    pub gas_remaining: Gas,
    /// Syscalls the guest made, in order.
    pub syscalls: Vec<SyscallCall>,
    /// Captured `EMIT_LOG` data payloads in order.
    pub logs: Vec<Vec<u8>>,
}

/// Classify `vm-interp::Interpreter::run`'s return value.
///
/// `ExitReason` has exactly one variant, `Return(Word)`, so any `Ok(_)` is a
/// normal completion; a VM trap/fault carries its `ErrorCode` via `code()`;
/// the host `max_steps` bound is reported as `ExpectedExit::StepLimit`, never
/// conflated with `InternalError` 602.
fn classify_run(result: Result<ExitReason, RunError>) -> ExpectedExit {
    match result {
        Ok(_reason) => ExpectedExit::Ok,
        Err(RunError::StepLimit) => ExpectedExit::StepLimit,
        Err(RunError::Trap(err)) => ExpectedExit::Trap(err.code()),
    }
}

/// Execute one vector on `vm-interp`.
///
/// Bytecode is loaded with `vm_interp::Interpreter::new(bytecode,
/// initial_memory_size, gas_limit)` (or `new_with_entry` when `raw_input` is
/// set), then `run(&mut host, max_steps)` drives
/// the interpreter until the entry function returns or traps. This is how the
/// conformance harness calls `vm-interp`; the same call path is used by the
/// differential harness for lowered programs.
pub(crate) fn new_vector_interpreter(vector: &ConformanceVector) -> Result<Interpreter, String> {
    let mut interpreter = match &vector.raw_input {
        Some(input) => Interpreter::new_with_entry(
            &vector.bytecode,
            vector.initial_memory_size,
            vector.gas_limit,
            vector.entry_fn,
            input,
        ),
        None => Interpreter::new(
            &vector.bytecode,
            vector.initial_memory_size,
            vector.gas_limit,
        ),
    }
    .map_err(|err| format!("vector {}: interpreter init failed: {err:?}", vector.name))?;

    if vector.raw_input.is_none() && vector.entry_fn != 0 {
        let param_count = interpreter
            .state
            .program
            .function(vector.entry_fn)
            .map(|function| function.param_count)
            .ok_or_else(|| format!("vector {}: entry_fn out of range", vector.name))?;
        if param_count != 0 {
            return Err(format!(
                "vector {}: non-zero entry_fn with arguments requires raw_input",
                vector.name
            ));
        }
        interpreter.state = vm_exec_core::VmState::new(
            interpreter.state.program,
            vector.entry_fn,
            interpreter.state.layout,
        )
        .map_err(|err| format!("vector {}: entry init failed: {err:?}", vector.name))?;
    }
    Ok(interpreter)
}

pub fn run_vector(vector: &ConformanceVector) -> Result<RunResult, String> {
    vm_interp::validate_bytecode(&vector.bytecode)
        .map_err(|err| format!("vector {} failed validation: {err:?}", vector.name))?;
    let mut interpreter = new_vector_interpreter(vector)?;

    let mut host = TestSyscallHost::new(vector.syscall_strategy);
    let outcome = interpreter.run(&mut host, vector.max_steps);
    let returned = match &outcome {
        Ok(reason) => Some(reason.value()),
        Err(_) => None,
    };
    let exit = classify_run(outcome);
    let syscalls = host.calls().to_vec();
    let logs = host.logs().to_vec();
    if let Some(expected) = vector.expected_return {
        if returned != Some(expected) {
            return Err(format!(
                "vector {} returned {:?}, expected Some({expected})",
                vector.name, returned
            ));
        }
    }
    if !vector.expected_host_events.is_empty() && syscalls != vector.expected_host_events {
        return Err(format!(
            "vector {} syscall trace {:?}, expected {:?}",
            vector.name, syscalls, vector.expected_host_events
        ));
    }
    if !vector.expected_logs.is_empty() && logs != vector.expected_logs {
        return Err(format!(
            "vector {} logs {:?}, expected {:?}",
            vector.name, logs, vector.expected_logs
        ));
    }
    Ok(RunResult {
        exit,
        returned,
        gas_remaining: interpreter.gas_remaining(),
        syscalls,
        logs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_gas::words32;
    use vm_syscalls::v1;

    fn syscall_total(
        schedule: &GasSchedule,
        entry: &vm_gas::SyscallCost,
        input: u64,
        output: u64,
    ) -> u64 {
        schedule.syscall_dispatch_base()
            + entry.base
            + words32(input) * entry.per_32b_input
            + words32(output) * entry.per_32b_output
    }

    #[test]
    fn host_charges_declared_lengths_and_gas_left_before_return() {
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(256);
        memory.write_u8(1, 1).unwrap(); // a distinct key for the write
        let mut host = TestSyscallHost::new(SyscallStrategy::DeterministicTestHost);
        let mut gas = GasMeter::new(1000);
        assert_eq!(
            host.ecall(v1::GAS_LEFT, &[], &mut memory, &mut gas, schedule),
            Ok(965)
        );
        let mut gas = GasMeter::new(34);
        assert_eq!(
            host.ecall(v1::GAS_LEFT, &[], &mut memory, &mut gas, schedule),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(gas.remaining(), 34);
        let limits = vm_spec::limits::ResourceLimits::default_limits();
        let read_out_cold = vm_syscalls::storage_read_charge_bytes(33, &limits).unwrap();
        let read_out_warm = read_out_cold;
        let write_in = vm_syscalls::storage_write_charge_bytes(1, 33, &limits).unwrap();
        let remove_in = 1u64;

        let cases: [(SyscallId, [u64; 4], u64); 8] = [
            (
                v1::READ_CONTEXT,
                [0, 64, 0, 0],
                syscall_total(schedule, schedule.syscall(v1::READ_CONTEXT).unwrap(), 0, 0),
            ),
            (
                v1::STORAGE_WRITE,
                [1, 1, 32, 33],
                syscall_total(
                    schedule,
                    schedule.syscall(v1::STORAGE_WRITE).unwrap(),
                    write_in,
                    0,
                ),
            ),
            (v1::STORAGE_SCAN_RANGE, [0, 33, 64, 65], 0),
            (
                v1::EMIT_LOG,
                [0, 0, 64, 33],
                syscall_total(schedule, schedule.syscall(v1::EMIT_LOG).unwrap(), 0, 33),
            ),
            (
                v1::STORAGE_READ,
                [0, 1, 64, 33],
                syscall_total(schedule, schedule.storage_read(false), 1, read_out_cold),
            ),
            (
                v1::STORAGE_READ,
                [0, 1, 64, 33],
                syscall_total(schedule, schedule.storage_read(false), 1, read_out_cold),
            ),
            (
                v1::STORAGE_READ,
                [1, 1, 64, 33],
                syscall_total(schedule, schedule.storage_read(true), 1, read_out_warm),
            ),
            (
                v1::STORAGE_REMOVE,
                [1, 1, 0, 0],
                syscall_total(
                    schedule,
                    schedule.syscall(v1::STORAGE_REMOVE).unwrap(),
                    remove_in,
                    0,
                ),
            ),
        ];
        for (id, args, cost) in cases {
            let mut gas = GasMeter::new(1_000_000);
            if id == v1::STORAGE_SCAN_RANGE {
                assert_eq!(
                    host.ecall(id, &args[..4], &mut memory, &mut gas, schedule),
                    Err(ErrorCode::UnsupportedHostOperation)
                );
                assert_eq!(gas.consumed(), 0);
                continue;
            }
            let arity = vm_syscalls::arity(id).unwrap() as usize;
            let out = host.ecall(id, &args[..arity], &mut memory, &mut gas, schedule);
            let expected = if id == v1::READ_CONTEXT {
                Err(ErrorCode::BadSyscallArgument)
            } else if id == v1::STORAGE_READ && args[0] == 1 {
                Ok(vm_syscalls::storage_read_result(true, 33))
            } else {
                Ok(0)
            };
            assert_eq!(out, expected);
            assert_eq!(gas.consumed(), cost);
        }
    }

    #[test]
    fn emit_log_charges_per_topic_not_blob_bytes() {
        let schedule = GasSchedule::v1();
        let mut memory = LinearMemory::new(1024);
        let mut blob = Vec::new();
        blob.extend_from_slice(&4u32.to_le_bytes());
        for i in 0..4u32 {
            blob.extend_from_slice(&1u32.to_le_bytes());
            blob.push(b'a' + i as u8);
        }
        memory.copy_into(128, &blob).unwrap();
        assert_eq!(blob.len(), 24);
        let entry = schedule.syscall(v1::EMIT_LOG).unwrap();
        let expected = syscall_total(schedule, entry, 4 * 32, 33);
        let blob_len_cost = syscall_total(schedule, entry, blob.len() as u64, 33);
        assert_ne!(
            expected, blob_len_cost,
            "topic-count mapping must differ from blob bytes"
        );
        let mut host = TestSyscallHost::new(SyscallStrategy::DeterministicTestHost);
        let mut gas = GasMeter::new(10_000_000);
        assert_eq!(
            host.ecall(
                v1::EMIT_LOG,
                &[128, blob.len() as u64, 64, 33],
                &mut memory,
                &mut gas,
                schedule
            ),
            Ok(0)
        );
        assert_eq!(gas.consumed(), expected);
    }

    #[test]
    fn failed_storage_read_and_absent_reads_do_not_warm_key() {
        let schedule = GasSchedule::v1();
        let limits = vm_spec::limits::ResourceLimits::default_limits();
        let read_out = vm_syscalls::storage_read_charge_bytes(0, &limits).unwrap();
        let cold_cost = syscall_total(schedule, schedule.storage_read(false), 1, read_out);
        let mut host = TestSyscallHost::new(SyscallStrategy::DeterministicTestHost);
        let mut memory = LinearMemory::new(256);
        let mut gas = GasMeter::new(cold_cost - 1);
        assert_eq!(
            host.ecall(
                v1::STORAGE_READ,
                &[0, 1, 0, 0],
                &mut memory,
                &mut gas,
                schedule
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(gas.consumed(), 0);
        let mut gas = GasMeter::new(cold_cost);
        host.ecall(
            v1::STORAGE_READ,
            &[0, 1, 0, 0],
            &mut memory,
            &mut gas,
            schedule,
        )
        .unwrap();
        assert_eq!(gas.consumed(), cold_cost);
        // A second absent read stays cold: absent reads never enter warm_keys.
        let mut gas = GasMeter::new(cold_cost);
        host.ecall(
            v1::STORAGE_READ,
            &[0, 1, 0, 0],
            &mut memory,
            &mut gas,
            schedule,
        )
        .unwrap();
        assert_eq!(gas.consumed(), cold_cost);
    }

    #[test]
    fn vectors_v1_match_expected_exit_and_gas() {
        for vector in corpus::vectors_v1() {
            let result = run_vector(&vector)
                .unwrap_or_else(|err| panic!("{}: harness error: {err}", vector.name));
            assert_eq!(
                result.exit, vector.expected_exit,
                "{}: exit mismatch",
                vector.name
            );
            if let Some(expected_gas) = vector.expected_gas_remaining {
                assert_eq!(
                    result.gas_remaining, expected_gas,
                    "{}: gas remaining mismatch",
                    vector.name
                );
            }
        }
    }

    #[test]
    fn reordered_entries_execute_and_keep_explicit_abis() {
        let mut code = corpus::CodeBuilder::new();
        code.push_const(0);
        code.ret();
        code.push_const(1);
        code.ret();
        let code = code.finish();
        let specs = (0..2)
            .map(|_| corpus::FnSpec::with_locals(8, 0, 0, 1, 0, 0, &[]))
            .collect::<Vec<_>>();
        let make_bytecode = |specs: &[corpus::FnSpec]| {
            corpus::build_rvm(
                &[corpus::int_type(8, false)],
                &[(0, 41), (0, 42)],
                specs,
                code.clone(),
            )
        };
        let vector = ConformanceVector {
            name: "reordered-zero-arg-entry",
            bytecode: make_bytecode(&specs),
            initial_memory_size: corpus::DEFAULT_MEMORY_SIZE,
            gas_limit: corpus::DEFAULT_GAS_LIMIT,
            max_steps: 20,
            syscall_strategy: SyscallStrategy::RejectAll,
            expected_exit: ExpectedExit::Ok,
            expected_gas_remaining: None,
            expected_return: Some(42),
            expected_logs: Vec::new(),
            expected_host_events: Vec::new(),
            entry_fn: 1,
            raw_input: None,
        };
        assert_eq!(run_vector(&vector).unwrap().returned, Some(42));

        let mut parameterized = specs;
        parameterized[1].param_count = 1;
        parameterized[1].local_count = 1;
        parameterized[1].local_bytes = 8;
        parameterized[1].locals = vec![(0, 8, 0)];
        let error = run_vector(&ConformanceVector {
            bytecode: make_bytecode(&parameterized),
            name: "nonzero-entry-requires-raw-input",
            ..vector
        })
        .unwrap_err();
        assert!(error.contains("requires raw_input"), "{error}");
    }

    #[test]
    fn out_of_gas_vector_has_zero_execution_budget() {
        let vectors = corpus::vectors_v1();
        let out_of_gas = vectors
            .iter()
            .find(|v| v.name == "out_of_gas_zero_budget")
            .expect("out-of-gas vector present");
        // The budget pays exact load `mem_init` and leaves zero for execution.
        assert!(out_of_gas.gas_limit > 0);
        assert_eq!(out_of_gas.expected_gas_remaining, Some(0));
        assert_eq!(
            out_of_gas.expected_exit,
            ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas)
        );
    }
}
