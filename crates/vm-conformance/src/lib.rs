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
use vm_interp::RunError;
use vm_memory::LinearMemory;
use vm_spec::ErrorCode;
use vm_syscalls::{v1, SyscallHandler};
use vm_types::{Gas, GuestAddr, SyscallId, Word};

pub mod corpus;
pub mod differential;
#[cfg(test)]
pub mod gas_tests;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallCall {
    /// Numeric syscall ID.
    pub id: SyscallId,
    /// Argument slots in `a0..` order.
    pub args: Vec<u64>,
}

/// Deterministic reference host for vector execution.
#[derive(Debug, Clone)]
pub struct TestSyscallHost {
    strategy: SyscallStrategy,
    calls: Vec<SyscallCall>,
    /// Keys with a present value touched in this call (writes only in this
    /// mock; absent reads never insert, docs/design/syscalls-v1.md section 4.3).
    warm_keys: Vec<Vec<u8>>,
    log_budget: vm_syscalls::CumulativeLogBudget,
    storage_io_budget: vm_syscalls::CumulativeStorageIoBudget,
}

impl TestSyscallHost {
    /// Create a host with a fixed syscall strategy.
    pub fn new(strategy: SyscallStrategy) -> Self {
        Self {
            strategy,
            calls: Vec::new(),
            warm_keys: Vec::new(),
            log_budget: vm_syscalls::CumulativeLogBudget::new(),
            storage_io_budget: vm_syscalls::CumulativeStorageIoBudget::new(),
        }
    }

    /// Every syscall call recorded so far, in order.
    pub fn calls(&self) -> &[SyscallCall] {
        self.calls.as_slice()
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
        self.calls.push(SyscallCall {
            id,
            args: args.to_vec(),
        });
        if self.strategy == SyscallStrategy::RejectAll {
            return Err(ErrorCode::IllegalSyscall);
        }
        let arity = vm_syscalls::arity(id).ok_or(ErrorCode::IllegalSyscall)?;
        if args.len() != usize::from(arity) {
            return Err(ErrorCode::BadSyscallArgument);
        }
        let limits = vm_spec::limits::ResourceLimits::default();

        // STORAGE_SCAN_RANGE is unsupported in v1 NEAR: 603, no charge, no
        // schedule entry.
        if id == v1::STORAGE_SCAN_RANGE {
            return Err(ErrorCode::UnsupportedHostOperation);
        }

        // Step 2: static argument/cap validation and guest-pointer checks.
        let (input, output, key, topics) = match id {
            v1::GAS_LEFT => (0, 0, None, None),
            v1::READ_CONTEXT => {
                vm_syscalls::validate_read_context_out_len(args[2])?;
                (0, args[2], None, None)
            }
            v1::STORAGE_READ => {
                vm_syscalls::validate_storage_key_len(args[1])?;
                let key = vm_syscalls::read_guest_bytes(memory, args[0], args[1])?;
                let output = vm_syscalls::storage_read_charge_bytes(args[3], &limits)?;
                self.storage_io_budget
                    .check_io(args[1] + limits.max_storage_value_bytes)?;
                (args[1], output, Some(key), None)
            }
            v1::STORAGE_WRITE => {
                let input = vm_syscalls::storage_write_charge_bytes(args[1], args[3], &limits)?;
                let key = vm_syscalls::read_guest_bytes(memory, args[0], args[1])?;
                let _ = vm_syscalls::read_guest_bytes(memory, args[2], args[3])?;
                self.storage_io_budget.check_io(input)?;
                (input, 0, Some(key), None)
            }
            v1::STORAGE_REMOVE => {
                vm_syscalls::validate_storage_key_len(args[1])?;
                let key = vm_syscalls::read_guest_bytes(memory, args[0], args[1])?;
                self.storage_io_budget
                    .check_io(args[1] + limits.max_storage_value_bytes)?;
                (args[1], 0, Some(key), None)
            }
            v1::EMIT_LOG => {
                let topics = vm_syscalls::read_guest_bytes(memory, args[0], args[1])?;
                let topic_count = vm_syscalls::validate_log_topics_blob_count(&topics)?;
                let _ = vm_syscalls::read_guest_bytes(memory, args[2], args[3])?;
                self.log_budget.check_log(args[1], args[3])?;
                let input = vm_syscalls::emit_log_topic_input_bytes(topic_count);
                (input, args[3], None, Some(topics))
            }
            _ => return Err(ErrorCode::IllegalSyscall),
        };

        // Step 3: charge declared bytes before any host lookup/effect.
        if id == v1::STORAGE_READ {
            let warm = key.as_ref().is_some_and(|key| {
                self.warm_keys
                    .iter()
                    .any(|seen| seen.as_slice() == key.as_slice())
            });
            vm_syscalls::charge_syscall_cost(
                gas,
                schedule,
                schedule.storage_read(warm),
                input,
                output,
            )?;
        } else {
            vm_syscalls::charge_syscall(gas, schedule, id, input, output)?;
        }

        // Commit budgets only after the charge succeeded.
        match id {
            v1::STORAGE_READ | v1::STORAGE_REMOVE => {
                self.storage_io_budget
                    .commit_io(args[1] + limits.max_storage_value_bytes)?;
            }
            v1::STORAGE_WRITE => {
                let bytes = vm_syscalls::storage_write_charge_bytes(args[1], args[3], &limits)?;
                self.storage_io_budget.commit_io(bytes)?;
            }
            v1::EMIT_LOG => {
                self.log_budget.commit_log(args[1], args[3])?;
            }
            _ => {}
        }

        // Step 4: host effect. The mock has no value map: reads are absent and
        // never insert into the warm set; writes warm their key; removes drop
        // it. (The frozen result for absent reads is descriptor 0.)
        match id {
            v1::STORAGE_WRITE => {
                if let Some(key) = key {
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
            v1::STORAGE_REMOVE => {
                if let Some(key) = key.as_ref() {
                    self.warm_keys
                        .retain(|seen| seen.as_slice() != key.as_slice());
                }
                Ok(0)
            }
            v1::EMIT_LOG => {
                let _ = topics;
                Ok(0)
            }
            v1::GAS_LEFT => Ok(gas.remaining()),
            _ => Ok(0),
        }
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
/// initial_memory_size, gas_limit)`, then `run(&mut host, max_steps)` drives
/// the interpreter until the entry function returns or traps. This is how the
/// conformance harness calls `vm-interp`; the same call path is used by the
/// differential harness for lowered programs.
pub fn run_vector(vector: &ConformanceVector) -> Result<RunResult, String> {
    vm_interp::validate_bytecode(&vector.bytecode)
        .map_err(|err| format!("vector {} failed validation: {err:?}", vector.name))?;
    let mut interpreter = vm_interp::Interpreter::new(
        &vector.bytecode,
        vector.initial_memory_size,
        vector.gas_limit,
    )
    .map_err(|err| format!("interpreter init failed: {err:?}"))?;

    let mut host = TestSyscallHost::new(vector.syscall_strategy);
    let outcome = interpreter.run(&mut host, vector.max_steps);
    let returned = match &outcome {
        Ok(reason) => Some(reason.value()),
        Err(_) => None,
    };
    let exit = classify_run(outcome);
    let syscalls = host.calls().to_vec();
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
    Ok(RunResult {
        exit,
        returned,
        gas_remaining: interpreter.gas_remaining(),
        syscalls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_gas::words32;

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
            assert_eq!(
                host.ecall(id, &args[..arity], &mut memory, &mut gas, schedule),
                Ok(0)
            );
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
