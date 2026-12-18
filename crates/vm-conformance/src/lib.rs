#![forbid(unsafe_code)]

//! Conformance harness for **rattle-vm v1**.
//!
//! What is trusted here: nothing at runtime. This crate is test-only and is not
//! linked into the deployed interpreter. It holds three independent checks:
//!
//! 1. **Deterministic vectors** ([`corpus`]) executed by `vm-interp`: expected
//!    exit plus, once `gas-v1` is pinned, exact remaining gas. The `expected_*`
//!    fields are spelled out literally so any consensus-critical change to
//!    decoding, semantics or gas fails the test.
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

use vm_exec_core::{ExitReason, VmError};
use vm_gas::{GasMeter, GasSchedule};
use vm_memory::LinearMemory;
use vm_spec::ErrorCode;
use vm_syscalls::{v1, SyscallHandler};
use vm_types::{Gas, GuestAddr, SyscallId};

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
/// Every field is spelled out (no derivation from `gas-v1.json`) so that any
/// change in decoding, semantics, limits or cost is detected. `expected_gas_remaining`
/// stays `None` until the `gas-v1` schedule numbers are pinned in
/// `docs/gas-schedules/gas-v1.json` and `vm-gas`; the test asserts it when `Some`.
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
    /// Expected remaining gas (`Some` once `gas-v1` numbers are pinned).
    pub expected_gas_remaining: Option<Gas>,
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
}

impl TestSyscallHost {
    /// Create a host with a fixed syscall strategy.
    pub fn new(strategy: SyscallStrategy) -> Self {
        Self {
            strategy,
            calls: Vec::new(),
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
        _memory: &mut LinearMemory,
        gas: &mut GasMeter,
        _schedule: &GasSchedule,
    ) -> Result<u64, ErrorCode> {
        self.calls.push(SyscallCall {
            id,
            args: args.to_vec(),
        });
        if self.strategy == SyscallStrategy::RejectAll {
            return Err(ErrorCode::IllegalSyscall);
        }
        match id {
            v1::GAS_LEFT => Ok(gas.remaining()),
            v1::READ_CONTEXT => Ok(0),
            v1::STORAGE_READ => Ok(0),
            v1::STORAGE_WRITE => Ok(0),
            v1::STORAGE_SCAN_RANGE => Ok(0),
            v1::EMIT_LOG => Ok(0),
            _ => Err(ErrorCode::IllegalSyscall),
        }
    }
}

/// Result of executing one vector on `vm-interp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    /// Classified terminal outcome.
    pub exit: ExpectedExit,
    /// Gas left after the run.
    pub gas_remaining: Gas,
    /// Syscalls the guest made, in order.
    pub syscalls: Vec<SyscallCall>,
}

/// Classify `vm-interp::Interpreter::run`'s return value.
///
/// `ExitReason` has exactly one variant, `Return(Word)`, so any `Ok(_)` is a
/// normal completion; any `VmError` carries its `ErrorCode` via `code()`.
/// (Reconciled against the landed `vm-exec-core::VmError` / `ExitReason`.)
fn classify_run(result: Result<ExitReason, VmError>) -> ExpectedExit {
    match result {
        Ok(_reason) => ExpectedExit::Ok,
        Err(err) => ExpectedExit::Trap(err.code()),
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
    let mut interpreter = vm_interp::Interpreter::new(
        &vector.bytecode,
        vector.initial_memory_size,
        vector.gas_limit,
    )
    .map_err(|err| format!("interpreter init failed: {err:?}"))?;

    let mut host = TestSyscallHost::new(vector.syscall_strategy);
    let outcome = interpreter.run(&mut host, vector.max_steps);
    let exit = classify_run(outcome);

    Ok(RunResult {
        exit,
        gas_remaining: interpreter.gas_remaining(),
        syscalls: host.calls().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::{corpus, run_vector, ExpectedExit};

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
    fn out_of_gas_vector_has_zero_budget() {
        let vectors = corpus::vectors_v1();
        let out_of_gas = vectors
            .iter()
            .find(|v| v.name == "out_of_gas_zero_budget")
            .expect("out-of-gas vector present");
        assert_eq!(out_of_gas.gas_limit, 0);
        assert_eq!(out_of_gas.expected_exit, ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas));
    }
}
