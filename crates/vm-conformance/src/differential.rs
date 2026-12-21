//! Differential harness design: `vm-interp` vs Rattle's reference MIR
//! interpreter (`rattle interpret --seed N`).
//!
//! Full design (why, what to compare, seed sweep, corpus generation, limits):
//! `docs/design/conformance.md` §(b).
//!
//! ## Oracle contract
//!
//! The `rattle` binary at [`RATTLE_BIN_ENV`] is the **only reference oracle**
//! for MIR semantics. It is proved safe but **not proved to agree with the
//! semantics** (`rattle: compiler/interpreter/README.md`), and it targets
//! x86-64 only, so a passing sweep is evidence, never a proof and never
//! substitutes for the `IsRunByVm` refinement theorem
//! (`docs/design/trust-model.md` §4).
//!
//! Intended contract (runner pending; current comparison gaps below):
//! For each seed in the sweep:
//! 1. run `$RATTLE_BIN interpret <source_crate> --seed <seed>` and parse
//!    stdout, exit code, and the `faulted: <Fault>` line;
//! 2. lower the same source crate with `rattle-mir-lower`, run the resulting
//!    `.rvm` on `vm-interp` through [`super::run_vector`], collect return
//!    bytes, exit class, host-call trace and logs;
//! 3. compare using [`compare_oracle_and_vm`]:
//!    - **report output**: oracle stdout must equal flattened `VmReport.logs`
//!      byte-for-byte (no untyped hex scrubbing or stdout-vs-return compare;
//!      pointer-address normalization must be explicitly typed/tagged before
//!      it can be used as semantic evidence);
//!    - **exit / fault class**: normal completion vs `faulted: <Fault>`, with
//!      Fault names mapped to [`vm_spec::ErrorCode`] by [`map_rattle_fault`];
//!    - **host trace / post-state**: for stateful programs, the ordered
//!      storage reads/writes/scans, logs and context reads must match in
//!      value terms (see `docs/design/conformance.md` for the canonical event
//!      encoding). Host responses are pinned by both sides using the same
//!      fixture storage/context so only the program's requests are compared.
//!
//! Oracle width restriction: the pinned OpenRattle `interpret` build targets
//! 64-bit; pointer/usize-width-dependent programs are excluded from differential
//! sweeps until a `bits32` target build is pinned (`docs/design/conformance.md`
//! §(b)).
//!
//! Seeds decide "every choice that the semantics leaves open"
//! (`rattle: compiler/interpreter/README.md`), such as allocation addresses and
//! the interleaving schedule (single-threaded here, so only allocation/placement
//! choices); sweeping seeds explores those choices. `vm-interp`'s deterministic
//! arena picks one permitted placement, which is sound by the semantics
//! universal quantification.
//!
//! Current comparison flattens `VmReport.logs` byte-for-byte against oracle
//! stdout and compares `returned <value>` against `VmReport.returned`; oracle
//! trace extraction and post-state comparison remain pending. These are
//! pending evidence, not guarantees.
//!
//! The runner itself is a `todo!` until the `rattle` toolchain build (Phase 0,
//! x86-64 Linux) and `rattle-mir-lower` exist in the workspace.

use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::ExpectedExit;
use vm_spec::ErrorCode;
use vm_types::Gas;

/// Environment variable naming the `rattle` binary to shell out to.
pub const RATTLE_BIN_ENV: &str = "RATTLE_BIN";

/// Environment variable/CLI option controlling `rattle interpret`'s step cap.
/// Evidence: `rattle: compiler/cli/src/arguments.rt` (`--max-interpreted-steps`).
pub const RATTLE_MAX_STEPS_FLAG: &str = "--max-interpreted-steps";

/// One seed sweep configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepConfig {
    /// Path to the `rattle` binary (from `RATTLE_BIN` by default).
    pub rattle_bin: PathBuf,
    /// The Rattle source crate to test (contains `main`).
    pub source_crate: PathBuf,
    /// First seed of the sweep.
    pub seed_start: u64,
    /// Number of seeds (`seed_start .. seed_start + seed_count`).
    pub seed_count: u64,
    /// Optional `--max-interpreted-steps` cap for the oracle.
    pub max_interpreted_steps: Option<u64>,
    /// VM gas budget for both sides (the oracle is not gas-metered, so the
    /// budget must be high enough that the VM run does not die `OutOfGas`).
    pub vm_gas_limit: Gas,
}

/// Oracle fault classification parsed from `rattle interpret`'s output file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultClass {
    /// The interpreter finished a run without a fault.
    Completed,
    /// The interpreter wrote `faulted: <name>` (e.g. `Overflow`) to `--output`.
    Fault(String),
}

/// One parsed `rattle interpret --seed N` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleRun {
    /// Seed passed to the oracle.
    pub seed: u64,
    /// Raw stdout bytes.
    pub stdout: Vec<u8>,
    /// Process exit code (`None` if terminated by signal).
    pub exit_code: Option<i32>,
    /// Parsed fault class.
    pub fault_class: FaultClass,
    /// Parsed return word from the `returned <value>` result-file line.
    pub returned: Option<u64>,
    /// Normalized host-call trace extracted from the oracle's output block
    /// (empty unless the runner/caller attached one).
    pub host_trace: Vec<String>,
}

/// Observable report of the same program on `vm-interp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmReport {
    /// Terminal outcome (`Ok` / `Trap(code)`).
    pub exit: ExpectedExit,
    /// Returned word when the VM halted normally (never discarded).
    pub returned: Option<u64>,
    /// Normalized host-call trace (canonical event strings).
    pub host_trace: Vec<String>,
    /// Emitted log payloads in order; flattened byte-for-byte against oracle
    /// stdout.
    pub logs: Vec<Vec<u8>>,
}

/// A divergence between oracle and VM for one seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Divergence {
    /// Oracle report output differs byte-for-byte from flattened VM logs.
    LogsMismatch {
        oracle: Vec<u8>,
        vm_logs: Vec<Vec<u8>>,
    },
    /// Normal-completion return word differs from `returned <value>`.
    ReturnValueMismatch {
        oracle: Option<u64>,
        vm: Option<u64>,
    },
    /// Fault class and VM exit disagree.
    ExitClassMismatch {
        oracle: FaultClass,
        vm: ExpectedExit,
    },
    /// Oracle result-file verdict and process exit status disagree: a
    /// `Completed` run must exit 0, while a `faulted:` verdict must exit
    /// non-zero. A signal termination (`None`) is never a normal completion.
    OracleExitStatus {
        fault_class: FaultClass,
        exit_code: Option<i32>,
    },
    /// Oracle faulted with a name this harness does not map.
    UnmappedFaultClass { name: String },
    /// Host-call traces differ at index.
    HostTraceMismatch {
        index: usize,
        oracle: String,
        vm: String,
    },
    /// Host-call trace lengths differ.
    HostTraceLength { oracle_len: usize, vm_len: usize },
}

impl fmt::Display for Divergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Divergence::LogsMismatch { oracle, vm_logs } => write!(
                f,
                "report/log mismatch: oracle={:?} vm={:?}",
                String::from_utf8_lossy(oracle),
                vm_logs
                    .iter()
                    .map(|log| String::from_utf8_lossy(log).into_owned())
                    .collect::<Vec<_>>()
            ),
            Divergence::ReturnValueMismatch { oracle, vm } => {
                write!(f, "return value mismatch: oracle={oracle:?} vm={vm:?}")
            }
            Divergence::ExitClassMismatch { oracle, vm } => {
                write!(f, "exit mismatch: oracle={oracle:?} vm={vm:?}")
            }
            Divergence::OracleExitStatus {
                fault_class,
                exit_code,
            } => write!(
                f,
                "oracle exit-status mismatch: verdict={fault_class:?} exit_code={exit_code:?}"
            ),
            Divergence::UnmappedFaultClass { name } => {
                write!(f, "oracle faulted with unmapped class `{name}`")
            }
            Divergence::HostTraceMismatch { index, oracle, vm } => write!(
                f,
                "host trace[{index}] mismatch: oracle=`{oracle}` vm=`{vm}`"
            ),
            Divergence::HostTraceLength { oracle_len, vm_len } => {
                write!(
                    f,
                    "host trace length mismatch: oracle={oracle_len} vm={vm_len}"
                )
            }
        }
    }
}

/// Sweep-level failures (not per-seed divergences).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DifferentialError {
    /// `RATTLE_BIN` is unset or the binary is missing.
    MissingRattleBin,
    /// I/O or process-spawn failure.
    Io(String),
    /// Lowering is not available yet (`rattle-mir-lower` / Phase 0).
    LoweringUnavailable,
    /// The oracle exited with a failure status for this seed.
    OracleFailed { seed: u64, exit_code: Option<i32> },
}

impl fmt::Display for DifferentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DifferentialError::MissingRattleBin => write!(
                f,
                "RATTLE_BIN is not set to a runnable `rattle` binary (see docs/design/conformance.md)"
            ),
            DifferentialError::Io(msg) => write!(f, "io error: {msg}"),
            DifferentialError::LoweringUnavailable => {
                write!(f, "lowering unavailable: needs rattle-mir-lower / Phase 0")
            }
            DifferentialError::OracleFailed { seed, exit_code } => write!(
                f,
                "oracle failed for seed {seed} (exit code {exit_code:?})"
            ),
        }
    }
}

/// Result of one seed in a sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedResult {
    /// Seed exercised.
    pub seed: u64,
    /// Oracle run.
    pub oracle: OracleRun,
    /// VM run, if lowering succeeded.
    pub vm: Option<VmReport>,
    /// Divergences found (empty = agreement).
    pub divergences: Vec<Divergence>,
}

/// Aggregated sweep result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Per-seed results in seed order.
    pub seeds: Vec<SeedResult>,
}

impl SweepReport {
    /// True when every seed agreed.
    pub fn is_clean(&self) -> bool {
        self.seeds.iter().all(|seed| seed.divergences.is_empty())
    }
}

/// Read the `rattle` binary path from `RATTLE_BIN`.
pub fn rattle_bin_from_env() -> Result<PathBuf, DifferentialError> {
    match env::var(RATTLE_BIN_ENV) {
        Ok(value) if !value.is_empty() => Ok(PathBuf::from(value)),
        _ => Err(DifferentialError::MissingRattleBin),
    }
}

/// Build the pinned OpenRattle `rattle interpret` command for one seed.
///
/// OpenRattle 163b039 takes a step, not a source crate:
/// `rattle interpret --crate-name NAME --output FILE [--seed N] [--max-interpreted-steps]`
/// followed by one or more packed MIR files. `--output` is the run-result file
/// (for example `returned 42` or `faulted: DivisionByZero`).
pub fn build_interpret_command(
    rattle_bin: &Path,
    crate_name: &str,
    output: &Path,
    mir_inputs: &[PathBuf],
    seed: u64,
    max_interpreted_steps: Option<u64>,
) -> Command {
    let mut command = Command::new(rattle_bin);
    command.arg("interpret");
    command.arg("--crate-name");
    command.arg(crate_name);
    command.arg("--output");
    command.arg(output);
    command.arg("--seed");
    command.arg(seed.to_string());
    if let Some(max_steps) = max_interpreted_steps {
        command.arg(RATTLE_MAX_STEPS_FLAG);
        command.arg(max_steps.to_string());
    }
    for input in mir_inputs {
        command.arg(input);
    }
    command
}

/// Parse the `--output` run-result file of OpenRattle `rattle interpret`.
///
/// The pinned CLI writes `returned <value>` or `faulted: <Fault>` plus an
/// indented location line to `--output`; stdout carries only the program's own
/// output. `exit_code` remains the process status.
pub fn parse_oracle_output(
    seed: u64,
    exit_code: Option<i32>,
    stdout: &[u8],
    result_file: &[u8],
) -> OracleRun {
    let text = String::from_utf8_lossy(result_file);
    let mut fault_class = FaultClass::Completed;
    let mut returned = None;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("faulted:") {
            fault_class = FaultClass::Fault(rest.trim().to_string());
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("returned ") {
            returned = rest.trim().parse::<u64>().ok();
        }
    }
    if !matches!(fault_class, FaultClass::Completed) {
        returned = None;
    }
    OracleRun {
        seed,
        stdout: stdout.to_vec(),
        exit_code,
        fault_class,
        returned,
        host_trace: Vec::new(),
    }
}

/// True for the seed-invariant 2xx traps that fault-equivalence sweeps may
/// assert across seeds: arithmetic faults (`Overflow`, `DivisionByZero`,
/// `ShiftOutOfRange`) and every `AbortKind` trap (`200`..=`204`). Allocation/
/// placement-dependent or control-flow faults (`Unreachable`, `MissingReturn`)
/// are not seed-invariant sweep assertions.
pub fn is_seed_invariant_fault(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::Overflow
            | ErrorCode::DivisionByZero
            | ErrorCode::ShiftOutOfRange
            | ErrorCode::StackOverflow
            | ErrorCode::HeapOverflow
            | ErrorCode::TypeOverflow
            | ErrorCode::TableOverflow
            | ErrorCode::UserAbort
    )
}

/// Whether an oracle fault name maps to a seed-invariant 2xx trap.
pub fn is_seed_invariant_oracle_fault(name: &str) -> bool {
    map_rattle_fault(name).is_some_and(is_seed_invariant_fault)
}

/// Map a Rattle `Fault` name (as printed by `rattle interpret`) to the VM's
/// [`ErrorCode`]. Unknown names are reported as `None` (a divergence, not a
/// silent pass). Fault names follow `rattle: compiler/interpreter/README.md`
/// and `rattle: compiler/interpreter/src/language/operators.rt` (`Fault`).
pub fn map_rattle_fault(name: &str) -> Option<ErrorCode> {
    match name.trim() {
        "Overflow" => Some(ErrorCode::Overflow),
        "DivisionByZero" => Some(ErrorCode::DivisionByZero),
        "ShiftOutOfRange" => Some(ErrorCode::ShiftOutOfRange),
        "MissingReturn" => Some(ErrorCode::MissingReturn),
        "Unreachable" => Some(ErrorCode::Unreachable),
        "StackOverflow" => Some(ErrorCode::StackOverflow),
        "HeapOverflow" => Some(ErrorCode::HeapOverflow),
        "TypeOverflow" => Some(ErrorCode::TypeOverflow),
        "TableOverflow" => Some(ErrorCode::TableOverflow),
        "UserAbort" => Some(ErrorCode::UserAbort),
        _ => None,
    }
}

/// True when the structured `--output` verdict agrees with the oracle process
/// exit status: normal completion requires exit `0`; a `faulted:` verdict
/// requires a non-zero exit status (a signal termination is also a mismatch).
pub fn oracle_exit_status_matches(fault_class: &FaultClass, exit_code: Option<i32>) -> bool {
    match fault_class {
        FaultClass::Completed => exit_code == Some(0),
        FaultClass::Fault(_) => matches!(exit_code, Some(code) if code != 0),
    }
}

/// Compare one oracle run with the VM report for the same seed.
///
/// Contract summary:
/// - oracle stdout must equal flattened `VmReport.logs` byte-for-byte (no
///   untyped hex scrubbing or stdout-vs-return comparison);
/// - the `--output` verdict must agree with the process exit status (see
///   [`oracle_exit_status_matches`]);
/// - `Completed` must pair with `ExpectedExit::Ok`; `Fault(name)` must map via
///   [`map_rattle_fault`] to exactly the VM trap code;
/// - host-event traces must match element-wise, byte-for-byte.
pub fn compare_oracle_and_vm(oracle: &OracleRun, vm: &VmReport) -> Vec<Divergence> {
    let mut divergences: Vec<Divergence> = Vec::new();

    if !oracle_exit_status_matches(&oracle.fault_class, oracle.exit_code) {
        divergences.push(Divergence::OracleExitStatus {
            fault_class: oracle.fault_class.clone(),
            exit_code: oracle.exit_code,
        });
    }

    let mut vm_logs = Vec::new();
    for log in vm.logs.iter() {
        vm_logs.extend_from_slice(log);
    }
    if oracle.stdout != vm_logs {
        divergences.push(Divergence::LogsMismatch {
            oracle: oracle.stdout.clone(),
            vm_logs: vm.logs.clone(),
        });
    }

    match (&oracle.fault_class, vm.exit) {
        (FaultClass::Completed, ExpectedExit::Ok) => {}
        (FaultClass::Fault(name), ExpectedExit::Trap(code)) => match map_rattle_fault(name) {
            Some(mapped) if mapped == code => {}
            Some(_) => divergences.push(Divergence::ExitClassMismatch {
                oracle: oracle.fault_class.clone(),
                vm: vm.exit,
            }),
            None => divergences.push(Divergence::UnmappedFaultClass { name: name.clone() }),
        },
        _ => divergences.push(Divergence::ExitClassMismatch {
            oracle: oracle.fault_class.clone(),
            vm: vm.exit,
        }),
    }
    if matches!(
        (&oracle.fault_class, vm.exit),
        (FaultClass::Completed, ExpectedExit::Ok)
    ) && oracle.returned != vm.returned
    {
        divergences.push(Divergence::ReturnValueMismatch {
            oracle: oracle.returned,
            vm: vm.returned,
        });
    }

    // Host trace is placed in the oracle stdout under a canonical block when
    // the source crate prints it; the runner's trace extraction is part of the
    // `todo!` below. Here we compare any trace the caller attached.
    if oracle.host_trace.is_empty() && vm.host_trace.is_empty() {
        // no trace to compare
    } else {
        if oracle.host_trace.len() != vm.host_trace.len() {
            divergences.push(Divergence::HostTraceLength {
                oracle_len: oracle.host_trace.len(),
                vm_len: vm.host_trace.len(),
            });
        }
        for (index, (oracle_event, vm_event)) in oracle
            .host_trace
            .iter()
            .zip(vm.host_trace.iter())
            .enumerate()
        {
            if oracle_event != vm_event {
                divergences.push(Divergence::HostTraceMismatch {
                    index,
                    oracle: oracle_event.clone(),
                    vm: vm_event.clone(),
                });
            }
        }
    }

    divergences
}

/// Lower the Rattle source crate to `.rvm` bytecode for the VM side.
///
/// Depends on `rattle-mir-lower` and the Phase 0 `rattle bodies` pipeline
/// (`docs/roadmap.md` Phase 0/1), neither of which exists yet.
pub fn lower_source_for_vm(_source_crate: &Path) -> Result<Vec<u8>, DifferentialError> {
    todo!("SPEC: conformance.md (b) — lower source crate via rattle bodies + rattle-mir-lower (Phase 0/1)")
}

/// Run the full seed sweep and compare oracle vs VM for every seed.
///
/// Needs the `rattle` toolchain (x86-64 Linux, Phase 0 build) and
/// `rattle-mir-lower`; see `docs/design/conformance.md` §(b).
pub fn run_seed_sweep(config: &SweepConfig) -> Result<SweepReport, DifferentialError> {
    let _ = config;
    todo!("SPEC: conformance.md (b) — run rattle interpret per seed via RATTLE_BIN, lower, run vm-interp, compare_oracle_and_vm")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn args(command: &Command) -> Vec<String> {
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    fn expected(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_string()).collect()
    }

    #[test]
    fn interpret_command_uses_openrattle_mir_cli() {
        let command = build_interpret_command(
            Path::new("/nix/store/rattle/bin/rattle"),
            "app",
            Path::new("/tmp/app.result"),
            &[
                PathBuf::from("/tmp/core.rtm"),
                PathBuf::from("/tmp/app.rtm"),
            ],
            7,
            Some(1_000_000),
        );
        assert_eq!(
            command.get_program(),
            OsStr::new("/nix/store/rattle/bin/rattle")
        );
        assert_eq!(
            args(&command),
            expected(&[
                "interpret",
                "--crate-name",
                "app",
                "--output",
                "/tmp/app.result",
                "--seed",
                "7",
                "--max-interpreted-steps",
                "1000000",
                "/tmp/core.rtm",
                "/tmp/app.rtm"
            ])
        );
    }

    #[test]
    fn interpret_command_omits_step_limit_by_default() {
        let command = build_interpret_command(
            Path::new("/tmp/rattle"),
            "app",
            Path::new("/tmp/app.result"),
            &[PathBuf::from("/tmp/app.rtm")],
            0,
            None,
        );
        assert_eq!(
            args(&command),
            expected(&[
                "interpret",
                "--crate-name",
                "app",
                "--output",
                "/tmp/app.result",
                "--seed",
                "0",
                "/tmp/app.rtm"
            ])
        );
    }

    #[test]
    fn parse_oracle_output_uses_result_file_not_stdout() {
        let run = parse_oracle_output(3, Some(0), b"faulted: StaleStdout\n", b"returned 42\n");
        assert_eq!(run.stdout, b"faulted: StaleStdout\n");
        assert_eq!(run.exit_code, Some(0));
        assert_eq!(run.fault_class, FaultClass::Completed);
        assert_eq!(run.returned, Some(42));
    }

    #[test]
    fn seed_invariant_faults_are_exactly_arithmetic_and_abort_kinds() {
        for code in [
            ErrorCode::StackOverflow,
            ErrorCode::HeapOverflow,
            ErrorCode::TypeOverflow,
            ErrorCode::TableOverflow,
            ErrorCode::UserAbort,
            ErrorCode::DivisionByZero,
            ErrorCode::Overflow,
            ErrorCode::ShiftOutOfRange,
        ] {
            assert!(
                is_seed_invariant_fault(code),
                "{code:?} should be invariant"
            );
        }
        for code in [
            ErrorCode::Unreachable,
            ErrorCode::MissingReturn,
            ErrorCode::OutOfGas,
            ErrorCode::BadSyscallArgument,
        ] {
            assert!(!is_seed_invariant_fault(code), "{code:?} is not invariant");
        }
        assert!(is_seed_invariant_oracle_fault("Overflow"));
        assert!(is_seed_invariant_oracle_fault("UserAbort"));
        assert!(!is_seed_invariant_oracle_fault("Unreachable"));
        assert!(!is_seed_invariant_oracle_fault("MissingReturn"));
        assert!(!is_seed_invariant_oracle_fault("NotAFault"));
    }

    #[test]
    fn compare_checks_oracle_stdout_against_flattened_vm_logs() {
        let oracle = OracleRun {
            seed: 0,
            stdout: b"hello".to_vec(),
            exit_code: Some(0),
            fault_class: FaultClass::Completed,
            returned: Some(7),
            host_trace: Vec::new(),
        };
        let vm = VmReport {
            exit: ExpectedExit::Ok,
            returned: Some(7),
            host_trace: Vec::new(),
            logs: vec![b"hel".to_vec(), b"lo".to_vec()],
        };
        assert!(compare_oracle_and_vm(&oracle, &vm).is_empty());

        let mismatch = VmReport {
            exit: ExpectedExit::Ok,
            returned: Some(7),
            host_trace: Vec::new(),
            logs: vec![b"bye".to_vec()],
        };
        let divergences = compare_oracle_and_vm(&oracle, &mismatch);
        assert_eq!(divergences.len(), 1);
        assert_eq!(
            divergences[0],
            Divergence::LogsMismatch {
                oracle: b"hello".to_vec(),
                vm_logs: vec![b"bye".to_vec()],
            }
        );

        let wrong_return = VmReport {
            exit: ExpectedExit::Ok,
            returned: Some(0),
            host_trace: Vec::new(),
            logs: vec![b"hel".to_vec(), b"lo".to_vec()],
        };
        let divergences = compare_oracle_and_vm(&oracle, &wrong_return);
        assert_eq!(
            divergences,
            vec![Divergence::ReturnValueMismatch {
                oracle: Some(7),
                vm: Some(0),
            }]
        );
    }

    #[test]
    fn parse_oracle_output_reads_fault_from_result_file() {
        let run = parse_oracle_output(
            3,
            Some(1),
            b"",
            b"faulted: DivisionByZero\n  thread 0, in app::main at [1]: an assignment\n",
        );
        assert_eq!(
            run.fault_class,
            FaultClass::Fault("DivisionByZero".to_string())
        );
        assert_eq!(run.exit_code, Some(1));
        assert_eq!(run.returned, None);
        assert!(oracle_exit_status_matches(&run.fault_class, run.exit_code));
        assert!(!oracle_exit_status_matches(&run.fault_class, Some(0)));
        assert!(!oracle_exit_status_matches(&FaultClass::Completed, Some(1)));
        assert!(oracle_exit_status_matches(&FaultClass::Completed, Some(0)));
    }

    #[test]
    fn compare_requires_structured_verdict_to_match_exit_status() {
        let oracle = OracleRun {
            seed: 4,
            stdout: Vec::new(),
            exit_code: Some(0),
            fault_class: FaultClass::Fault("DivisionByZero".to_string()),
            returned: None,
            host_trace: Vec::new(),
        };
        let vm = VmReport {
            exit: ExpectedExit::Trap(ErrorCode::DivisionByZero),
            returned: None,
            host_trace: Vec::new(),
            logs: Vec::new(),
        };
        let divergences = compare_oracle_and_vm(&oracle, &vm);
        assert_eq!(
            divergences,
            vec![Divergence::OracleExitStatus {
                fault_class: FaultClass::Fault("DivisionByZero".to_string()),
                exit_code: Some(0),
            }]
        );
    }
}
