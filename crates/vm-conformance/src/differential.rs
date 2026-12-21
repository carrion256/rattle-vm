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
//!    - **stdout**: exact bytes after [`normalize_stdout`] (the reference
//!      interpreter picks random allocation addresses from the seed —
//!      `rattle: compiler/interpreter/README.md` "A new block goes at a random
//!      address" — and `rattle: logic/semantics/README.md` says proofs
//!      quantify over every placement). The current untyped heuristic also
//!      masks integers and storage bytes; it is not sound semantic comparison);
//!    - **exit / fault class**: normal completion vs `faulted: <Fault>`, with
//!      Fault names mapped to [`vm_spec::ErrorCode`] by [`map_rattle_fault`];
//!    - **host trace / post-state**: for stateful programs, the ordered
//!      storage reads/writes/scans, logs and context reads must match in
//!      value terms (see `docs/design/conformance.md` for the canonical event
//!      encoding). Host responses are pinned by both sides using the same
//!      fixture storage/context so only the program's requests are compared.
//!
//! Seeds decide "every choice that the semantics leaves open"
//! (`rattle: compiler/interpreter/README.md`), such as allocation addresses and
//! the interleaving schedule (single-threaded here, so only allocation/placement
//! choices); sweeping seeds explores those choices. `vm-interp`'s deterministic
//! arena picks one permitted placement, which is sound by the semantics
//! universal quantification.
//!
//! Current comparison ignores `VmReport.logs` and has no oracle trace
//! extraction or post-state comparison. Return values are discarded by
//! `run_vector`'s classification. These are pending evidence, not guarantees.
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
    /// Normalized host-call trace extracted from the oracle's output block
    /// (empty unless the runner/caller attached one).
    pub host_trace: Vec<String>,
}

/// Observable report of the same program on `vm-interp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmReport {
    /// Program output bytes written to the expected output channel.
    pub stdout: Vec<u8>,
    /// Terminal outcome (`Ok` / `Trap(code)`).
    pub exit: ExpectedExit,
    /// Normalized host-call trace (canonical event strings).
    pub host_trace: Vec<String>,
    /// Emitted logs in order.
    pub logs: Vec<Vec<u8>>,
}

/// A divergence between oracle and VM for one seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Divergence {
    /// Stdout bytes differ after address normalization.
    StdoutMismatch { oracle: Vec<u8>, vm: Vec<u8> },
    /// Fault class and VM exit disagree.
    ExitClassMismatch {
        oracle: FaultClass,
        vm: ExpectedExit,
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
            Divergence::StdoutMismatch { oracle, vm } => write!(
                f,
                "stdout mismatch: oracle={:?} vm={:?}",
                String::from_utf8_lossy(oracle),
                String::from_utf8_lossy(vm)
            ),
            Divergence::ExitClassMismatch { oracle, vm } => {
                write!(f, "exit mismatch: oracle={oracle:?} vm={vm:?}")
            }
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
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("faulted:") {
            fault_class = FaultClass::Fault(rest.trim().to_string());
            break;
        }
    }
    OracleRun {
        seed,
        stdout: stdout.to_vec(),
        exit_code,
        fault_class,
        host_trace: Vec::new(),
    }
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

/// Normalize hex addresses in output bytes.
///
/// The reference interpreter chooses block addresses at random per seed
/// (`rattle: compiler/interpreter/README.md`: "A new block goes at a random
/// address"), while the VM has a deterministic arena. The MIR semantics
/// quantifies over all placements (`rattle: logic/semantics/README.md`).
/// This unfinished heuristic folds runs of `0x` plus at least 8 hex digits
/// to `<addr>` without type information, including integer values and storage
/// bytes. It can hide semantic disagreements. Before using differential
/// results as semantic evidence, normalize only explicitly tagged pointer
/// fields and compare semantic bytes unchanged (conformance.md §(b)).
pub fn normalize_stdout(input: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut index = 0usize;
    while index < input.len() {
        if input[index] == b'0'
            && index + 1 < input.len()
            && (input[index + 1] == b'x' || input[index + 1] == b'X')
        {
            let mut end = index + 2;
            while end < input.len() && input[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - (index + 2) >= 8 {
                out.extend_from_slice(b"<addr>");
                index = end;
                continue;
            }
        }
        out.push(input[index]);
        index += 1;
    }
    out
}

fn normalize_event(event: &str) -> String {
    String::from_utf8_lossy(&normalize_stdout(event.as_bytes())).into_owned()
}

/// Compare one oracle run with the VM report for the same seed.
///
/// Contract summary:
/// - stdout after address normalization must be byte-identical;
/// - `Completed` must pair with `ExpectedExit::Ok`; `Fault(name)` must map via
///   [`map_rattle_fault`] to exactly the VM trap code;
/// - host-event traces must match element-wise after normalization.
pub fn compare_oracle_and_vm(oracle: &OracleRun, vm: &VmReport) -> Vec<Divergence> {
    let mut divergences: Vec<Divergence> = Vec::new();

    let oracle_stdout = normalize_stdout(&oracle.stdout);
    let vm_stdout = normalize_stdout(&vm.stdout);
    if oracle_stdout != vm_stdout {
        divergences.push(Divergence::StdoutMismatch {
            oracle: oracle_stdout,
            vm: vm_stdout,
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
            let left = normalize_event(oracle_event);
            let right = normalize_event(vm_event);
            if left != right {
                divergences.push(Divergence::HostTraceMismatch {
                    index,
                    oracle: left,
                    vm: right,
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
    }

    #[test]
    fn parse_oracle_output_reads_fault_from_result_file() {
        let run = parse_oracle_output(
            3,
            Some(0),
            b"",
            b"faulted: DivisionByZero\n  thread 0, in app::main at [1]: an assignment\n",
        );
        assert_eq!(
            run.fault_class,
            FaultClass::Fault("DivisionByZero".to_string())
        );
        assert_eq!(run.exit_code, Some(0));
    }
}
