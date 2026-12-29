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
//! Contract (runner and channel trace comparison implemented):
//! For each seed in the sweep:
//! 1. run `$RATTLE_BIN interpret --crate-name NAME --output FILE --seed N ...`
//!    on `rattle mir` output and parse stdout, stderr, exit code, and the
//!    output verdict;
//! 2. lower the same packed MIR (via `rattle bodies` for a source crate) with
//!    `rattle-mir-lower`, run the `.rvm` on `vm-interp` through
//!    [`super::run_vector`], collect return bytes, exit class, host-call trace
//!    and logs;
//! 3. compare using [`compare_oracle_and_vm`]:
//!    - **report output**: the oracle's populated program-output stream must equal
//!      flattened `VmReport.logs`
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
//! Rattle `report` writes stderr. The comparison also emits typed `stdout:` /
//! `stderr:` hex channel events for the host trace, while retaining non-report
//! VM syscall events. Rattle's CLI exposes no storage/context fixture or
//! post-state snapshot, so storage post-state cannot be inferred from this
//! stream comparison. Each subprocess is bounded to 30 s and timed out process
//! groups are killed (`CASE TIMEOUT: ...`).

use std::env;
use std::fmt;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use rattle_mir_lower::{decode_file_bytes, lower, LoweredProgram};

use super::corpus::{DEFAULT_MAX_STEPS, DEFAULT_MEMORY_SIZE};
use super::{ConformanceVector, ExpectedExit, SyscallStrategy};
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
    /// Raw `write(1)` stdout bytes.
    pub stdout: Vec<u8>,
    /// Raw `report` stderr bytes (the Rattle `report` channel).
    pub stderr: Vec<u8>,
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
    /// The oracle wrote bytes on unsupported stdout instead of the report channel.
    UnexpectedOracleStdout { stdout: Vec<u8> },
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
            Divergence::UnexpectedOracleStdout { stdout } => write!(
                f,
                "oracle wrote unsupported stdout bytes: {:?}",
                String::from_utf8_lossy(stdout)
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
    /// MIR generation or lowering failed.
    LoweringFailed(String),
    /// A bounded subprocess did not exit before its deadline.
    Timeout { operation: String, timeout_ms: u64 },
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
            DifferentialError::LoweringFailed(message) => {
                write!(f, "MIR generation/lowering failed: {message}")
            }
            DifferentialError::Timeout { operation, timeout_ms } => {
                write!(f, "CASE TIMEOUT: {operation} after {timeout_ms} ms")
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
fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn parse_oracle_output(
    seed: u64,
    exit_code: Option<i32>,
    stdout: &[u8],
    result_file: &[u8],
) -> OracleRun {
    parse_oracle_process(seed, exit_code, stdout, &[], result_file)
}

/// Parse one real Rattle interpreter invocation, including its `report` stderr
/// channel. The result-file verdict, not the process's text output, is the
/// authority for completion/fault and the returned word.
pub fn parse_oracle_process(
    seed: u64,
    exit_code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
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
    if matches!(fault_class, FaultClass::Completed) && returned.is_none() {
        fault_class = FaultClass::Fault("malformed result file".to_string());
    }
    if !matches!(fault_class, FaultClass::Completed) {
        returned = None;
    }
    OracleRun {
        seed,
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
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
        // A real Rattle fault also yields exit 0: `interpret` writes the
        // `faulted:` verdict successfully; only a CLI/process error is nonzero.
        FaultClass::Completed | FaultClass::Fault(_) => exit_code == Some(0),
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
    if !oracle.stdout.is_empty() {
        divergences.push(Divergence::UnexpectedOracleStdout {
            stdout: oracle.stdout.clone(),
        });
    }
    if oracle.stderr != vm_logs {
        divergences.push(Divergence::LogsMismatch {
            oracle: oracle.stderr.clone(),
            vm_logs: vm.logs.clone(),
        });
    }

    let mut unmapped_fault = false;
    if let FaultClass::Fault(name) = &oracle.fault_class {
        if map_rattle_fault(name).is_none() {
            unmapped_fault = true;
            divergences.push(Divergence::UnmappedFaultClass { name: name.clone() });
        }
    }
    match (&oracle.fault_class, vm.exit) {
        (FaultClass::Completed, ExpectedExit::Ok) => {}
        (FaultClass::Fault(name), ExpectedExit::Trap(code)) => match map_rattle_fault(name) {
            Some(mapped) if mapped == code => {}
            Some(_) => divergences.push(Divergence::ExitClassMismatch {
                oracle: oracle.fault_class.clone(),
                vm: vm.exit,
            }),
            None => {}
        },
        _ if !unmapped_fault => divergences.push(Divergence::ExitClassMismatch {
            oracle: oracle.fault_class.clone(),
            vm: vm.exit,
        }),
        _ => {}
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

    divergences
}

/// Hard wall-clock bound for each compiler/interpreter subprocess (30 s).
const ORACLE_PROCESS_TIMEOUT: Duration = Duration::from_secs(30);
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(5);

#[derive(Debug)]
struct WorkDir {
    path: PathBuf,
}

impl WorkDir {
    fn new() -> Result<Self, DifferentialError> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        for _ in 0..128 {
            let id = NEXT_ID.fetch_add(1, AtomicOrdering::Relaxed);
            let path =
                env::temp_dir().join(format!("rattle-vm-conformance-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(WorkDir { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(DifferentialError::Io(error.to_string())),
            }
        }
        Err(DifferentialError::Io(
            "could not allocate a unique differential work directory".to_string(),
        ))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
struct ProcessOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Run a command with a hard deadline. `setsid` gives the child its own
/// process group; timeout kills `-<pid>` (the whole group), not just the shell.
fn run_bounded(
    command: Command,
    stdout_path: &Path,
    stderr_path: &Path,
    operation: String,
    timeout: Duration,
) -> Result<ProcessOutput, DifferentialError> {
    let program = command.get_program().to_os_string();
    let arguments: Vec<_> = command.get_args().map(|arg| arg.to_os_string()).collect();
    let mut session = Command::new("setsid");
    session.arg(program).args(arguments);
    session
        .stdout(Stdio::from(File::create(stdout_path).map_err(io_error)?))
        .stderr(Stdio::from(File::create(stderr_path).map_err(io_error)?));
    let mut child = session.spawn().map_err(io_error)?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(ProcessOutput {
                    status,
                    stdout: fs::read(stdout_path).map_err(io_error)?,
                    stderr: fs::read(stderr_path).map_err(io_error)?,
                });
            }
            Ok(None) => {}
            Err(error) => {
                terminate_process_group(&mut child);
                return Err(DifferentialError::Io(error.to_string()));
            }
        }
        if start.elapsed() >= timeout {
            terminate_process_group(&mut child);
            return Err(DifferentialError::Timeout {
                operation,
                timeout_ms: timeout.as_millis() as u64,
            });
        }
        std::thread::sleep(PROCESS_POLL_INTERVAL);
    }
}

fn terminate_process_group(child: &mut std::process::Child) {
    let group = format!("-{}", child.id());
    let _ = Command::new("kill")
        .arg("-KILL")
        .arg("--")
        .arg(group)
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

fn io_error(error: std::io::Error) -> DifferentialError {
    DifferentialError::Io(error.to_string())
}

#[derive(Debug)]
struct PreparedSource {
    mir_input: PathBuf,
    lowered: LoweredProgram,
    entry_fn: u32,
    entry_param_count: u32,
}

fn source_crate_name(source_crate: &Path) -> String {
    source_crate
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "main".to_string())
}

fn prepare_source(
    source_crate: &Path,
    rattle_bin: &Path,
    workdir: &WorkDir,
) -> Result<PreparedSource, DifferentialError> {
    let crate_name = source_crate_name(source_crate);
    let packed = fs::read(source_crate)
        .ok()
        .filter(|bytes| bytes.starts_with(b"rattle "));
    let source_root = if source_crate.is_dir() {
        let candidate = source_crate.join("src/main.rt");
        if candidate.is_file() {
            candidate
        } else {
            source_crate.to_path_buf()
        }
    } else {
        source_crate.to_path_buf()
    };
    let (mir_input, lower_bytes) = if let Some(bytes) = packed {
        (source_crate.to_path_buf(), bytes)
    } else {
        // The two CLIs consume different formats: `bodies` is the v1 lowerer
        // fallback, while `interpret` requires Kind::Mir's `(Unit, Foreign)`.
        let lower_input = workdir.path.join("source.bodies");
        let mut bodies = Command::new(rattle_bin);
        bodies
            .arg("bodies")
            .arg(&source_root)
            .arg("--crate-name")
            .arg(&crate_name)
            .arg("--output")
            .arg(&lower_input);
        let output = run_bounded(
            bodies,
            &workdir.path.join("bodies.stdout"),
            &workdir.path.join("bodies.stderr"),
            "rattle bodies".to_string(),
            ORACLE_PROCESS_TIMEOUT,
        )?;
        if !output.status.success() {
            return Err(DifferentialError::LoweringFailed(format!(
                "rattle bodies exited {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        let lower_bytes = fs::read(&lower_input).map_err(io_error)?;
        let mir_input = workdir.path.join("oracle.mir");
        let mut mir = Command::new(rattle_bin);
        mir.arg("mir")
            .arg(&source_root)
            .arg("--crate-name")
            .arg(&crate_name)
            .arg("--output")
            .arg(&mir_input);
        let output = run_bounded(
            mir,
            &workdir.path.join("mir.stdout"),
            &workdir.path.join("mir.stderr"),
            "rattle mir".to_string(),
            ORACLE_PROCESS_TIMEOUT,
        )?;
        if !output.status.success() {
            return Err(DifferentialError::LoweringFailed(format!(
                "rattle mir exited {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        if fs::metadata(&mir_input).is_err() {
            return Err(DifferentialError::LoweringFailed(
                "rattle mir did not write its oracle input".to_string(),
            ));
        }
        (mir_input, lower_bytes)
    };
    let mut program = decode_file_bytes(&lower_bytes)
        .map_err(|error| DifferentialError::LoweringFailed(error.to_string()))?;
    if program.roots.is_empty() {
        // `rattle bodies` carries no roots; the differential sweep explicitly
        // requests the same source-crate `main` that `rattle interpret` runs.
        let mut roots: Vec<_> = program
            .functions
            .iter()
            .filter(|function| function.name.rsplit("::").next() == Some("main"))
            .map(|function| function.id)
            .collect();
        roots.sort_unstable();
        roots.dedup();
        if roots.len() != 1 {
            return Err(DifferentialError::LoweringFailed(format!(
                "expected exactly one source `main` entry, found {}",
                roots.len()
            )));
        }
        program.roots = roots;
    }
    let lowered =
        lower(&program).map_err(|error| DifferentialError::LoweringFailed(error.to_string()))?;
    let entry_fn = lowered.entry_points.first().copied().ok_or_else(|| {
        DifferentialError::LoweringFailed("lowered program has no entry point".to_string())
    })?;
    let entry_param_count = lowered
        .image
        .functions
        .get(entry_fn as usize)
        .map(|function| function.param_count)
        .ok_or_else(|| {
            DifferentialError::LoweringFailed("entry function index is out of range".to_string())
        })?;
    Ok(PreparedSource {
        mir_input,
        lowered,
        entry_fn,
        entry_param_count,
    })
}

/// Lower the Rattle source crate to `.rvm` bytecode for the VM side.
///
/// Source directories are exported with `rattle bodies ROOT --crate-name NAME
/// --output FILE`; an existing packed `mir`/`bodies` file is accepted directly.
pub fn lower_source_for_vm(source_crate: &Path) -> Result<Vec<u8>, DifferentialError> {
    let rattle_bin = rattle_bin_from_env()?;
    let workdir = WorkDir::new()?;
    let prepared = prepare_source(source_crate, &rattle_bin, &workdir)?;
    Ok(prepared.lowered.encode())
}

/// Run the full seed sweep and compare oracle vs VM for every seed.
pub fn run_seed_sweep(config: &SweepConfig) -> Result<SweepReport, DifferentialError> {
    if !config.rattle_bin.is_file() {
        return Err(DifferentialError::MissingRattleBin);
    }
    if config.source_crate.is_file() {
        return Err(DifferentialError::LoweringFailed(
            "real interpret requires a source crate, not a packed MIR/bodies file".to_string(),
        ));
    }
    let workdir = WorkDir::new()?;
    let prepared = prepare_source(&config.source_crate, &config.rattle_bin, &workdir)?;
    if prepared.entry_fn != 0 && prepared.entry_param_count != 0 && prepared.entry_param_count != 2
    {
        return Err(DifferentialError::LoweringFailed(format!(
            "entry function {} does not have the raw-bytes (ptr, len) signature",
            prepared.entry_fn
        )));
    }
    let bytecode = prepared.lowered.encode();
    let crate_name = source_crate_name(&config.source_crate);
    let raw_input = (prepared.entry_param_count > 0).then(Vec::new);
    let mut seeds = Vec::new();
    for offset in 0..config.seed_count {
        let seed = config
            .seed_start
            .checked_add(offset)
            .ok_or_else(|| DifferentialError::Io("seed range overflows u64".to_string()))?;
        let result_path = workdir.path.join(format!("oracle-{seed}.result"));
        let command = build_interpret_command(
            &config.rattle_bin,
            &crate_name,
            &result_path,
            std::slice::from_ref(&prepared.mir_input),
            seed,
            config.max_interpreted_steps,
        );
        let output = run_bounded(
            command,
            &workdir.path.join(format!("oracle-{seed}.stdout")),
            &workdir.path.join(format!("oracle-{seed}.stderr")),
            format!("rattle interpret seed {seed}"),
            ORACLE_PROCESS_TIMEOUT,
        )?;
        let result_file = fs::read(&result_path).map_err(io_error)?;
        let mut oracle = parse_oracle_process(
            seed,
            output.status.code(),
            &output.stdout,
            &output.stderr,
            &result_file,
        );
        if !output.stdout.is_empty() {
            oracle
                .host_trace
                .push(format!("stdout:{}", hex_bytes(&output.stdout)));
        }
        if !output.stderr.is_empty() {
            oracle
                .host_trace
                .push(format!("stderr:{}", hex_bytes(&output.stderr)));
        }
        let vector = ConformanceVector {
            name: "differential",
            bytecode: bytecode.clone(),
            initial_memory_size: DEFAULT_MEMORY_SIZE,
            gas_limit: config.vm_gas_limit,
            max_steps: config.max_interpreted_steps.unwrap_or(DEFAULT_MAX_STEPS),
            syscall_strategy: SyscallStrategy::DeterministicTestHost,
            expected_exit: ExpectedExit::Ok,
            expected_gas_remaining: None,
            expected_return: None,
            expected_logs: Vec::new(),
            expected_host_events: Vec::new(),
            entry_fn: prepared.entry_fn,
            raw_input: raw_input.clone(),
        };
        let run = super::run_vector(&vector).map_err(|error| {
            DifferentialError::LoweringFailed(format!("vm seed {seed}: {error}"))
        })?;
        let mut flattened_logs = Vec::new();
        for log in run.logs.iter() {
            flattened_logs.extend_from_slice(log);
        }
        let mut host_trace = Vec::new();
        if !flattened_logs.is_empty() {
            host_trace.push(format!("stderr:{}", hex_bytes(&flattened_logs)));
        }
        for call in run.syscalls.iter().filter(|call| call.id != 6) {
            let arguments = call
                .args
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            host_trace.push(format!("syscall {}({arguments})", call.id));
        }
        let vm = VmReport {
            exit: run.exit,
            returned: run.returned,
            host_trace,
            logs: run.logs,
        };
        seeds.push(SeedResult {
            seed,
            divergences: compare_oracle_and_vm(&oracle, &vm),
            oracle,
            vm: Some(vm),
        });
    }
    Ok(SweepReport { seeds })
}

#[cfg(test)]
mod blue_history;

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
    fn compare_checks_oracle_report_stderr_against_flattened_vm_logs() {
        let oracle = OracleRun {
            seed: 0,
            stdout: Vec::new(),
            stderr: b"hello".to_vec(),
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

        let unsupported_stdout = OracleRun {
            seed: 0,
            stdout: b"hello".to_vec(),
            stderr: b"hello".to_vec(),
            exit_code: Some(0),
            fault_class: FaultClass::Completed,
            returned: Some(7),
            host_trace: Vec::new(),
        };
        assert_eq!(
            compare_oracle_and_vm(&unsupported_stdout, &vm),
            vec![Divergence::UnexpectedOracleStdout {
                stdout: b"hello".to_vec(),
            }]
        );
    }

    #[test]
    fn compare_matches_normalized_report_host_trace() {
        let oracle = OracleRun {
            seed: 1,
            stdout: Vec::new(),
            stderr: b"hello".to_vec(),
            exit_code: Some(0),
            fault_class: FaultClass::Completed,
            returned: Some(7),
            host_trace: vec!["stderr:68656c6c6f".to_string()],
        };
        let vm = VmReport {
            exit: ExpectedExit::Ok,
            returned: Some(7),
            host_trace: vec!["stderr:68656c6c6f".to_string()],
            logs: vec![b"hel".to_vec(), b"lo".to_vec()],
        };
        assert!(compare_oracle_and_vm(&oracle, &vm).is_empty());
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
        assert_eq!(run.returned, None);
        assert!(oracle_exit_status_matches(&run.fault_class, run.exit_code));
        assert!(!oracle_exit_status_matches(&run.fault_class, Some(1)));
        assert!(!oracle_exit_status_matches(&FaultClass::Completed, Some(1)));
        assert!(oracle_exit_status_matches(&FaultClass::Completed, Some(0)));
        assert!(!oracle_exit_status_matches(&FaultClass::Completed, None));
    }

    #[test]
    fn compare_accepts_fault_exit_zero_and_rejects_completed_nonzero() {
        let oracle = OracleRun {
            seed: 4,
            stdout: Vec::new(),
            stderr: Vec::new(),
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
        assert!(compare_oracle_and_vm(&oracle, &vm).is_empty());

        let completed = OracleRun {
            seed: 4,
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit_code: Some(1),
            fault_class: FaultClass::Completed,
            returned: Some(42),
            host_trace: Vec::new(),
        };
        let vm = VmReport {
            exit: ExpectedExit::Ok,
            returned: Some(42),
            host_trace: Vec::new(),
            logs: Vec::new(),
        };
        assert_eq!(
            compare_oracle_and_vm(&completed, &vm),
            vec![Divergence::OracleExitStatus {
                fault_class: FaultClass::Completed,
                exit_code: Some(1),
            }]
        );
    }

    #[test]
    fn parse_oracle_process_captures_report_stderr_and_channel_trace() {
        let run = parse_oracle_process(2, Some(0), b"", b"hello", b"returned 7\n");
        assert_eq!(run.stdout, Vec::<u8>::new());
        assert_eq!(run.stderr, b"hello");
        assert_eq!(hex_bytes(&run.stderr), "68656c6c6f");

        let malformed = parse_oracle_process(2, Some(0), b"", b"", b"");
        assert_eq!(
            malformed.fault_class,
            FaultClass::Fault("malformed result file".to_string())
        );
        let vm = VmReport {
            exit: ExpectedExit::Ok,
            returned: None,
            host_trace: Vec::new(),
            logs: Vec::new(),
        };
        assert!(compare_oracle_and_vm(&malformed, &vm)
            .iter()
            .any(|divergence| matches!(divergence, Divergence::UnmappedFaultClass { .. })));
    }

    fn test_checksum(bytes: &[u8]) -> [u8; 8] {
        const FOR_WORD: u64 = 0xd6b1_4c93_7e25_a8f7;
        const FOR_STATE: u64 = 0x8f3a_d52c_69e4_1b7d;
        fn mix_lane(state: u64, word: u64) -> u64 {
            (state ^ word.wrapping_mul(FOR_WORD))
                .rotate_left(29)
                .wrapping_mul(FOR_STATE)
        }
        let mut lanes = [FOR_STATE; 4];
        let (chunks, remainder) = bytes.as_chunks::<32>();
        for block in chunks {
            for (index, lane) in lanes.iter_mut().enumerate() {
                let start = index * 8;
                let mut word = [0u8; 8];
                word.copy_from_slice(&block[start..start + 8]);
                *lane = mix_lane(*lane, u64::from_le_bytes(word));
            }
        }
        let mut padded = [0u8; 32];
        padded[..remainder.len()].copy_from_slice(remainder);
        for (index, lane) in lanes.iter_mut().enumerate() {
            let start = index * 8;
            let mut word = [0u8; 8];
            word.copy_from_slice(&padded[start..start + 8]);
            *lane = mix_lane(*lane, u64::from_le_bytes(word));
        }
        let mut hash = bytes.len() as u64;
        for lane in lanes {
            hash = mix_lane(hash, lane);
        }
        hash.to_le_bytes()
    }

    fn push_with_checksum(out: &mut Vec<u8>, payload: &[u8]) {
        out.extend_from_slice(payload);
        out.extend_from_slice(&test_checksum(payload));
    }

    fn synthetic_return42_mir_file() -> Vec<u8> {
        // Generics [], parameters [], result Int(U8), variables [], Entry::Start,
        // body [Return(Constant(Int(U8), 42))].
        let function_bytes = vec![
            0, 0, 0, 6, 0, 0, 0, 2, 12, 0, 0, 0, 13, 1, 6, 0, 42, 0, 0, 0, 0, 0, 0, 0,
        ];
        let mut payload = Vec::new();
        payload.extend_from_slice(&128u32.to_le_bytes());
        payload.extend_from_slice(&7u64.to_le_bytes());
        payload.push(1); // one Unit
        payload.push(1); // one Named<PackedFunction>
        payload.extend_from_slice(&7u64.to_le_bytes());
        payload.push(9);
        payload.extend_from_slice(b"app::main");
        payload.extend_from_slice(&(function_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(&function_bytes);
        payload.push(0); // no declarations
        payload.push(0); // no hints/runs
        let mut file = b"rattle a557fe8609490d52 mir\n".to_vec();
        file.extend_from_slice(&0u64.to_le_bytes());
        push_with_checksum(&mut file, &128u32.to_le_bytes());
        push_with_checksum(&mut file, &payload);
        file
    }

    fn write_mock_rattle(path: &Path, fixture: &Path) {
        let script = format!(
            "#!/bin/sh\nmode=$1\nshift\nout=\nprev=\nfor arg in \"$@\"; do\n  if [ \"$prev\" = \"--output\" ]; then out=$arg; fi\n  prev=$arg\ndone\ncase \"$mode\" in\n  bodies|mir) cp '{}' \"$out\" ;;\n  interpret) printf 'returned 42\\n' > \"$out\" ;;\n  *) exit 2 ;;\nesac\nexit 0\n",
            fixture.display()
        );
        fs::write(path, script).expect("write mock rattle");
        let mut permissions = fs::metadata(path).expect("metadata").permissions();
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).expect("chmod mock rattle");
    }

    #[test]
    fn seed_sweep_runs_bodies_interpret_and_vm_end_to_end() {
        let workdir = WorkDir::new().expect("workdir");
        let fixture = workdir.path.join("return42.mir");
        fs::write(&fixture, synthetic_return42_mir_file()).expect("fixture");
        let rattle_bin = workdir.path.join("mock-rattle");
        write_mock_rattle(&rattle_bin, &fixture);
        let source_crate = workdir.path.join("source_crate");
        fs::create_dir(&source_crate).expect("source crate dir");
        let config = SweepConfig {
            rattle_bin,
            source_crate,
            seed_start: 4,
            seed_count: 2,
            max_interpreted_steps: Some(1_000),
            vm_gas_limit: 1_000_000,
        };
        let report = run_seed_sweep(&config).expect("sweep");
        assert_eq!(report.seeds.len(), 2);
        assert_eq!(report.seeds[0].seed, 4);
        assert_eq!(report.seeds[1].seed, 5);
        assert!(report.is_clean(), "{report:?}");
        for seed in &report.seeds {
            assert_eq!(seed.oracle.returned, Some(42));
            assert_eq!(seed.vm.as_ref().and_then(|vm| vm.returned), Some(42));
        }
    }

    #[test]
    fn packed_input_is_rejected_before_a_real_oracle_sweep() {
        let fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/return42.bodies");
        let config = SweepConfig {
            rattle_bin: env::current_exe().expect("current test binary"),
            source_crate: fixture,
            seed_start: 0,
            seed_count: 1,
            max_interpreted_steps: None,
            vm_gas_limit: 1_000_000,
        };
        let error = run_seed_sweep(&config).expect_err("packed input must be rejected");
        assert!(
            error.to_string().contains("requires a source crate"),
            "{error}"
        );
    }

    #[test]
    fn real_bodies_fixture_lowers_with_explicit_main_root() {
        let fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/return42.bodies");
        let workdir = WorkDir::new().expect("workdir");
        let prepared = prepare_source(&fixture, Path::new("/nonexistent/rattle"), &workdir)
            .expect("lower checked-in bodies fixture");
        assert_eq!(prepared.entry_fn, 0);
        assert_eq!(prepared.entry_param_count, 0);
        assert!(!prepared.lowered.encode().is_empty());
    }

    #[test]
    fn bounded_wait_times_out_with_named_error_and_kills_the_group() {
        let workdir = WorkDir::new().expect("workdir");
        let mut command = Command::new("sh");
        command.arg("-c").arg("sleep 30");
        let error = run_bounded(
            command,
            &workdir.path.join("timeout.stdout"),
            &workdir.path.join("timeout.stderr"),
            "timeout proof".to_string(),
            Duration::from_millis(25),
        )
        .expect_err("non-returning case must timeout");
        assert_eq!(
            error,
            DifferentialError::Timeout {
                operation: "timeout proof".to_string(),
                timeout_ms: 25,
            }
        );
        assert!(error
            .to_string()
            .starts_with("CASE TIMEOUT: timeout proof after 25 ms"));
    }
}
