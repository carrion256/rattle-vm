# Conformance and testing strategy — rattle-vm v1

**Status:** design, matches `crates/vm-conformance` and `docs/design/CONVENTIONS.md`.
Scope: how rattle-vm v1 is tested — deterministic conformance vectors,
differential testing against Rattle's reference MIR interpreter, property/fuzz
testing, Kani harnesses, gas snapshot tests, and CI gates. What a green run does
*not* prove is stated at the end.

Evidence cited inline: `vm-spec: crates/vm-spec/src/...`,
`rattle: compiler/interpreter/README.md`, `rattle: compiler/cli/src/arguments.rt`,
`rattle: compiler/backend/refinement/README.md`, `rattle: logic/semantics/README.md`,
`ashen: crates/vm-conformance/src/{lib,corpus,gas_tests}.rs`.

---

## (a) Conformance vectors (deterministic, expected exit + gas)

**What.** A frozen set of tiny `.rvm` programs with fully specified expected
outcome. Implemented in `crates/vm-conformance/src/corpus.rs`
(`vectors_v1()`), types in `src/lib.rs`:

- `ConformanceVector { name, bytecode: Vec<u8>, initial_memory_size: GuestAddr,
  gas_limit: Gas, max_steps: u64, syscall_strategy, expected_exit,
  expected_gas_remaining: Option<Gas>, expected_return: Option<Word>,
  expected_logs: Vec<Vec<u8>>, expected_host_events: Vec<SyscallCall>,
  entry_fn: u32, raw_input: Option<Vec<u8>> }`. A nonzero argument-taking
  `entry_fn` requires `raw_input: Some(..)` (the v1 raw-bytes `(ptr, len)`
  entry signature). A zero-argument function at any entry index initializes
  directly through `VmState::new`.
- `ExpectedExit { Ok, Trap(ErrorCode), StepLimit }`.
- `SyscallStrategy { RejectAll, DeterministicTestHost }`; the reference host
  `TestSyscallHost` is a thin wrapper over the shared
  `vm_syscalls::TestSyscallHandler` (`TestSyscallMode`) and records every call.
  The shared handler charges dispatch + entry + declared-byte costs before mock
  effects/results, tracks storage-key warmth, serves a state-backed in-memory
  KV/context/log mock matching `syscalls-v1` §4.2–§4.6, and returns the post-charge
  remainder for `GAS_LEFT` (other calls return 0). It is not a production
  storage/context/log implementation or complete argument-validation reference.
- Bytecode is assembled in-process by helpers from the `vm-spec` encodings
  (`docs/design/bytecode-v1.md` §3/§5): canonical header, 6-section directory,
  `FUNCTIONS`/`TYPES`/`CONSTS`/`STATICS`/`CODE`/`SUBSET`/`EXPORTS`. No external
  fixtures are needed for the core corpus.
- V1 corpus: `return_const_7`, `add_two_u64_locals`, `abort_user`,
  `out_of_gas_zero_budget` (gas budget equals the `mem_init` load cost, leaving
  zero for execution → the first instruction charge fails `OutOfGas`),
  `div_by_zero_traps` (constant divisor 0, strict division),
  `gas_left_charges_itself`, `gas_left_insufficient_handler_budget` (budget is
  load cost + 30: opcode/predecode consumes 5; failed handler charge of 35
  retains 25), and raw-bytes entry vectors `raw_entry_returns_input_len`,
  `raw_entry_returns_input_ptr`, and `raw_entry_nonzero_selector` (entry
  selector 7 → `func_idx` 1) exercising `new_with_entry` and the
  `(input_ptr, input_len)` parameter ABI.

**How a vector runs** (`vm-conformance/src/lib.rs::run_vector`):

1. `vm_interp::Interpreter::new(&vector.bytecode, vector.initial_memory_size,
   vector.gas_limit)` when `raw_input` is `None`. A nonzero zero-argument entry
   replaces the initial state through `VmState::new`; an argument-taking entry
   uses `vm_interp::Interpreter::new_with_entry(&vector.bytecode,
   vector.initial_memory_size, vector.gas_limit, vector.entry_fn,
   raw_input)`;
2. `interpreter.run(&mut TestSyscallHost::new(vector.syscall_strategy),
   vector.max_steps)`;
3. classify `Result<ExitReason, VmError>` into `ExpectedExit` (single
   reconciliation point `classify_run`; assumes ashen-style
   `VmError::Trap(ErrorCode)` and normal `RETURN` = `Ok(_)`);
4. assert `result.exit == expected_exit`; assert `expected_gas_remaining` when
   `Some`.

**Current coverage: exit/gas/return/syscalls; logs still incremental.**
`expected_exit`, `expected_gas_remaining`, `expected_return` and
`expected_host_events` are literal expectations (the raw-entry vectors derive
load cost from `load_cost_for` so their remaining gas pins the fixed execution
charges). Host-ABI `7xx` rejections are pinned by the corpus test that checks
`HostCode::from_u32(700..=708)` and disjointness from `vm_spec::ErrorCode`. `run_vector` now asserts the
actual `ExitReason::Return(Word)` value (so `return_const_7` must return 7, not
0), the recorded syscall trace, and `expected_logs` when set: the mock host
captures each `EMIT_LOG` data payload in order. The corpus
is extended as the subset grows: one vector per construct in
`docs/design/mir-subset-v1.md` / `docs/design/bytecode-v1.md` §7, plus edge
cases (overflow strict/wrapping/saturating, div/rem by zero, `Switch` arm
order, recursion/call frames, `Exit` depth and `WithStorage` frees, casts
`Truncating`/`Saturating`/`BitCast`, aggregates `Construct`/`Extract`/`VariantOf`/
`VariantAt`, syscall arity and trap mapping).

**Gas numbers are `Option<Gas>`.** Every current `corpus.rs` vector has a
literal `Some` value derived from the pinned `gas-v1` load-time `mem_init`,
opcode/predecode and syscall charges, including charges before traps. `docs/gas-schedules/gas-v1.json` and
`vm-gas` are checked by the gas snapshot (§e); vector tests pin exact
remaining gas, and the load boundary vectors set `gas_limit` to `load_cost`
(zero execution budget) or `load_cost + 30`.

---

## (b) Differential testing against `rattle interpret --seed N`

**Why.** Rattle's reference MIR interpreter is the **only reference oracle**
for MIR semantics that exists. It is ~9.5k lines of Rattle, **proved safe**
(`specs/Holding.antt`) but **explicitly not proved to agree with the
semantics** — `rattle: compiler/interpreter/README.md`: "The crate is proved
safe ... It isn't proved to agree with the semantics." So it is a
differential-testing oracle, never a source of guarantees. It also targets
x86-64 only, has no foreign code, and only a small system-call set (`read`,
`write`, `report`, `exit_group`, `clock_gettime`, `nanosleep`) — its README
"Where it differs" and "What it doesn't explore". Therefore a passing sweep
is evidence of agreement on the exercised inputs, not a proof; the proof is the
Phase 2 `IsRunByVm` theorem (`docs/design/trust-model.md` §4).

**How seeds are swept.** The `rattle interpret --seed N` flag is documented in
`rattle: compiler/interpreter/README.md`: "This crate runs a MIR program once,
with a seed deciding every choice that [the semantics](../../logic/semantics)
leaves open" and "`rattle interpret` does the same for a crate's `main`, and
takes a `--seed`"; `rattle: compiler/cli/src/arguments.rt` describes `--seed
NUMBER — what decides the interpret step's choices, such as its schedule
(default: 0)` and `--max-interpreted-steps COUNT`. The interpreter README also
explains the random choices concretely: "A new block goes at a random address,
or at the one that was freed last. ... Pointers to functions and tables are
random too". Single-threaded rattle-vm semantics has no interleaving choices,
so seed variation in practice explores allocation placement (addresses and
block reuse). A sweep is `seed = seed_start .. seed_start + seed_count`; for
each seed, run the oracle on the same Rattle source crate and run the lowered
`.rvm` on `vm-interp`, then compare with the contract below. `vm-interp`'s
deterministic arena picks one permitted placement; that is sound because the
MIR semantics quantifies over every placement — `rattle:
logic/semantics/README.md`: "the machine picks addresses, so a proof has to
cover every placement". Fault-equivalence sweeps assert only seed-invariant 2xx
traps (`Overflow`, `DivisionByZero`, `ShiftOutOfRange`, and `AbortKind` codes
200..=204; `differential::is_seed_invariant_fault`); allocation/placement-
sensitive `Unreachable`/`MissingReturn` outcomes are not cross-seed assertions.

**What is compared** (`crates/vm-conformance/src/differential.rs`):

| Observable | Oracle | VM | Rule |
|---|---|---|---|
| report output | `rattle interpret` report stderr bytes | `VmReport.logs` flattened in order | byte-exact; nonempty oracle stdout is a divergence (no VM stdout channel), and no untyped hex scrubbing or stdout-vs-return comparison is allowed |
| oracle process status | process exit code | structured `--output` verdict (`returned <value>` or `faulted: <Fault>`) | both `Completed` and a written `faulted:` verdict require exit 0 (Rattle writes the fault verdict successfully); signal/`None` is a divergence; checked by `oracle_exit_status_matches` before exit-class comparison |
| exit / fault class | `faulted: <Fault>` line or completion | `ExpectedExit::{Ok, Trap(ErrorCode)}` | `Completed` ↔ `Ok`; `Fault(name)` ↔ mapped `ErrorCode` via `map_rattle_fault` (`Overflow`→207, `DivisionByZero`→206, `ShiftOutOfRange`→208, `MissingReturn`→210, `Unreachable`→205, aborts→200..204); unknown fault name is a divergence, not a pass |
| returned value | `returned <value>` result-file line | `VmReport.returned` (from `ExitReason::Return(Word)`) | exact `u64` equality on normal completion; a discarded/different VM return word is a divergence |
| host trace | normalized output-channel events (stdout/stderr hex) | normalized `vm-interp` report logs and non-log syscall events | element-wise byte-exact; a VM report matches one normalized stderr event and stdout events are rejected; storage/context trace extraction remains pending |
| post-state (stateful programs) | pinned `rattle interpret` exposes no storage/context post-state snapshot | `vm-interp` return/fault outcome and emitted logs | return/log outcome is compared; storage/context post-state remains unproven |

**Normalization policy.** The old untyped `normalize_stdout` hex-scrubbing
heuristic has been removed: integer output, storage keys/values, logs and host
events are compared byte-exact. The reference interpreter chooses random
allocation addresses per seed, so any future pointer-normalization must apply
only to explicitly typed/tagged pointer fields (never guessed `0x` runs); until
then the differential sweep is limited to programs whose observable output is
placement-independent. Counterexample tests for integer/hex collisions are
required before any normalization is reintroduced.

**Oracle width restriction.** The pinned OpenRattle `interpret` build targets
64-bit (`x86_64-linux`); it does not accept a `bits32` rattle-vm-v1 target.
Differential sweeps therefore exclude pointer/usize-width-dependent programs
(or isolate their width-observable results) until a `bits32` target build is
pinned; such differences are not oracle evidence for this 32-bit guest ABI
(`docs/open-questions.md` Q6).

**Corpus generation (Phase 1/2).** Source crates covering every kept MIR
construct (`CONVENTIONS.md` §5): each statement/rvalue/type in
`docs/design/mir-subset-v1.md`, plus VM-level stateful fixtures (storage
read/write/scan, logs, `READ_CONTEXT`, reachable through the closed §6.9
`SystemCall` host-ABI allowlist in `mir-subset-v1.md`), fault cases (overflow, div-by-zero,
unreachable, aborts), recursion/`Exit`/`WithStorage`, aggregates, casts, and
`Switch`. A deterministic generator (fixed seed; same shape as
`ashen: crates/vm-conformance/src/corpus.rs` ChaCha20-seeded scenarios) can
produce small random programs; the generated corpus is frozen to disk
(binaries + expected snapshots) so later changes are detectable. The
generator's test-side code is ours; the oracle is Rattle's interpreter.

**Status.** The runner is implemented in `differential.rs`:
`lower_source_for_vm`/`prepare_source` obtain packed MIR (`rattle bodies ROOT
--crate-name NAME --output FILE`, or an existing packed `mir`/`bodies` file),
run `rattle-mir-lower::lower_file`, then `run_seed_sweep` runs
`build_interpret_command` per seed and executes the lowered bytecode through
`run_vector`. `RATTLE_BIN` names the `rattle` binary. Each subprocess runs in
its own session (`setsid`) with a hard 30 s bound; expiry returns the named
`DifferentialError::Timeout` (`CASE TIMEOUT: <operation> after <n> ms`) and
kills the whole process group, never a skip or pass. `parse_oracle_output`
captures stdout/stderr/exit and extracts the verdict from `--output`, and
`compare_oracle_and_vm` enforces exit-status, exact flattened `VmReport.logs`
vs the Rattle `report` channel (stderr, with legacy stdout compatibility),
exit class/fault mapping, and returned value. Both sides record normalized
channel/syscall host traces; a real Rattle program's storage post-state remains
unobservable from the pinned CLI and is therefore unproven. End-to-end tests use a mock `rattle` script
that exports a synthetic `MirFile` and returns `returned 42`.

Real-oracle evidence (observed locally): OpenRattle `163b039` stage-2 binary
`/tmp/rattle-lowpower-result/bin/rattle` built with `nix-build /tmp/rattle-lowpower.nix -o /tmp/rattle-lowpower-result`,
then run against a local `fn main() -> u8 { 42 }` crate at `/tmp/app`:

```sh
RATTLE_BIN=/tmp/rattle-lowpower-result/bin/rattle \
  cargo run -q -p vm-conformance --example differential_sweep -- /tmp/app 0 2
```

Observed result: `seed 0: divergences=0 oracle=Completed vm_returned=Some(42)`,
`seed 1: divergences=0 oracle=Completed vm_returned=Some(42)`,
`2 seeds: 2 clean, 0 divergent` (exit 0). This exercises real `rattle bodies`,
`rattle mir`, and `rattle interpret` versus lowering and `vm-interp`, with
empty program output/host trace. Storage/context post-state comparison remains
unproven because the pinned CLI exposes no post-state snapshot.

The `vm-interp` entry path uses the lowered entry index regardless of
function-name ordering. Zero-argument functions initialize at that index;
argument-taking nonzero entries must use the raw-bytes `(ptr, len)` signature
(`new_with_entry`). The runner rejects unsupported signatures rather than
executing a different function.

**Caveats to write in test READMEs** (roadmap Phase 1): the oracle is proved
safe, not proved faithful; x86-64 target only; no foreign code; limited system
calls; block addresses random per seed; and the original `3237c149` build is a research
preview, not security audited (`rattle: README.md`).

---

## (c) Property and fuzz testing

Implemented Rattle-free in `vm-conformance` where noted; the remaining Phase-1 oracle comparison is covered in §(b):

- **Sibling modules** (`tests/morpho_source.rs::native_sibling_module`, `blue-sweep`):
  OpenRattle `163b039` resolves `mod helper; use helper::twice;` from an adjacent
  `helper.rt`. The [probe](../../crates/vm-conformance/tests/module_probe/)
  compiles each root separately, checks rejection without the helper source,
  and runs the consumer in the VM (42). This tests same-crate source resolution,
  not cross-crate linking or ordered concatenation.
- **Morpho guest kernels** (`tests/morpho_source.rs`, `blue-sweep`):
  compile the [guest sources](../../crates/rattle-morpho-v2/README.md) with
  `rattle bodies`. Check module-qualified functions from the shared Blue
  word, market and vault files. Select existing function IDs as roots, lower each image,
  then run typed packets in fresh VMs. Check results against Rust reference
  transitions and fixed vectors; require unchanged packet bytes on rejection.
  This checks neither the NEAR storage ABI nor full router equivalence.
- **Morpho Blue histories** (`src/differential/blue_history.rs`): default
  tests check seeded U256 reference transitions and rollback. With
  `blue-sweep`, the harness runs each history through §(b) under 5,000,000
  VM gas and requires both engines to return zero. Guest assertions compare
  in-memory state against Rust after each step, not host storage snapshots.
  See [reproduction instructions](../../examples/morpho_blue/README.md#reproduce-the-guest-checks).
- **Blue vault** (`src/differential/blue_history/vault.rs`, `blue-sweep`):
  compare fixed and seeded two-user vault histories, including exact-share
  mints and failed supply rollback, against Rust under
  the same sweep limit. Replay each call in a fresh VM, carrying only
  storage across test-host invocations. Compare all ledger bytes with Rust
  after each call. Require a read and no write on rejection, plus byte
  equality with the prior ledger. Check final user shares and invested
  assets against Rust in both engines. For each VM view, check the raw
  return descriptor, exact U256 bytes, a single read and unchanged storage.
  Only the VM pass covers storage; OpenRattle checks the in-memory history.
- **Random valid bytecode** (`src/generator.rs`, `tests/generator_sweep.rs`): a deterministic seeded generator that builds structurally valid
  containers (header/directory/sections, valid opcodes, in-range indices, real
  branch targets) from a grammar matching `docs/design/bytecode-v1.md`;
  run `vm-validate::validate` (must accept), then `vm-interp` for bounded
  steps. This exercises interpreter paths without the lowerer.
- **Decoder round-trip**: for every opcode in `ALL_OPCODES`
  (`crates/vm-spec/src/opcodes.rs`), encode operands at the documented lengths
  and assert `vm-validate`/exec-core decode them back to the same instruction
  and stack effect (`docs/design/bytecode-v1.md` §5). Also assert unassigned
  numbers (`0x0008`, `0x00FF`, `0x0900`, `0xFFFF`, …) are rejected as
  `BadOpcode`.
- **Gas conservation / trace monotonicity**: along one execution without
  refunds, remaining + consumed = initial budget, and total charged never
  decreases; failed charges leave the meter unchanged. Equal total consumption
  across budgets is asserted only for the same completed trace without
  gas-dependent branching. Out-of-gas prefixes can consume less, and `GAS_LEFT`
  can change control flow as budgets change. No v1 execution path calls refund.
- **Bounded memory**: guest accesses never escape the guest regions; every
  memory fault is a deterministic `3xx` code (`OutOfRegion`/`UnalignedAccess`/
  `BadAddress`/`OutOfBounds`/`AccessViolation`), no panics, no OOM for
  bounded inputs. `#![forbid(unsafe_code)]` + `no_std` keeps the surface small.
- **Validator fuzz**: mutate valid containers (byte flips, truncation,
  splice, count/offset changes) and assert `validate()` never panics and never
  accepts a container that carries an out-of-subset flag, unassigned opcode or
  out-of-range index. `cargo-fuzz`/proptest are dev-only tooling (not runtime
  deps; `CONVENTIONS.md` §13 forbids runtime deps).

---

## (d) Kani harness scope (supplemental, not the refinement theorem)

Kani harnesses follow `ashen: crates/vm-exec-core/src/kani.rs` and are
regression checks only:

- **Decode safety**: bounded proofs that instruction/operand decoding for
  `vm-exec-core` and layout/table walks in `vm-validate` never panic, never
  index out of bounds for arbitrary bytes, and reject unassigned opcodes.
- **Gas arithmetic no overflow**: `GasMeter::charge`/`refund` and cost
  multiplication (`per_32b * words32`, page counts) do not overflow/wrap for
  arbitrary `Gas` inputs; `OutOfGas` is returned instead of a panic.
- **Bounded stack/memory arithmetic**: frame-size computations and region
  bounds use checked arithmetic.

Scope limit (stated in `docs/design/trust-model.md` §5): Kani proves properties
of bounded Rust functions, **not** the compiled wasm artifact, not NEAR's
Wasmtime/`finite-wasm`, and not the correspondence between the Rust step and
the AnTT VM semantics. The guarantee is the Phase 2 AnTT theorem (`IsRunByVm` +
`progress`); Kani complements it and cannot substitute for it.

---

## (e) Gas snapshot tests and update workflow

- Canonical artifact: `docs/gas-schedules/gas-v1.json` (schema `id`,
  `version`, `schema_version`, `notes`, `tables{opcode_costs, memory_costs,
  syscall_costs, opcode_category_map}` — same keys as `ashen: docs/gas-schedules/gas-v1.json`, which
  stores each table as an array of `{name, cost}` / `{name, base, per_32b?, ...}`
  entries); human table `docs/gas-schedules/gas-v1.md`. Denominations are
  abstract cycles (`CONVENTIONS.md` §9).
- Compiled tables in `vm-gas` (`no_std`, no runtime JSON parsing) per
  `CONVENTIONS.md` §9: opcode cost per bytecode category, memory costs per 4 KiB
  logical page warm/cold plus `words32` bulk costs / block first-touch /
  dirty-first-write, syscall dispatch base + per-syscall base + per-32B
  input/output. `words32(bytes) = ceil(bytes / 32)`.
- Snapshot test: `crates/vm-conformance/src/gas_tests.rs` (`cfg(test)`, dev-dep
  `serde_json`) reads `docs/gas-schedules/gas-v1.json`, asserts `id ==
  "gas-v1"`, then for **every** entry in each JSON table asserts the compiled
  table has the same name and cost. It runs against the landed `vm-gas` API:
  `GasSchedule::v1()` returns `&'static GasSchedule`; the test uses
  `opcode_cost_by_name`, `memory`, `syscall_by_name`
  (`SyscallCost { base, per_32b_input, per_32b_output }`),
  `syscall_dispatch_base() -> Gas`, and compares compiled row counts with the
  JSON list lengths (plus a notes-equality test). The JSON schema has no
  generic `per_32b`/`per_topic` keys (unlike ashen's), so only
  `per_32b_input`/`per_32b_output` are asserted. It fails loudly if the JSON
  file is missing so the schedule cannot be silently skipped.
- Update workflow: (1) change `docs/gas-schedules/gas-v1.json` and the
  compiled tables in the **same change**; (2) run the snapshot test; (3) update
  `docs/gas-schedules/gas-v1.md`; (4) update the `expected_gas_remaining`
  values in `corpus.rs`/frozen snapshots; (5) if the change alters any
  deployed-visible cost, that is a **new schedule id** (`gas-v2`) with a new
  compiled table and manifest `gas_schedule_id`, not an edit to `gas-v1` —
  old interpreter versions must keep old schedules (`CONVENTIONS.md` §2/§10,
  `docs/design/validation-and-manifest.md` §10). (6) Update the manifest
  const `GAS_SCHEDULE_ID_V1` only for a new profile; v1 stays `"gas-v1"`.

---

## (f) CI gates and what a green run does not prove

**Blocking merge gates** (all must be green for a merge; `docs/roadmap.md`
Phase 1 exit criteria):

1. `cargo check --workspace` and `cargo test --workspace` (rustfmt/clippy per
   `CONVENTIONS.md` §12: `forbid(unsafe_code)`, `no_std`, deny panic/unwrap in
   non-test code).
2. `wasm32-unknown-unknown` build of `vm-interp` (NEAR constraints: lean size,
   one memory, one table; `docs/research/near-constraints.md`), plus the
   interpreter's no-std/no-unsafe policy. Gate 2 artifact check:
   `just gate2 <contract.wasm>` (`scripts/wasm_gate.py`) enforces <300 KiB,
   `env` function imports only, exactly one memory and one table, and no
   float types/instructions.
3. `vm-validate` unit tests (valid/malformed containers, manifests) and the
   deterministic mutated-valid-bytecode regression suite below (never panics,
   never accepts out-of-profile bytes).
4. `vm-conformance` vector tests (expected exit and exact gas) and
   the gas snapshot test (`gas-v1.json` == compiled `vm-gas` tables).
5. Differential seed sweep vs `RATTLE_BIN` (when the toolchain and lowerer
   exist): every seed in the sweep compares stdout/exit/fault class (and host
   trace/post-state for stateful programs) and `SweepReport::is_clean()`.
6. Kani harnesses for decode safety and gas arithmetic no-overflow, as
   blocking regression checks (supplemental).
7. Reproducible build + `bytecode_hash` manifest commitment checks
   (`vm-validate::validate_manifest_for_program` + `canonical_hash_parts`).

### Deterministic mutated-valid-bytecode regression suite

`crates/vm-conformance/tests/bytecode_mutations.rs` mutates two valid vector
containers (`return_const_7`, `raw_entry_returns_input_len`) in **71
deterministic cases** and wraps every `vm_interp::validate_bytecode` call in
`catch_unwind`; every mutation must return a structured `ErrorCode` and must
never be accepted.

Command:

```sh
cargo test -p vm-conformance --no-fail-fast
```

Exact mutation classes (22 + 12 + 31 + 6 = 71 cases):

- **Header/directory (22):** header.empty, header.truncated_3_bytes,
  header.truncated_missing_last, header.bad_magic, header.bytecode_version_2,
  header.abi_version_2, header.profile_id_corrupted,
  header.flags_reserved_nonzero, directory.section_count_zero,
  directory.section_count_nine, directory.truncated_entry,
  directory.unknown_tag, directory.duplicate_tag, directory.unsorted_tags,
  directory.offset_unaligned, directory.offset_past_end,
  directory.len_overflow, container.trailing_byte, container.truncated_mid,
  container.drop_last_byte, container.insert_code_byte,
  container.remove_code_byte.
- **Subset violations (12):** subset.flags_threads, subset.flags_atomics,
  subset.flags_floats, subset.flags_vectors, subset.flags_int128,
  subset.flags_bulk, subset.flags_unknown, subset.pointer_bits_64,
  subset.page_size_4096, subset.reserved_nonzero, subset.len_short,
  subset.len_long.
- **Instruction/index and payload-shape violations (31):**
  opcode.unassigned_0008, opcode.reserved_0900, opcode.unknown_ffff,
  opcode.second_return_invalid, branch.jump_target_at_code_len,
  branch.jump_if_zero_target_at_code_len, const.index_out_of_range,
  const.type_index_out_of_range, consts.count_two_without_entry,
  consts.count_zero_breaks_const_ref, types.unknown_kind,
  types.align_not_power_of_two, types.size_wrong_for_scalar,
  types.count_two_without_entry, functions.count_two_without_entry,
  function.param_count_exceeds_locals, function.code_len_mismatch,
  function.code_offset_nonzero, function.return_ty_out_of_range,
  function.local_bytes_unaligned, statics.count_nonzero_without_entry,
  exports.count_two_without_entry, exports.func_idx_out_of_range,
  exports.flags_unknown_bit, payload.functions_len_short,
  payload.types_len_short, payload.consts_len_short, payload.statics_len_short,
  payload.code_len_short, payload.code_len_zero, payload.exports_len_short.
- **Second-seed local metadata (6):** function.local_count_truncated,
  function.param_count_exceeds_locals, function.local_type_out_of_range,
  function.local_size_zero, function.local_offset_mismatch,
  function.local_bytes_mismatch.

**What green does NOT prove**:

- Not that the interpreter implements the MIR semantics. Vectors and
  differential tests are finite evidence; the guarantee is the Phase 2
  `IsRunByVm` theorem + `progress`, with the published TCB
  (`docs/design/trust-model.md` §4–§5).
- Not that the oracle is faithful: `rattle interpret` is proved safe, not
  proved to agree with the semantics, x86-64-only, no foreign code, limited
  syscalls (`rattle: compiler/interpreter/README.md`). The VM's 32-bit,
  single-threaded target differs from the oracle's x86-64 model; the sweep
  exercises only the subset the lowerer accepts.
- Not that the bytecode came from MIR, nor that the proofs are real:
  `vm-validate` is structural; `proof_status` remains `Unproven`/unattested
  (`docs/design/validation-and-manifest.md` §3).
- Not that the compiled wasm artifact or NEAR's Wasmtime/`finite-wasm` runtime
  is correct; not a guarantee for unproved programs; no time/memory-usage
  bounds; no claim about NEAR protocol future versions (Q4 mapping is open).
- Not that the corpus covers the subset: conformance is as strong as its
  vectors and generator; missing cases are unknown-unknowns, not proof.

Honest label until Phase 2/3 complete: **verified source, unverified runtime**
only for attested `VerifiedSource`; default `Unproven` means **unverified source,
unverified runtime**
(`docs/design/trust-model.md` §6).
