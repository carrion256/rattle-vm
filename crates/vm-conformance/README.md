# vm-conformance

Test-only conformance harness for **rattle-vm v1** (`std` crate). Not linked
into the shipped interpreter.

Design and full strategy: `docs/design/conformance.md`.

## Modules

| Module | Contents |
|---|---|
| `lib.rs` | `ConformanceVector`, `ExpectedExit`, `SyscallStrategy`, `TestSyscallHost` (reference `SyscallHandler`), `run_vector` (the single call path into `vm-interp`) |
| `corpus.rs` | Deterministic v1 vectors covering every assigned opcode and syscall-v1 ID/boundary, with bytecode assembled from `vm-spec` encodings |
| `generator.rs` | Seeded valid-bytecode generator across control, arithmetic, casts, aggregates, memory, calls, syscalls, and raw-entry families; bounded invariant sweep and store-OOG rollback check |
| `coverage.rs` | Executable opcode/syscall coverage audit over the vector corpus |
| `gas_tests.rs` (`cfg(test)`) | Parses `docs/gas-schedules/gas-v1.json` via `serde_json` and asserts every category/cost matches `vm-gas` compiled tables |
| `differential.rs` | Differential runner vs `rattle interpret --seed N`: source sweep via `rattle mir` + `rattle bodies`, bounded processes, normalized output-channel host trace, malformed-verdict rejection, and structured result comparison. Storage post-state snapshots remain unavailable from the pinned CLI |
| `tests/coverage_gate.rs`, `tests/generator_sweep.rs` | Executable 100% opcode/syscall coverage gate and deterministic generated-program invariant sweep |
| `tests/golden_lowering_matrix.rs` | Integration tests lowering every kept `rattle-mir-lower` construct category, verifying repeated-lowering determinism, canonical 7-section container layout, `vm-validate` acceptance (`validate_bytecode` and `validate_bytecode_manifest_free`), and `vm-interp` execution (return values, strict arithmetic/abort/unreachable traps, and all 8 host-ABI syscalls via `TestSyscallHost`) |

## How vectors are run

`run_vector(&vector)`:

1. `vm_interp::Interpreter::new(&vector.bytecode, vector.initial_memory_size, vector.gas_limit)`, followed by `VmState::new` when a nonzero zero-argument entry is selected, or `new_with_entry(..., vector.entry_fn, raw_input)` when `raw_input` is `Some`;
2. `interpreter.run(&mut TestSyscallHost::new(vector.syscall_strategy), vector.max_steps)`;
3. classify `Result<ExitReason, VmError>` into `ExpectedExit::{Ok, Trap(ErrorCode)}`
   (single reconciliation point: `classify_run` in `src/lib.rs`);
4. compare `exit`, `expected_return`, `expected_host_events`, `expected_logs`
   when set, and `expected_gas_remaining` when `Some` against the vector.

`expected_gas_remaining` is `Some` for all ten corpus vectors, with literal
values derived from the load-time `mem_init` charge, opcode bases, predecode
bytes and handler syscall charges (including trapping instructions, excluding
instructions after a trap). Boundary vectors set `gas_limit` to exact load cost
(zero execution budget) or load cost + 30. `gas-v1` is pinned by
`docs/gas-schedules/gas-v1.json` + `vm-gas`; the snapshot test checks their agreement.

## Differential test

Set `RATTLE_BIN` to a built `rattle` binary (x86-64 Linux, Phase 0); the
reference interpreter is an oracle, **not** proved to agree with the MIR
semantics (`rattle: compiler/interpreter/README.md`). The runner is implemented
in `differential.rs` (`lower_source_for_vm` + `run_seed_sweep`): it obtains
packed `bodies` via `rattle bodies`, exports the oracle input with `rattle mir`,
lowers it, runs the bounded per-seed oracle, executes the VM side, and compares
oracle report stderr byte-for-byte against flattened `VmReport.logs`, normalized
output-channel host events, and `returned <value>` against
`VmReport.returned`. Direct packed inputs are rejected for oracle sweeps;
storage/context post-state comparison remains pending evidence because the
pinned interpreter exposes no snapshot. Default runner tests use a mock
`rattle` script; a local stage-2 OpenRattle `163b039` binary produced a real
2-seed clean sweep for a local `main() -> u8 { 42 }` crate (see
`docs/design/conformance.md` §(b)). Vectors pin exit/gas and expected
return/host-event/log values where set. See the design doc.

The [Morpho source test](../rattle-morpho-v2/README.md) compiles Rattle
guest entries with OpenRattle and compares VM results with the Rust reference
and fixed vectors. Run it explicitly with `--features blue-sweep --test morpho_source`.

The [Morpho Blue history test](../../examples/morpho_blue/README.md#reproduce-the-guest-checks)
uses the local `rattle-morpho-v2` dev-dependency for expected state.
Default tests check the seeded reference paths. Enable `blue-sweep` with
`RATTLE_BIN` set to replay those paths against OpenRattle and the VM.
The same feature runs the [two-user vault](../../examples/morpho_blue/README.md#two-user-vault-over-one-blue-market)
on fixed and seeded histories, checking the full ledger and rejection rollback
across fresh VM calls. Each final `user_shares` and `total_assets` query must
match Rust without changing storage.

## Reconciliation notes (concurrent crates)

Reconciled against the landed crates (`vm-interp`, `vm-exec-core`, `vm-gas`,
`vm-syscalls`, `vm-memory`):

- `classify_run` uses `VmError::code()` (covers `Trap`/`Memory`/`Gas`/`Syscall`/
  `Decode`); a normal `RETURN` is `Ok(ExitReason::Return(Word))`.
- `Interpreter::new(bytecode, memory_size, gas_limit)` and
  `run(&mut host, max_steps: u64)` / `gas_remaining()` match the context API.
- `TestSyscallHost` delegates to the shared `vm_syscalls::TestSyscallHandler`
  in deterministic mode: charges dispatch + entry + declared-byte costs, tracks
  per-call key warmth and returns post-charge gas for `GAS_LEFT`; budget 30
  retains 25 when its handler charge fails. Other calls are zero-result mocks,
  not a full storage/context/log reference.
- `TestSyscallHost::ecall` matches `vm_syscalls::SyscallHandler` exactly
  (`ecall(&mut self, id, args: &[u64], memory, gas, schedule) -> Result<u64, ErrorCode>`).
- `gas_tests.rs` uses the landed `vm-gas` API: `GasSchedule::v1() ->
  &'static GasSchedule`, `opcode_cost_by_name`, `memory`, `syscall_by_name`
  (`SyscallCost { base, per_32b_input, per_32b_output }`),
  `syscall_dispatch_base() -> Gas`, and the compiled row slices
  `opcode_costs()`/`memory_costs()`/`syscall_costs()`. The JSON schema has no
  generic `per_32b` or `per_topic` field (unlike ashen's), so only
  `per_32b_input`/`per_32b_output` are asserted.
- `DEFAULT_MEMORY_SIZE` (4 MiB) is generous for the fixed region layout
  (`vm-interp::compute_layout`: 64 KiB unmapped `Null` page + 64 KiB-aligned
  `ReadOnly` + page-rounded `Heap`, `StorageStack`, and `Stack` within the
  default 64 MiB guest-memory cap; Stack capped at 1 MiB).
