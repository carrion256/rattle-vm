# vm-conformance

Test-only conformance harness for **rattle-vm v1** (`std` crate). Not linked
into the shipped interpreter.

Design and full strategy: `docs/design/conformance.md`.

## Modules

| Module | Contents |
|---|---|
| `lib.rs` | `ConformanceVector`, `ExpectedExit`, `SyscallStrategy`, `TestSyscallHost` (reference `SyscallHandler`), `run_vector` (the single call path into `vm-interp`) |
| `corpus.rs` | Deterministic v1 vectors with bytecode assembled from `vm-spec` encodings (`RETURN const`, add, abort, out-of-gas, div-by-zero, GAS_LEFT success/boundary, raw-bytes `new_with_entry` parameter/return ABI and non-zero export selector) |
| `gas_tests.rs` (`cfg(test)`) | Parses `docs/gas-schedules/gas-v1.json` via `serde_json` and asserts every category/cost matches `vm-gas` compiled tables |
| `differential.rs` | Design + oracle contract for vs-`rattle interpret --seed N` sweeps: `SweepConfig`, `OracleRun`, `VmReport`, `Divergence`, `build_interpret_command`, `parse_oracle_output`, `map_rattle_fault`, seed-invariant fault helpers, `compare_oracle_and_vm` (report/logs, exit class, returned word); the actual runner and lowering are documented `todo!("SPEC: conformance.md ...")` until the Rattle toolchain (Phase 0) and `rattle-mir-lower` exist |

## How vectors are run

`run_vector(&vector)`:

1. `vm_interp::Interpreter::new(&vector.bytecode, vector.initial_memory_size, vector.gas_limit)`, or `new_with_entry(..., vector.entry_fn, raw_input)` when `raw_input` is `Some`;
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
semantics (`rattle: compiler/interpreter/README.md`). The runner remains a
stub; compare now checks oracle stdout byte-for-byte against flattened
`VmReport.logs` (the mock host captures `EMIT_LOG` payloads) and `returned
<value>` against `VmReport.returned`, while oracle trace and post-state
comparison remain pending. Vectors pin exit/gas and expected
return/host-event/log values where set.
See the design doc.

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
