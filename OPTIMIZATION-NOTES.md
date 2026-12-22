# Phase 0 NEAR gas benchmark and go/no-go memo

Measured on the pinned local NEAR sandbox using the checked-in hand-lowered
fixtures and the existing rattle-near wrapper. Reproduce with:

    cargo test -p rattle-near --no-fail-fast
    ./scripts/near_sandbox_smoke.sh benchmark

The benchmark uses fixtures generated deterministically by
`cargo run -p rattle-near --example build_gas_bench_fixtures`. Tooling is
pinned in `scripts/near_sandbox_smoke.sh`: `near-workspaces@5.0.0`,
`near-sandbox@0.3.6`, `wabt@1.0.36`. Build profile is `opt-level = "z"`, LTO,
`codegen-units = 1`, `panic = "abort"`, `strip = true`, wasm32 MVP build
normalized through wabt (near-sandbox rejects bulk-memory). Five repeated
calls per method produced identical min/median/max outer gas in this sandbox.

## Per-op and loop measurements

All inner gas figures are VM gas (abstract cycles). Outer gas is NEAR
`gas_burnt` from the sandbox transaction. Outer/inner ratio is raw NEAR gas
units per inner gas unit; `outer/step` is NEAR gas units per executed VM step.

| Method | Outer min = median = max (Tgas) | Inner exec gas | Inner load gas | VM steps | Outer/step (Ggas) | Outer/inner |
|---|---:|---:|---:|---:|---:|---:|
| `rattle_run` baseline return42 | 1.347227 | n/a | n/a | n/a | n/a | n/a |
| `bench_empty_loop` (1000 iter) | 16.806117 | 49,020 | 299 | 7,003 | 2.399845303 | 3.43e8 |
| `bench_arith_loop` (1000 iter, 4 arith ops) | 52.563135 | 157,034 | 423 | 23,005 | 2.284856996 | 3.35e8 |
| `bench_call_loop` (1000 calls) | 28.879896 | 85,080 | 363 | 11,003 | 2.624729242 | 3.39e8 |
| `bench_memory_loop` (1000 store+load) | 33.291487 | 99,086 | 359 | 11,003 | 3.025673604 | 3.36e8 |
| `bench_storage_read_loop` (30 reads) | 2.413545 | 1,215,804 | 399 | 395 | 6.110239286 | 1.99e6 |

The storage-read fixture uses 30 iterations because the test host's
per-transaction storage-I/O budget caps worst-case reads at ~31. Its outer
cost is ~0.08045 Tgas per storage read.

Per 1000 VM steps the measured outer cost is ~2.28-6.11 Tgas. Against the
brief's 0.55 Tgas per 1000-op reference this is ~4-11x, and the raw
outer/inner-gas ratio is ~3.3e8 for compute loops (not 50-200x raw parity).
Using inner gas as NEAR gas directly would underprice execution by many orders
of magnitude.

## Terminal-attempt measurements

These are absolute outer costs; zero inner-execution attempts have no ratio.

| Fixture | Outcome | Outer min = median = max (Tgas) | Inner exec gas | Inner load gas | VM step attempts |
|---|---|---:|---:|---:|---:|
| bad container / load error (100) | load error | 1.306510 | 0 | 0 | 0 |
| bad opcode validation (107) | load/validation error | 1.315365 | 0 | 0 | 0 |
| first opcode OOG (400) | failed charge, zero execution charge | 1.390346 | 0 | 221 | 1 |
| memory overlay charge OOG (400) | failed memory charge | 1.416799 | 22 | 265 | 2 |
| syscall charge OOG (400) | failed syscall charge | 1.436002 | 33 | 330 | 5 |

Worst measured absolute terminal cost is 1.436002 Tgas (syscall charge
failure). A terminal reserve of at least that much must be pinned above the
per-cycle allowance; it is independent of the cycles executed before failure.

## Interpreter/artifact measurements

- Raw wasm: 102,962 bytes; wabt-normalized (MVP) wasm: 95,848 bytes.
- Interpreter benchmark layout uses 4 MiB logical guest memory; lazy backing
  chunks mean only touched pages allocate. Memory used by the benchmark wrapper
  and fixtures is well within NEAR contract/memory limits.
- Release wasm uses opt-level = "z"; normalized WAT contains br_table dispatches
  (no dispatch-chain rewrite was measured). An opt-level = "s" comparison was
  not run in this measurement.
- Step paths are documented allocation-free in docs/design/interpreter.md §12;
  per-step allocation counts/bytes were not instrumented in this run.
- Warm-up/fixed call overhead is represented by the rattle_run baseline
  (1.347227 Tgas); the sandbox gas profile also shows contract-loading costs
  inside each call. This is larger than the per-cycle work on cheap loops and
  must be amortized over real workloads.

## Go/no-go memo

No-go for assuming inner VM gas maps to NEAR gas at parity or for relying on a
50-200x overhead assumption. Measured compute loops cost ~2.28-3.03 Ggas per VM
step (up to ~6.11 Ggas/step for storage-read loops) and the raw outer/inner-gas
ratio is ~3.3e8 for compute; even against the 0.55 Tgas/1000-op reference, 1000
VM steps cost ~2.3-6.1 Tgas (~4-11x).

Go for continued Phase 1 development with explicit pinning. A 300 Tgas
transaction still leaves usable budget for moderate small-contract workloads
(hundreds to low thousands of VM steps under our measured ~0.0023-0.0031
Tgas/step; 30 mock storage reads cost ~2.41 Tgas), but k must be pinned
conservatively from the worst measured per-step cost (3.03 Ggas/VM step for
compute; storage-read budget measured separately) plus a >=1.44 Tgas terminal
reserve. Re-measure after interpreter or wrapper build/protocol changes.

State-mode vs data-section placement: the 95,848-byte normalized wasm and 4 MiB
logical memory are far inside NEAR's contract-size/memory limits, so embedding
immutable fixtures/program data in the wasm data section is feasible for Phase
0. Persistent contract state still requires a NEAR storage host adapter
(state-mode) and is not provided by the current mock host; choose data-section
for immutable program bytes and add state-mode through the storage host when
real install/state lifecycle work is implemented.

Surprise in rattle bodies output: the local OpenRattle dev fixture header is
"rattle a557fe8609490d52 bodies" (a vendored header hash distinct from the
original 3237c149 baseline provenance documented in Q6); baseline
compatibility remains unresolved and is tracked separately.
