# Phase 0 NEAR gas benchmark and go/no-go memo

Measured on the pinned local NEAR sandbox using the checked-in hand-lowered
fixtures and the existing rattle-near wrapper. Reproduce with:

    cargo test -p rattle-near --no-fail-fast
    ./scripts/near_sandbox_smoke.sh benchmark

The benchmark uses fixtures generated deterministically by
`cargo run -p rattle-near --example build_gas_bench_fixtures`. Tooling is
pinned in `scripts/near_sandbox_smoke.sh`: `near-workspaces@5.0.0`,
`near-sandbox@0.3.6`, `wabt@1.0.36`. Phase 0 used `opt-level = "z"`, LTO,
`codegen-units = 1`, `panic = "abort"`, `strip = true`, wasm32 MVP build
normalized through wabt (near-sandbox rejects bulk-memory). Five repeated
calls per method produced identical min/median/max outer gas in this sandbox.

## Host gas update: speed-first release

Compare `b2437bc` with the new release default (`opt-level = 2`) using
`RATTLE_BENCH_REPS=5 bash scripts/near_sandbox_smoke.sh benchmark`.
Same sandbox and toolchain as the decoding comparison below. Five transactions
per fixture gave identical min/median/max within each build. All ten VM
reports matched exactly across builds (status, result or trap, steps, load,
execution and total guest gas). Prices and charge order did not change.

| Fixture | b2437bc (Tgas) | Speed-first (Tgas) | Saved |
|---|---:|---:|---:|
| return42 | 1.525817 | 1.599328 | -4.8% |
| empty loop | 5.760195 | 3.442134 | 40.2% |
| arithmetic | 15.919947 | 7.893381 | 50.4% |
| calls | 11.521264 | 6.710763 | 41.8% |
| memory | 14.310846 | 7.022720 | 50.9% |
| mock storage reads | 1.923289 | 1.821420 | 5.3% |
| bad container | 1.495090 | 1.579884 | -5.7% |
| bad opcode | 1.503904 | 1.584191 | -5.3% |
| first opcode OOG | 1.570825 | 1.641284 | -4.5% |
| memory charge OOG | 1.589613 | 1.654917 | -4.1% |
| syscall charge OOG | 1.594728 | 1.658696 | -4.0% |

Before source changes, level 2 narrowly beat level 3 for arithmetic
(10.017 vs 10.032 Tgas) and calls (7.685 vs 7.737). Inlining decode,
execution and locals, using native unsigned slot arithmetic, specializing
single-page accounting and indexing compiled prices directly by opcode
cut loop costs further. Normalized Wasm grew from 268,654 to 347,882 bytes.
The extra loading cost matters for short calls: return42 rose by 0.074 Tgas.
These totals include loading; no baseline subtraction.

### Validator size tuning after 838514a

Five sandbox repetitions per fixture with only vm-validate at opt-level "s"
reduced normalized Wasm from 347,882 to 344,426 bytes. All 11 medians fell
by about 0.00376 Tgas, including return42 (1.599328 → 1.595564) and bad
container (1.579884 → 1.576119). All ten VM reports matched exactly.
Rejected "s" for rattle-near alone: arithmetic rose from 7.893381 to
9.165643 Tgas despite cheaper loading.

### k256 loading experiment: opt-level "s" (superseded below)

Ran `RATTLE_BENCH_REPS=5 bash scripts/near_sandbox_smoke.sh benchmark` in
isolated copies of both revisions. Both retain validator tuning. Only the
k256 release override changed. Normalized Wasm shrank from 344,426 to
326,537 bytes, well below 4 MB. All eleven outer gas medians fell; all ten
VM reports matched exactly (return42 emits no VM report).

| Fixture | 36ad752 (Tgas) | 7e8864a (Tgas) |
|---|---:|---:|
| baseline_return42 | 1.595564 | 1.576077 |
| empty_loop | 3.438370 | 3.418883 |
| arith_loop | 7.889616 | 7.870130 |
| call_loop | 6.706998 | 6.687512 |
| memory_loop | 7.018956 | 6.999469 |
| storage_read_loop | 1.817655 | 1.798169 |
| terminal_bad_container | 1.576119 | 1.556633 |
| terminal_bad_opcode | 1.580426 | 1.560940 |
| terminal_first_opcode_oog | 1.637520 | 1.618033 |
| terminal_memory_charge_oog | 1.651153 | 1.631666 |
| terminal_syscall_charge_oog | 1.654931 | 1.635445 |

These fixtures measure loading and loop costs, not signature recovery speed.

### k256 recovery: restore the release default (opt-level 2)

    RATTLE_BENCH_REPS=5 bash scripts/near_sandbox_smoke.sh recovery

From the same sources, Cargo builds two isolated release targets with only
the k256 opt-level varied. Both keep vm-validate at "s" and use the MVP +
wabt recipe above (rustc 1.99.0, Node 22.23.4). The runner rejects normalized
Wasm above 4,000,000 bytes and requires a strict median recovery improvement.
See `target/near-sandbox-tools/recovery/results.json` for raw gas samples.

| k256 | Wasm bytes | One recovery (gas) | return42 control (gas) |
|---|---:|---:|---:|
| "s" | 326,537 | 12,676,195,498,946 | 1,576,077,223,269 |
| 2 | 344,426 | 10,932,134,853,173 | 1,595,563,621,524 |

Each cell reports the median of five identical samples. Local NEAR Sandbox
charged the transaction and all receipts, including contract loading but
excluding one-time deployment and installation. Each state-mode `call`
ran one `rattle_ecrecover` (syscall 10) through WasmNearBackend and k256.
Both profiles returned the known Ethereum address
`2c7536e3605d9c16a7a3d7b1898e529396a65c23` with 12 leading zero bytes
and returned 42 on the control. A separate default release build matched
the speed profile's size, outputs and gas, not its binary hash.

Drop the k256 size override: recovery saves 1.744061 Tgas (13.76%) net
of loading. The extra 17,889 bytes cost 0.019486 Tgas on the control.
For a mix of just these two calls, speed wins above roughly 1.1% recovery
traffic. This single vector cannot predict other workload mixes. No change
to guest gas-v1 pricing.

### Keccak-256: skip duplicate checks in the NEAR host

Run `bash scripts/near_sandbox_smoke.sh keccak` from a checkout containing
`eabe594`. The script builds that revision and the working tree in separate
target directories with the same locked MVP/wabt recipe. Local Sandbox
charged transaction plus receipts, excluding setup. All five calls per cell
returned identical outputs and consumed identical gas. The runner checks
each digest, the 4,000,000-byte cap and strictly lower raw vector medians.
Raw samples: `target/near-sandbox-tools/keccak/results.json`.

| Input | eabe594 gas | Candidate gas | Candidate above return42 |
|---|---:|---:|---:|
| return42 | 1,595,563,621,524 | 1,595,921,999,579 | 0 |
| empty | 2,368,517,567,713 | 2,365,974,908,112 | 770,052,908,533 |
| abc | 2,369,750,199,106 | 2,367,157,351,389 | 771,235,351,810 |
| 16 KiB of 0x42 | 4,577,868,573,193 | 4,575,268,320,672 | 2,979,346,321,093 |
| same payload, hash zero bytes | 3,456,613,773,625 | 3,454,071,114,024 | 1,858,149,114,445 |

Fixed execution and loading dominate short calls: return42 alone costs
1.596 Tgas and skips the state-mode install lookup, validation and dispatch.
For 16 KiB, the matched payload isolates about 1.121 Tgas for the input-dependent
syscall path (guest read, page accounting and software Keccak together),
slightly more than the 1.088 Tgas payload overhead versus empty. These
controls do not time the hash function alone.

Keep the host change: validate the decoded manifest once via
`validate_manifest_fields` and warm the already checked Keccak input range
after charging. No change to gas-v1 or the digest implementation. Savings
range from 0.057% to 0.109% end to end. Normalized Wasm grew from 344,426
to 344,755 bytes; return42 rose 0.022%. Reject the earlier borrowed-buffer
experiment: it raised both short-input medians.

## Host gas update: in-place instruction decoding

Run `./scripts/near_sandbox_smoke.sh benchmark` at `e3ee1ab` and with the
decoder changes, using the same sandbox for both builds. This comparison
used rustc 1.99.0, the MVP release recipe above and the sandbox binary
resolved by near-workspaces (neard 2.6.2, protocol 77). Five transactions
per method per build gave identical min/median/max within each build.
All guest reports matched across builds, including traps, load and execution
gas, and steps. The historical Phase 0 numbers below use earlier artifacts.

| Fixture | Before (Tgas) | After (Tgas) | Saved |
|---|---:|---:|---:|
| return42 | 1.530796 | 1.525817 | 0.3% |
| empty loop | 16.984198 | 5.760195 | 66.1% |
| arithmetic | 52.728051 | 15.919947 | 69.8% |
| calls | 29.054686 | 11.521264 | 60.3% |
| memory | 33.466277 | 14.310846 | 57.2% |
| mock storage reads | 2.597123 | 1.923289 | 25.9% |
| bad container | 1.491943 | 1.495090 | −0.2% |
| bad opcode | 1.500798 | 1.503904 | −0.2% |
| first opcode OOG | 1.574270 | 1.570825 | 0.2% |
| memory charge OOG | 1.600723 | 1.589613 | 0.7% |
| syscall charge OOG | 1.619937 | 1.594728 | 1.6% |

Each decode arm fills the caller’s operand slot directly, avoiding copies
sized for 16 projections on scalar instructions. Boundary scans reuse the
slot and skip the target-check pass only for functions without branches.
Inlining small cursor and stack helpers trades some code size for lower
dispatch cost: normalized Wasm grew from 265,765 to 268,654 bytes (+1.1%).
These measurements do not change the VM schedule or outer budget policy.

## Per-op and loop measurements (Phase 0)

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
- Release wasm uses opt-level = "z"; match dispatch is lowered to `br_table`
  jump tables (60 sites in both raw and normalized WAT; largest table 44
  targets), not an if-else chain.
- Step paths are allocation-free in the probe: 0 allocation calls / 0 bytes
  across 7,005 VM steps, with 21-23 interpreter load allocations (124,888-125,028
  bytes) and 0 host-setup allocations.
- Warm-up/fixed call overhead is represented by the rattle_run baseline
  (1.347227 Tgas); the interpreter load burns 221 cycles for return42 and 299
  cycles for the 1000-iteration empty-loop fixture. The sandbox gas profile
  also shows contract-loading costs inside each call; this fixed cost is larger
  than per-cycle work on cheap loops and must be amortized over real workloads.

### Reproducible artifact/dispatch/allocation evidence

#### opt-level = "z" dispatch and artifact sizes

Commands:

```sh
./scripts/near_sandbox_smoke.sh
stat -c '%s %n' target/wasm32-unknown-unknown/release/rattle_near.wasm \
  target/near-sandbox-tools/dist/rattle_near.wasm
WABT=target/near-sandbox-tools/node_modules/wabt/bin
"$WABT/wasm2wat" target/wasm32-unknown-unknown/release/rattle_near.wasm \
  -o /tmp/rattle_z_raw.wat
rg -c 'br_table' /tmp/rattle_z_raw.wat \
  target/near-sandbox-tools/dist/rattle_near.wat
python3 - <<'PY'
for label, path in [
    ("z_raw", "/tmp/rattle_z_raw.wat"),
    ("z_norm", "target/near-sandbox-tools/dist/rattle_near.wat"),
]:
    lines = open(path).read().splitlines()
    counts = []
    for i, line in enumerate(lines, 1):
        if "br_table " in line:
            tail = line.split("br_table ", 1)[1]
            counts.append((sum(1 for t in tail.split() if not t.startswith("(")), i))
    print(f"{label}_sites={len(counts)} {label}_max_targets={max(c for c,_ in counts) if counts else 0} {label}_max_line={max(counts)[1] if counts else 0}")
PY
```

Raw measured output:

```text
contract_id: dev-86314-34528.test.near
view_output_le_hex: 2a00000000000000
view_matches_expected: true
call_output_le_hex: 2a00000000000000
call_matches_expected: true
call_gas_burnt: 1347227050646 gas
call_gas_burnt_tgas: 1.347227
102962 target/wasm32-unknown-unknown/release/rattle_near.wasm
95848 target/near-sandbox-tools/dist/rattle_near.wasm
60
60
z_raw_sites=60 z_raw_max_targets=44 z_raw_max_line=36226
z_norm_sites=60 z_norm_max_targets=44 z_norm_max_line=36226
```

#### opt-level = "s" artifact-size-only comparison

Commands:

```sh
RUSTFLAGS='-C link-arg=-zstack-size=131072 -C target-cpu=mvp' \
  CARGO_PROFILE_RELEASE_OPT_LEVEL=s \
  CARGO_TARGET_DIR="$PWD/target/near-sandbox-tools/opt-s-target" \
  cargo build -p rattle-near --target wasm32-unknown-unknown --release
WABT=target/near-sandbox-tools/node_modules/wabt/bin
RAW_S=target/near-sandbox-tools/opt-s-target/wasm32-unknown-unknown/release/rattle_near.wasm
mkdir -p target/near-sandbox-tools/opt-s-dist
"$WABT/wasm2wat" "$RAW_S" -o target/near-sandbox-tools/opt-s-dist/rattle_near.wat
"$WABT/wat2wasm" target/near-sandbox-tools/opt-s-dist/rattle_near.wat \
  -o target/near-sandbox-tools/opt-s-dist/rattle_near.wasm
stat -c '%s %n' "$RAW_S" target/near-sandbox-tools/opt-s-dist/rattle_near.wasm
rg -c 'br_table' target/near-sandbox-tools/opt-s-dist/rattle_near.wat
```

Raw measured output:

```text
S_BUILD_EXIT=0
107463 target/near-sandbox-tools/opt-s-target/wasm32-unknown-unknown/release/rattle_near.wasm
101148 target/near-sandbox-tools/opt-s-dist/rattle_near.wasm
64
s_norm_sites=64 s_norm_max_targets=44 s_norm_max_line=38978
```

opt-level "z" is 4,501 bytes smaller raw (102,962 vs 107,463) and 5,300
bytes smaller normalized (95,848 vs 101,148); "s" is measured only as an
artifact-size/dispatch comparison, not as a gas optimization claim.

#### Per-step allocation counts/bytes and warm-up

Command:

```sh
cargo test -p rattle-near --test step_allocation_probe -- --nocapture
cargo test -p rattle-near --no-fail-fast
```

Raw measured output from the probe:

```text
alloc-probe fixture=return42 memory_size=131072 budget=1000000 steps=2 trap=None load_gas=221 exec_gas=14 total_gas_consumed=235 load_alloc_calls=21 load_alloc_bytes=124888 load_realloc_calls=0 host_setup_alloc_calls=0 host_setup_alloc_bytes=0 step_alloc_calls=0 step_alloc_bytes=0 steps_with_alloc=0 max_step_alloc_calls=0
alloc-probe fixture=empty_loop memory_size=131072 budget=2000000 steps=7003 trap=None load_gas=299 exec_gas=49020 total_gas_consumed=49319 load_alloc_calls=23 load_alloc_bytes=125028 load_realloc_calls=0 host_setup_alloc_calls=0 host_setup_alloc_bytes=0 step_alloc_calls=0 step_alloc_bytes=0 steps_with_alloc=0 max_step_alloc_calls=0
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

`cargo test -p rattle-near --no-fail-fast` also passes 7 unit tests plus
the 1 allocation-probe integration test (8 passed, 0 failed).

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

## ECRECOVER input warming: calls_with_large_input_ecrecover_report

Neither historical revision shipped this named fixture. For this experiment
I extended the lifecycle recovery fixture in an isolated workspace. The
state-mode call carries 16,384 bytes: the existing known_eth_vector payload
(digest, v word, r, s), then 16,256 bytes of 0x42. The guest invokes syscall
10 once on the first **128** bytes, overwrites the first 32 with the result,
samples GAS_LEFT and logs [success, remaining gas] as two little-endian u64s.

Matched local Sandbox runs used the MVP/wabt recipe above, 300 Tgas prepaid,
five transactions per build, total transaction plus receipt gas, excluding
deploy/install. Before editing the host, I measured:

| Revision | Wasm bytes | Median outer gas |
|---|---:|---:|
| 75c8719 (requested ancestor) | 326,537 | 13,826,861,362,359 |
| 642a4b8 (branch base) | 344,755 | 12,080,277,803,129 |

The historical difference includes the intervening k256 profile change
at eabe594. Only the comparison against 642a4b8 tests the warm-range edit.

| Matched rerun | Wasm bytes | Median outer gas |
|---|---:|---:|
| 642a4b8 | 344,755 | 12,080,277,803,129 |
| Skip the second input permission check | 344,755 | 12,080,206,223,357 |

Keep the edit: **71,579,772 gas saved per call (0.000593%)**. Each group
had five identical gas readings. All 20 transactions returned the same
zero-padded address `2c7536e3605d9c16a7a3d7b1898e529396a65c23` and logged
`RVM-LOG :0100000000000000414f0b0000000000` (success 1, 741,185 gas left).
This guest log differs from the loop benchmark's 41-byte report.
The single fixture and local gas model limit generalization.

`read_guest_bytes` checks the complete input before charging. After a
successful charge, `mark_range_warm` retains bounds and page accounting
without repeating `check_read`. The host still validates output capacity
before charging and writes only after recovery. No gas-v1 price changes.

Matched request SHA-256 fingerprints:
- install: `68e733735426c51b004579427346cac400c8d3885091d6f45979cbf9340d6753`
- call: `ed2b2b2d9a22bac3cb5e099a6b969817c9ada813c25fc184f3f14e0afdb0eb98`

## MULDIV256: warm the validated input after charging

Run `bash scripts/near_sandbox_smoke.sh muldiv` with commit `d74f879`
available locally. The script builds that baseline and the current tree
separately using the locked MVP/wabt recipe and prints a fresh results.json
path. Local NEAR Sandbox, rustc 1.99.0, Node 22.23.4, 300 Tgas prepaid.
Each median covers five identical transaction-plus-receipt gas readings
for a state-mode call with one syscall 11, excluding deploy and install.
Before the host edit, two baseline deployments matched exactly and the
strict-gain check rejected the tie.

| Case | Status | d74f879 gas | Candidate gas |
|---|---:|---:|---:|
| Floor | 0 | 2,404,363,827,500 | 2,404,292,247,728 |
| Ceiling | 0 | 2,404,362,181,988 | 2,404,290,602,216 |
| Division by zero | 1 | 2,369,416,953,953 | 2,369,345,374,181 |
| Overflow | 2 | 2,369,499,739,862 | 2,369,428,160,090 |

Both builds used 344,755 bytes of the 4,000,000-byte limit. The fixture
divides `(2^256 - 1) * 2` by 7, 0 or 1. It returns 32 + status bytes from
the input address. The runner checks the quotient against BigInt on success
and the unchanged input prefix on arithmetic errors.

Keep the edit: all four medians fell by **71,579,772 gas** (~0.003%).
`read_guest_bytes` validates the 96-byte input before the output capacity
check and the 5,054-cycle gas-v1 charge. Only after successful charging
does `mark_range_warm` warm those pages without repeating the permission
check. These local measurements cover only the listed inputs.

## STORAGE_READ: warm the validated key after charging

Run `bash scripts/near_sandbox_smoke.sh storage-read` with commit `768cc4e`
available locally. The script builds that baseline and the working tree with
the same MVP/wabt recipe and prints a fresh results.json path. Each local
Sandbox call runs eight reads of `aaaa` through NearHost (lifecycle selector
`0x8899aabb`). The runner checks the absent key, then seeds an eight-byte
value and checks the stored bytes before and after the hit series. Misses
stay cold; hits switch to warm pricing after the first read in each call.
The loop declares zero output capacity and discards the descriptor.

| Eight reads per call | 768cc4e median gas | Candidate median gas |
|---|---:|---:|
| Miss | 3,219,718,864,736 | 3,219,138,555,217 |
| Hit | 3,300,811,513,420 | 3,300,231,203,901 |

Each group produced five identical transaction-plus-receipt readings
(excluding setup). Both medians fell by 580,309,519 gas per call (~0.018%).
Normalized Wasm shrank from 344,755 to 344,754 bytes. The change skips only
the redundant guest key permission check after charging and committing I/O.
It leaves gas-v1 prices, buffer validation and storage-slot warmth unchanged.

## STORAGE_WRITE: warm validated key and value ranges after charging

Run `bash scripts/near_sandbox_smoke.sh storage-write` with `3957194` available
locally. The runner builds that baseline and the working tree with the same
MVP/wabt recipe. Each build gets a fresh Sandbox, the same account name and
the same key sequence. Random account paths skewed the first control; with
matched accounts, identical Wasm tied on all 15 calls and failed the strict gate.

Each call uses lifecycle selector `0x66778899` with a four-byte guest key.
The runner checks persisted bytes before and after each call, including
presence of a zero-length value. Setup and overwrite seeding fall outside
the measured transaction-plus-receipt gas. Both the five-call median and
each matched sample must improve in every case.

| Write | 3957194 median gas | Candidate median gas | Saved per call |
|---|---:|---:|---:|
| Fresh, 8 bytes | 2,859,802,532,919 | 2,859,667,554,657 | 134,978,262 |
| Replace 8 bytes with 8 different bytes | 2,927,363,230,077 | 2,927,228,251,815 | 134,978,262 |
| Fresh, empty | 2,890,560,562,455 | 2,890,475,772,309 | 84,790,146 |

Normalized Wasm grew from 344,754 to 344,760 bytes. Only the post-charge
permission rechecks changed. The host still validates both inputs before
charging, commits I/O before warming pages, and skips empty value ranges.
Guest gas-v1 pricing, buffered writes and storage-key warmth stay unchanged.

## STORAGE_REMOVE: warm the validated key after charging

Run `bash scripts/near_sandbox_smoke.sh storage-remove` with `69e30fa`
available locally. The runner builds that revision and the working tree
with the same MVP/wabt recipe. Each fresh Sandbox uses the same account
and four-byte keys. Selector `0x778899aa` removes one key per call.
The runner checks the starting value (including present-empty) or absence
and confirms absence after each removal. Only the measured transaction
and its receipts count toward gas, not setup or seeding.

| Remove | 69e30fa median gas | Candidate median gas | Saved per call |
|---|---:|---:|---:|
| Missing | 2,791,886,051,700 | 2,791,812,559,877 | 73,491,823 |
| Present, 8 bytes | 2,843,180,106,924 | 2,843,106,615,101 | 73,491,823 |
| Present, empty | 2,843,057,441,964 | 2,842,983,950,141 | 73,491,823 |

All five matched samples per case improved by the same amount. Identical
builds tied on all 15 calls and failed the strict gate. Normalized Wasm
shrank from 344,760 to 344,759 bytes. The host still validates the key
before charging, commits I/O before warming pages, drops the prefixed
key from the warm set and buffers removal. Only the duplicate page
permission check changed; guest gas-v1 pricing did not.

## EMIT_LOG: warm validated topic and data ranges after charging

Run `bash scripts/near_sandbox_smoke.sh emit-log` with `3fd8a3f` available
locally. The script builds both revisions with the same MVP/wabt recipe,
then installs the same generated guest at matching accounts in fresh local
Sandboxes. Each call emits four logs with two distinct 32-byte topics and
either 33 data bytes or none. The runner checks all four frames byte for
byte, plus the empty return. Gas includes the transaction and receipts,
not setup. Each row reports the median of five calls per build.

| Data per log | 3fd8a3f gas | Candidate gas | Saved per four-log call |
|---|---:|---:|---:|
| 33 bytes | 2,733,407,359,375 | 2,732,868,605,039 | 538,754,336 |
| Empty | 2,640,323,193,508 | 2,639,985,191,636 | 338,001,872 |

All ten matched calls improved. Identical builds tied and failed the strict
gate. Normalized Wasm grew from 344,759 to 344,775 bytes (+16), below the
4,000,000-byte limit. The host still checks permissions, decodes topics,
checks limits, charges gas-v1 and commits the log budget before warming
nonempty ranges and buffering the log. Only duplicate permission walks
changed.

## KERNEL_CALL: warm the validated request after charging

Run `bash scripts/near_sandbox_smoke.sh kernel-call` with `4c10069`
available locally. The ordinary lifecycle entry point lacks a kernel
scheduler. The script first measures ordinary MVP/wabt Wasm size, then
links the same Sandbox-only export from `scripts/kernel_call_bench.rs`
into disposable copies of both builds. No production export changes.

Each fresh Sandbox uses the same account and five matched transactions.
Each transaction builds a registry and runs a caller through
`execute_kernel_v1` with four synchronous calls to the lifecycle echo
selector `0x11223344` (44-byte header, 33 argument bytes, 64-byte output
capacity). The runner checks four child echoes, four resumed caller
replies, 500 total royalties and matching guest gas (65,939 cycles).
Reported NEAR gas includes transaction and receipt costs, including
registry setup, but excludes Wasm deployment.

| Metric | 4c10069 | Candidate |
|---|---:|---:|
| Median gas per four-call transaction | 4,513,320,041,991 | 4,513,029,342,584 |
| Sandbox Wasm bytes | 369,485 | 369,484 |
| Ordinary Wasm bytes | 344,775 | 344,774 |

Every pair saved 290,699,407 gas. Identical builds tied and failed the
strict gate. Both artifacts stayed below 4,000,000 bytes. The host still
checks the header, static mode, output capacity and pending dispatch before
charging. Only the second request permission walk changed; gas-v1 pricing
and dispatch order stayed unchanged.

## ECRECOVER: reuse pre-charge output validation

**Keep.** All ten matched calls saved 53,233,097 NEAR gas each against
`8c143ade866868ac4d3200b53ad607dc73c23075`. Normalized Wasm grew from
344,774 to 344,991 bytes (+217). Only NearHost ECRECOVER uses
`write_prevalidated_guest_bytes`: the host still checks all 32 output bytes
before charging, and the backend cannot change the guest mapping. The helper
checks result length, copies via `LinearMemory::copy_into` and marks only
pages containing copied bytes. No general writer or gas-v1 change.

Fresh locked release builds used the same MVP/wabt recipe and compiler
profile, separate target directories and fresh local Sandboxes at
`recovery.test.near`. Each call used 300 Tgas prepaid. Samples include
transaction and receipt gas, excluding deployment and installation.

| Case | Run | 8c143ad gas | Candidate gas |
|---|---:|---:|---:|
| large | 1 | 12076791574154 | 12076738341057 |
| large | 2 | 12076791574154 | 12076738341057 |
| large | 3 | 12076791574154 | 12076738341057 |
| large | 4 | 12076791574154 | 12076738341057 |
| large | 5 | 12076791574154 | 12076738341057 |
| invalid | 1 | 2437940514062 | 2437887280965 |
| invalid | 2 | 2437940514062 | 2437887280965 |
| invalid | 3 | 2437940514062 | 2437887280965 |
| invalid | 4 | 2437940514062 | 2437887280965 |
| invalid | 5 | 2437940514062 | 2437887280965 |

An isolated copy of the lifecycle fixture generator produced one shared
`calls_with_large_input_ecrecover_report` guest. It recovers in place on
the first 128 bytes, logs status and GAS_LEFT as little-endian u64s, and
returns all 32 output bytes. Both builds matched on every call:

- **large:** 16,384 bytes (`known_eth_vector` plus 16,256 bytes of 0x42);
  status 1, twelve zero bytes followed by `2c7536e3605d9c16a7a3d7b1898e529396a65c23`.
- **invalid:** 128 bytes (same vector with r zeroed); status 0, 32 zero bytes.
- Both cases reported 741,232 guest cycles remaining.

Request SHA-256 fingerprints:
- install: `02e6e84c14828e487bbe10852efe49e2e22fd4bf772fba17ff2e05312309c81c`
- large: `7fe233ab52bcc347f6a0e49aa570e4f1f847a90c03cf42f8c1db9d0bcc5129dc`
- invalid: `5b79654d84724a5252b83d91910f859c30f2f3a04baea649e58ff13ec523263a`

The focused helper test and seven ECRECOVER replay tests passed, including
oversized and empty results, exact page boundaries, a 31-byte writable
buffer and a failed charge one cycle short. Workspace checks passed;
`cargo test --locked --workspace --no-fail-fast` reported 905 passed,
0 failed, 0 ignored. Clippy completed with warnings.

## MULDIV256: reuse pre-charge output validation

**Keep.** All 20 matched calls used less gas than `2e87e29f1fdd2c014d1bb4a2007648f72f2b24e1`.
Normalized Wasm shrank from 344991 to 344969 bytes (−22).

NearHost validates all 32 output bytes before charging. Input warming only
sets page bits. The backend receives references to three local copies and
a rounding flag, never the guest memory borrowed by `ecall`. The Wasm
implementation calls `compute_mul_div_u256` on those values alone. Neither
step can change the output mapping. Only status 0 writes the quotient;
1 and 2 return without writing, and unknown statuses trap with HostError.

Used the locked release MVP/wabt recipe in `scripts/near_sandbox_smoke.sh`
with separate targets and one shared `--muldiv` fixture set. An isolated
copy of `scripts/near_muldiv_benchmark.cjs` ran each build in a fresh local
Sandbox at `muldiv.test.near` with 300 Tgas prepaid. The stock script pins
an older baseline. Each row gives the exact transaction-plus-receipt gas
for **each of five identical readings** per build, excluding setup. The
runner checked the quotient or unchanged input prefix and status length.

| Case | Status | 2e87e29 gas | Candidate gas | Saved per call |
|---|---:|---:|---:|---:|
| floor | 0 | 2404549321348 | 2404239860526 | 309460822 |
| ceil | 0 | 2404547675836 | 2404238215014 | 309460822 |
| divZero | 1 | 2369602447801 | 2369585065359 | 17382442 |
| overflow | 2 | 2369685233710 | 2369666205756 | 19027954 |

The writer swap alone added one Wasm byte and cost 1,089,295 extra gas
on both failure cases. Combining the two nonzero match arms still lost
on division by zero. The retained version rejects statuses above 2,
writes on zero, then returns the status directly.

Five focused MULDIV256 replays passed, including exact writable boundaries,
one-byte overruns, failed charges, partial overlap and backend errors.
`cargo check --locked --workspace` passed. `cargo test --locked --workspace
--no-fail-fast` reported 907 passed, 0 failed, 0 ignored, including the
gas-v1 snapshot. Clippy completed with warnings.
