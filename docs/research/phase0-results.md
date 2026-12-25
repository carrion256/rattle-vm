# Phase 0 results and environment evidence

This ledger records the Phase 0 deliverables from
`docs/roadmap.md` ("Spike: prove the path end-to-end") and the environment
evidence referenced by `docs/open-questions.md` Q6 and
`docs/design/security-review.md` J.10/J.14. It distinguishes reproduced
artifacts from evidence that still requires a Rattle build.

## Pinned compiler inputs

| Item | Pin / evidence |
|---|---|
| Inspected Rattle baseline | `anthropics/rattle@3237c149` (initial public commit; `docs/design/CONVENTIONS.md` §1, Q6) |
| OpenRattle development compiler | `openrattleorg/rattle@163b03906d4975a2dda42ca4547afa9171dc39f6`, source hash `sha256-cipr+/iN5xqa94pgKzEEZ9Iml77lmjkTyzBcmOePKqE=` in `nix/openrattle.nix` |
| Rattle toolchain pin | `nightly-2026-08-15` minimal `x86_64-unknown-linux-musl`, vendored Cargo deps (`nix/openrattle.nix`) |
| MIR encoding | `mir_encoding = 1` (`MIR_ENCODING_V1`, `docs/design/lowering.md` §2) |
| Phase 0 MIR fixture | `tests/fixtures/return42.bodies` (274 bytes, sha256 `6597b454d510d330802f37862f535ee69a143b1089676f7926aeabed79cd18f6`) |
| Hand-lowered bytecode fixture | `crates/rattle-near/tests/fixtures/return42.rvm` (220 bytes, sha256 `d063886d9eb9340385999f687f090748b4f3c943a9232836492e5a8bc7ae7e7f`) |

The checked-in `return42.bodies` fixture's first line is
`rattle a557fe8609490d52 bodies`. That header hash is not the
`3237c149` baseline documented in Q6; the fixture came from the OpenRattle
development build and baseline compatibility remains an open Q6 item (also
noted in `OPTIMIZATION-NOTES.md`). Do not treat the fixture as evidence of
the `3237c149` pack format until re-captured or verified against that build.

## Rattle build status

The pinned Nix package is the reproducible build path:

```sh
nix build .#openrattle          # result/bin/rattle
nix profile install .#openrattle
nix develop --no-pure-eval .#default -c bash -lc 'command -v rattle; echo "$RATTLE_BIN"'
```

`nix/openrattle.nix` runs `./bootstrap.sh` in the pinned source with the
pinned nightly toolchain and offline vendored crates. Upstream documents a
4–6 hour, 32 GiB-RAM five-stage bootstrap; the final stage-5 binary is
installed unmodified.

**Build attempt recorded (this workspace, 2026-12-22 UTC):**

```sh
timeout 45s nix build .#openrattle --no-link --print-out-paths 2>&1; echo EXIT_CODE=$?
```

Result `EXIT_CODE=124` (killed by the 45 s bound): Nix was still
prefetching/building the pinned transitive toolchain and dependency
closures (`rust-std`, `rustc-1.99.0-nightly-2026-08-15`, `fetch-cargo-vendor`,
`source.drv`, cargo/curl/python support) from `cache.nixos.org` and had not
reached the OpenRattle `./bootstrap.sh` stage. This is an environment/time
blocker, not a recipe failure; the full documented bootstrap is 4–6 hours.
The pinned source and dependencies were not available in the Nix store before
this attempt. **No full build, build time, or clean-machine run is claimed
here**; the build-time and clean-machine reproducibility fields of Phase 0
remain open until the bootstrap completes on the pinned x86-64 Linux host and
its full log is appended below. Because this workspace has no built `rattle`
binary, the `rattle bodies` capture command could not be re-run here; the
checked-in fixture above is the earlier OpenRattle-development capture with the
`a557fe...` header.

## Reproduced local environment

Captured in the development container (commands run from the repo root):

```text
rustc 1.99.0 (b940084d7 2026-09-28) (built from a source tarball)
cargo 1.99.0 (5f94df478 2026-08-27)
node v22.23.4
Python 3.14.8
Linux lilith 7.3.1 #1-NixOS SMP PREEMPT_DYNAMIC @1793362192 x86_64 GNU/Linux
```

NEAR sandbox tooling is pinned by `scripts/near_sandbox_smoke.sh`:
`near-workspaces@5.0.0`, `near-sandbox@0.3.6`, `wabt@1.0.36`.

## Hand-lowered program and sandbox run

`crates/rattle-near/tests/fixtures/return42.rvm` is the hand-written
`PUSH_CONST 0; RETURN` container for `return42` (seven mandatory sections
`FUNCTIONS..EXPORTS`, no embedded manifest). It is exercised by:

```sh
cargo test -p rattle-near --no-fail-fast
./scripts/near_sandbox_smoke.sh
```

The sandbox smoke script builds the `rattle-near` wasm32 cdylib, normalizes it
through wabt for the near-sandbox MVP feature set, deploys it, calls
`rattle_run` and the fixed-budget `view` export, and checks both return
bytes. Recorded run output (exit 0):

```text
contract_id: dev-10022-25312.test.near
expected_output_le_hex: 2a00000000000000
view_output_le_hex: 2a00000000000000
call_output_le_hex: 2a00000000000000
call_gas_burnt: 1347823984306
call_gas_burnt_tgas: 1.347824
```

The expected little-endian output is `2a00000000000000` (word 42). The
earlier pre-digest-build table (`1.347227 Tgas`) and the full per-op benchmark
are in `OPTIMIZATION-NOTES.md`; re-pin per build/protocol under Q4.

## Gas-adapter calibration (measured 2026-12-22 UTC)

`./scripts/near_sandbox_smoke.sh benchmark` ran the real local NEAR sandbox
against the MVP-normalized `rattle_near.wasm` (`near-workspaces@5.0.0`,
`near-sandbox@0.3.6`, `wabt@1.0.36`). Each fixture ran 5 times with identical
medians. `gross ratio` is the script's `outerGasMedian / innerExecGas` (it
includes the fixed baseline, so it is conservative):

| Fixture | Inner exec gas | Outer median | Gross ratio (outer/inner) |
|---|---:|---:|---:|
| baseline `rattle_run` | — | 1.457317 Tgas | — |
| empty loop | 49,020 | 16.893511 Tgas | 344,624,857.9 |
| arithmetic loop | 157,034 | 52.597866 Tgas | 334,945,719.5 |
| call loop | 85,080 | 28.954126 Tgas | 340,316,474.3 |
| memory loop | 99,086 | 33.365716 Tgas | 336,734,921.6 |
| storage read loop | 1,215,804 | 2.522685 Tgas | 2,074,911.3 |
| terminal bad container | 0 | 1.416943 Tgas | — |
| terminal bad opcode | 0 | 1.425798 Tgas | — |
| terminal first-opcode OOG | 0 | 1.500860 Tgas | — |
| terminal memory-charge OOG | 22 | 1.527310 Tgas | — |
| terminal syscall-charge OOG | 33 | 1.546503 Tgas | — |

Worst measured fixed terminal overhead is **1.546503 Tgas** (syscall-charge
OOG); worst gross charged ratio is **344,624,857.9 outer gas per inner VM
gas** (empty loop). The local pinned sandbox (protocol 88) still caps one
transaction at **300 Tgas**, so the benchmark invokes at 300 Tgas (env
`RATTLE_BENCH_MAX_CALL_GAS`); newer networks expose a 1000-Tgas budget, which
is the ceiling used by `gas_calibration.rs` for adapter budget derivation.

Pinned in `CALL_ADAPTER_GAS_CONTRACT_V1`:

- `k_outer_gas_per_vm_cycle = 400_000_000` (~16% over worst gross ratio);
- `base_overhead = 2_000_000_000_000` (~29% over worst terminal overhead);
- affine code/input/memory byte overheads stay at 100/100/1.

At a 1000 Tgas caller prepaid, `derive_vm_budget` yields ~2.495M VM gas after
base/affine overhead. The optimized 38-vector vault math fixture consumes
**169,813 VM gas** (ceiling 180,000), fitting that derived budget with ~2.3M
VM gas headroom. Per-entrypoint host replay ceilings are deposit/withdraw/
redeem <= 340,000 VM gas (measured ~334k each) and views <= 60,000 (measured
~50.8k). Re-measure per interpreter/wrapper/protocol release under Q4.

## Phase 0 exit-evidence mapping

| Roadmap Phase 0 item | Evidence here / in repo |
|---|---|
| Build OpenRattle pinned and log toolchain/time | Pinned package + commands above; bootstrap execution/time log **still owed** |
| MIR bytes fixture + pack notes | `tests/fixtures/return42.bodies`, `tests/fixtures/README.md`, `docs/design/lowering.md` §2; Q6 baseline-header caveat above |
| Hand-written `.rvm` + instruction notes | `crates/rattle-near/tests/fixtures/return42.rvm`, `examples/reduced-audit-surface/README.md`, `crates/rattle-mir-lower/src/example.rs` |
| Minimal NEAR wrapper + sandbox call | `crates/rattle-near`, `scripts/near_sandbox_smoke.sh`, `scripts/near_sandbox_smoke.cjs` |
| Tgas benchmark + go/no-go memo | `OPTIMIZATION-NOTES.md` (reproduce with `./scripts/near_sandbox_smoke.sh benchmark`) |

## Residual risks

- Q6 fixture provenance: the bodies fixture header is `a557fe...`, not the
  `3237c149` baseline; pack compatibility is unverified.
- Q4/Q6 reproducibility: the initial `nix build .#openrattle` attempt hit the
  45 s bound while prefetching the pinned Nix toolchain/dependencies (exit 124;
  it had not reached `./bootstrap.sh`). Re-run without the short bound on the
  pinned host and append the full toolchain/build-time log before relying on
  Phase 0 environment evidence.
- The gas constants measured before the install-digest build change should be
  re-measured per interpreter/wrapper build (Q4).
