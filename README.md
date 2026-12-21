# rattle-vm

A **contract VM for Rattle programs** — a subset of Rattle's MIR lowered to a compact
bytecode and executed by a `no_std` WASM interpreter that can run as a NEAR smart
contract (or any WASM chain, given a host adapter).

> **Status: pre-implementation design + crate skeletons.** Nothing here executes a
> real Rattle program yet. The design and its trust boundary are documented; code
> is scaffolding with `todo!()` where the hard parts go. Treat the proof-status
> field in every manifest as the honest label: today the only true one is
> `unproven`.

## The idea in one paragraph

[Rattle](https://github.com/openrattleorg/rattle), a verified systems language
originally developed by Anthropic, proves
contracts about **MIR**, its intermediate representation, and proves each backend
preserves MIR semantics down to x86-64 bytecode. Its compiler emits x86-64 Linux
only, and its MIR interpreter is proven safe but not proven faithful to the
semantics. `rattle-vm` is a **new backend over the same MIR** — not over source — for
a target that can run inside a blockchain contract: a MIR subset (single-threaded,
no floats, no vectors, no atomics, no witness tables, no arbitrary pointers-to-int)
lowered to a bytecode executed by an interpreter in WASM. The endgame theorem is
the analogue of Rattle's existing refinement theorem:

> every run of the VM corresponds to a run of its MIR.

Until that theorem exists, attested `VerifiedSource` programs are
**"verified source, unverified runtime"**; default `Unproven` programs are
**"unverified source, unverified runtime"** — see `docs/design/trust-model.md`.

## Crate map

| Crate | Role |
|---|---|
| `crates/vm-types` | Primitive types: `Gas`, `GuestAddr`, `Registers`, `ErrorCode`, context structs |
| `crates/vm-spec` | Canonical spec: profile, bytecode encoding/opcodes, syscall IDs, limits, manifest schema |
| `crates/vm-memory` | Linear guest memory, region table, page accounting |
| `crates/vm-gas` | Versioned gas schedule `gas-v1` (bytecode instructions, memory, syscalls) + `GasMeter` |
| `crates/vm-syscalls` | Stable syscall ABI (`SyscallHandler::ecall` style), host boundary |
| `crates/vm-exec-core` | `step(state, memory, syscalls, gas, schedule)` — decode + execute one instruction |
| `crates/vm-interp` | Reference interpreter, `no_std`, `wasm32`-first |
| `crates/vm-validate` | Deploy-time subset checker + manifest (`rattle-vm-validate`) |
| `crates/vm-conformance` | Deterministic vectors + differential harness vs `rattle interpret --seed` |
| `crates/rattle-mir-lower` | MIR-subset gate + lowering to bytecode (audit surface, std tools) |

## Documentation map

- `docs/research/feasibility-brief.md` — the full research brief: what Rattle gives you, the NEAR constraints, precedents, the proof gap, phased plan
- `docs/research/rattle-repo-map.md` — where the authority lives in the Rattle repo
- `docs/research/near-constraints.md` — current NEAR/WASM limits (protocol 88 / nearcore 2.14.0) with sources
- `docs/research/precedents.md` — Aurora, CKB-VM, PolkaVM, wasmi, WasmCert
- `docs/design/CONVENTIONS.md` — shared decisions every crate must follow (read this first)
- `docs/design/architecture.md` — crate graph, call flow, lifecycle from MIR to deployed bytecode
- `docs/design/bytecode-v1.md` — container format + instruction set
- `docs/design/mir-subset-v1.md` — what MIR statements/rvalues survive the gate and why
- `docs/design/lowering.md` — MIR → bytecode pipeline
- `docs/design/memory-model.md` — blocks, regions, pages, warm/cold
- `docs/design/gas-v1.md` + `docs/gas-schedules/gas-v1.{json,md}` — gas schedule and rationale
- `docs/design/syscalls-v1.md` — syscall ABI v1
- `docs/design/interpreter.md` — the reference interpreter and its `step` loop
- `docs/design/validation-and-manifest.md` — subset checker + manifest fields
- `docs/design/conformance.md` — differential + fuzz testing plan
- `docs/design/trust-model.md` — what is proven, trusted, unproven
- `docs/design/abi-and-lifecycle.md` — call envelope, install state namespacing, error-code → host mapping, determinism checklist
- `docs/design/verification-plan.md` — Phase-2 theorem obligations T1–T8 composing into `IsRunByVm`
- `docs/design/security-review.md` — trust boundaries, attack surfaces A–I, auditor checklist
- `docs/design/glossary.md` — definitions with sources
- `docs/design/ashen-alignment.md` — what was borrowed from ashen and what was deliberately not
- `docs/roadmap.md` — phased plan with deliverables and exit criteria
- `docs/open-questions.md` — decisions still owed
- `examples/` — use-case notes: high-assurance value logic, safety-critical policy predicates, proof-carrying verification registry, reduced audit surface

## Layout conventions

All `vm-*` crates are `#![no_std]`, `#![forbid(unsafe_code)]`, and deny
`clippy::panic/unwrap_used/expect_used` outside tests, mirroring ashen's VM crates.
`rattle-mir-lower` and `vm-conformance` are std-side tools. Little-endian
throughout. Guest addresses are 32-bit (`u32`) — the NEAR/WASM address space.

## Building

```
cargo check --workspace            # all crates
cargo test  -p vm-conformance     # when vectors exist
cargo build --target wasm32-unknown-unknown -p vm-interp --release   # no_std wasm32 library, not a contract
```

(Developed and checked with `rustc 1.99.0`; no external runtime dependencies in the
`vm-*` library crates — `vm-conformance` may use `serde_json` in dev-deps to check
`gas-v1.json` against the compiled-in schedule.)

This produces `libvm_interp.rlib`, not a `.wasm`/cdylib. The deployable NEAR
wrapper contract crate is Phase 0 work, not yet implemented.

### OpenRattle compiler (Nix)

The pinned OpenRattle compiler (`163b03906d4975a2dda42ca4547afa9171dc39f6`) is
packaged in `nix/openrattle.nix` as the `openrattle` flake package and is
included in the devenv shell as `rattle`, with `RATTLE_BIN` set for the
differential conformance harness.

```sh
nix build .#openrattle             # result/bin/rattle
nix profile install .#openrattle   # optional: install rattle on PATH
nix develop --no-pure-eval .#default -c bash -lc 'command -v rattle; rattle --help | head -1; echo "$RATTLE_BIN"'
```

The build is reproducible: OpenRattle source, the `nightly-2026-08-15` Rust
toolchain, nixpkgs/rust-overlay and vendored crates are all pinned. Because the
compiler is self-hosting, the first build runs the full five-stage bootstrap
(about 4-6 hours and 32 GiB RAM on x86-64 Linux) and is cached in the Nix store
afterwards; the stage-5 binary is installed unmodified. `MIR_ENCODING_V1` stays
1 and existing fixture provenance stays at the `3237c149` baseline until
binary compatibility with OpenRattle is demonstrated (`docs/open-questions.md`
Q6).

#### Smoke test

With the dev shell active (`rattle` on `PATH`, `RATTLE_BIN` set), a minimal
build/interpret smoke against a small MIR fixture uses the pinned source
exposed by the flake:

```sh
src=$(nix eval --raw .#packages.x86_64-linux.openrattle.src)
work=$(mktemp -d)
echo 'fn main() -> u8 { 42 }' > "$work/app.rt"
rattle interface --crate-name core --library-crates core --output "$work/core.rti" "$src/rattle/library/core/src/lib.rt"
rattle codegen-interface --crate-name core --library-crates core --output "$work/core.rtc" "$src/rattle/library/core/src/lib.rt"
rattle mir --crate-name app --library-crates core --output "$work/app.rtm" --interface "$work/core.rti" --codegen-interface "$work/core.rtc" "$work/app.rt"
rattle mir --crate-name core --library-crates core --output "$work/core.rtm" "$src/rattle/library/core/src/lib.rt"
rattle interpret --crate-name app --output "$work/app.result" "$work/core.rtm" "$work/app.rtm"
cat "$work/app.result"   # returned 42
```

This exercises OpenRattle's MIR producer and interpreter; decoding OpenRattle's
packed MIR into `.rvm` is still pending in `rattle-mir-lower`.

## Multi-agent development (Jujutsu)

Parallel agent work uses Jujutsu (jj >= 0.46): the primary workspace stays
colocated (`.jj` + `.git`), while child agent workspaces are created with
`jj workspace add --no-colocate` so agents are VCS-blind. Enter the dev shell
with `direnv allow` or `nix develop --no-pure-eval .#default`;
`flake.nix`/`devenv.nix` provide jj, `just`, Python, Git, and a Rust stable
toolchain with the `wasm32-unknown-unknown` target. The workflow is exposed through `justfile` and `scripts/jj_swarm.py`
(see `AGENTS.md` and `.agents/skills/jj-swarm/SKILL.md`).

```sh
just jj-setup                       # one-time colocated init + guardrail config
just jj-check                       # verify jj colocation/config
just jj-swarm-fanout RUN_ID "slug:prompt" ...
just jj-swarm-status RUN_ID
just jj-swarm-merge RUN_ID BRANCH [--push]
just jj-swarm-stack RUN_ID BRANCH [--push]
just jj-swarm-cleanup RUN_ID
```

## Current state (verified)

On lilith (`/var/lib/hermes/projects/rattle-vm`, `rustc 1.99.0`):

- `cargo check --workspace` — clean, 0 warnings
- `cargo test --workspace --no-fail-fast` — **175 passed, 0 failed**
- `cargo build -p vm-interp --target wasm32-unknown-unknown --release` — compiles

Code status: `vm-spec`/`vm-types`/`vm-memory`/`vm-gas`/`vm-syscalls`/`vm-validate`
/`rattle-mir-lower` have real logic + tests; `vm-exec-core`/`vm-interp` implement
control flow, locals, integer ALU and `SYSCALL` wiring with `todo!()` on the heavy
ops (aggregates, `LOAD`/`STORE` projections, casts, `CALL`, `SWITCH`,
`ALLOC_STORAGE`/`FREE_STORAGE`). Nothing here executes a real Rattle program yet;
the only honest `proof_status` is `Unproven` (or `VerifiedSource` once Rattle has
checked the MIR contracts — which no pipeline has done here yet).

## License

MIT + NO CLAUDE License (MITNC-1.0). See [LICENSE](LICENSE).
