# AGENTS.md — rattle-vm

Operating instructions for coding agents in this repository. Read this file and
`docs/design/CONVENTIONS.md` before changing code. The design docs are the
authority; this file is the short, enforceable summary.

## 1. What this repo is

A contract VM for `rattle` MIR: a small trusted lowerer turns a single-threaded
MIR subset into `.rvm` bytecode, and a `no_std` interpreter runs it in a
`wasm32` smart contract (NEAR first). Proofs are about **MIR**, never source.

**Current state (verify before claiming):** core VM, packed MIR decoding and
MIR lowering are implemented, and the differential runner (`rattle bodies` +
`rattle-mir-lower` + `rattle interpret` vs `vm-interp`) supports real sweeps
with pinned OpenRattle. See `docs/design/conformance.md` §(b)–(c) for evidence
and limitations. `cargo check --workspace` passes,
`cargo test --workspace` passes across all crates, and `vm-interp` and
`rattle-near` build for `wasm32-unknown-unknown --release`. The interpreter/
executor (all opcodes including aggregate `CALL`/`RETURN`, `WithStorage`,
typed-stack validation and discriminant checks), gas/memory/syscall boundaries,
conformance vectors, mutation corpus, and deploy manifest helpers are
implemented and tested. `rattle-near` builds a `wasm32` cdylib with state-mode
lifecycle (`install`/`call`/`view`/`info`), install policy & storage-stake
enforcement, buffered transaction-scoped `HostChangeSetV1`, and replay tests.
`rattle-mir-lower` decodes packed Rattle `MirFile`/`bodies` bytes and lowers
the resulting `MirProgram` through layout/emission (validated with
`vm-validate`); `vm-conformance::differential` runs the bounded seed sweep.
Phase 2 proofs/`VerifiedRuntime` do not exist.

**Honest label rule:** never call anything `VerifiedRuntime`. Until the Phase 2
`IsRunByVm` theorem and progress lemma exist, an attested `VerifiedSource`
program is **"verified source, unverified runtime"**; the default `Unproven`
program (manifest `proof_status` defaults to `Unproven`) is **"unverified
source, unverified runtime"**. See `docs/design/trust-model.md` §6.

## 2. Read this first (authority order)

1. `docs/design/CONVENTIONS.md` — frozen shared decisions for v1. If a decision
   here is wrong, change it in the **same change** as the code that depends on it.
2. The design doc for the area you touch (see `README.md` Documentation map):
   bytecode-v1, mir-subset-v1, lowering, memory-model, gas-v1, syscalls-v1,
   interpreter, validation-and-manifest, conformance, trust-model,
   abi-and-lifecycle, verification-plan, security-review, glossary,
   ashen-alignment.
3. `docs/open-questions.md` — unresolved decisions and their **defaults**.
   Never let a default harden into an undocumented fact; when a question is
   resolved, record the answer in `CONVENTIONS.md` and link the change.
4. `docs/roadmap.md` — phase boundaries, exit criteria, and what evidence is
   owed (Phase 0 measurements, Phase 1 validation, Phase 2 proofs).
5. Crate `README.md` for the crate you touch.

Treat design docs as part of the diff: code and its doc/table must agree **in
the same change**. Unverified claims are a bug.

## 3. Hard invariants (do not violate)

### Guest kernels: Rattle first

- Implement every contract kernel and its entry points in checked-in `.rt`
  source. For Morpho, keep the guest sources alongside the kernel crate or
  link their exact paths from the crate README. Use Rust only for independent
  references, differential exploration and test/build harnesses, never as
  the guest implementation. This rule does not change the VM language.
- Compile the actual source through pinned OpenRattle (`RATTLE_BIN`, §7).
  Do not hand-construct or patch MIR to implement a kernel, wrapper or
  missing host operation. Keep legacy MIR fixtures clearly labelled as tests;
  never substitute them for source-built artifacts.
- If the toolchain blocks an operation, record a reproducer and the missing
  behavior. Leave that kernel incomplete rather than shipping a Rust fallback.

### Language and dependency policy

- Every `vm-*` crate is `#![no_std]`, `#![forbid(unsafe_code)]`, and denies
  `clippy::panic`, `clippy::unwrap_used`, `clippy::expect_used` outside tests
  (`#![cfg_attr(not(test), deny(...))]`, allowed in `cfg(test)`). `alloc` is
  available; `#[cfg(test)] extern crate std;` is allowed for tests.
- `rattle-mir-lower` and `vm-conformance` are `std` crates (tools/tests).
- **No external runtime dependencies** in `vm-*` crates. `vm-conformance` may
  use `serde_json` as a dev-dependency only (gas snapshot test).
- The crate dependency DAG in `CONVENTIONS.md` §11 must stay acyclic. Do not add
  an edge or a dependency without updating that section and the docs.
- No runtime JSON parsing in shipped crates; gas numbers are compiled-in
  `const` tables in `vm-gas`.
- No `HashMap`/`HashSet` in `vm-*` (iteration order nondeterminism). Use
  slices, arrays, or declaration-ordered `Vec`s.
- No `std::time`, randomness, `env::used_gas`, or platform-dependent arithmetic
  in guest-visible code. Determinism is consensus-critical.

### Platform and encoding

- Little-endian everywhere.
- Guest addresses are 32-bit (`GuestAddr = u32`); values are 64-bit slots
  (`Word = u64`), pointers stored zero-extended in the low 32 bits.
- Logical pricing page = 4096 bytes; wasm page = 65536 bytes; NEAR memory is
  64 MiB initial / 128 MiB max (2048 wasm pages). The default guest-memory cap is
  64 MiB (`NEAR_INITIAL_MEMORY_BYTES_V1`) with lazy 4 KiB backing chunks; there
  is no guest `Executable` region and `[0, 65536)` is unmapped `Null`.
  `ResourceLimits::fits_near_v1` must check the **sum** of all regions, not each
  individually (`CONVENTIONS.md` §15).
- Single-threaded v1: no threads, atomics, floats, vectors, 128-bit ints,
  witness tables, function-pointer/indirect calls, pointer provenance,
  cross-contract calls, promises, async, or precompiles. `CONVENTIONS.md` §3/§5
  and §13 are the non-goal list.
- MIR subset gate invariant: **when unsure, reject.** The subset can grow with
  proofs; it cannot shrink without breaking deployed contracts. The same
  allowlist is enforced twice: at lowering (`rattle-mir-lower`) and at deploy
  (`vm-validate`).

### Frozen numbers and versioning

- `PROFILE_ID_V1`, `BYTECODE_VERSION_V1`, `CONTRACT_ABI_VERSION_V1`,
  `GAS_SCHEDULE_ID_V1`, `TRANSLATOR_VERSION_V1`, `MANIFEST_SCHEMA_VERSION_V1`
  and the `RVM\x01` magic live in `vm-spec` (single source of truth).
- Opcode numbers are assigned in `vm-spec::opcodes` (`Opcode` + `ALL_OPCODES` +
  `to_u16`/`from_u16`) and must match `docs/design/bytecode-v1.md` **exactly**.
  Unassigned numbers are invalid. **Never reuse** a number, including `0x09xx`
  reserved slots.
- Error codes (`vm-spec::ErrorCode`, 0 + 1xx–6xx) and syscall IDs are frozen
  once assigned. New codes take the next free number in the correct range.
  Pre-VM/host-ABI errors live in `HostCode` in `vm-interp` (7xx); the
  interpreter traps only with `ErrorCode`.
- A change to container/header/opcode shape bumps `BYTECODE_VERSION_V1` (and
  the profile if semantics change). Any determinism-affecting change to
  `rattle-mir-lower` (emitted opcodes, ordering, constant canonicalization)
  bumps `TRANSLATOR_VERSION_V1`. Existing manifests keep their version;
  `manifest::validate` accepts `translator_version <= current` and requires
  equality only for `VerifiedRuntime`.
- Never edit a deployed gas schedule in place. A deployed-visible cost change is
  a new schedule id (`gas-v2`), a new compiled table, and a new manifest
  `gas_schedule_id`. Old interpreter builds must keep old schedules.
- `bytecode_hash` is the blake3 digest of the canonical container **without**
  the optional `MANIFEST` section, reconstructed by
  `vm_validate::canonical_hash_parts` (header + 7-section directory + tags 1–7, then payload).
  Canonical section order, 4-byte alignment, zero padding, no trailing bytes.

### Execution and metering

- Step order is deterministic: decode/fetch → charge opcode/predecode → check
  preconditions → charge memory overlay → perform the effect. **Charge before
  the guest-visible effect**; a failed charge leaves the meter unchanged and
  the host reverts the whole call atomically.
- Memory page accounting is a pricing overlay only: it must never change
  observable program behavior or introduce faults (`CONVENTIONS.md` §4).
- Use checked arithmetic for sizes, offsets, bounds, frame and gas math. No
  debug-only checks; release wasm differs. Every opcode costs at least 1; no
  refunds in v1; no free paths. `GasMeter::refund` is retained only for API
  parity: v1 execution/charging never calls it and no execution path may add refunds.
- Guest calls use an explicit call-frame stack in linear memory; **never**
  recurse in wasm (`docs/design/interpreter.md` §4). Over-depth traps
  `StackOverflow` (200).
- The interpreter assumes validated bytecode for static properties but must
  enforce every dynamic trap and remain **hard against arbitrary input bytes**
  (no panics, no out-of-bounds, no uninitialized reads). All memory reads must
  be initialized (zeroed frames/temp blocks/allocations) for determinism.
- Syscall effects go through `vm_syscalls::SyscallHandler::ecall`; no concrete
  host (storage, context, logs, NEAR) belongs in the VM crates. Host adapter
  converts outer wasm gas to the VM budget conservatively; `gas-v1` stays in
  abstract cycles (`docs/open-questions.md` Q4).

### Git, Jujutsu, and workspaces

- **Solo work:** Work and commit directly on `main` in the primary workspace.
  Create a separate branch only on explicit request. Use isolated workspaces
  for parallel writers.

- **Never run `git worktree remove --force`** or `jj workspace remove --force`
  (or otherwise force workspace removal). Check the workspace is clean first; if
  cleanup refuses, inspect and preserve local changes instead of forcing deletion.
- **Use Git/Jujutsu porcelain heavily.** Prefer `git status --porcelain`, `git diff`,
  `git log`, `git branch`, `git worktree list`, `git switch`, `git restore`,
  `git add`, `git commit`, `just jj-*`, and `gh` for remote/PR work. Do not
  reach for raw plumbing (`git update-ref`, `git commit-tree`, `git read-tree`,
  etc.) to bypass a safe porcelain step unless porcelain genuinely cannot express it.
- **Jujutsu migration (jj >= 0.46).** The primary human workspace stays colocated
  (`.jj` + `.git`) so IDEs, `gh`, and CI keep working. Run one-time setup with
  `just jj-setup` (does `jj git init --colocate`, sets
  `remotes.origin.auto-track-bookmarks=glob:*` and the optional
  `snapshot.max-new-file-size=1MiB` guard) and verify with `just jj-check`.
  Enter the flake dev shell with `direnv allow` or
  `nix develop --no-pure-eval .#default`; it provides jj, just, Python, Git, a
  Rust stable toolchain with the wasm32 target, and the pinned OpenRattle
  compiler as `rattle` (with `RATTLE_BIN` set for differential tests). Flake
  and module live in `flake.nix`/`devenv.nix` (`nix/openrattle.nix`);
  workflow wrappers are in `justfile` and
  `scripts/jj_swarm.py`; agent procedure is `.agents/skills/jj-swarm/SKILL.md`.
- **Agents are VCS-blind.** Spawned agent workspaces are non-colocated
  (`jj workspace add --no-colocate`), with no `.git` directory. Agents edit
  files and run tests only: do not invoke `git` or `jj` inside an agent
  workspace, do not initialize VCS state, do not run `just jj-*`, and do not
  run global/destructive VCS commands. The outer orchestrator
  (`just jj-swarm-*` / `scripts/jj_swarm.py`) handles snapshotting, merge/stack,
  and pushing bookmarks to Git.
- **Never run `jj op restore` (or `jj undo`/`jj redo`) from an agent harness.**
  `jj op restore` can rewind shared repository history across workspaces; add it
  to the harness command denylist. Only the human operator may restore operations
  in the primary workspace after checking `jj op log`.
- **Secret auto-snapshotting.** jj snapshots the working copy on read commands
  such as `jj status`. Before placing secrets in any workspace, verify `.env*`
  and agent scratch files are covered by `.gitignore`; the swarm script copies
  `.env*` files only when Git reports each one ignored.

### Covey task filing

- **Never file repository tasks in the scratch todo store.** The `todo` tool
  writes to the session scratch store (`/home/common/.pi/agent/covey-todos.db`),
  not the profile Covey store, and those subtasks are invisible to workspace
  entity checks. Do not use `todo add`/`todo set` (or any `todo` action) to
  create or manage rattle-vm backlog, review, or roadmap tasks.
- **File every rattle-vm task as a standalone Covey meta task in the profile
  store, annotated `entity = "rattle-vm"`.** Use the session's configured
  profile Covey store (e.g. `/var/lib/hermes/.hermes/profiles/lilith/covey.db`
  in this workspace) through `covey_tasks({action:"create", title, prompt})` /
  `covey meta submit`, then immediately
  `covey_tasks({action:"annotate", handle, entity:"rattle-vm"})` /
  `covey meta annotate --entity rattle-vm`. Put the actionable title in `title`
  and the full report context/plan references in `prompt`. One finding per meta
  task; do not bury findings as subtasks under a parent meta.
- **Lifting legacy subtasks:** create and annotate the standalone meta task
  first, then retire the source subtask; close an emptied parent meta. Verify
  with `meta list --state open --exclude-tier pi-scratch` filtered to
  `annotations.entity == "rattle-vm"`; the task must appear there, not in the
  scratch todo store.

## 4. Crate map and where code belongs

| Crate | Owns | Does not own |
|---|---|---|
| `vm-types` | Primitive value types, `Gas`, `GuestAddr`, `Registers`, status carriers, context structs | Policy, limits, gas numbers, opcode numbers |
| `vm-spec` | Single source of truth: identity constants, container layout, `Opcode` + `to_u16`, syscall IDs, `ErrorCode`, `ResourceLimits`, manifest schema | Decoding/execution semantics, gas costs |
| `vm-memory` | One linear guest memory, page-aligned regions (`Null`, `ReadOnly`, `Heap`, `StorageStack`, `Stack`), lazy 4 KiB backing chunks, region access rights, warm/dirty 4 KiB page accounting hooks, `BumpArena`/`ShadowStackArena` | Heap allocation policy, syscall effects, gas charging decisions |
| `vm-gas` | Compiled `gas-v1` tables, `GasMeter` (`charge`, `refund`, `remaining`), `words32`, block/dirty pricing | Deciding when to charge (call sites are in exec/syscalls), runtime JSON |
| `vm-syscalls` | Syscall ABI v1, `SyscallHandler::ecall(id, args, memory, gas, schedule)`, arg validation helpers, statuses | Concrete host implementations |
| `vm-exec-core` | `step(state, memory, syscalls, gas, schedule)`: decode + one instruction, stack/locals/control/ALU/casts/aggregates/calls/memory; all charge sites | Program loading/validation, host I/O, NEAR |
| `vm-interp` | Reference interpreter library (future wrapper's core): `Interpreter`, entry points, loading into memory, step loop, `abi::HostCode`, host boundary via `vm_syscalls::SyscallHandler` (defined in `vm-syscalls`), `wasm32` build | NEAR-specific host functions, deploy-time validation |
| `vm-validate` | Deploy-time structural validator + manifest checks + `canonical_hash_parts`; off-chain tooling | Proving provenance from MIR, executing programs |
| `vm-conformance` | Deterministic vectors, gas snapshot test, differential harness vs `rattle interpret` | Shipped artifact |
| `rattle-mir-lower` | `rattle verdict --mir` `MirFile` (primary; `bodies` fallback for non-generic programs) decode, subset gate, layout/metadata, lowering to `.rvm` | Runtime execution, proving correctness (Phase 2) |

Module docs (`//!`) state **what is trusted here** and link the relevant design
doc. Keep them accurate when behavior changes.

## 5. Change recipes

### Implement or change an instruction/opcode

1. `crates/vm-spec/src/opcodes.rs`: variant, `ALL_OPCODES`, `to_u16`/`from_u16`,
   tags/operands; extend the exact-number and round-trip tests.
2. `docs/design/bytecode-v1.md`: encoding, semantics, error codes, validation
   checklist; keep §5 tables and `§12` in sync.
3. `vm-gas`: `opcode_category` mapping and compiled cost table; then
   `docs/gas-schedules/gas-v1.json` + `gas-v1.md` in the same change (if the
   opcode is new, cost it; if a deployed cost changes, bump schedule id).
4. `vm-exec-core/src/decode.rs` + `vm-exec-core/src/lib.rs`: decode operands,
   charge, validate dynamic preconditions, execute; add unit tests in the same
   module.
5. `vm-validate`: allowlist/operand/branch/stack validation and negative
   (malformed) tests in `src/tests.rs`.
6. `vm-conformance`: vector(s) and expected exit/gas; gas snapshot must pass.
7. `rattle-mir-lower` if the opcode is emitted from MIR; gate + lowering doc if
   the MIR subset changed; bump `TRANSLATOR_VERSION_V1` on determinism changes.
8. Update `docs/design/interpreter.md` if the frame/step model changes.
9. If anything is still unimplemented, leave a stub with
   `todo!("SPEC: docs/design/<doc>.md §X <what is owed> (source: ...)")` — never
   invent behavior silently or delete the spec reference.

### Gas schedule change

Follow `docs/design/conformance.md` §(e): edit `gas-v1.json` and `vm-gas`
compiled tables **in the same change**; run `cargo test -p vm-conformance` (the
snapshot test fails if JSON and compiled tables diverge); update
`gas-v1.md`; update expected gas in `corpus.rs`/snapshots. If a deployed
program could observe a different cost, create `gas-v2` instead of editing
`gas-v1`.

### MIR subset / gate change

- `docs/design/mir-subset-v1.md` is the keep/reject authority;
  `rattle-mir-lower/src/gate.rs` mirrors it (counts asserted in tests).
- Enforce the same decision in `vm-validate` on the bytecode `SUBSET`
  flags/sections and update its negative tests.
- Reject with an error that names the construct and gives the reason; keep the
  "when unsure, reject" rule. Additions normally require a bytecode version and
  proof story (`docs/open-questions.md` Q2).

### Syscall change

Update: `docs/design/syscalls-v1.md`, `vm-spec::syscalls` IDs/error ranges,
`vm-gas` cost table + `gas-v1.json`/`md`, `vm-syscalls` argument
validation and host trait, `vm-exec-core` `SYSCALL` wiring, and
`vm-conformance` tests. IDs 0 and `>= 64` are reserved; no
`call/static_call/return/promise` syscalls in v1. Syscall buffer validation is
`vm-syscalls`'s job (`BadSyscallArgument` 501); charging is
`dispatch_base + base + per_32b_input*words32(in) + per_32b_output*words32(out)`
charged **inside** `ecall`, after arity/argument/declared-buffer validation and
before host effects. The executor charges only opcode + predecode; do not
charge syscall costs a second time in the executor.

### Identity / manifest / version change

- `vm-spec` constants and `docs/design/CONVENTIONS.md` §2/§10 change together.
- Manifest is canonical little-endian with no trailing bytes; field order is
  fixed. Schema version bump = `MANIFEST_SCHEMA_VERSION_V1` + doc + tests.
- `proof_status` semantics are defined only in `docs/design/trust-model.md`:
  `Unproven` (nothing checked), `VerifiedSource` (Rattle checked MIR
  contracts; VM runtime not covered), `VerifiedRuntime` (not achievable in v1).
  Tooling must not fabricate `VerifiedSource` without the attestation process
  (Q5); `VerifiedRuntime` must be rejected at install.

### Replacing a `todo!("SPEC: ...")` stub

Read the referenced design section first; implement the exact trap/charge/error
behavior it specifies; add positive and negative unit tests (trap codes, gas
charged, edge/boundary cases); run the crate tests and `cargo test --workspace`;
then remove the stub only when behavior matches the doc. If the doc is
ambiguous, record the decision in `CONVENTIONS.md`/update the design doc rather
than encoding a private assumption. Update the crate README's implemented/stub
list.

## 6. Testing and verification

Commands (run from repo root; toolchain is `rustc 1.99.0` per README):

```bash
cargo check --workspace
cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets
cargo build -p vm-interp --target wasm32-unknown-unknown --release
```

- No CI config exists yet; planned gates are in `docs/design/conformance.md`
  §(f). Treat those as the merge bar.
- Known baseline clippy state includes 2 `unnecessary_cast` warnings in
  `crates/vm-conformance/src/gas_tests.rs` plus warnings in other crates;
  compare against the current baseline and do not add new warnings.
- Format only files you edit, with `rustfmt --edition 2021 <file>`. Never run
  `cargo fmt`/`cargo fmt --all` across the repo (baseline has untouched-file
  drift; bulk reflow adds churn).
- Unit tests live in `#[cfg(test)] mod tests` in the module (or `src/tests.rs`
  for `vm-validate`). Valid `.rvm` containers are built by hand from
  `vm-spec` encodings in tests; malformed cases assert the documented
  `1xx`/`2xx`/`3xx`/`4xx`/`5xx`/`6xx` `ErrorCode`.
- No fallback assertions (`assert!(a || b)`) and no skipped/ignored tests to
  make a run green. Tests must not depend on host-specific paths beyond the
  documented fixtures (gas test resolves the JSON via `CARGO_MANIFEST_DIR`).
- `vm-conformance` gas snapshot test is the contract between
  `docs/gas-schedules/gas-v1.json` and `vm-gas`; it must fail loudly, never
  silently skip.
- Differential tests need `RATTLE_BIN` pointing to a built `rattle` binary
  (x86-64 Linux). The oracle is proved safe but **not** proved faithful to MIR
  semantics. The runner is implemented with a 30 s process bound (`CASE
  TIMEOUT`), process-group kill, and end-to-end mock-`rattle` tests; real
  sweeps still require the Phase 0/1 toolchain build.
- Kani harnesses in `crates/vm-exec-core/src/kani.rs` are **supplemental**
  bounded-Rust evidence, not a substitute for the Phase 2 theorem or release
  wasm behavior.
- Validator work: add malformed-input tests (never panic, reject out-of-subset
  bytes) and keep `vm-validate` independent of blake3 (hash equality is supplied
  by the deploy tool via `validate_manifest`).
- Do not leave the workspace failing to compile; `cargo check --workspace` must
  be clean at every step.

## 7. Documentation and evidence style

- Use the OpenRattle development revision in `docs/design/CONVENTIONS.md`, not floating `main`.
  Cite the exact revision inspected. Preserve historical citations to
  `anthropics/rattle@3237c149`; verify MIR compatibility before repinning (Q6).
- Cite evidence inline: `rattle: compiler/mir/src/body.rt`,
  `ashen: crates/vm-gas/src/lib.rs`, or a URL with version/date for external
  specs. No unverified claims.
- `rattle` and `ashen` checkouts are **not vendored**. Documented reference
  locations are in `CONVENTIONS.md`; cite them as `rattle:`/`ashen:` paths,
  never copy code from them without a doc citation and license check.
- Design doc updates belong in the same change as the behavior. A new decision
  that affects the shared contract goes into `CONVENTIONS.md` (as an addendum if
  appropriate). Open-question resolutions go to `CONVENTIONS.md` and link the
  entry from `docs/open-questions.md`.
- Keep docs honest about status: skeletons, stubs, unproven claims, and open
  questions must stay visible; no premature "verified" wording.

## 8. Definition of done

- [ ] For each guest kernel, name the `.rt` implementation and entry points,
      reproduce the pinned OpenRattle build, and run its compiled output
      against the Rust reference for success, rejection and rollback.
      Rust-only tests, generated MIR, stubs and source-free artifacts do not
      satisfy this check.

- [ ] The change matches `CONVENTIONS.md` and the relevant design doc; both are
      updated in the same diff if behavior or decisions changed.
- [ ] No new `unsafe`, no external runtime deps, DAG unchanged (or updated),
      all `vm-*` crates still `no_std` + panic/unwrap/expect-denied outside tests.
- [ ] Determinism, little-endian, 32-bit guest addresses, checked arithmetic, and
      charge-before-effect hold; no `HashMap`/time/rand in guest-visible code.
- [ ] Frozen numbers/opcodes/error codes honored; version bumps applied if the
      shape, lowering determinism, or deployed-visible costs changed.
- [ ] Stubs are `todo!("SPEC: <doc> §<section> ...")` with no silently invented
      behavior, or the stub is fully implemented with tests.
- [ ] Tests added/updated for new logic and negative/trap cases; gas snapshot
      passes; no test skipped or weakened.
- [ ] `cargo check --workspace`, `cargo test --workspace --no-fail-fast`, and
      (when `vm-interp` is touched) the wasm32 release build pass.
- [ ] Only edited files formatted; no bulk `cargo fmt` churn.
- [ ] Claims stay within the trust model: only attested `VerifiedSource`
      programs get "verified source, unverified runtime"; `Unproven` programs
      get "unverified source, unverified runtime"; never `VerifiedRuntime`
      until `IsRunByVm` + progress exist; `proof_status` not overstated.
- [ ] Covey tasks (if any) were filed as standalone meta tasks in the profile
      store annotated `entity = "rattle-vm"`; never as scratch `todo` items.
