# Roadmap — rattle-vm

> **Status:** plan, December 2026. Derived from
> `docs/research/feasibility-brief.md`; dependencies and IDs are from
> `docs/design/CONVENTIONS.md`. Effort figures are honest ranges for **one
> engineer working full-time** unless noted; they include design, implementation,
> and tests, not proof work unless stated. Every phase ends with an artifact that
> can be shown, not a claim.

**Guiding rule.** A phase is done only when its exit criteria are demonstrated
with real output in the repo (logs/vectors/results), and no phase is allowed to
quietly claim more proof status than it has. Default `Unproven` means **unverified source, unverified runtime**.
Only attested `VerifiedSource` may use **verified source, unverified runtime**;
runtime assurance requires Phase 2's theorem and Phase 3's WASM/TCB path
(`docs/design/trust-model.md`).

---

## Phase 0 — Spike: prove the path end-to-end (target: 1–3 weeks)

**Goal.** Answer the three feasibility unknowns with real numbers: can we read
`rattle bodies` MIR for a tiny program, lower one function by hand, run it in a
`no_std` Rust interpreter compiled to `wasm32`, inside a NEAR sandbox, and what
does one MIR op cost in Tgas?

**Deliverables**
- Build [OpenRattle](design/CONVENTIONS.md) `163b0390` for development and
  compare against the pinned x86-64 Linux baseline `3237c149` (4–6 h build; 16 GiB
  RAM minimum, 32 GiB to build the compiler itself; `rattle: README.md`). Record
  the exact build commands, toolchain versions, and build time in a log.
- One tiny proved/unproved Rattle program (e.g. an `add` or factorial; `main`
  returning `u8` like Rattle's backend expects, `rattle: compiler/backend/refinement/linux/specs/Executable.antt`
  `has_signature`) run through `rattle bodies`; the resulting MIR bytes checked in
  under `tests/fixtures/` with the pack format notes (field order, `mir_encoding`).
- A hand-written `.rvm` for the same function (no lowerer yet) plus a note of
  every instruction used; this doubles as the first conformance vector.
- A minimal NEAR wrapper/cdylib crate around `vm-interp`: `rattle-near` builds
  for `wasm32-unknown-unknown --release` (MVP target normalized through wabt;
  102,962 bytes raw / 95,848 bytes normalized at this revision) and exports
  `rattle_run` plus a dedicated `view` smoke export (both `() -> ()`, writing
  8-byte little-endian results through `env.value_return`); `view` uses fixed
  `VIEW_VM_BUDGET_V1` and never `env::prepaid_gas()`. Its host unit test executes
  the checked-in hand-lowered `return42.rvm` fixture and returns the expected
  bytes. `scripts/near_sandbox_smoke.sh` deploys and calls the wasm in a local
  near-sandbox/near-workspaces and captures output `2a00000000000000` (word 42)
  and `call_gas_burnt_tgas: 1.347227` (one measurement at this revision).
- A benchmark: Tgas per MIR op (empty loop, arithmetic, call, memory load/store,
  one storage read) measured over enough iterations; report the 50–200× overhead
  estimate against the feasibility brief. Also measure: interpreter wasm size,
  warm-up cost, memory used, a 1000-iteration loop's Tgas, and how NEAR's outer
  wasm gas relates to the inner op count. Benchmark both compute loops and
  storage-heavy workloads. Record min/median/max outer gas per VM cycle per
  opcode, including cheap ops and syscalls; record absolute outer cost for
  failed-charge terminal attempts (zero inner charge has no ratio), including
  decode/validation/error return and later memory/syscall charge failures.
  Pin `k` conservatively from the worst case, not the average, and reserve
  terminal work in pinned overhead; re-pin per interpreter build/protocol.
  Measured via `./scripts/near_sandbox_smoke.sh benchmark`: 1000-iteration loops
  cost 16.806–52.563 Tgas (outer/step 2.285–3.026 Ggas), 30 mock storage reads
  cost 2.414 Tgas, and worst terminal attempt cost 1.436 Tgas; full tables and
  the go/no-go memo are in `OPTIMIZATION-NOTES.md`.
- **Measured in `OPTIMIZATION-NOTES.md`**: under `opt-level="z"` match
  dispatch lowers to `br_table` (60 sites, largest table 44 targets), and the
  raw/normalized wasm is 102,962/95,848 bytes (not `.rlib` size). `"s"` is
  tested alongside artifact-size measurements only and is larger (107,463/101,148
  bytes), with no gas-optimization claim. The allocation probe records 0
  per-step decode allocations/bytes across 7,005 VM steps; load/warm-up
  allocations are 21 calls/124,888 bytes and 23 calls/125,028 bytes, load gas is
  221/299 cycles, host setup allocations are 0, and the sandbox fixed call
  baseline is 1.347227 Tgas. These are evidenced measurements, not inferred wins.
- A short written decision memo: does the gas overhead leave a usable budget for
  real contracts? Is state-mode vs data-section placement feasible within NEAR
  limits? Any surprises in `rattle bodies` output?

**Exit criteria**
- A NEAR sandbox call returns the correct answer for the tiny program, with the
  Tgas measurement reproducible from a script in the repo.
- Build instructions reproducible from a clean Linux machine (or a documented
  container/VM).
- The hand-lowered bytecode and the MIR fixture are checked in, with the
  `VM` execution trace showing op-by-op gas.
- A go/no-go written note on the unmeasured 50–200× overhead estimate, replaced
  by reproducible results; worst-case charged-step `k` and bounded terminal
  overhead justified separately (gas-v1 §4), with protocol/build pinned.

**Dependencies.** An x86-64 Linux host (macOS dev machines cannot build Rattle),
6 h build time, Rust with `wasm32-unknown-unknown`, NEAR sandbox/toolchain,
network access for crates. No dependency on Phase 1 crates; the spike may
pre-date the final crate APIs, but should use `vm-spec` constants where they
already exist so there is no second source of truth.

**Honest sizing.** 2–5 engineer-days on the Linux host (build once, then MIR
inspection, prototype interpreter ~600–1000 lines, sandbox scripting, benchmark);
add 0.5–1 day of buffer for Rattle's build/bootstrap and pack-format surprises.
The 4–6 h build is elapsed time, not work, but it blocks a clean start — start it
first.

---

## Phase 1 — Semantics you can trust: v1 bytecode, lowerer, differential tests, gas, validation (target: 6–12 weeks)

**Goal.** Freeze the v1 surface and make it testable: `.rvm` v1 container and
instruction set; subset gate + lowerer; interpreter executing real lowered
programs; `gas-v1` and conformance vectors; deploy-time validation and manifest.
Still no theorem: the manifest must say `Unproven`.

**Deliverables**
- **Bytecode v1** (`docs/design/bytecode-v1.md`, owned by `vm-spec`; this repo's
  single source of truth is the opcode enum + `to_u16`): container sections,
  instruction encodings, stack/locals model, layouts, constant pool, `SUBSET`
  flags. Freeze `BYTECODE_VERSION_V1`; any later change is a new version.
- **Subset gate + lowerer** in `rattle-mir-lower`: reads `rattle verdict --mir` `MirFile` (primary; `rattle bodies` fallback for non-generic programs);
  rejects every construct outside `CONVENTIONS.md` §5 with a named error;
  deterministic lowering for all kept statements (`Assign, Store, Cond, Switch,
  Block, Loop, Exit, Return, Label, Abort, WithStorage, Call(Function),
  Unreachable`) and allowed rvalues/types. Unit tests for every opcode,
  especially control flow, `Call` frame layout, `WithStorage`, casts
  (`TruncatingCast`, `SaturatingCast`, `BitCast`), aggregates
  (`Construct`/`Extract`/`VariantOf`/`VariantAt`), and switch arms.
- **Exec core + interpreter** (`vm-exec-core`, `vm-interp`, plus `vm-memory`,
  `vm-gas`, `vm-syscalls`): implement `step`, frame/call/return, heap/stack
  accounting (bump/arena allocator over the fixed region layout, no `map_pages`),
  syscall ABI v1 (IDs 1–8, ID 5 scan deferred/603, ID 8 VM-internal KERNEL_CALL), status codes; `vm-interp` builds for `wasm32`,
  has the host adapter trait, and a std test host.
- **Differential harness** (`vm-conformance`): run the same lowered programs
  through `vm-interp` and `rattle interpret --seed N` (with a determinism note:
  the reference interpreter's random addresses differ; compare only observable
  output/termination, or fix the seed and normalize). Vectors: small programs
  covering each construct, edge cases (overflow, div-by-zero, switch, recursion,
  `Exit`, `WithStorage`, casts), plus a proptest-style generator if time allows.
  The oracle is `rattle interpret`'s output — **and its fidelity caveat must be
  written in the test README** (`rattle: compiler/interpreter/README.md`: proved
  safe, not proved to agree with the semantics; x86-64 target only; no foreign
  code; limited syscalls).
- **Gas v1**: `docs/gas-schedules/gas-v1.json` + human `.md`; compiled tables in
  `vm-gas`; test that JSON == compiled constants (serde_json dev-dep); gas
  snapshots for the vector corpus. Warm/cold 4 KiB logical pages, `words32`
  rounding, block first-touch and dirty-write costs, no literal page faults.
- **Validation + manifest** (`vm-validate`): full container/section/opcode/subset
  check, layout sanity, entry points; manifest encode/decode/validate; canonical
  blake3 hash; generated/default deployment manifests must use `Unproven`;
  tests may exercise all proof-status enum values and their rejection policies. Fuzz the validator against mutated valid bytecode (no panics, no
  accepting out-of-subset bytecode).
- **Conformance/edge docs** as listed in the README doc map: `mir-subset-v1.md`,
  `lowering.md`, `memory-model.md`, `gas-v1.md`, `syscalls-v1.md`,
  `interpreter.md`, `validation-and-manifest.md`, `conformance.md`.

**Exit criteria**
- `cargo check --workspace`, `cargo test --workspace` clean; `wasm32` build of
  `vm-interp` succeeds; its NEAR wrapper passes a Phase-0-style deployment test
  with a lowered program (not hand-written).
- All v1 vector programs execute identically on `vm-interp` and agree with
  `rattle interpret --seed` on observable behavior (with documented caveats and
  any exceptions pinned in a test file).
- Gas tables match the JSON; gas snapshots exist; gas is charged on every
  opcode/memory/syscall path (audit checklist of charging sites, no free path).
- Validator rejects every sample in a negative corpus (each rejected MIR
  construct, malformed sections, bad opcodes, wrong profile/ids) and accepts the
  positive corpus.
- Manifest v1 round-trips; hash is stable across machines; `proof_status` is
  `Unproven` in every generated manifest (with `Unspecified` axiom profile and
  all-zero `axiom_manifest_hash`); the axiom-pinning rules and encoded layout
  are covered by tests.

**Dependencies.** Phase 0 (MIR fixtures, NEAR measurement, toolchain access);
`CONVENTIONS.md` §2–§10; agreement on the `.rvm` encoding. Needs Rattle
accessible for differential runs (Linux host; record commit; no runtime
dependency).

**Honest sizing.** 6–12 engineer-weeks: ~1 week container/opcode plumbing and
constants; ~2–3 weeks lowerer + gate + tests; ~2–3 weeks exec core + interpreter
+ memory/gas/syscall plumbing; ~1 week gas tables/snapshots; ~2 weeks
conformance/differential/fuzz + docs. Recursion, heap/arena accounting and
`WithStorage` are the likely schedule risks; differential mismatches against the
reference interpreter will surface semantics gaps that need design decisions.

---

## Phase 2 — Proofs: the VM refinement theorem (target: 3–9 months, research-heavy)

**Goal.** Turn "we test it" into "a theorem says it". State and prove the VM's
small-step semantics and refinement in AnTT, mirroring Rattle's backend
refinement (`rattle: compiler/backend/refinement/README.md`). Nothing here
should be promised in a schedule until Phase 1's semantics are frozen.

**Deliverables**
- **AnTT small-step semantics of the VM**: bytecode configurations (pc, value
  stack, locals frame, call frames, linear memory with region/page overlay, gas
  counter), deterministic transition relation, terminal states with the exact
  status codes. Prove basic safety properties (type discipline of the stack,
  in-bounds memory accesses, gas monotonicity, step progress) with Kani used only
  as a complementary low-level check (see `docs/design/ashen-alignment.md` for
  why Kani is not the guarantee).
- **Lowering simulation theorem**: for every MIR body in the subset and its
  `LoweredTo` bytecode, the bytecode semantics simulates MIR semantics: same
  observable behavior and termination classification, with gas as an added
  resource. This is the fallible piece (lowerer bugs, layout bugs, cast bugs)
  and should be stated before proving so counterexamples are searchable.
- **Exec-core/interpreter correspondence**: the Rust `step` implements the AnTT
  transition relation (the "twins" pattern from `rattle: examples/exprc/README.md`;
  the spec is the interpreter, the theorem says the artifact computes what the
  interpreter returns). Decide the trust split: either prove the Rust side in
  AnTT via a model of the subset language it uses, or extract/port the executable
  step from the verified spec (then the Rust port is TCB).
- **`IsRunByVm` theorem** (the `IsCompiledFrom` analogue, exact statement in
  `docs/design/trust-model.md` §4): every gas-bounded VM run on bytecode `B`
  lowered from MIR `P` with host trace `H` either corresponds to a fair MIR run
  of `P` (same observable behavior: return bytes, logs, storage ops/order,
  syscall request/response trace, termination) or ends in the allowed
  killed/aborted escape (`OutOfGas`, overflow abort matching MIR `AbortKind`,
  host error).
- **Gas-exhaustion mapping**: prove which VM terminations count as the killed
  escape and state the separate progress lemma ("if a MIR run returns
  successfully with feasible resources and successful host replies within
  gas G, the VM run with budget G returns the same result") — the escape
  hatch alone is too weak to say anything about finite-gas completion.
- **Trust boundary shrinks**: publish the residual TCB (frontend, MIR semantics,
  subset gate/lowerer, interpreter port, NEAR Wasmtime/finite-wasm, adapter,
  build) and mark which parts each theorem actually moves out of the trusted set.
- Manifest `proof_status` can move from `Unproven` to `VerifiedSource` (when
  Rattle checked the MIR proofs) only with an attestation process binding the
  verdict (including the sorted `NAME.verdict.axioms` digest and
  `allowed_axiom_profile`) to the deployed bytes and agreed user-facing labeling; `VerifiedRuntime` is **not** reachable in Phase 2 alone because the
  interpreter sits on unverified WASM/NEAR (see Phase 3).

**Exit criteria**
- AnTT files in the repo compile and the `IsRunByVm` statement type-checks; the
  lowering simulation theorem and the interpreter correspondence are proved (or
  the exact remaining obligations are listed with no hand-waving).
- The theorem statement is reviewable by someone who has not read the proof, and
  matches the prose in `trust-model.md` word-for-word.
- Kani harnesses run in CI as regression checks (they do not replace the proof).

**Dependencies.** Phase 1 frozen semantics; AnTT experience (needed early — budget
learning time); Rattle's MIR semantics (`rattle: logic/semantics/`) and x86
refinement proof as templates; possibly upstream AnTT fixes via OpenRattle
(without depending on upstream acceptance).

**Honest sizing.** 3–9 months of proof engineering for one experienced
formal-methods engineer, with high variance. The lowering simulation for the
integer/control-flow subset is the tractable core; the interpreter
correspondence to Rust + WASM is where the long tail is. Do not commit to a date
until Phase 1 is done and the `LoweredTo` relation is stated.

---

## Phase 3 — Endgame: closing the gap to WASM (target: multi-quarter research)

**Goal.** Decide how far the guarantee extends into the real deployed artifact.
Three options, roughly increasing effort but decreasing residual trust:

1. **Verified Rattle → WASM backend.** Write a new Rattle backend emitting WASM
   directly and prove its refinement theorem (like `IsCompiledFrom`, with a
   WASM model instead of x86/Linux). Highest assurance, longest pole; requires a
   WASM formal model. Rattle's own backend architecture and the
   `examples/exprc` twin pattern are the starting point; WasmCert-Isabelle is
   evidence that a WASM 1.0 mechanisation is a large standalone project
   (`docs/research/precedents.md`).
2. **AOT-compile the MIR subset to WASM with refinement.** Compile kept MIR
   straight to wasm32 functions (no interpreter loop) and prove the compiler
   correct against the same MIR semantics; gas metering becomes wasm
   instrumentation, which must be proved to match `gas-v1` or the schedule
   becomes the host's. Better runtime cost (no 50–200× interpreter overhead) but
   a real compiler + WASM model + metering proof.
3. **Explicit TCB: interpreter port + Wasmtime + NEAR finite-wasm.** Accept as
   stated trust: the AnTT semantics/refinement covers the VM, the Rust executable
   `step` (or extracted core), Wasmtime's WASM execution, NEAR's `finite-wasm`
   instrumentation and host functions, and the adapter. Smallest work, weakest
   claim; must be documented as "verified source, verified VM semantics,
   trusted WASM runtime" and never overstated. Compare WasmCert-Isabelle's
   approach to what a verified target would require.

**Deliverables.** A written decision record choosing among the three (Q7), a
concrete work plan for the chosen path, and for option 3 a published TCB list
and threat model update. If option 1/2: WASM semantics definitions, compiler,
and refinement theorem, reusing Phase 2's MIR-side statements.

**Exit criteria.** The chosen path has a statement-level plan, the manifest
`proof_status` policy is updated to match what is actually proved, and no document
in the repo claims `VerifiedRuntime` without the theorem behind it.

**Dependencies.** Phase 2's `IsRunByVm` and VM semantics; a WASM formal model
(existing or to build); decisions from Q4/Q7.

**Honest sizing.** Option 3: 1–3 weeks of documentation + TCB audit once Phase 2
is done. Option 2: 3–9 months, research-grade. Option 1: 9+ months to a
multi-year research project; not a near-term deliverable.

---

## Not planned for v1

Explicitly out of scope (`CONVENTIONS.md` §13), with the reason:
- **Floats** — no NaN/rounding semantics in the subset; rejected by the gate
  (`f32/f64`, `MulAdd`, `RoundingCast`, `ChooseBits`).
- **Vectors/SIMD** — NEAR rejects SIMD; `Vector` rejected.
- **Threads, atomics, fences, thread-locals, coroutines/async** — single-threaded
  contract model; rejected by the gate and validator.
- **Witness tables / generics at runtime** — removed by Rattle's proved
  specializer for proved programs; rejected in v1 regardless.
- **`dyn`, function pointers, `Method/Indirect/IndirectC` calls** — rejected.
- **Pointer-observing intrinsics / provenance** — pointers are plain `u32`.
- **Precompiles** — not syscalls in v1; possible later (`keccak256`, `sha2_256`,
  `blake3`, `verify_sig` in ashen `crates/vm-spec/src/lib.rs` IDs 8–16 are a
  reference, not a commitment).
- **Cross-contract calls / promises** — NEAR calls are async; no synchronous
  call syscall in v1 (Q8).
- **AOT / JIT tiers** — one interpreter tier in v1 (ashen has `vm-aot`,
  `vm-jit`, `vm-cranelift`; see alignment doc).
- **On-chain `rattle` compiler, runtime JSON parsing, runtime `rattle` CLI
  dependency** — lowerer is an offline std tool; schedule is compiled-in.
- **`Bulk` ops, `ReadConstant`, `WithWitness`, `TablePointer`** — deferred until
  semantics/gas are settled (Q2).

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Original Rattle preview requires x86-64 Linux and a 4–6 h build (`rattle: README.md`) | Slow builds; OpenRattle may change the MIR format | Pin commit `3237c149`, check in fixtures, mirror the pack parser in tests; keep a documented Linux build container/VM; verify updates per Q6 |
| MIR pack format is internal and may be undocumented | Lowerer mis-parses fields | Phase 0 byte-level notes, round-trip fixtures, `mir_encoding` field in manifest, fuzz/parse tests |
| Differential oracle is not proven faithful (`rattle: compiler/interpreter/README.md`) | Tests can agree on a wrong behavior | Treat oracle as evidence not proof; document its limits (x86-64 only, no foreign code, limited syscalls, random addresses); rely on Phase 2 theorem for guarantees |
| Subset gate/lowerer bugs (two allowlists drift, layout/cast mistakes) | Deployed bytecode diverges from MIR; validator/exec disagreements | Same table in `vm-spec` or generated from one source; negative corpus; proptest; Phase 2 simulation theorem names every obligation |
| 50–200× interpreter gas overhead makes real programs unaffordable | Product unusable in practice | Measure in Phase 0 before building; per-op gas table; optimize `step` and encoding; Phase 3 option 2 (AOT) is the escape if needed |
| NEAR outer gas differs across protocol/Wasmtime versions; inner gas conversion | Same call can succeed/fail differently on different nodes; determinism question | Keep `gas-v1` independent of wasm-instruction units; conservative conversion; Q4; document re-validation on protocol changes |
| Out-of-gas escape hatch makes theorem vacuous | "Verified runtime" says nothing about bounded executions | Prove the killed-escape characterization and add a progress lemma (Phase 2); never label `VerifiedRuntime` without it |
| Interpreter wasm exceeds 4 MiB code / 16 MiB instrumented / memory 128 MiB | Contract cannot deploy or runs out of memory | `opt-level=2`, LTO, no_std, no serde in runtime, track normalized artifact size; heap/stack limits in `ResourceLimits` |
| 8 KiB operand stack per wasm function and recursive MIR calls | Deep recursion traps in host before VM-level `StackOverflow` | Explicit VM frame stack in linear memory with a configurable depth limit; treat host trap as failure; Q9 |
| Validator accepts malformed bytecode or panics | Contract can crash or execute outside subset | Fuzz validator; no panics in no_std (deny unwrap/panic); reject-at-deploy rule; validator is pure deterministic |
| Manifest/bytecode attestation ambiguity (`proof_status` misread as a proof) | Users over-trust deployed contracts | `trust-model.md` defines labels; manifest defaults `Unproven`; docs use "verified source, unverified runtime" only with attestation (otherwise unverified source/runtime); Q5 contractor/attester question |
| AnTT kernel/elaborator freshness and size | Proof base is young, unbudgeted | Same assumption Rattle makes (`rattle: docs/THREAT_MODEL.md`); budget Phase 2 learning; record known holes |

## First-week checklist

1. **Day 1:** Provision/identify an x86-64 Linux host (16–32 GiB RAM, AVX2
   capable, ~10 GB disk); start the Rattle build (`bootstrap.sh`/Bazel,
   `rattle: README.md`) and log elapsed time and versions. In parallel: verify
   `rustc --version`, `cargo build --target wasm32-unknown-unknown` on the
   workspace, and install/verify a NEAR sandbox workflow (`near-sandbox` or
   `near-workspaces`).
2. **Day 1–2:** While the build runs: read `docs/design/CONVENTIONS.md` fully,
   re-read `docs/research/feasibility-brief.md`, and run `cargo check --workspace`
   in `rattle-vm` to confirm the skeleton crates build.
3. **Day 2–3:** With Rattle built, compile the tiniest program and run
   `rattle bodies`; save the MIR bytes to `tests/fixtures/` and write byte-level
   notes on the pack encoding (what `mir_encoding` will commit to). Run
   `rattle interpret --seed 0` on the same program and record the output format
   and limits (`--max-interpreted-steps` default 100 000 000,
   `rattle: compiler/cli/src/arguments.rt`).
4. **Day 3–4:** Hand-lower the function to `.rvm` bytes; write it to a fixture
   with a comment per opcode; write the minimal prototype interpreter in
   `no_std` Rust (or stub into `vm-interp`) that can execute that bytecode.
5. **Day 4–5:** Build the NEAR wrapper/cdylib for `wasm32` (not only the
   `vm-interp` library), deploy to the sandbox, invoke it, and
   confirm the expected output. Add the Tgas-per-op benchmark and record numbers
   in a `docs/research/phase0-results.md` (new file, or a section in the
   feasibility brief if preferred).
6. **Day 5:** Write the go/no-go memo: overhead measurement, interpreter size,
   memory, unexpected MIR constructs, and the first concrete list of Phase 1
   tasks. Flag anything that should change `CONVENTIONS.md` in the same change.
