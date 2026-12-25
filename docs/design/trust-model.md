# Trust model — what is proved, what is trusted, what is owed

> **Status:** design. This document is the authority for the words
> `Unproven` / `VerifiedSource` / `VerifiedRuntime` in the manifest
> (`CONVENTIONS.md` §10) and for the theorem the project owes. Sources:
> `rattle: docs/THREAT_MODEL.md`, `rattle: compiler/backend/refinement/README.md`,
> `rattle: logic/semantics/language/src/Target.antt`,
> `rattle: compiler/interpreter/README.md`.

## 1. The one-sentence version

Rattle proves **contracts about MIR** and proves its **x86-64/Linux backend**
carries them to an executable; rattle-vm replaces the backend, so **everything
Rattle proves today stops at the MIR** until a new refinement theorem for this
VM exists. An attested `VerifiedSource` program is **verified source,
unverified runtime**; the default `Unproven` program is **unverified source,
unverified runtime**.

---

## 2. What Rattle proves today

From `rattle: docs/THREAT_MODEL.md` ("What a verified build guarantees"),
assuming the trusted base is correct, every run of a verified x86-64 executable:

- has no undefined behavior, for any input and any thread schedule;
- meets `main`'s contract, including never panicking if the contract says so;
- terminates if `main` is total, no thread is starved, and Linux answers the
  runtime's calls (a system call may block, so a total program does no IO).

It also states the limits plainly: a verified program can still abort by running
out of stack, heap or threads; "the backend's theorem allows a stack overflow at
any call", so a program that overflows immediately satisfies any contract and
only running it shows progress. Rattle makes no claims about time, memory usage
or side channels, and no guarantees for unproved programs.

The backend theorem itself (`rattle: compiler/backend/refinement/README.md`) is:

> Every fair run of the executable corresponds to a fair run of its MIR, unless
> the process is killed. Each thread makes the same system calls (apart from the
> runtime's own for memory, threads, and waiting), requests and replies come in
> the same order, and both runs end the same way. Since runs can be infinite, this
> preserves termination and deadlock freedom along with safety, though an
> overflow counts as terminating.

Its formal name is `IsCompiledFrom`, a `Program`/`main`/`File` record in
`rattle: compiler/backend/refinement/linux/specs/Executable.antt:370`, and it is
stated against Rattle's model of **x86-64 Linux** (`rattle: x86-model/`). It only
applies to programs whose MIR cannot fault (what verifying establishes) and does
not cover foreign code (whose contracts become axioms, recorded in
`NAME.verdict.axioms`; a single false axiom voids all guarantees). Known limits
include:
overflow aborts (stack, or generic-code table room), Linux refusing memory/thread
requests, signals killing the process, system calls described by their
request/reply trace rather than their effect on the world, and no time bound.

Rattle's own **reference MIR interpreter** (`rattle interpret --seed N`,
`rattle: compiler/interpreter/README.md`) is ~9.5k lines of Rattle, **proved
safe** (its `specs/Holding.antt` says what it keeps true of handles/values) but
**explicitly not proved to agree with the semantics**. It is a differential
testing oracle, not a source of guarantees.

---

## 3. What is trusted today (Rattle's own trusted base)

From `rattle: docs/THREAT_MODEL.md` ("What is trusted"):

- **AnTT**: the kernel, elaborator and cache, and the interface to them. New
  code; no person has read the kernel line by line. Known holes include stale
  caches, custom axioms inferred by tactics, editing during a build, misleading
  contracts, and unlinked libraries with unproved modules.
- **The frontend**: source → MIR lowering and reading contracts. Proofs are about
  MIR, so a frontend bug means verifying the wrong program or statement.
- **The definitions**: MIR semantics, the program logic's definitions, the
  statements of the theorems (including the backend's), and the standard
  library's contracts (which rule out heap overflows, use-after-free, double
  free).
- **The machine model**: the Lean/AnTT models of x86-64 and Linux, tested but
  not proven to match real systems; known to miss rare executions.
- **The driver**: code that invokes AnTT, acts on its answer, writes the
  executable.
- **The `rattle` executable**: the backend source is verified, the binary is not;
  its bootstrap and linked AnTT/musl libraries are trusted.
- **The build**: Bazel, its rules, caches and SHA-256; prechecked proofs.

The **borrow checker and proof generator are not trusted** because AnTT checks
their output. The target the proofs quantify over is a `Target` record
(`rattle: logic/semantics/language/src/Target.antt`): pointer size, alignment,
endianness, `page_size`, `max_atomic_size`, and flags `has_system_calls`,
`has_mapping`, `has_threads`, `has_thread_locals`. Proofs hold on every target a
crate supports, which is why the existing semantics can express a single-threaded
`bits32` target.

---

## 4. What this VM changes, and the theorem it owes

rattle-vm is a **new backend**. Rattle's x86 backend's theorem does not mention
bytecode, an interpreter, wasm32, linear memory, `gas-v1`, or NEAR. Replacing
the backend therefore voids the only bridge between "the proof is about MIR" and
"the thing that runs". The bridge owed is a new theorem in the same shape as
`IsCompiledFrom`, stated about the VM:

### 4.1 Prose statement

**VM refinement (`IsRunByVm`).** Let `P` be a whole MIR program whose
declarations match the `rattle-vm-v1` target (32-bit pointers, little-endian,
single-threaded, `has_mapping = false`, and `has_system_calls = true` gated by
the closed host-ABI allowlist of `mir-subset-v1.md` §6.9, i.e. the `Target` in
`CONVENTIONS.md` §3). Let `B` be a `.rvm` bytecode container produced from
the whole program `P` by `rattle-mir-lower` (the whole-program `LoweredTo`
relation), with a manifest declaring profile, schedule `gas-v1`, bytecode
version 1, and `entry_points`. Fix an input `I`, a host trace `H` (the
sequence of responses to the program's host calls: context reads, storage
reads/writes/scan results, log acknowledgements), and a VM gas budget `G`.
Quantify over **all** `G` and all host schedules whose budget/answer mapping is
consistent (see `GasTraceConsistent` below). Premises: `P` is in the validated
subset `S_proved`, every selected entry is well typed with a total raw-bytes
ABI signature, and `SafeMirOn` (equivalently `HasNoMirFault`) holds for `P`.
Then **every VM run of `B` on `I` with host trace `H` under budget `G`
either**

1. **corresponds to a run of `P` on `I` with the same host trace**: `P`'s
   MIR run makes the same host calls with the same arguments and results in the
   same order, and both runs end the same way (same return bytes, same buffered
   logs, same storage operations, same terminal classification), with the VM's
   own accounting adding nothing observable; **or**
2. **is an allowed killed/aborted escape**: the run ends only in one of the
   explicitly listed escapes — `OutOfGas`, a resource abort
   (`StackOverflow`/`HeapOverflow`) matching a MIR `AbortKind` under clause 1,
   or a host/trace failure (`HostError` 502 or 6xx host faults). `UserAbort`
   204, `Unreachable` 205, `TableOverflow`, `1xx`/validator faults, `3xx`
   memory faults, `501 BadSyscallArgument`, and `602 InternalError` are **not**
   allowed escapes: proved-safe MIR cannot emit them and they are folded into
   clause 1 (same ending) or excluded by `SafeMirOn`.

The theorem must be *stated for the subset's MIR* with `SafeMirOn` as an
explicit premise, and it must name the exact escape set, because an unrestricted
escape clause would make the theorem vacuous. Escaped runs still satisfy a
**trace-prefix** condition: for an escaped `vmRun`, there exists a MIR run
`mirRun` such that `TracePrefix (Observable vmRun) (Observable mirRun)` holds
before the escape, so an escape cannot fabricate unobserved platform exchanges.
`gas-v1` is part of the statement: the VM's step relation consumes gas
according to the schedule, and the lowerer's relation fixes the schedule ID.

Runs are **gas-bounded**: with budget `G`, the VM stops at the first step whose
charge exceeds the remainder, terminating with `OutOfGas`. A run that finishes
inside `G` must satisfy clause 1. A run that dies with `OutOfGas` satisfies
clause 2 and the trace-prefix condition. Separately (and not implied by clause
2), a **progress lemma** is owed so the theorem says something about bounded
executions: if the MIR run of `P` on `I` with host trace `H` returns
successfully with feasible resources and successful host replies within budget
`G` (using the same schedule mapped onto MIR operations), then the VM run on
`B` with `I`, `H`, `G` completes with the same result and does not take
any escape. Progress covers the inner `gas-v1` budget only; preventing outer
NEAR `GasExceeded` relies on the separately benchmarked deterministic affine
bound `outer(call) <= overhead(call) + k * vm_spent(call)` (architecture §6.2,
Q4). Without progress, "unless out of gas" could hide every finite run.

Two supporting theorems are needed to make `IsRunByVm` usable end to end (Phase
2 deliverables, `docs/roadmap.md`):

- **Lowering simulation.** `LoweredTo(P, B)` implies the bytecode semantics
  simulates the MIR semantics of `P` on the subset (the reverse direction is not
  needed: the VM is deterministic, the semantics may be nondeterministic in the
  choices the VM fixes, and Rattle proofs quantify over every allowed placement,
  `rattle: logic/semantics/README.md`).
- **Interpreter correspondence.** The compiled `vm-exec-core`/`vm-interp` step
  computes what the AnTT VM semantics returns (the "twins" pattern from
  `rattle: examples/exprc/README.md`: the contract relates the artifact to a twin
  of the interpreter/spec, and the twin need not be trusted because a mismatch
  fails the proof). This is the Rust-port trust question; either prove the port
  or extract the step from the verified spec.

### 4.2 Signature (shape, AnTT record)

The exact names and types are Phase 2's to finalize; this is the binding shape
and must be kept in sync with the prose above.

```
-- Observable behavior of a VM run: return bytes, ordered host-call
-- requests/results, emitted logs, storage writes/scans, termination.
pub record IsRunByVm (config : VmConfig) (program : Program)
    (manifest : Manifest) (bytecode : Bytecode) (schedule : GasSchedule)
    : Type 0 where
  -- The target is the rattle-vm-v1 target, not x86_64; P is in the gate subset.
  pub is_for_vm :
      (program.declarations.target ≡ wasm32_vm)
    × (program ∈ S_proved)
    × (config.profile ≡ "rattle-vm-v1")
    × (config.bytecode_version ≡ 1)
    × (schedule.id ≡ "gas-v1")
    × (manifest.profile_id ≡ "rattle-vm-v1")
    × (manifest.gas_schedule_id ≡ schedule.id)
    × (manifest.bytecode_hash ≡ bytecode_hash bytecode)
  -- Every exported entry has a total, Ref-free raw-bytes ABI signature.
  pub entries_well_typed :
      EntryHasTotalAbiSignature program manifest.entry_points
  -- Whole-program lowering: every requested entry is covered, not just one main.
  pub is_lowered_from : LoweredTo program manifest.entry_points bytecode
  -- The VM accepts B and the manifest is well-formed and matches B's profile.
  pub is_valid_bytecode : ValidBytecode bytecode manifest
  -- P is in the proved subset and has no MIR fault (HasNoMirFault).
  pub safe_mir : SafeMirOn program manifest.entry_points
  -- Every gas-bounded VM run (all budgets/host schedules) matches MIR or escapes.
  pub refines :
      ∀ (input : Input) (host : HostTrace) (budget : Gas)
        (hostSchedule : HostSchedule) (vmRun : VmRun) →
        SelectsEntry input manifest program bytecode →
        IsVmRun vmRun bytecode input host schedule budget hostSchedule →
        (∃ (mirRun : MirRun).
              IsMirRun mirRun program input host
            × (Observable vmRun ≡ Observable mirRun)
            × (SameEnding vmRun mirRun)
            × (GasTraceConsistent mirRun vmRun hostSchedule budget))
        ∨ AllowedVmEscape vmRun host budget hostSchedule
  -- Exact escape set: no 1xx, 3xx, 204/205/210, 500/501, or 602 escapes.
  pub allowed_escape :
      ∀ (vmRun : VmRun) → AllowedVmEscape vmRun host budget hostSchedule →
        (VmEndsOutOfGas vmRun schedule budget)
        ∨ (VmEndsResourceAbortMatchingMir vmRun program)
        ∨ (VmEndsHostFailure vmRun host)  -- 502 / 6xx passthrough
  -- Escaped runs still refine a trace prefix, never fabricating host exchanges.
  pub trace_prefix_on_escape :
      ∀ (vmRun : VmRun) → AllowedVmEscape vmRun host budget hostSchedule →
        ∃ (mirRun : MirRun). TracePrefix (Observable vmRun) (Observable mirRun)
  -- Progress: a completing MIR run inside the budget is not an escape.
  pub progress :
      ∀ (input : Input) (host : HostTrace) (budget : Gas)
        (hostSchedule : HostSchedule) (mirRun : MirRun) (vmRun : VmRun) →
        IsMirRun mirRun program input host →
        MirCompletesWithin mirRun budget hostSchedule →
        SelectsEntry input manifest program bytecode →
        IsVmRun vmRun bytecode input host schedule budget hostSchedule →
        SafeMirOn program manifest.entry_points →
        ¬ AllowedVmEscape vmRun host budget hostSchedule
```

Notes on the shape:
- `SelectsEntry input manifest program bytecode` binds the input selector to
  the mandatory `EXPORTS` entry and to the corresponding lowered function in
  `manifest.entry_points`; both `refines` and `progress` require it. A static
  entry signature alone does not bind an input. `LoweredTo` is whole-program
  (covers every requested entry, not a single `main`), and
  `EntryHasTotalAbiSignature` requires the raw-bytes ABI entry with total
  `requires = true` and Ref-free total input decoding (`abi-and-lifecycle` §5).
- **Host bridge scope: §6.9 allowlist.** The accepted MIR target has
  `has_system_calls = true`, and the gate admits only the closed §6.9
  `Intrinsic::SystemCall` allowlist (eight names: `report`, `rattle_gas_left`,
  `rattle_read_context`, `rattle_storage_read`, `rattle_storage_write`,
  `rattle_storage_scan_range`, `rattle_emit_log`, `rattle_storage_remove` — the
  v1 closed list; no foreign `extern` axiom shims), lowering each name to its
  `SYSCALL` ID (1..=11). T5 models all eleven VM syscalls as host `Platform`
  rows, so the MIR refinement relation covers every allowlisted call; `report`
  lowers to `EMIT_LOG` with empty topics `(0, 0)`. Host-limit statuses
  (`501`/`503`/`600`/`601`/`603`) are **not** in `AllowedVmEscape`: they
  are either valid host replies inside the trace (same ending under clause 1) or
  excluded by `SafeMirOn` and the ABI/entry preconditions; `500` and `602`
  are likewise excluded. Observations are calls/replies, not a claim about
  NEAR's final state.
- **The target is in today's MIR semantics** (`wasm32_vm`: `pointer_size = bits32`,
  `endianness = little_endian`, `has_threads = false`, `has_thread_locals = false`,
  `has_mapping = false`, `has_system_calls = true`), so the right-hand side is
  an ordinary MIR run with no changes to MIR semantics definitions; the gate's
  closed allowlist restricts which system-call names are accepted.
- **`SafeMirOn` / `HasNoMirFault`** (a proved program's MIR does not fault) is
  an explicit premise of both `refines` and `progress`; a program that is not
  verified does not get the theorem. Matching `AbortKind` behavior is
  `SameEnding` under clause 1; `UserAbort` 204, `Unreachable` 205, and
  `TableOverflow` are not escapes.
- **`MirCompletesWithin`** requires successful MIR return, resource-feasible
  execution (including stack/heap and successful host replies), and cost within
  budget under the same `gas-v1` schedule lifted to MIR operations. Matching
  MIR aborts are covered by `refines`/`SameEnding`, not excluded by progress.
  This lifting — a **conservative bound** on each MIR statement/rvalue's
  lowered `gas-v1` cost (MIR block placement is nondeterministic and has no
  4 KiB pages, so the theorem uses either worst-case page overlay
  `VMCost(vmRun) <= MIRCharge(mirRun)` or a layout-coupled
  `MirCompletesWithin(P, lower_layout(P))`), plus the one-time per-call load
  term for the canonical manifest-free container, statics and entry frame
  (`gas-v1` §3.4) — is part of the theorem, not an afterthought.
  `GAS_LEFT` is handled on the host-trace side: `GasTraceConsistent` records
  that the VM's `GAS_LEFT` reply equals its remaining meter and that the MIR
  trace may choose any value `>= Budget - MIRCharge` consistent with the same
  host schedule/budget; increasing the budget changes the trace and the
  consistency relation is quantified per budget, so a program branching on
  `GAS_LEFT` cannot diverge between MIR and `vm-interp`.

### 4.3 Gas exhaustion = kill

Rattle's theorem has the escape "**unless the process is killed**", where on
x86-64/Linux a signal (`SIGKILL`) can end the process at any point with no
observable result. On the VM, the natural analogue is **`OutOfGas`**: the step
relation consumes budget and at exhaustion ends the run with `ErrorCode::OutOfGas`
(4xx). NEAR reverts storage state on a failed call, but it keeps `log_utf8`
output emitted before the trap in `ExecutionOutcome.logs`; therefore the
OutOfGas/log equivalence holds only because the NEAR adapter buffers every
`EMIT_LOG` event in wasm memory under `CumulativeLogBudget` and calls
`log_utf8` only immediately before a successful `value_return`, discarding the
buffer on trap/abort/out-of-gas. That buffering rule is a host-adapter TCB
obligation (§5) and tests must cover failed-call log absence. The mapping is
sound if and only if:

1. `OutOfGas` is the *only* non-MIR abort that the theorem leaves uncovered
   (other traps map either to MIR aborts or to faults unreachable for proved-safe
   MIR);
2. the gas accounting is deterministic and defined only by `gas-v1` and the
   execution trace (no wall-clock, no wasm-instruction dependence);
3. `progress` holds: a run that would finish inside the budget does not get
   killed by it.

Item 3 is the hard part and is *not* implied by Rattle's escape hatch. On
x86-64, "killed" is an external event a program cannot rely on; on-chain, gas
exhaustion is a predictable, contract-visible event that every call must budget
for. Stating only "unless out of gas" would let anything be excused by charging
more gas than available. Hence the additional `progress` clause is non-negotiable
for a useful theorem, and the manifest may only claim `VerifiedRuntime` when it
holds.

---

## 5. Residual trusted computing base for v1

Until Phase 2's proofs and Phase 3's endgame are done, the honest TCB of a
deployed rattle-vm contract is:

| Component | What is trusted | Why it is still trusted in v1 |
|---|---|---|
| Rattle frontend (source → MIR, proof reading) | The MIR we lower is the MIR the proofs are about | Not proved; Rattle's own TCB (`rattle: docs/THREAT_MODEL.md`) |
| AnTT kernel/elaborator/cache | The proof checker is sound; check results mean what they say | New, unread kernel; same trust Rattle places in it |
| MIR semantics definitions, theorem statements, stdlib contracts | The meaning the theorem relates the VM to | Definitions are Rattle's TCB; the VM theorem statement is ours (and might itself be wrong) |
| Subset gate + lowerer (`rattle-mir-lower`) | Rejects out-of-subset MIR; emits bytecode faithful to MIR | Phase 2 simulation theorem is the check; until then a bug can change the program |
| VM spec/validator (`vm-spec`, `vm-validate`) | Bytecode profile/ids/layouts are what the interpreter expects; rejects bad deployments | Validator bugs could let malformed or out-of-subset bytecode run; fuzzing helps, the theorem is the proof |
| VM semantics + interpreter port (`vm-exec-core`, `vm-interp`, memory/gas/syscalls, allocator) | A Rust step implements the AnTT VM semantics; `no_std`, no `unsafe`; bounded allocator/slabs | Even after Phase 2's AnTT proof, the compiled Rust/wasm artifact is trusted unless extracted or validated |
| rustc/LLVM wasm32 compilation, `#[global_allocator]`, wasm linking (`-zstack-size`) | The emitted wasm32 code and its stack/heap layout compute the verified Rust step | Standard compiler/allocator trust; no WasmCert-style translation validation yet |
| NEAR finite-wasm instrumentation + Wasmtime/Winch | Executes wasm32 correctly and meters outer gas | Protocol implementation, not proved; versioned by protocol (88 / nearcore 2.14.0 snapshot) |
| NEAR host functions + our adapter | `storage_*`, `env::*` behave as the host trace says; errors map to `4xx`/`5xx`/`6xx` codes; `EMIT_LOG` is buffered and flushed only before successful `value_return` | Native chain behavior; adapter is a thin, auditable shim |
| Build/artifact pipeline | Compiler, LTO, `opt-level=z`, reproducible bytecode hash, manifest attestation | Standard build trust, same as Rattle's bootstrap/build trust |
| Gas schedule (`gas-v1`) | The costs in `docs/gas-schedules/gas-v1.json` are the ones the theorem uses | Schedule correctness is a definition; compile-time JSON equality is checked by conformance |

**Open verification item (Q6):** Rattle's README describes `quick-specialize`
as proved, but if its exhaustiveness (does it monomorphize every closed
non-recursive generic call graph?) or the timing of AnTT checks (pre- vs
post-specialization MIR) is not what the docs say, that pass belongs in this
TCB table alongside the lowerer. The subset gate fails closed on leftover
witness/generic constructs either way.

**WASM-level translation validation (open obligation).** The residual gap
between the AnTT/rustc step semantics and the deployed wasm artifact is either
covered by a WASM-level translation-validation proof (for example a
WasmCert-style validator for the emitted wasm32 dialect) or explicitly listed
as a residual-TCB proof obligation for the extracted `step()` artifact; in v1
this gap remains trusted and must be named alongside rustc/LLVM,
`#[global_allocator]`, finite-wasm instrumentation and Wasmtime/Winch.

Kani harnesses (`vm-exec-core` style, mirroring `ashen: crates/vm-exec-core/src/kani.rs`)
are complementary: they can prove properties of bounded Rust functions (decoder
never panics, arithmetic transitions match a spec table) but they are **not** the
refinement guarantee. The guarantee is the AnTT theorem.

What this VM does **not** add to the TCB: no source-level compiler of ours, no
Rattle CLI at runtime, no runtime JSON parser, no threads/scheduler, no
precompiles, no cross-contract promise machinery. The subset is chosen so the
trusted surface stays small and reviewable.

---

## 6. `proof_status` and the honest label

From `CONVENTIONS.md` §10, the manifest carries:

- **`Unproven`** — nothing checked. This is the default and the **only** value
  that v1 tooling should emit.
- **`VerifiedSource`** — Rattle checked MIR contracts/proofs for this source
  under criteria: zero non-allowlisted `NAME.verdict.axioms` (verdict axiom
  profile pinned), a clean uncached AnTT check, and target-polymorphic/bits32
  `wasm32_vm` verification whose 32-bit `size_of`/pointer constants agree with
  `rattle-vm` (x86_64-linux-tagged or 64-bit-folded verdicts are rejected). It
  says *nothing* about the VM run: the VM refinement theorem is not proved and
  the interpreter/NEAR path is not covered. A manifest with this value must name
  the `rattle_commit` and is only as good as the attestation that the proofs
  were actually checked (Q5): unauthenticated installs must carry
  `proof_status == Unproven`; `VerifiedSource` requires an explicit on-chain
  attestor signature/`attestor_key` (or explicit deploy-policy certificate)
  verified before acceptance.
- **`VerifiedRuntime`** — `VerifiedSource` **and** the VM refinement theorem
  (`IsRunByVm` including `progress`) covers this bytecode/profile/gas version,
  with an explicit, published TCB for the remaining artifact/WASM path. **Not
  achievable in v1**; no Phase 1/2 artifact may claim it.

An axiom pin is part of the claim: Rattle records every `extern`/foreign
declaration as an unchecked axiom in `NAME.verdict.axioms`, and one false axiom
voids all guarantees, including memory safety. A non-`Unproven` manifest
therefore carries `allowed_axiom_profile` and `axiom_manifest_hash` (blake3 of
the canonical sorted axiom list; `Empty` must equal the pinned empty-list
digest). The validator checks the structural coupling; the attestation must
record the real axiom list so it can be re-hashed and re-checked off-chain
(`validation-and-manifest.md` §5). For safety-critical policy predicates the
expected profile is `empty` or `syscalls-v1-pure`.

For attested `VerifiedSource` programs only, documentation and UI may use:

> **Verified source, unverified runtime.** Rattle's frontend checked proofs
> about this program's MIR; the MIR-to-bytecode lowering and the VM/NEAR
> execution are not formally verified, so a bug in the lowerer, VM, interpreter
> port, gas schedule, or NEAR's WASM runtime could make the deployed contract
> behave differently from the MIR the proofs describe.

For default `Unproven` programs use **unverified source, unverified runtime**;
no claim that proofs were checked is warranted without attestation.

Three things this forbids: (1) calling a deployed contract "verified" without the
qualifier; (2) emitting `VerifiedRuntime` before `IsRunByVm` + `progress` +
Phase 3's chosen path are proved and the TCB documented; (3) treating
`rattle interpret` output as a proof — it is a differential oracle that is
itself not proved faithful to the semantics (`rattle: compiler/interpreter/README.md`).

Deploy helpers must not fabricate `VerifiedSource`: `proof_status_for_verdict`
only reports `VerifiedSource` when a verdict attestation has been verified
(zero non-allowlisted axioms, clean uncached AnTT, bits32 target, attestor
signature/key), and returns `Unproven` otherwise; `build_manifest` rejects
`VerifiedRuntime` always.

---

## 7. What a future verified build would guarantee

If Phase 2 and Phase 3 (option 1 or 2, or the explicit-TCB option with its
stated assumptions) complete, a verified build of a rattle-vm program would
guarantee, conditional on the residual TCB being correct:

- every gas-bounded VM run either matches a MIR run of the proved program (same
  observable behavior, including return bytes, logs, storage operations and
  host-call trace) or is one of the named escapes (in particular `OutOfGas`, with
  `progress` ruling it out for runs that fit the budget);
- no undefined behavior, the same `main` contract as the MIR contract states,
  and termination if the MIR `main` is total and the host trace answers;
- the same limits Rattle states for x86: resource aborts are permitted, no time
  or memory-usage bounds, contracts talk about system-call traces rather than
  external effects, and anything outside the subset or unproved source gets no
  guarantee at all.
