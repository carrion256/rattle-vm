# Verification plan — the Phase 2 proof roadmap as theorem obligations

**Status:** plan, pre-implementation. This document is the working decomposition
of the theorem owed by `docs/design/trust-model.md` §4 (`IsRunByVm`) into eight
concrete obligations, T1–T8. It does not restate the trust model or the roadmap;
it names what must be stated and proved, in what order, with what effort, and
what each piece unlocks. The binding statement of `IsRunByVm` (names, fields) is
`docs/design/trust-model.md` §4.2; if a name here disagrees with that record, the
record in `trust-model.md` wins and this file is fixed.

Evidence: `rattle: path` is anthropics/rattle at commit `3237c149`; `ashen: path`
is the reference checkout (not vendored). Phase 0/1 deliverables referenced are
in `docs/roadmap.md`.

**Read this first if you are new:** §1 (the stack), §11 (how the pieces
compose), §12 (order of attack). T1, T2 and T7 are the tractable core; T4 and T8
are where the residual trust lives.

---

## 1. **The proof stack**

```text
          Rattle source + AnTT proofs        (trusted frontend; theorem starts at MIR)
                 │  source → MIR             [trusted, rattle: docs/THREAT_MODEL.md]
                 ▼
   T7  subset gate ── accepts only MIR in the proved fragment
                 │
                 ▼
                 MIR P  ──────────────  MIR semantics: denotation (rattle: logic/semantics)
                 │                              │
   T2  lowering simulation  LoweredTo(P, B)     │
                 ▼                              │
   T1  VM small-step semantics of B  ←──────────┘   (simulation: every VM run is a MIR run)
        │        ▲
        │        │  T4 interpreter agreement (Rust port vs T1)   ← the hard trusted port gap
        │        │  T5 host/platform abstraction (syscalls = Platform rows)
        │        │  T6 gas schedule soundness (OutOfGas = killed escape; progress)
        ▼        │
   T3  IsRunByVm  =  T1 + T2 + T5 + T6 (+ T7 premise)      [about the semantics]
                 │
                 │  T8 WASM last mile: (a) verified Rattle→WASM backend
                 │                       (b) AOT subset → wasm compiler + refinement
                 │                       (c) explicit TCB: port + Wasmtime + finite-wasm
                 ▼
        deployed wasm32 contract on NEAR                          [VerifiedRuntime]
```

**Two different claims, do not conflate them:**

- `IsRunByVm` (T3) is a statement about **VM semantics** (`IsVmRun`), proved from
  T1, T2, T5, T6, with `LoweredTo`/T2 supplying MIR provenance and T7
  supplying gate/structural-validity premises. It says
  nothing about the Rust code, rustc, wasm, Wasmtime or NEAR.
- "the deployed contract behaves as `IsRunByVm` says" needs **T4** (Rust step =
  T1) and **T8** (wasm artifact = Rust, executed by NEAR), either proved or
  explicitly accepted as TCB assumptions under T8(c). Future `VerifiedRuntime`
  requires this policy decision plus the published TCB (trust-model §6).

| # | Obligation | Statement-level artefact | Depends on | Unlocks |
|---|---|---|---|---|
| T1 | VM bytecode small-step semantics in AnTT | `VmConfig`/`VmState`/`VmStep`, determinism + safety lemmas, `Observable` | — | the semantic object everything else relates to |
| T2 | Lowering simulation | `LoweredTo(P,B)` ⇒ `B ⊑ P` | T1 | MIR contracts imply VM-semantics contracts |
| T3 | `IsRunByVm` | record from trust-model §4.2 type-checks; `refines`, `allowed_escape`, `progress` proved | T1,T2,T5,T6,T7 | the theorem Rattle's x86 backend has, for this VM |
| T4 | Interpreter agreement | `VmInterpAgrees`: Rust `step`/loop = T1 | T1 | artifact-level claim |
| T5 | Host/platform abstraction | `wasm32_vm_platform : Platform` rows + footprint/validation lemmas | T1 | `H` is a trace of allowed exchanges, not an oracle |
| T6 | Gas schedule soundness | charge monotonicity, ≥1 cost, no overcharge vs MIR lift, escape exactness | T1 | non-vacuity of T3 (progress) |
| T7 | Subset gate soundness | `GateAccept(P) → P ∈ S_proved`; `vm-validate` soundness | — | T2's hypothesis is what the gate actually accepts |
| T8 | WASM last mile (3 options) | decision record + (a/b) wasm model & compiler proof, or (c) TCB list | T4 proof or explicit TCB assumption | `VerifiedRuntime` (or its exact TCB) |

---

## 2. **Vocabulary the obligations use**

- **VM run** (`VmRun`): a finite sequence of states `s0 … sn` with
  `VmStep config s_i s_{i+1}` for all `i<n`, `s_n` terminal (`outcome` set), and
  `s0` the initial state for `(bytecode, entry_selector, args, input trace,
  budget)` (abi-and-lifecycle §5.3, §6.2). A run is gas-bounded by `s0.gas =
  budget`. `IsVmRun vmRun bytecode input host schedule budget` is the predicate
  that says "this is such a run with `config.host_env = host`, and its host
  events are the prefix of `host` it consumed".
- **MIR run** (`MirRun`): a run of the MIR denotation (`rattle: logic/semantics`,
  "A function means a tree… each run is one path through the choices"),
  including the addresses the machine may choose. `IsMirRun mirRun program
  input host` (trust-model §4.2).
- **Observable** (`Observable`): the comparable output of a run, defined
  strictly as `(terminal_ending, ordered_platform_exchanges)` — the terminal
  ending (success with return bytes, or terminal class/abort kind) and the
  ordered list of host/platform exchanges (requests + replies, which include
  logs and storage effects as exchange events). There is no separate
  log/storage-write list outside the exchanges; equality `Observable vmRun ≡
  Observable mirRun` means byte-for-byte equality of those two components.
  `SameEnding` compares terminal classifications (including abort kinds).
- **Allowed escape** (`AllowedVmEscape`): the exact list in trust-model §4.1
  clause 2: `OutOfGas`; a resource abort (`StackOverflow`/`HeapOverflow`)
  mirroring a MIR `AbortKind`; a host/trace failure (`HostError` 502 or 6xx).
  `UserAbort` 204, `Unreachable` 205, `TableOverflow`, `1xx`/`3xx`/`501`/`602`
  are not escapes. It is a *list*, not "anything went wrong".
- **Progress** (`MirCompletesWithin mirRun budget hostSchedule`,
  `¬ AllowedVmEscape`): the clause that stops the escape list from swallowing
  every finite run (trust-model §4.3 point 3).
- **`S_proved`**: the fragment of the MIR subset for which T2 is actually proved.
  It starts as the integer/control-flow core and grows construct by construct;
  T7's obligation is `GateAccept ⊆ S_proved` (or the manifest may not claim
  `VerifiedRuntime` for the remainder).

---

## 3. **T1 — VM bytecode small-step semantics in AnTT**

**Statement.** Define, in AnTT, the machine that `.rvm` bytecode runs on:
configurations, a deterministic step relation, gas accounting inside the step,
terminal outcomes, and the observable projection. Prove determinism, totality on
running states, step progress, the slot invariant, memory safety and gas
monotonicity. This is the semantic object every other obligation relates to.

**Shape (AnTT-like; record/field names are Phase 2's to finalize):**

```antt
pub record VmConfig : Type 0 where
  pub bytecode : Bytecode      -- a container accepted by ValidBytecode (T7)
  pub limits   : ResourceLimits
  pub schedule : GasSchedule   -- id ≡ "gas-v1"
  pub host_env : HostTrace     -- fixed complete response stream/environment

-- FrameRecord lives on preallocated slabs; aggregate locals/temp/storage bytes
-- live in VmState.mem PageRegion::Stack, addressed by GuestAddr pointers.
pub record FrameRecord : Type 0 where
  pub fn_index      : ℕ        -- FUNCTIONS index
  pub resume_pc     : ℕ        -- caller pc to restore after RETURN
  pub frame_base    : ℕ        -- Stack region offset of this frame
  pub entry_heap_mark : ℕ      -- arena cursor at call entry (restored on RETURN)
  pub locals_base   : ℕ        -- offset of locals inside VmState.mem Stack bytes
  pub stack_base_idx: ℕ        -- slab index of operand stack slots
  pub marks_base_idx: ℕ        -- marks-slab index of storage marks
  pub entry_storage_mark : ℕ × ℕ -- StorageStack mark at frame entry (cursor, depth)

pub record VmState : Type 0 where
  pub pc        : ℕ                     -- byte offset in the current CODE slice
  pub frames    : List FrameRecord      -- non-empty while running; depth ≤ limits.max_frames
  pub mem       : VmMemory              -- bytes + region table + warm/dirty logical pages
  pub heap_top  : ℕ                     -- current bump-arena cursor (heap_mark kept per frame)
  pub stack_top : ℕ                     -- current Stack-region cursor
  pub storage_marks : List ℕ            -- active StorageStack marks (LIFO)
  pub gas       : ℕ                     -- remaining abstract cycles (Nat, never wraps)
  pub host      : List Event            -- request/reply trace so far (Platform.antt shape)
  pub outcome   : Option VmOutcome      -- None while running

pub data VmOutcome : Type 0 where
  returned   : (bytes : List ℕ) → VmOutcome
  aborted    : (kind : AbortKind) → VmOutcome
  trapped    : (code : ErrorCode) → VmOutcome   -- 2xx/3xx/4xx/5xx/6xx
  out_of_gas : VmOutcome                        -- ErrorCode 400

-- Define the total transition function first; VmStep is its graph.
abbrev pub step_fn : VmConfig → VmState → VmState
-- total on every state (terminal outcomes are fixed points)
abbrev pub VmStep : VmConfig → VmState → VmState → Type 0
VmStep config s s' = (s' ≡ step_fn config s)
-- determinism, progress and charge-before-effect are separate lemmas below.
```

**What T1 must state and prove (checklist):**

| Lemma | Content | Why |
|---|---|---|
| Determinism | for the same `config.host_env` (remaining replies indexed by `s.host`), `VmStep config s s'` and `VmStep config s s''` imply `s' ≡ s''` | `IsRunByVm` quantifies over VM runs; a nondeterministic VM would make "every VM run" a stronger statement than intended, and the equality of observables meaningless |
| Totality on running states | every `s` with `outcome ≡ None` has a successor | no stuck states other than the named outcomes; needed for progress |
| Step progress | a successful non-terminal step consumes `charge ≥ 1`, strictly decreasing remaining gas (a self-jump need not change pc, frames or memory) | steps ≤ budget; with T6's min-cost rule → no livelock inside the budget; terminal outcome within budget or `OutOfGas` |
| Charge monotonicity | `s'.gas ≤ s.gas`; `OutOfGas` iff the step's charge exceeds `s.gas`; a step with `charge ≤ s.gas` sets `s'.gas = s.gas - charge` | maps exactly onto trust-model §4.3 |
| Charge-before-effect | if the step ends `OutOfGas`, `mem`, `frames`, `host` are unchanged from `s`; two-stage gas: opcode+predecode charge first (400 if unaffordable), then precondition checks, then overlay/syscall charge (400 if unaffordable), then effect; `gas_consumed` records all charges taken before a fault | "killed at any point" is a clean transition, not a half-written step; matches vm-exec-core and T4 gas_consumed reporting |
| Slot invariant | every slot in locals/stack is canonical (bool 0/1; int zero-extended to width; pointer in low 32 bits; bytecode-v1 §1) | makes `SWITCH` key equality, `SET_LOCAL`, `RETURN` encoding exact; shared with T2 |
| Memory safety | every access is inside one region with the required right and alignment (or the step sets a `3xx` outcome and leaves `mem` unchanged); address arithmetic is checked (`u32` overflow → `302`) | "no undefined behavior" analogue; faults are data, not crashes |
| Resource limits | frame push beyond `max_frames`/`max_stack_bytes` → `200`; allocation beyond `max_heap_bytes` → `201`; operand-stack push at `max_stack` → `200`; aggregate temp producer exceeding `temp_bytes` → `602 InternalError` (not 202 TypeOverflow; consistent with bytecode-v1 §4.3 and vm-exec-core) | mirrors MIR `AbortKind` (trust-model §4.1); T1/T4 must agree on 602 |
| Decode | `decode(ValidBytecode, pc)` is total; an unassigned opcode/operand fault at runtime yields the matching `1xx` (defense in depth) | the interpreter may assume validation but must not crash on bad bytes |
| Observable | `Observable s` is the projection: terminal outcome (return bytes), ordered host exchanges, logs, storage writes | T3 compares these |

**Explicitly out of T1:** validation of bytecode (T7), the meaning of syscalls
(T5), the numeric correctness of the schedule (T6 — T1 only consumes
`schedule.cost`), anything about Rust/wasm (T4/T8).

**Design points fixed by existing docs:** the machine is deterministic in
placement — "the machine picks addresses, so a proof has to cover every
placement" (`rattle: logic/semantics/README.md`); the VM is *a* placement
choice, so T1's allocator is a total deterministic function of the state. The
target is the `wasm32_vm` record of trust-model §4.2 (`pointer_size = bits32`,
`endianness = little_endian`, `page_size = 65536`, `has_threads =
has_thread_locals = has_mapping = false`, `has_system_calls = true` bounded by
the closed §6.9 host-ABI allowlist), which exists in
today's `Target` (`rattle: logic/semantics/language/src/Target.antt` lines
28–42) — no MIR semantics change is needed to state it. Arithmetic modes and
faults mirror `rattle: compiler/interpreter/src/language/operators.rt`
(`Fault::Overflow` → 207, `DivisionByZero` → 206, `ShiftOutOfRange` → 208);
`AbortKind` mirrors `rattle: compiler/mir/src/body.rt` lines 30–36.

**Effort.** 4–8 focused weeks for statement + definitions + the safety lemmas,
for someone who has AnTT basics; the surface is small (≈ 100 opcodes, one stack,
no threads, no floats, no codegen). **Risk:** the gas charge function touches
the page table and every instruction; write `charge` as a pure function first,
then prove the step uses it (this is what makes T6 separable).

---

## 4. **T2 — Lowering simulation**

**Statement.** For every MIR program `P` accepted by the subset gate,
`LoweredTo(P, B)` (the lowerer's relation; deterministic given
`TRANSLATOR_VERSION_V1`) implies that the bytecode semantics of `B` simulates
the MIR denotation of `P`. Forward direction only: **each VM run on `B` is one of
the runs the MIR semantics allows on `P`** (with the VM's deterministic placement
serving as the MIR machine's address choice). The reverse direction is not
needed: the VM is deterministic, MIR's denotation may be nondeterministic in
placement and in tree choices, and "the machine picks addresses, so a proof has
to cover every placement" means the VM's choice is one of the allowed ones.

The theorem **starts at MIR**: the source→MIR frontend is trusted (Rattle's own
TCB, `rattle: docs/THREAT_MODEL.md` "The front end"), so `P` is the input. A
front-end bug = verifying the wrong program, and is out of scope here.

**Shape:**

```antt
abbrev pub LoweredTo : (program : Program) (entryPoints : List EntrySelector)
    (bytecode : Bytecode) → Type 0
-- lower(P) = B for the whole program; the subset gate accepted P,
-- TRANSLATOR_VERSION agrees, and every entry ∈ manifest.entry_points is covered.
-- The simulation is stated over the subset S_proved (T7).

abbrev pub Simulates : (program : Program) (entryPoints : List EntrySelector)
    (bytecode : Bytecode) (manifest : Manifest) → Type 0
Simulates program entryPoints bytecode manifest =
    (input : Input) (host : HostTrace) (budget : Gas) (vmRun : VmRun)
    → SelectsEntry input manifest program entryPoints bytecode
    → IsVmRun vmRun bytecode input host schedule budget
    → (vmRun.outcome ≡ returned … ∨ vmRun.outcome ≡ aborted …)   -- no gas escape here
    → ∃ (mirRun : MirRun).
         IsMirRun mirRun program input host
       × (Observable vmRun ≡ Observable mirRun)
       × (SameEnding vmRun mirRun)
```

This completed-run direction alone is insufficient for T3 progress. T2 must
also establish a budget-independent, well-founded forward simulation from each
completing MIR run to a finite VM execution, with prefix-cost bounds and the
same selected entry/host stream. A valid VM self-loop must not satisfy that
completion obligation vacuously. T6 then proves the paired prefixes affordable.
The budget-independent fragment of T2/T6 is restricted to GAS_LEFT-free MIR
programs, or is parameterized by the fixed host budget and
`GasTraceConsistent` for GAS_LEFT; `MirFitsVmMemoryLimits` bounds frame
bytes (`local_bytes + temp_bytes + 8*max_stack`), call depth, arena watermark,
and static/readonly extents so the simulated run cannot fail a VM resource limit
that MIR's denotation ignores.

**Proof structure: structural induction over the kept statements** (13 of the
17 in `rattle: compiler/mir/src/body.rt`, CONVENTIONS §5) plus per-rvalue and
per-lowering-pattern lemmas. Each case is a small simulation lemma between the
MIR denotation of a statement and the bytecode entry from `pc`:

| MIR construct (bytecode-v1 §7–§8) | Simulation obligation | Likely failure mode |
|---|---|---|
| `Assign(L, rvalue)` / `SET_LOCAL` | rvalue evaluates to the same slot/block; scalar store and aggregate copy agree on layout bytes and on overlap-safe copy; locals start zero | aggregate temp vs local copy; copy overlap |
| `Store(Place, Operand)` / `STORE` | place evaluation (bytecode-v1 §6.1) matches MIR's place semantics: field offsets from `TYPES`, element index bounds, `Further` arithmetic, `Unaligned`; permission and fault codes match | **layout**: `TYPES` must be Rattle's layout (`rattle: logic/semantics/language/src/Layout/Rules.antt` chooses tags and niches; "None is wider than 8 bytes", `rattle: logic/semantics/README.md`); the lowerer must embed exactly the layout Rattle's semantics computes (take it from Rattle's layout code, not re-derive — as the reference interpreter does: "Types and layouts come from `compiler/backend/abi/layout`", `rattle: compiler/interpreter/README.md`) |
| `Cond` / `JUMP_IF_ZERO` | zero test on canonical bool/int slot; branches match | non-canonical slot would break; locked by T1 slot invariant |
| `Switch` / `SWITCH` | first arm whose keys contain the integer's bits, else otherwise; key canonicalisation to operand width; ordering of arms preserved | duplicate/overlapping keys; 128-bit keys rejected |
| `Block`, `Loop`, `Exit` / `JUMP`, `EXIT` | per `rattle: compiler/interpreter/src/denotation/frame.rt`: block runs once and falls through; loop re-begins on normal fallthrough; `Exit(depth)` counts enclosing Block/Loop skipping WithStorage; `EXIT` targets resolved | loop fallthrough semantics; `Exit` over `WithStorage` |
| `Return` / `RETURN` | return slot encoding/decoding between frames matches MIR's value semantics, including aggregate copy to caller temp | aggregate return copies |
| `Label` / `LABEL` | no-op | — |
| `Abort(kind)` / `ABORT` | `AbortKind` → code mapping 0→204, 1→200, 2→201, 3→202, 4→203 (bytecode-v1 §5.1); `Aborted(kind)` matches MIR abort outcome | — |
| `WithStorage(Local, Ty, body)` / `ALLOC_STORAGE`, `FREE_STORAGE` | fresh zeroed block of `TYPES[ty].size` from the arena; freed however the body is left (fallthrough, `Exit` crossing the body, `Return`, trap: frame teardown restores `heap_mark`); allocation beyond limit → `201 HeapOverflow` | freeing on non-local exits; `Exit` crossing several blocks |
| `Call(Local, Function(fn), args)` / `CALL` | frame layout and marshalling (bytecode-v1 §4.5): locals zeroed, args copied (aggregate by value), callee `RETURN` copies aggregate into caller temp, result slot on caller stack, `heap_mark` restored | stack-effect accounting; aggregate arg copy; recursive calls and the frame limit |
| `Unreachable` / `UNREACHABLE` | → 205; MIR treats it as unreachable-after-proof (a proof rules out reaching it) | — |
| rvalues (bytecode-v1 §7) | `Operand`, `Unary`/`Binary` with `Mode` (strict/wrapping/saturating), `Cast`/`TruncatingCast`/`SaturatingCast`/`BitCast`, `Construct`/`Extract`/`VariantOf`/`VariantAt`, `Load`/`AddressOf`, `SizeOf`/`AlignOf`, `ConstValue`, `StaticPointer` | arithmetic edge cases (min/-1, shift masking, `ThreeWay` slot `0x00FF`), cast strictness, enum discriminants/niches, `Construct` zero-padding, `StaticPointer` mapping `ItemId` → `STATICS` index |
| any statement with an intrinsic | v1 rejects every intrinsic outside the closed §6.9 host-ABI allowlist; each allowlisted lowering is pinned in `mir-subset-v1.md`/`lowering.md` and must be proved either an observation only or an explicit `AllowedVmEscape` entry | undocumented intrinsic path |
| container-level | `STATICS` → `ReadOnly` copy; `CONSTS` canonical values; `entry_points` order; `FUNCTIONS` header invariance (`local_bytes`, `temp_bytes`, `max_stack` cover what the code does) | `max_stack` undercount, `temp_bytes` undercount |

**Out of T2:** statements rejected by the gate (T7), generics/`WithWitness`/
`ReadConstant`/table pointers (the proved specializer makes them vanish for
proved programs — "A proved program is compiled whole, by its verdict, and has
the backend's theorem", `rattle: compiler/backend/README.md` — but the gate does
not *assume* it and rejects them unconditionally; specializer exhaustiveness and
whether contracts are checked pre- or post-specialization are open verification
items under Q6), floats/vectors/128-bit, threads.

**Effort.** 6–12 focused weeks for the integer/control-flow core; +4–8 weeks for
aggregates, `WithStorage`, calls and layouts. This is the most bug-prone piece
and where proofs find real lowerer bugs; state the `Simulates` relation and the
per-statement lemmas *before* proving them so counterexamples are searchable.
**Risk:** layout/niche agreement is the subtle one; the obligation is best
discharged by making the lowerer take layouts from the same Rattle code the
interpreter does, then proving the `TYPES` table equals that function.

---

## 5. **T3 — `IsRunByVm`**

**Prose statement** (verbatim from trust-model §4.1; do not paraphrase in
proofs).

> **VM refinement (`IsRunByVm`).** Let `P` be a whole MIR program whose
> declarations match the `rattle-vm-v1` target (32-bit pointers, little-endian,
> single-threaded, `has_mapping = false`, and `has_system_calls = true` gated by
> the closed host-ABI allowlist of `mir-subset-v1.md` §6.9, i.e. the `Target` in
> `CONVENTIONS.md` §3). Let `B` be a `.rvm` bytecode container produced from
> the whole program `P` by `rattle-mir-lower` (the whole-program `LoweredTo`
> relation), with a manifest declaring profile, schedule `gas-v1`, bytecode
> version 1, and `entry_points`. Fix an input `I`, a host trace `H` (the
> sequence of responses to the program's host calls: context reads, storage
> reads/writes/scan results, log acknowledgements), and a VM gas budget `G`.
> Quantify over **all** `G` and all host schedules whose budget/answer mapping is
> consistent (see `GasTraceConsistent` below). Premises: `P` is in the validated
> subset `S_proved`, every selected entry is well typed with a total raw-bytes
> ABI signature, and `SafeMirOn` (equivalently `HasNoMirFault`) holds for `P`.
> Then **every VM run of `B` on `I` with host trace `H` under budget `G`
> either**
>
> 1. **corresponds to a run of `P` on `I` with the same host trace**: `P`'s
>    MIR run makes the same host calls with the same arguments and results in the
>    same order, and both runs end the same way (same return bytes, same buffered
>    logs, same storage operations, same terminal classification), with the VM's
>    own accounting adding nothing observable; **or**
> 2. **is an allowed killed/aborted escape**: the run ends only in one of the
>    explicitly listed escapes — `OutOfGas`, a resource abort
>    (`StackOverflow`/`HeapOverflow`) matching a MIR `AbortKind` under clause 1,
>    or a host/trace failure (`HostError` 502 or 6xx host faults). `UserAbort`
>    204, `Unreachable` 205, `TableOverflow`, `1xx`/validator faults, `3xx`
>    memory faults, `501 BadSyscallArgument`, and `602 InternalError` are **not**
>    allowed escapes: proved-safe MIR cannot emit them and they are folded into
>    clause 1 (same ending) or excluded by `SafeMirOn`.
>
> The theorem must be *stated for the subset's MIR* with `SafeMirOn` as an
> explicit premise, and it must name the exact escape set, because an unrestricted
> escape clause would make the theorem vacuous. Escaped runs still satisfy a
> **trace-prefix** condition: for an escaped `vmRun`, there exists a MIR run
> `mirRun` such that `TracePrefix (Observable vmRun) (Observable mirRun)` holds
> before the escape, so an escape cannot fabricate unobserved platform exchanges.
> `gas-v1` is part of the statement: the VM's step relation consumes gas
> according to the schedule, and the lowerer's relation fixes the schedule ID.

The statement is for **`refines` and `allowed_escape`**, and is paired with
**`progress`** (trust-model §4.2 last field):

> If the MIR run of `P` on `I` with host trace `H` completes within budget `G`
> under the same `gas-v1` accounting lifted to MIR operations, then the VM run
> of `B` on `I`, `H`, `G` completes with the same result and does not take the
> escape.

**Signature.** The binding shape is `docs/design/trust-model.md` §4.2; the
record must type-check with those field names. Annotated with which obligation
discharges which clause:

```antt
pub record IsRunByVm (config : VmConfig) (program : Program)
    (manifest : Manifest) (bytecode : Bytecode) (schedule : GasSchedule)
    : Type 0 where
  -- T7: target/profile/versions and whole-program subset membership
  pub is_for_vm : (program.declarations.target ≡ wasm32_vm) × (program ∈ S_proved) ×
                  (config.profile ≡ "rattle-vm-v1") × (config.bytecode_version ≡ 1) ×
                  (schedule.id ≡ "gas-v1") × (manifest.profile_id ≡ "rattle-vm-v1") ×
                  (manifest.gas_schedule_id ≡ schedule.id) ×
                  (manifest.bytecode_hash ≡ bytecode_hash bytecode)
  -- Every exported entry has a total Ref-free raw-bytes ABI signature.
  pub entries_well_typed : EntryHasTotalAbiSignature program manifest.entry_points
  -- T2: whole-program lowering covers every requested entry, not one main.
  pub is_lowered_from : LoweredTo program manifest.entry_points bytecode
  -- T7
  pub is_valid_bytecode : ValidBytecode bytecode manifest
  -- T3/T7 premise: proved subset and no MIR fault
  pub safe_mir : SafeMirOn program manifest.entry_points
  -- T1 + T2 + T5 + T6, quantified over all inputs/budgets/host schedules
  pub refines :
      ∀ (input : Input) (host : HostTrace) (budget : Gas)
        (hostSchedule : HostSchedule) (vmRun : VmRun) →
        SelectsEntry input manifest program bytecode →
        IsVmRun vmRun bytecode input host schedule budget hostSchedule →
        (∃ (mirRun : MirRun). IsMirRun mirRun program input host
            × (Observable vmRun ≡ Observable mirRun) × (SameEnding vmRun mirRun)
            × (GasTraceConsistent mirRun vmRun hostSchedule budget))
        ∨ AllowedVmEscape vmRun host budget hostSchedule
  -- T6: exact escape list; no 1xx/3xx/204/205/210/500/501/602 escapes
  pub allowed_escape :
      ∀ (vmRun : VmRun) → AllowedVmEscape vmRun host budget hostSchedule →
        (VmEndsOutOfGas vmRun schedule budget)
        ∨ (VmEndsResourceAbortMatchingMir vmRun program)
        ∨ (VmEndsHostFailure vmRun host)  -- 502 / 6xx passthrough
  -- Escaped runs still refine an observable trace prefix
  pub trace_prefix_on_escape :
      ∀ (vmRun : VmRun) → AllowedVmEscape vmRun host budget hostSchedule →
        ∃ (mirRun : MirRun). TracePrefix (Observable vmRun) (Observable mirRun)
  -- T6 + T1 step progress: a completing MIR run inside the budget is not an escape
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

**Hypotheses to state explicitly** (so the theorem is not vacuous):

- `SelectsEntry input manifest program bytecode` binds `input.entry_selector`
  through the mandatory `EXPORTS` table and the manifest mirror
  `entry_points` to the lowered function index (`entry ∈ entry_points`); it is
  required in both `refines` and `progress`, not merely a static signature
  condition.
- `SafeMirOn program manifest.entry_points` / `HasNoMirFault` for `P` (what
  verifying establishes; Rattle's theorem has the same precondition,
  `rattle: compiler/backend/refinement/README.md`), as an explicit premise of
  both `refines` and `progress`.
- `P ∈ S_proved` (T7 plus the current proof fragment).
- `ValidBytecode bytecode manifest` — a 7-section mandatory-`EXPORTS` container
  plus optional MANIFEST; `entry_points` equality is the manifest mirror check.
  Note this is *not* guaranteed by the chain unless install runs the full
  validator (security-review §J): the theorem is about validated bytecode; the
  artifact that runs unvalidated bytecode is covered by T1's hardened decode,
  not by `refines`.
- `MirCompletesWithin` uses `gas-v1` lifted to MIR operations — the lift is T6's
  obligation, not a convenience — and is parameterized by the host budget/schedule
  via `GasTraceConsistent` for `GAS_LEFT`.
- All free variables (input, host, budget, hostSchedule) are quantified; escaped
  runs satisfy `trace_prefix_on_escape` against some MIR run.

**Expert reading.** `rattle: compiler/backend/refinement/README.md`: "Every fair
run of the executable corresponds to a fair run of its MIR, unless the process
is killed. Each thread makes the same system calls … requests and replies come
in the same order, and both runs end the same way." The VM has one thread, no
"fair" scheduling (single instruction stream: fairness is trivial), and the
"unless the process is killed" clause is `OutOfGas` (trust-model §4.3), which is
why `allowed_escape` and `progress` are both necessary.

**Effort.** Statement + hypotheses: 2–5 days once T1's vocabulary is stable.
Proof: nothing new beyond T1/T2/T5/T6/T7 — T3 is composition (§11) — plus 1–2
weeks to keep the record and prose word-for-word in sync.

---

## 6. **T4 — Interpreter agreement (the hard trusted port gap)**

**Statement.**

```antt
abbrev pub VmInterpAgrees : (bytecode : Bytecode) (config : VmConfig) → Type 0
VmInterpAgrees bytecode config =
  ∀ (input : Input) (host : HostTrace) (budget : Gas)
  (r : InterpResult) (vmRun : VmRun),
    InterpRuns r (compiled vm-exec-core/vm-interp) bytecode input host budget →
    IsVmRun vmRun bytecode input host config.schedule budget →
    r.outcome ≡ vmRun.outcome × r.return_bytes ≡ vmRun.return_bytes ×
    r.gas_consumed ≡ (budget - vmRun.gas) × r.host_events ≡ vmRun.host
```

The compiled Rust `vm-exec-core::step` + `vm-interp` loop must compute what the
T1 step relation returns, for every validated bytecode, input, host trace and
budget — including every fault path. A step-wise bisimulation is the easiest
statement to prove (it implies the whole-run one); at minimum, the outcome,
return bytes, gas consumed at each host event, and host event sequence must
agree.

**Why it is hard.** Rust has no formal semantics. Any proof of the Rust port is
relative to a *model of the Rust subset you use* (plus rustc/LLVM). The compiled
artifact is `--release` `wasm32-unknown-unknown`, `opt-level = "z"`,
`panic = "abort"` (architecture §5); Kani checks Rust MIR with different
arithmetic/overflow behaviour, so a Kani proof of the source is not a proof of
the compiled wasm (use explicit checked arithmetic, not reliance on debug
overflow checks — security-review §C.8). The port is where every VM bytecode,
memory and gas operation crosses from a mathematical object to machine code.

**Options, honestly assessed:**

| Option | What is proved | What stays trusted | Effort | Verdict |
|---|---|---|---|---|
| **(a) Rattle twin interpreter** — write the step (or the whole interpreter) in Rattle with contracts against an AnTT `twin.step`; the pattern of `rattle: examples/exprc/README.md` ("its specification is just an interpreter"; "the twins do not need to be trusted… If the twin disagreed with the interpreter on any expression, the first contract would fail to prove, so the Rattle code remains the source of truth") | a *Rattle* implementation computes `twin.step`; its compiled artifact is verified *as a Rattle program* | the step from Rattle to the shipped artifact: Rattle only emits x86-64 Linux (`BuildTarget::X64Linux` hard-coded, `rattle: compiler/resolve/src/collect/options.rt`), so this does **not** give the wasm32 contract unless T8(a) exists; and you still have a Rattle→Rust translation or a second implementation | 4–8 months (interpreter ~5–10k lines Rattle; specs + proofs) | Strong *reference* step; does not by itself close the port gap. Useful as an executable oracle and as the T1-adjacent spec. Merges with T8(a) if we ship the Rattle twin compiled. |
| **(b) Manual refinement** — factor `vm-exec-core` into pure functions over arrays with explicit checked arithmetic; state their effects and prove per-instruction correspondence against T1 (a Hoare/functional-correctness argument per `step` arm), assuming a model of the Rust subset used | the Rust functions implement T1, relative to the Rust-subset model and rustc | the Rust-subset model (a research artefact), rustc/LLVM, the proof harness | 3–9 months research; unbounded if the model is built from scratch | Only credible if a small, well-defined Rust subset is used and modelled (no traits beyond the handler, no slices with panics, fixed-width ints, array indexing checked). High-risk schedule. |
| **(c) Kani + differential + fuzz (v1 default)** — Kani harnesses in CI in the ashen style (`ashen: crates/vm-exec-core/src/kani.rs`: `decode32_never_panics`, …), `#![forbid(unsafe_code)]`, `deny(panic/unwrap/expect)`, decoder/arithmetic/gas edge proofs, differential tests against `rattle interpret --seed N` and the hand-lowered conformance corpus | bounded properties of specific Rust functions for bounded inputs; no panics; decode agrees with a spec table; arithmetic edges; a lot of regression evidence | everything outside the harness (state space, whole-run correspondence, compiled wasm) | 2–4 weeks | **v1 default**; evidence, never the guarantee (`docs/design/ashen-alignment.md` §2: "Kani proves the decoder doesn't panic; it cannot prove that a whole execution corresponds to the MIR program") |
| **(d) Extraction / trusted generator** — generate the Rust step (or part of it) mechanically from the verified T1 definitions; the generator is trusted, the output is checked against T1 | the generated functions equal T1 by construction of the generator (or by a translated refinement) | the generator, rustc, wasm | 2–6 months once T1 is stable | The realistic way to shrink TCB after T1: replace "hand-written port" with "generator + small trusted runtime" (the roadmap's "extract/port the executable step from the verified spec, then the Rust port is TCB"). |

**Zero-alloc step constraint (T4(d) / interpreter tasks).** The step and
decode paths must be heap-allocation-free on the verified fragment: preallocated
frame/mark slabs and fixed stack buffers, zero-copy byte-slice `PlaceView`/
`SwitchView` decoding, aggregate temp copies via `LinearMemory::copy_within`/
`zero_range`, no per-instruction `Vec<u64>`/projection allocations before gas
charge. This keeps the interpreted subset mechanically modelable and matches
the interpreter's allocation-audit tests; the host adapter still allocates only
outside `step()`.

**Recommendation for the plan.** Do (c) in Phase 1/2 as the evidence baseline.
Do **not** claim T4 in Phase 2 by hand-waving; decide between (a)/(d)/(b) at the
T4 gate, knowing that the value of T4 is capped by T8 (a verified Rust port
proves nothing about Wasmtime). If T8 chooses (c) explicit-TCB, T4 remains a
named TCB entry, not a proof, and the honest label is "verified source, verified
VM semantics, trusted interpreter port + WASM runtime" (roadmap Phase 3 option
3).

**Effort (to the T4 decision):** 2–4 weeks of option analysis and harness work;
the chosen proof path 2–9 months. **Depends on:** T1 frozen. **Unlocks:**
artifact-level claim for the Rust binary. Without proved T4, only T8(c)'s
explicitly accepted and published interpreter-correspondence assumption can
support a future conditional `VerifiedRuntime` claim (trust-model §6).
No Phase 1/2 artifact may claim it.

---

## 7. **T5 — Host/platform abstraction**

**Scope.** All rows below describe the VM host boundary. The v1 target has
`has_system_calls = true`, and the gate/lowerer bridge is the closed §6.9
`Intrinsic::SystemCall` allowlist (`report`, `rattle_gas_left`,
`rattle_read_context`, `rattle_storage_read`, `rattle_storage_write`,
`rattle_storage_scan_range`, `rattle_emit_log`, `rattle_storage_remove`,
`rattle_kernel_call`), each
lowered directly to its `SYSCALL` ID (1..=11). T3's MIR correspondence covers
those allowlisted calls; host-limit statuses (`501`/`503`/`600`/`601`/`603`)
and `500`/`602` are **not** `AllowedVmEscape` entries: they are either valid
host replies inside the trace (same ending under clause 1) or excluded by
`SafeMirOn` and the ABI/entry preconditions (trust-model §4.2). Other target
system-call names remain rejected and need an approved allowlist/ABI extension
(trust-model §4.2).

**Statement.** Give the eight v1 syscalls (`vm_spec::syscalls::v1`: `GAS_LEFT` 1,
`READ_CONTEXT` 2, `STORAGE_READ` 3, `STORAGE_WRITE` 4, `STORAGE_SCAN_RANGE` 5
(deferred 603 on NEAR), `EMIT_LOG` 6, `STORAGE_REMOVE` 7, `KERNEL_CALL` 8
(synchronous VM-internal dispatch with no NEAR receipt)) as rows of a Rattle-style `Platform` (`rattle:
logic/semantics/denotation/src/Platform.antt`; "How a platform describes its
system calls"; `SystemRequest` = name + arguments + sent buffers; `Exchange` =
request + received bytes in filled buffers + result; `Event` = requested/replied;
`Footprint` = arguments + sent buffers + filled buffers; `SystemCall` has
`footprint`, `accepts`, `exits`, `allows` and `can_answer` — "It may always give
a reply that fills no buffer, such as an error"). Prove that:

1. the VM's syscall entry has a footprint that is a subset of the buffers the
   VM validates (two-part obligation: `vm-syscalls` validation covers every
   buffer the host may touch, and the host touches no buffer outside it);
2. every host reply the VM accepts is one the row's `allows` permits given the
   trace so far; a reply outside the set is a host failure (allowed escape) or
   an adapter bug (6xx);
3. the trace the VM builds (`host`) is the platform's event list, one `requested`
   and one `replied` per syscall, in call order — so `H` in T3 is a *trace of
   allowed exchanges*, and a guest cannot pass off a refusal as a success
   (Platform.antt: "A run's trace is a list of these. So compiled code can't just
   pretend to have been refused");
4. `GAS_LEFT` is a pure read of `VmState.gas` (no external `HostTrace`
   reply; the exchange event is observational only) and its reply equals the
   remaining meter; `READ_CONTEXT` is a deterministic row whose reply is a
   function of the context fields in `H`.

**What the rows look like** (shape; exact types are Phase 2's):

| Row (VM syscall) | sent buffers (read) | filled buffers (written) | allowed result set | Notes |
|---|---|---|---|---|
| `gas_left` | — | — | the exact remaining gas; no refusal | pure `VmState.gas` read, not an external `HostTrace` reply (the trace event is observational only) |
| `read_context` | — | capacity `[out_ptr, out_ptr+out_len)` up to 313 B | encoded `ReadContextV1` ≤ `out_len`; or error (buffer too small) | context fields are `H`; only the mutated slice `[out_ptr, out_ptr+n)` warms/dirties pages |
| `storage_read` | `[key_ptr, key_ptr+key_len)` | capacity `[out_ptr, out_ptr+out_len)` | value bytes ≤ `out_len`; 0 bytes if absent; or error | warm/cold is an *input* to the gas charge, not to the reply; only actual written `[out_ptr, out_ptr+n)` warms/dirties |
| `storage_write` | `[key_ptr,…)`, `[val_ptr,…)` | — | 0; or error | the request/reply is an ordered platform exchange in `Observable`; NEAR's final world state is outside the theorem (Rattle limitation: "describes the calls that a program makes and not their effect on the world") |
| `storage_remove` | `[key_ptr, key_ptr+key_len)` | — | 0; or error | deletes key (absent no-op); 5xx in view (`ReadOnlyMode`) |
| `storage_scan_range` | `[prefix_ptr,…)` | — | unsupported in v1: `UnsupportedHostOperation` (603), no charge entry | bounded to `0x01 ‖ program_id ‖` (abi-and-lifecycle §9); deferred to `gas-v2` |
| `emit_log` | `[topics_ptr,…)`, `[data_ptr,…)` | — | 0; or 501; or error | buffered in VM memory, flushed only on normal return; cap `MAX_LOG_BYTES_PER_CALL_V1`; exceeding the cap returns 501 (same-ending host reply under clause 1, never an escape) |

**Footprint convention.** Validated writable capacity is
`[out_ptr, out_ptr+out_len)`; the mutated slice is `[out_ptr,
out_ptr+n)` where `n` is the actual bytes written. The host may touch only the
capacity, and page warm/dirty accounting applies only to the mutated slice
(actual bytes), never the declared capacity.

**Event-translation map (T5 → Observable equality).** MIR `report(ptr, len)`
lowers to VM `EMIT_LOG` with `topics_ptr = 0`, `topics_len = 0` (zero topics),
`data_ptr = ptr`, `data_len = len`, and the corresponding `emit_log` exchange
event is the single platform exchange in both traces. `rattle_emit_log` maps
1:1 to `EMIT_LOG` with its four arguments; the event order in `Observable` is
the call order. `GAS_LEFT` is a pure `VmState.gas` transition in T1; its host
event is recorded for trace equality and does not alter the meter.

**Additional obligations:**

- **Warm/cold is host-supplied.** Memory-page warm/cold is the VM's own (T1/T6);
  storage-key warm/cold is classified from the adapter's per-call warm set, which
  starts empty at call entry, is warmed only by this call's own accesses, and is
  independent of NEAR caches/state (`syscalls-v1` §6). That classification is part
  of `H`/the exchange metadata, deterministic within a call. Prove: the VM never
  derives storage warmness itself, and the classified price depends only on `H`.
- **Storage namespacing and I/O caps.** The adapter maps guest keys to
  `0x01 ‖ program_id ‖ key` and control data to `0x00 ‖ program_id ‖ key`; the
  proof obligation is injectivity on guest keys and disjointness from control
  prefixes (abi-and-lifecycle §9; security-review §E.1). Per-call cumulative
  storage I/O is capped at `MAX_STORAGE_IO_BYTES_PER_CALL_V1` (2 MiB), below
  NEAR's 4 MB protocol-88 receipt proof limit. `READ_CONTEXT` is field-masked;
  view mode forbids predecessor/signer/`prepaid_gas` (ProhibitedInView).
- **Guest key encoding is the program's lemma.** The adapter prefix is
  injective, but guest-chosen keys (e.g. `balance_key(acct)`) are opaque bytes:
  the VM does not enforce disjointness between a user key and a `total` slot.
  Contract proofs that depend on no aliasing carry that injectivity lemma with
  the ghost-storage model (`syscalls-v1` §6.1).
- **Atomic revert.** The host trace describes requests and replies, not what
  NEAR storage ends up containing; the statement "a failed call leaves no state"
  is an assumption about NEAR (architecture §6), listed in the TCB, not proved
  here. Logs are likewise buffered by the adapter so a failed call emits none.
- **One-to-one syscall mapping.** Every VM syscall ID maps to exactly one
  platform row, and no platform row exists without a syscall (the v1 set is
  closed: 1..=11; IDs 0, 12..=63, ≥64 reserved/illegal).

**Effort.** 2–4 weeks (defining seven rows, footprint arithmetic, and the
validation-vs-footprint lemma; the platform file in Rattle is 75 lines, so the
shape is known). **Depends on:** T1 (events occur inside the step).
**Unlocks:** T3's `H` has a meaning; T6's syscall charges have a reference.

---

## 8. **T6 — Gas schedule soundness**

`gas-v1` is a definition (the numbers in `docs/gas-schedules/gas-v1.json` and
the compiled tables of `vm-gas`; "Schedule correctness is a definition",
trust-model §5) — but the *shape* of the schedule has proof obligations, because
`OutOfGas` is an escape clause and an escape clause is only as good as the
progress lemma that bounds it (trust-model §4.3).

**Obligations:**

| # | Obligation | Statement | Why |
|---|---|---|---|
| G1 | **Every step priced, ≥ 1, no free path** | for every opcode in `vm_spec::opcodes::Opcode`, `schedule.opcode_cost > 0`; every supported syscall cost > 0 (`STORAGE_SCAN_RANGE` is unsupported in v1, returns 603 and has no entry); every memory access/bulk copy/zero has a defined price; the cost function is total on decoded instructions | steps ≤ budget; no livelock outside the meter; "no free path" conformance audit (roadmap Phase 1 exit criteria) |
| G2 | **Charge monotonicity / no wrap** | `s'.gas ≤ s.gas`; gas arithmetic is on `Nat` in T1 (checked `u64` in Rust); prove under `ValidBytecode`+`ResourceLimits` that every `mem_init`/step/`ecall` checked add/mul stays below `2^64` (budgets ≤ `u64::MAX`, bounded sizes/steps), so `GasOverflow` (402) reachability agrees with T1 | `OutOfGas` must be the only gas outcome; a wrap would let a run continue for free |
| G3 | **Charge-before-effect** | (with T1) a step that ends `OutOfGas` has no effect on `mem`, `frames`, `host`; a syscall's charge is taken before the host is invoked | killed-run escape is a clean transition; no "spent gas after the write" |
| G4 | **The MIR lift is a real upper bound** | Model decided: use the compositional worst-case page-overlay upper bound `MIRCharge(schedule, mirRun)` (per-statement/rvalue cost bounding its whole lowered instruction sequence, including predecode, worst-case cold/clean cross-page overlay + bulk `mem_copy_per_32b`/`mem_zero_per_32b` for the VM's fixed allocator since MIR block placement is nondeterministic and has no 4 KiB pages, + the one-time per-call load term for canonical manifest-free container length + statics + entry frame, `gas-v1` §3.4), or the layout-coupled parameterized `MirCompletesWithin(P, lower_layout(P))`; prove prefix-cost bounds and `VMCost(vmRun) ≤ MIRCharge(mirRun)` (upper bound, not equality) for the finite run constructed by T2's budget-independent well-founded simulation; model `GAS_LEFT` in MIR as a non-deterministic value `>= Budget - MIRCharge` | **This is what makes `progress` provable.** Direction matters: if the VM charged *more* than the lifted MIR accounting, a MIR run that fits budget `G` could be killed by the VM at `G`. Define the lifted table from the VM's charges per MIR op (the schedule is "priced per MIR operation", CONVENTIONS §9), and prove the VM never exceeds it. |
| G5 | **Pricing overlay is observability-neutral** | page-table updates (warm, dirty), block first-touch and dirty-first-write costs change only `gas`, never memory contents, region rights, frames or pc | CONVENTIONS §4: "must not change observable program behavior (no faults introduced by pricing)"; MIR has blocks, not pages (`rattle: logic/semantics/README.md`: "A pointer reaches only the allocation, or block, that it came from") |
| G6 | **Schedule is pinned and total** | manifest `gas_schedule_id ≡ "gas-v1"` checked against the interpreter's compiled-in id (else `401`); every opcode and every supported syscall/memory/load charge has exactly one table entry (load-time `mem_init` is the `memory_costs.mem_init` entry; unsupported `STORAGE_SCAN_RANGE` has none); the JSON table and the compiled `const` tables are the same numbers (conformance test) | determinism and reproducibility (abi-and-lifecycle §12 item 7) |
| G7 | **Load-time cost is charged** | `mem_init` load charge uses the checked canonical **manifest-free** container length + statics at 1 cycle/byte plus `words32(entry_frame_bytes) * mem_zero_per_32b`, taken from the call's `GasMeter` in `vm-interp::Interpreter::new_with_entry` before guest-memory allocation/copy and before the first instruction (`gas-v1` §3.4); optional MANIFEST bytes cannot change this contract-visible charge (raw-container/State-mode read work is covered by the affine pinned overhead); charge failure is `OutOfGas` and leaves the meter unchanged; `MIRCharge` includes the same one-time term | otherwise the outer meter can cut off load work the inner budget says is affordable (abi-and-lifecycle §14 item 5; T8's two-meter invariant) |
| G8 | **Declared-size charging** | syscall byte charges use declared input/output lengths plus worst-case storage value/eviction bounds and key bytes, not actual bytes; output pages are warmed/dirtied only over actual written bytes; no refunds in v1 (`GasMeter::refund` is test-only); a declared size larger than the cap is a `501` before any host call | makes G4 possible (worst-case charge is a pure function of the request) and removes refund-abuse surface |

**The escape, stated exactly** (ties to T3's `allowed_escape`):

```antt
VmEndsOutOfGas vmRun schedule budget
  ≡  vmRun.outcome ≡ out_of_gas
   ×  the step that produced it had charge > gas   -- trust-model §4.3 item 1
   ×  all earlier steps took charge ≤ gas          -- monotone, deterministic
```

and `MirCompletesWithin mirRun budget` requires **successful MIR return**,
resource feasibility (stack/heap limits and successful host replies), and
`MIRCharge(schedule, mirRun) ≤ budget`. Matching MIR aborts are handled by
`refines`/`SameEnding`, not by the no-escape progress clause.
The progress proof must first use T2's budget-independent well-founded
simulation to construct a finite VM execution for the completing MIR run,
without assuming a non-OutOfGas VM outcome. Establish cost bounds on every
prefix (including intermediate charges); G3/G4 and `MirCompletesWithin mirRun G`
then make each prefix affordable. Determinism under the same host environment
identifies this execution with the quantified run. A bound only on already
paired completed runs cannot establish completion and is not sufficient.

**Effort.** 2–4 weeks for the charge function's properties and G4; the numbers
are data. **Depends on:** T1. **Unlocks:** a non-vacuous T3; a meaningful
`gas-v1` audit (security-review §B cites these obligations).

---

## 9. **T7 — Subset gate soundness**

Two checkers, one allowlist (CONVENTIONS §5: "the same allowlist is enforced
twice"). T7 has two halves:

**(a) Gate soundness (MIR side).**

```antt
abbrev pub GateAccept : Program → Type 0
-- the rattle-mir-lower gate, modelled as a total function on MIR
abbrev pub SubsetAccept : Program → Prop

GateAccept P → SubsetAccept P
SubsetAccept P ≡ ∀ statements, rvalues, types, callees in P ∈ S_proved
```

Proof by construction over the gate's decision tree: every accept leaf names a
constructor in `S_proved`; no accept rule is "default". The list in
`docs/design/mir-subset-v1.md` (CONVENTIONS §5) is the definition of `S_proved`
at any moment; **when the keep-list is larger than the proved fragment, the
difference is not part of `refines`** — a manifest whose bytecode uses an
unproved construct may not claim `VerifiedRuntime`. The obligation is therefore
`GateAccept ⊆ S_proved`, which is a moving line the roadmap moves as T2 grows.

**(b) Validator soundness (bytecode side).**

```antt
abbrev pub ValidBytecode : Bytecode → Manifest → Type 0
ValidBytecode B M ≡
  (header ok: magic, version, abi, profile, flags = 0) ×
  (directory canonical: order, alignment, bounds, no trailing) ×
  (every mandatory section present once; MANIFEST at most once, last) ×
  (SUBSET flags = 0, pointer_bits = 32, page_size = 65536) ×
  (TYPES well-formed: kinds, sizes, alignments, offsets, tags, discriminants,
     no overflow) ×
  (CONSTS canonical for their types) ×
  (STATICS canonical packing, within ReadOnly) ×
  (FUNCTIONS: header/local invariants, code slices contiguous, temp_bytes and
     max_stack cover the code) ×
  (CODE: full decode; assigned opcodes; operand tags and indices valid; stack
     discipline and typing; branch/switch/exit targets on instruction
     boundaries in range; every function ends in a terminator) ×
  (mandatory EXPORTS: selector_id strictly increasing/unique, func_idx <
     function_count, known view/deposit flags, never both; 7-section container
     in the mandatory set or 8-section with optional MANIFEST last) ×
  (manifest.entry_points strictly increasing, < function_count, and equal to
     the EXPORTS func_idx list) ×
  (M bytecode_hash = blake3(vm_validate::canonical_hash_parts(B)); ids match)
```

Source-layout equality is an obligation of `LoweredTo`/T2, with an explicit
MIR-type-to-`TYPES` mapping, not structural validation: the validator has no MIR
input. Hash equality additionally requires deploy tooling to supply the digest
of `vm_validate::canonical_hash_parts(B)` to `validate_manifest_for_program`;
`validate(B)` alone checks embedded-manifest structure, not the hash.

T7(b) must prove this combined validation pipeline implements the predicate and never
panics on any byte string (fuzzing as evidence, the theorem as proof). It is the
premise of T3's `is_valid_bytecode`. Two useful derived lemmas:

- **Lowering preserves validity:** `LoweredTo(P,B) ∧ GateAccept P → ValidBytecode
  B M` (much easier than `Simulates`; catches most container/layout bugs early).
- **Both checkers share one table:** the gate's keep-list and the validator's
  opcode/type allowlist are derived from one `vm-spec` definition (or a proof
  that the two tables are equal); drift is a soundness bug by definition.

**Port gap / translation-validation bridge.** The Rust `rattle-mir-lower` and
`vm-validate` implementations are unverified code; Phase 2 either builds an
AnTT translation-validation checker that emits per-build `LoweredTo`/
`ValidBytecode` witnesses, or tracks this port gap explicitly alongside T4.
Similarly, emitted `TYPES` are checked against Rattle's `Layout.antt` through
translation validation so the ~400-line Rust layout engine leaves the TCB.

**Proved-core profile flag.** Add `proved_v1_core` to the gate/subset profile
flag set, gated strictly to the current `S_proved` fragment during M3–M4;
share the gate/bytecode table and coordinate the remaining unreachable-target
and target-profile checks before any manifest may use it (typed-stack is now
enforced by vm-validate).

**Out of T7:** completeness of the gate (it may reject valid programs; that is a
usability issue) and the soundness of `rattle-mir-lower` beyond gating (that is
T2).

**Effort.** 1–3 weeks for the validator-soundness statement and the gate model;
a few more days to write the shared-table lemma. **Unlocks:** T2/T3 can assume a
well-formed input stream; and it makes the "what the gate accepts" claim honest.

---

## 10. **T8 — WASM last mile (decide in Phase 3; Q7)**

Everything above concerns semantics. The artifact that actually runs is
`wasm32-unknown-unknown` code executed by NEAR's Wasmtime/Winch with
`finite-wasm` instrumentation inside NEAR's wasm dialect (core 1.0 +
sign-extension, non-trapping f→int conversions, reference types, bulk memory; no
SIMD, threads, multi-value, memory64; 4 MiB code / 16 MiB instrumented; 64/128
MiB memory; 8 KiB per-function operand stack and NEAR consensus
`max_stack_height = 262_144` cumulative bytes; `docs/research/near-constraints.md`).
Non-trapping f→int is enabled by the NEAR dialect, but the MIR subset bans float
types/operations, so the lowerer emits no float instructions; float restriction
is a MIR-subset rule, not a claim that wasm rejects floats. Three paths, in
increasing residual trust:

### (a) Verified Rattle → WASM backend

Write a new Rattle backend emitting WASM directly and prove its refinement
against a WASM semantics model — `IsCompiledFrom` with a wasm model instead of
x86/Linux (`rattle: compiler/backend/refinement/README.md`; `rattle: x86-model/`
is the template). Prior art: **WasmCert-Isabelle** mechanises the WebAssembly 1.0
formal semantics in Isabelle/HOL (`docs/research/precedents.md`); the official
wasm spec is pen-and-paper, and no chain runs a proved engine. Obligations:

- a wasm semantics model (including NEAR's dialect and `finite-wasm`
  instrumentation if the model is to cover what NEAR executes, not wasm 1.0);
- a compiler proof MIR → wasm (the "twin"/Hoare-triple pattern of
  `rattle: examples/exprc/README.md` works here: contracts per emitted function
  against the wasm model);
- miscompilation-free decoding: "every modeled processor decodes the emitted
  bytes as the intended instruction" is the exprc pattern;
- **still trusted:** Wasmtime/Winch is not proved to implement the model, rustc
  and the Rattle bootstrap, NEAR's validator/meter.

Effort: 9+ months to a multi-year research project (roadmap Phase 3 option 1).
Not a near-term deliverable. Needs a wasm model that is itself a research
project, plus the compiler.

### (b) AOT subset → wasm compiler + refinement

Compile the kept MIR subset straight to wasm32 functions (no interpreter loop),
prove the compiler correct against the same MIR semantics (`Simulates`-like
statement, compiler side), and prove the instrumentation it relies on matches
`gas-v1`. Risks/obligations:

- gas metering: either instrument with proven charges matching `gas-v1` (hard:
  wasm code isn't the VM's instruction-by-instruction machine) or accept that
  "the schedule becomes the host's" (`docs/roadmap.md` Phase 3 option 2) — which
  makes the contract-visible gas depend on NEAR's `finite-wasm`/Wasmtime version
  and breaks the determinism story across protocol upgrades. That trade-off must
  be explicit in the decision record; it directly conflicts with
  abi-and-lifecycle §12 item 7/19 and Q4's default.
- still needs a wasm semantics model and still trusts Wasmtime + NEAR.
- benefits: removes the 50–200× interpreter overhead (Phase 0 measures it) and
  the interpreter port (T4 shrinks to "the compiler is the port").

Effort: 3–9 months research-grade (roadmap). This is the fallback if Phase 0/1
shows interpreter cost unacceptable *and* the gas-determinism trade is acceptable.

### (c) Explicit TCB: interpreter port + Wasmtime + NEAR finite-wasm

Accept as stated trust (roadmap Phase 3 option 3): T1–T3 and T5–T7 cover the VM semantics;
the Rust `step`/loop (T4 gap), rustc/LLVM, Wasmtime's wasm execution, NEAR's
`finite-wasm` instrumentation and stack metering, NEAR host functions, and the
adapter are TCB. Deliverable: a published TCB list, the honest label "verified
source, verified VM semantics, trusted WASM runtime", and **the two-meter
justification**:

- **Two meters are not one meter.** Inner `gas-v1` is the contract-visible,
  deterministic budget; outer wasm gas (finite-wasm, includes host-function gas)
  is the resource ceiling. Wasm gas ≠ VM gas, and undercharging in the mapping
  would make NEAR's outer meter cut off runs the VM says are affordable — a
  result that varies with the protocol version (Q4).
- **Affine pinned overhead, not a scalar.** `outer(call) <= pinned_overhead(call)
  + k * vm_spent(call)`, where `pinned_overhead(call) = C_base +
  C_code*|bytecode| + C_in*|input| + C_mem*mem_size` (or measured constants per
  build/protocol) must cover variable startup work, including worst-case 1 MiB
  State-mode bytecode/manifest reads when `mem_init` OutOfGas has
  `vm_spent = 0`, and terminal decode/validation/error-return work. Parameters
  are measured in Phase 0 per interpreter build and protocol release; view mode
  uses a fixed pinned ceiling and never `env::prepaid_gas()`; `env::used_gas()`
  is diagnostics only.

[Showing lines 1-705 of 717 (50.0KB limit). Use offset=706 to continue.]