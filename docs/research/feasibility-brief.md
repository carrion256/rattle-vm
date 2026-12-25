# Feasibility brief: a contract VM for Rattle programs, on NEAR

> **Status:** research pass, December 2026. Sources: a shallow clone of
> `github.com/anthropics/rattle` (commit inspected: `3237c149`, the initial public
> commit; repo is a research preview), a reference checkout of `ashen`, NEAR docs
> for protocol 88 / nearcore 2.14.0. Re-check Rattle before relying on details — it
> is explicitly unmaintained and unaudited.

## Bottom line

Build the contract VM as a **new Rattle backend over MIR, not over source** — a
MIR-subset lowered to a compact bytecode, executed by a WASM interpreter running as
a NEAR contract, with the endgame theorem being an analogue of Rattle's existing
backend theorem: *every run of the VM corresponds to a run of its MIR*. Everything
else ("formally verified programs on NEAR") is only as true as that refinement proof.

Two facts fix the shape of the project:

1. **Rattle proves contracts about MIR**, and its compiler only emits x86-64 Linux
   executables. Nothing Rattle ships can run on NEAR today.
2. **NEAR runs WASM.** To get a Rattle program onto NEAR, either (a) a verified
   WASM backend for Rattle (long pole), or (b) a WASM-hosted interpreter for a
   bytecode the lowerer verified to preserve MIR semantics. (b) is tractable now
   and is what this repo designs.

## What Rattle gives you (authority chain in the repo)

- **MIR is the verification layer.** Contracts/proofs are about MIR; the
  source→MIR frontend is *trusted*; the backend must prove it preserves MIR
  semantics. Sources: `rattle/README.md`, `rattle/docs/THREAT_MODEL.md`.
- **MIR is small**: **17 statements** — `Assign, Store, Vector, Bulk, Call,
  ReadConstant, WithStorage, WithWitness, Cond, Switch, Block, Loop, Exit, Return,
  Label, Abort, Unreachable` (`rattle/compiler/mir/src/body.rt`) — and **~28 rvalue
  forms** including casts, loads/addresses, pointers/tables, intrinsics
  (`rattle/compiler/mir/src/rvalue.rt`, operator enums in `operator.rt`). A good
  subset surface.
- **The semantics is already target-parameterized.** `Target` carries pointer size
  (`bits32` / `bits64`), `pointer_align`, `int_max_align`, endianness,
  `max_atomic_size`, `page_size`, and flags `has_system_calls / has_mapping /
  has_threads / has_thread_locals`
  (`rattle/logic/semantics/language/src/Target.antt`). A `wasm32`-style,
  single-threaded, no-mapping, no-syscalls (except `report`) target is *expressible
  in today's semantics*.
- **A reference MIR interpreter already exists**: ~9.5k lines of Rattle,
  `rattle interpret --seed N` (prints output + how it ended). It is proven safe but
  **explicitly not proved to agree with the semantics**
  (`rattle/compiler/interpreter/README.md`: "It isn't proved to agree with the
  semantics"). So it is a differential-testing oracle and a starting point — not a
  runtime you can trust blindly.
- **The specializer is proved** to preserve semantics: "A proved program is
  compiled whole, by its verdict, and has the backend's theorem... The
  specializer's README says how that is proved" (`rattle/compiler/backend/README.md`).
  Run it first and **generics / witness tables / vtables vanish from the subset** —
  that removes most of a VM's complexity.
- **Proofs are robust to VM policy choices**: "the machine picks addresses, so a
  proof has to cover every placement" (`rattle/logic/semantics/README.md`). A
  deterministic VM allocator/seed does not have to match anything; any allowed
  choice is sound.
- **The theorem shape to copy**: "every fair run of the executable corresponds to
  a fair run of its MIR, unless the process is killed" — the backend's
  `IsCompiledFrom` (`rattle/compiler/backend/refinement/README.md`), defined against
  the x86-64/Linux model. Gas exhaustion maps cleanly onto the "unless the process
  is killed" escape hatch; NEAR's atomic revert supplies the state semantics.
- **Forbidden-arrow caveat**: the compiler only emits x86-64 Linux —
  `BuildTarget::X64Linux` is hard-coded in `rattle/compiler/resolve/src/collect/options.rt`.
  The compiler builds only on x86-64 Linux (4–6 h, 32 GiB RAM for the compiler
  build; README). The repo is a research preview, unmaintained, not accepting
  contributions, and **not security audited**.

## Subset v1 (what this repo implements)

See `docs/design/mir-subset-v1.md` for the full keep/reject table. Summary:

- **Single-threaded** (user decision): one MIR thread; no threads, atomics, fences,
  thread-locals, coroutines/async, cross-shard receipts, promises.
- **Keep**: `Assign, Store, Cond, Switch, Block, Loop, Exit, Return, Label, Abort,
  WithStorage, Call(Function direct), Unreachable`; plain int/bool rvalues and
  casts; structs/enums/arrays via layouts; references as `u32`.
- **Drop first**: vectors (`Vector`), bulk ops, `WithWitness`/`ReadConstant`/
  `TablePointer` (gone after specialization anyway), fn-pointers/dyn,
  pointer-observing intrinsics (`addr`, `with_addr`, `with_exposed_provenance`,
  `offset`, `distance`), atomics/thread intrinsics, floats and 128-bit ints.
- **Stdlib**: Rattle's heap allocator is built on `map_pages` (mmap)
  (`rattle/library/heap/src/alloc.rt`), so with `has_mapping=false` the contract
  runtime needs a bump/arena allocator over a host-given region; `library/bump` and
  `library/arena` are the closest in-tree building blocks; verify whether they
  use `MaybeUninit`/`Addr`/`WithAddr`/`Bulk` (rejected by the v1 gate), else
  ship a dedicated `WithStorage`-backed arena.
- **Host boundary**: the v1 closed §6.9 host-ABI allowlist lowers `report` and
  the eleven host syscalls to `SYSCALL` IDs 1..=11; host-limit 5xx/6xx statuses
  are explicit `AllowedVmEscape` entries (`docs/design/trust-model.md` §4.1).
- **`usize`**: in Rattle, `usize` may be 32 bits unless the crate is
  `#![targets("x86_64-linux")]` (`rattle/docs/GUIDE.md`), which fits the
  contract target.

## NEAR constraints (protocol 88 / nearcore 2.14.0)

- WASM core 1.0 + sign-extension, non-trapping f→int, reference types, bulk memory;
  **no SIMD, no threads, no multi-value, no memory64**; 1 table ≤ 10,000 entries;
  4 MiB contract code; 16 MiB instrumented; 64 MiB initial / 128 MiB max memory
  (64 KiB wasm pages); 8 KiB operand stack per function
  (`nomicon.io/RuntimeSpec/Preparation`).
- Wasmtime + Winch since protocol 84, gas via `finite-wasm` instrumentation, p50
  call ~500 µs (nearone blog, 2026-07-01).
- **1 Tgas ≈ 1 ms**, 1000 Tgas per chunk, 1 PGas per transaction
  (`docs.near.org/protocol/transactions/gas`).
- Precedent for exactly this shape: **Aurora Engine** is an EVM interpreter in
  `no_std` Rust compiled to WASM, running as a single NEAR contract
  (`aurora-is-near/aurora-engine` `ARCHITECTURE.md`). Also CKB-VM (pure-Rust RISC-V
  contract VM), PolkaVM (RISC-V for Polkadot), `wasmi`/`metered_wasmi` (metered
  WASM interpreters).
- Budget honestly: an interpreter loop burns roughly 50–200× native WASM gas per
  MIR op; contract bytecode can live in the WASM data section or storage; keep the
  interpreter wasm lean (< ~300 KB).

## The gap / proof story

What is true today, and what changes with this VM:

- **Proven today (for Rattle's own x86 backend):** MIR contracts → x86-64
  executable behavior (`IsCompiledFrom`).
- **Trusted today:** AnTT kernel/elaborator, the source→MIR frontend, the MIR
  semantics definitions, stdlib contracts, the x86/Linux model, the driver and
  bootstrap.
- **This VM replaces the backend.** Until a refinement theorem for it exists,
  nothing carries the MIR proofs to VM runs. Attested `VerifiedSource` means
  **"verified source, unverified runtime"**; default `Unproven` means
  **"unverified source, unverified runtime"** (trust-model §6).
- **Path to `VerifiedRuntime`:** define the bytecode VM's small-step semantics in
  AnTT; prove (i) the lowerer's output is simulated by MIR (or the reverse), and
  (ii) the interpreter matches that semantics (the twins pattern from
  `rattle/examples/exprc`: the spec *is* an interpreter, the theorem says "the
  artifact computes what the interpreter returns"). The last mile into WASM is the
  hard part: either a verified wasm backend/model (cf. WasmCert-Isabelle for wasm
  1.0), AOT-compile the subset to wasm instead of interpreting, or accept a
  precisely stated TCB (interpreter port + Wasmtime + NEAR instrumentation).
- **What the VM changes about proofs:** the theorem statement must quantify over
  VM gas schedules, trap codes and host call behavior; abstraction of host calls
  as `Platform` rows keeps the MIR semantics intact.

## Phased plan (see `docs/roadmap.md`)

1. **Phase 0 — spike**: parse `rattle bodies` MIR for one tiny program; hand-lower;
   interpreter in `no_std` Rust → `wasm32`; bench Tgas per MIR op in a NEAR sandbox.
2. **Phase 1 — semantics you can trust**: freeze `.rvm` v1 + subset gate; lowerer;
   differential testing vs `rattle interpret --seed`; gas schedule `gas-v1`.
3. **Phase 2 — theorems**: AnTT small-step semantics of the VM; lowering
   simulation proof; `IsRunByVm` analogue of `IsCompiledFrom`.
4. **Phase 3 — endgame**: verified path into WASM (Rattle→WASM backend or AOT
   subset compiler + wasm model) or explicitly-stated TCB.

## The one question that changes the build

Is **Rattle a frontend to ashen's RV64 VM** (MIR → RV64IMC profile; wasm32 portability and resource fit need assessment,
not ruled out by 64-bit guest addresses alone), or is it a **Rattle-specific MIR-subset
bytecode VM for NEAR that borrows ashen's conventions** (this repo's choice)?
