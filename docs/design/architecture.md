# Architecture — rattle-vm v1

> **Status:** design, matches `docs/design/CONVENTIONS.md` (frozen for v1).
> Sources cited inline: `rattle: path` is the anthropics/rattle checkout at commit
> `3237c149`; `ashen: path` is the user's reference VM checkout (not vendored);
> external facts carry a URL and date.

**What this is.** rattle-vm is a **new backend for Rattle's MIR** that targets a
WASM-hosted smart-contract environment (NEAR first). Rattle source is compiled by
a *pinned, trusted* Rattle frontend into MIR. Rattle commit `3237c149` hard-codes
`BuildTarget::X64Linux` in `compiler/resolve/src/collect/options.rt`, so a sound
32-bit artifact requires a target-table patch registering `BuildTarget::RattleVmV1`
(`pointer_size = bits32`, `endianness = little_endian`, `page_size = 65536`,
`has_threads = false`, `has_thread_locals = false`, `has_mapping = false`,
`has_system_calls = true`, gated by the closed host-ABI allowlist) **before**
MIR generation and AnTT proof checking; the resulting MIR layouts and proofs are 32-bit layouts. A small
trusted lowerer turns a single-threaded MIR subset into `.rvm` bytecode; a
`no_std` interpreter for that bytecode is compiled to `wasm32` and deployed as the
NEAR contract. The theorem owed at the end of this design is the analogue of
Rattle's `IsCompiledFrom` (`rattle: compiler/backend/refinement/README.md`): every
run of the VM on bytecode `B` corresponds to a run of the MIR `P` that `B` was
lowered from, including the observable host-syscall trace. Until that theorem
exists, the honest label for attested `VerifiedSource` is
**verified source, unverified runtime**; default `Unproven` means
**unverified source, unverified runtime** (`docs/design/trust-model.md`).

**What this is not.** Not a Rattle compiler (the frontend stays Rattle's). Not an
RV64 VM (that is ashen; see `docs/design/ashen-alignment.md`). Not a source-level
translator — proofs are about MIR, so the trust boundary is drawn at MIR, never at
Rattle source.

---

## 1. The whole shape

```
  Rattle source + AnTT proofs
        │  rattle verdict --mir (trusted frontend, unproven; bodies fallback)
        ▼
  MIR  (MirFile primary; .rtb / packed bodies fallback)
        │  rattle-mir-lower   [subset gate + lowering]
        ▼
  .rvm bytecode  (v1 container, stack machine over MIR statements)
        │  vm-validate + manifest  [deploy-time subset re-check, hash, ids]
        ▼
  deployment artifact  (bytecode + manifest, committed on-chain)
        │  NEAR deploy / invocation of the WASM contract
        ▼
  vm-interp contract (wasm32, no_std)
        └─ loop: vm-exec-core::step(state, memory, syscalls, gas, schedule)
                 ├─ vm-memory   linear guest memory, regions, warm/cold pages
                 ├─ vm-gas      gas-v1: charge/refund in abstract cycles
                 └─ vm-syscalls SyscallHandler::ecall  → host adapter → NEAR host fns
```

Three facts drive every decision below:

1. **Rattle proves contracts about MIR**, and its stock backend emits x86-64 Linux
   (`rattle: compiler/resolve/src/collect/options.rt` hard-codes `BuildTarget::X64Linux`).
   Lowering x86-64 MIR onto `GuestAddr = u32` would invalidate usize/isize bounds,
   layout offsets, padding, enum niches and AnTT obligations already discharged
   under 64-bit layouts. The frontend therefore MUST run with a pinned target-table
   patch registering `BuildTarget::RattleVmV1` (bits32) before `rattle verdict
   --mir`/proof checking (and the non-generic `bodies` fallback); see §3 Step 1
   and `docs/design/lowering.md`.
2. **NEAR runs WASM** (Wasmtime since protocol 84, gas by `finite-wasm`
   instrumentation; `docs/research/near-constraints.md`).
3. **A MIR subset is small** — 17 statements (`rattle: compiler/mir/src/body.rt`)
   and roughly 28 rvalue forms (`rattle: compiler/mir/src/rvalue.rt`) — and the
   MIR semantics is already target-parameterized (`rattle: logic/semantics/language/src/Target.antt`).
   A `bits32`, single-threaded, no-mapping, no-native-system-call target is
   expressible in today's semantics. `has_system_calls = true` lets MIR express
   `Intrinsic::SystemCall(name)`, but the v1 gate admits only the closed
   host-ABI allowlist (`mir-subset-v1.md` §6.9) and lowers those names to the
   host `SYSCALL` IDs; the syscalls themselves are modelled by the Phase 2
   host-trace relation as axiomatized foreign-call transitions (§4).

---

## 2. Crate graph and responsibilities

The DAG is fixed in `CONVENTIONS.md` §11 and must stay acyclic:

```
vm-types
   ▲
vm-spec           (vm-types)
vm-memory         (vm-types, vm-spec)
vm-gas            (vm-types, vm-spec)
vm-syscalls       (vm-types, vm-spec, vm-memory, vm-gas)
vm-exec-core      (vm-types, vm-spec, vm-memory, vm-gas, vm-syscalls)
vm-validate       (vm-spec, vm-types)
vm-interp         (vm-types, vm-spec, vm-memory, vm-gas, vm-syscalls, vm-exec-core, vm-validate)
vm-conformance    (vm-interp, vm-exec-core, vm-spec, vm-types, vm-memory, vm-gas, vm-syscalls; dev: serde_json)
rattle-mir-lower  (vm-spec, vm-types; std)
rattle-deploy     (vm-spec, vm-validate, rattle-mir-lower, blake3; std)
```

| Crate | Responsible for | Not responsible for |
|---|---|---|
| `vm-types` | Primitive value types: `Gas`, `GuestAddr`, `Registers`, `Status`/`ErrorCode` carrier, `SyscallId`, context structs. | Any policy: no gas numbers, no limits, no opcode numbers. |
| `vm-spec` | The single source of truth for the profile: `PROFILE_ID_V1`, bytecode version, opcode enum + `to_u16` table (see `docs/design/bytecode-v1.md`), mandatory `EXPORTS` table layout/constants, syscall ID table, `ErrorCode` ranges, `ResourceLimits`, manifest schema and constants. | Encoding/decoding logic with behavior; executable semantics; gas costs. |
| `vm-memory` | One linear guest memory (`GuestAddr = u32`), page-aligned regions (`Null` reserved first 64 KiB page, `ReadOnly`, `Heap`, `StorageStack`, `Stack`), lazy 4 KiB backing chunks, region access rights, per-4 KiB-logical-page warm/cold accounting hooks, pure cost preview (`preview_read`/`preview_write`), `zero_range`, LIFO `ShadowStackArena` for `WithStorage` and `BumpArena` for dynamic heap blocks (not guest-reachable in v1). | Heap allocation policy (that is guest-facing runtime/library), syscall effects, gas charging decisions. `vm-memory` does **not** depend on `vm-gas`; `vm-exec-core` queries the preview and charges `vm-gas` before mutating bytes. |
| `vm-gas` | Compiled-in `gas-v1` tables (opcode/memory/syscall costs in abstract cycles), `GasMeter` (`charge`, `refund`, `remaining`), `words32` rounding, block-first-touch and dirty-write pricing. | Deciding *when* to charge except at the call sites in `vm-exec-core`/`vm-syscalls`; JSON parsing at runtime. |
| `vm-syscalls` | Stable syscall ABI v1: `SyscallHandler::ecall(id, args, memory, gas, schedule) -> Result<u64, ErrorCode>`, ID→cost-name mapping, argument validation helpers, error statuses. | Any concrete host: storage, context, logs live behind the trait. |
| `vm-exec-core` | Decode + execute one instruction: `step(state, memory, syscalls, gas, schedule)`. Stack, locals frame, control flow, arithmetic, casts, aggregates, calls, memory ops. All gas charging happens here and in syscalls. | Program loading/validation, host I/O, NEAR calls, threading (there is none). |
| `vm-interp` | Reference interpreter library (basis for the future contract wrapper): entry points resolved from the mandatory `EXPORTS` table, program/bytecode loading into memory, the `step` loop, host-adapter trait, `wasm32` build. Depends on `vm-validate` and re-exports `validate_bytecode` for the one-time `__vm_install` path; the hot `step()` path does not re-validate. `no_std`. | The NEAR-specific host functions (those are a thin adapter behind the trait; see §5). |
| `vm-validate` | Deploy-time checker for `.rvm` containers: header/ids, section bounds, mandatory `EXPORTS` table (selector ids, `func_idx`, view/deposit flags), declared metadata, opcode allowlist, subset flags, layout well-formedness, branch targets at instruction boundaries/stack heights, manifest decode/validation and `entry_points`-vs-`EXPORTS` mirror check. `#![no_std]`; shared with `vm-interp` so `__vm_install` runs the exact same parser/validator on-chain once per install (zero per-step cost). | Trusting the lowerer; running the program; treating the optional manifest as the runtime entry table. |
| `vm-conformance` | Deterministic vectors, gas snapshot tests, differential harness against `rattle interpret --seed N`, JSON-vs-compiled gas-table equality test. | The shipped artifact; no runtime use. |
| `rattle-mir-lower` | Reads Rattle `verdict --mir` `MirFile` (primary; `bodies` fallback for non-generic programs), applies the **subset gate** (same allowlist as `vm-validate`, enforced again here), lowers to `.rvm`. Determinism-affecting versioning lives in `vm-spec::TRANSLATOR_VERSION_V1`. | Any proof of correctness (theorems come in Phase 2); invoking Rattle at runtime (may shell out only in tools/tests). |
| `rattle-deploy` | Off-chain deploy tooling: canonical blake3 digest, manifest generation/verification, entry-point mirror check, and deterministic auditor dossier rendering. | Running bytecode, validating proofs, or replacing on-chain install checks. |

Rules that hold across crates: `#![no_std]` + `#![forbid(unsafe_code)]` for every
`vm-*` crate (tests excepted from panic/unwrap denies), little-endian everywhere,
no runtime JSON parsing, no external runtime dependencies (`CONVENTIONS.md` §12,
§13). Module docs say *what is trusted here* and link back to this file.

---

## 3. Pipeline: Rattle source and proofs → deployed contract

**Step 1 — Rattle frontend produces MIR (trusted, unproven).**
`rattle verdict --mir` checks a crate, runs the proved specializer, and writes
the specialized MIR it verified (`MirFile`, primary input); `rattle bodies ROOT`
is a fallback only for non-generic programs
(`rattle: compiler/cli/rattle/src/proved.rt`, `compiler/cli/src/arguments.rt`,
`rattle: compiler/backend/README.md`). Proofs are checked by AnTT and are
**about MIR** (`rattle: docs/THREAT_MODEL.md`).
The pinned Rattle commit `3237c149` hard-codes `BuildTarget::X64Linux` in
`compiler/resolve/src/collect/options.rt`; MIR and its discharged obligations
therefore use 64-bit pointers, usize/isize bounds, padding, enum niches and page
constants. **The frontend build MUST register `BuildTarget::RattleVmV1`
(`bits32`, `page_size = 65536`, little-endian, `has_threads = false`,
`has_thread_locals = false`, `has_mapping = false`, `has_system_calls = true`
with the closed host-ABI allowlist) in the target table before MIR generation
and AnTT proof checking**;
`rattle-mir-lower` rejects MIR whose declared pointer width/target is not the v1
profile. This target-table patch is the only Rattle source change and is pinned
via `rattle_commit` in the manifest (patch digest in the verification dossier).
The frontend's source→MIR translation, the MIR semantics definitions, and the
proof checker are in the trusted base; a bug there means we verify the wrong
program (`docs/design/trust-model.md`). Inputs to the lowerer are the packed MIR
(`MirFile` primary; `bodies` fallback) plus (for metadata only) the Rattle
commit, target profile and program entry-point signature. The MIR encoding version is recorded in the manifest as
`mir_encoding` and is bumped when the pack format changes.

**Specialization status (verify, do not assume).** Rattle's proved specializer
is a backend pipeline pass (`rattle: compiler/backend/passes/quick-specialize/`,
`rattle: compiler/backend/README.md`). The primary `verdict --mir` path uses the
specialized MIR after that pass; the `bodies` fallback dumps frontend MIR
*before* specialization and is accepted only when no generic/witness constructs
remain. Confirm the specializer is exhaustive and that AnTT's obligations cover
the MIR it emits; otherwise the gate rejects generic/witness input
unconditionally (`WithWitness`, `ReadConstant`, `GenericArg::{FromTable,
TablePart}`) — it never silently assumes specialization (`lowering.md`,
`docs/open-questions.md` Q6).

**Step 2 — `rattle-mir-lower`: subset gate then lowering.**
The lowerer walks each body, *rejects* anything outside the v1 subset with an
error that names the construct (removal reasons live in
`docs/design/mir-subset-v1.md`), then emits one bytecode instruction per kept
MIR statement and per rvalue primitive into the `.rvm` container
(`CONVENTIONS.md` §5, §6). Specialization is not assumed (Step 1): the gate
rejects `WithWitness`, `ReadConstant`, `GenericArg::{FromTable, TablePart}`
unconditionally in v1 unless the specialized pipeline ran against
`BuildTarget::RattleVmV1`.

Output: an `.rvm` file (magic `RVM\x01`, sections header, directory, `FUNCTIONS`,
`TYPES`, `CONSTS`, `STATICS`, `CODE`, `SUBSET`, mandatory `EXPORTS`, optional
`MANIFEST`). No relocations; branch targets are byte offsets; function references
are 32-bit indices; branch/switch targets must land on instruction boundaries
with consistent operand-stack depth (§3 Step 3). Any determinism-affecting change
to this step bumps `TRANSLATOR_VERSION_V1` and, if the bytecode shape changes,
`BYTECODE_VERSION_V1`.

**Step 3 — `vm-validate` + manifest.**
Validation is defense in depth: the same allowlist checked at lowering is checked
again on the bytecode's declared sections and opcode stream at deploy time
(`CONVENTIONS.md` §5). A validator pass checks: magic/version/profile/ABI ids,
section directory bounds and ordering, every opcode assigned and in the subset,
the `SUBSET` flag block matches the profile, layouts and constant pool are
well-formed, the mandatory `EXPORTS` table (strictly increasing unique
`selector_id`, `func_idx` in `FUNCTIONS` range, only known view/deposit flags,
no view+deposit combination), every branch/switch target at an instruction
boundary with consistent operand-stack depth, and code slices in bounds. Manifest
v1 (`CONVENTIONS.md` §10) records `profile_id`, `rattle_commit`, `mir_encoding`,
`abi_version`, `gas_schedule_id`, `translator_version`, `proof_status`,
`allowed_axiom_profile`, `axiom_manifest_hash`, the
`bytecode_hash` (`blake3(vm_validate::canonical_hash_parts(bytecode))`, the
reconstructed manifest-less container over the seven mandatory sections
`FUNCTIONS..EXPORTS`), and `entry_points` as an off-chain/registry **mirror** of
`EXPORTS` that `vm-validate` checks for equality. The `.rvm` `EXPORTS` table is
the runtime source of truth for callable entry points; the manifest is small,
versioned metadata and optional at runtime — the interpreter never consults it.

**One canonical parser + on-chain install validation.** `vm-validate` is
`#![no_std]` and `vm-interp` depends on it (re-exporting `validate_bytecode`), so
the one-time `__vm_install` path compiles the exact same parser/validator into
the contract and validates bytecode before writing it to storage. This removes
off-chain validator trust in State/Global modes and makes mid-instruction
branch/operand-stack gadgets unreachable for installed programs; there is zero
per-invocation cost in `step()` and the interpreter remains hard against
arbitrary input bytes (validation runs only in the install/dry-run path).

**Step 4 — deployment.**
The deployer (Phase 0: a local script; later a deploy tool or registry, see
`docs/open-questions.md` Q5/Q10) publishes the interpreter WASM contract and the
program bytecode+manifest in one of three modes:

- **State mode** (default for multi-program contracts): the interpreter contract
  is deployed once; programs live in NEAR contract storage under hard-coded
  domain-separated prefixes owned by the host adapter — **`0x00 || program_id ||
  key` for control/bytecode/manifest records and `0x01 || program_id ||
  guest_key` for guest `STORAGE_*`** — so user-influenced guest keys can never
  read or overwrite `.rvm` bytes, manifests or another program's namespace. The
  `.rvm` bytes/manifest are read with whole-value `storage_read` (bounded by
  `MAX_STORAGE_VALUE_BYTES_V1` and the cumulative storage-I/O cap; protocol 88 has
  no `storage_get_range`), and `__vm_install` runs `vm-validate` on-chain once
  before storing.
- **Data-section mode** (small single-program contracts): the bytecode is
  embedded in the interpreter wasm data section at build time; no state install,
  and the code hash commits to the bytes.
- **Global-contract mode (NEP-591, nearcore 2.14.0+)**: deploy `vm-interp.wasm`
  once as a global contract pinned by code hash; instantiate each high-value
  vault as its own isolated NEAR account referencing that global code hash with
  only its single `.rvm` (+ manifest) in account-local state. This gives
  per-account balance and storage-stake isolation while avoiding redeploying the
  ~300 KB interpreter binary (and its ~3 NEAR storage stake) per vault. All
  three modes keep the interpreter binary identical; the loader is the same
  byte-slice interface.

The manifest hash lets anyone re-check that the bytes in state are the validated
bytes; an existing program id rejects any non-identical manifest. On-chain
storage also charges rent/storage stake per key — hence `STORAGE_REMOVE` (§5).

**Step 5 — invocation.**
A NEAR transaction calls one of two exported wasm entry points on the
interpreter contract: `call` (state-changing) or `view` (read-only). NEAR
delivers `input` bytes (method name + args), the caller/predecessor context,
attached deposit, block metadata, and outer WASM gas. The adapter resolves a
`selector_id` from the `.rvm` `EXPORTS` table (enforcing `is_view` /
`allow_deposit` flags), loads the program bytecode from state (or its data
section), sets up `vm-memory` (fixed regions; page 0 unmapped; guest addresses
fixed by the VM's deterministic arena), `vm-gas::GasMeter` with the VM budget,
and runs `vm-exec-core::step` until the entry function returns, aborts, or traps.
Return bytes are written back to NEAR; logs are buffered in wasm memory and
flushed via `log_utf8` only immediately before a successful return; storage
mutations/removals go through NEAR host functions under the guest prefix. On any
trap/abort/out-of-gas/read-only violation the call fails and NEAR reverts
storage atomically; buffered logs are never emitted.

---

## 4. Single-threaded assumption and its consequences

`CONVENTIONS.md` §3 fixes the execution model: **exactly one MIR thread, no
preemption, no scheduling nondeterminism**. Consequences:

- The MIR `Target` the VM implements reports `pointer_size = bits32`,
  `endianness = little_endian`, `page_size = 65536` (wasm page), and
  `has_threads = false`, `has_thread_locals = false`, `has_mapping = false`,
  `has_system_calls = true`. Every field exists in today's `Target.antt`
  (`rattle: logic/semantics/language/src/Target.antt`), so no MIR semantics
  change is needed to state the target; `has_intrinsic` (`Target.antt:85–107`)
  already filters `spawn`/`wait`/`wake`/`map_pages`/etc.
- `has_system_calls = true` permits `Intrinsic::SystemCall(name)` in MIR, but the
  v1 gate admits only the closed §6.9 host-ABI allowlist and lowers those names
  to `SYSCALL` IDs 1..=11 (`report` lowers to `EMIT_LOG` with zero topics `(0, 0)`
  blob). The v1 host syscalls are modelled on the MIR side of Phase 2's
  `IsRunByVm` relation as an axiomatized
  foreign-call/host-effect trace transition: every `SyscallHandler::ecall` emits
  an observable event `(id, args, host_reply)` on both sides; out-of-band writes
  by `READ_CONTEXT`/`STORAGE_READ`/`STORAGE_SCAN_RANGE` are transitions that may
  overwrite bytes only inside the guest block named by the call's `(ptr, len)`
  arguments; `STORAGE_WRITE`/`STORAGE_REMOVE`/`EMIT_LOG` events are recorded in
  order, so the MIR trace is never silent and refinement cannot be vacuous.
  `GAS_LEFT` is modelled as a **non-deterministic `u64` oracle transition** in
  MIR: safety contracts must hold for any returned value, and cross-budget
  functional determinism must not depend on a particular constant.
- The subset gate and `vm-validate` reject all thread/atomic surface: `spawn`,
  `wait`, `wake`, `atomic_load`, `atomic_store`, `swap`, `compare_exchange`,
  `fetch`, `fence`, `ThreadLocalPointer`, atomic intrinsics. No coroutine/async
  intrinsics (`await`/coroutine statements) in v1; MIR's `denotation/Coroutine`
  library is deferred.
- `Call` only to a direct function (`FunctionRef::Function`); no `Method`,
  `Indirect`, `IndirectC`, no function pointers, no `dyn`. Everything is a static
  call resolved at lowering.
- No cross-contract calls, no promises, no receipts. The host boundary is a
  **synchronous request/response call** (`SyscallHandler::ecall`); the NEAR
  adapter performs the corresponding host function synchronously (NEAR host
  functions like `storage_read` are synchronous within the contract call). NEAR's
  cross-contract calls are asynchronous promises (`docs/research/near-constraints.md`),
  so even if MIR later gains a call-like syscall, v1 cannot represent it; that is
  open question Q8.
- No reentrancy: a VM run cannot call back into itself or another contract
  during execution. The only shared mutable state is NEAR storage, touched only
  through the syscalls, and only one call executes at a time inside the contract
  invocation, so there is no race, no need for locks, and no thread-local model.
- A `WithStorage` block is a lexically scoped region, not a shared-memory
  operation. It lives in the dedicated `StorageStack` region in a strict LIFO
  `ShadowStackArena` (push on `ALLOC_STORAGE`, pop on `FREE_STORAGE` and on
  every exit/trap path) and is re-zeroed on entry. It is separate from the
  dynamic `Heap` `BumpArena`: lowering `WithStorage` onto a monotonic bump
  pointer would leak on every loop iteration and turn a bounded loop into
  `HeapOverflow`. v1 provides **only lexical `WithStorage` storage**; the
  dynamic `Heap` arena has no guest allocation opcode/syscall and `STATICS` are
  read-only (`memory-model.md` §4.2). Guest library allocators (bump/slab/arena)
  must run inside a `[u8; N]` `WithStorage` block passed down by `&mut`;
  `library/heap` uses `map_pages` and is replaced (`rattle:
  library/heap/src/alloc.rt`). **Open verification (Q6):** those libraries may
  use `MaybeUninit`, `Addr`/`WithAddr`, or `Bulk`, all rejected by the v1 gate
  (§6.6/§6.8/§7.4 of `mir-subset-v1.md`). If they do not lower, ship a dedicated
  `WithStorage`-based guest arena (e.g. a `[u64; N]` slab) instead of revisiting
  `Bulk` in v1.
- Memory starts zeroed at load, and **every frame and `WithStorage` block is
  explicitly re-zeroed on entry** (not only instruction 0), so reused
  `Stack`/arena space never exposes stale bytes and padding written out via
  `STORAGE_WRITE`/`EMIT_LOG` is deterministic across differential runs.
  The first wasm page `[0, 0x10000)` is reserved unmapped (`Null`), so null
  pointers and small null field offsets fault with a `3xx` memory error and
  `Option<&T>` niche invariants hold; the bytecode container is not mapped into
  guest memory (no `Executable` region) and `ReadOnly.base = 0x1_0000`. The
  maximum addressable guest byte is `0x7FFF_FFFF` (`i32::MAX`, exclusive end
  `0x8000_0000`), avoiding signed `isize` pointer-offset wraparound on 32-bit
  targets. Backing chunks are allocated lazily; the default guest-memory ceiling
  is 64 MiB, leaving headroom under NEAR's 128 MiB cap
  (`docs/design/memory-model.md` §2).

---

## 5. Running as a NEAR contract

**The interpreter is the contract.** `vm-interp` compiles to
`wasm32-unknown-unknown` with `opt-level = "z"`, `lto`, `panic = "abort"`
(`Cargo.toml` release profile). NEAR normalizes memory to 64 MiB initial /
128 MiB max, 64 KiB wasm pages, rejects SIMD/threads/multi-value/memory64,
limits code to 4 MiB (16 MiB instrumented), and requires all imports to be
function imports from module `env`. Protocol 84+ Wasmtime/Winch enables WASM
bulk-memory (`memory.fill`/`memory.copy`, metered linearly by finite-wasm) and
reference-types, so zero-fills/copies and interpreter shadow-stack size are
outer-gas and memory-budget concerns (`docs/design/memory-model.md` §2/§9,
`docs/design/interpreter.md` §9)
(`docs/research/near-constraints.md`; Nomicon
`https://nomicon.io/RuntimeSpec/Preparation`, checked Dec 2026). NEAR limits
Wasm stack height to 256 KiB. Budget the Rust shadow stack separately
(see `docs/design/memory-model.md` §9 for linker settings and measurement).
Target: one memory, one table, no
`unsafe`, lean wasm (budget < ~300 KB, §13/Q3).

**Program storage, three adapter modes.**
- *State mode* (default; supports many programs per deployed contract): bytecode
  and manifest bytes live in NEAR contract storage under hard-coded
  domain-separated prefixes owned by the adapter — `0x00 || program_id || key`
  for control/bytecode/manifest records and `0x01 || program_id || guest_key` for
  guest `STORAGE_*` — so guest keys cannot collide with `.rvm` bytes, manifests
  or another program's namespace. Reads use protocol-88 whole-key `storage_read`
  (no `storage_get_range`), bounded by `MAX_STORAGE_VALUE_BYTES_V1` and the
  cumulative storage-I/O cap; `__vm_install` runs `vm-validate` on-chain once and
  checks the canonical hash before storing. Keyspace partitioning is mandatory.
- *Data-section mode* (small programs, one program per contract): the bytecode is
  embedded as a static byte array in the interpreter wasm's data section at build
  time; deployment is just contract deployment, no state mutation to install, and
  bytecode reads cost only memory loads. It makes one interpreter wasm per
  program but keeps verification a pure function of the wasm artifact.
- *Global-contract mode (NEP-591, nearcore 2.14.0+)*: deploy `vm-interp.wasm`
  once globally pinned by code hash; instantiate each high-value vault as its own
  NEAR account referencing that code hash with its single `.rvm` in
  account-local state. Per-account balance/storage-stake isolation without paying
  ~300 KB code storage (~3 NEAR) per vault.

Either way the bytecode loader is the same
`Interpreter::new(bytes, memory_size, gas_limit)` byte-slice interface; it parses
at construction. The host loaders are unimplemented.

**Entry points and view mode.** The contract exposes a small, versioned NEAR
entry-point surface (ABI version in `CONTRACT_ABI_VERSION_V1`): separate **`call`**
(state-changing) and **`view`** (read-only) entries that take a selector plus
argument bytes from `env::input()`, resolve `selector_id` in the `.rvm`
**`EXPORTS`** table `(selector_id, func_idx, is_view, allow_deposit)`, enforce
those flags, and run the function. `EXPORTS` is mandatory in the hashed `.rvm`
container, so an interpreter constructed without a manifest can never dispatch
internal MIR helpers: only explicitly exported entry points are reachable. The
manifest's `entry_points` is an off-chain/registry mirror that `vm-validate`
checks for equality; the interpreter never trusts it. Also exported:
`__vm_validate` (dry run) / `__vm_install` (runs `vm-validate` on-chain, stores),
and optional `__vm_program_info`.

In `view` mode the adapter derives `vm_budget` from a **pinned view ceiling**
(never `env::prepaid_gas()`, which panics with `ProhibitedInView`), rejects
`STORAGE_WRITE`/`STORAGE_REMOVE` with a `5xx` read-only error (`ReadOnlyMode =
503`), and uses field-selective `READ_CONTEXT`: the guest passes a field mask
(`READ_CONTEXT_FIELD_*`) and the adapter calls only the selected NEAR host
imports, so reading `block_height` or `current_account_id` never touches
`predecessor_account_id`/`signer_account_id`/`attached_deposit` (all call-only;
predecessor/signer panic `ProhibitedInView` and attached_deposit is rejected in
view mode with `ContextFault` 600). The entry ABI is **raw-bytes** (no host-side
CVE decode): the host copies `CallRequestV1.args` verbatim into a guest
`Heap` slice at `Heap.base` and enters the exported function with scalar
`(input_ptr, input_len)` locals; the depth-0 return slot is a packed
`(out_ptr, out_len)` descriptor copied to `value_return`
(`abi-and-lifecycle.md` §5, `bytecode-v1.md` §3.9).

**Host adapter.** `vm-syscalls::SyscallHandler::ecall` is the only door out of the
VM (`CONVENTIONS.md` §7). The concrete NEAR adapter implements the trait by
calling NEAR host functions and translating errors:

| VM syscall (v1 ID) | NEAR host surface (nearcore 2.14.0 / protocol 88) | Notes |
|---|---|---|
| `GAS_LEFT` (1) | interpreter's own `vm-gas::GasMeter::remaining()` | VM gas, not NEAR wasm gas; `GAS_LEFT` is a non-deterministic oracle in the MIR refinement (§4). |
| `READ_CONTEXT` (2) | field-mask selected: `env::current_account_id`, `predecessor_account_id`, `signer_account_id`, `attached_deposit`, `block_height`, `block_timestamp`, `block_index`, `epoch_height`, `random_seed`, `storage_usage`, `account_balance` | Field-selective `u64` mask + `(out_ptr, out_len)` capped at 1024; adapter calls only selected imports and never re-runs the legacy account-id charset regex (host-authenticated IDs, length 1..=64). No `block_hash` import exists in nearcore 2.14.0. Predecessor, signer and attached_deposit are call-only: view mode rejects them with `ContextFault` (600) before importing. Only actual encoded bytes warm/dirty output pages. |
| `STORAGE_READ` (3) | `env::storage_read(key)` (whole value; no `storage_get_range` in protocol 88) | Warm set per call, empty at start; absent reads never insert and remove drops a key. Result is the packed found/actual-length descriptor (no 501 for undersize). Charge declared `key_len` (per-32B input) + declared `out_len` + worst-case full-value bound (`max_storage_value_bytes`) on top of the re-anchored entry; key 1..=1024, `out_len` <= 64 KiB. |
| `STORAGE_WRITE` (4) | `env::storage_write(key, value)` (`val_len == 0` writes an empty value, not delete) | NEAR charges `storage_write_evicted_byte * old_len` plus trie touches; VM charge is `key_len + val_len + worst-case evicted bound` (per-32B input) with a 40–80× re-anchored base, so outer(s) <= k*vm(s) holds. Hard caps on key/value lengths. |
| `STORAGE_REMOVE` (7) | `env::storage_remove(key)` | Arity 2 `(key_ptr, key_len) -> 0` (absent key no-op). Prevents key-count bloat that locks storage stake and causes post-execution `LackBalanceForState`; use `READ_CONTEXT` `storage_usage`/`account_balance` to budget rent. |
| `STORAGE_SCAN_RANGE` (5) | **Unsupported in v1 NEAR** | No native prefix scan and no adapter index shipped; returns `UnsupportedHostOperation` (603) before any charge or host effect. No `gas-v1` schedule entry; future implementation needs `gas-v2`. |
| `EMIT_LOG` (6) | `env::log_utf8` (UTF-8 checked) | `log_binary` is unavailable and raw binary in `log_utf8` panics `BadUtf8`; adapter emits a canonical UTF-8-safe framing (hex/base64) of `(topics, data)` so arbitrary bytes never trap uncatchably. Events are buffered in wasm memory and flushed only before a successful return (§6). `topics_len == 0` is valid zero topics (`report` lowers to `(0,0)`); gas input is `topic_count * 32` (one 32-byte word per topic) plus declared data bytes under the cumulative log cap. |

No `call`/`static_call`/precompile syscalls in v1 (`CONVENTIONS.md` §7, §13).
Every syscall charges `syscall_dispatch_base` plus its schedule entry; syscall
errors may be `4xx` (gas/schedule), `5xx` (syscall faults) or `6xx` (host
faults). Because the adapter lives behind the trait, the same
`vm-interp` binary can be compiled against a test host (for conformance) or any
other WASM chain host without touching `vm-exec-core`.

**Gas, two meters.** The *outer* meter is NEAR's wasm gas: `finite-wasm`
instrumentation charges per basic block, 1 Tgas ≈ 1 ms, 1000 Tgas/chunk,
1 PGas/tx (`docs/research/near-constraints.md`). The *inner* meter is `vm-gas`
(`gas-v1` abstract cycles), deterministic and contract-visible: every opcode,
memory touch and syscall is charged at the `vm-exec-core`/`vm-syscalls` call
site; exhaustion yields `ErrorCode::OutOfGas` and the call reverts.

The interpreter must use `vm_budget = floor((prepaid_gas - overhead)/k)` where
`k > 0` is outer-gas units per VM cycle and `outer(s) <= k * vm(s)` for successful
charged steps/syscalls. **`pinned_overhead` is a deterministic affine bound
`O(code_len, input_len, memory_size)`**, not a scalar: pre-step startup work in
State mode scales with `.rvm` read bytes/trie proof nodes, `env::input()` copy,
section-table parsing and memory zeroing before the first `step()`; terminal
failed-charge decode/validation/error-return work is also included. The call
bound is therefore
`outer(call) <= O(code_len, input_len, memory_size) + k * vm_spent(call)`,
with `code_len`/`input_len`/`memory_size` hard-capped by the host before budget
derivation. Reject prepaid below `O(...)` before subtraction; overhead is
deterministic, observed `env::used_gas` is diagnostics only and never feeds
`vm_budget`. In `view` mode the budget comes from a pinned view ceiling, not
`prepaid_gas`.

**NEAR's non-gas receipt limits are also bounded.** Protocol 88 kills a receipt
with `RecordedStorageExceeded` once cumulative trie nodes + value bytes cross
4,000,000 bytes (4.5 MB in nearcore 2.15 / protocol 89) independent of TGas.
`vm-spec::ResourceLimits` therefore enforces `max_storage_key_bytes`,
`max_storage_value_bytes` and `max_storage_io_bytes_per_call` (default 2 MiB,
below the 4 MB ceiling); adapters account cumulative storage I/O per call and
reject the next syscall with `501 BadSyscallArgument` before the host proof
limit can fire. `STORAGE_WRITE`/`STORAGE_READ` charges include the worst-case
slot/value bounds (see table above), and `STORAGE_REMOVE` prevents unbounded
key-count storage-stake lockups (`LackBalanceForState`).

Phase 0 must measure terminal cases and worst-case charged-step ratios, not just
averages; re-pin per interpreter build/protocol. The inner schedule must never
exhaust after the outer budget due to under-priced host work (estimated overhead
50–200× per MIR op, §9 of `CONVENTIONS.md`). Mapping details are in `gas-v1.md`
§4 and Q4; Phase 0 measurements and the go/no-go memo are recorded in
`OPTIMIZATION-NOTES.md`. `rattle-near` builds the deployable `wasm32` cdylib
wrapper and its sandbox smoke script executes the checked-in fixture; the
host-side budget formula is `rattle_near::gas_budget::AdapterGasContract`.

---

## 6. Failure model

- **Traps/aborts are a single terminal event.** A run ends in one of: entry
  function returns (success, return bytes), `Abort(AbortKind)` (user/stack/heap/
  type/table), an `Unreachable`, a memory fault (`3xx`), a division-by-zero/
  overflow trap in strict mode (`2xx`), an illegal syscall/pointer (`5xx`), or
  `OutOfGas` (`4xx`). Status codes live in `vm-spec::ErrorCode` and are frozen
  once assigned (`CONVENTIONS.md` §8).
- **No partially-visible state, including logs.** NEAR reverts a failed contract
  call's storage writes and state changes, and the transaction fails with the
  trap/status. **However, logs emitted via `log_utf8` before the trap remain in
  `ExecutionOutcome.logs`** — strict all-or-nothing output atomicity is therefore
  an adapter obligation, not free host behavior. The NEAR adapter buffers
  `EMIT_LOG` events in wasm memory and calls `log_utf8` only immediately before a
  successful return (`value_return`); on trap/abort/out-of-gas/read-only
  violation buffered logs are never emitted. The VM does not need transactional
  memory: linear memory is mutated freely and only host syscalls commit, which
  NEAR reverts together on failure. (Both log buffering and atomic revert must be
  proved in Phase 2's host-trace abstraction; until then they are assumptions
  about NEAR.)
- **Out-of-gas is the refinement escape hatch.** Rattle's backend theorem says
  "every fair run of the executable corresponds to a fair run of its MIR, **unless
  the process is killed**" (`rattle: compiler/backend/refinement/README.md`). Gas
  exhaustion is mapped onto that killed-process escape: a gas-limited VM run that
  dies with `OutOfGas` has no obligation to correspond to a completed MIR run.
  This is a proof subject, not an assumption: the Phase 2 theorem must state
  exactly which VM terminations are the allowed killed/aborted escapes (see
  `docs/design/trust-model.md` §4), and a separate progress statement is needed to
  say anything about bounded-gas executions that are supposed to finish.
- **Resource aborts match MIR aborts.** Stack/heap/table/type overflow map onto
  the corresponding MIR `AbortKind` rather than being invented failures
  (`rattle: compiler/mir/src/body.rt` `AbortKind`; `rattle: docs/THREAT_MODEL.md`
  notes the backend theorem allows stack overflow at any call, so a run that
  aborts immediately trivially satisfies the theorem — only running it shows
  progress).

---

## 7. Determinism sources

Every input to a run that can affect the result is pinned:

- **Guest addresses** are fixed by the VM: deterministic LIFO allocation over
  the fixed region layout. The first 64 KiB page is reserved unmapped (`Null`)
  and `ReadOnly` starts at `0x1_0000`; the container is not mapped into guest
  memory. Maximum addressable guest memory is `0x7FFF_FFFF` (`i32::MAX`,
  exclusive end `0x8000_0000`) so signed 32-bit pointer offsets cannot wrap;
  default memory is 64 MiB backed lazily. Rattle proofs quantify over all allowed placements
  ("the machine picks addresses, so a proof has to cover every placement",
  `rattle: logic/semantics/README.md`), so any deterministic choice is sound and
  need not match the reference interpreter's random addresses.
- **Target** is fixed: `pointer_size = bits32`, bit/byte layouts produced by the
  pinned `BuildTarget::RattleVmV1` frontend patch, little-endian, page 64 KiB
  (wasm) with 4 KiB *logical* pricing pages (`CONVENTIONS.md` §4),
  `has_threads = false`, etc. No floats in v1, so no NaN/rounding questions;
  casts are the integer casts allowed by the subset.
- **WithStorage and frames** are strict LIFO (`ShadowStackArena` + frame stack) and
  every frame/block is re-zeroed on entry, so reused Stack/StorageStack bytes are never
  observable and stale padding cannot leak into storage/log traces.
- **Gas schedule** is versioned: `GAS_SCHEDULE_ID_V1 = "gas-v1"`, compiled into
  `vm-gas`, with `docs/gas-schedules/gas-v1.json` as the canonical artifact and a
  conformance test that the compiled tables equal the JSON (`CONVENTIONS.md` §9).
  Warm/cold state is derived only from the deterministic access trace, never from
  wall-clock or memory layout beyond the fixed layout.
- **Memory** starts zeroed and frames/blocks are zeroed on entry; no
  uninitialized bytes are observable; pointer provenance is not tracked in v1
  (pointer-observing intrinsics rejected), so pointers are plain `u32` addresses.
- **Host inputs** (`READ_CONTEXT`, storage, logs) are explicit trace events
  `(id, args, host_reply)` shared between VM and MIR sides of `IsRunByVm`, including
  guest-slice writes and log/storage order; the same input bytes + context +
  storage snapshot + gas budget produce the same result. Time/randomness/
  `random_seed` are only available as context fields supplied by NEAR and read
  through masked `READ_CONTEXT`. `GAS_LEFT` returns the deterministic meter value
  for a fixed budget, but proofs treat it as a non-deterministic oracle (§4).
- **Encoding** is canonical little-endian with no relocations and fixed section
  order; `TRANSLATOR_VERSION_V1` and `BYTECODE_VERSION_V1` make any change a new
  profile version, and manifests commit to the bytecode hash.

The outer wasm gas is *not* part of the deterministic contract-visible semantics;
it is a resource ceiling. Two runs with the same VM inputs and sufficient outer
gas agree exactly on VM results and VM gas; whether NEAR's instrumentation
version changes the outer cost is a deployment/replay concern (Q4).

---

## 8. Interfaces between the pieces (contract summary)

- **Lowerer → validator/interpreter:** only the `.rvm` container bytes; no
  out-of-band metadata is required to execute. The container carries the
  mandatory `EXPORTS` table (the runtime entry-point source of truth); the
  manifest is separate, optional at runtime, and its `entry_points` is a mirror
  validated off-chain/at install.
- **Interpreter → host:** `SyscallHandler` trait
  (`vm-syscalls/src/lib.rs`), synchronous, continuation-free; registers in/out,
  guest memory, `GasMeter`, schedule. Separate NEAR `call`/`view` entries enforce
  read-only mode and pinned view budgets before the VM starts.
- **Exec core → interpreter:** `step(&mut state, &mut memory, &mut syscalls,
  &mut gas, &schedule) -> Result<(), VmError>`, one instruction per call. Memory
  charges use `vm-memory`'s pure cost preview before mutating bytes; `vm-memory`
  never depends on `vm-gas`. No global state; all mutable state is passed in
  (`vm-exec-core` style mirrors ashen `crates/vm-exec-core/src/lib.rs`).
- **Install → validator:** `vm-interp` depends on `vm-validate` and re-exports
  `validate_bytecode`; `__vm_install` runs the one canonical validator on-chain
  before storing bytecode (zero per-step cost).
- **Everything → spec:** constants, IDs, error codes, limits, manifest fields are
  defined once in `vm-spec` and re-exported; no crate hard-codes a number that
  belongs there.

---

## 9. Explicit non-goals (v1)

No floats, vectors/SIMD, 128-bit ints, threads/atomics/fences/tls, witness
tables/generics at runtime, `dyn`/function pointers, pointer provenance,
cross-contract calls/promises/async, precompiles, AOT/JIT tiers, on-chain
`rattle` compiler, runtime JSON parsing, runtime dependency on the `rattle` CLI
(`CONVENTIONS.md` §13). Items deferred or undecided are tracked in
`docs/open-questions.md`.
