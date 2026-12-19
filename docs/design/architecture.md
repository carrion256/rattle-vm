# Architecture — rattle-vm v1

> **Status:** design, matches `docs/design/CONVENTIONS.md` (frozen for v1).
> Sources cited inline: `rattle: path` is the anthropics/rattle checkout at commit
> `3237c149`; `ashen: path` is the user's reference VM checkout (not vendored);
> external facts carry a URL and date.

**What this is.** rattle-vm is a **new backend for Rattle's MIR** that targets a
WASM-hosted smart-contract environment (NEAR first). Rattle source is compiled by
the *unmodified, trusted* Rattle frontend into MIR; a small trusted lowerer turns
a single-threaded MIR subset into `.rvm` bytecode; a `no_std` interpreter for that
bytecode is compiled to `wasm32` and deployed as the NEAR contract. The theorem
owed at the end of this design is the analogue of Rattle's `IsCompiledFrom`
(`rattle: compiler/backend/refinement/README.md`): every run of the VM on bytecode
`B` corresponds to a run of the MIR `P` that `B` was lowered from. Until that
theorem exists, the honest label for attested `VerifiedSource` is
**verified source, unverified runtime**; default `Unproven` means
**unverified source, unverified runtime**
(`docs/design/trust-model.md`).

**What this is not.** Not a Rattle compiler (the frontend stays Rattle's). Not an
RV64 VM (that is ashen; see `docs/design/ashen-alignment.md`). Not a source-level
translator — proofs are about MIR, so the trust boundary is drawn at MIR, never at
Rattle source.

---

## 1. The whole shape

```
  Rattle source + AnTT proofs
        │  rattle bodies (trusted frontend, unproven)
        ▼
  MIR  (rattle bodies: .rtb / packed bodies)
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

1. **Rattle proves contracts about MIR** and its only backend emits x86-64 Linux
   (`rattle: compiler/resolve/src/collect/options.rt` hard-codes `BuildTarget::X64Linux`).
2. **NEAR runs WASM** (Wasmtime since protocol 84, gas by `finite-wasm`
   instrumentation; `docs/research/near-constraints.md`).
3. **A MIR subset is small** — 17 statements (`rattle: compiler/mir/src/body.rt`)
   and roughly 28 rvalue forms (`rattle: compiler/mir/src/rvalue.rt`) — and the
   MIR semantics is already target-parameterized (`rattle: logic/semantics/language/src/Target.antt`).
   A `bits32`, single-threaded, no-mapping, no-system-call (except `report`) target
   is expressible in today's semantics.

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
vm-interp         (all of the above)
vm-validate       (vm-spec, vm-types)
vm-conformance    (vm-interp, vm-exec-core, vm-spec, vm-types, vm-memory, vm-gas, vm-syscalls; dev: serde_json)
rattle-mir-lower  (vm-spec, vm-types; std)
```

| Crate | Responsible for | Not responsible for |
|---|---|---|
| `vm-types` | Primitive value types: `Gas`, `GuestAddr`, `Registers`, `Status`/`ErrorCode` carrier, `SyscallId`, context structs. | Any policy: no gas numbers, no limits, no opcode numbers. |
| `vm-spec` | The single source of truth for the profile: `PROFILE_ID_V1`, bytecode version, opcode enum + `to_u16` table (see `docs/design/bytecode-v1.md`), syscall ID table, `ErrorCode` ranges, `ResourceLimits`, manifest schema and constants. | Encoding/decoding logic with behavior; executable semantics; gas costs. |
| `vm-memory` | One linear guest memory (`GuestAddr = u32`), page-aligned regions (`Executable`, `ReadOnly`, `Heap`, `Stack`), region access rights, per-4 KiB-logical-page warm/cold accounting hooks, block arena bookkeeping. | Heap allocation policy (that is guest-facing runtime/library), syscall effects, gas charging decisions (calls into `vm-gas`). |
| `vm-gas` | Compiled-in `gas-v1` tables (opcode/memory/syscall costs in abstract cycles), `GasMeter` (`charge`, `refund`, `remaining`), `words32` rounding, block-first-touch and dirty-write pricing. | Deciding *when* to charge except at the call sites in `vm-exec-core`/`vm-syscalls`; JSON parsing at runtime. |
| `vm-syscalls` | Stable syscall ABI v1: `SyscallHandler::ecall(id, args, memory, gas, schedule) -> Result<u64, ErrorCode>`, ID→cost-name mapping, argument validation helpers, error statuses. | Any concrete host: storage, context, logs live behind the trait. |
| `vm-exec-core` | Decode + execute one instruction: `step(state, memory, syscalls, gas, schedule)`. Stack, locals frame, control flow, arithmetic, casts, aggregates, calls, memory ops. All gas charging happens here and in syscalls. | Program loading/validation, host I/O, NEAR calls, threading (there is none). |
| `vm-interp` | Reference interpreter library (basis for the future contract wrapper): entry points, program/bytecode loading into memory, the `step` loop, host-adapter trait, `wasm32` build. `no_std`. | The NEAR-specific host functions (those are a thin adapter behind the trait; see §5), deploy-time validation. |
| `vm-validate` | Deploy-time checker for `.rvm` containers: header/ids, section bounds, declared metadata, opcode allowlist, subset flags, layout well-formedness, manifest decode/validation. Produces/checks the manifest; pure Rust, not compiled into the interpreter. | Trusting the lowerer; running the program; hosting the manifest on-chain. |
| `vm-conformance` | Deterministic vectors, gas snapshot tests, differential harness against `rattle interpret --seed N`, JSON-vs-compiled gas-table equality test. | The shipped artifact; no runtime use. |
| `rattle-mir-lower` | Reads `rattle bodies` MIR, applies the **subset gate** (same allowlist as `vm-validate`, enforced again here), lowers to `.rvm`. Determinism-affecting versioning lives in `vm-spec::TRANSLATOR_VERSION_V1`. | Any proof of correctness (theorems come in Phase 2); invoking Rattle at runtime (may shell out only in tools/tests). |

Rules that hold across crates: `#![no_std]` + `#![forbid(unsafe_code)]` for every
`vm-*` crate (tests excepted from panic/unwrap denies), little-endian everywhere,
no runtime JSON parsing, no external runtime dependencies (`CONVENTIONS.md` §12,
§13). Module docs say *what is trusted here* and link back to this file.

---

## 3. Pipeline: Rattle source and proofs → deployed contract

**Step 1 — Rattle frontend produces MIR (trusted, unproven).**
`rattle bodies ROOT` checks a crate and writes its MIR
(`rattle: compiler/cli/src/arguments.rt`, `rattle: compiler/backend/README.md`).
Proofs are checked by AnTT and are **about MIR** (`rattle: docs/THREAT_MODEL.md`).
The frontend's source→MIR translation, the MIR semantics definitions, and the
proof checker are in the trusted base; a bug there means we verify the wrong
program (`docs/design/trust-model.md`). Inputs to the lowerer are the packed MIR
bodies plus (for metadata only) the Rattle commit and program entry-point
signature. The MIR encoding version is recorded in the manifest as
`mir_encoding` and is bumped when the pack format changes.

**Step 2 — `rattle-mir-lower`: subset gate then lowering.**
The lowerer walks each body, *rejects* anything outside the v1 subset with an
error that names the construct (removal reasons live in
`docs/design/mir-subset-v1.md`), then emits one bytecode instruction per kept
MIR statement and per rvalue primitive into the `.rvm` container
(`CONVENTIONS.md` §5, §6). The first profitable move is Rattle's **proved
specializer**, whose verdicts compile the proved program whole and make witness
tables, generics at runtime, and vtables vanish from the MIR
(`rattle: compiler/backend/README.md`, `compiler/backend/passes/quick-specialize/`).
That is expected to shrink the gate's work substantially, but the gate does not
*assume* specialization happened: it rejects `WithWitness`, `ReadConstant`,
`GenericArg::{FromTable, TablePart}` unconditionally in v1.

Output: an `.rvm` file (magic `RVM\x01`, sections header, directory, `FUNCTIONS`,
`TYPES`, `CONSTS`, `STATICS`, `CODE`, `SUBSET`, optional `MANIFEST`). No
relocations; branch targets are byte offsets; function references are 32-bit
indices. Any determinism-affecting change to this step bumps
`TRANSLATOR_VERSION_V1` and, if the bytecode shape changes, `BYTECODE_VERSION_V1`.

**Step 3 — `vm-validate` + manifest.**
Validation is defense in depth: the same allowlist checked at lowering is checked
again on the bytecode's declared sections and opcode stream at deploy time
(`CONVENTIONS.md` §5). A validator pass checks: magic/version/profile/ABI ids,
section directory bounds and ordering, every opcode assigned and in the subset,
the `SUBSET` flag block matches the profile, layouts and constant pool are
well-formed, entry-point indices exist, code slices are in bounds. Manifest v1
(`CONVENTIONS.md` §10) records `profile_id`, `rattle_commit`, `mir_encoding`,
`abi_version`, `gas_schedule_id`, `translator_version`, `proof_status`, the
`bytecode_hash` (`blake3(vm_validate::canonical_hash_bytes(bytecode))`,
the reconstructed manifest-less container), and `entry_points`. The manifest is
small, versioned metadata; `vm-validate` and `rattle-mir-lower` are the only
writers, the interpreter never trusts it at runtime.

**Step 4 — deployment.**
The deployer (Phase 0: a local script; later a deploy tool or registry, see
`docs/open-questions.md` Q5/Q10) publishes two things:
(a) the interpreter WASM contract, usually *once per interpreter build*, shared by
all programs; (b) the program's bytecode plus manifest, placed in the contract's
state (or, for small programs, folded into the interpreter's wasm data section at
build time — see Q3). The contract must have the program available before any
call; the manifest hash lets anyone re-check that the bytes in state are the
validated bytes. Note: NEAR contract state is inside the contract's storage
key-space; a single interpreter contract can serve many programs keyed
`(program_id → bytecode_bytes, manifest)`; the alternative is one contract per
program with the bytecode baked into wasm data. Both keep the interpreter binary
identical.

**Step 5 — invocation.**
A NEAR transaction calls an exported entry point on the interpreter contract.
NEAR delivers `input` bytes (method name + args), the caller/predecessor context,
attached deposit, block metadata, and a gas budget (outer WASM gas). The
interpreter loads the program bytecode from state (or its data section), sets up
`vm-memory` (fixed regions; guest addresses fixed by the VM's deterministic
arena), `vm-gas::GasMeter` with the VM budget, and runs `vm-exec-core::step`
until the entry function returns, aborts, or traps. Return bytes are written back
to NEAR; logs are emitted through the host adapter; storage mutations are
performed through NEAR host functions. On any trap/abort/out-of-gas the entire
call reverts atomically (NEAR transaction semantics), so no partial state is
observable.

---

## 4. Single-threaded assumption and its consequences

`CONVENTIONS.md` §3 fixes the execution model: **exactly one MIR thread, no
preemption, no scheduling nondeterminism**. Consequences:

- The MIR `Target` the VM implements reports `pointer_size = bits32`,
  `endianness = little_endian`, `page_size = 65536` (wasm page), and
  `has_threads = false`, `has_thread_locals = false`, `has_mapping = false`,
  `has_system_calls = false`. Every field exists in today's `Target.antt`
  (`rattle: logic/semantics/language/src/Target.antt`), so no semantics change is
  needed to state the target; the semantics' `has_intrinsic`
  (`Target.antt:85–107`) already filters `spawn`/`wait`/`wake`/`map_pages`/etc.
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
- A `WithStorage` block is a stack-allocated (or heap-block) region scoped to its
  body, not a shared-memory operation; with `has_mapping = false` the guest
  allocator is a deterministic bump/arena over a host-given region
  (`rattle: library/heap/src/alloc.rt` uses `map_pages`, so the runtime
  allocator must be replaced; `library/bump` and `library/arena` are the closest
  in-tree building blocks; see `docs/research/feasibility-brief.md`).

---

## 5. Running as a NEAR contract

**The interpreter is the contract.** `vm-interp` compiles to
`wasm32-unknown-unknown` with `opt-level = "z"`, `lto`, `panic = "abort"`
(`Cargo.toml` release profile). NEAR normalizes memory to 64 MiB initial /
128 MiB max, 64 KiB wasm pages, rejects SIMD/threads/multi-value/memory64,
limits code to 4 MiB (16 MiB instrumented), and requires all imports to be
function imports from module `env`
(`docs/research/near-constraints.md`; Nomicon
`https://nomicon.io/RuntimeSpec/Preparation`, checked Dec 2026). Target: one
memory, one table, no `unsafe`, lean wasm (budget < ~300 KB, §13/Q3).

**Program storage, two planned adapter modes.**
- *State mode* (default; supports many programs per deployed contract): bytecode
  and manifest bytes live in NEAR contract storage under a named key, read at call
  time with `storage_read`/`storage_get_range` (bounded read sizes to stay within
  the budget and NEAR's read limits). The interpreter contract is deployed once;
  adding a program is a state-writing call (validation may happen off-chain and
  the hash is checked on-chain before install).
- *Data-section mode* (small programs, one program per contract): the bytecode is
  embedded as a static byte array in the interpreter wasm's data section at build
  time; deployment is just contract deployment, no state mutation to install, and
  bytecode reads cost only memory loads. It makes one interpreter wasm per
  program but keeps verification a pure function of the wasm artifact. Which mode
  is v1-default is open (Q3); either way the bytecode loader is the same
  `Interpreter::new(bytes, memory_size, gas_limit)` byte-slice interface;
  it parses at construction in both modes. The host loaders are unimplemented.

**Entry points.** The contract exposes a small, versioned NEAR entry-point
surface (ABI version in `CONTRACT_ABI_VERSION_V1`): one call entry that takes a
method/selector plus argument bytes from `env::input()`, selects one of the
manifest's `entry_points` (a function index), and runs it; a `__vm_validate`/
install entry (if validation is on-chain, Q5) that checks bytecode+manifest and
stores them; optional `__vm_program_info` for read-only queries of manifest
metadata. The VM itself does not export one wasm function per MIR entry point;
the entry-point index is data in the manifest. Arguments/results are byte slices
in guest memory; the calling convention is borsh-compatible and documented in the
bytecode/syscall docs.

**Host adapter.** `vm-syscalls::SyscallHandler::ecall` is the only door out of the
VM (`CONVENTIONS.md` §7). The concrete NEAR adapter implements the trait by
calling NEAR host functions and translating errors:

| VM syscall (v1 ID) | NEAR host surface | Notes |
|---|---|---|
| `GAS_LEFT` (1) | interpreter's own `vm-gas::GasMeter::remaining()` | VM gas, not NEAR wasm gas; the wasm counter is the outer budget. |
| `READ_CONTEXT` (2) | `env::predecessor_account_id`, `signer_account_id`, `attached_deposit`, `block_height`, `block_timestamp`, `block_hash`, `current_account_id` | Serialized as borsh bytes; read-only. |
| `STORAGE_READ` (3) | `storage_read(key)` / `storage_get_range(key, start, len)` | Adapter-owned warm set starts empty on every call; no persistence or dependence on NEAR caches (syscalls-v1 §6). |
| `STORAGE_WRITE` (4) | `storage_write(key, value)` (empty value is not delete; no `storage_remove` in v1) | Charged on written value length. |
| `STORAGE_SCAN_RANGE` (5) | Adapter-maintained key index / defined scan strategy (pending) | No direct native prefix-scan mapping; without a strategy return `UnsupportedHostOperation` (603). Charge declared input/output bytes; lexicographic keys. |
| `EMIT_LOG` (6) | `env::log_str` (or `log_binary` where available) | Charged per 32 bytes; logs are observable output. |

No `call`/`static_call`/precompile syscalls in v1 (`CONVENTIONS.md` §7, §13).
Every syscall charges `syscall_dispatch_base` plus its schedule entry; syscall
errors are `5xx` statuses. Because the adapter lives behind the trait, the same
`vm-interp` binary can be compiled against a test host (for conformance) or any
other WASM chain host without touching `vm-exec-core`.

**Gas, two meters.** The *outer* meter is NEAR's wasm gas: `finite-wasm`
instrumentation charges per basic block, 1 Tgas ≈ 1 ms, 1000 Tgas/chunk,
1 PGas/tx (`docs/research/near-constraints.md`). The *inner* meter is `vm-gas`
(`gas-v1` abstract cycles), deterministic and contract-visible: every opcode,
memory touch and syscall is charged at the `vm-exec-core`/`vm-syscalls` call
site; exhaustion yields `ErrorCode::OutOfGas` and the call reverts. The interpreter
must use `vm_budget = floor((prepaid_gas - pinned overhead) / k)`, where
`k > 0` is outer-gas units per VM cycle and `outer(s) <= k * vm(s)` for
successful charged steps/syscalls. Pinned overhead also bounds terminal
failed-charge decode/validation/error-return work, even when zero inner gas is
spent; the call bound is `outer(call) <= pinned overhead + k * vm_spent(call)`.
Phase 0 must measure these terminal cases and worst-case charged-step ratios,
not just averages; re-pin per interpreter build/protocol.
Reject prepaid below overhead before subtraction. Pinned overhead is
deterministic/prepaid-based; observed `env::used_gas` is diagnostics only.
It must guarantee the inner schedule can never be exhausted after
the outer wasm budget is (the outer budget is always the hard ceiling; estimated
overhead 50–200× per MIR op, §9 of `CONVENTIONS.md`). Mapping details are
specified in `gas-v1.md` §4 and Q4; measurements remain Phase 0 work.
The current `vm-interp` wasm32 release build produces `libvm_interp.rlib`, not
`.wasm`; the deployable NEAR wrapper/cdylib crate is not yet implemented.

---

## 6. Failure model

- **Traps/aborts are a single terminal event.** A run ends in one of: entry
  function returns (success, return bytes), `Abort(AbortKind)` (user/stack/heap/
  type/table), an `Unreachable`, a memory fault (`3xx`), a division-by-zero/
  overflow trap in strict mode (`2xx`), an illegal syscall/pointer (`5xx`), or
  `OutOfGas` (`4xx`). Status codes live in `vm-spec::ErrorCode` and are frozen
  once assigned (`CONVENTIONS.md` §8).
- **No partially-visible state.** NEAR reverts a failed contract call atomically:
  storage writes and state changes from the call are discarded, logs are not
  included, and the transaction fails with the trap/status. The VM therefore
  does not need transactional memory: it mutates its own linear memory freely
  and commits only through NEAR host calls, which are reverted together by the
  host on failure. (This must be proved as part of the host-trace abstraction
  in Phase 2; until then it is an assumption about NEAR.)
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

- **Guest addresses** are fixed by the VM: deterministic arena/bump allocation
  over the fixed region layout. Rattle proofs quantify over all allowed
  placements ("the machine picks addresses, so a proof has to cover every
  placement", `rattle: logic/semantics/README.md`), so any deterministic choice
  is sound and need not match the reference interpreter's random addresses.
- **Target** is fixed: `pointer_size = bits32`, little-endian, page 64 KiB (wasm)
  with 4 KiB *logical* pricing pages (`CONVENTIONS.md` §4), `has_threads = false`,
  etc. No floats in v1, so no NaN/rounding questions; casts are the integer
  casts allowed by the subset.
- **Gas schedule** is versioned: `GAS_SCHEDULE_ID_V1 = "gas-v1"`, compiled into
  `vm-gas`, with `docs/gas-schedules/gas-v1.json` as the canonical artifact and a
  conformance test that the compiled tables equal the JSON (`CONVENTIONS.md` §9).
  Warm/cold state is derived only from the deterministic access trace, never from
  wall-clock or memory layout beyond the fixed layout.
- **Memory** starts zeroed; no uninitialized bytes are observable; pointer
  provenance is not tracked in v1 (pointer-observing intrinsics rejected), so
  pointers are plain `u32` addresses.
- **Host inputs** (`READ_CONTEXT`, storage, logs) are explicit trace events;
  the same input bytes + context + storage snapshot + gas budget produce the same
  result. Time/randomness are not available except as context fields supplied by
  NEAR and read through `READ_CONTEXT`.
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
  out-of-band metadata is required to execute. The manifest is separate and
  optional at runtime.
- **Interpreter → host:** `SyscallHandler` trait
  (`vm-syscalls/src/lib.rs`), synchronous, continuation-free; registers in/out,
  guest memory, `GasMeter`, schedule.
- **Exec core → interpreter:** `step(&mut state, &mut memory, &mut syscalls,
  &mut gas, &schedule) -> Result<(), VmError>`, one instruction per call. No
  global state; all mutable state is passed in (`vm-exec-core` style mirrors
  ashen `crates/vm-exec-core/src/lib.rs`).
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
