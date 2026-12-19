# Conventions & shared decisions — rattle-vm v1

**Status:** frozen for the v1 skeleton. Every crate and doc in this repo must
conform. If a design decision here turns out wrong, change this file in the same
change as the code that depends on it.

This file is also the **authoring brief** for the initial documentation and crate
skeletons. Facts about Rattle come from the checkout at
`~/.hermes/profiles/mnemosyne/cache/scratch/rattle` (repo:
`https://github.com/anthropics/rattle`, shallow clone). Facts about ashen come from
`~/.hermes/profiles/mnemosyne/cache/scratch/ashen` (the user's own VM, a reference
checkout of `common@lilith:/var/lib/hermes/projects/ashen`; it is **not vendored**
here, so cite it as `ashen: crates/vm-gas/...` and note that).

## 1. What this project is

A contract VM for **Rattle** programs:

```
Rattle source + AnTT proofs
   │  (Rattle frontend — trusted, unproven)
   ▼
MIR  ──► rattle-mir-lower ──► rattle-vm-v1 bytecode ──► vm-validate / manifest ──► deployed
                                                                │
                                                                ▼
                                              vm-interp (wasm32) inside a NEAR contract
                                              vm-exec-core::step + vm-syscalls host boundary
```

Proofs are stated about **MIR**; the target surface is a **MIR subset**, never source.

## 2. Identity constants (all live in `vm-spec`, re-exported where useful)

| Constant | Value | Meaning |
|---|---|---|
| `PROFILE_ID_V1` | `"rattle-vm-v1"` | The single contract profile this repo implements |
| `BYTECODE_VERSION_V1` | `1` | Container/encoding version (`u16`) |
| `CONTRACT_ABI_VERSION_V1` | `1` | Host-call ABI version (`u16`) — mirrors ashen's `ABI_VERSION` |
| `GAS_SCHEDULE_ID_V1` | `"gas-v1"` | Versioned gas schedule identifier |
| `TRANSLATOR_VERSION_V1` | `1` | Lowering pipeline version (bump on any determinism-affecting change) |
| `MANIFEST_SCHEMA_VERSION_V1` | `1` | Manifest schema version |

Bytecode file extension: `.rvm`. Magic bytes: `RVM\x01` (4 bytes: `0x52 0x56 0x4D 0x01`).
Everything little-endian.

## 3. Execution assumptions (v1 is **single-threaded**)

The VM executes **exactly one MIR thread**. No spawned threads, no cross-shard
receipts, no promises, no async, no cross-contract calls.

Consequences that every crate must enforce:

- The MIR `Target` the VM implements reports:
  `pointer_size = bits32`, `endianness = little_endian`, `page_size = 65536`,
  `has_threads = false`, `has_thread_locals = false`, `has_mapping = false`,
  `has_system_calls = false`.
- All thread/atomic surface is **rejected** by the subset gate and the deploy
  validator: `spawn`, `wait`, `wake`, `atomic_load`, `atomic_store`, `swap`,
  `compare_exchange`, `fetch`, `fence`, `ThreadLocalPointer`, atomic intrinsics.
- No coroutine / async intrinsics in v1 (deferred — the MIR semantics has a
  `denotation/Coroutine` library; not our problem yet).
- No `Call` to anything other than a direct function (`FunctionRef::Function`);
  no `Method`, `Indirect`, `IndirectC` in v1.
- Failure model: one trap/abort terminates the call; no partially-visible state
  because the host reverts atomically (NEAR semantics). Out-of-gas maps onto the
  refinement theorem's "killed process" escape hatch — to be proved, not assumed.

## 4. Address space and memory (guest)

- Guest addresses are **32-bit**: `pub type GuestAddr = u32;` (wasm32 linear memory;
  NEAR gives 64 MiB initial / 128 MiB max, 64 KiB wasm pages).
- One linear memory, partitioned into regions, in this order and page-aligned:
  `Executable` (bytecode image), `ReadOnly` (statics/rodata/constant pool),
  `Heap` (arena/bump blocks, `WithStorage` blocks, allocator), `Stack` (VM frames).
  Exact limits live in `vm-spec::limits::ResourceLimits` (defaults tuned to fit the
  128 MiB NEAR cap with headroom).
- **Logical pricing page** is 4096 bytes (ashen parity) even though wasm pages are
  64 KiB; the memory region table tracks warm/cold per *logical* page.
- Rattle MIR semantics has **blocks, not pages**. Our memory model maps: one MIR
  block = one contiguous region of the guest heap; page accounting is a *pricing
  overlay* on top and **must not change observable program behavior** (no faults
  introduced by pricing).
- Pointer provenance is not tracked in v1: pointer-observing intrinsics are
  rejected (§5), pointers are plain `u32` guest addresses.

## 5. MIR subset gate (`rattle-mir-lower` + `vm-validate`)

Defense in depth: the **same allowlist** is enforced twice — at lowering time on
MIR (rattle-mir-lower), and again at deploy time on the bytecode's declared
metadata/sections (vm-validate). Reject at deploy, never trust at runtime.

**Keep (v1):** `Assign, Store, Cond, Switch, Block, Loop, Exit, Return, Label,
Abort, WithStorage, Call(Function direct), Unreachable`; rvalues of plain
integer/bool values: `Operand, Unary(int only), Binary(int only), Cast,
TruncatingCast, SaturatingCast, BitCast(int only), Construct, Extract, VariantOf,
Load, AddressOf, VariantAt, SizeOf, AlignOf, ConstValue, StaticPointer`;
types: ints `i8..i64`, `u8..u64` (word = u32), `bool`, tuples/arrays/structs/enums
with layouts, references as `u32`.

**Reject (v1) — with reasons in `docs/design/mir-subset-v1.md`:**
`Vector` (wasm SIMD off on NEAR; vector types rejected), `Bulk` (until gas is
settled), `ReadConstant`, `WithWitness`, `GenericArg::{FromTable,TablePart}`,
`FunctionPointer`, `CFunctionPointer`, `TablePointer`, `ThreadLocalPointer`,
`FunctionRef::{Method,Indirect,IndirectC}`, floats (`f32/f64`, `MulAdd`,
`RoundingCast`, `ChooseBits`, any float op), 128-bit ints, intrinsics other than
an allowlist (`size_of`-style are rvalues; allow minimal `black_box`? -> default
reject unless listed), pointer-observing intrinsics (`addr, with_addr,
with_exposed_provenance, expose_provenance, offset, distance`), thread/atomic/
mapping/system-call intrinsics except `report` (every target has `report`).

**Rule of thumb:** when unsure, reject. The subset can grow with proofs; it cannot
shrink without breaking deployed contracts.

Full variant counts (for context): MIR has **17 statements** (`compiler/mir/src/body.rt`)
and **~28 rvalue forms** (`compiler/mir/src/rvalue.rt`); operator enums are in
`compiler/mir/src/operator.rt`.

## 6. Bytecode ISA shape

- **Stack machine with a locals frame**: instructions operate on a value stack and
  on typed locals (slot-indexed), not on a register file. An MIR operation lowers
  to an instruction sequence; the ISA is deliberately **MIR-shaped**, not a
  one-to-one encoding of MIR statements/rvalues or a general-purpose ISA.
- Value slots are 64-bit (`Word = u64`); pointers are `u32` stored zero-extended;
  little-endian encoding.
- Container sections (order fixed): header (magic, version, profile/ABI ids,
  flags), **section directory** (u32 count, then (tag u16, offset u32, len u32)),
  `FUNCTIONS` table (entry points, frame shapes, opcode offsets), `TYPES`/layouts,
  `CONSTS` (constant pool), `STATICS`, `CODE` (per-function instruction streams),
  `SUBSET` (the declared profile flags checked by vm-validate), `MANIFEST` (optional
  embedded manifest; the deploy pipeline may attach it externally).
- Opcode numbers are `u16`, grouped by prefix:
  `0x00xx` control (`Return`, `Jump`, `JumpIfZero`, `Switch`, `Exit`, `Label`,
  `Abort`, `Unreachable`), `0x01xx` stack/const/exchange, `0x02xx` locals,
  `0x03xx` memory (`Load`, `Store`, `AddressOf`), `0x04xx` arithmetic/logic
  (suffixed by width + mode), `0x05xx` casts, `0x06xx` aggregates (construct/
  extract/variant), `0x07xx` calls, `0x08xx` host/syscall, `0x09xx` reserved.
  The exact table is owned by `crates/vm-spec` and documented in
  `docs/design/bytecode-v1.md` (single source of truth: the enum + its `to_u16`
  table). Unassigned numbers are invalid.
- Instruction encoding: `u16` opcode + inline fixed-width operands (no LEB128
  in v1); no relocations; function references are 32-bit indices; branch
  targets are byte offsets into the function's code slice.
- Reserved for later: `Bulk`, `Vector`, coroutine instructions. Never reuse numbers.

## 7. Syscall ABI v1 (host boundary)

`SyscallHandler::ecall(id, args: &[u64], memory, gas, schedule) -> Result<u64, ErrorCode>`
is synchronous, borrowing ashen's host-boundary pattern, not its register ABI.
Stable numeric IDs in
`vm_spec::syscalls::v1`:

| ID | Name | Cost name (`gas-v1`) | Notes |
|---|---|---|---|
| 1 | `GAS_LEFT` | `gas_left` | returns remaining gas |
| 2 | `READ_CONTEXT` | `read_context` | sender/value/block metadata (borsh bytes) |
| 3 | `STORAGE_READ` | `storage_read_warm` / `storage_read_cold` | warm/cold decided by host warm-set |
| 4 | `STORAGE_WRITE` | `storage_write` | charged on written value length |
| 5 | `STORAGE_SCAN_RANGE` | `storage_scan_range` | prefix scan; charged in+out bytes |
| 6 | `EMIT_LOG` | `emit_log` | topics + data, charged per 32B |

IDs 0 and `>= 64` reserved. No `call`/`static_call`/`return`/`promise` syscalls in
v1. Precompiles are **not** syscalls in v1 (post-v1; ashen has `keccak256`,
`sha2_256`, `blake3`, `verify_sig`, …). The concrete host (NEAR) adapter maps
`STORAGE_*` onto `storage_read`/`storage_write` and a bounded prefix-scan strategy
(no `storage_remove` in v1, §15); see syscalls-v1 §7 for available NEAR
host functions — the ABI is host-agnostic, the adapter is not.

The executor charges opcode + predecode once. Inside `ecall`, the handler
validates arity/arguments/full declared buffer capacity, then charges dispatch +
entry + declared-byte costs once before host effects (syscalls-v1 §3).
Syscall error statuses are in the `ErrorCode` 5xx range.

## 8. Error/status codes (`vm-spec::ErrorCode`, `u32`)

- `0` `STATUS_OK` (i.e. `ErrorCode::Ok`)
- `1xx` validation (malformed container, bad opcode, subset violation, bad layout)
- `2xx` traps/aborts (`StackOverflow`, `HeapOverflow`, `UserAbort`, `TypeOverflow`,
  `TableOverflow`, `Unreachable`, division by zero/overflow in strict mode)
- `3xx` memory faults (out-of-region, unaligned where forbidden, bad address)
- `4xx` gas (`OutOfGas`, `GasScheduleMismatch`)
- `5xx` syscall faults (illegal ID, bad pointer argument, host error passthrough)
- `6xx` host/runtime (context, storage, internal)

Codes are frozen once assigned; follow ashen's `vm_spec::ErrorCode` naming style.

## 9. Gas (`gas-v1`)

Copied shape from ashen's `gas-v1`, but priced **per bytecode instruction**,
summed over the lowered sequence for an MIR operation, not one charge per MIR
operation or per RISC-V opcode. Denominations are **abstract cycles** (ashen parity).

- `docs/gas-schedules/gas-v1.json` is the canonical machine-readable schedule
  (schema: `id, version, schema_version, notes, tables{opcode_costs, memory_costs,
  syscall_costs}` — same keys as ashen's).
- `docs/gas-schedules/gas-v1.md` is the human table.
- `vm-gas` compiles the same numbers in as `const` tables (no runtime JSON parsing,
  `no_std`), and `vm-conformance` has a test that `gas-v1.json` == compiled tables.
- Categories (names are the schema keys):
  - **opcode costs** per bytecode category: e.g. `assign`, `load`, `store`, `address_of`,
    `arith`, `cast`, `compare`, `branch`, `call`, `with_storage`, `abort` …
  - **memory costs**: per-page warm/cold pricing (4096-byte logical pages) and
    per-32B bulk costs (`words32` rounding: `ceil(bytes/32)`), block first-touch
    (allocation/stack-open analogue of ashen's page fault), dirty-first-write,
    and the per-byte load-time `mem_init` (bytecode copy + STATICS copy +
    entry-frame zeroing, charged before guest-memory copy). *Not* literal page
    faults on Rattle blocks; page accounting is an overlay on the block/arena
    layout.
  - **syscall costs**: dispatch base + per-syscall base + per-32B input/output.
- Gas exhaustion traps `OutOfGas`; host reverts state; this maps to the refinement
  theorem's killed-run escape hatch (proof subject, not assumption).
- NEAR conversion (docs only, not in vm-gas): NEAR meters wasm instructions via
  `finite-wasm`; `1 Tgas ≈ 1 ms`, 1000 Tgas/chunk, 1 PGas/tx. The interpreter's own
  wasm gas is the outer budget; the VM's `gas-v1` accounting is the deterministic
  contract-visible budget. Document the mapping estimate and the 50–200× overhead.

## 10. Manifest (`vm-spec::manifest::ContractDeployManifestV1`)

Mirrors ashen `crates/vm-elf-validate/src/manifest.rs` but for `.rvm`:

| Field | Type | Notes |
|---|---|---|
| `schema_version` | `u16` | 1 |
| `profile_id` | `String` | `"rattle-vm-v1"` |
| `rattle_commit` | `String` | 40-hex commit of anthropics/rattle the MIR came from |
| `mir_encoding` | `u16` | Rattle MIR encoding version (bump when MIR pack format changes) |
| `abi_version` | `u16` | `CONTRACT_ABI_VERSION_V1` |
| `gas_schedule_id` | `String` | `"gas-v1"` |
| `translator_version` | `u16` | `TRANSLATOR_VERSION_V1` |
| `proof_status` | enum | `Unproven` (default), `VerifiedSource`, `VerifiedRuntime` |
| `bytecode_hash` | `[u8; 32]` | `blake3(vm_validate::canonical_hash_bytes(bytecode))`, the reconstructed manifest-less canonical container |
| `entry_points` | `Vec<u32>` | function indices callable from host |

`proof_status` semantics:
- `Unproven` — nothing checked.
- `VerifiedSource` — Rattle checked MIR contracts/proofs for this source (the VM
  refinement theorem does **not** cover execution here).
- `VerifiedRuntime` — `VerifiedSource` **and** the VM refinement theorem covers
  this bytecode/profile/gas version. Not achievable in v1.

## 11. Crate dependency DAG (must stay acyclic)

```
vm-types
  ▲
vm-spec        (deps: vm-types)
vm-memory      (deps: vm-types, vm-spec)
vm-gas         (deps: vm-types, vm-spec)
vm-syscalls    (deps: vm-types, vm-spec, vm-memory, vm-gas)
vm-exec-core   (deps: vm-types, vm-spec, vm-memory, vm-gas, vm-syscalls)
vm-interp      (deps: all above)
vm-validate    (deps: vm-spec, vm-types)
vm-conformance (deps: vm-interp, vm-exec-core, vm-spec, vm-types, vm-memory, vm-gas, vm-syscalls; dev: serde_json)
rattle-mir-lower (deps: vm-spec, vm-types; std)
```

## 12. Code style (ashen parity)

- Every `vm-*` crate: `#![forbid(unsafe_code)]`, `#![no_std]`
  (`#![cfg_attr(not(test), deny(clippy::panic, clippy::unwrap_used, clippy::expect_used))]`,
  tests may allow), `#[cfg(test)] extern crate std;`.
- `rattle-mir-lower` and `vm-conformance` are std crates.
- Module docs `//!` explain *what is trusted here* and link the design doc.
- Stubs: `todo!("SPEC: ...")` referencing the design section; do not invent behavior
  silently. Compile-clean `cargo check --workspace` at all times.
- Doc language: cite evidence inline (`rattle: compiler/mir/src/body.rt`,
  `ashen: crates/vm-gas/src/lib.rs`, URL + version for external specs). No
  unverified claims.

## 13. Non-goals for v1

No floats, vectors, 128-bit ints, threads/atomics, witness tables/generics at
runtime, dyn/function pointers, pointer provenance, cross-contract calls, promises,
async, precompiles, AOT/JIT tiers, on-chain `rattle` compiler, JSON parsing at
runtime, `rattle` CLI dependency (the lowerer reads `rattle bodies` output as an
input file and can shell out only in tools/tests).

## 14. Addenda accepted at doc review (folded in from design docs)

- **Deploy surface (Q5/Q10):** validation runs off-chain in the deploy tooling
  (`vm-validate` as a library/CLI); the on-chain contract only checks bytecode
  hash/structure at install. No attestor in v1. Manifest defaults to `Unproven`;
  `VerifiedSource` needs an attestation process that is not built yet.
- **Bytecode placement (Q3):** state mode for a multi-program interpreter contract
  (program bytecode keyed in NEAR contract storage); wasm data-section mode for
  small single-program contracts. Interpreter wasm budget < ~300 KB.
- **NEAR entry-point ABI:** one wasm call entry — selector + argument bytes map to
  a manifest `entry_points` index. Optional `__vm_validate` / install and
  `__vm_program_info` exports. Entry points are manifest data, not one wasm export
  per MIR function.
- **Guest call stack (Q9):** iterative interpreter with an explicit VM call-frame
  stack in linear memory; deterministic `StackOverflow` abort at a
  `ResourceLimits` depth — guest calls never use wasm call recursion.
- **Syscall IDs:** IDs 1–6 are fresh assignments for rattle-vm (not ashen's numeric
  values); ashen's table is reference only.
- **Manifest encoding:** little-endian bytes (ashen's `NSDM` encoder is big-endian;
  intentionally not mirrored).
- **`IsRunByVm` theorem:** must include a separate `progress` lemma and an exact
  escape list (see `docs/design/trust-model.md`); Phase 2 cannot claim
  `VerifiedRuntime`.
- **Phase 3 planning default (Q7):** explicit-TCB is the shippable path; AOT subset
  compiler if interpreter overhead demands it; verified WASM backend is a research
  aspiration (cf. WasmCert-Isabelle).

## 15. Addenda from the lifecycle/docs pass (accepted)

- **Host-ABI error codes (7xx):** `ErrorCode` stays 0 + 1xx..6xx (VM-level). Pre-VM
  / host-ABI failures (bad request, unknown program, bad selector, bad args,
  program mismatch, install rejected, budget unavailable, return too large) use a
  separate `HostCode` type in `vm-interp` in the **7xx** range. Panics carry
  `RVM-ERR <n>` / `RVM-HOST-ERR <n>` markers. `ErrorCode` remains the only type
  the interpreter traps with.
- **Translator version negotiation:** a manifest with `translator_version < current`
  must still load/run; `manifest::validate` accepts `translator_version <= current`
  and equality is required only for `VerifiedRuntime`. (Fixes
  `manifest::validate` pinning, which would otherwise invalidate every old
  manifest on a translator bump.)
- **Layout fits NEAR:** `ResourceLimits::fits_near_v1` calls `layout_fits()`:
  checked `align_wasm(max_bytecode_bytes) * 2 + max_heap_bytes + max_stack_bytes
  <= max_memory_bytes`. The container cap conservatively bounds ReadOnly too.
  `layout_fits_for(bytecode_len, readonly_bytes)` uses actual Executable and
  ReadOnly extents, each wasm-page-aligned; zero page size or any overflow fails.
  Validation and interpreter load enforce this complete four-region check before
  layout-based allocation → `MalformedContainer` (100) (security-review J.4).
- **Call envelope:** the wasm call takes `(program_id, selector, args)` where
  `selector` is an **index into `manifest.entry_points`** (never a raw function
  index) and `program_id` is all-zero for an embedded (data-section) program,
  otherwise required in state mode. Entry points are strictly increasing and unique.
- **Storage namespacing:** program state keys use prefixes `p/` (program),
  `m/` (manifest), `g/<hash>/` (per-program state), `c/` (context/caller),
  `b/` (billing) — see `docs/design/abi-and-lifecycle.md`. Exports:
  `__vm_validate` (dry-run) and `__vm_install` (stores) are distinct.
- **`report` intrinsic:** lowers to `EMIT_LOG` (the only observation channel;
  pin this line in `docs/design/mir-subset-v1.md`).
- **On-chain validation gap (open, Q5):** with off-chain `vm-validate` as the
  default, the chain may execute bytes that never passed `ValidBytecode`; either
  the full validator is compiled into `__vm_install` or the interpreter is
  documented as hard-against-arbitrary-input and the T3 premise is conditioned on
  install-time checks. Interpreter must be robust to arbitrary bytes regardless.
- **Additional v1 limits/pricing rules** (see `docs/design/abi-and-lifecycle.md`
  §14 for proposed values): `MAX_CALL_ARGS_BYTES_V1`, `MAX_RETURN_BYTES_V1`,
  `MAX_CALL_REQUEST_BYTES_V1`, `MAX_MANIFEST_BYTES_V1`, `MAX_GUEST_KEY_BYTES_V1`,
  `MAX_GUEST_VALUE_BYTES_V1`, `MAX_SCAN_OUT_BYTES_V1`,
  `MAX_PROJECTIONS_PER_PLACE_V1`, `MAX_SWITCH_ARMS_V1`,
  `MAX_SWITCH_KEYS_PER_ARM_V1`; load-time `mem_init` (1 cycle/byte memory cost;
   checked `bytecode_len + statics_bytes + entry_frame_bytes`, charged at program
   load before guest-memory copy, `gas-v1` §3.4; security-review J.6); every opcode
  costs at least 1; syscall byte charging uses declared input/output lengths
  (worst case), never returned byte counts; no refunds in v1;
  `storage_remove` is absent (empty value is not delete); zero-size-access and `ADDRESS_OF` rules are pinned in `docs/design/bytecode-v1.md` §6.1–§6.3 and `docs/design/memory-model.md` §3 (security-review J.9).
- **Charge grouping:** checked opcode + predecode arithmetic precedes one charge;
  precondition checks follow. Aggregate `SET_LOCAL` combines source/destination
  memory overlay in a second charge before marking/copying. Failed charges leave
  the meter unchanged; prior successful charges remain visible on traps.
- **Logical frame size:** `align_up(local_bytes + temp_bytes + max_stack * 8, 8)`
  is reserved in guest Stack even when operand slots physically live in Vecs.
- **Registry metadata policy (pending host wrappers):** for an existing program
  ID, reject any non-identical manifest. The canonical bytecode hash excludes
  MANIFEST and does not authenticate its entry mapping or proof metadata.
- **Doc location:** the open-questions doc is `docs/open-questions.md`.
