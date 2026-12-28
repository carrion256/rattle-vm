# Conventions & shared decisions — rattle-vm v1

**Status:** frozen for the v1 skeleton. Every crate and doc in this repo must
conform. If a design decision here turns out wrong, change this file in the same
change as the code that depends on it.

This file is also the **authoring brief** for the initial documentation and crate
skeletons. For development, use [OpenRattle](https://github.com/openrattleorg/rattle)
at `163b03906d4975a2dda42ca4547afa9171dc39f6` (paths relative to `rattle/`).
Cite the repository, revision and path inspected. Existing `rattle:`
citations refer to the original `anthropics/rattle@3237c149` unless otherwise
specified. Keep that baseline until Q6 compatibility checks pass.

The original evidence came from
`~/.hermes/profiles/mnemosyne/cache/scratch/rattle`. Facts about ashen come from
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
| `MANIFEST_SCHEMA_VERSION_V1` | `2` | Manifest schema version (mir_hash added) |

Bytecode file extension: `.rvm`. Magic bytes: `RVM\x01` (4 bytes: `0x52 0x56 0x4D 0x01`).
Everything little-endian.

## 3. Execution assumptions (v1 is **single-threaded**)

The VM executes **exactly one MIR thread**. No spawned threads, no cross-shard
receipts, no promises, no async, no cross-contract calls.

Consequences that every crate must enforce:

- The MIR `Target` the VM implements reports:
  `pointer_size = bits32`, `endianness = little_endian`, `page_size = 65536`,
  `has_threads = false`, `has_thread_locals = false`, `has_mapping = false`,
  `has_system_calls = true`. The pinned Rattle frontend MUST register
  `BuildTarget::RattleVmV1` (same fields) in its target table before MIR
  generation and AnTT proof checking; stock `BuildTarget::X64Linux` MIR must
  never be lowered to 32-bit `GuestAddr` (`architecture.md` §3 Step 1).
- `has_system_calls = true` lets Rattle MIR express `Intrinsic::SystemCall(name)`,
  but the v1 gate admits only the closed host-ABI allowlist in
  `mir-subset-v1.md` §6.9 and lowers those names to `SYSCALL` IDs 1..=11
  (`report` maps to `EMIT_LOG` with `(0, 0)` empty topics; `rattle_kernel_call`
  maps to VM-internal `KERNEL_CALL`, never a NEAR receipt). Host syscalls remain
  modelled on the MIR side of Phase 2's `IsRunByVm` relation as axiomatized
  foreign-call trace transitions: events `(id, args, host_reply)` are observable
  on both sides, guest-slice writes
  (`READ_CONTEXT`/`STORAGE_READ`/`STORAGE_SCAN_RANGE`) are transitions over the
  named block only, and `GAS_LEFT` is a non-deterministic `u64` oracle.
  Host-imposed 5xx/6xx limits (e.g. `EMIT_LOG` over `max_log_bytes_per_call`)
  are explicit `AllowedVmEscape` entries (`trust-model.md` §4.1,
  `verification-plan.md` T5).
- All thread/atomic surface is **rejected** by the subset gate and the deploy
  validator: `spawn`, `wait`, `wake`, `atomic_load`, `atomic_store`, `swap`,
  `compare_exchange`, `fetch`, `fence`, `ThreadLocalPointer`, atomic intrinsics.
- No coroutine / async intrinsics in v1 (deferred — the MIR semantics has a
  `denotation/Coroutine` library; not our problem yet).
- No `Call` to anything other than a direct function (`FunctionRef::Function`);
  no `Method`, `Indirect`, `IndirectC` in v1.
- Failure model: one trap/abort terminates the call; NEAR reverts storage
  atomically. Logs emitted before a trap are retained by NEAR, so the adapter
  buffers `EMIT_LOG` and flushes via `log_utf8` only immediately before a
  successful return. Out-of-gas maps onto the refinement theorem's "killed
  process" escape hatch — to be proved, not assumed.

## 4. Address space and memory (guest)

- Guest addresses are **32-bit**: `pub type GuestAddr = u32;` (wasm32 linear memory;
  NEAR gives 64 MiB initial / 128 MiB max, 64 KiB wasm pages). The first wasm
  page, `[0x0000_0000, 0x0001_0000)` (`NULL_PAGE_BYTES_V1 = 65536`), is
  **reserved unmapped** (`Null`) so null pointers and small null offsets fault
  with `OutOfRegion` (300) and `Option<&T>` niche invariants hold. Maximum
  addressable guest memory is `0x7FFF_FFFF` (`i32::MAX`; exclusive end
  `0x8000_0000`), avoiding signed `isize` pointer-offset wraparound.
- One linear memory, partitioned into page-aligned regions in this order:
  `Null` (page 0, unmapped), `ReadOnly` (statics/rodata/constant pool, base
  `0x1_0000`), `Heap` (dynamic `BumpArena`), `StorageStack` (strict LIFO
  `ShadowStackArena` for `WithStorage` blocks), `Stack` (VM frames:
  locals/temp blocks only; VM-internal). The bytecode container stays in host
  memory: there is no guest `Executable` region, so layout addresses are
  independent of optional embedded `MANIFEST` bytes. Exact limits live in
  `vm-spec::limits::ResourceLimits` (default `max_memory_bytes = 64 MiB`,
  leaving headroom inside NEAR's 64 MiB initial / 128 MiB max envelope).
  Region bases/sizes are `LOGICAL_PAGE_BYTES_V1`-aligned; rounding the caller
  memory size down and rejecting unaligned `set_region` ranges keeps every
  region page-disjoint and all frame bases 8-aligned.
- **Guest accessibility**: guest `Place`/syscall reads may target
  `ReadOnly`/`Heap`/`StorageStack`; guest writes only `Heap`/`StorageStack`.
  `Stack` is VM-internal (VM aggregate-value copy paths only) and `Null` is
  unmapped; guest access to either faults `OutOfRegion`/`AccessViolation`
  (syscalls map pointer failures to `501`). `ADDRESS_OF` computes an address
  without an access check; the next `LOAD`/`STORE` enforces the rule.
- **Zeroing and laziness**: backing 4 KiB chunks are materialized lazily on
  first write (unmaterialized pages read as zero; no eager mapped-size
  allocation). Frames and `WithStorage` blocks are explicitly re-zeroed on
  entry via VM-internal `zero_range`, and warm/dirty bootstrapping bits are
  all zero at instruction 0, so reused blocks never expose stale bytes and the
  loader's `ReadOnly` copy leaves those pages cold.
- `WithStorage` uses the strict LIFO `ShadowStackArena` in `StorageStack`
  (push/pop, freed on every exit/trap), separate from the dynamic `Heap`
  `BumpArena`. v1 exposes only lexical `WithStorage` memory to guest code:
  there is no `HEAP_ALLOC`/sbrk opcode or syscall and `STATICS` are read-only,
  so guest library allocators run inside a `[u8; N]` `WithStorage` buffer
  passed by `&mut`; the dynamic Heap arena has no guest-reachable allocation
  path and is reserved for host/future use.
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
integer/bool/reference values: `Operand, Unary (int-like; Not on Bool), Binary
(int-like; Bool bitwise/Eq/Ne; RawPointer/NonNull Eq/Ne), Cast/TruncatingCast/
SaturatingCast (int-like, Bool -> int-like, ref-like no-op), BitCast (int-like
same size or ref-like no-op), Construct, Extract, VariantOf, Load, AddressOf,
VariantAt, SizeOf, AlignOf, ConstValue, StaticPointer, Intrinsic(SystemCall)
for the §6.9 host-ABI allowlist`; types: ints `i8..i64`, `u8..u64` (word = u32),
`bool`, tuples/arrays/structs/enums with layouts (enum tags 0/1/2/4/8 with
`u64` discriminants), references as `u32`.

**Reject (v1) — with reasons in `docs/design/mir-subset-v1.md`:**
`Vector` (wasm SIMD off on NEAR; vector types rejected), `Bulk` (until gas is
settled), `ReadConstant`, `WithWitness`, `GenericArg::{FromTable,TablePart}`,
`FunctionPointer`, `CFunctionPointer`, `TablePointer`, `ThreadLocalPointer`,
`FunctionRef::{Method,Indirect,IndirectC}`, floats (`f32/f64`, `MulAdd`,
`RoundingCast`, `ChooseBits`, any float op), 128-bit ints, intrinsics other than
an allowlist (`size_of`-style are rvalues; allow minimal `black_box`? -> default
reject unless listed), pointer-observing intrinsics (`addr, with_addr,
with_exposed_provenance, expose_provenance, offset, distance`), thread/atomic/
mapping intrinsics, and `Intrinsic::SystemCall` names outside the closed §6.9
host-ABI allowlist (other target system-call intrinsics stay rejected).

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
- Container sections (order fixed, tags 1..=8): header (magic, version,
  profile/ABI ids, flags), **section directory** (u32 count, then (tag u16,
  offset u32, len u32)), `FUNCTIONS` (1), `TYPES` (2), `CONSTS` (3), `STATICS`
  (4), `CODE` (5), `SUBSET` (6), `EXPORTS` (7, mandatory `(selector_id, func_idx,
  flags)` table with `is_view`/`allow_deposit` bits), `MANIFEST` (8, optional
  embedded manifest; deploy pipeline may attach it externally). `EXPORTS` is the
  runtime entry-point source of truth; the interpreter never trusts the manifest.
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
  targets are byte offsets into the function's code slice that must land on
  instruction boundaries with consistent operand-stack depth (checked by
  `vm-validate`; validated bytecode is a runtime precondition).
- Reserved for later: `Bulk`, `Vector`, coroutine instructions. Never reuse numbers.

## 7. Syscall ABI v1 (host boundary)

`SyscallHandler::ecall(id, args: &[u64], memory, gas, schedule) -> Result<u64, ErrorCode>`
is synchronous, borrowing ashen's host-boundary pattern, not its register ABI.
Stable numeric IDs in
`vm_spec::syscalls::v1`:

| ID | Name | Cost name (`gas-v1`) | Notes |
|---|---|---|---|
| 1 | `GAS_LEFT` | `gas_left` | returns remaining gas (oracle in MIR refinement) |
| 2 | `READ_CONTEXT` | `read_context` | field-selective mask `(mask, out_ptr, out_len)`; only selected host fields read |
| 3 | `STORAGE_READ` | `storage_read_warm` / `storage_read_cold` | warm/cold by host warm-set (absent reads never warm); whole-key `storage_read`; packed found/length result descriptor; charged on declared `key_len` + `out_len` + worst-case value bound |
| 4 | `STORAGE_WRITE` | `storage_write` | charged on declared `key_len + val_len` + worst-case evicted prior value bound |
| 5 | `STORAGE_SCAN_RANGE` | — (unsupported; 603) | deferred in v1: no prefix-scan host/index, no gas-v1 entry, returns `UnsupportedHostOperation` before charge/effect |
| 6 | `EMIT_LOG` | `emit_log` | topics (validated `topic_count * 32` input bytes) + declared data bytes; `topics_len == 0` = zero topics; buffered, flushed via `log_utf8` on success |
| 7 | `STORAGE_REMOVE` | `storage_remove` | delete key (arity 2 -> 0); prevents storage-stake key bloat |
| 8 | `KERNEL_CALL` | `kernel_call` | VM-internal synchronous cross-kernel call (arity 4): request buffer names pinned kernel hash + selector + static flag + input; output buffer receives child bytes; explicit host frame stack, no recursion, no NEAR receipt |

IDs 0 and `>= 64` reserved. The MIR-side bridge is the closed
`Intrinsic::SystemCall` allowlist in `mir-subset-v1.md` §6.9 (host-ABI names
lower 1:1 to IDs 1..=11; `report` maps to `EMIT_LOG` with empty topics
`(0, 0)`). Host-imposed 5xx/6xx limits are explicit `AllowedVmEscape` entries.
No NEAR `call`/`static_call`/`return`/`promise` syscalls in v1; `KERNEL_CALL`
requires the synchronous frame scheduler (otherwise 603), stays inside the
VM and creates no receipt. Storage warmth follows the full namespaced key
across frames (see `syscalls-v1.md` §§4.8, 6). Precompiles are
**not** syscalls in v1 (post-v1; ashen has `keccak256`, `sha2_256`, `blake3`,
`verify_sig`, …). The concrete host (NEAR) adapter maps `STORAGE_*` onto
protocol-88 `storage_read`/`storage_write`/`storage_remove` under the mandatory
guest namespace `0x01 || program_id || key` (whole-key, no `storage_get_range`)
and defers `STORAGE_SCAN_RANGE` (603, no schedule entry); it owns the
two-phase per-call cumulative storage-I/O and log budgets and hard length caps
(`ResourceLimits`, syscalls-v1 §3.4). In view mode `STORAGE_WRITE`/`STORAGE_REMOVE`
reject with `ReadOnlyMode` (503) and `READ_CONTEXT` rejects call-only fields
(predecessor, signer, attached_deposit) with `ContextFault` (600).

The executor charges opcode + predecode once. Inside `ecall`, the handler
validates arity, static argument shape, pointer ranges, caps and budget
availability, then charges dispatch + entry + declared-byte costs once before
any budget commit or host effect (syscalls-v1 §3). Syscall error statuses are in
the `ErrorCode` 4xx/5xx/6xx ranges (4xx from charging/gas, 5xx syscall faults,
6xx host faults).

## 8. Error/status codes (`vm-spec::ErrorCode`, `u32`)

- `0` `STATUS_OK` (i.e. `ErrorCode::Ok`)
- `1xx` validation (malformed container, bad opcode, subset violation, bad layout)
- `2xx` traps/aborts (`StackOverflow`, `HeapOverflow`, `UserAbort`, `TypeOverflow`,
  `TableOverflow`, `Unreachable`, division by zero/overflow in strict mode)
- `3xx` memory faults (out-of-region, unaligned where forbidden, bad address)
- `4xx` gas (`OutOfGas`, `GasScheduleMismatch`)
- `5xx` syscall faults (illegal ID, bad pointer argument, host error passthrough,
  `ReadOnlyMode` 503 = mutation in view mode)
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
  - **memory costs**: per-page warm/cold pricing (4096-byte logical pages), per-32B
    bulk costs `mem_copy_per_32b` (aggregate copies) and `mem_zero_per_32b`
    (ALLOC_STORAGE/CONSTRUCT/CALL-frame/load entry-frame zeroing) with
    `words32(bytes) = ceil(bytes/32)`, first-touch/dirty and `mem_init` over the
    canonical manifest-free container + STATICS copy charged before guest-memory
    copy. `ALLOC_STORAGE` pays the base plus per-page first-touch/dirty +
    `mem_zero_per_32b` (no warm-marking shortcut). *Not* literal page faults on
    Rattle blocks; page accounting is an overlay on the block/arena layout.
  - **syscall costs**: dispatch base 30 + per-syscall base + per-32B input/output,
  re-anchored 40–80× to NEAR host ratios for storage/log (`storage_read_warm`
  8000, `storage_read_cold` 24000, `storage_write` 32000, `storage_remove`
  12000, `emit_log` 6000; key bytes charged on read/write/remove; emit_log
  linear in declared topics-blob + data bytes). `STORAGE_SCAN_RANGE` has no
  schedule entry and returns `UnsupportedHostOperation` 603 in v1.
- Gas exhaustion traps `OutOfGas`; host reverts state; this maps to the refinement
  theorem's killed-run escape hatch (proof subject, not assumption).
- NEAR conversion (docs only, not in vm-gas): NEAR meters wasm instructions via
  `finite-wasm`; `1 Tgas ≈ 1 ms`, 1000 Tgas/chunk, 1 PGas/tx. The interpreter's own
  wasm gas is the outer budget; the VM's `gas-v1` accounting is the deterministic
  contract-visible budget. Pinned overhead is the deterministic affine bound
  `pinned_overhead = C_base + C_code * container_len + C_in * input_len` (plus
  fixed `memory_size`) covering State-mode `.rvm` storage reads, parse/walk,
  setup and terminal failed-charge work; `container_len` is raw length so an
  optional MANIFEST is covered by overhead while contract-visible `mem_init`
  uses canonical manifest-free length. Call bound
  `outer(call) <= pinned_overhead + k * vm_spent(call)`;
  `env::used_gas` never feeds `vm_budget`; view mode uses a pinned view ceiling.
  Document the mapping estimate and the 50–200× overhead.
- `STORAGE_READ`/`STORAGE_WRITE` charges include worst-case value/evicted-value
  bounds (`ResourceLimits::max_storage_value_bytes`), and per-call cumulative
  storage I/O is capped (`max_storage_io_bytes_per_call`, default 2 MiB) below
  NEAR protocol 88's 4,000,000-byte `RecordedStorageExceeded` receipt limit.

## 10. Manifest (`vm-spec::manifest::ContractDeployManifestV1`)

Mirrors ashen `crates/vm-elf-validate/src/manifest.rs` but for `.rvm`:

| Field | Type | Notes |
|---|---|---|
| `schema_version` | `u16` | 2 |
| `profile_id` | `String` | `"rattle-vm-v1"` |
| `rattle_commit` | `String` | 40-hex commit of the Rattle compiler that produced the MIR |
| `mir_encoding` | `u16` | Rattle MIR encoding version (bump when MIR pack format changes) |
| `abi_version` | `u16` | `CONTRACT_ABI_VERSION_V1` |
| `gas_schedule_id` | `String` | `"gas-v1"` |
| `translator_version` | `u16` | `TRANSLATOR_VERSION_V1` |
| `proof_status` | enum | `Unproven` (default), `VerifiedSource`, `VerifiedRuntime` |
| `allowed_axiom_profile` | enum | `Unspecified` (default; `Unproven` only), `Empty`, `SyscallsV1Pure`, `SyscallsV1` — the allowed `NAME.verdict.axioms` set |
| `axiom_manifest_hash` | `[u8; 32]` | blake3 of the canonical sorted `NAME.verdict.axioms` list; all-zero for `Unproven`; `Empty` must equal the pinned empty-list digest `vm_spec::manifest::AXIOM_MANIFEST_EMPTY_HASH_V1` |
| `mir_hash` | `[u8; 32]` | blake3 digest of the attested canonical MIR pack/spec; all-zero for `Unproven`, non-zero for `VerifiedSource`/`VerifiedRuntime` |
| `bytecode_hash` | `[u8; 32]` | `blake3(vm_validate::canonical_hash_parts(bytecode))`, the reconstructed manifest-less canonical container |
| `entry_points` | `Vec<u32>` | off-chain/registry **mirror** of the mandatory `.rvm` `EXPORTS` function indices; `vm-validate` rejects a mismatch; the interpreter never consults the manifest |

`proof_status` semantics:
- `Unproven` — nothing checked.
- `VerifiedSource` — Rattle checked MIR contracts/proofs for this source (the VM
  refinement theorem does **not** cover execution here).
- `VerifiedRuntime` — `VerifiedSource` **and** the VM refinement theorem covers
  this bytecode/profile/gas version. Not achievable in v1.

Axiom pinning: Rattle records every `extern`/foreign declaration as an unchecked
axiom (`NAME.verdict.axioms`), and a single false axiom voids all guarantees.
`VerifiedSource`/`VerifiedRuntime` manifests must declare
`allowed_axiom_profile`, a matching `axiom_manifest_hash`, and a non-zero
`mir_hash` (`Empty` must
equal the pinned blake3 digest of the empty sorted list; other profiles need a
non-zero digest); `Unproven` carries `Unspecified` and an all-zero hash. The
structural coupling is checked by `vm-spec::manifest::validate`; whether the
attested hash/profile match the real verdict is the attestation question
(Q5/Q10). See `docs/design/validation-and-manifest.md` §5.

## 11. Crate dependency DAG (must stay acyclic)

```
vm-types
  ▲
vm-spec        (deps: vm-types)
vm-memory      (deps: vm-types, vm-spec)
vm-gas         (deps: vm-types, vm-spec)
vm-syscalls    (deps: vm-types, vm-spec, vm-memory, vm-gas)
vm-exec-core   (deps: vm-types, vm-spec, vm-memory, vm-gas, vm-syscalls)
vm-interp      (deps: vm-types, vm-spec, vm-memory, vm-gas, vm-syscalls, vm-exec-core, vm-validate)
vm-validate    (deps: vm-spec, vm-types; #![no_std], shared with vm-interp for __vm_install)
vm-conformance (deps: vm-interp, vm-exec-core, vm-spec, vm-types, vm-memory, vm-gas, vm-syscalls, rattle-mir-lower; dev: serde_json, rattle-morpho-v2)
rattle-mir-lower (deps: vm-spec, vm-types; std)
rattle-near (deps: vm-interp, vm-exec-core, vm-syscalls, vm-memory, vm-gas, vm-spec, vm-types; no_std on wasm32, std tests; blake3 no_std-only for canonical bytecode_hash; dev: rattle-mir-lower)
rattle-deploy (deps: vm-spec, vm-validate, rattle-mir-lower, blake3; std off-chain tooling)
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
runtime, `rattle` CLI dependency (the lowerer reads a Rattle `verdict --mir`
`MirFile` — with `bodies` fallback only for non-generic programs — as an input
file and can shell out only in tools/tests).

## 14. Addenda accepted at doc review (folded in from design docs)

- **Deploy surface (Q5/Q10):** off-chain `vm-validate` remains the tooling path,
  and `vm-interp` now depends on `vm-validate` (re-exporting `validate_bytecode`)
  so the one-time `__vm_install` path runs the canonical validator on-chain before
  storing bytecode; zero per-step cost and no off-chain trust in State/Global
  modes. No attestor in v1. Manifest defaults to `Unproven`; `VerifiedSource`
  needs an attestation process that is not built yet.
- **Bytecode placement (Q3):** three modes — state mode for a multi-program
  interpreter contract (domain-separated contract storage), wasm data-section
  mode for small single-program contracts, and NEP-591 global-contract mode
  (interpreter deployed once by code hash; each vault account references it and
  stores only its `.rvm` in account-local state). Prioritize total host gas within the
  4 MiB Wasm deployment limit; include loading costs in benchmarks.
- **NEAR entry-point ABI:** separate `call` and `view` wasm entries; selector +
  argument bytes resolve a `selector_id` in the mandatory `.rvm` `EXPORTS` table
  `(selector_id, func_idx, is_view, allow_deposit)`. `manifest.entry_points` is a
  validated mirror; the interpreter never trusts it. Optional `__vm_validate` /
  `__vm_install` and `__vm_program_info`. In `view` mode: pinned view ceiling
  budget (never `prepaid_gas`), `STORAGE_WRITE`/`STORAGE_REMOVE` reject with
  `ReadOnlyMode` (503), masked `READ_CONTEXT` rejects call-only fields. Entry
  points are `EXPORTS` data, not one wasm export per MIR function.
- **Guest call stack (Q9):** iterative interpreter with an explicit VM call-frame
  stack in linear memory; deterministic `StackOverflow` abort at a
  `ResourceLimits` depth — guest calls never use wasm call recursion.
- **Syscall IDs:** IDs 1–8 are fresh assignments for rattle-vm (not ashen's
  numeric values); `STORAGE_REMOVE` (7) was added for key/storage-stake hygiene;
  `KERNEL_CALL` (8) adds synchronous VM-internal kernel dispatch with no NEAR
  receipt;
  ashen's table is reference only.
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
  checked `NULL_PAGE_BYTES_V1 (64 KiB) + align_wasm(max_bytecode_bytes) +
  max_heap_bytes + max_storage_bytes + max_stack_bytes <=
  min(max_memory_bytes, NEAR_INITIAL_MEMORY_BYTES_V1, 0x8000_0000)`. The
  container cap conservatively bounds ReadOnly too (statics live inside the
  container); the bytecode container itself is not guest-mapped. `layout_fits_for(
  readonly_bytes)` uses the actual wasm-page-aligned ReadOnly extent plus the
  reserved null page; zero page size or any overflow fails. Validation and
  interpreter load enforce this complete layout check before allocation →
  `MalformedContainer` (100) (security-review J.4); the loader separately
  rejects `bytecode_len > max_bytecode_bytes`. Logical page 0 is `Null`
  (unmapped, `3xx` fault); max addressable guest byte is `0x7FFF_FFFF`.
- **Call envelope:** the wasm call takes `(program_id, selector_id, args)`;
  `selector_id` resolves in the `.rvm` `EXPORTS` table (never a raw function
  index) and `program_id` is all-zero for an embedded (data-section) program,
  otherwise required in state mode. `EXPORTS` selector ids are strictly
  increasing and unique; `func_idx`, `is_view`, `allow_deposit` are enforced.
- **Storage namespacing:** the host adapter owns hard-coded domain prefixes:
  `0x00 || program_id || key` for control/bytecode/manifest records and
  `0x01 || program_id || guest_key` for guest `STORAGE_*`; guest keys can never
  read/overwrite `.rvm` bytes, manifests or another program's namespace. See
  `docs/design/abi-and-lifecycle.md` §9. Exports: `__vm_validate` (dry-run) and
  `__vm_install` (stores) are distinct.
- **`report` intrinsic:** lowers to `EMIT_LOG` (the only observation channel;
  pin this line in `docs/design/mir-subset-v1.md`).
- **On-chain validation (Q5):** the full canonical validator is compiled into
  the contract path (`vm-interp` depends on `vm-validate`; `__vm_install` calls
  `validate_bytecode`) and runs once per program before storage, closing the gap
  for State/Global modes without per-step cost. The interpreter remains hard
  against arbitrary input bytes (no panics/OOB/uninitialized reads).
- **Additional v1 limits/pricing rules** (see `docs/design/abi-and-lifecycle.md`
  §14 for proposed values): `MAX_CALL_ARGS_BYTES_V1`, `MAX_RETURN_BYTES_V1`,
  `MAX_CALL_REQUEST_BYTES_V1`, `MAX_MANIFEST_BYTES_V1`, `MAX_GUEST_KEY_BYTES_V1`,
  `MAX_GUEST_VALUE_BYTES_V1`, `MAX_SCAN_OUT_BYTES_V1`,
  `MAX_PROJECTIONS_PER_PLACE_V1`, `MAX_SWITCH_ENTRIES_V1`,
  `MAX_SWITCH_TOTAL_KEYS_V1`,
  `MAX_EXPORTS_V1`, `MAX_STORAGE_KEY_BYTES_V1`,
  `MAX_STORAGE_VALUE_BYTES_V1`, `MAX_STORAGE_IO_BYTES_PER_CALL_V1` (2 MiB),
  `NULL_PAGE_BYTES_V1` / `MAX_GUEST_ADDR_V1` (0x7FFF_FFFF); load-time `mem_init`
  (1 cycle/byte over canonical manifest-free container length + statics, plus
  `words32(entry_frame_bytes) * mem_zero_per_32b`, charged at program load before
  guest-memory copy, `gas-v1` §3.4); every opcode costs at least 1; syscall
  byte charging uses declared input/output lengths plus worst-case storage
  value/eviction bounds and key bytes, never returned byte counts; no refunds in
  v1 and `GasMeter::refund` is test-only; `STORAGE_SCAN_RANGE` is unsupported
  (603, no gas entry); `STORAGE_REMOVE` is present (`val_len
  == 0` is still a value, not delete); zero-size-access, null-page and
  `ADDRESS_OF` rules are pinned in `docs/design/bytecode-v1.md` §6.1–§6.3 and
  `docs/design/memory-model.md` §3.
- **Charge grouping:** checked opcode + predecode arithmetic precedes one charge;
  precondition checks follow. Every multi-range instruction (`STORE`, aggregate
  `LOAD`/`SET_LOCAL`, `CONSTRUCT`, `EXTRACT`, aggregate `CALL`/`RETURN`) combines
  source/destination overlays plus `mem_copy_per_32b`/`mem_zero_per_32b` in one
  second charge before marking/copying; shared pages warm/dirty once. Failed
  charges leave the meter unchanged; prior successful charges remain visible on
  traps.
- **Logical frame size:** `align_up(local_bytes + temp_bytes + max_stack * 8, 8)`
  is reserved in guest Stack even when operand slots physically live in Vecs.
- **Registry metadata policy (`rattle-near`):** for an existing program ID,
  reject any non-identical manifest or partial/corrupted slot (`705
  InstallRejected`), and under `OpenDeposit` reject duplicate installs as well.
  The canonical bytecode hash excludes MANIFEST and does not authenticate its
  entry mapping or proof metadata. Install policy defaults to `OwnerOnly`
  (contract self) and supports `OpenDeposit` requiring attached deposit >=
  NEAR storage rent plus per-program runtime storage-stake tracking under
  `0x00 || program_id || 0x03`.
- **Synchronous kernel composition:** in-receipt kernel calls stay synchronous inside one NEAR receipt and buffered `HostChangeSetV1`; guest-to-guest dispatch uses `SYSCALL KERNEL_CALL` (ID 8) with an explicit host frame stack (no recursion, no NEAR receipt). Shared design: `docs/design/kernel-composition.md`; implementation lives in `crates/rattle-near/src/kernels.rs` and `crates/rattle-near/src/near_host.rs`.
- **Doc location:** the open-questions doc is `docs/open-questions.md`.
