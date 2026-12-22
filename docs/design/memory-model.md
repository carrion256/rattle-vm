# Memory model — rattle-vm v1

> **Status:** design, frozen for the v1 skeleton; consistent with
> `docs/design/CONVENTIONS.md` §3–§4 and `docs/design/bytecode-v1.md` §1/§4/§6.
> Code: `crates/vm-memory/src/lib.rs`. Gas overlay costs:
> `docs/gas-schedules/gas-v1.md` and `docs/design/gas-v1.md`.
>
> Sources cited inline: `rattle: path` is the anthropics/rattle checkout
> (commit `3237c149`); `ashen: path` is the user's reference RV64 VM checkout
> (not vendored); external facts carry a URL.

---

## 1. One 32-bit linear memory

The VM executes a single-threaded MIR subset with
`pointer_size = bits32`, `endianness = little_endian`, `page_size = 65536`,
`has_threads = false`, `has_thread_locals = false`, `has_mapping = false`,
`has_system_calls = true` bounded by the closed host-ABI allowlist
(`docs/design/CONVENTIONS.md` §3;
`rattle: logic/semantics/language/src/Target.antt`). Guest addresses are
`vm_types::GuestAddr = u32`. All slots are 64-bit words; a pointer/reference
is stored zero-extended in the low 32 bits of a slot
(`crates/vm-types/src/lib.rs` `Value`; `docs/design/bytecode-v1.md` §1).

There is **one** linear guest memory — the wasm32 linear memory — of
`LinearMemory::len()` virtual bytes, initialized to zero, addressed `0 .. len`.
`LinearMemory::new(size)` uses the default `ResourceLimits`;
`new_with_limits(size, limits)` clamps `size` down to
`limits.max_memory_bytes` (default **64 MiB**, `NEAR_INITIAL_MEMORY_BYTES_V1`)
so a hostile `u32::MAX` request cannot allocate 4 GiB. Backing 4 KiB chunks are
materialized lazily on first write; unmaterialized pages read as zero and cost
no startup work or gas (no eager `mapped_size` allocation). `len()` is the
clamped virtual byte length. **The first wasm page `[0, 0x10000)` (64 KiB) is
reserved as `PageRegion::Null` (unmapped)** so null pointers and small null
offsets fault with `OutOfRegion` (300) and `Option<&T>` niche invariants hold.
The bytecode container is **not** mapped into guest memory (there is no
`Executable` region); `ReadOnly.base = NULL_PAGE_BYTES_V1 = 0x1_0000`. The
maximum addressable guest byte is `0x7FFF_FFFF` (`vm_spec::limits::MAX_GUEST_ADDR_V1`
/ `i32::MAX`, exclusive end `0x8000_0000`), avoiding signed `isize`
pointer-offset wraparound on 32-bit targets; accesses beyond that fault
`BadAddress` (302).

All scalar accesses are little-endian (`read_u16/u32/u64`,
`write_u16/u32/u64` use `from_le_bytes`/`to_le_bytes`), matching the
container encoding (CONVENTIONS §2) and the target endianness.

---

## 2. Regions, order, alignment and size arithmetic

### 2.1 Region order and permissions

Memory is partitioned into five `PageRegion`s, in this fixed order and
page-aligned (CONVENTIONS §4; `crates/vm-memory/src/lib.rs` `PageRegion`):

| Region | Contents | Guest read | Guest write | Notes |
| --- | --- | --- | --- | --- |
| `Null` | reserved first wasm page `[0, 0x10000)` | no | no | unmapped; nonzero access faults `OutOfRegion` (300) |
| `ReadOnly` | static initializers / rodata / constant pool image | yes | no | writing → `AccessViolation` (304) |
| `Heap` | dynamic bump arena (`BumpArena`) | yes | yes | no guest allocation opcode/syscall in v1 |
| `StorageStack` | strict LIFO `ShadowStackArena` for `WithStorage` blocks | yes | yes | guest blocks live here |
| `Stack` | VM call frames: aggregate locals, temp blocks, logical reservation | **no** | **no** | VM-internal only; guest `LOAD`/`STORE`/syscall accesses reject it (304/501) |

`PageRegion` has no `Guard` variant (unlike ashen's five-region enum,
`ashen: crates/vm-memory/src/lib.rs` `PageRegion`). Internal VM copy paths
(`GET_LOCAL`/`SET_LOCAL`/`CONSTRUCT`/`EXTRACT`/`VARIANT_OF`/`CALL`/`RETURN`
and aggregate `STORE` source reads) use `internal_*` accessors and may touch
`Stack`; guest `Place` accesses may read `ReadOnly`/`Heap`/`StorageStack`
and write `Heap`/`StorageStack` only.

The region table is **page-granular** on the 4 KiB logical pricing page, stored
as sorted contiguous `RegionSpan` descriptors so single-region containment is
O(1): `set_region(addr, len, region)` requires both `addr` and `len` to be
multiples of 4096 (else `BadAddress` 302) and assigns those pages; `page_region(
addr)` returns `None` outside `[0, len)`. New memory starts with every page in
`Heap`; the interpreter/loader calls `set_region` for `Null`, `Heap`,
`StorageStack`, `Stack`, and finally `ReadOnly`. Because assignments are
page-aligned, no two regions can share a logical page and a base can never be
misaligned by an odd remainder.

Region bases are computed deterministically by the loader:

```text
NULL_PAGE_BYTES_V1 = 65536 (one wasm page, unmapped)
align64k(x) = ceil(x / 65536) * 65536
Null [0, 65536)                                   // unmapped
ReadOnly.base   = 65536
ReadOnly.size   = align64k(statics_total_bytes)
Heap.base       = ReadOnly.base + ReadOnly.size
usable          = round_down(caller_memory_size, 4096)
remaining       = usable - Heap.base                 // reject if negative
Stack.size      = round_down(min(limits.max_stack_bytes, remaining), 4096)   // reserve first
StorageStack.size = round_down(min(limits.max_storage_bytes, remaining - Stack.size), 4096)
Heap.size       = round_down(min(limits.max_heap_bytes, remaining - Stack.size - StorageStack.size), 4096)
StorageStack.base = Heap.base + Heap.size
Stack.base      = StorageStack.base + StorageStack.size
mapped_size     = Stack.base + Stack.size           // <= 0x8000_0000
```

Because `[0, 65536)` is `Null` (unmapped), guest address 0 and small null field
offsets are never valid mapped addresses: a nonzero `LOAD`/`STORE` there faults
`OutOfRegion` (300), catching null dereferences and preserving non-null
reference niches. `ADDRESS_OF` itself only computes the address/projection
arithmetic (no access check); the fault occurs on the next nonzero memory access.

`vm-interp::compute_layout` implements this algorithm. `caller_memory_size` is
rounded down to a `LOGICAL_PAGE_BYTES_V1` multiple at the top, and every region
size is rounded down to a logical page, so all five regions are page-aligned and
page-disjoint even for arbitrary caller totals/custom limits. The layout no
longer depends on `container_image_bytes` / optional embedded `MANIFEST` bytes,
so the same `bytecode_hash` yields identical region bases and guest addresses.
The caller's unused tail beyond `stack_limit` is unmapped; backing chunks are
allocated lazily (§1). Guest addresses are chosen by this layout (and by the
deterministic arenas, §4); Rattle proofs quantify over every allowed placement,
so an implementation-chosen deterministic placement is sound and need not match
the reference interpreter (`rattle: logic/semantics/README.md`: "The machine
picks addresses, so a proof has to cover every placement").

### 2.2 Limits from `vm_spec::limits::ResourceLimits` and NEAR arithmetic

Defaults in `crates/vm-spec/src/limits.rs` (`ResourceLimits::default_limits()`,
also asserted by its tests):

| Field / constant | Default | Bytes | Logical 4 KiB pages | wasm 64 KiB pages |
| --- | ---: | ---: | ---: | ---: |
| `max_memory_bytes` (default `NEAR_INITIAL_MEMORY_BYTES_V1`, ceiling `NEAR_MAX_MEMORY_BYTES_V1`) | 64 MiB | 67,108,864 | 16,384 | 1,024 |
| `max_wasm_code_bytes` (`NEAR_MAX_WASM_CODE_BYTES_V1`) | 4 MiB | 4,194,304 | — | — |
| `max_bytecode_bytes` (`MAX_BYTECODE_BYTES_V1`) | 1 MiB | 1,048,576 | 256 | 16 |
| `max_stack_bytes` (`MAX_STACK_BYTES_V1`) | 1 MiB | 1,048,576 | 256 | 16 |
| `max_heap_bytes` (`MAX_HEAP_BYTES_V1`) | 32 MiB | 33,554,432 | 8,192 | 512 |
| `max_storage_bytes` (`MAX_STORAGE_BYTES_V1`) | 1 MiB | 1,048,576 | 256 | 16 |
| `max_frames` (`MAX_FRAMES_V1`) | 1024 | — | — | — |
| `max_locals_per_function` | 4096 | — | — | — |
| `max_stack_slots_per_frame` | 16384 | — | — | — |
| `max_storage_depth_per_frame` | 64 | — | — | — |
| `logical_page_bytes` (`LOGICAL_PAGE_BYTES_V1`) | 4096 | — | 1 page | 1/16 page |
| `wasm_page_bytes` (`WASM_PAGE_BYTES_V1`) | 65536 | — | 16 pages | 1 page |
| `NULL_PAGE_BYTES_V1` | 65,536 B | 65,536 | 16 | 1 |
| `max_log_bytes_per_call` (`MAX_LOG_BYTES_PER_CALL_V1`) | 64 KiB | 65,536 | 16 | 1 |
| `max_storage_key_bytes` (`MAX_STORAGE_KEY_BYTES_V1`) | 1024 B | 1,024 | — | — |
| `max_storage_value_bytes` (`MAX_STORAGE_VALUE_BYTES_V1`) | 64 KiB | 65,536 | — | — |
| `max_storage_io_bytes_per_call` (`MAX_STORAGE_IO_BYTES_PER_CALL_V1`) | 2 MiB | 2,097,152 | — | — |
| `max_exports` (`MAX_EXPORTS_V1`) | 256 | — | — | — |
| `MAX_SWITCH_ENTRIES_V1` | 4096 | — | — | — |
| `MAX_SWITCH_TOTAL_KEYS_V1` | 1024 per function | — | — | — |
| `MAX_GUEST_ADDR_V1` / addressable bytes | `0x7FFF_FFFF` / `0x8000_0000` | 2 GiB | — | — |

Arithmetic checks (all exact):

- NEAR normalizes linear memory to **initial 1024 wasm pages = 64 MiB =
  67,108,864 bytes** and **max 2048 wasm pages = 128 MiB = 134,217,728
  bytes**, with 64 KiB (`65,536`) pages and **one** memory
  (`docs/research/near-constraints.md`; Nomicon
  `https://nomicon.io/RuntimeSpec/Preparation`). `vm_spec::MAX_MEMORY_PAGES_V1
  = NEAR_MAX_MEMORY_BYTES_V1 / WASM_PAGE_BYTES_V1 = 134,217,728 / 65,536 =
  2048` (asserted in `crates/vm-spec/src/lib.rs` tests). The default budget is
  capped at the 64 MiB initial normalization so interpreter `Vec`s, `.rvm`
  buffers and the wasm shadow stack always retain headroom inside NEAR's 128
  MiB ceiling.
- A 4 KiB logical page is `65536 / 4096 = 16` logical pages per wasm page;
  total logical pages at the 64 MiB default = `1024 * 16 = 16,384 =
  ResourceLimits::default().max_logical_pages()`.
- Worst-case region sum with the defaults:
  - `Null` = 64 KiB (first wasm page);
  - `ReadOnly` ≤ statics bytes contained in the 1 MiB container, wasm-page
    rounded to `≤ 1 MiB` (validator checks statics fit `ReadOnly`,
    bytecode-v1 §3.6);
  - `Heap` = 32 MiB;
  - `StorageStack` = 1 MiB;
  - `Stack` = 1 MiB.
  - Total ≤ `64 KiB + 1 + 32 + 1 + 1 = 35 MiB + 64 KiB = 36,765,696 bytes`
    (`8,976` logical pages, `561` wasm pages), far below the 2 GiB address
    ceiling (`MAX_GUEST_ADDRESSABLE_BYTES_V1`). The bytecode container is not
    guest-mapped.
- That fits **inside NEAR's 64 MiB initial memory** with headroom
  `30,343,168 bytes = 7,408 logical pages = 463 wasm pages` for interpreter
  metadata/scratch; it also fits the 128 MiB max with ~93 MiB headroom.
  `ResourceLimits::fits_near_v1()` checks `max_memory_bytes <=
  NEAR_INITIAL_MEMORY_BYTES_V1` (64 MiB), `max_wasm_code_bytes <= 4 MiB`, each
  of bytecode/stack/heap/storage ≤ `max_memory_bytes`, non-zero frames/widths,
  and `layout_fits()`: checked `region_sum = NULL_PAGE_BYTES_V1 + align_wasm(
  readonly) + max_heap_bytes + max_storage_bytes + max_stack_bytes` must be
  ≤ `min(max_memory_bytes, NEAR_INITIAL_MEMORY_BYTES_V1, 0x8000_0000)`, and
  the leaf budget `region_sum + max_stack_bytes + 4 * max_bytecode_bytes +
  NEAR_LEAF_FIXED_OVERHEAD_BYTES_V1` (the extra Stack-sized slab bound, Program/
  `.rvm` copies, 1 MiB fixed metadata and 128 KiB wasm shadow stack) must be
  ≤ `NEAR_MAX_MEMORY_BYTES_V1` (128 MiB); zero page size or any overflow
  rejects. Custom limits near 128 MiB without that headroom are rejected. Validation and load use `layout_fits_for(
  readonly_bytes)` with the actual static extent before guest allocation
  (`MalformedContainer` 100); the loader separately rejects
  `bytecode_len > max_bytecode_bytes`.
- Interpreter wasm code budget: NEAR caps contract code at 4 MiB
  (`4,194,304` bytes) and instrumented code at 16 MiB; the project target is
  `< ~300 KB wasm` (CONVENTIONS §14, `docs/research/near-constraints.md`).

NEAR memory-normalization limits are from the Nomicon "Contract Preparation"
page (`https://nomicon.io/RuntimeSpec/Preparation`, checked Dec 2026) and the
protocol-88 / nearcore-2.14.0 snapshot in `docs/research/near-constraints.md`:
one memory, one table, 64 KiB pages, no SIMD/threads/memory64/multi-value,
imports only from module `env`. The wasm memory is one contiguous range; the
logical 4 KiB pages are an accounting overlay inside it (§7), not wasm pages.

---

## 3. Addressing, bounds checks and fault codes

`vm-memory` implements the mechanical checks; `vm-exec-core` resolves places
and checks type alignment from `TYPES` (bytecode-v1 §6.1). Error codes are
from `crates/vm-spec/src/error.rs`:

| Condition | ErrorCode | Code |
| --- | --- | ---: |
| address/length arithmetic exceeds the address ceiling (`end > 0x8000_0000` / signed-offset wrap) | `BadAddress` | 302 |
| nonzero access in the reserved `Null` page or at/past memory end (no byte at `addr`) | `OutOfRegion` | 300 |
| access starts inside memory but extends past `len()` or crosses region end | `OutOfBounds` | 303 |
| guest write to `ReadOnly`, or guest `Place`/syscall access to `Stack` | `AccessViolation` | 304 (syscalls map to `501`) |
| not aligned to `TYPES[ty].align` (when place not marked `Unaligned`) | `UnalignedAccess` | 301 (checked in exec-core) |

`LinearMemory::checked_range` applies that order for nonzero accesses:
ceiling overflow (`BadAddress`), then start/end against `virtual_len`
(`OutOfRegion`/`OutOfBounds`). `check_range` then enforces O(1) single-region
containment via the `RegionSpan` table: crossing a region end is `OutOfBounds`
(303), `Null` is `OutOfRegion` (300), and permissions split into VM-internal
(`Stack` readable/writable by `internal_*` only) vs guest-addressable
(`ReadOnly`/`Heap`/`StorageStack` readable, `Heap`/`StorageStack` writable;
`Stack` denied). A zero-length memory-API access performs no memory access and
never faults (empty slice; warm/dirty bits untouched). `LOAD`/`STORE` of a
zero-size final type likewise skip alignment, region, bounds, and permission
checks and the page-overlay charge, but place evaluation still checks the
pointer slot (`> u32::MAX` → `BadAddress`) and projection arithmetic in `u64`
(overflow → `BadAddress`) even when the final size is 0. Nonzero `LOAD`/`STORE`
checks run alignment → region start → region end → permission; guest `Place`
reads/writes reject `Stack` with `AccessViolation` (304); aggregate copy paths
that target a frame temp block or aggregate local use the internal accessors,
and aggregate `STORE` source reads may use `Stack`. `ADDRESS_OF` performs
place projections and the 32-bit overflow check only (`OutOfBounds`/`BadAddress`),
returning the computed address even if unaligned or unmapped; the next nonzero
access applies these checks. Syscall buffer validation is stricter than the
memory API for `len == 0`: `vm-syscalls` requires `ptr == 0` or a mapped
guest-appropriate region even when the declared length is zero
(`docs/design/syscalls-v1.md` §2).

Loader ordering: `copy_into` enforces write permission, so static bytes are
copied while those pages are still the default `Heap`, then `set_region` marks
`ReadOnly` (after `Null`, `Heap`, `StorageStack`, `Stack` bounds). The
bytecode container stays in host memory. `copy_into`/`zero_range` never touch
warm/dirty bits, so the bitvectors are all-zero at instruction 0 (hard loader
invariant): the `ReadOnly` copy leaves its pages cold, and any entry-frame
zeroing is charged through `mem_init`/`mem_zero_per_32b`, not the overlay.
`copy_into` is also usable by host syscall adapters writing into guest
memory; it must not bypass permissions.

---

## 4. Rattle blocks → heap arena and `WithStorage`

Rattle MIR's memory is **blocks, not pages** (`rattle:
logic/semantics/README.md`; CONVENTIONS §4). An allocation is a contiguous
range of bytes; a pointer reaches only the allocation/block it came from.
The target has `has_mapping = false`, so the guest cannot call
`map_pages`/`unmap_pages` (intrinsics rejected by the subset gate,
CONVENTIONS §5; `SUBSET` flag bit 6 must be 0, `vm_spec::bytecode::SUBSET_FLAG_MAPPING`).
Rattle's heap library is built on `map_pages` (`rattle:
library/heap/src/alloc.rt`), so the v1 runtime provides only lexical
`WithStorage` memory in the `StorageStack` region (strict LIFO
`ShadowStackArena`; `docs/research/feasibility-brief.md` "Stdlib";
`docs/design/architecture.md` §4). Those libraries may use `MaybeUninit`,
`Addr`/`WithAddr`, or `Bulk`, which the v1 subset gate rejects; the supported
guest arena is a dedicated `WithStorage`-backed slab (e.g. `[u64; N]`) passed
by `&`/`&mut` within its lexical scope rather than unmodified
`library/bump`/`library/arena`, and `Bulk` stays post-v1 (`mir-subset-v1` §15).
The separate dynamic `Heap` region/`BumpArena` has **no guest-reachable
allocation path in v1**; see §4.2.

### 4.1 One block = one contiguous heap range

- The `Heap` region is a bump arena for **dynamic allocations** starting at
  `Heap.base` (4 KiB-aligned) with capacity `limits.max_heap_bytes` (32 MiB
  default). `BumpArena` in `vm-memory` is the helper: `new(base, limit)`,
  `alloc(size, align)` (align power-of-two; rounds cursor up, returns the block
  address), `mark()` and `restore(mark)`. Exhaustion returns `HeapOverflow`
  (201); bad alignment/address-ceiling overflow returns `BadAddress` (302).
  Blocks are zero-filled by the caller; `BumpArena` itself does not write bytes.
  No v1 opcode or syscall allocates from `Heap` (`STATICS` are read-only, no
  `HEAP_ALLOC`/sbrk); the arena is host-side/future space.
- Each MIR `WithStorage(Local, Ty, body)` statement (`rattle:
  compiler/mir/src/body.rt` `WithStorage`) allocates fresh stack-scoped
  storage: per `rattle: compiler/interpreter/src/denotation/frame.rt`, "Its
  storage is freed however it is left." It uses a **strict LIFO
  `ShadowStackArena` in the dedicated `StorageStack` region**, separate from
  the dynamic `Heap` bump arena: `ALLOC_STORAGE` pushes one entry,
  `FREE_STORAGE` pops the top and restores the exact previous cursor (including
  alignment padding). Lowering `WithStorage` onto the monotonic heap bump
  pointer would leak on every loop iteration and turn a bounded `#[total]` loop
  into `HeapOverflow`; the separate shadow stack keeps loop memory bounded.
  Validator LIFO balance checking on all paths is enforced by
  `vm-validate/src/code.rs` (underflow or join mismatch `BadCode` 116,
  observed depth > `max_storage_depth` `BadFunctionTable` 110).
- `ALLOC_STORAGE ty, local`: size = `TYPES[ty].size`, alignment =
  `TYPES[ty].align`; pushes on the `ShadowStackArena` (depth cap
  `max_storage_depth`, overflow `StackOverflow` 200); stores the block address
  (`u32` zero-extended) into the local slot; **zeroes the block via
  `LinearMemory::zero_range`** so stale bytes are never observable; traps
  `HeapOverflow` 201 if the arena limit is exceeded.
- `FREE_STORAGE`: pops the most recent shadow-stack block and restores the
  exact previous cursor. Every exit path (`FREE_STORAGE`, `Exit` crossing the
  body, `RETURN`, trap) leaves the shadow-stack depth restored to the frame's
  entry depth; `Interpreter::step`/`run` unwind both arenas with
  `VmState::unwind_trap` on any trap.
- Each call frame records its StorageStack mark `(cursor, depth)` at `CALL`
  entry; on `RETURN` or any trap the frame truncates the shadow stack to that
  depth and restores the cursor, freeing every `WithStorage` block the frame
  allocated (including blocks left by a trap/abort/out-of-gas;
  `docs/design/bytecode-v1.md` §4.2/§8.4). The separate `heap_mark` restores
  only the dynamic `Heap` arena.
- A single guest block may span multiple logical pricing pages (§7); page
  bookkeeping is an overlay on the block area, never a block boundary.

### 4.2 Guest allocator blocks (v1 scope)

v1 provides **only lexical `WithStorage` storage** in `StorageStack`: a
`WithStorage` block is one contiguous zero-filled range, valid until the body
or frame exits, and guest library allocators (e.g. slab/bump/arena logic) run
inside a single `[u8; N]` `WithStorage` buffer passed down by `&mut` within
that scope. "One MIR block = one contiguous region of the guest heap" still
holds for these blocks. With `has_mapping = false` there is no page remapping
and no lazy commit; contracts can rely on deterministic addresses relative to
`StorageStack.base` (the arena's placement is the VM's; proofs cover every
placement). There is no `HEAP_ALLOC`/`sbrk` opcode or syscall in v1,
`STATICS` are read-only, and `RETURN`/trap restores the frame's shadow-stack
mark, so the dynamic `Heap` `BumpArena` is not guest-reachable. Adding dynamic
guest allocation later requires a new opcode/syscall, a separate non-LIFO
lifetime rule, gas pricing, and proof obligations; until then guest libraries
must allocate inside `WithStorage` (or use host storage syscalls) and no
guest block can outlive its lexical scope.

---

## 5. Locals, aggregates and VM frames in `Stack`

Guest frame storage/reservations live in `Stack`, which is **VM-internal
only**: guest `Place` accesses and syscall buffers reject `Stack`
(`AccessViolation` 304 / syscall `501`), and only VM aggregate-value copy paths
(`GET_LOCAL`/`SET_LOCAL`/`CONSTRUCT`/`EXTRACT`/`VARIANT_OF`/`CALL`/`RETURN`
and aggregate `STORE` source reads) may touch it via the internal accessors.
The iterative interpreter keeps frame metadata, scalar locals and operand slots
in owned Vecs, never using wasm call recursion (interpreter §3–§4). Logical
frame layout (all spans multiples of 8; aligned bases required):

```text
frame_base
+0                       local storage, local_bytes bytes
                         local i at frame_base + local.offset (8-aligned)
+local_bytes             temp block, temp_bytes bytes (8-aligned)
+local_bytes+temp_bytes  logical operand-stack reservation, max_stack * 8 bytes
frame_bytes = local_bytes + temp_bytes + max_stack * 8
```

- Scalar/Unit locals reserve 8 logical bytes in the frame budget; current
  values physically live in `VmState::locals` / `Frame::locals` Vecs and are
  never guest-addressable. Aggregate locals have `align_up(TYPES[ty].size, 8)`
  bytes; `GET_LOCAL` of an aggregate pushes the storage address (`u32`);
  `SET_LOCAL` copies `TYPES[ty].size` bytes from the popped pointer into the
  local's storage using the internal accessors (overlap-safe; self-copy
  preserves bytes but still pays the overlay and `mem_copy_per_32b`).
- `temp_bytes` holds the single aggregate temporary block for `CONSTRUCT`,
  aggregate `EXTRACT`, aggregate `LOAD`, and aggregate-returning `CALL`
  marshalling (MIR rvalues do not nest, so at most one temporary is live per
  statement; bytecode-v1 §4.3). `CALL` allocates the callee frame at the
  current stack top; `RETURN` pops it. Exceeding `limits.max_stack_bytes`
  or `limits.max_frames` traps `StackOverflow` (200). **All frame bytes
  (locals/temp/operand reservation) are re-zeroed on frame entry via the
  internal zero-range path** (`LinearMemory::internal_zero_range`), not only
  at instruction 0, so reused Stack pages from prior calls/blocks never expose
  stale bytes; operand slots living in Vecs are also initialized to 0.
  Entry-frame zeroing is priced at load as `mem_zero_per_32b *
  words32(entry_frame_bytes)`; `CALL` charges the same rate for callee
  `frame_bytes_for` zeroing plus the Stack page overlay (first-touch + dirty)
  and marks those pages warm/dirty. CALL, aggregate-return copying, arena
  restoration and `stack_top` reclamation are implemented and tested
  (interpreter §4).
- Aggregate bytes are little-endian and laid out per `TYPES`; padding bytes
  are zero when constructed, and aggregate copies preserve all `size` bytes
  (bytecode-v1 §3.4/§6.6). Type alignment (`TYPES[ty].align` ≤ 8) is checked
  by `vm-exec-core` against the actual address; frame offsets and the temp
  block are 8-aligned, so valid aggregate addresses satisfy alignment by
  construction.
- A frame's stack bytes are reclaimed on return; pointers into a popped
  frame or a freed `WithStorage` block are not valid after the scope ends
  (Rattle semantics: "A pointer reaches only the allocation, or block, that
  it came from", `rattle: logic/semantics/README.md`). The VM does not track
  liveness or per-block provenance at runtime (no per-block header, no bounds
  table): accesses are checked against region bounds, alignment and permissions
  only, so arithmetic from one block into another inside the same region is not
  trapped dynamically. This is deliberate (`open-questions.md` Q2): the
  refinement theorem relies on proved MIR lifetime discipline, and `Unproven`
  programs get no block-safety guarantee. Adding runtime block tracking would
  charge every access and make the fixed allocator part of guest-visible faults.

---

## 6. Warm/cold/first-touch/dirty bookkeeping (the overlay)

`LinearMemory` tracks two bit vectors over **logical 4 KiB pricing pages**:

- `logical_page(addr) = addr / 4096` (`vm_spec::LOGICAL_PAGE_BYTES_V1`,
  independent of wasm's 64 KiB page and of any MIR block/region boundary).
  Memory of `len` bytes has `ceil(len / 4096)` logical pages; bit `p` lives
  in word `p / 64` at offset `p % 64` (`page_count()`, `is_warm`, `mark_warm`,
  `is_dirty`, `mark_dirty` in `crates/vm-memory/src/lib.rs`).
- Page indices outside `[0, page_count())` query as `false` and marks are
  ignored (never panic).
- The accessors (`read_*`, `write_*`, `slice`, `internal_*`,
  `check_read`, `check_write`, `copy_into`, `zero_range`) are pure with
  respect to warm/dirty state. `vm-memory` exposes **pure cost previews**
  `preview_read`/`preview_write` and `preview_copy_records_with`, which
  validate the range(s) and return `AccessRecord { is_cold,
  crosses_page_boundary, newly_touched_pages, newly_dirty_pages }` **without
  mutating** bits. The execution call sites in `vm-exec-core` query the preview
  **before** a memory touch, charge `vm-gas`, then record/mark; a failed charge
  leaves memory and bits untouched. A faulting access (3xx) flips no bits and
  mutates no bytes. `vm-memory` does not depend on `vm-gas` (DAG §2). Scalar
  `LOAD`/`STORE`, aggregate `LOAD`/`STORE`, and aggregate `SET_LOCAL`
  validate their ranges and combine source/destination overlays plus
  `mem_copy_per_32b` in one charge before marking/copying; `CONSTRUCT`/
  `EXTRACT`/`VARIANT_OF`/`VARIANT_AT`/`CALL`/`RETURN`/`ALLOC_STORAGE`/
  `FREE_STORAGE` are integrated through the same preview-then-charge path
  (`vm-exec-core/src/lib.rs`).
  Warm/dirty bitvectors are all-zero at instruction 0; loader `copy_into` and
  entry-frame zeroing leave them zero (entry zeroing is priced through
  `mem_init`/`mem_zero_per_32b`, not the overlay).
- This mirrors `ashen: crates/vm-memory/src/lib.rs`, where `slice`/`load` and
  `analyze_access`/`record_read`/`record_write` are separate too, but with
  the v1 overlay semantics below.

**The overlay never changes observable behavior.** No access is refused
because a logical page is cold, no `Guard` region exists, and page boundaries
do not add alignment requirements (alignment comes only from `TYPES`).
"First touch" is a **gas event**, not a trap; the schedule item keeps ashen's
name `page_fault_first_touch` (50) for parity, but in rattle-vm it is a
pricing charge with no fault semantics (CONVENTIONS §4; `docs/design/ashen-alignment.md`
§2 "Literal 4 KiB page faults").

Charging summary (exact rules and ordering in `docs/design/gas-v1.md` §4;
numbers in `docs/gas-schedules/gas-v1.md`):

- Warm/cold load base per access range, region class: `Stack`/`ReadOnly`
  = warm 2 / cold 6 (`load_warm_stack_rodata_aligned`,
  `load_cold_stack_rodata`); `Heap`/`StorageStack` = warm 4 / cold 10
  (`load_warm_heap_data`, `load_cold_heap_data`). `is_cold` is true when any
  logical page in the range was cold before the access.
- Store base: **any Stack store, warm or cold, has base `store_warm_stack` 2**
  (there is no separate cold-stack store entry; coldness/cleanliness add the
  per-page first-touch/dirty charges below). Writes to `ReadOnly` fault
  `AccessViolation` (`304`), so no rodata store rate exists. Heap/StorageStack
  stores are warm 6 / cold 12 (`store_warm_heap_data`,
  `store_cold_heap_data`).
- A single contiguous access crossing a 4 KiB boundary (start page ≠ end
  page) adds `page_boundary_cross_penalty` 4 once.
- Each newly touched cold page adds `page_fault_first_touch` 50 once and
  becomes warm.
- A write to a clean page adds `dirty_page_first_write` 10 once and becomes
  dirty (dirty implies warm).
- `ALLOC_STORAGE` pays `alloc_storage` 50 as an allocation base, plus
  `mem_zero_per_32b * words32(size)` for the zero-fill, plus the normal per-page
  overlay over its logical pages (`page_fault_first_touch` 50 for each cold
  page and `dirty_page_first_write` 10 for each clean page), marking them warm
  and dirty. There is no flat-50 / `mark_range_warm` shortcut; a 32 MiB
  allocation pays ~1.54M cycles. Cold logical pages touched by ordinary
  `LOAD`/`STORE` also pay `page_fault_first_touch`.
- `predecode_per_byte` 1 is charged per instruction encoding byte at dispatch
  (no decode cache in v1); it pays for decoding work and covers long `SWITCH`
  entry tables. `SWITCH` is a flattened fixed 12-byte `(key, target)` table so
  its encoded length is O(1) before charge.
- `mem_copy_per_32b` (2/word) prices aggregate copies (`LOAD`, `STORE`,
  `SET_LOCAL`, `CONSTRUCT` fields, `EXTRACT`, `CALL` params, `RETURN`
  copy-out) and `mem_zero_per_32b` (1/word) prices zero-fills (`ALLOC_STORAGE`,
  `CONSTRUCT` temp block, `CALL` frame zeroing, load-time entry-frame zeroing).
  `CALL` frame zeroing also charges/marks the Stack page overlay (first-touch +
  dirty); `RETURN` aggregate copy-out charges `mem_copy_per_32b` plus combined
  overlay. Every multi-range instruction charges once over the union of its
  source reads and destination writes before marking/copying.

All of this is derived solely from the deterministic access trace and the
fixed region/arena layout: no wall-clock, no wasm-gas, no allocator
nondeterminism. Two runs with the same bytecode, input and host trace consume
identical `gas-v1` gas and touch identical pages.

---

## 7. Why literal ashen page faults are NOT copied

`ashen: crates/vm-memory/src/lib.rs` is a page-based memory model: its
`PageRegion` includes `Guard`; a `page_regions` table maps 4 KiB pages;
`slice`/`load` enforce permissions per page; `record_read`/`record_write`
return `AccessViolation` on guard/read-only pages and `analyze_access`
reports coldness/crossing for gas pricing. The gas schedule prices warm/cold
page faults (`ashen: docs/gas-schedules/gas-v1.json`
`page_fault_first_touch` 50, `dirty_page_first_write` 10, etc.).

Rattle MIR has **blocks, not pages**. Its memory semantics allocates
contiguous blocks and lets the machine pick addresses (`rattle:
logic/semantics/README.md`), and `map_pages` exists only because the x86
target has mapping (`Target.has_mapping`; our target sets it `false`,
CONVENTIONS §3). Copying page faults literally would:

1. introduce a failure mode (`fault on first touch`, guard-page faults) that
   the MIR semantics and its proofs do not have — violating the requirement
   that the VM's accounting "add nothing observable"
   (`docs/design/trust-model.md` §4.1);
2. change observable behavior based on page boundaries that are a VM pricing
   artifact, not a MIR concept;
3. require block layouts to be page-aligned and page-separated, constraining
   aggregate/local placement (Stack frames pack locals at 8-byte alignment,
   not 4 KiB).

So rattle-vm keeps **only the prices and the warm/cold/dirty bit vectors** as
a pricing overlay (`CONVENTIONS.md` §4; `docs/design/ashen-alignment.md` §2):
same numeric costs where meaning transfers, no faults, no guard pages, no
page-derived alignment, and no behavioral dependence on the page table.
`ALLOC_STORAGE` (50) supplies the block-granular analogue of a first-touch
page fault; `page_fault_first_touch` remains available for cold logical page
touches, as a charge only.

---

## 8. Pointer provenance note

MIR's semantics says "each byte of a pointer carries its provenance" and
"there is no aliasing model, so references are just pointers that aren't
null" (`rattle: logic/semantics/README.md`). Provenance is observable only
through the pointer-observing intrinsics `addr`, `with_addr`,
`with_exposed_provenance`, `expose_provenance`, `offset` and `distance`.

The v1 subset gate rejects **all** of those intrinsics, plus
`FunctionPointer`, `CFunctionPointer`, `TablePointer`, `ThreadLocalPointer`,
and pointer/`usize` casts (`docs/design/CONVENTIONS.md` §5; bytecode-v1 §5.6:
casts are `Int`-only; bytecode-v1 §7 rvalue table). Therefore:

- pointers/references are plain `u32` guest addresses stored zero-extended in
  64-bit slots (`crates/vm-types/src/lib.rs` `Value`);
- no runtime provenance tags or checks exist;
- place evaluation (`Field`/`Element`/`Further`/`Unaligned`, bytecode-v1
  §6.1) uses checked 32-bit address arithmetic (overflow → `BadAddress` 302)
  and `Element` bounds checks against `TYPES` (`OutOfBounds` 303);
- `map_pages`/`unmap_pages` and pointer-int casts are rejected
  (`SUBSET_FLAG_MAPPING` bit 6 must be 0; `SUBSET` has flags 0,
  `pointer_bits = 32`, `page_size = 65536`, bytecode-v1 §3.8);
- `has_mapping = false` means there are no unmapped holes inside a block,
  and no `Guard` region (§2.1, §7).

A proof of the refinement theorem can therefore treat pointers as 32-bit
integers in `[0, len)` with the region/block lifetime discipline of MIR;
when the subset grows to allow pointer-observing intrinsics, provenance and
mapping must return to the model in the same change (CONVENTIONS §5 rule of
thumb).

---

## 9. NEAR limits recap (with sources)

Snapshot protocol 88 / nearcore 2.14.0; captured in
`docs/research/near-constraints.md`:

- **WASM validation** (Nomicon "Contract Preparation",
  `https://nomicon.io/RuntimeSpec/Preparation`, checked Dec 2026): one
  memory, one table; no SIMD, threads, tail calls, multiple memories,
  memory64, multi-value, exception handling; imports only function imports
  from module `env`; code ≤ 4 MiB (4,194,304 bytes), instrumented ≤ 16 MiB
  (16,777,216 bytes); memory normalized to **64 MiB initial (1024 × 64 KiB
  pages) and 128 MiB max (2048 × 64 KiB pages)**. Since protocol 84,
  Wasmtime/Winch enables **bulk memory** (`memory.copy`/`memory.fill`, metered
  linearly by finite-wasm) and reference types; those are wasm-level
  implementation costs our `mem_copy_per_32b`/`mem_zero_per_32b` terms price
  against.
- **Gas** (`https://docs.near.org/protocol/transactions/gas`): 1 Tgas ≈ 1 ms
  of compute; 1000 Tgas per chunk cap; 1 PGas (1000 Tgas) per transaction;
  metering via `finite-wasm` basic-block instrumentation (protocol 84+); outer
  budget exhaustion stops the call with a gas-exhaustion host error
  (`GasExceeded` / `GasLimitExceeded`); `MemoryAccessViolation` is the
  consensus stack-height limit (`max_stack_height = 262_144` bytes), not gas
  exhaustion. Since
  protocol 84 Wasmtime/Winch replaced NearVM; median per-call ~500 µs p50,
  ~20 ms p99 (nearone blog, 2026-07-01, "Replacing NEAR's Contract VM with
  Wasmtime").
- **Consequences for this memory model**: guest address space is 32-bit,
  bounded by `ResourceLimits::default().max_memory_bytes` = 64 MiB
  (`NEAR_INITIAL_MEMORY_BYTES_V1`; NEAR's hard ceiling remains 128 MiB), and
  our worst-case 35 MiB + 64 KiB region sum fits the 64 MiB initial memory with
  ~28.9 MiB headroom (§2.2). Backing 4 KiB chunks are lazy so startup does not
  zero a mapped-size `Vec`. The interpreter wasm is `no_std`, one memory, one
  table, lean (< ~300 KiB target), and the 4 KiB logical pricing pages are a
  bookkeeping overlay inside the single memory. The outer wasm gas is a hard
  ceiling; the inner `gas-v1` meter is the deterministic contract-visible
  budget (`docs/design/gas-v1.md` §5).
- **Wasm stack height**: NEAR's `max_stack_height = 262,144` bytes (256 KiB)
  traps with `MemoryAccessViolation` when entering a wasm function would
  exceed it; that trap is not gas exhaustion. rustc's
  `wasm32-unknown-unknown` default shadow stack is 1 MiB, which cannot fit this
  budget, so the NEAR cdylib wrapper build must set
  `-C link-arg=-zstack-size=131072` (or 65536) and Phase 0 must measure the
  remaining margin for `vm-interp` (Q9; `docs/design/architecture.md` §5).

---

## 10. Crate API notes and tests

`crates/vm-memory/src/lib.rs` implements:

- `PageRegion { Null, ReadOnly, Heap, StorageStack, Stack }`;
- `LinearMemory::{new, new_with_limits, len, limits, set_region, page_region,
  read_u8/u16/u32/u64, write_u8/u16/u32/u64, slice, read_bytes, check_read,
  check_write, copy_into, zero_range, logical_page, is_warm, mark_warm,
  is_dirty, mark_dirty}`; VM-internal `internal_*` variants (`internal_slice`,
  `internal_copy_into`, `internal_zero_range`, `internal_read_*`,
  `internal_preview_*`, `internal_record_*`) and `preview_copy_records_with`
  for mixed guest/internal aggregate copies;
- optional `BumpArena`, `ShadowStackArena`, `AccessRecord`, `record_read`,
  `record_write`, `mark_range_warm`, `page_count`, `is_empty`,
  `PageRegion::{allows_read, allows_write, guest_allows_read,
  guest_allows_write, is_null, is_read_only}`.

Deterministic fault mapping: `BadAddress` 302 (32-bit overflow/unaligned
`set_region`), `OutOfRegion` 300 (start past end or `Null`), `OutOfBounds`
303 (range extends past end or crosses a region end), `AccessViolation` 304
(write to `ReadOnly`, or guest access to `Stack`), `HeapOverflow` 201
(arena exhaustion).

In-crate tests cover lazy chunk materialization/clamping to limits, page-aligned
region assignment and guest/internal permissions, little-endian scalar access,
all `3xx` fault codes and huge lengths (no panics), slices/copy, warm/dirty
bit vectors across 64-bit word boundaries and out-of-range pages,
`record_read`/`record_write` cold/boundary/dirty reports (including no marking
on faults), `ShadowStackArena` LIFO/reclamation, and `BumpArena`
alignment/overflow.

References: `crates/vm-spec/src/limits.rs`, `crates/vm-spec/src/error.rs`,
`crates/vm-spec/src/bytecode.rs` (`SUBSET_FLAG_MAPPING`,
`SUBSET_PAGE_SIZE_V1`), `crates/vm-types/src/lib.rs`,
`ashen: crates/vm-memory/src/lib.rs`, `rattle:
logic/semantics/README.md`, `rattle: compiler/mir/src/body.rt`,
`rattle: compiler/interpreter/src/denotation/frame.rt`,
`docs/research/near-constraints.md`, `docs/design/trust-model.md`.
