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
`has_system_calls = false` (`docs/design/CONVENTIONS.md` §3;
`rattle: logic/semantics/language/src/Target.antt`). Guest addresses are
`vm_types::GuestAddr = u32`. All slots are 64-bit words; a pointer/reference
is stored zero-extended in the low 32 bits of a slot
(`crates/vm-types/src/lib.rs` `Value`; `docs/design/bytecode-v1.md` §1).

There is **one** linear guest memory — the wasm32 linear memory — of
`LinearMemory::len()` bytes, initialized to zero, addressed `0 .. len`.
`LinearMemory::new(size)` uses the default `ResourceLimits`;
`new_with_limits(size, limits)` clamps `size` down to
`limits.max_memory_bytes` (default 128 MiB) so a hostile `u32::MAX` request
cannot allocate 4 GiB. `len()` is the clamped byte length. There are no holes
or guard pages in v1: unaddressed ranges simply do not exist (access beyond
`len()` is a `3xx` memory fault; see §4).

All scalar accesses are little-endian (`read_u16/u32/u64`,
`write_u16/u32/u64` use `from_le_bytes`/`to_le_bytes`), matching the
container encoding (CONVENTIONS §2) and the target endianness.

---

## 2. Regions, order, alignment and size arithmetic

### 2.1 Region order and permissions

Memory is partitioned into four `PageRegion`s, in this fixed order and
page-aligned (CONVENTIONS §4; `crates/vm-memory/src/lib.rs` `PageRegion`):

| Region | Contents | Read | Write | Notes |
| --- | --- | --- | --- | --- |
| `Executable` | `.rvm` bytecode image (loaded container/metadata image) | yes | no | writing → `AccessViolation` (304) |
| `ReadOnly` | static initializers / rodata / constant pool image | yes | no | writing → `AccessViolation` (304) |
| `Heap` | arena/bump blocks: guest allocations and `WithStorage` blocks | yes | yes | `ALLOC_STORAGE` target |
| `Stack` | VM call frames: locals/temp blocks and logical operand-slot reservation | yes | yes | frame storage (bytecode-v1 §4.2) |

`PageRegion` has no `Guard` variant (unlike ashen's five-region enum,
`ashen: crates/vm-memory/src/lib.rs` `PageRegion`): every byte inside
`[0, len)` belongs to one of the four regions and is readable; only
`Executable`/`ReadOnly` reject writes.

The region table is **page-granular** on the 4 KiB logical pricing page:
`set_region(addr, len, region)` assigns every logical page intersecting
`[addr, len)`; `page_region(addr)` returns the region of `addr / 4096` or
`None` outside memory. New memory starts with every page in `Heap`; the
interpreter/loader calls `set_region` to mark `Executable`, `ReadOnly`,
`Heap`, `Stack` in the order above. Because the table is page-granular,
region boundaries in v1 are expected to be 4 KiB-aligned (if two region
assignments share a logical page, the later call wins — deterministic but a
layout bug).

Region bases are computed deterministically by the loader:

```text
align64k(x) = ceil(x / 65536) * 65536
Executable.base = 0
Executable.size = align64k(container_image_bytes)
ReadOnly.base   = Executable.size
ReadOnly.size   = align64k(statics_total_bytes)
Heap.base      = ReadOnly.base + ReadOnly.size
remaining      = caller_memory_size - Heap.base       // reject if negative
Stack.size     = min(limits.max_stack_bytes, remaining) // reserve stack first
Heap.size      = min(limits.max_heap_bytes, remaining - Stack.size)
Stack.base     = Heap.base + Heap.size
mapped_size    = Stack.base + Stack.size
```

Because `Executable.base = 0`, guest address 0 is mapped to the first byte of
the bytecode image; it is a mapped readable address, not a null pointer. An
aligned `LOAD` at 0 reads bytecode bytes (allowed), while a `STORE` at 0 traps
`AccessViolation` (304) through the normal `Executable` region permission check
(not `OutOfRegion`/`BadAddress`).

`vm-interp::compute_layout` implements this algorithm. Backing storage is
allocated only through `mapped_size` (`stack_limit`); the caller's unused tail
is unmapped. `set_region` assigns the four ranges. Executable/ReadOnly are
64 KiB-rounded; heap/stack sizes use the supplied remainder without additional
rounding. Default sizes give aligned bases; arbitrary caller totals can give a
non-page-aligned Stack base, so page-granular boundary isolation for those
layouts remains an integration obligation. Guest addresses are chosen by
this layout (and by the deterministic bump arena, §5); Rattle proofs quantify
over every allowed placement, so an implementation-chosen deterministic
placement is sound and need not match the reference interpreter
(`rattle: logic/semantics/README.md`: "The machine picks addresses, so a proof
has to cover every placement").

### 2.2 Limits from `vm_spec::limits::ResourceLimits` and NEAR arithmetic

Defaults in `crates/vm-spec/src/limits.rs` (`ResourceLimits::default_limits()`,
also asserted by its tests):

| Field / constant | Default | Bytes | Logical 4 KiB pages | wasm 64 KiB pages |
| --- | ---: | ---: | ---: | ---: |
| `max_memory_bytes` (`NEAR_MAX_MEMORY_BYTES_V1`) | 128 MiB | 134,217,728 | 32,768 | 2,048 |
| `max_wasm_code_bytes` (`NEAR_MAX_WASM_CODE_BYTES_V1`) | 4 MiB | 4,194,304 | — | — |
| `max_bytecode_bytes` (`MAX_BYTECODE_BYTES_V1`) | 1 MiB | 1,048,576 | 256 | 16 |
| `max_stack_bytes` (`MAX_STACK_BYTES_V1`) | 1 MiB | 1,048,576 | 256 | 16 |
| `max_heap_bytes` (`MAX_HEAP_BYTES_V1`) | 32 MiB | 33,554,432 | 8,192 | 512 |
| `max_frames` (`MAX_FRAMES_V1`) | 1024 | — | — | — |
| `max_locals_per_function` | 4096 | — | — | — |
| `max_stack_slots_per_frame` | 16384 | — | — | — |
| `max_storage_depth_per_frame` | 64 | — | — | — |
| `logical_page_bytes` (`LOGICAL_PAGE_BYTES_V1`) | 4096 | — | 1 page | 1/16 page |
| `wasm_page_bytes` (`WASM_PAGE_BYTES_V1`) | 65536 | — | 16 pages | 1 page |
| `max_log_bytes_per_call` (`MAX_LOG_BYTES_PER_CALL_V1`) | 64 KiB | 65,536 | 16 | 1 |

Arithmetic checks (all exact):

- NEAR normalizes linear memory to **initial 1024 wasm pages = 64 MiB =
  67,108,864 bytes** and **max 2048 wasm pages = 128 MiB = 134,217,728
  bytes**, with 64 KiB (`65,536`) pages and **one** memory
  (`docs/research/near-constraints.md`; Nomicon
  `https://nomicon.io/RuntimeSpec/Preparation`). `vm_spec::MAX_MEMORY_PAGES_V1
  = NEAR_MAX_MEMORY_BYTES_V1 / WASM_PAGE_BYTES_V1 = 134,217,728 / 65,536 =
  2048` (asserted in `crates/vm-spec/src/lib.rs` tests).
- A 4 KiB logical page is `65536 / 4096 = 16` logical pages per wasm page;
  total logical pages at the NEAR max = `2048 * 16 = 32,768 =
  ResourceLimits::default().max_logical_pages() = 134,217,728 / 4096`.
- Worst-case region sum with the defaults:
  - `Executable` ≤ `max_bytecode_bytes` = 1 MiB (the `.rvm` container is capped
    at 1 MiB; `MAX_BYTECODE_BYTES_V1`);
  - `ReadOnly` ≤ statics bytes contained in that container ≤ 1 MiB (the
    `STATICS` section is inside the 1 MiB container; validator checks it fits
    `ReadOnly`, bytecode-v1 §3.6);
  - `Heap` = 32 MiB;
  - `Stack` = 1 MiB.
  - Total ≤ `1 + 1 + 32 + 1 = 35 MiB = 36,700,160 bytes = 8,960 logical pages
    = 560 wasm pages`.
- That fits **inside NEAR's 64 MiB initial memory** with headroom
  `64 - 35 = 29 MiB = 30,408,704 bytes = 7,424 logical pages = 464 wasm pages`
  for interpreter metadata/scratch; it also fits the 128 MiB max with
  `128 - 35 = 93 MiB = 97,517,568 bytes = 1,488 wasm pages` headroom.
  `ResourceLimits::fits_near_v1()` additionally checks `max_memory_bytes <=
  128 MiB`, `max_wasm_code_bytes <= 4 MiB`, each of bytecode/stack/heap ≤
  `max_memory_bytes`, and non-zero frames/widths. Its `layout_fits()` checks
  the complete four-region sum with checked arithmetic, including ReadOnly
  (conservatively bounded by the container cap) and wasm-page alignment of
  Executable/ReadOnly; alignment or sum overflow rejects. Validation and load
  use `layout_fits_for` with actual container/static extents before guest
  allocation (`MalformedContainer` 100).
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
| address/length arithmetic overflows 32-bit guest space (access range end > 2^32) | `BadAddress` | 302 |
| start address at or past memory end (no byte at `addr`) | `OutOfRegion` | 300 |
| access starts inside memory but extends past `len()` | `OutOfBounds` | 303 |
| write to `Executable`/`ReadOnly` | `AccessViolation` | 304 |
| not aligned to `TYPES[ty].align` (when place not marked `Unaligned`) | `UnalignedAccess` | 301 (checked in exec-core) |

`LinearMemory::checked_range` applies that order for nonzero accesses:
32-bit overflow (`BadAddress`), then region start (`OutOfRegion`), then end
(`OutOfBounds`). A zero-length access performs no memory access and never
faults: the pointer is not checked against memory or regions, an empty slice
is returned, warm/dirty bits are untouched, and `slice_mut`/`copy_into` do not
check write permission. `LOAD`/`STORE` of a zero-size final type likewise skip
alignment, region, bounds, and permission checks and the page-overlay charge,
but place evaluation still checks the pointer slot (`> u32::MAX` →
`BadAddress`) and projection arithmetic in `u64` (overflow → `BadAddress`) even
when the final size is 0. Nonzero `LOAD`/`STORE` checks run alignment → region
start → region end → permission; `slice_mut`/`copy_into`/`write_*` then check
write permission over every logical page in the range (`AccessViolation`); all
regions permit reads. `ADDRESS_OF` performs place projections and the 32-bit
overflow check only (`OutOfBounds`/`BadAddress`), returning the computed
address even if unaligned or unmapped; the next nonzero access applies these
checks.

Loader ordering: `copy_into` enforces write permission, so the `.rvm` image
and static bytes are copied while pages are still the default `Heap`, then
`set_region` marks `Executable`/`ReadOnly` (and `Heap`/`Stack` bounds).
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
library/heap/src/alloc.rt`), so the v1 runtime replaces it with deterministic
bump/arena allocation over the `Heap` region (the closest in-tree building
blocks are `rattle: library/bump` and `rattle: library/arena`;
`docs/research/feasibility-brief.md` "Stdlib"; `docs/design/architecture.md`
§4).

### 4.1 One block = one contiguous heap range

- The `Heap` region is a bump arena starting at `Heap.base` (4 KiB-aligned)
  with capacity `limits.max_heap_bytes` (32 MiB default). `BumpArena` in
  `vm-memory` is an optional helper: `new(base, limit)`, `alloc(size, align)`
  (align power-of-two; rounds cursor up, returns the block address), `mark()`
  and `restore(mark)`. Exhaustion returns `HeapOverflow` (201); bad
  alignment/32-bit overflow returns `BadAddress` (302). Blocks are
  zero-filled by the caller (`ALLOC_STORAGE`/`CONSTRUCT`/allocator);
  `BumpArena` itself does not write bytes.
- Each MIR `WithStorage(Local, Ty, body)` statement (`rattle:
  compiler/mir/src/body.rt` `WithStorage`) allocates fresh stack-scoped
  storage for the body: per `rattle:
  compiler/interpreter/src/denotation/frame.rt`, "Its storage is freed
  however it is left." The lowerer emits `ALLOC_STORAGE ty, local` before the
  body and `FREE_STORAGE` at the end and before any `Exit` leaving the body
  (`docs/design/bytecode-v1.md` §4.4, §8.4).
- `ALLOC_STORAGE ty, local`: size = `TYPES[ty].size`, alignment =
  `TYPES[ty].align`; pushes the previous arena mark onto the frame's storage
  mark stack (capacity `max_storage_depth`, overflow `StackOverflow` 200);
  stores the block address (`u32` zero-extended) into the local slot; zeroes
  the block; traps `HeapOverflow` 201 if it exceeds `limits.max_heap_bytes`.
- `FREE_STORAGE`: pops the most recent mark and restores the arena cursor
  (LIFO; nested `WithStorage` bodies nest). Validator LIFO/balance checking
  on all paths is required but unimplemented.
- Each call frame records `heap_mark = arena.mark()` at `CALL` entry; on
  `RETURN` or any trap the frame's `heap_mark` restores the arena, freeing
  every block the frame allocated (including `WithStorage` blocks left by a
  trap/abort/out-of-gas; `docs/design/bytecode-v1.md` §4.2/§8.4).
- A single guest block may span multiple logical pricing pages (§7); page
  bookkeeping is an overlay on the block area, never a block boundary.

### 4.2 Guest allocator blocks

Guest code (compiled Rattle runtime) allocates ordinary heap blocks from the
same `Heap` arena; "one MIR block = one contiguous region of the guest heap".
With `has_mapping = false` there is no page remapping and no lazy commit;
contracts can rely on deterministic addresses relative to `Heap.base` (the
first-fit/bump choice is the VM's; proofs cover every placement). No
non-LIFO freeing is required by the v1 MIR subset: lifetimes are lexical
(`WithStorage`/frames) and the arena resets marks at frame exit. If a richer
allocator is used by guest libraries it is still bounded by the 32 MiB
`Heap` cap; exhaustion traps `HeapOverflow` (201).

---

## 5. Locals, aggregates and VM frames in `Stack`

Guest frame storage/reservations live in `Stack`; the iterative interpreter
keeps frame metadata, scalar locals and operand slots in owned Vecs, never
using wasm call recursion (interpreter §3–§4). Logical frame layout (all spans
multiples of 8; aligned bases required):

```text
frame_base
+0                       local storage, local_bytes bytes
                         local i at frame_base + local.offset (8-aligned)
+local_bytes             temp block, temp_bytes bytes (8-aligned)
+local_bytes+temp_bytes  logical operand-stack reservation, max_stack * 8 bytes
frame_bytes = local_bytes + temp_bytes + max_stack * 8
```

- Scalar/Unit locals reserve 8 guest bytes; current values physically live in
  `VmState::locals` / `Frame::locals` Vecs.
  Aggregate locals have `align_up(TYPES[ty].size, 8)` bytes; `GET_LOCAL` of
  an aggregate pushes the storage address (`u32`); `SET_LOCAL` copies
  `TYPES[ty].size` bytes from the popped pointer into the local's storage
  (overlap-safe; self-copy preserves bytes but still pays the overlay).
- `temp_bytes` holds the single aggregate temporary block for `CONSTRUCT`,
  aggregate `EXTRACT`, aggregate `LOAD`, and aggregate-returning `CALL`
  marshalling (MIR rvalues do not nest, so at most one temporary is live per
  statement; bytecode-v1 §4.3). `CALL` allocates the callee frame at the
  current stack top; `RETURN` pops it. Exceeding `limits.max_stack_bytes`
  or `limits.max_frames` traps `StackOverflow` (200). All locals are zeroed
  on frame entry (deterministic). This is the required call protocol, not a
  completion claim: CALL, aggregate-return copying, arena restoration and
  `stack_top` reclamation remain unfinished (interpreter §4).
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
  liveness at runtime; the refinement theorem relies on proved MIR lifetime
  discipline.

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
- The accessors (`read_*`, `write_*`, `slice`, `slice_mut`, `copy_into`) are
  pure with respect to warm/dirty state. The execution call sites in
  `vm-exec-core` check `is_warm`/`is_dirty` **before** a guest memory touch
  to price the `gas-v1` overlay, then call `mark_warm`/`mark_dirty` (or use
  the optional `record_read`/`record_write` helpers, which validate the range
  and return `AccessRecord { is_cold, crosses_page_boundary,
  newly_touched_pages, newly_dirty_pages }`). A faulting access (3xx) flips
  no bits. Aggregate `SET_LOCAL` now validates both ranges and combines the
  read/write overlay in one charge before marking/copying; other memory/call
  opcode stubs still owe integration (`vm-exec-core/src/lib.rs`).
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

- Warm/cold load base per access range, region class: `Stack`/`ReadOnly`/
  `Executable` = warm 2 / cold 6 (`load_warm_stack_rodata_aligned`,
  `load_cold_stack_rodata`); `Heap` = warm 4 / cold 10
  (`load_warm_heap_data`, `load_cold_heap_data`). `is_cold` is true when any
  logical page in the range was cold before the access.
- Store base: stack/rodata `store_warm_stack` 2; heap warm 6 / cold 12
  (`store_warm_heap_data`, `store_cold_heap_data`).
- A single contiguous access crossing a 4 KiB boundary (start page ≠ end
  page) adds `page_boundary_cross_penalty` 4 once.
- Each newly touched cold page adds `page_fault_first_touch` 50 once and
  becomes warm.
- A write to a clean page adds `dirty_page_first_write` 10 once and becomes
  dirty (dirty implies warm).
- `ALLOC_STORAGE` pays `alloc_storage` 50, the `WithStorage` block first-touch
  analogue of ashen's page fault cost; the reference charge point treats that
  as the block's first touch and marks the block's pages warm
  (`mark_range_warm`), so `page_fault_first_touch` is not charged a second
  time for the same block. Cold logical pages touched by ordinary `LOAD`/
  `STORE` (e.g. first use of a `ReadOnly` static page or a fresh `Stack`
  region page) pay `page_fault_first_touch`.
- `predecode_per_byte` 1 is charged per instruction encoding byte at dispatch
  (no decode cache in v1); it pays for decoding work and covers long `SWITCH`
  key tables.
- Frame setup/teardown (zeroing locals, pushing/popping frames) is covered by
  the `call`/`return` opcode costs and does not levy the page overlay.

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
  pages) and 128 MiB max (2048 × 64 KiB pages)**.
- **Gas** (`https://docs.near.org/protocol/transactions/gas`): 1 Tgas ≈ 1 ms
  of compute; 1000 Tgas per chunk cap; 1 PGas (1000 Tgas) per transaction;
  metering via `finite-wasm` basic-block instrumentation (protocol 84+); a
  budget overrun stops the contract with `MemoryAccessViolation`. Since
  protocol 84 Wasmtime/Winch replaced NearVM; median per-call ~500 µs p50,
  ~20 ms p99 (nearone blog, 2026-07-01, "Replacing NEAR's Contract VM with
  Wasmtime").
- **Consequences for this memory model**: guest address space is 32-bit,
  bounded by `max_memory_bytes` = 128 MiB (`ResourceLimits::default`), and our
  worst-case 35 MiB region sum fits the 64 MiB initial memory with 29 MiB
  headroom (§2.2). The interpreter wasm is `no_std`, one memory, one table,
  lean (< ~300 KiB target), and the 4 KiB logical pricing pages are a
  bookkeeping overlay inside the single memory. The outer wasm gas is a hard
  ceiling; the inner `gas-v1` meter is the deterministic contract-visible
  budget (`docs/design/gas-v1.md` §5).

---

## 10. Crate API notes and tests

`crates/vm-memory/src/lib.rs` implements:

- `PageRegion { Executable, ReadOnly, Heap, Stack }`;
- `LinearMemory::{new, new_with_limits, len, limits, set_region, page_region,
  read_u8/u16/u32/u64, write_u8/u16/u32/u64, slice, slice_mut, copy_into,
  logical_page, is_warm, mark_warm, is_dirty, mark_dirty}`;
- optional `BumpArena`, `AccessRecord`, `record_read`, `record_write`,
  `mark_range_warm`, `page_count`, `is_empty`, `PageRegion::{allows_read,
  allows_write, is_read_only}`.

Deterministic fault mapping: `BadAddress` 302 (32-bit overflow), `OutOfRegion`
300 (start past end), `OutOfBounds` 303 (range extends past end),
`AccessViolation` 304 (write to read-only/executable), `HeapOverflow` 201
(arena exhaustion).

In-crate tests cover zero-fill/clamping to limits, page-granular region
assignment and permissions, little-endian scalar access, all `3xx` fault
codes and huge lengths (no panics), slices/copy, warm/dirty bit vectors across
64-bit word boundaries and out-of-range pages, `record_read`/`record_write`
cold/boundary/dirty reports (including no marking on faults), and `BumpArena`
alignment/LIFO/overflow.

References: `crates/vm-spec/src/limits.rs`, `crates/vm-spec/src/error.rs`,
`crates/vm-spec/src/bytecode.rs` (`SUBSET_FLAG_MAPPING`,
`SUBSET_PAGE_SIZE_V1`), `crates/vm-types/src/lib.rs`,
`ashen: crates/vm-memory/src/lib.rs`, `rattle:
logic/semantics/README.md`, `rattle: compiler/mir/src/body.rt`,
`rattle: compiler/interpreter/src/denotation/frame.rt`,
`docs/research/near-constraints.md`, `docs/design/trust-model.md`.
