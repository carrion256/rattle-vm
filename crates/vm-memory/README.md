# vm-memory

Single linear guest memory for **rattle-vm v1** (`#![no_std]`,
`#![forbid(unsafe_code)]`, deps: `vm-types`, `vm-spec`). Design authority:
`docs/design/memory-model.md`, `docs/design/CONVENTIONS.md` §4,
`docs/design/bytecode-v1.md` §4.

## What this crate guarantees

- Guest addresses are 32-bit (`vm_types::GuestAddr`); one byte array of
  `len()` bytes, zero-initialized, clamped to
  `ResourceLimits::max_memory_bytes` (default 128 MiB) in `new_with_limits`.
- Regions are page-granular (`Executable`, `ReadOnly`, `Heap`, `Stack`) and
  tracked per **logical pricing page** of 4096 bytes
  (`vm_spec::LOGICAL_PAGE_BYTES_V1`). New pages default to `Heap`. All regions
  are readable; `Heap` and `Stack` are writable (`Executable`/`ReadOnly`
  writes → `AccessViolation` 304).
- All accesses are bounds- and permission-checked, returning `3xx`
  `vm_spec::ErrorCode`s (`OutOfRegion` 300, `BadAddress` 302, `OutOfBounds`
  303, `AccessViolation` 304). Scalar reads/writes are little-endian. A
  zero-length access performs no memory access and never faults: the address
  is not validated against memory/regions (it may be arbitrary, at/past
  `len()`), and no bytes or warm/dirty bits are touched.
- Warm/dirty state is two bit vectors indexed by logical page
  (`logical_page(addr) = addr / 4096`). They are **pricing bookkeeping only**:
  the overlay never changes whether an access succeeds (no guard pages, no
  faults, no extra alignment constraints).

## API (fixed surface)

```text
PageRegion { Executable, ReadOnly, Heap, Stack }
LinearMemory::new(size) -> Self
LinearMemory::new_with_limits(size, limits) -> Self
len() -> usize ; limits() -> ResourceLimits
set_region(addr, len, region) -> Result<(), ErrorCode>
page_region(addr) -> Option<PageRegion>
read_u8/u16/u32/u64(addr) -> Result<_, ErrorCode>
write_u8/u16/u32/u64(addr, val) -> Result<(), ErrorCode>
slice(addr, len) -> Result<&[u8], ErrorCode>
slice_mut(addr, len) -> Result<&mut [u8], ErrorCode>
copy_into(addr, bytes) -> Result<(), ErrorCode>
logical_page(addr) -> u32
is_warm(page) -> bool ; mark_warm(page)
is_dirty(page) -> bool ; mark_dirty(page)
```

Optional extras (not required by the fixed API):

- `BumpArena` — monotonic aligned bump allocator for the `Heap` region
  (`new(base, limit)`, `mark()`, `restore(mark)`, `alloc(size, align)` with
  `HeapOverflow` 201 on exhaustion, `BadAddress` 302 on bad alignment/overflow).
- `record_read` / `record_write` → `AccessRecord { is_cold,
  crosses_page_boundary, newly_touched_pages, newly_dirty_pages }`; validate
  the range, then flip warm (and dirty for writes) bits. Faulting accesses
  touch nothing.
- `mark_range_warm(addr, len)`, `page_count()`, `is_empty()`, and
  `PageRegion::{allows_read, allows_write, is_read_only}`.

## Conventions the caller must follow

- **Accessors do not mark pages warm/dirty.** `vm-exec-core` checks
  `is_warm`/`is_dirty` before the access to price the overlay, then calls
  `mark_warm`/`mark_dirty` (or `record_read`/`record_write`). This separation
  matches `ashen: crates/vm-memory/src/lib.rs` (`analyze_access`/`record_*`
  separate from `slice`).
- **Load before locking regions.** `copy_into` enforces write permission, so
  copy the `.rvm` image and static initializers while pages are still the
  default `Heap` region, then call `set_region` for `Executable`/`ReadOnly`.
- **Region boundaries should be 4 KiB-aligned** (`CONVENTIONS.md` §4).
  `set_region` assigns whole logical pages intersected by the range; the last
  call for a page wins.
- Per the NEAR memory model the backing wasm memory is 64 KiB pages; the 4 KiB
  page is a logical pricing overlay only (`docs/design/memory-model.md`).

## Tests

`cargo test -p vm-memory` covers zero-fill/clamping, region permissions,
little-endian scalar access, `3xx` bounds codes, slice/copy semantics, warm/dirty
bit vectors across 64-bit word boundaries, `record_*` cold/boundary reports, and
`BumpArena` alignment/LIFO/overflow.

References: `ashen: crates/vm-memory/src/lib.rs` (reference checkout, not
vendored); `rattle: logic/semantics/README.md`; `rattle: compiler/mir/src/body.rt`.
