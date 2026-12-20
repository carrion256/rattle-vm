# vm-memory

Deterministic 32-bit guest linear memory with a 4 KiB logical-page pricing
overlay (`docs/design/memory-model.md`). `no_std`, `#![forbid(unsafe_code)]`,
`core`/`alloc` only.

- **Lazy backing.** `LinearMemory::new(size)` / `new_with_limits(size, limits)`
  clamp `size` to `limits.max_memory_bytes` (default 64 MiB, `NEAR_INITIAL_MEMORY_BYTES_V1`
  ceiling 128 MiB) and materialize 4 KiB chunks only on first write, so startup
  does not allocate `mapped_size` bytes or touch pages. Reads of unmaterialized
  pages are zero.
- **Regions.** `PageRegion` has five variants: `Null` (reserved unmapped
  `[0, 65536)`), `ReadOnly`, `Heap`, `StorageStack`, `Stack`. The bytecode
  container is not mapped and there is no guest `Executable` region.
  `set_region(addr, len, region)` works on 4 KiB logical pages and requires
  both `addr` and `len` page-aligned (`BadAddress` 302 otherwise); spans are
  stored as sorted disjoint `RegionSpan` descriptors. `page_region(addr)`
  maps an address to its page's region.
- **Access rights.** Internal VM operations may read every mapped region and
  write `Heap`/`StorageStack`/`Stack`; guest `Place`/syscall accesses may
  read `ReadOnly`/`Heap`/`StorageStack` and write `Heap`/`StorageStack` only
  (`Stack` is VM-internal, so guest accesses reject it with 304/501). Scalar
  `read_u*`/`write_u*`, `slice`/`slice_mut`, `read_bytes`, `copy_into`,
  `check_read`/`check_write`, `zero_range`, and `internal_*` counterparts
  enforce single-region containment and alignment. Zero-length accesses touch
  no memory; syscall pointers are validated separately.
- **Pricing overlay.** `record_read`/`record_write` (and `internal_*`,
  `preview_read`/`preview_write`, `preview_copy_records*`) return an
  `AccessRecord` over 4 KiB logical pages: warm/cold first touch, dirty first
  write, and bounded multi-page copy/zero terms. These hooks never fault; they
  only feed gas charging. The warm and dirty bitvectors are all-zero at
  instruction 0 (loader copies into `ReadOnly` leave it cold).
- **Arenas.** `BumpArena` (`alloc`, `restore`) backs `Heap`, and
  `ShadowStackArena` (`alloc`, `free`, `mark`, `restore`, `depth`) backs
  strict-LIFO `WithStorage` (`StorageStack`). Neither is guest-reachable via an
  allocation opcode in v1; heap allocation policy lives outside this crate.

Tests (`crates/vm-memory/src/lib.rs`) cover lazy backing, region permissions and
boundaries, alignment, zero-length/zero-fill behavior, page pricing records,
and arena rewind/overflow.
