#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::panic, clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Linear guest memory for **rattle-vm v1** (`docs/design/CONVENTIONS.md` §4,
//! `docs/design/memory-model.md`, `docs/design/bytecode-v1.md` §4).
//!
//! What is trusted here: this crate enforces the *mechanical* part of the
//! memory model — bounds, region permissions, little-endian scalar access and
//! the 4 KiB logical-page warm/dirty bookkeeping. It does **not** decide when
//! gas is charged (that is `vm-exec-core`/`vm-syscalls` calling into `vm-gas`);
//! it only exposes the deterministic state those call sites consult.
//!
//! Model:
//! - One linear memory of `size` bytes (clamped to
//!   `ResourceLimits::max_memory_bytes`), addressed by 32-bit
//!   [`vm_types::GuestAddr`].
//! - Partitioned into page-granular regions in the order `Executable`,
//!   `ReadOnly`, `Heap`, `Stack` (`docs/design/CONVENTIONS.md` §4). Regions
//!   are read-only unless they are `Heap`/`Stack`; all regions are readable.
//!   New memory defaults to `Heap` until the loader calls
//!   [`LinearMemory::set_region`].
//! - Warm/cold and dirty state is tracked per **logical pricing page** of
//!   `vm_spec::LOGICAL_PAGE_BYTES_V1` (4096) bytes, as two bit vectors. The
//!   overlay never changes which accesses succeed: there are no guard pages
//!   and no faults induced by pricing (unlike `ashen: crates/vm-memory/src/lib.rs`,
//!   whose `Guard` region and page faults are deliberately not copied; see
//!   `docs/design/ashen-alignment.md` §2).
//! - Accessors do **not** mutate warm/dirty state; callers record touches
//!   explicitly with [`LinearMemory::mark_warm`]/[`LinearMemory::mark_dirty`]
//!   (or the optional [`LinearMemory::record_read`]/[`LinearMemory::record_write`]
//!   helpers which also report coldness and page-boundary crossings).
//!
//! Bounds and permission checks return `vm_spec::ErrorCode` values in the
//! `3xx` range: `OutOfRegion` (300), `BadAddress` (302), `OutOfBounds` (303),
//! `AccessViolation` (304). Zero-length accesses perform no memory access and
//! never fault (no region/permission/bounds check; the address may be
//! arbitrary, including at/past the end of memory). The optional [`BumpArena`]
//! returns `HeapOverflow` (201) when its range is exhausted.
//!
//! Loader ordering: [`LinearMemory::copy_into`] enforces write permission, so
//! copy the bytecode image and static initializers into memory (default
//! `Heap` region) **before** marking `Executable`/`ReadOnly` via `set_region`.
//!
//! Optional extras beyond the fixed API: [`BumpArena`] (a monotonic bump arena
//! for the `Heap` region used by `WithStorage` blocks / the guest allocator),
//! [`LinearMemory::record_read`]/[`record_write`], [`AccessRecord`],
//! [`LinearMemory::mark_range_warm`], [`LinearMemory::page_count`] and
//! [`LinearMemory::is_empty`]. None of them is required to use the core API.
//!
//! Evidence:
//! - `ashen: crates/vm-memory/src/lib.rs` (region table, warm/dirty accounting,
//!   bounds-error style; reference checkout, not vendored)
//! - `rattle: logic/semantics/README.md` (blocks, addresses chosen by the
//!   machine, pointer provenance)
//! - `rattle: compiler/mir/src/body.rt` (`WithStorage`)
//! - `docs/research/near-constraints.md` (64 MiB / 128 MiB, 64 KiB wasm pages)

extern crate alloc;

use alloc::vec::Vec;
use core::ops::Range;
use vm_spec::limits::ResourceLimits;
use vm_spec::ErrorCode;
use vm_types::GuestAddr;

/// Logical pricing page size in bytes (4 KiB, `vm_spec::LOGICAL_PAGE_BYTES_V1`).
pub const LOGICAL_PAGE_BYTES: usize = vm_spec::LOGICAL_PAGE_BYTES_V1 as usize;

/// Guest memory region (`docs/design/CONVENTIONS.md` §4).
///
/// Regions are assigned per logical 4 KiB page by
/// [`LinearMemory::set_region`]. All regions are readable; only `Heap` and
/// `Stack` are writable (`Executable`/`ReadOnly` writes trap `AccessViolation`
/// 304).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PageRegion {
    /// Bytecode image (`.rvm` container bytes, `CODE`/metadata): read-only.
    Executable,
    /// Statics / rodata / constant-pool image: read-only.
    ReadOnly,
    /// Heap arena (`WithStorage` blocks, guest allocator): read/write.
    Heap,
    /// VM frames (locals, temp blocks, operand stacks): read/write.
    Stack,
}

impl PageRegion {
    /// Whether reads are permitted in this region (all v1 regions allow reads).
    pub const fn allows_read(self) -> bool {
        matches!(
            self,
            PageRegion::Executable | PageRegion::ReadOnly | PageRegion::Heap | PageRegion::Stack
        )
    }

    /// Whether writes are permitted in this region (`Heap` and `Stack` only).
    pub const fn allows_write(self) -> bool {
        matches!(self, PageRegion::Heap | PageRegion::Stack)
    }

    /// Whether this region is read-only by construction.
    pub const fn is_read_only(self) -> bool {
        matches!(self, PageRegion::Executable | PageRegion::ReadOnly)
    }
}

/// Result of an optional [`LinearMemory::record_read`]/`record_write` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessRecord {
    /// True if at least one logical page in the access range was cold.
    pub is_cold: bool,
    /// True if the access range starts and ends on different logical pages.
    pub crosses_page_boundary: bool,
    /// Number of logical pages whose warm bit flipped from 0 to 1.
    pub newly_touched_pages: u32,
    /// Number of logical pages whose dirty bit flipped from 0 to 1.
    pub newly_dirty_pages: u32,
}

/// Single linear guest memory for rattle-vm v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinearMemory {
    /// Backing bytes, initialized to zero.
    data: Vec<u8>,
    /// One region per logical 4 KiB page (`ceil(len / 4096)` entries).
    page_regions: Vec<PageRegion>,
    /// Bit vector of warm logical pages (bit `p` = page `p` has been touched).
    warm_bits: Vec<u64>,
    /// Bit vector of dirty logical pages (bit `p` = page `p` has been written).
    dirty_bits: Vec<u64>,
    /// Limits used to size/clamp the memory; returned by [`Self::limits`].
    limits: ResourceLimits,
}

impl LinearMemory {
    /// Create a memory of `size` bytes with default v1 limits.
    ///
    /// `size` is clamped to `ResourceLimits::max_memory_bytes`
    /// (default 128 MiB; see [`Self::new_with_limits`]).
    pub fn new(size: GuestAddr) -> Self {
        Self::new_with_limits(size, ResourceLimits::default())
    }

    /// Create a memory of `size` bytes clamped to `limits.max_memory_bytes`.
    ///
    /// The requested `size` is clamped down to `limits.max_memory_bytes` (so
    /// a hostile `u32::MAX` cannot request a 4 GiB allocation). The backing
    /// bytes are zero-initialized; every logical page starts in the `Heap`
    /// region with warm=0, dirty=0. `limits.logical_page_bytes` is expected
    /// to equal `vm_spec::LOGICAL_PAGE_BYTES_V1` (4096) in v1; the page layout
    /// always uses that constant.
    pub fn new_with_limits(size: GuestAddr, limits: ResourceLimits) -> Self {
        let requested = size as u64;
        let cap = limits.max_memory_bytes;
        let clamped = if requested > cap { cap } else { requested };
        let len = clamp_to_usize(clamped);

        let mut data: Vec<u8> = Vec::with_capacity(len);
        data.resize(len, 0u8);

        let page_count = pages_for_len(len);
        let mut page_regions: Vec<PageRegion> = Vec::with_capacity(page_count);
        for _ in 0..page_count {
            page_regions.push(PageRegion::Heap);
        }

        let bit_words = bit_words_for_pages(page_count);
        let mut warm_bits: Vec<u64> = Vec::with_capacity(bit_words);
        for _ in 0..bit_words {
            warm_bits.push(0u64);
        }
        let mut dirty_bits: Vec<u64> = Vec::with_capacity(bit_words);
        for _ in 0..bit_words {
            dirty_bits.push(0u64);
        }

        Self {
            data,
            page_regions,
            warm_bits,
            dirty_bits,
            limits,
        }
    }

    /// Current memory length in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// True when the memory has zero bytes.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Number of logical 4 KiB pages in this memory (`ceil(len / 4096)`).
    pub fn page_count(&self) -> u32 {
        self.page_regions.len() as u32
    }

    /// Limits this memory was created with.
    pub fn limits(&self) -> ResourceLimits {
        self.limits
    }

    /// Assign `region` to every logical page intersecting `[addr, addr + len)`.
    ///
    /// Bounds are checked as a `3xx` memory fault; with `len == 0` this is a
    /// no-op (no memory access and no bounds/region fault, even for an
    /// arbitrary `addr`). Because the table is page-granular, a range covering
    /// part of a page assigns the whole page (v1 callers align regions to
    /// 4 KiB boundaries per CONVENTIONS §4). On error no entry is changed.
    pub fn set_region(
        &mut self,
        addr: GuestAddr,
        len: usize,
        region: PageRegion,
    ) -> Result<(), ErrorCode> {
        let range = self.checked_range(addr, len)?;
        if range.is_empty() {
            return Ok(());
        }
        let start_page = range.start / LOGICAL_PAGE_BYTES;
        let end_page = (range.end - 1) / LOGICAL_PAGE_BYTES;
        for page in start_page..=end_page {
            if let Some(slot) = self.page_regions.get_mut(page) {
                *slot = region;
            }
        }
        Ok(())
    }

    /// Region of the logical page containing `addr`, or `None` if `addr` is
    /// outside the memory (or the memory is empty).
    pub fn page_region(&self, addr: GuestAddr) -> Option<PageRegion> {
        let idx = (addr as usize) / LOGICAL_PAGE_BYTES;
        self.page_regions.get(idx).copied()
    }

    /// Read one byte at `addr`.
    pub fn read_u8(&self, addr: GuestAddr) -> Result<u8, ErrorCode> {
        let bytes = self.slice(addr, 1)?;
        Ok(bytes[0])
    }

    /// Read a little-endian `u16` at `addr`.
    pub fn read_u16(&self, addr: GuestAddr) -> Result<u16, ErrorCode> {
        let bytes = self.slice(addr, 2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    /// Read a little-endian `u32` at `addr`.
    pub fn read_u32(&self, addr: GuestAddr) -> Result<u32, ErrorCode> {
        let bytes = self.slice(addr, 4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Read a little-endian `u64` at `addr`.
    pub fn read_u64(&self, addr: GuestAddr) -> Result<u64, ErrorCode> {
        let bytes = self.slice(addr, 8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Write one byte at `addr` (requires a writable region).
    pub fn write_u8(&mut self, addr: GuestAddr, val: u8) -> Result<(), ErrorCode> {
        let dst = self.slice_mut(addr, 1)?;
        dst[0] = val;
        Ok(())
    }

    /// Write a little-endian `u16` at `addr` (requires a writable region).
    pub fn write_u16(&mut self, addr: GuestAddr, val: u16) -> Result<(), ErrorCode> {
        let bytes = val.to_le_bytes();
        let dst = self.slice_mut(addr, 2)?;
        dst.copy_from_slice(&bytes);
        Ok(())
    }

    /// Write a little-endian `u32` at `addr` (requires a writable region).
    pub fn write_u32(&mut self, addr: GuestAddr, val: u32) -> Result<(), ErrorCode> {
        let bytes = val.to_le_bytes();
        let dst = self.slice_mut(addr, 4)?;
        dst.copy_from_slice(&bytes);
        Ok(())
    }

    /// Write a little-endian `u64` at `addr` (requires a writable region).
    pub fn write_u64(&mut self, addr: GuestAddr, val: u64) -> Result<(), ErrorCode> {
        let bytes = val.to_le_bytes();
        let dst = self.slice_mut(addr, 8)?;
        dst.copy_from_slice(&bytes);
        Ok(())
    }

    /// Checked read-only slice of `len` bytes at `addr`.
    ///
    /// Requires `[addr, addr + len)` to lie inside the memory and every page
    /// it touches to permit reads (all v1 regions do). A zero-length slice is
    /// always `Ok(&[])`: it performs no memory access and never faults.
    pub fn slice(&self, addr: GuestAddr, len: usize) -> Result<&[u8], ErrorCode> {
        let range = self.checked_range(addr, len)?;
        self.check_range(&range, false)?;
        Ok(&self.data[range])
    }

    /// Checked writable slice of `len` bytes at `addr`.
    ///
    /// Requires `[addr, addr + len)` to lie inside the memory and every page
    /// it touches to be writable (`Heap` or `Stack`); a write into
    /// `Executable`/`ReadOnly` fails with `AccessViolation` (304). A
    /// zero-length slice is always `Ok(&mut [])` and does not check region or
    /// permission.
    pub fn slice_mut(&mut self, addr: GuestAddr, len: usize) -> Result<&mut [u8], ErrorCode> {
        let range = self.checked_range(addr, len)?;
        self.check_range(&range, true)?;
        Ok(&mut self.data[range])
    }

    /// Copy `bytes` into guest memory at `addr` (bounds + write permission).
    ///
    /// This is the host-side loader/output copy helper; it enforces region
    /// write permission, so image bytes must be copied **before** marking
    /// `Executable`/`ReadOnly` regions (or while those pages are still the
    /// default `Heap` region).
    pub fn copy_into(&mut self, addr: GuestAddr, bytes: &[u8]) -> Result<(), ErrorCode> {
        let dst = self.slice_mut(addr, bytes.len())?;
        dst.copy_from_slice(bytes);
        Ok(())
    }

    /// Logical 4 KiB pricing page index containing `addr` (`addr / 4096`).
    ///
    /// This is an arithmetic mapping only; calling it does not mark the page
    /// warm and does not validate that `addr` is in bounds.
    pub fn logical_page(&self, addr: GuestAddr) -> u32 {
        (addr as u64 / vm_spec::LOGICAL_PAGE_BYTES_V1) as u32
    }

    /// Whether logical page `page` is warm (has been touched in this call).
    ///
    /// Pages outside `[0, page_count())` are never warm (`false`).
    pub fn is_warm(&self, page: u32) -> bool {
        bit_is_set(&self.warm_bits, page)
    }

    /// Mark logical page `page` warm. Out-of-range page indices are ignored.
    pub fn mark_warm(&mut self, page: u32) {
        bit_set(&mut self.warm_bits, page);
    }

    /// Whether logical page `page` is dirty (has been written in this call).
    ///
    /// Pages outside `[0, page_count())` are never dirty (`false`).
    pub fn is_dirty(&self, page: u32) -> bool {
        bit_is_set(&self.dirty_bits, page)
    }

    /// Mark logical page `page` dirty. Out-of-range page indices are ignored.
    pub fn mark_dirty(&mut self, page: u32) {
        bit_set(&mut self.dirty_bits, page);
    }

    /// Optional: mark every logical page intersecting `[addr, addr + len)` warm.
    ///
    /// Used, for example, when a `WithStorage` block allocation has already
    /// paid the block first-touch analogue (`alloc_storage`, 50) so its pages
    /// are warm before the first store into the block.
    pub fn mark_range_warm(&mut self, addr: GuestAddr, len: usize) -> Result<(), ErrorCode> {
        let range = self.checked_range(addr, len)?;
        if range.is_empty() {
            return Ok(());
        }
        let start_page = range.start / LOGICAL_PAGE_BYTES;
        let end_page = (range.end - 1) / LOGICAL_PAGE_BYTES;
        for page in start_page..=end_page {
            bit_set(&mut self.warm_bits, page as u32);
        }
        Ok(())
    }

    /// Optional: validate a read access and update warm bookkeeping.
    ///
    /// Charges nothing; returns which pages were newly warmed and whether the
    /// range crossed a 4 KiB boundary so the caller can apply `gas-v1`
    /// memory costs. Permissions are checked before any bit is flipped (a
    /// faulting read touches nothing).
    pub fn record_read(&mut self, addr: GuestAddr, len: usize) -> Result<AccessRecord, ErrorCode> {
        let range = self.checked_range(addr, len)?;
        self.check_range(&range, false)?;
        Ok(self.record_range(&range, false))
    }

    /// Optional: validate a write access and update warm + dirty bookkeeping.
    ///
    /// Permissions are checked before any bit is flipped (a faulting write
    /// touches nothing).
    pub fn record_write(&mut self, addr: GuestAddr, len: usize) -> Result<AccessRecord, ErrorCode> {
        let range = self.checked_range(addr, len)?;
        self.check_range(&range, true)?;
        Ok(self.record_range(&range, true))
    }

    /// Validate `[addr, addr + len)` and return its byte range.
    ///
    /// Deterministic fault order for nonzero accesses: 32-bit address
    /// arithmetic overflow (`BadAddress` 302), start at/after the end of
    /// memory (`OutOfRegion` 300), or the access extending past the end of
    /// memory (`OutOfBounds` 303). A zero-length access performs no memory
    /// access and never faults: the address is not checked against memory or
    /// regions (even an arbitrary/past-end `addr` yields an empty range).
    fn checked_range(&self, addr: GuestAddr, len: usize) -> Result<Range<usize>, ErrorCode> {
        let start = addr as u64;
        let end = start.checked_add(len as u64).ok_or(ErrorCode::BadAddress)?;
        // The guest address space is 32-bit: an access range must end at or
        // before 2^32 (the byte at address u32::MAX is the last guest byte).
        let address_space_end = (u32::MAX as u64) + 1;
        if end > address_space_end {
            return Err(ErrorCode::BadAddress);
        }
        if len == 0 {
            return Ok(0..0);
        }
        let mem_len = self.data.len() as u64;
        if start >= mem_len {
            return Err(ErrorCode::OutOfRegion);
        }
        if end > mem_len {
            return Err(ErrorCode::OutOfBounds);
        }
        Ok(start as usize..end as usize)
    }

    /// Check read/write permission for a validated range.
    ///
    /// The range must lie inside a single guest region (bytecode-v1 §6.1:
    /// crossing a region end is `OutOfBounds` 303), then every page must
    /// permit the access (`AccessViolation` 304).
    fn check_range(&self, range: &Range<usize>, write: bool) -> Result<(), ErrorCode> {
        if range.is_empty() {
            return Ok(());
        }
        let start_page = range.start / LOGICAL_PAGE_BYTES;
        let end_page = (range.end - 1) / LOGICAL_PAGE_BYTES;
        let mut first_region: Option<PageRegion> = None;
        for page in start_page..=end_page {
            let region = match self.page_regions.get(page) {
                Some(region) => *region,
                None => return Err(ErrorCode::OutOfRegion),
            };
            match first_region {
                None => first_region = Some(region),
                Some(first) if first != region => return Err(ErrorCode::OutOfBounds),
                Some(_) => {}
            }
        }
        let region = match first_region {
            Some(region) => region,
            None => return Ok(()),
        };
        let allowed = if write {
            region.allows_write()
        } else {
            region.allows_read()
        };
        if !allowed {
            return Err(ErrorCode::AccessViolation);
        }
        Ok(())
    }

    /// Update warm/dirty bits for a validated range and report the deltas.
    fn record_range(&mut self, range: &Range<usize>, is_write: bool) -> AccessRecord {
        if range.is_empty() {
            return AccessRecord {
                is_cold: false,
                crosses_page_boundary: false,
                newly_touched_pages: 0,
                newly_dirty_pages: 0,
            };
        }
        let start_page = range.start / LOGICAL_PAGE_BYTES;
        let end_page = (range.end - 1) / LOGICAL_PAGE_BYTES;
        let crosses_page_boundary = start_page != end_page;
        let mut newly_touched_pages = 0u32;
        let mut newly_dirty_pages = 0u32;
        for page in start_page..=end_page {
            let page_u32 = page as u32;
            if !bit_is_set(&self.warm_bits, page_u32) {
                bit_set(&mut self.warm_bits, page_u32);
                newly_touched_pages = newly_touched_pages.saturating_add(1);
            }
            if is_write && !bit_is_set(&self.dirty_bits, page_u32) {
                bit_set(&mut self.dirty_bits, page_u32);
                newly_dirty_pages = newly_dirty_pages.saturating_add(1);
            }
        }
        AccessRecord {
            is_cold: newly_touched_pages > 0,
            crosses_page_boundary,
            newly_touched_pages,
            newly_dirty_pages,
        }
    }
}

/// Optional monotonic bump arena for the `Heap` region.
///
/// Rattle MIR's `WithStorage(Local, Ty, body)` (lowered to
/// `ALLOC_STORAGE`/`FREE_STORAGE`) and the guest allocator need a
/// `map_pages`-free allocator because the v1 target has `has_mapping = false`
/// (`rattle: library/heap/src/alloc.rt` uses `map_pages`;
/// `docs/design/memory-model.md`). This helper is deliberately small:
/// allocate aligned zero-uninitialized space upward, save a mark, restore it
/// LIFO. It does not zero-fill (the caller does, or [`LinearMemory::copy_into`]
/// with zeros); it is independent of `LinearMemory`'s byte storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BumpArena {
    base: GuestAddr,
    limit: GuestAddr,
    cursor: GuestAddr,
}

impl BumpArena {
    /// Create an arena over `[base, limit)` (limit is exclusive).
    ///
    /// If `limit < base` the arena is empty (every allocation fails
    /// `HeapOverflow`).
    pub const fn new(base: GuestAddr, limit: GuestAddr) -> Self {
        Self {
            base,
            limit,
            cursor: base,
        }
    }

    /// Base address.
    pub const fn base(&self) -> GuestAddr {
        self.base
    }

    /// Exclusive end address.
    pub const fn limit(&self) -> GuestAddr {
        self.limit
    }

    /// Current bump cursor (next alignment-adjusted allocation starts here).
    pub const fn cursor(&self) -> GuestAddr {
        self.cursor
    }

    /// Save the current cursor (a `WithStorage`/frame heap mark).
    pub const fn mark(&self) -> GuestAddr {
        self.cursor
    }

    /// Restore a previously saved mark (LIFO free). Marks outside
    /// `[base, limit]` are ignored.
    pub fn restore(&mut self, mark: GuestAddr) {
        if mark >= self.base && mark <= self.limit {
            self.cursor = mark;
        }
    }

    /// Allocate `size` bytes aligned up to `align` (power of two, >= 1).
    ///
    /// Returns the aligned block address. Deterministic faults:
    /// - `BadAddress` (302) if `align` is 0 or not a power of two, or the
    ///   aligned end would overflow 32 bits;
    /// - `HeapOverflow` (201) if the block would exceed `limit`.
    ///
    /// A zero-size allocation returns the next aligned address without
    /// advancing past it (still bounded by `limit`).
    pub fn alloc(&mut self, size: u32, align: u32) -> Result<GuestAddr, ErrorCode> {
        if align == 0 || !align.is_power_of_two() {
            return Err(ErrorCode::BadAddress);
        }
        let align64 = align as u64;
        let cursor = self.cursor as u64;
        let aligned = (cursor
            .checked_add(align64 - 1)
            .ok_or(ErrorCode::BadAddress)?)
            & !(align64 - 1);
        let end = aligned
            .checked_add(size as u64)
            .ok_or(ErrorCode::BadAddress)?;
        // The exclusive end may be at most 2^32 (last guest byte is u32::MAX)
        // and within the arena limit.
        let address_space_end = (u32::MAX as u64) + 1;
        if end > address_space_end {
            return Err(ErrorCode::BadAddress);
        }
        if end > self.limit as u64 {
            return Err(ErrorCode::HeapOverflow);
        }
        // end <= limit <= u32::MAX, so both casts fit; block start aligned <= end.
        self.cursor = end as GuestAddr;
        Ok(aligned as GuestAddr)
    }
}

/// Clamp a `u64` byte count to `usize` without `unwrap` (32-bit hosts have
/// `usize::MAX == u32::MAX`, which is already the guest address space size).
fn clamp_to_usize(v: u64) -> usize {
    let max = usize::MAX as u64;
    if v > max {
        max as usize
    } else {
        v as usize
    }
}

/// `ceil(len / 4096)` without overflowing on `len + 4095`.
fn pages_for_len(len: usize) -> usize {
    if len == 0 {
        0
    } else {
        len / LOGICAL_PAGE_BYTES + if len % LOGICAL_PAGE_BYTES != 0 { 1 } else { 0 }
    }
}

/// Number of `u64` words needed for `pages` bits.
fn bit_words_for_pages(pages: usize) -> usize {
    if pages == 0 {
        0
    } else {
        pages / 64 + if pages % 64 != 0 { 1 } else { 0 }
    }
}

/// Read bit `page` from a bit vector (`false` if out of range).
fn bit_is_set(bits: &[u64], page: u32) -> bool {
    let word_idx = (page / 64) as usize;
    let bit_offset = page % 64;
    match bits.get(word_idx) {
        Some(word) => ((word >> bit_offset) & 1) != 0,
        None => false,
    }
}

/// Set bit `page` in a bit vector (out-of-range indices are ignored).
fn bit_set(bits: &mut [u64], page: u32) {
    let word_idx = (page / 64) as usize;
    let bit_offset = page % 64;
    if let Some(word) = bits.get_mut(word_idx) {
        *word |= 1u64 << bit_offset;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_spec::limits::ResourceLimits;

    #[test]
    fn new_zero_fills_and_clamps_to_limits() {
        let memory = LinearMemory::new(8192);
        assert_eq!(memory.len(), 8192);
        assert_eq!(memory.page_count(), 2);
        assert!(!memory.is_empty());
        assert_eq!(memory.limits(), ResourceLimits::default());
        assert_eq!(memory.slice(0, 8192).expect("in bounds"), &[0u8; 8192][..]);

        let mut limits = ResourceLimits::default_limits();
        limits.max_memory_bytes = 64;
        let clamped = LinearMemory::new_with_limits(100, limits);
        assert_eq!(clamped.len(), 64);
        assert_eq!(clamped.page_count(), 1);
        assert_eq!(clamped.limits().max_memory_bytes, 64);

        let empty = LinearMemory::new(0);
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        assert_eq!(empty.page_count(), 0);
        assert_eq!(empty.page_region(0), None);
    }

    #[test]
    fn regions_are_page_granular_and_checked() {
        let mut memory = LinearMemory::new(3 * 4096);
        assert_eq!(memory.page_region(0), Some(PageRegion::Heap));

        memory
            .set_region(0, 4096, PageRegion::Executable)
            .expect("set exec");
        memory
            .set_region(4096, 4096, PageRegion::ReadOnly)
            .expect("set ro");
        memory
            .set_region(8192, 4096, PageRegion::Stack)
            .expect("set stack");

        assert_eq!(memory.page_region(0), Some(PageRegion::Executable));
        assert_eq!(memory.page_region(4095), Some(PageRegion::Executable));
        assert_eq!(memory.page_region(4096), Some(PageRegion::ReadOnly));
        assert_eq!(memory.page_region(8191), Some(PageRegion::ReadOnly));
        assert_eq!(memory.page_region(8192), Some(PageRegion::Stack));
        assert_eq!(memory.page_region(12287), Some(PageRegion::Stack));
        assert_eq!(memory.page_region(12288), None);
        assert_eq!(memory.page_region(u32::MAX), None);

        // Reads allowed everywhere, writes only Heap/Stack.
        assert!(memory.read_u8(0).is_ok());
        assert!(memory.read_u8(4096).is_ok());
        assert!(memory.write_u8(8192, 7).is_ok());
        // Zero-length accesses never fault, even on read-only or unmapped
        // addresses.
        assert!(memory.slice_mut(0, 0).is_ok());
        assert!(memory.slice_mut(4096, 0).is_ok());
        assert!(memory.slice_mut(u32::MAX, 0).is_ok());
        memory
            .copy_into(0, b"")
            .expect("zero-length copy to Executable");

        assert_eq!(memory.write_u8(0, 1), Err(ErrorCode::AccessViolation));
        assert_eq!(memory.write_u8(4096, 1), Err(ErrorCode::AccessViolation));
        assert_eq!(
            memory.copy_into(0, b"x"),
            Err(ErrorCode::AccessViolation)
        );
        assert_eq!(
            memory.copy_into(4096, b"x"),
            Err(ErrorCode::AccessViolation)
        );
        memory.copy_into(8192, b"hi").expect("heap write");
        assert_eq!(memory.slice(8192, 2).expect("read"), b"hi");

        // Region assignment out of bounds must not change anything.
        assert_eq!(
            memory.set_region(12288, 1, PageRegion::Heap),
            Err(ErrorCode::OutOfRegion)
        );
        assert_eq!(
            memory.set_region(12000, 1000, PageRegion::Heap),
            Err(ErrorCode::OutOfBounds)
        );
        assert_eq!(memory.page_region(8192), Some(PageRegion::Stack));
    }

    #[test]
    fn address_zero_is_executable_readable_and_write_rejected() {
        let mut memory = LinearMemory::new(4096);
        memory.write_u32(0, 0x1122_3344).expect("preload");
        memory
            .set_region(0, 4096, PageRegion::Executable)
            .expect("exec");
        assert_eq!(memory.page_region(0), Some(PageRegion::Executable));
        assert_eq!(memory.read_u32(0), Ok(0x1122_3344));
        assert_eq!(
            memory.slice(0, 4).expect("aligned read at 0"),
            &[0x44, 0x33, 0x22, 0x11]
        );
        assert_eq!(memory.write_u32(0, 0), Err(ErrorCode::AccessViolation));
        assert_eq!(memory.write_u8(0, 0), Err(ErrorCode::AccessViolation));
        assert_eq!(memory.copy_into(0, b"x"), Err(ErrorCode::AccessViolation));
        assert_eq!(
            memory.slice_mut(0, 1).unwrap_err(),
            ErrorCode::AccessViolation
        );
    }

    #[test]
    fn zero_size_accesses_never_mark_or_fault() {
        let mut memory = LinearMemory::new(4096);
        memory.write_u8(0, 0xAA).expect("preload");
        memory
            .set_region(0, 4096, PageRegion::Executable)
            .expect("exec");
        for addr in [0u32, 4096, 4097, u32::MAX] {
            assert!(memory.slice(addr, 0).expect("slice").is_empty());
            assert!(memory.slice_mut(addr, 0).expect("slice_mut").is_empty());
            let read = memory.record_read(addr, 0).expect("record_read");
            assert!(!read.is_cold);
            assert!(!read.crosses_page_boundary);
            assert_eq!(read.newly_touched_pages, 0);
            assert_eq!(read.newly_dirty_pages, 0);
            let write = memory.record_write(addr, 0).expect("record_write");
            assert!(!write.is_cold);
            assert!(!write.crosses_page_boundary);
            assert_eq!(write.newly_touched_pages, 0);
            assert_eq!(write.newly_dirty_pages, 0);
            memory.mark_range_warm(addr, 0).expect("mark_range_warm");
            memory.copy_into(addr, b"").expect("empty copy");
        }
        assert_eq!(memory.read_u8(0), Ok(0xAA));
        assert!(!memory.is_warm(0));
        assert!(!memory.is_dirty(0));
    }

    #[test]
    fn scalar_access_is_little_endian() {
        let mut memory = LinearMemory::new(4096);
        memory.write_u8(0, 0xAB).expect("u8");
        assert_eq!(memory.read_u8(0).expect("u8"), 0xAB);

        memory.write_u16(10, 0x0201).expect("u16");
        assert_eq!(memory.slice(10, 2).expect("bytes"), &[0x01, 0x02]);
        assert_eq!(memory.read_u16(10).expect("u16"), 0x0201);

        memory.write_u32(20, 0x0403_0201).expect("u32");
        assert_eq!(
            memory.slice(20, 4).expect("bytes"),
            &[0x01, 0x02, 0x03, 0x04]
        );
        assert_eq!(memory.read_u32(20).expect("u32"), 0x0403_0201);

        memory
            .write_u64(30, 0x0807_0605_0403_0201)
            .expect("u64");
        assert_eq!(
            memory.slice(30, 8).expect("bytes"),
            &[1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(memory.read_u64(30).expect("u64"), 0x0807_0605_0403_0201);
    }

    #[test]
    fn bounds_fault_codes_are_3xx() {
        let mut memory = LinearMemory::new(4096);

        assert_eq!(memory.read_u8(4096), Err(ErrorCode::OutOfRegion));
        assert_eq!(memory.read_u32(4094), Err(ErrorCode::OutOfBounds));
        assert_eq!(memory.slice(u32::MAX, 2), Err(ErrorCode::BadAddress));
        assert_eq!(memory.write_u64(4093, 0), Err(ErrorCode::OutOfBounds));
        assert_eq!(memory.write_u8(4096, 0), Err(ErrorCode::OutOfRegion));

        // Zero-length access is a no-op: no memory access and no bounds or
        // region fault, at address 0, at memory end, or past it.
        assert!(memory.slice(0, 0).expect("empty at 0").is_empty());
        assert!(memory.slice(4096, 0).expect("empty end").is_empty());
        assert!(memory.slice(4097, 0).expect("empty past end").is_empty());
        assert!(memory
            .slice(u32::MAX, 0)
            .expect("empty arbitrary address")
            .is_empty());

        // Nonzero accesses at/past memory end still fault as documented.
        assert_eq!(memory.slice(4096, 1), Err(ErrorCode::OutOfRegion));
        assert_eq!(
            memory.slice_mut(4096, 1).unwrap_err(),
            ErrorCode::OutOfRegion
        );
        // Huge length must fail deterministically, never panic.
        assert_eq!(memory.slice(0, usize::MAX), Err(ErrorCode::BadAddress));
        assert_eq!(memory.slice_mut(0, 5000).unwrap_err(), ErrorCode::OutOfBounds);
    }

    #[test]
    fn slices_write_through_and_copy_into() {
        let mut memory = LinearMemory::new(4096);
        {
            let dst = memory.slice_mut(100, 4).expect("slice_mut");
            dst.copy_from_slice(b"rust");
        }
        assert_eq!(memory.slice(100, 4).expect("slice"), b"rust");
        assert_eq!(memory.read_u32(100).expect("word"), u32::from_le_bytes(*b"rust"));

        memory.copy_into(200, b"hello").expect("copy");
        assert_eq!(memory.slice(200, 5).expect("slice"), b"hello");
        assert_eq!(memory.copy_into(4094, b"abc"), Err(ErrorCode::OutOfBounds));
        memory.copy_into(0, b"").expect("empty copy");
    }

    #[test]
    fn logical_page_and_warm_dirty_bitvecs_across_words() {
        let mut memory = LinearMemory::new(65 * 4096);
        assert_eq!(memory.page_count(), 65);
        assert_eq!(memory.logical_page(0), 0);
        assert_eq!(memory.logical_page(4095), 0);
        assert_eq!(memory.logical_page(4096), 1);
        assert_eq!(memory.logical_page(65 * 4096 - 1), 64);

        assert!(!memory.is_warm(0));
        assert!(!memory.is_warm(63));
        assert!(!memory.is_warm(64));

        // Bits 63 and 64 live in different u64 words.
        memory.mark_warm(63);
        memory.mark_warm(64);
        memory.mark_warm(0);
        assert!(memory.is_warm(0));
        assert!(memory.is_warm(63));
        assert!(memory.is_warm(64));
        assert!(!memory.is_warm(1));

        // Out-of-range page indices are ignored / never set.
        memory.mark_warm(1000);
        assert!(!memory.is_warm(1000));
        assert!(!memory.is_warm(u32::MAX));

        memory.mark_dirty(64);
        assert!(memory.is_dirty(64));
        assert!(!memory.is_dirty(63));
        assert!(!memory.is_dirty(1000));
    }

    #[test]
    fn read_write_accessors_do_not_mutate_warm_dirty_state() {
        let mut memory = LinearMemory::new(8192);
        memory.write_u8(0, 1).expect("write");
        assert!(!memory.is_warm(0));
        assert!(!memory.is_dirty(0));
        let _ = memory.read_u8(0).expect("read");
        assert!(!memory.is_warm(0));
        assert!(!memory.is_dirty(0));
    }

    #[test]
    fn record_read_write_reports_cold_and_boundary_crossing() {
        let mut memory = LinearMemory::new(3 * 4096);
        memory
            .set_region(8192, 4096, PageRegion::ReadOnly)
            .expect("readonly page");

        let first = memory.record_read(0, 1).expect("read page 0");
        assert!(first.is_cold);
        assert!(!first.crosses_page_boundary);
        assert_eq!(first.newly_touched_pages, 1);
        assert_eq!(first.newly_dirty_pages, 0);
        assert!(memory.is_warm(0));
        assert!(!memory.is_dirty(0));

        let second = memory.record_read(0, 1).expect("read page 0 again");
        assert!(!second.is_cold);
        assert_eq!(second.newly_touched_pages, 0);

        // Access from 4090..4106 crosses page 0 (warm) -> page 1 (cold).
        let crossing = memory.record_read(4090, 16).expect("crossing read");
        assert!(crossing.is_cold);
        assert!(crossing.crosses_page_boundary);
        assert_eq!(crossing.newly_touched_pages, 1);
        assert_eq!(crossing.newly_dirty_pages, 0);

        let write1 = memory.record_write(4096, 1).expect("write page 1");
        assert!(!write1.is_cold);
        assert_eq!(write1.newly_dirty_pages, 1);
        assert!(memory.is_dirty(1));

        let write2 = memory.record_write(4096, 1).expect("write page 1 again");
        assert_eq!(write2.newly_dirty_pages, 0);

        // A write to a read-only page faults and must not dirty it.
        assert_eq!(
            memory.record_write(8192, 1),
            Err(ErrorCode::AccessViolation)
        );
        assert!(!memory.is_dirty(2));
        assert!(!memory.is_warm(2));

        memory
            .mark_range_warm(8192, 4096)
            .expect("warm readonly range");
        assert!(memory.is_warm(2));
    }

    #[test]
    fn bump_arena_allocates_aligns_and_restores() {
        let mut arena = BumpArena::new(0x1000, 0x1100);
        assert_eq!(arena.base(), 0x1000);
        assert_eq!(arena.limit(), 0x1100);

        let first = arena.alloc(16, 8).expect("first");
        assert_eq!(first, 0x1000);
        assert_eq!(arena.cursor(), 0x1010);
        let mark = arena.mark();

        let second = arena.alloc(1, 16).expect("second");
        assert_eq!(second, 0x1010);
        assert_eq!(arena.cursor(), 0x1011);

        arena.restore(mark);
        assert_eq!(arena.cursor(), 0x1010);
        // Invalid mark ignored.
        arena.restore(0x9999);
        assert_eq!(arena.cursor(), 0x1010);

        // Alignment overflow / invalid align.
        assert_eq!(arena.alloc(1, 3), Err(ErrorCode::BadAddress));
        assert_eq!(arena.alloc(1, 0), Err(ErrorCode::BadAddress));

        // Exhaustion: 0xF0 bytes remain from 0x1010 to the exclusive limit
        // 0x1100, so 0xF1 fails and exactly 0xF0 fits.
        assert_eq!(arena.alloc(0xF1, 1), Err(ErrorCode::HeapOverflow));
        let last = arena.alloc(0xF0, 1).expect("last block");
        assert_eq!(last, 0x1010);
        assert_eq!(arena.cursor(), 0x1100);
        assert_eq!(arena.alloc(1, 1), Err(ErrorCode::HeapOverflow));

        // Arena with limit below base is empty.
        let mut empty = BumpArena::new(10, 5);
        assert_eq!(empty.alloc(1, 1), Err(ErrorCode::HeapOverflow));
    }
}
