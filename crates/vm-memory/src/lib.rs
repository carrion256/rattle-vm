#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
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
//!   `ResourceLimits::max_memory_bytes`, default 64 MiB), addressed by 32-bit
//!   [`vm_types::GuestAddr`]. Backing 4 KiB chunks are materialized lazily on
//!   first write; unmaterialized pages read as zero.
//! - Partitioned into page-granular regions in the order `Null` (page 0),
//!   `ReadOnly`, `Heap`, `StorageStack`, `Stack` (`docs/design/CONVENTIONS.md`
//!   §4). The bytecode image is not mapped into guest memory (no `Executable`
//!   region). Guest `Place`/syscall accesses may read `ReadOnly`/`Heap`/
//!   `StorageStack` and write `Heap`/`StorageStack`; `Stack` is VM-internal
//!   only. New memory defaults to `Heap` until the loader calls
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
//! copy static initializers into memory (default `Heap` region) **before**
//! marking `ReadOnly` via `set_region`. The bytecode container stays in host
//! memory.
//!
//! Optional extras beyond the fixed API: [`BumpArena`] (a monotonic bump arena
//! for the dynamic `Heap` region; v1 exposes only `StorageStack` `WithStorage`
//! blocks to guest code), [`LinearMemory::record_read`]/[`record_write`],
//! [`AccessRecord`], [`LinearMemory::mark_range_warm`],
//! [`LinearMemory::page_count`] and [`LinearMemory::is_empty`]. None of them
//! is required to use the core API.
//!
//! Evidence:
//! - `ashen: crates/vm-memory/src/lib.rs` (region table, warm/dirty accounting,
//!   bounds-error style; reference checkout, not vendored)
//! - `rattle: logic/semantics/README.md` (blocks, addresses chosen by the
//!   machine, pointer provenance)
//! - `rattle: compiler/mir/src/body.rt` (`WithStorage`)
//! - `docs/research/near-constraints.md` (64 MiB / 128 MiB, 64 KiB wasm pages)

extern crate alloc;

#[cfg(kani)]
mod kani;

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;
use vm_spec::limits::{ResourceLimits, MAX_GUEST_ADDRESSABLE_BYTES_V1};
use vm_spec::ErrorCode;
use vm_types::GuestAddr;

/// Logical pricing page size in bytes (4 KiB, `vm_spec::LOGICAL_PAGE_BYTES_V1`).
pub const LOGICAL_PAGE_BYTES: usize = vm_spec::LOGICAL_PAGE_BYTES_V1 as usize;

/// Guest memory region (`docs/design/CONVENTIONS.md` §4).
///
/// Regions are assigned per logical 4 KiB page by
/// [`LinearMemory::set_region`]. Internal VM operations may read every mapped
/// region and write `Heap`/`StorageStack`/`Stack`; **guest-addressable**
/// `Place`/`SYSCALL` accesses may read `ReadOnly`/`Heap`/`StorageStack`
/// and write `Heap`/`StorageStack` only (never `Stack`, which holds frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PageRegion {
    /// Reserved page 0 `[0, NULL_PAGE_BYTES_V1)`: unmapped, so null pointers
    /// fault with `OutOfRegion` (300) and `Option<&T>` niche invariants hold.
    Null,
    /// Statics / rodata / constant-pool image: read-only.
    ReadOnly,
    /// Dynamic heap arena (guest allocator / `BumpArena`): read/write.
    Heap,
    /// Strict LIFO `WithStorage` shadow-stack arena: read/write, guest-addressable
    /// through the pointer stored in the `WithStorage` local.
    StorageStack,
    /// VM call frames (locals, temp blocks, operand reservations): internal only;
    /// guest `LOAD`/`STORE`/`SYSCALL` accesses are `AccessViolation` (304).
    Stack,
}

impl PageRegion {
    /// Whether this region is mapped and readable by the **VM implementation**.
    pub const fn allows_read(self) -> bool {
        !self.is_null()
    }

    /// Whether writes are permitted by the **VM implementation**.
    pub const fn allows_write(self) -> bool {
        matches!(
            self,
            PageRegion::Heap | PageRegion::StorageStack | PageRegion::Stack
        )
    }

    /// Whether a guest `Place`/syscall buffer may read this region.
    /// `Stack` (frames) and `Null` are not guest-addressable.
    pub const fn guest_allows_read(self) -> bool {
        matches!(
            self,
            PageRegion::ReadOnly | PageRegion::Heap | PageRegion::StorageStack
        )
    }

    /// Whether a guest `Place`/syscall buffer may write this region.
    pub const fn guest_allows_write(self) -> bool {
        matches!(self, PageRegion::Heap | PageRegion::StorageStack)
    }

    /// True for the reserved unmapped null page.
    pub const fn is_null(self) -> bool {
        matches!(self, PageRegion::Null)
    }

    /// Whether this region is read-only by construction.
    pub const fn is_read_only(self) -> bool {
        matches!(self, PageRegion::ReadOnly)
    }
}

/// Contiguous page-aligned region descriptor (internal to `LinearMemory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RegionSpan {
    start: usize,
    end: usize,
    region: PageRegion,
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

/// One range in a batched access preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessSpec {
    pub addr: GuestAddr,
    pub len: usize,
    pub write: bool,
    pub internal: bool,
}

impl AccessSpec {
    /// Zero-length placeholder for fixed-size caller arrays.
    pub const EMPTY: Self = Self {
        addr: 0,
        len: 0,
        write: false,
        internal: false,
    };
}

/// Single linear guest memory for rattle-vm v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinearMemory {
    /// Virtual guest memory length in bytes; backing chunks materialize lazily.
    virtual_len: usize,
    /// Sorted, contiguous region spans covering `[0, virtual_len)`.
    spans: Vec<RegionSpan>,
    /// One lazy 4 KiB backing chunk per logical page (`None` reads as zeros).
    chunks: Vec<Option<Vec<u8>>>,
    /// Bit vector of warm logical pages (bit `p` = page `p` has been touched).
    warm_bits: Vec<u64>,
    /// Bit vector of dirty logical pages (bit `p` = page `p` has been written).
    dirty_bits: Vec<u64>,
    /// Scratch union bitsets used by [`Self::preview_union_accesses`];
    /// always zero outside a call.
    scratch_touched: Vec<u64>,
    scratch_dirty: Vec<u64>,
    /// Limits used to size/clamp the memory; returned by [`Self::limits`].
    limits: ResourceLimits,
}

impl LinearMemory {
    /// Create a memory of `size` bytes with default v1 limits.
    ///
    /// `size` is clamped to `ResourceLimits::max_memory_bytes`
    /// (default 64 MiB; see [`Self::new_with_limits`]).
    pub fn new(size: GuestAddr) -> Self {
        Self::new_with_limits(size, ResourceLimits::default())
    }

    /// Create a memory of `size` bytes clamped to `limits.max_memory_bytes`.
    ///
    /// The requested `size` is clamped down to `limits.max_memory_bytes` (so
    /// a hostile `u32::MAX` cannot request a 4 GiB address space). Backing
    /// chunks are **lazily materialized** on first write; unmaterialized pages
    /// read as zero and cost no startup work or gas. Every logical page starts
    /// in the `Heap` region with warm=0, dirty=0.
    pub fn new_with_limits(size: GuestAddr, limits: ResourceLimits) -> Self {
        let requested = size as u64;
        let cap = limits.max_memory_bytes;
        let clamped = if requested > cap { cap } else { requested };
        let len = clamp_to_usize(clamped);

        let page_count = pages_for_len(len);
        let mut chunks: Vec<Option<Vec<u8>>> = Vec::with_capacity(page_count);
        for _ in 0..page_count {
            chunks.push(None);
        }
        let mut spans: Vec<RegionSpan> = Vec::new();
        if len > 0 {
            spans.push(RegionSpan {
                start: 0,
                end: len,
                region: PageRegion::Heap,
            });
        }

        let bit_words = bit_words_for_pages(page_count);
        let warm_bits = vec![0u64; bit_words];
        let dirty_bits = vec![0u64; bit_words];
        let scratch_touched = vec![0u64; bit_words];
        let scratch_dirty = vec![0u64; bit_words];

        Self {
            virtual_len: len,
            spans,
            chunks,
            warm_bits,
            dirty_bits,
            scratch_touched,
            scratch_dirty,
            limits,
        }
    }

    /// Current virtual memory length in bytes.
    pub fn len(&self) -> usize {
        self.virtual_len
    }

    /// True when the memory has zero bytes.
    pub fn is_empty(&self) -> bool {
        self.virtual_len == 0
    }

    /// Number of logical 4 KiB pages in this memory (`ceil(len / 4096)`).
    pub fn page_count(&self) -> u32 {
        self.chunks.len() as u32
    }

    /// Limits this memory was created with.
    pub fn limits(&self) -> ResourceLimits {
        self.limits
    }

    /// Assign `region` to the page-aligned range `[addr, addr + len)`.
    ///
    /// Both `addr` and `len` must be multiples of the 4 KiB logical page
    /// (`BadAddress` 302 otherwise) so region boundaries never share a page
    /// and never overwrite an adjacent region's pricing class. With `len == 0`
    /// this is a no-op after the alignment check. Bounds are checked as a `3xx`
    /// memory fault; on error the span table is unchanged.
    pub fn set_region(
        &mut self,
        addr: GuestAddr,
        len: usize,
        region: PageRegion,
    ) -> Result<(), ErrorCode> {
        if !(addr as usize).is_multiple_of(LOGICAL_PAGE_BYTES)
            || !len.is_multiple_of(LOGICAL_PAGE_BYTES)
        {
            return Err(ErrorCode::BadAddress);
        }
        if len == 0 {
            return Ok(());
        }
        let range = self.checked_range(addr, len)?;
        let mut updated: Vec<RegionSpan> = Vec::with_capacity(self.spans.len() + 2);
        for span in self.spans.iter().copied() {
            if span.end <= range.start || span.start >= range.end {
                updated.push(span);
            } else {
                if span.start < range.start {
                    updated.push(RegionSpan {
                        start: span.start,
                        end: range.start,
                        region: span.region,
                    });
                }
                if span.end > range.end {
                    updated.push(RegionSpan {
                        start: range.end,
                        end: span.end,
                        region: span.region,
                    });
                }
            }
        }
        updated.push(RegionSpan {
            start: range.start,
            end: range.end,
            region,
        });
        updated.sort_unstable_by_key(|span| span.start);
        let mut merged: Vec<RegionSpan> = Vec::with_capacity(updated.len());
        for span in updated {
            if span.start >= span.end {
                continue;
            }
            if let Some(last) = merged.last_mut() {
                if last.region == span.region && last.end == span.start {
                    last.end = span.end;
                    continue;
                }
            }
            merged.push(span);
        }
        self.spans = merged;
        Ok(())
    }

    /// Region of the logical page containing `addr`, or `None` if `addr` is
    /// outside the memory.
    pub fn page_region(&self, addr: GuestAddr) -> Option<PageRegion> {
        let addr_usize = addr as usize;
        if addr_usize >= self.virtual_len {
            return None;
        }
        for span in self.spans.iter() {
            if addr_usize >= span.start && addr_usize < span.end {
                return Some(span.region);
            }
        }
        None
    }

    /// Read one byte at `addr` (guest-addressable permission).
    pub fn read_u8(&self, addr: GuestAddr) -> Result<u8, ErrorCode> {
        let range = self.checked_range_guest(addr, 1, false)?;
        let mut buf = [0u8; 1];
        self.copy_out(&range, &mut buf)?;
        Ok(buf[0])
    }

    /// Internal VM read of one byte (may read `Stack`; never `Null`).
    pub fn internal_read_u8(&self, addr: GuestAddr) -> Result<u8, ErrorCode> {
        let range = self.checked_range_internal(addr, 1, false)?;
        let mut buf = [0u8; 1];
        self.copy_out(&range, &mut buf)?;
        Ok(buf[0])
    }

    /// Read a little-endian `u16` at `addr` (guest-addressable permission).
    pub fn read_u16(&self, addr: GuestAddr) -> Result<u16, ErrorCode> {
        let range = self.checked_range_guest(addr, 2, false)?;
        let mut buf = [0u8; 2];
        self.copy_out(&range, &mut buf)?;
        Ok(u16::from_le_bytes(buf))
    }

    /// Internal VM read of a little-endian `u16`.
    pub fn internal_read_u16(&self, addr: GuestAddr) -> Result<u16, ErrorCode> {
        let range = self.checked_range_internal(addr, 2, false)?;
        let mut buf = [0u8; 2];
        self.copy_out(&range, &mut buf)?;
        Ok(u16::from_le_bytes(buf))
    }

    /// Read a little-endian `u32` at `addr` (guest-addressable permission).
    pub fn read_u32(&self, addr: GuestAddr) -> Result<u32, ErrorCode> {
        let range = self.checked_range_guest(addr, 4, false)?;
        let mut buf = [0u8; 4];
        self.copy_out(&range, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    /// Internal VM read of a little-endian `u32`.
    pub fn internal_read_u32(&self, addr: GuestAddr) -> Result<u32, ErrorCode> {
        let range = self.checked_range_internal(addr, 4, false)?;
        let mut buf = [0u8; 4];
        self.copy_out(&range, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    /// Read a little-endian `u64` at `addr` (guest-addressable permission).
    pub fn read_u64(&self, addr: GuestAddr) -> Result<u64, ErrorCode> {
        let range = self.checked_range_guest(addr, 8, false)?;
        let mut buf = [0u8; 8];
        self.copy_out(&range, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Write one byte at `addr` (requires a writable region).
    pub fn write_u8(&mut self, addr: GuestAddr, val: u8) -> Result<(), ErrorCode> {
        self.copy_into(addr, &[val])
    }

    /// Write a little-endian `u16` at `addr` (requires a writable region).
    pub fn write_u16(&mut self, addr: GuestAddr, val: u16) -> Result<(), ErrorCode> {
        self.copy_into(addr, &val.to_le_bytes())
    }

    /// Write a little-endian `u32` at `addr` (requires a writable region).
    pub fn write_u32(&mut self, addr: GuestAddr, val: u32) -> Result<(), ErrorCode> {
        self.copy_into(addr, &val.to_le_bytes())
    }

    /// Write a little-endian `u64` at `addr` (requires a writable region).
    pub fn write_u64(&mut self, addr: GuestAddr, val: u64) -> Result<(), ErrorCode> {
        self.copy_into(addr, &val.to_le_bytes())
    }

    /// Checked read of `len` bytes at `addr` (returns an owned copy).
    ///
    /// Requires `[addr, addr + len)` to lie inside one readable region.
    /// Unmaterialized pages read as zero. A zero-length read is always
    /// `Ok(vec![])`: no memory access and no bounds/region fault.
    pub fn slice(&self, addr: GuestAddr, len: usize) -> Result<Vec<u8>, ErrorCode> {
        let range = self.checked_range_guest(addr, len, false)?;
        let mut out = alloc::vec![0u8; len];
        if !range.is_empty() {
            self.copy_out(&range, &mut out)?;
        }
        Ok(out)
    }

    /// Internal VM read of `len` bytes (may read frame `Stack` memory).
    ///
    /// Used only by VM-internal value copies/aggregate operations
    /// (`GET_LOCAL`/`SET_LOCAL`/`CONSTRUCT`/`EXTRACT`/`VARIANT_OF`/`CALL`/
    /// `RETURN`); guest `LOAD`/`STORE` and syscall buffers must use the
    /// guest-addressable methods above.
    pub fn internal_slice(&self, addr: GuestAddr, len: usize) -> Result<Vec<u8>, ErrorCode> {
        let range = self.checked_range_internal(addr, len, false)?;
        let mut out = alloc::vec![0u8; len];
        if !range.is_empty() {
            self.copy_out(&range, &mut out)?;
        }
        Ok(out)
    }

    /// Alias of [`Self::slice`] returning an owned byte vector.
    pub fn read_bytes(&self, addr: GuestAddr, len: usize) -> Result<Vec<u8>, ErrorCode> {
        self.slice(addr, len)
    }

    /// Allocation-free guest read into a caller-provided buffer.
    ///
    /// Requires `[addr, addr + out.len())` to lie inside one readable guest
    /// region; unmaterialized pages fill the buffer with zeros.
    pub fn read_into(&self, addr: GuestAddr, out: &mut [u8]) -> Result<(), ErrorCode> {
        let range = self.checked_range_guest(addr, out.len(), false)?;
        out.fill(0);
        if !range.is_empty() {
            self.copy_out(&range, out)?;
        }
        Ok(())
    }

    /// Internal VM allocation-free read into a caller-provided buffer (may
    /// read frame `Stack` memory).
    pub fn internal_read_into(&self, addr: GuestAddr, out: &mut [u8]) -> Result<(), ErrorCode> {
        let range = self.checked_range_internal(addr, out.len(), false)?;
        out.fill(0);
        if !range.is_empty() {
            self.copy_out(&range, out)?;
        }
        Ok(())
    }

    /// Validate a write access without touching memory.
    ///
    /// A zero-length access performs no access and is always `Ok(())`.
    pub fn check_write(&self, addr: GuestAddr, len: usize) -> Result<(), ErrorCode> {
        let _ = self.checked_range_guest(addr, len, true)?;
        Ok(())
    }

    /// Validate a read access without touching memory.
    pub fn check_read(&self, addr: GuestAddr, len: usize) -> Result<(), ErrorCode> {
        let _ = self.checked_range_guest(addr, len, false)?;
        Ok(())
    }

    /// Copy `bytes` into guest memory at `addr` (bounds + write permission).
    ///
    /// Materializes only the 4 KiB chunks touched by the write. A zero-length
    /// copy performs no memory access and never faults. Callers must copy
    /// read-only image bytes before marking those pages `ReadOnly`.
    pub fn copy_into(&mut self, addr: GuestAddr, bytes: &[u8]) -> Result<(), ErrorCode> {
        if bytes.is_empty() {
            return Ok(());
        }
        let range = self.checked_range_guest(addr, bytes.len(), true)?;
        self.copy_in(&range, bytes)
    }

    /// Internal VM write into frame/aggregate storage (may write `Stack`).
    pub fn internal_copy_into(&mut self, addr: GuestAddr, bytes: &[u8]) -> Result<(), ErrorCode> {
        if bytes.is_empty() {
            return Ok(());
        }
        let range = self.checked_range_internal(addr, bytes.len(), true)?;
        self.copy_in(&range, bytes)
    }

    /// Compatibility mutable slice into writable memory (host/legacy API).
    ///
    /// The sparse backing store can expose a contiguous `&mut [u8]` only
    /// within one 4 KiB logical page; multi-page ranges return `InternalError`
    /// and callers should use `copy_into`/`internal_copy_into` instead.
    /// Permissions are VM-internal writable (`Heap`, `StorageStack`, `Stack`);
    /// guest bytecode still uses guest-only permission checks.
    pub fn slice_mut(&mut self, addr: GuestAddr, len: usize) -> Result<&mut [u8], ErrorCode> {
        if len == 0 {
            return Ok(&mut []);
        }
        let range = self.checked_range_internal(addr, len, true)?;
        let start_page = range.start / LOGICAL_PAGE_BYTES;
        let end_page = (range.end - 1) / LOGICAL_PAGE_BYTES;
        if start_page != end_page {
            return Err(ErrorCode::InternalError);
        }
        let offset = range.start % LOGICAL_PAGE_BYTES;
        let chunk_len = core::cmp::min(
            LOGICAL_PAGE_BYTES,
            self.virtual_len
                .saturating_sub(start_page * LOGICAL_PAGE_BYTES),
        );
        let slot = self
            .chunks
            .get_mut(start_page)
            .ok_or(ErrorCode::InternalError)?;
        if slot.is_none() {
            *slot = Some(alloc::vec![0u8; chunk_len]);
        }
        let chunk = slot.as_mut().ok_or(ErrorCode::InternalError)?;
        chunk
            .get_mut(offset..offset + len)
            .ok_or(ErrorCode::InternalError)
    }

    /// Zero `len` guest bytes at `addr` (bounds + write permission).
    ///
    /// Unmaterialized chunks already read as zero and stay unmaterialized;
    /// materialized chunks are cleared in place. Warm/dirty bits are untouched.
    pub fn zero_range(&mut self, addr: GuestAddr, len: usize) -> Result<(), ErrorCode> {
        if len == 0 {
            return Ok(());
        }
        let range = self.checked_range_guest(addr, len, true)?;
        let mut pos = range.start;
        while pos < range.end {
            let page = pos / LOGICAL_PAGE_BYTES;
            let offset = pos % LOGICAL_PAGE_BYTES;
            let end = core::cmp::min((page + 1) * LOGICAL_PAGE_BYTES, range.end);
            let count = end - pos;
            if let Some(slot) = self.chunks.get_mut(page) {
                if let Some(chunk) = slot.as_mut() {
                    if let Some(dst) = chunk.get_mut(offset..offset + count) {
                        dst.fill(0);
                    } else {
                        return Err(ErrorCode::InternalError);
                    }
                }
            }
            pos = end;
        }
        Ok(())
    }

    /// Internal VM memmove (may copy between frames/temp blocks and guest memory).
    ///
    /// Uses no intermediate buffer: overlapping source/destination is safe and
    /// snake-copy queries only the charged pages. Permissions are the internal
    /// (VM-owned) form; charging and warm/dirty accounting remain the caller's job.
    pub fn copy_within(
        &mut self,
        src: GuestAddr,
        dst: GuestAddr,
        len: usize,
    ) -> Result<(), ErrorCode> {
        if len == 0 {
            return Ok(());
        }
        let src_range = self.checked_range_internal(src, len, false)?;
        let dst_range = self.checked_range_internal(dst, len, true)?;
        let mut done = 0usize;
        while done < len {
            let remaining = len - done;
            let (s, d, count) = if dst_range.start > src_range.start {
                let s = src_range.start + remaining;
                let d = dst_range.start + remaining;
                let so = (s - 1) % LOGICAL_PAGE_BYTES;
                let doff = (d - 1) % LOGICAL_PAGE_BYTES;
                let count = core::cmp::min(core::cmp::min(so + 1, doff + 1), remaining);
                (s - count, d - count, count)
            } else {
                let s = src_range.start + done;
                let d = dst_range.start + done;
                let so = s % LOGICAL_PAGE_BYTES;
                let doff = d % LOGICAL_PAGE_BYTES;
                let count = core::cmp::min(
                    core::cmp::min(LOGICAL_PAGE_BYTES - so, LOGICAL_PAGE_BYTES - doff),
                    remaining,
                );
                (s, d, count)
            };
            self.copy_chunk(
                s / LOGICAL_PAGE_BYTES,
                s % LOGICAL_PAGE_BYTES,
                d / LOGICAL_PAGE_BYTES,
                d % LOGICAL_PAGE_BYTES,
                count,
            )?;
            done += count;
        }
        Ok(())
    }

    fn copy_chunk(
        &mut self,
        sp: usize,
        so: usize,
        dp: usize,
        doff: usize,
        count: usize,
    ) -> Result<(), ErrorCode> {
        if sp == dp {
            let slot = self.chunks.get_mut(dp).ok_or(ErrorCode::InternalError)?;
            if slot.is_none() {
                return Ok(());
            }
            let chunk = slot.as_mut().ok_or(ErrorCode::InternalError)?;
            if so + count > chunk.len() || doff + count > chunk.len() {
                return Err(ErrorCode::InternalError);
            }
            chunk.copy_within(so..so + count, doff);
            return Ok(());
        }
        let dst_chunk_len = core::cmp::min(
            LOGICAL_PAGE_BYTES,
            self.virtual_len.saturating_sub(dp * LOGICAL_PAGE_BYTES),
        );
        let src_has = self.chunks.get(sp).and_then(|slot| slot.as_ref()).is_some();
        if !src_has {
            if let Some(chunk) = self.chunks.get_mut(dp).and_then(|slot| slot.as_mut()) {
                let dst = chunk
                    .get_mut(doff..doff + count)
                    .ok_or(ErrorCode::InternalError)?;
                dst.fill(0);
            }
            return Ok(());
        }
        {
            let slot = self.chunks.get_mut(dp).ok_or(ErrorCode::InternalError)?;
            if slot.is_none() {
                *slot = Some(alloc::vec![0u8; dst_chunk_len]);
            }
        }
        let (src_slot, dst_slot) = if sp < dp {
            let (left, right) = self.chunks.split_at_mut(dp);
            (left.get(sp), right.first_mut())
        } else {
            let (left, right) = self.chunks.split_at_mut(sp);
            (right.first(), left.get_mut(dp))
        };
        let src = src_slot
            .and_then(|slot| slot.as_ref())
            .ok_or(ErrorCode::InternalError)?
            .get(so..so + count)
            .ok_or(ErrorCode::InternalError)?;
        let dst = dst_slot
            .and_then(|slot| slot.as_mut())
            .ok_or(ErrorCode::InternalError)?
            .get_mut(doff..doff + count)
            .ok_or(ErrorCode::InternalError)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Internal VM zero-fill (may zero frame `Stack`/temp blocks).
    pub fn internal_zero_range(&mut self, addr: GuestAddr, len: usize) -> Result<(), ErrorCode> {
        if len == 0 {
            return Ok(());
        }
        let range = self.checked_range_internal(addr, len, true)?;
        let mut pos = range.start;
        while pos < range.end {
            let page = pos / LOGICAL_PAGE_BYTES;
            let offset = pos % LOGICAL_PAGE_BYTES;
            let end = core::cmp::min((page + 1) * LOGICAL_PAGE_BYTES, range.end);
            let count = end - pos;
            if let Some(slot) = self.chunks.get_mut(page) {
                if let Some(chunk) = slot.as_mut() {
                    if let Some(dst) = chunk.get_mut(offset..offset + count) {
                        dst.fill(0);
                    } else {
                        return Err(ErrorCode::InternalError);
                    }
                }
            }
            pos = end;
        }
        Ok(())
    }

    /// Copy bytes from guest chunks into `out` (length == range.len()).
    fn copy_out(&self, range: &Range<usize>, out: &mut [u8]) -> Result<(), ErrorCode> {
        if range.is_empty() {
            return Ok(());
        }
        let base = range.start;
        let mut pos = range.start;
        while pos < range.end {
            let page = pos / LOGICAL_PAGE_BYTES;
            let offset = pos % LOGICAL_PAGE_BYTES;
            let end = core::cmp::min((page + 1) * LOGICAL_PAGE_BYTES, range.end);
            let count = end - pos;
            let dst_start = pos - base;
            let dst = out
                .get_mut(dst_start..dst_start + count)
                .ok_or(ErrorCode::InternalError)?;
            if let Some(slot) = self.chunks.get(page) {
                if let Some(chunk) = slot.as_ref() {
                    let src = chunk
                        .get(offset..offset + count)
                        .ok_or(ErrorCode::InternalError)?;
                    dst.copy_from_slice(src);
                }
            }
            pos = end;
        }
        Ok(())
    }

    /// Copy `bytes` (length == range.len()) into guest chunks, materializing
    /// any touched 4 KiB page lazily.
    fn copy_in(&mut self, range: &Range<usize>, bytes: &[u8]) -> Result<(), ErrorCode> {
        if range.is_empty() {
            return Ok(());
        }
        let base = range.start;
        let mut pos = range.start;
        while pos < range.end {
            let page = pos / LOGICAL_PAGE_BYTES;
            let offset = pos % LOGICAL_PAGE_BYTES;
            let end = core::cmp::min((page + 1) * LOGICAL_PAGE_BYTES, range.end);
            let count = end - pos;
            let src_start = pos - base;
            let src = bytes
                .get(src_start..src_start + count)
                .ok_or(ErrorCode::InternalError)?;
            let chunk_len = core::cmp::min(
                LOGICAL_PAGE_BYTES,
                self.virtual_len.saturating_sub(page * LOGICAL_PAGE_BYTES),
            );
            let slot = self.chunks.get_mut(page).ok_or(ErrorCode::InternalError)?;
            if slot.is_none() {
                *slot = Some(alloc::vec![0u8; chunk_len]);
            }
            if let Some(chunk) = slot.as_mut() {
                let dst = chunk
                    .get_mut(offset..offset + count)
                    .ok_or(ErrorCode::InternalError)?;
                dst.copy_from_slice(src);
            } else {
                return Err(ErrorCode::InternalError);
            }
            pos = end;
        }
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

    /// Clear per-call warm/dirty bits and zero all writable regions, preserving `ReadOnly`.
    pub fn reset_for_call(&mut self) {
        self.warm_bits.fill(0);
        self.dirty_bits.fill(0);
        for page in 0..self.chunks.len() {
            let addr = (page * LOGICAL_PAGE_BYTES) as GuestAddr;
            if self.page_region(addr) != Some(PageRegion::ReadOnly) {
                self.chunks[page] = None;
            }
        }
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
        let range = self.checked_range_guest(addr, len, false)?;
        Ok(self.record_range(&range, false))
    }

    /// Internal VM read record (may touch frame `Stack` pages).
    pub fn internal_record_read(
        &mut self,
        addr: GuestAddr,
        len: usize,
    ) -> Result<AccessRecord, ErrorCode> {
        let range = self.checked_range_internal(addr, len, false)?;
        Ok(self.record_range(&range, false))
    }

    /// Optional: validate a write access and update warm + dirty bookkeeping.
    ///
    /// Permissions are checked before any bit is flipped (a faulting write
    /// touches nothing).
    pub fn record_write(&mut self, addr: GuestAddr, len: usize) -> Result<AccessRecord, ErrorCode> {
        let range = self.checked_range_guest(addr, len, true)?;
        Ok(self.record_range(&range, true))
    }

    /// Internal VM write record (may touch frame `Stack` pages).
    pub fn internal_record_write(
        &mut self,
        addr: GuestAddr,
        len: usize,
    ) -> Result<AccessRecord, ErrorCode> {
        let range = self.checked_range_internal(addr, len, true)?;
        Ok(self.record_range(&range, true))
    }

    /// Pure cost preview: validate a read and report the page overlay deltas
    /// **without mutating** warm/dirty bits.
    ///
    /// Callers (vm-exec-core) use this to price a memory op through `vm-gas`
    /// before mutating bytes, keeping `step()` side-effect-free when the charge
    /// fails. A faulting access returns the `3xx` code and flips nothing.
    pub fn preview_read(&self, addr: GuestAddr, len: usize) -> Result<AccessRecord, ErrorCode> {
        let range = self.checked_range_guest(addr, len, false)?;
        Ok(self.preview_range(&range, false))
    }

    /// Internal VM read preview (may touch frame `Stack` pages).
    pub fn internal_preview_read(
        &self,
        addr: GuestAddr,
        len: usize,
    ) -> Result<AccessRecord, ErrorCode> {
        let range = self.checked_range_internal(addr, len, false)?;
        Ok(self.preview_range(&range, false))
    }

    /// Pure cost preview for a write: validate and report cold/dirty page
    /// deltas without mutating warm/dirty bits.
    pub fn preview_write(&self, addr: GuestAddr, len: usize) -> Result<AccessRecord, ErrorCode> {
        let range = self.checked_range_guest(addr, len, true)?;
        Ok(self.preview_range(&range, true))
    }

    /// Internal VM write preview (may touch frame `Stack` pages).
    pub fn internal_preview_write(
        &self,
        addr: GuestAddr,
        len: usize,
    ) -> Result<AccessRecord, ErrorCode> {
        let range = self.checked_range_internal(addr, len, true)?;
        Ok(self.preview_range(&range, true))
    }
    /// Pure cost preview for a two-range copy: validate the read and write
    /// ranges and report both records as if the read pages were already warm
    /// (the combined charge rule of `docs/design/gas-v1.md` §3.3). No bits are
    /// mutated; a faulting range returns the same `3xx` error without marking.
    pub fn preview_copy_records(
        &self,
        read_addr: GuestAddr,
        read_len: usize,
        write_addr: GuestAddr,
        write_len: usize,
    ) -> Result<(AccessRecord, AccessRecord), ErrorCode> {
        self.preview_copy_records_with(read_addr, read_len, false, write_addr, write_len, false)
    }

    /// Same as [`Self::preview_copy_records`], with explicit VM-internal vs
    /// guest-addressable permission for each side of the copy.
    pub fn preview_copy_records_with(
        &self,
        read_addr: GuestAddr,
        read_len: usize,
        read_internal: bool,
        write_addr: GuestAddr,
        write_len: usize,
        write_internal: bool,
    ) -> Result<(AccessRecord, AccessRecord), ErrorCode> {
        let read_range = if read_internal {
            self.checked_range_internal(read_addr, read_len, false)?
        } else {
            self.checked_range_guest(read_addr, read_len, false)?
        };
        let write_range = if write_internal {
            self.checked_range_internal(write_addr, write_len, true)?
        } else {
            self.checked_range_guest(write_addr, write_len, true)?
        };
        let read_record = self.preview_range(&read_range, false);
        let mut write_record = self.preview_range(&write_range, true);
        if !read_range.is_empty() && !write_range.is_empty() {
            let read_start = (read_range.start / LOGICAL_PAGE_BYTES) as u32;
            let read_end = ((read_range.end - 1) / LOGICAL_PAGE_BYTES) as u32;
            let write_start = (write_range.start / LOGICAL_PAGE_BYTES) as u32;
            let write_end = ((write_range.end - 1) / LOGICAL_PAGE_BYTES) as u32;
            let overlap_start = write_start.max(read_start);
            let overlap_end = write_end.min(read_end);
            if overlap_start <= overlap_end {
                let overlap_cold = count_unset_range(&self.warm_bits, overlap_start, overlap_end);
                write_record.newly_touched_pages = write_record
                    .newly_touched_pages
                    .saturating_sub(overlap_cold);
                write_record.is_cold = write_record.newly_touched_pages > 0;
            }
        }
        Ok((read_record, write_record))
    }

    /// Preview a sequence of accesses as one combined pre-effect charge.
    ///
    /// Each spec is validated in order (internal/guest permission per
    /// `internal`); every non-empty range then reports its `AccessRecord`
    /// with cold/dirty page counts shared across earlier specs in the batch:
    /// each cold page contributes `newly_touched_pages` once and each clean
    /// written page contributes `newly_dirty_pages` once. The visitor receives
    /// `(is_heap_region, write, record)`; warm/dirty bits are not mutated and
    /// the scratch union bitsets are cleared on both success and error.
    pub fn preview_union_accesses<F>(
        &mut self,
        specs: &[AccessSpec],
        mut visit: F,
    ) -> Result<(), ErrorCode>
    where
        F: FnMut(bool, bool, &AccessRecord) -> Result<(), ErrorCode>,
    {
        for word in self.scratch_touched.iter_mut() {
            *word = 0;
        }
        for word in self.scratch_dirty.iter_mut() {
            *word = 0;
        }
        let mut outcome = Ok(());
        for spec in specs {
            let range = if spec.internal {
                self.checked_range_internal(spec.addr, spec.len, spec.write)
            } else {
                self.checked_range_guest(spec.addr, spec.len, spec.write)
            };
            let range = match range {
                Ok(range) => range,
                Err(code) => {
                    outcome = Err(code);
                    break;
                }
            };
            if range.is_empty() {
                continue;
            }
            let is_heap = matches!(
                self.page_region(spec.addr),
                Some(PageRegion::Heap) | Some(PageRegion::StorageStack)
            );
            let start_page = (range.start / LOGICAL_PAGE_BYTES) as u32;
            let end_page = ((range.end - 1) / LOGICAL_PAGE_BYTES) as u32;
            let mut newly_touched = 0u32;
            let mut newly_dirty = 0u32;
            let mut page = start_page;
            while page <= end_page {
                let word_idx = (page / 64) as usize;
                let mask = 1u64 << (page % 64);
                let warm = self.warm_bits.get(word_idx).copied().unwrap_or(0) & mask != 0;
                let seen = self.scratch_touched.get(word_idx).copied().unwrap_or(0) & mask != 0;
                if !warm && !seen {
                    newly_touched += 1;
                    if let Some(word) = self.scratch_touched.get_mut(word_idx) {
                        *word |= mask;
                    }
                }
                if spec.write {
                    let dirty = self.dirty_bits.get(word_idx).copied().unwrap_or(0) & mask != 0;
                    let seen_dirty =
                        self.scratch_dirty.get(word_idx).copied().unwrap_or(0) & mask != 0;
                    if !dirty && !seen_dirty {
                        newly_dirty += 1;
                        if let Some(word) = self.scratch_dirty.get_mut(word_idx) {
                            *word |= mask;
                        }
                    }
                }
                page += 1;
            }
            let record = AccessRecord {
                is_cold: newly_touched > 0,
                crosses_page_boundary: start_page != end_page,
                newly_touched_pages: newly_touched,
                newly_dirty_pages: newly_dirty,
            };
            if let Err(code) = visit(is_heap, spec.write, &record) {
                outcome = Err(code);
                break;
            }
        }
        for word in self.scratch_touched.iter_mut() {
            *word = 0;
        }
        for word in self.scratch_dirty.iter_mut() {
            *word = 0;
        }
        outcome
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
        if len == 0 {
            return Ok(0..0);
        }
        // Signed 32-bit pointer offsets must never wrap: the highest addressable
        // guest byte is MAX_GUEST_ADDR_V1 (0x7FFF_FFFF), so the exclusive end
        // is MAX_GUEST_ADDRESSABLE_BYTES_V1 (0x8000_0000).
        if end > MAX_GUEST_ADDRESSABLE_BYTES_V1 {
            return Err(ErrorCode::BadAddress);
        }
        let mem_len = self.virtual_len as u64;
        if start >= mem_len {
            return Err(ErrorCode::OutOfRegion);
        }
        if end > mem_len {
            return Err(ErrorCode::OutOfBounds);
        }
        Ok(start as usize..end as usize)
    }

    /// Validate a guest-addressable range (bounds + guest read/write permission).
    fn checked_range_guest(
        &self,
        addr: GuestAddr,
        len: usize,
        write: bool,
    ) -> Result<Range<usize>, ErrorCode> {
        let range = self.checked_range(addr, len)?;
        self.check_range(&range, write, false)?;
        Ok(range)
    }

    /// Validate a VM-internal range (bounds + internal read/write permission).
    fn checked_range_internal(
        &self,
        addr: GuestAddr,
        len: usize,
        write: bool,
    ) -> Result<Range<usize>, ErrorCode> {
        let range = self.checked_range(addr, len)?;
        self.check_range(&range, write, true)?;
        Ok(range)
    }

    /// Check single-region containment and permission in O(1).
    ///
    /// The range must lie inside one mapped region (crossing a region end is
    /// `OutOfBounds` 303); `Null` is `OutOfRegion` 300; permission denial is
    /// `AccessViolation` 304. `internal` selects VM-internal vs guest-addressable
    /// permissions (see [`PageRegion`]).
    fn check_range(
        &self,
        range: &Range<usize>,
        write: bool,
        internal: bool,
    ) -> Result<(), ErrorCode> {
        if range.is_empty() {
            return Ok(());
        }
        let mut containing: Option<RegionSpan> = None;
        for span in self.spans.iter() {
            if range.start >= span.start && range.start < span.end {
                containing = Some(*span);
                break;
            }
        }
        let span = match containing {
            Some(span) => span,
            None => return Err(ErrorCode::OutOfRegion),
        };
        if range.end > span.end {
            return Err(ErrorCode::OutOfBounds);
        }
        if span.region.is_null() {
            return Err(ErrorCode::OutOfRegion);
        }
        let allowed = if internal {
            if write {
                span.region.allows_write()
            } else {
                span.region.allows_read()
            }
        } else if write {
            span.region.guest_allows_write()
        } else {
            span.region.guest_allows_read()
        };
        if !allowed {
            return Err(ErrorCode::AccessViolation);
        }
        Ok(())
    }

    /// Compute warm/dirty deltas for a validated range without mutating bits.
    fn preview_range(&self, range: &Range<usize>, is_write: bool) -> AccessRecord {
        if range.is_empty() {
            return AccessRecord {
                is_cold: false,
                crosses_page_boundary: false,
                newly_touched_pages: 0,
                newly_dirty_pages: 0,
            };
        }
        let start_page = (range.start / LOGICAL_PAGE_BYTES) as u32;
        let end_page = ((range.end - 1) / LOGICAL_PAGE_BYTES) as u32;
        let newly_touched_pages = count_unset_range(&self.warm_bits, start_page, end_page);
        let newly_dirty_pages = if is_write {
            count_unset_range(&self.dirty_bits, start_page, end_page)
        } else {
            0
        };
        AccessRecord {
            is_cold: newly_touched_pages > 0,
            crosses_page_boundary: start_page != end_page,
            newly_touched_pages,
            newly_dirty_pages,
        }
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
        let start_page = (range.start / LOGICAL_PAGE_BYTES) as u32;
        let end_page = ((range.end - 1) / LOGICAL_PAGE_BYTES) as u32;
        let crosses_page_boundary = start_page != end_page;
        let newly_touched_pages = set_range_count(&mut self.warm_bits, start_page, end_page);
        let newly_dirty_pages = if is_write {
            set_range_count(&mut self.dirty_bits, start_page, end_page)
        } else {
            0
        };
        AccessRecord {
            is_cold: newly_touched_pages > 0,
            crosses_page_boundary,
            newly_touched_pages,
            newly_dirty_pages,
        }
    }
}

/// Optional monotonic bump arena for the `Heap` region (dynamic allocations).
///
/// Rattle MIR's `WithStorage(Local, Ty, body)` blocks use a strict LIFO
/// shadow-stack arena ([`ShadowStackArena`]) instead, so a bounded loop with a
/// local `WithStorage` buffer cannot leak heap; this bump arena is reserved
/// for dynamic guest allocations (`rattle: library/heap/src/alloc.rt` uses
/// `map_pages`, unavailable with `has_mapping = false`;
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

/// Strict LIFO shadow-stack arena for lexically scoped `WithStorage` blocks.
///
/// `ALLOC_STORAGE` pushes one block; `FREE_STORAGE` pops the most recent
/// block and restores the exact previous cursor (including any alignment
/// padding). Unlike a monotonic bump arena it cannot leak across loop
/// iterations, and freeing out of order is impossible: only the top block can
/// be popped. Blocks are zero-filled by the caller (`LinearMemory::zero_range`)
/// on entry so stale bytes are never observable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowStackArena {
    base: GuestAddr,
    limit: GuestAddr,
    cursor: GuestAddr,
    /// (previous cursor, block start) for each active block, LIFO.
    frames: Vec<(GuestAddr, GuestAddr)>,
}

impl ShadowStackArena {
    /// Create an arena over `[base, limit)` (limit exclusive).
    pub fn new(base: GuestAddr, limit: GuestAddr) -> Self {
        Self::with_capacity(base, limit, 0)
    }

    /// Create an arena with preallocated block-mark capacity.
    pub fn with_capacity(base: GuestAddr, limit: GuestAddr, capacity: usize) -> Self {
        Self {
            base,
            limit,
            cursor: base,
            frames: Vec::with_capacity(capacity),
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

    /// Current cursor.
    pub const fn cursor(&self) -> GuestAddr {
        self.cursor
    }

    /// Number of active `WithStorage` blocks.
    pub fn depth(&self) -> usize {
        self.frames.len()
    }

    /// Allocate one aligned block (push). Returns its start address.
    ///
    /// Deterministic faults: `BadAddress` (302) for a zero/non-power-of-two
    /// alignment or 32-bit ceiling overflow; `HeapOverflow` (201) if the block
    /// exceeds `limit`. A zero-size allocation pushes a zero-length block and
    /// is still popped by the matching `free`.
    pub fn alloc(&mut self, size: u32, align: u32) -> Result<GuestAddr, ErrorCode> {
        if align == 0 || !align.is_power_of_two() {
            return Err(ErrorCode::BadAddress);
        }
        let align64 = align as u64;
        let prev_cursor = self.cursor as u64;
        let aligned = (prev_cursor
            .checked_add(align64 - 1)
            .ok_or(ErrorCode::BadAddress)?)
            & !(align64 - 1);
        let end = aligned
            .checked_add(size as u64)
            .ok_or(ErrorCode::BadAddress)?;
        if end > MAX_GUEST_ADDRESSABLE_BYTES_V1 {
            return Err(ErrorCode::BadAddress);
        }
        if end > self.limit as u64 {
            return Err(ErrorCode::HeapOverflow);
        }
        self.frames.push((self.cursor, aligned as GuestAddr));
        self.cursor = end as GuestAddr;
        Ok(aligned as GuestAddr)
    }

    /// Free the most recent block (pop) and restore the exact previous cursor.
    ///
    /// Returns `InternalError` (602) if no block is active (strict LIFO: a
    /// non-top block cannot be freed).
    pub fn free(&mut self) -> Result<(), ErrorCode> {
        let (prev_cursor, _start) = self.frames.pop().ok_or(ErrorCode::InternalError)?;
        self.cursor = prev_cursor;
        Ok(())
    }

    /// Save the current cursor and shadow-stack depth (a frame's storage mark).
    pub fn mark(&self) -> (GuestAddr, usize) {
        (self.cursor, self.frames.len())
    }

    /// Free every active block and return to the arena base (trap unwind).
    pub fn reset(&mut self) {
        self.frames.clear();
        self.cursor = self.base;
    }

    /// Restore a previously saved mark, freeing every block allocated since it.
    pub fn restore(&mut self, mark: (GuestAddr, usize)) -> Result<(), ErrorCode> {
        if mark.1 > self.frames.len() || mark.0 < self.base || mark.0 > self.limit {
            return Err(ErrorCode::InternalError);
        }
        self.frames.truncate(mark.1);
        self.cursor = mark.0;
        Ok(())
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
        len / LOGICAL_PAGE_BYTES + usize::from(!len.is_multiple_of(LOGICAL_PAGE_BYTES))
    }
}

/// Number of `u64` words needed for `pages` bits.
fn bit_words_for_pages(pages: usize) -> usize {
    if pages == 0 {
        0
    } else {
        pages / 64 + usize::from(!pages.is_multiple_of(64))
    }
}

/// 64-bit mask for bits `start_bit..=end_bit` within one word.
fn word_mask(start_bit: u32, end_bit: u32) -> u64 {
    let low = if start_bit == 0 {
        u64::MAX
    } else {
        u64::MAX << start_bit
    };
    let high = if end_bit == 63 {
        u64::MAX
    } else {
        (1u64 << (end_bit + 1)) - 1
    };
    low & high
}

/// Number of unset bits in the inclusive page range, scanning 64 pages per
/// word (`u64::count_ones`), not one page at a time.
fn count_unset_range(bits: &[u64], start_page: u32, end_page: u32) -> u32 {
    if start_page == end_page {
        let Some(word) = bits.get((start_page / 64) as usize) else {
            return 0;
        };
        let mask = 1u64 << (start_page % 64);
        return u32::from(*word & mask == 0);
    }
    let mut count = 0u32;
    let first_word = (start_page / 64) as usize;
    let last_word = (end_page / 64) as usize;
    let mut word_idx = first_word;
    while word_idx <= last_word {
        let lo = if word_idx == first_word {
            start_page % 64
        } else {
            0
        };
        let hi = if word_idx == last_word {
            end_page % 64
        } else {
            63
        };
        let mask = word_mask(lo, hi);
        if let Some(word) = bits.get(word_idx) {
            count = count.saturating_add((!word & mask).count_ones());
        }
        word_idx += 1;
    }
    count
}

/// Set all bits in the inclusive page range and return how many flipped 0 -> 1.
fn set_range_count(bits: &mut [u64], start_page: u32, end_page: u32) -> u32 {
    if start_page == end_page {
        let Some(word) = bits.get_mut((start_page / 64) as usize) else {
            return 0;
        };
        let mask = 1u64 << (start_page % 64);
        let newly = *word & mask == 0;
        *word |= mask;
        return u32::from(newly);
    }
    let mut count = 0u32;
    let first_word = (start_page / 64) as usize;
    let last_word = (end_page / 64) as usize;
    let mut word_idx = first_word;
    while word_idx <= last_word {
        let lo = if word_idx == first_word {
            start_page % 64
        } else {
            0
        };
        let hi = if word_idx == last_word {
            end_page % 64
        } else {
            63
        };
        let mask = word_mask(lo, hi);
        if let Some(word) = bits.get_mut(word_idx) {
            let newly = !*word & mask;
            count = count.saturating_add(newly.count_ones());
            *word |= mask;
        }
        word_idx += 1;
    }
    count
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
        assert_eq!(
            memory.slice(0, 8192).expect("in bounds").as_slice(),
            &[0u8; 8192][..]
        );
        // Backing chunks stay lazy until written; reads still return zeros.
        assert!(memory.chunks.iter().all(|chunk| chunk.is_none()));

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

        let mut lazy = LinearMemory::new(3 * 4096);
        lazy.write_u8(4096, 7).expect("write page 1");
        assert!(lazy.chunks[0].is_none());
        assert!(lazy.chunks[1].is_some());
        assert!(lazy.chunks[2].is_none());
    }

    #[test]
    fn regions_are_page_granular_and_checked() {
        let mut memory = LinearMemory::new(3 * 4096);
        assert_eq!(memory.page_region(0), Some(PageRegion::Heap));

        memory
            .set_region(0, 4096, PageRegion::Null)
            .expect("set null");
        memory
            .set_region(4096, 4096, PageRegion::ReadOnly)
            .expect("set ro");
        memory
            .set_region(8192, 4096, PageRegion::Stack)
            .expect("set stack");

        assert_eq!(memory.page_region(0), Some(PageRegion::Null));
        assert_eq!(memory.page_region(4095), Some(PageRegion::Null));
        assert_eq!(memory.page_region(4096), Some(PageRegion::ReadOnly));
        assert_eq!(memory.page_region(8191), Some(PageRegion::ReadOnly));
        assert_eq!(memory.page_region(8192), Some(PageRegion::Stack));
        assert_eq!(memory.page_region(12287), Some(PageRegion::Stack));
        assert_eq!(memory.page_region(12288), None);
        assert_eq!(memory.page_region(u32::MAX), None);

        // Null is unreadable; ReadOnly is readable but not writable; Stack is
        // VM-internal only (guest Places/syscall buffers reject it).
        assert_eq!(memory.read_u8(0), Err(ErrorCode::OutOfRegion));
        assert!(memory.read_u8(4096).is_ok());
        assert_eq!(memory.write_u8(8192, 7), Err(ErrorCode::AccessViolation));
        memory
            .internal_copy_into(8192, &[7])
            .expect("internal stack write");
        assert_eq!(memory.internal_read_u8(8192), Ok(7));
        // Zero-length accesses never fault, even on Null/read-only/unmapped.
        assert!(memory.check_write(0, 0).is_ok());
        assert!(memory.check_write(4096, 0).is_ok());
        assert!(memory.check_write(u32::MAX, 0).is_ok());
        assert!(memory.slice(u32::MAX, 0).expect("empty slice").is_empty());
        memory.copy_into(0, b"").expect("zero-length copy to Null");

        assert_eq!(memory.write_u8(0, 1), Err(ErrorCode::OutOfRegion));
        assert_eq!(memory.write_u8(4096, 1), Err(ErrorCode::AccessViolation));
        assert_eq!(memory.copy_into(0, b"x"), Err(ErrorCode::OutOfRegion));
        assert_eq!(
            memory.copy_into(4096, b"x"),
            Err(ErrorCode::AccessViolation)
        );
        memory.internal_copy_into(8192, b"hi").expect("stack write");
        assert_eq!(
            memory
                .internal_slice(8192, 2)
                .expect("internal read")
                .as_slice(),
            b"hi"
        );
        assert_eq!(
            memory.slice(8192, 2).unwrap_err(),
            ErrorCode::AccessViolation
        );

        // Region assignments must be page-aligned and in bounds.
        assert_eq!(
            memory.set_region(12000, 1000, PageRegion::Heap),
            Err(ErrorCode::BadAddress)
        );
        assert_eq!(
            memory.set_region(4096, 1, PageRegion::Heap),
            Err(ErrorCode::BadAddress)
        );
        assert_eq!(
            memory.set_region(12288, 4096, PageRegion::Heap),
            Err(ErrorCode::OutOfRegion)
        );
        assert_eq!(
            memory.set_region(8192, 8192, PageRegion::Heap),
            Err(ErrorCode::OutOfBounds)
        );
        assert_eq!(memory.page_region(8192), Some(PageRegion::Stack));
    }

    #[test]
    fn null_page_is_unmapped_and_faults() {
        let mut memory = LinearMemory::new(8192);
        memory
            .write_u32(4096, 0x1122_3344)
            .expect("preload while heap");
        memory
            .set_region(0, 4096, PageRegion::Null)
            .expect("null page");
        assert_eq!(memory.page_region(0), Some(PageRegion::Null));
        assert_eq!(memory.read_u32(0), Err(ErrorCode::OutOfRegion));
        assert_eq!(memory.write_u32(0, 0), Err(ErrorCode::OutOfRegion));
        assert_eq!(memory.slice(0, 4).unwrap_err(), ErrorCode::OutOfRegion);
        assert_eq!(
            memory.check_write(0, 1).unwrap_err(),
            ErrorCode::OutOfRegion
        );
        assert_eq!(memory.copy_into(0, b"x"), Err(ErrorCode::OutOfRegion));
        assert_eq!(
            memory.record_read(0, 1).unwrap_err(),
            ErrorCode::OutOfRegion
        );
        assert_eq!(
            memory.preview_write(0, 1).unwrap_err(),
            ErrorCode::OutOfRegion
        );

        // Page 1 (0x1000) is a normal mapped page.
        memory
            .set_region(4096, 4096, PageRegion::ReadOnly)
            .expect("readonly");
        assert_eq!(memory.read_u32(4096), Ok(0x1122_3344));
        assert_eq!(memory.write_u8(4096, 0), Err(ErrorCode::AccessViolation));
    }

    #[test]
    fn zero_size_accesses_never_mark_or_fault() {
        let mut memory = LinearMemory::new(4096);
        memory.write_u8(0, 0xAA).expect("preload");
        memory
            .set_region(0, 4096, PageRegion::ReadOnly)
            .expect("readonly");
        for addr in [0u32, 4096, 4097, u32::MAX] {
            assert!(memory.slice(addr, 0).expect("slice").is_empty());
            assert!(memory.check_write(addr, 0).is_ok());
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
        assert_eq!(
            memory.slice(10, 2).expect("bytes").as_slice(),
            &[0x01, 0x02]
        );
        assert_eq!(memory.read_u16(10).expect("u16"), 0x0201);

        memory.write_u32(20, 0x0403_0201).expect("u32");
        assert_eq!(
            memory.slice(20, 4).expect("bytes").as_slice(),
            &[0x01, 0x02, 0x03, 0x04]
        );
        assert_eq!(memory.read_u32(20).expect("u32"), 0x0403_0201);

        memory.write_u64(30, 0x0807_0605_0403_0201).expect("u64");
        assert_eq!(
            memory.slice(30, 8).expect("bytes").as_slice(),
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
            memory.check_write(4096, 1).unwrap_err(),
            ErrorCode::OutOfRegion
        );
        // Huge length must fail deterministically, never panic.
        assert_eq!(memory.slice(0, usize::MAX), Err(ErrorCode::BadAddress));
        assert_eq!(
            memory.check_write(0, 5000).unwrap_err(),
            ErrorCode::OutOfBounds
        );
    }

    #[test]
    fn slices_write_through_and_copy_into() {
        let mut memory = LinearMemory::new(4096);
        memory.copy_into(100, b"rust").expect("write");
        assert_eq!(memory.slice(100, 4).expect("slice").as_slice(), b"rust");
        assert_eq!(
            memory.read_u32(100).expect("word"),
            u32::from_le_bytes(*b"rust")
        );

        memory.copy_into(200, b"hello").expect("copy");
        assert_eq!(memory.slice(200, 5).expect("slice").as_slice(), b"hello");
        assert_eq!(memory.copy_into(4094, b"abc"), Err(ErrorCode::OutOfBounds));
        memory.copy_into(0, b"").expect("empty copy");
    }

    #[test]
    fn single_page_preview_and_commit_agree() {
        let mut bits = [0; 2];
        for page in [0, 63, 64, 127] {
            assert_eq!(count_unset_range(&bits, page, page), 1);
            assert_eq!(set_range_count(&mut bits, page, page), 1);
            assert_eq!(count_unset_range(&bits, page, page), 0);
            assert_eq!(set_range_count(&mut bits, page, page), 0);
        }
        assert_eq!(count_unset_range(&bits, 128, 128), 0);
        assert_eq!(set_range_count(&mut bits, 128, 128), 0);
        assert_eq!(bits, [(1 << 63) | 1; 2]);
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

    #[test]
    fn preview_union_accesses_shares_cold_and_dirty_pages_and_clears_scratch() {
        let mut memory = LinearMemory::new(8192);
        let specs = [
            AccessSpec {
                addr: 0,
                len: 8,
                write: false,
                internal: false,
            },
            AccessSpec {
                addr: 16,
                len: 8,
                write: false,
                internal: false,
            },
            AccessSpec {
                addr: 4096,
                len: 8,
                write: true,
                internal: false,
            },
            AccessSpec {
                addr: 4104,
                len: 8,
                write: true,
                internal: false,
            },
            AccessSpec::EMPTY,
        ];
        let mut seen = Vec::new();
        memory
            .preview_union_accesses(&specs, |is_heap, write, record| {
                seen.push((is_heap, write, *record));
                Ok(())
            })
            .expect("preview");
        assert_eq!(seen.len(), 4);
        assert!(seen[0].0 && !seen[0].1 && seen[0].2.is_cold);
        assert_eq!(seen[0].2.newly_touched_pages, 1);
        assert_eq!(seen[0].2.newly_dirty_pages, 0);
        assert!(seen[1].0 && !seen[1].1 && !seen[1].2.is_cold);
        assert_eq!(seen[1].2.newly_touched_pages, 0);
        assert!(seen[2].0 && seen[2].1 && seen[2].2.is_cold);
        assert_eq!(seen[2].2.newly_touched_pages, 1);
        assert_eq!(seen[2].2.newly_dirty_pages, 1);
        assert!(seen[3].0 && seen[3].1 && !seen[3].2.is_cold);
        assert_eq!(seen[3].2.newly_touched_pages, 0);
        assert_eq!(seen[3].2.newly_dirty_pages, 0);
        assert!(!memory.is_warm(0) && !memory.is_dirty(0));
        assert!(!memory.is_warm(1) && !memory.is_dirty(1));
        let mut again = Vec::new();
        memory
            .preview_union_accesses(&specs, |_, _, record| {
                again.push(*record);
                Ok(())
            })
            .expect("repeat");
        let first: Vec<_> = seen.iter().map(|(_, _, record)| *record).collect();
        assert_eq!(again, first);
    }

    #[test]
    fn preview_is_pure_and_zero_range_clears_bytes() {
        let mut memory = LinearMemory::new(8192);
        memory.set_region(4096, 4096, PageRegion::Heap).unwrap();
        let preview = memory.preview_write(4096, 16).unwrap();
        assert!(preview.is_cold);
        assert_eq!(preview.newly_dirty_pages, 1);
        assert!(preview.newly_touched_pages >= 1);
        assert!(!memory.is_warm(1));
        assert!(!memory.is_dirty(1));
        let recorded = memory.record_write(4096, 16).unwrap();
        assert_eq!(recorded, preview);
        assert!(memory.is_warm(1) && memory.is_dirty(1));
        memory.write_u64(4096, 0xDEAD_BEEF).unwrap();
        memory.zero_range(4096, 8).unwrap();
        assert_eq!(memory.read_u64(4096), Ok(0));
        memory.zero_range(u32::MAX, 0).unwrap();
    }

    #[test]
    fn guest_address_ceiling_avoids_signed_offset_wrap() {
        let memory = LinearMemory::new(8192);
        assert_eq!(memory.read_u8(0x7FFF_FFFF), Err(ErrorCode::OutOfRegion));
        assert_eq!(memory.read_u8(0x7FFF_FFFE), Err(ErrorCode::OutOfRegion));
        assert_eq!(
            memory.slice(0x7FFF_FFFF, 2).unwrap_err(),
            ErrorCode::BadAddress
        );
        assert_eq!(
            memory.slice(0xFFFF_FFFF, 1).unwrap_err(),
            ErrorCode::BadAddress
        );
    }

    #[test]
    fn shadow_stack_reset_frees_all_blocks() {
        let mut arena = ShadowStackArena::new(0x1000, 0x1100);
        arena.alloc(3, 8).unwrap();
        arena.alloc(9, 4).unwrap();
        assert_eq!(arena.depth(), 2);
        arena.reset();
        assert_eq!(arena.depth(), 0);
        assert_eq!(arena.cursor(), 0x1000);
        assert_eq!(arena.free(), Err(ErrorCode::InternalError));
    }

    #[test]
    fn shadow_stack_arena_is_strict_lifo_and_reclaims_padding() {
        let mut arena = ShadowStackArena::new(0x1000, 0x1100);
        let a = arena.alloc(3, 8).unwrap();
        assert_eq!(a, 0x1000);
        let b = arena.alloc(1, 16).unwrap();
        assert_eq!(b, 0x1010);
        assert_eq!(arena.depth(), 2);
        arena.free().unwrap();
        assert_eq!(arena.cursor(), 0x1003);
        arena.free().unwrap();
        assert_eq!(arena.cursor(), 0x1000);
        assert_eq!(arena.depth(), 0);
        assert_eq!(arena.free(), Err(ErrorCode::InternalError));
        assert_eq!(arena.alloc(1, 3), Err(ErrorCode::BadAddress));
        assert_eq!(arena.alloc(0x101, 1), Err(ErrorCode::HeapOverflow));
    }

    #[test]
    fn reset_for_call_clears_writable_chunks_and_accounting() {
        let mut memory = LinearMemory::new(8192);
        memory.set_region(0, 8192, PageRegion::Heap).expect("heap");
        memory.write_u8(10, 7).expect("write");
        memory.mark_warm(0);
        memory.mark_dirty(0);
        assert!(memory.is_warm(0));
        assert!(memory.is_dirty(0));
        memory.reset_for_call();
        assert_eq!(memory.read_u8(10), Ok(0));
        assert!(!memory.is_warm(0));
        assert!(!memory.is_dirty(0));
        assert_eq!(memory.slice(4096, 1).expect("slice"), alloc::vec![0]);
    }

    #[test]
    fn copy_within_handles_overlap_pages_and_zero_fill() {
        let mut memory = LinearMemory::new(12288);
        memory.set_region(0, 12288, PageRegion::Heap).expect("heap");
        let data: Vec<u8> = (0..20).collect();
        memory.internal_copy_into(4092, &data).expect("seed");
        memory
            .copy_within(4092, 4096, 20)
            .expect("overlap across pages");
        assert_eq!(memory.slice(4096, 20).expect("read"), data);
        // Overlap within a single page shifts right by one.
        memory.internal_copy_into(4092, &data).expect("reseed");
        memory
            .copy_within(4092, 4093, 20)
            .expect("overlap one page");
        assert_eq!(memory.slice(4093, 20).expect("read"), data);
        // Copying from a sparse page zero-fills an existing destination page.
        memory.copy_within(8192, 4096, 16).expect("zero fill");
        assert_eq!(memory.slice(4096, 16).expect("read"), alloc::vec![0; 16]);
        assert_eq!(
            memory.copy_within(4096, 4096, 9728),
            Err(ErrorCode::OutOfBounds)
        );
    }

    #[test]
    fn compatibility_slice_mut_writes_within_one_page() {
        let mut memory = LinearMemory::new(8192);
        memory.set_region(0, 8192, PageRegion::Heap).expect("heap");
        let dst = memory.slice_mut(10, 4).expect("single page");
        dst.copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(memory.slice(10, 4).expect("read"), alloc::vec![1, 2, 3, 4]);
        assert_eq!(
            memory.slice_mut(4090, 8).unwrap_err(),
            ErrorCode::InternalError
        );
        assert!(memory.slice_mut(0, 0).expect("zero").is_empty());
    }
}
