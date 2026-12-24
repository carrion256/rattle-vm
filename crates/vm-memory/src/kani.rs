//! Bounded Kani proofs for `LinearMemory` region permissions, null-page
//! isolation, zero-length access rules, and overflow-safe bounds checks.
//!
//! Supplemental only: these prove checks in the Rust implementation, not the
//! compiled wasm artifact or the Phase 2 refinement theorem.

use crate::{LinearMemory, PageRegion, LOGICAL_PAGE_BYTES};
use vm_spec::ErrorCode;
use vm_types::GuestAddr;

/// Guest-addressable permissions never allow reads or writes to `Null` or
/// `Stack`, and never allow writes to `ReadOnly`.
#[kani::proof]
fn page_region_guest_permissions_never_allow_null_or_stack() {
    let regions = [
        PageRegion::Null,
        PageRegion::ReadOnly,
        PageRegion::Heap,
        PageRegion::StorageStack,
        PageRegion::Stack,
    ];
    let idx: usize = kani::any();
    kani::assume(idx < regions.len());
    let region = regions[idx];
    match region {
        PageRegion::Null | PageRegion::Stack => {
            kani::assert(!region.guest_allows_read(), "Null/Stack not guest-readable");
            kani::assert(
                !region.guest_allows_write(),
                "Null/Stack not guest-writable",
            );
        }
        PageRegion::ReadOnly => {
            kani::assert(region.guest_allows_read(), "ReadOnly is guest-readable");
            kani::assert(
                !region.guest_allows_write(),
                "ReadOnly is not guest-writable",
            );
        }
        PageRegion::Heap | PageRegion::StorageStack => {
            kani::assert(region.guest_allows_read(), "Heap/StorageStack readable");
            kani::assert(region.guest_allows_write(), "Heap/StorageStack writable");
        }
    }
}

/// Zero-length reads and writes never fault, even at `0` or `u32::MAX`.
#[kani::proof]
fn zero_length_read_and_write_never_fault() {
    let mut mem = LinearMemory::new((LOGICAL_PAGE_BYTES * 2) as GuestAddr);
    mem.set_region(0..LOGICAL_PAGE_BYTES as GuestAddr, PageRegion::Null);
    let addr: GuestAddr = kani::any();
    let read_res = mem.slice(addr, 0);
    kani::assert(read_res.is_ok(), "zero-length slice must succeed");
    let write_res = mem.copy_into(addr, &[]);
    kani::assert(write_res.is_ok(), "zero-length copy_into must succeed");
}

/// Any non-empty read or write in the `Null` page faults with `OutOfRegion`.
#[kani::proof]
fn null_page_access_always_faults_out_of_region() {
    let mut mem = LinearMemory::new((LOGICAL_PAGE_BYTES * 2) as GuestAddr);
    mem.set_region(0..LOGICAL_PAGE_BYTES as GuestAddr, PageRegion::Null);
    let addr: GuestAddr = kani::any();
    kani::assume(addr < LOGICAL_PAGE_BYTES as GuestAddr);
    let len: usize = kani::any();
    kani::assume(len >= 1 && len <= 8);
    let read_res = mem.slice(addr, len);
    kani::assert(
        read_res == Err(ErrorCode::OutOfRegion),
        "non-empty read in Null page must fault OutOfRegion",
    );
    let buf = [0u8; 8];
    let write_res = mem.copy_into(addr, &buf[..len]);
    kani::assert(
        write_res == Err(ErrorCode::OutOfRegion),
        "non-empty write in Null page must fault OutOfRegion",
    );
}

/// Wrapping or out-of-bounds addresses always return an error and never panic.
#[kani::proof]
fn out_of_bounds_or_wrapping_addr_always_faults() {
    let mem = LinearMemory::new((LOGICAL_PAGE_BYTES * 2) as GuestAddr);
    let addr: GuestAddr = kani::any();
    let len: usize = kani::any();
    kani::assume(len >= 1 && len <= 16);
    let end_in_bounds = addr
        .checked_add(len as GuestAddr)
        .is_some_and(|end| end <= mem.len());
    if !end_in_bounds {
        let res = mem.slice(addr, len);
        kani::assert(res.is_err(), "OOB or wrapping slice must return Err");
    }
}
