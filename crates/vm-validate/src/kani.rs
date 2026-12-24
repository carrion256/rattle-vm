//! Bounded Kani proofs for `vm-validate` container/header rejection invariants.
//!
//! Supplemental only: these prove checks in the Rust implementation, not the
//! compiled wasm artifact or the Phase 2 refinement theorem.

use crate::{validate, validate_with_limits};
use vm_spec::limits::ResourceLimits;
use vm_spec::ErrorCode;

/// Arbitrary short byte slices never panic in `validate` and any rejection is
/// a `1xx` validation error code.
#[kani::proof]
fn validate_never_panics_on_arbitrary_short_container() {
    let buf: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    if let Err(code) = validate(&buf[..len]) {
        let raw = code as u32;
        kani::assert(
            (100..200).contains(&raw),
            "validation rejection must be a 1xx ErrorCode",
        );
    }
}

/// Any container exceeding `limits.max_bytecode_bytes` is immediately rejected
/// with `ErrorCode::MalformedContainer`.
#[kani::proof]
fn validate_rejects_oversize_container() {
    let buf: [u8; 16] = kani::any();
    let max_bytes: u64 = kani::any();
    kani::assume(max_bytes < buf.len() as u64);
    let mut limits = ResourceLimits::default_limits();
    limits.max_bytecode_bytes = max_bytes;
    let res = validate_with_limits(&buf, &limits);
    kani::assert(
        res == Err(ErrorCode::MalformedContainer),
        "oversize container must be rejected as MalformedContainer",
    );
}
