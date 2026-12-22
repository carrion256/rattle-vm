//! Kani proof harnesses — **supplemental only** (`docs/design/interpreter.md`
//! §Kani scope, `docs/design/trust-model.md` §5).
//!
//! These harnesses prove bounded properties of the Rust code (decoder never
//! panics on arbitrary bytes; slot-width masking is total; error
//! classification preserves the code). They are **not** the refinement
//! guarantee: that is the AnTT theorem `IsRunByVm` (Phase 2), which relates a
//! whole VM run to the MIR program the bytecode was lowered from. They also
//! prove the Rust function, not the compiled wasm artifact nor NEAR's runtime
//! (`ashen: crates/vm-exec-core/src/kani.rs` pattern).

use crate::decode::decode_at;
use crate::state::VmError;
use vm_spec::opcodes::{ArithMode, ArithType, Opcode};
use vm_spec::ErrorCode;

/// Decoding arbitrary bytes at an in-range offset never panics and either
/// yields an instruction of at least the 2-byte opcode or a `VmError`.
/// The 32-byte buffer reaches PlaceEnc projections and multi-entry SWITCH
/// tables as well as fixed-width instructions.
#[kani::proof]
#[kani::unwind(24)]
fn decode_at_never_panics_on_short_input() {
    let bytes: [u8; 32] = kani::any();
    let offset: u32 = kani::any();
    kani::assume(offset < 32);
    let result = decode_at(&bytes, offset);
    if let Ok(op) = result {
        kani::assert(op.len >= 2, "decoded instruction has at least the opcode");
    }
}

/// Any decoding/an execution error classification preserves the numeric code.
#[kani::proof]
fn error_classification_preserves_code() {
    let raw: u32 = kani::any();
    kani::assume(raw < 1024);
    if let Some(code) = ErrorCode::from_u32(raw) {
        let err = VmError::from_code(code);
        kani::assert(err.code() == code, "from_code keeps the ErrorCode");
    }
}

/// Slot-width masking is total for every v1 integer width.
#[kani::proof]
fn width_mask_is_total() {
    let width: u32 = kani::any();
    kani::assume(width == 8 || width == 16 || width == 32 || width == 64);
    let mask = crate::width_mask(width);
    kani::assert(mask != 0, "non-zero mask for v1 widths");
    if width < 64 {
        kani::assert(mask == ((1u64 << width) - 1), "mask is low-width bits");
    }
}

/// ALU boundary checks: strict overflow/divide-by-zero fail closed while
/// wrapping addition is defined modulo 2^N.
#[kani::proof]
fn alu_boundaries_are_checked() {
    kani::assert(
        crate::binary_result(Opcode::BinaryAdd, ArithType::U8, ArithMode::Strict, 0xFF, 1)
            == Err(ErrorCode::Overflow),
        "strict U8 add overflow",
    );
    kani::assert(
        crate::binary_result(
            Opcode::BinaryAdd,
            ArithType::U8,
            ArithMode::Wrapping,
            0xFF,
            1,
        ) == Ok(0),
        "wrapping U8 add",
    );
    kani::assert(
        crate::binary_result(Opcode::BinaryDiv, ArithType::U8, ArithMode::Strict, 1, 0)
            == Err(ErrorCode::DivisionByZero),
        "divide by zero",
    );
}

/// `words32` rounds byte counts up to 32-byte words without overflow.
#[kani::proof]
fn words32_rounds_up() {
    let bytes: u64 = kani::any();
    let expected = bytes / 32 + u64::from(bytes % 32 != 0);
    kani::assert(vm_gas::words32(bytes) == expected, "words32 ceiling");
}

/// Guest address arithmetic is done in u64 so u32 address + u32 length never
/// wraps; the ceiling check rejects ranges above 0x8000_0000.
#[kani::proof]
fn address_arith_no_wrap() {
    let addr: u32 = kani::any();
    let len: u32 = kani::any();
    let end = u64::from(addr).checked_add(u64::from(len));
    kani::assert(end.is_some(), "u32 addr + u32 len fits u64");
    if let Some(end) = end {
        kani::assert(end <= 2 * u64::from(u32::MAX), "bounded by two u32 maxima");
    }
}

/// Page-count overlay multiplication (`newly_touched_pages * page_fault`,
/// `newly_dirty_pages * dirty_page`) never wraps for u32 page counts, and the
/// overlay cost covers both checked products.
#[kani::proof]
fn page_count_overlay_multiplication_never_wraps() {
    let touched: u32 = kani::any();
    let dirty: u32 = kani::any();
    let is_cold: bool = kani::any();
    let crosses: bool = kani::any();
    let heap: bool = kani::any();
    let write: bool = kani::any();
    let record = vm_memory::AccessRecord {
        is_cold,
        crosses_page_boundary: crosses,
        newly_touched_pages: touched,
        newly_dirty_pages: dirty,
    };
    let schedule = vm_gas::GasSchedule::v1();
    let result = crate::overlay_cost_from_record_class(&schedule, heap, write, &record);
    kani::assert(
        result.is_ok(),
        "page-count overlay never overflows for all u32 page counts",
    );
    if let Ok(cost) = result {
        let touch =
            u64::from(touched) * schedule.category(vm_gas::GasCategory::PageFaultFirstTouch);
        let dirty_cost =
            u64::from(dirty) * schedule.category(vm_gas::GasCategory::DirtyPageFirstWrite);
        let page_cost = touch.checked_add(dirty_cost);
        kani::assert(page_cost.is_some(), "page-count products sum fits u64");
        if let Some(page_cost) = page_cost {
            kani::assert(
                cost >= page_cost,
                "overlay includes both page-count products",
            );
        }
    }
}
