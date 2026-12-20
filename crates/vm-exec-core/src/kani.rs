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
