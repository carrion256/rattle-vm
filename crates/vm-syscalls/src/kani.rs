//! Bounded Kani proofs for the per-word syscall charging arithmetic.
//! Supplemental only; the refinement theorem remains Phase 2.

use crate::charge_syscall_cost;
use vm_gas::{words32, GasMeter, GasSchedule, SyscallCost};
use vm_spec::ErrorCode;
use vm_types::Gas;

/// Per-word syscall charging either produces an exact checked total, reports
/// GasOverflow without wrapping, or reports OutOfGas and leaves the meter
/// unchanged.
#[kani::proof]
fn syscall_per_word_charge_never_wraps_and_preserves_meter_on_oog() {
    let input_bytes: u16 = kani::any();
    let output_bytes: u16 = kani::any();
    let base: u16 = kani::any();
    let per_input: u16 = kani::any();
    let per_output: u16 = kani::any();
    let limit: Gas = kani::any();

    let entry = SyscallCost {
        base: u64::from(base),
        per_32b_input: u64::from(per_input),
        per_32b_output: u64::from(per_output),
    };
    let input_bytes = u64::from(input_bytes);
    let output_bytes = u64::from(output_bytes);
    let schedule = GasSchedule::v1();
    let mut meter = GasMeter::new(limit);
    let before_remaining = meter.remaining();

    let input_words = words32(input_bytes);
    let output_words = words32(output_bytes);
    let expected = entry
        .per_32b_input
        .checked_mul(input_words)
        .and_then(|input_cost| {
            entry
                .per_32b_output
                .checked_mul(output_words)
                .and_then(|output_cost| {
                    schedule
                        .syscall_dispatch_base()
                        .checked_add(entry.base)
                        .and_then(|fixed| fixed.checked_add(input_cost))
                        .and_then(|subtotal| subtotal.checked_add(output_cost))
                })
        });

    let result = charge_syscall_cost(&mut meter, &schedule, &entry, input_bytes, output_bytes);
    match expected {
        None => {
            kani::assert(
                result == Err(ErrorCode::GasOverflow),
                "overflow must map to GasOverflow, never wrap",
            );
            kani::assert(
                meter.remaining() == before_remaining,
                "overflow leaves the meter unchanged",
            );
        }
        Some(total) => {
            if total > before_remaining {
                kani::assert(
                    result == Err(ErrorCode::OutOfGas),
                    "insufficient budget must map to OutOfGas",
                );
                kani::assert(
                    meter.remaining() == before_remaining,
                    "OutOfGas leaves remaining unchanged",
                );
                kani::assert(meter.consumed() == 0, "OutOfGas leaves consumed unchanged");
            } else {
                kani::assert(result == Ok(()), "sufficient budget must charge");
                kani::assert(
                    meter.remaining() == before_remaining - total,
                    "charge subtracts the exact checked total",
                );
                kani::assert(
                    meter.consumed() == total,
                    "charge consumes the exact checked total",
                );
            }
        }
    }
}

/// Fixed maximum per-word syscall charge reports GasOverflow and leaves the
/// meter unchanged instead of wrapping.
#[kani::proof]
fn syscall_per_word_charge_reports_overflow() {
    let schedule = GasSchedule::v1();
    let mut meter = GasMeter::new(u64::MAX);
    let before_remaining = meter.remaining();
    let entry = SyscallCost {
        base: 0,
        per_32b_input: u64::MAX,
        per_32b_output: 0,
    };
    let result = charge_syscall_cost(&mut meter, &schedule, &entry, u64::MAX, 0);
    kani::assert(
        result == Err(ErrorCode::GasOverflow),
        "per-word overflow must report GasOverflow, never wrap",
    );
    kani::assert(
        meter.remaining() == before_remaining,
        "overflow leaves the meter unchanged",
    );
}
