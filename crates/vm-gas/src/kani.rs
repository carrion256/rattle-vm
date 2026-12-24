//! Bounded Kani proofs for GasMeter and per-word gas arithmetic.
//! Supplemental only: they prove checks in the Rust implementation, not the
//! compiled wasm artifact or the Phase 2 refinement theorem.

use crate::{words32, GasMeter};
use vm_spec::ErrorCode;
use vm_types::Gas;

/// Charge either succeeds with exact remaining/consumed arithmetic or fails
/// OutOfGas and leaves the meter unchanged; no subtraction wraps.
#[kani::proof]
fn gas_meter_charge_checks_balance_and_preserves_meter_on_oog() {
    let limit: Gas = kani::any();
    let amount: Gas = kani::any();
    let mut meter = GasMeter::new(limit);
    let before_remaining = meter.remaining();
    match meter.charge(amount) {
        Ok(()) => {
            kani::assert(
                amount <= before_remaining,
                "successful charge must fit remaining gas",
            );
            kani::assert(
                meter.remaining() == before_remaining - amount,
                "successful charge subtracts exactly",
            );
            kani::assert(
                meter.consumed() == amount,
                "successful charge consumes exactly amount from a fresh meter",
            );
            kani::assert(meter.limit() == limit, "limit is immutable");
        }
        Err(code) => {
            kani::assert(
                code == ErrorCode::OutOfGas,
                "insufficient remaining gas must be OutOfGas",
            );
            kani::assert(
                amount > before_remaining,
                "OutOfGas only when amount exceeds remaining",
            );
            kani::assert(
                meter.remaining() == before_remaining,
                "failed charge leaves remaining unchanged",
            );
            kani::assert(
                meter.consumed() == 0,
                "failed charge leaves consumed unchanged",
            );
        }
    }
}

/// Refund either restores up to the limit or saturates exactly at the limit;
/// addition never wraps and consumed never underflows.
#[kani::proof]
fn gas_meter_refund_saturates_without_overflow_or_underflow() {
    let limit: Gas = kani::any();
    let spent: Gas = kani::any();
    kani::assume(spent <= limit);
    let mut meter = GasMeter::new(limit);
    let charged = meter.charge(spent);
    kani::assert(charged.is_ok(), "spent <= limit must charge");
    let before_remaining = meter.remaining();
    let room = limit - before_remaining;
    let refund: Gas = kani::any();
    meter.refund(refund);
    kani::assert(meter.limit() == limit, "limit is immutable");
    kani::assert(meter.remaining() <= limit, "refund never exceeds limit");
    kani::assert(
        meter.consumed() == limit - meter.remaining(),
        "consumed is limit - remaining without underflow",
    );
    if refund >= room {
        kani::assert(meter.remaining() == limit, "refund saturates at limit");
        kani::assert(meter.consumed() == 0, "fully refunded consumed is zero");
    } else {
        kani::assert(
            meter.remaining() == before_remaining + refund,
            "partial refund adds exactly",
        );
        kani::assert(
            meter.consumed() == room - refund,
            "partial refund subtracts exactly from consumed",
        );
    }
}

/// Bounded per-32B charging: words for small byte counts multiplied by a
/// small rate never wrap and equals the direct product.
#[kani::proof]
fn per_word_checked_multiplication_is_exact_for_bounded_words() {
    let bytes: u16 = kani::any();
    let rate: u16 = kani::any();
    let words = words32(u64::from(bytes));
    let product = words.checked_mul(u64::from(rate));
    kani::assert(
        product.is_some(),
        "bounded per-word product cannot overflow u64",
    );
    if let Some(cost) = product {
        kani::assert(
            cost == words * u64::from(rate),
            "bounded per-word product equals direct multiplication",
        );
    }
}

/// Maximum per-word product reports checked overflow rather than wrapping.
#[kani::proof]
fn per_word_checked_multiplication_reports_overflow() {
    let words = words32(u64::MAX);
    let rate: Gas = u64::MAX;
    kani::assert(
        words.checked_mul(rate).is_none(),
        "max per-word product must report overflow",
    );
}

/// `words32` never overflows for any `u64` byte count and computes the exact
/// 32-byte ceiling (`ceil(bytes / 32)`).
#[kani::proof]
fn words32_never_overflows_and_is_exact_ceiling() {
    let bytes: u64 = kani::any();
    let w = words32(bytes);
    if bytes == 0 {
        kani::assert(w == 0, "0 bytes maps to 0 words");
    } else {
        kani::assert(w >= 1, "non-zero bytes maps to at least 1 word");
        let lower = (w - 1) * 32;
        kani::assert(lower < bytes, "ceiling lower bound holds");
        if let Some(upper) = w.checked_mul(32) {
            kani::assert(bytes <= upper, "ceiling upper bound holds");
        }
    }
}

/// Two sequential charges are additive when both fit, and an `OutOfGas` on
/// the second charge preserves the balance after the first charge.
#[kani::proof]
fn gas_meter_sequential_charges_are_additive_and_atomic() {
    let limit: Gas = kani::any();
    let first: Gas = kani::any();
    let second: Gas = kani::any();
    let mut meter = GasMeter::new(limit);
    if meter.charge(first).is_ok() {
        let after_first = meter.remaining();
        match meter.charge(second) {
            Ok(()) => {
                let total = first.checked_add(second);
                kani::assert(
                    total.is_some(),
                    "two succeeding charges cannot overflow u64",
                );
                if let Some(sum) = total {
                    kani::assert(
                        meter.consumed() == sum,
                        "consumed equals sum of both charges",
                    );
                    kani::assert(
                        meter.remaining() == limit - sum,
                        "remaining equals limit minus sum",
                    );
                }
            }
            Err(code) => {
                kani::assert(code == ErrorCode::OutOfGas, "second failure is OutOfGas");
                kani::assert(
                    meter.remaining() == after_first,
                    "failed second charge preserves post-first remaining",
                );
                kani::assert(
                    meter.consumed() == first,
                    "failed second charge preserves post-first consumed",
                );
            }
        }
    } else {
        kani::assert(
            meter.remaining() == limit,
            "failed first charge preserves full limit",
        );
    }
}
