//! Lowerer errors (`docs/design/lowering.md` §8).
//!
//! These are compile-time (lowering-time) errors; they are not `vm-spec`
//! `ErrorCode`s. A `vm-validate` error on a lowerer-produced container is a
//! lowerer bug, not a user error.

use crate::gate::RejectionReason;

/// A subset-gate rejection with the MIR location that triggered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFailure {
    /// The rejection category (`crate::gate::RejectionReason`).
    pub reason: RejectionReason,
    /// Where it happened, e.g. `fn add: statement 1 (Assign): rvalue Binary`.
    pub context: String,
}

/// A numeric limit violation (`docs/design/mir-subset-v1.md` §9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitViolation {
    /// Stable name of the limit, e.g. `"locals_per_function"`.
    pub what: &'static str,
    /// Observed value.
    pub found: u64,
    /// Maximum allowed value.
    pub max: u64,
}

/// Everything the lowerer can report as an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LowerError {
    /// The MIR is outside the v1 subset (the gate said no).
    Gate(GateFailure),
    /// A numeric/resource limit was exceeded.
    LimitExceeded(LimitViolation),
    /// Structurally invalid input for the lowerer (out-of-range local index,
    /// `Exit` deeper than the enclosing block/loop scopes, bad manifest field,
    /// or a malformed container once decoding is implemented).
    Malformed(String),
}

impl LowerError {
    /// Construct [`LowerError::Gate`].
    pub fn gate(reason: RejectionReason, context: impl Into<String>) -> Self {
        LowerError::Gate(GateFailure {
            reason,
            context: context.into(),
        })
    }

    /// Construct [`LowerError::LimitExceeded`].
    pub fn limit(what: &'static str, found: u64, max: u64) -> Self {
        LowerError::LimitExceeded(LimitViolation { what, found, max })
    }

    /// Construct [`LowerError::Malformed`].
    pub fn malformed(context: impl Into<String>) -> Self {
        LowerError::Malformed(context.into())
    }
}

impl core::fmt::Display for LowerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LowerError::Gate(failure) => {
                write!(
                    f,
                    "MIR subset gate rejected {}: {}",
                    failure.context, failure.reason
                )
            }
            LowerError::LimitExceeded(violation) => write!(
                f,
                "limit `{}` exceeded: {} > {}",
                violation.what, violation.found, violation.max
            ),
            LowerError::Malformed(message) => write!(f, "malformed lowerer input: {message}"),
        }
    }
}

impl std::error::Error for LowerError {}
