#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! `rattle-mir-lower` — the MIR-subset gate, the layout/metadata structures and
//! the `.rvm` encoder helpers for **rattle-vm v1**, plus the entry point of the
//! MIR → `.rvm` lowerer (`docs/design/lowering.md`, `docs/design/mir-subset-v1.md`).
//!
//! What is trusted here: the lowerer is trusted to emit only well-formed
//! bytecode; `vm-validate` re-checks the same allowlist and every layout
//! invariant at deploy time (defense in depth, `docs/design/CONVENTIONS.md` §5).
//! This crate is a **std** crate (CONVENTIONS §12) and holds no runtime state.
//!
//! Status of the pieces (all pure and unit-tested):
//! - [`gate`]: `GateDecision`, [`gate::RejectionReason`], the `SUBSET_V1`
//!   allowlists, descriptor enum [`gate::MirKind`] with
//!   [`gate::MirKind::accepts`] — real and exhaustively tested per variant.
//! - [`mir`]: a hand-written mirror of Rattle's MIR surface (variant names and
//!   counts read from `rattle: compiler/mir/src/{body,rvalue,operator,ty}.rt`)
//!   so the tables are testable without a Rattle checkout.
//! - [`check`]: the gate walk over a [`MirProgram`] and the trivial numeric
//!   validations (64-bit constants, per-function local limit from `vm-spec`).
//! - [`layout`]: `TypeLayout` / `FunctionMeta` / `ConstEntry` / `StaticEntry` /
//!   `ProgramImage` and their section encoders.
//! - [`encode`]: little-endian header/directory/instruction/`OperandRef`/
//!   `PlaceEnc` writers using the numbers in `vm-spec`.
//! - [`deploy`]: manifest generation helpers (`CONVENTIONS.md` §10).
//! - [`example`]: the hand-authored `add(a: u32, b: u32) -> u32` example and its
//!   canonical 268-byte `.rvm` container.
//!
//! Deferred: [`lower`] itself is a stub — `todo!("SPEC: lowering.md ...")` —
//! after performing the real gate and limit checks. Decoding Rattle's packed MIR
//! (outer `encoding` container + inner `mir::Pack` grammar), layout resolution
//! from Rattle's rules and per-statement code emission are specified in
//! `docs/design/lowering.md` §4–§7.
//!
//! Evidence:
//! - `rattle: compiler/mir/src/body.rt` (17 statements, `AbortKind`)
//! - `rattle: compiler/mir/src/rvalue.rt` (28 rvalues; `Operand`, `Place`,
//!   `Projection`, `GenericArg`, `FunctionRef`, `VectorOp`, `Mask`)
//! - `rattle: compiler/mir/src/operator.rt` (`UnaryOp` 12, `BinaryOp` 28,
//!   `WideOp` 5, `BulkOp` 4, `Mode` 4, `Intrinsic` 28, `Rounding` 5,
//!   `Ordering` 2)
//! - `rattle: compiler/mir/src/ty.rt` (`IntTy` 10, `Ty` 10, `Format` 2,
//!   `Term` 11)
//! - `rattle: logic/semantics/language/src/Target.antt` (`is_report`,
//!   `has_intrinsic`)

pub mod check;
pub mod deploy;
pub mod encode;
pub mod error;
pub mod example;
pub mod gate;
pub mod layout;
pub mod mir;

pub use crate::check::{gate_program, validate_limits, validate_target_profile};
pub use crate::deploy::{build_manifest, proof_status_for_verdict, set_bytecode_hash};
pub use crate::error::{GateFailure, LimitViolation, LowerError};
pub use crate::gate::{
    GateDecision, MirKind, RejectionReason, SubsetProfile, MAX_INT_WIDTH_BITS_V1, MAX_LOCALS_V1,
    SUBSET_V1,
};
pub use crate::layout::{
    ConstEntry, FunctionMeta, LocalLayout, ProgramImage, StaticEntry, TypeDetail, TypeLayout,
};
pub use crate::mir::{MirProgram, TargetProfile};
pub use vm_spec::manifest::{AxiomProfile, ContractDeployManifestV1, ProofStatus};

/// Rattle MIR encoding version this lowerer understands: the `mir_encoding`
/// manifest field (`CONVENTIONS.md` §10). Bump when the MIR pack format (the
/// `Pack` grammar of `rattle: compiler/mir/src/pack.rt`) changes.
pub const MIR_ENCODING_V1: u16 = 1;

/// The output of [`lower`]: the bytecode image plus the manifest pieces the
/// deploy tooling completes (bytecode hash, entry points check).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredProgram {
    /// Canonical `FUNCTIONS..EXPORTS` image; [`ProgramImage::encode`] gives the
    /// bytes the deploy manifest's `bytecode_hash` covers.
    pub image: ProgramImage,
    /// `FUNCTIONS` indices callable from the host (`entry_points` in the
    /// manifest), sorted ascending and unique.
    pub entry_points: Vec<u32>,
    /// Honest label: `VerifiedSource` only if the Rattle verdict proved the MIR,
    /// else `Unproven`; never `VerifiedRuntime` in v1.
    pub proof_status: ProofStatus,
}

impl LoweredProgram {
    /// Encode the manifest-less container (`bytecode_hash` input).
    pub fn encode(&self) -> Vec<u8> {
        self.image.encode()
    }
}

/// Lower a MIR program to `.rvm` bytecode.
///
/// **What is real today:** [`validate_limits`] (local/function/type/static
/// counts against `vm-spec` limits) and [`gate_program`] (the full v1 subset
/// allowlist walk) run first and return a precise [`LowerError`] on rejection.
/// **What is deferred:** everything after the gate — decoding packed MIR,
/// monomorphic-term resolution, layout computation, section emission, manifest
/// fields — is `todo!("SPEC: lowering.md ...")`.
///
/// The stages this function will run are listed in `docs/design/lowering.md`
/// §4; the per-statement lowering patterns are §7; the encoding rules are §6.
pub fn lower(program: &MirProgram) -> Result<LoweredProgram, LowerError> {
    validate_target_profile(&program.target)?;
    validate_limits(program)?;
    gate_program(program)?;
    todo!("SPEC: lowering.md §4-§7: decode, resolve terms/layouts, emit sections, build manifest")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_checks_the_gate_then_declares_the_spec_todo() {
        // An out-of-subset program fails at the gate, before the todo.
        let mut program = example::add_program();
        program.functions[0].body = vec![crate::mir::Statement::Vector(
            0,
            crate::mir::VectorOp::LaneIndices,
        )];
        let err = lower(&program).expect_err("gate rejects");
        assert!(matches!(err, LowerError::Gate(_)));

        // A too-large local count fails the limit check.
        let mut program = example::add_program();
        program.functions[0].variables = vec![crate::mir::Ty::Bool; 4096];
        let err = lower(&program).expect_err("limit rejects");
        assert!(matches!(err, LowerError::LimitExceeded(_)));
        assert_eq!(example::add_program().functions[0].local_count(), 3);
    }

    #[test]
    #[should_panic(expected = "SPEC: lowering.md")]
    fn lower_is_stubbed_for_a_valid_program() {
        let _ = lower(&example::add_program());
    }

    #[test]
    fn lower_rejects_non_v1_target_before_the_todo() {
        let mut program = example::add_program();
        program.target.pointer_bits = 64;
        let err = lower(&program).expect_err("x86-64 target rejected");
        assert!(matches!(err, LowerError::Malformed(_)));
    }

    #[test]
    fn identity_constants_re_exported() {
        assert_eq!(MIR_ENCODING_V1, 1);
        assert_eq!(SUBSET_V1.id, vm_spec::PROFILE_ID_V1);
        assert_eq!(
            MAX_LOCALS_V1,
            vm_spec::ResourceLimits::default_limits().max_locals_per_function
        );
        assert_eq!(MAX_INT_WIDTH_BITS_V1, 64);
        let decision = GateDecision::Keep;
        assert!(decision.is_keep());
    }
}
