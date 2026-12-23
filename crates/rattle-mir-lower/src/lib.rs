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
//! [`lower`] runs the target/limit/gate checks and then the pipeline in
//! `docs/design/lowering.md` §4–§7: monomorphic type resolution, Rattle layout
//! resolution/representability, canonical `TYPES`/`CONSTS`/`STATICS`/`CODE`
//! emission and entry-point export. [`decode`] decodes Rattle's packed
//! `MirFile`/`bodies` files into [`MirProgram`], and [`lower_file`] composes the
//! two stages.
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
pub mod decode;
pub mod deploy;
pub mod encode;
pub mod error;
pub mod example;
pub mod gate;
pub mod layout;
mod lowerer;
pub mod mir;

pub use crate::check::{gate_program, validate_limits, validate_target_profile};
pub use crate::decode::{decode_bodies_bytes, decode_file_bytes, decode_mir_bytes};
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
/// Runs [`validate_target_profile`], [`validate_limits`] and [`gate_program`],
/// then resolves concrete types/Rattle layouts, emits the canonical sections and
/// returns the manifest pieces the deploy tooling completes
/// (`docs/design/lowering.md` §4–§7, §10).
pub fn lower(program: &MirProgram) -> Result<LoweredProgram, LowerError> {
    validate_target_profile(&program.target)?;
    validate_limits(program)?;
    gate_program(program)?;
    lowerer::lower_program(program)
}

/// Decode a Rattle `verdict --mir` file (primary) or `bodies` export file
/// (fallback) and lower the resulting program to `.rvm` bytecode.
///
/// Decoding checks the file header/limits/checksums and the inner `mir::Pack`
/// grammar; lowering then runs the target/limit/gate checks and pipeline in
/// `docs/design/lowering.md` §4–§7.
pub fn lower_file(bytes: &[u8]) -> Result<LoweredProgram, LowerError> {
    let program = decode_file_bytes(bytes)?;
    lower(&program)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_checks_the_gate_first() {
        // An out-of-subset program fails at the gate.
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
    fn lower_produces_the_canonical_add_container() {
        let lowered = lower(&example::add_program()).expect("add lowers");
        assert_eq!(lowered.entry_points, vec![0]);
        assert_eq!(lowered.encode(), example::add_container());
    }

    #[test]
    fn lower_rejects_non_v1_target() {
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
