//! Deploy manifest generation helpers (`docs/design/CONVENTIONS.md` §10,
//! `docs/design/bytecode-v1.md` §3.9, `docs/design/lowering.md` §9).
//!
//! What is trusted here: the caller. `vm-validate` re-validates the manifest
//! bytes (`ContractDeployManifestV1::decode_valid`) and compares
//! `bytecode_hash` with blake3 over the manifest-less container.
//!
//! **`bytecode_hash` is not computed here.** `vm-spec` deliberately has no hash
//! dependency (see `vm_spec::manifest` docs), and `rattle-mir-lower` adds no
//! dependency beyond `vm-spec`/`vm-types`; the deploy tooling computes blake3
//! over [`crate::layout::ProgramImage::encode`] and hands the digest in through
//! [`set_bytecode_hash`]. The hash never covers the `MANIFEST` section itself.

use vm_spec::manifest::{AxiomProfile, ContractDeployManifestV1, ProofStatus};
use vm_spec::{
    CONTRACT_ABI_VERSION_V1, GAS_SCHEDULE_ID_V1, MANIFEST_SCHEMA_VERSION_V1, PROFILE_ID_V1,
    TRANSLATOR_VERSION_V1,
};

use crate::error::LowerError;

/// Honest `proof_status` for a Rattle verdict: `VerifiedSource` only when the
/// verdict is proved **and** an attestation was verified (clean uncached AnTT
/// check, zero non-allowlisted axioms, bits32 target, attestor signature/key —
/// `docs/design/trust-model.md` §6); otherwise `Unproven`. `VerifiedRuntime`
/// is never returned — v1 cannot claim it (CONVENTIONS §10).
pub fn proof_status_for_verdict(verdict_proved: bool, attestation_verified: bool) -> ProofStatus {
    if verdict_proved && attestation_verified {
        ProofStatus::VerifiedSource
    } else {
        ProofStatus::Unproven
    }
}

/// Build a manifest with every field of `CONVENTIONS §10` filled except
/// `bytecode_hash` (left as `[0u8; 32]` for the deploy tooling to set with
/// [`set_bytecode_hash`]). Validates the fields against `vm-spec`'s constants.
///
/// `rattle_commit` must be the 40-hex Rattle compiler commit the MIR
/// came from; `mir_encoding` is `crate::MIR_ENCODING_V1` (bump when the MIR
/// pack format changes); `entry_points` are `FUNCTIONS` indices callable by
/// the host. `allowed_axiom_profile` and `axiom_manifest_hash` are the
/// attestation's axiom pin (from the Rattle verdict's `NAME.verdict.axioms`):
/// `Unspecified` + all-zero hash for `Unproven`, a real profile + blake3
/// digest for `VerifiedSource` (`docs/design/validation-and-manifest.md` §5).
pub fn build_manifest(
    rattle_commit: &str,
    mir_encoding: u16,
    entry_points: Vec<u32>,
    proof_status: ProofStatus,
    allowed_axiom_profile: AxiomProfile,
    axiom_manifest_hash: [u8; 32],
    mir_hash: [u8; 32],
) -> Result<ContractDeployManifestV1, LowerError> {
    if proof_status == ProofStatus::VerifiedRuntime {
        return Err(LowerError::malformed(
            "proof_status VerifiedRuntime is not achievable in v1 (CONVENTIONS.md §10)",
        ));
    }
    let manifest = ContractDeployManifestV1 {
        schema_version: MANIFEST_SCHEMA_VERSION_V1,
        profile_id: String::from(PROFILE_ID_V1),
        rattle_commit: String::from(rattle_commit),
        mir_encoding,
        abi_version: CONTRACT_ABI_VERSION_V1,
        gas_schedule_id: String::from(GAS_SCHEDULE_ID_V1),
        translator_version: TRANSLATOR_VERSION_V1,
        proof_status,
        allowed_axiom_profile,
        axiom_manifest_hash,
        mir_hash,
        bytecode_hash: [0u8; 32],
        entry_points,
    };
    manifest.validate().map_err(|code| {
        LowerError::malformed(format!("manifest fields rejected by vm-spec: {code:?}"))
    })?;
    Ok(manifest)
}

/// Set `bytecode_hash` on a manifest. The caller must pass blake3 over
/// `ProgramImage::encode()` (the canonical container without `MANIFEST`).
pub fn set_bytecode_hash(manifest: &mut ContractDeployManifestV1, hash: [u8; 32]) {
    manifest.bytecode_hash = hash;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_status_is_honest() {
        assert_eq!(
            proof_status_for_verdict(false, false),
            ProofStatus::Unproven
        );
        assert_eq!(proof_status_for_verdict(true, false), ProofStatus::Unproven);
        assert_eq!(proof_status_for_verdict(false, true), ProofStatus::Unproven);
        assert_eq!(
            proof_status_for_verdict(true, true),
            ProofStatus::VerifiedSource
        );
        assert_ne!(
            proof_status_for_verdict(true, true),
            ProofStatus::VerifiedRuntime
        );
    }

    #[test]
    fn manifest_fields_are_all_filled() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let manifest = build_manifest(
            commit,
            1,
            vec![0, 2],
            ProofStatus::VerifiedSource,
            AxiomProfile::Empty,
            vm_spec::manifest::AXIOM_MANIFEST_EMPTY_HASH_V1,
            [5u8; 32],
        )
        .expect("valid manifest");
        assert_eq!(manifest.schema_version, MANIFEST_SCHEMA_VERSION_V1);
        assert_eq!(manifest.profile_id, PROFILE_ID_V1);
        assert_eq!(manifest.rattle_commit, commit);
        assert_eq!(manifest.mir_encoding, 1);
        assert_eq!(manifest.abi_version, CONTRACT_ABI_VERSION_V1);
        assert_eq!(manifest.gas_schedule_id, GAS_SCHEDULE_ID_V1);
        assert_eq!(manifest.translator_version, TRANSLATOR_VERSION_V1);
        assert_eq!(manifest.proof_status, ProofStatus::VerifiedSource);
        assert_eq!(manifest.allowed_axiom_profile, AxiomProfile::Empty);
        assert_eq!(
            manifest.axiom_manifest_hash,
            vm_spec::manifest::AXIOM_MANIFEST_EMPTY_HASH_V1
        );
        assert_eq!(manifest.mir_hash, [5u8; 32]);
        assert_eq!(manifest.bytecode_hash, [0u8; 32]);
        assert_eq!(manifest.entry_points, vec![0, 2]);
        manifest.validate().expect("validates");
        let bytes = manifest.encode().expect("encodes");
        let decoded = ContractDeployManifestV1::decode_valid(&bytes).expect("decodes");
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn manifest_rejects_bad_inputs() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let unproven_pin = (AxiomProfile::Unspecified, [0u8; 32]);
        assert_eq!(
            build_manifest(
                commit,
                1,
                Vec::new(),
                ProofStatus::VerifiedRuntime,
                unproven_pin.0,
                unproven_pin.1,
                unproven_pin.1,
            )
            .map(|_| ()),
            Err(LowerError::malformed(
                "proof_status VerifiedRuntime is not achievable in v1 (CONVENTIONS.md §10)"
            ))
        );
        assert!(build_manifest(
            "abc",
            1,
            Vec::new(),
            ProofStatus::Unproven,
            unproven_pin.0,
            unproven_pin.1,
            unproven_pin.1
        )
        .is_err());
        assert!(build_manifest(
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            1,
            Vec::new(),
            ProofStatus::Unproven,
            unproven_pin.0,
            unproven_pin.1,
            unproven_pin.1,
        )
        .is_err());
        // A VerifiedSource manifest without an axiom pin is refused.
        assert!(build_manifest(
            commit,
            1,
            Vec::new(),
            ProofStatus::VerifiedSource,
            unproven_pin.0,
            unproven_pin.1,
            unproven_pin.1,
        )
        .is_err());
    }

    #[test]
    fn hash_is_set_by_deploy_tooling() {
        let mut manifest = build_manifest(
            "0123456789abcdef0123456789abcdef01234567",
            1,
            vec![0],
            ProofStatus::Unproven,
            AxiomProfile::Unspecified,
            [0u8; 32],
            [0u8; 32],
        )
        .expect("valid");
        set_bytecode_hash(&mut manifest, [9u8; 32]);
        assert_eq!(manifest.bytecode_hash, [9u8; 32]);
        manifest.validate().expect("still valid");
    }
}
