//! Manifest field checks for `vm-spec::manifest::ContractDeployManifestV1`.
//!
//! `vm-spec` owns the manifest type, its canonical little-endian encoding and
//! the mechanical field checks (`ContractDeployManifestV1::validate`).
//! `vm-validate` adds the deployment-time checks that need context:
//! - `mir_encoding` must be set (non-zero; the MIR pack format is pinned per
//!   manifest, `docs/open-questions.md` Q6);
//! - `proof_status` may not claim `VerifiedRuntime` on the v1 profile: the VM
//!   refinement theorem (`IsRunByVm` + progress) does not exist yet
//!   (`docs/design/trust-model.md` §4/§6, `CONVENTIONS.md` §10);
//! - axiom pinning: `manifest.validate()` rejects `Unproven` manifests with an
//!   axiom pin, and requires `VerifiedSource` manifests to name an
//!   `allowed_axiom_profile` with a matching `axiom_manifest_hash` (the empty
//!   profile must equal the pinned blake3 digest of the empty axiom list; whether
//!   a non-empty profile/hash matches the verdict is attested off-chain);
//! - `bytecode_hash` must equal the hash of the canonical container without
//!   its `MANIFEST` section (computed by the deploy tool; this crate has no
//!   blake3 dependency — see [`crate::canonical_hash_parts`]);
//! - `entry_points` indices must be in range of the program's `FUNCTIONS`
//!   table (checked by [`validate_manifest_for_program`]).
//!
//! `VerifiedSource` is structurally accepted: whether Rattle actually checked
//! the proofs is an attestation question, not a property of the bytes.

use vm_spec::error::ErrorCode;
use vm_spec::manifest::{ContractDeployManifestV1, ProofStatus};

/// Structural v1 field checks (schema, ids, commit format, `mir_encoding`,
/// `proof_status`).
pub fn validate_manifest_fields(manifest: &ContractDeployManifestV1) -> Result<(), ErrorCode> {
    manifest.validate()?;
    if manifest.mir_encoding == 0 {
        return Err(ErrorCode::BadManifest);
    }
    if manifest.proof_status == ProofStatus::VerifiedRuntime {
        return Err(ErrorCode::BadManifest);
    }
    Ok(())
}

/// Validate the manifest fields and the bytecode hash commitment.
///
/// `bytecode_hash` is the 32-byte blake3 digest of
/// [`crate::canonical_hash_parts`]'s prefix then payload, computed by the
/// deploy tooling.
pub fn validate_manifest(
    manifest: &ContractDeployManifestV1,
    bytecode_hash: &[u8; 32],
) -> Result<(), ErrorCode> {
    validate_manifest_fields(manifest)?;
    if &manifest.bytecode_hash != bytecode_hash {
        return Err(ErrorCode::BadManifest);
    }
    Ok(())
}

/// Validate the manifest fields, the hash commitment, and that every entry
/// point is a valid `FUNCTIONS` index (`< function_count`).
pub fn validate_manifest_for_program(
    manifest: &ContractDeployManifestV1,
    bytecode_hash: &[u8; 32],
    function_count: u32,
) -> Result<(), ErrorCode> {
    validate_manifest(manifest, bytecode_hash)?;
    for &entry in manifest.entry_points.iter() {
        if entry >= function_count {
            return Err(ErrorCode::BadManifest);
        }
    }
    Ok(())
}
