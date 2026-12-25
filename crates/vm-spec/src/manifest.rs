//! Contract deploy manifest v1 (`docs/design/CONVENTIONS.md` §10).
//!
//! Mirrors `ashen: crates/vm-elf-validate/src/manifest.rs` but for `.rvm`
//! bytecode. The manifest is a small, versioned record validated alongside the
//! bytecode at deploy time. It commits to the profile, the Rattle commit the
//! MIR came from, MIR encoding version, ABI version, gas schedule id, translator
//! version, the honest proof-status label, the bytecode hash, and the host-callable
//! entry points.
//!
//! ## Canonical binary encoding (`encode` / `decode`)
//!
//! All integers little-endian; strings are UTF-8 with a `u16` LE byte-length
//! prefix. Layout in order:
//!
//! | Order | Field | Encoding |
//! |---|---|---|
//! | 1 | `schema_version` | `u16` = 1 |
//! | 2 | `abi_version` | `u16` = 1 |
//! | 3 | `mir_encoding` | `u16` |
//! | 4 | `translator_version` | `u16` = 1 |
//! | 5 | `proof_status` | `u8` (0=Unproven, 1=VerifiedSource, 2=VerifiedRuntime) |
//! | 6 | `allowed_axiom_profile` | `u8` (0=Unspecified, 1=Empty, 2=SyscallsV1Pure, 3=SyscallsV1) |
//! | 7 | reserved | 2 zero bytes |
//! | 8 | `profile_id` | `u16` len + bytes (`"rattle-vm-v1"`) |
//! | 9 | `gas_schedule_id` | `u16` len + bytes (`"gas-v1"`) |
//! | 10 | `rattle_commit` | `u16` len + bytes (40 ASCII hex) |
//! | 11 | `bytecode_hash` | 32 bytes (`[u8; 32]`) |
//! | 12 | `axiom_manifest_hash` | 32 bytes (`[u8; 32]`) |
//! | 13 | `entry_points` | `u32` count + `count` * `u32` |
//!
//! No trailing bytes are permitted after `entry_points`.
//!
//! ## `bytecode_hash` definition
//!
//! `bytecode_hash` is the 32-byte blake3 digest of the canonical `.rvm`
//! container **without its optional `MANIFEST` section** (header + directory +
//! sections `FUNCTIONS..SUBSET`, canonically packed and truncated at the end of
//! `SUBSET`). This avoids a self-referential hash when the manifest is
//! embedded in the container; when the manifest is attached externally the
//! deploy pipeline hashes the same canonical container bytes (which have no
//! manifest section). Deploy tooling computes blake3 over
//! `vm_validate::canonical_hash_parts(bytecode)`; neither `vm-validate` nor
//! `vm-spec` has a hash dependency.
//!
//! ## `proof_status` semantics
//!
//! - `Unproven` — nothing checked (default / honest label for everything today).
//! - `VerifiedSource` — Rattle checked the MIR contracts/proofs for this source;
//!   the VM refinement theorem does **not** cover execution here.
//! - `VerifiedRuntime` — `VerifiedSource` **and** the VM refinement theorem
//!   covers this bytecode/profile/gas version. Not achievable in v1.
//!
//! ## Axiom pinning
//!
//! Rattle records every `extern`/foreign declaration as an unchecked axiom in
//! the verdict (`NAME.verdict.axioms`); one false axiom voids all guarantees.
//! A non-`Unproven` manifest must therefore pin the axiom list:
//! `allowed_axiom_profile` names the allowed axiom set (see `AxiomProfile`),
//! and `axiom_manifest_hash` is blake3 over the canonical sorted axiom list
//! (each axiom's canonical UTF-8 declaration followed by `\n`, sorted
//! bytewise; an empty list is zero bytes, digest
//! `AXIOM_MANIFEST_EMPTY_HASH_V1`). `Unproven` manifests carry
//! `Unspecified` and an all-zero hash. The validator checks this structural
//! coupling (and the empty-list digest); whether the attested hash/profile
//! match the real verdict is an off-chain attestation question (Q5/Q10).

use alloc::string::String;
use alloc::vec::Vec;

use crate::bytecode::{read_u16_le, read_u32_le};
use crate::error::ErrorCode;
use crate::{
    CONTRACT_ABI_VERSION_V1, GAS_SCHEDULE_ID_V1, MANIFEST_SCHEMA_VERSION_V1, PROFILE_ID_V1,
    TRANSLATOR_VERSION_V1,
};

/// Max bytes of `profile_id` in the manifest encoding.
pub const MAX_PROFILE_ID_LEN_V1: u16 = 64;
/// Max bytes of `gas_schedule_id` in the manifest encoding (ashen parity: 32).
pub const MAX_GAS_SCHEDULE_ID_LEN_V1: u16 = 32;
/// Max bytes of `rattle_commit` in the manifest encoding.
pub const MAX_RATTLE_COMMIT_LEN_V1: u16 = 64;
/// Max number of entry points in the manifest encoding.
pub const MAX_ENTRY_POINTS_V1: u32 = 4_096;
/// Length of a full git commit hash in hex characters.
pub const RATTLE_COMMIT_HEX_LEN: usize = 40;

/// Honest verification label carried in the manifest (`CONVENTIONS.md` §10).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProofStatus {
    /// Nothing checked. Default.
    #[default]
    Unproven = 0,
    /// Rattle checked MIR contracts/proofs for this source; VM refinement
    /// theorem does not cover execution here.
    VerifiedSource = 1,
    /// `VerifiedSource` and the VM refinement theorem covers this
    /// bytecode/profile/gas version. Not achievable in v1.
    VerifiedRuntime = 2,
}

impl ProofStatus {
    /// Numeric encoding (stable ABI).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a byte; `None` for unknown values.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(ProofStatus::Unproven),
            1 => Some(ProofStatus::VerifiedSource),
            2 => Some(ProofStatus::VerifiedRuntime),
            _ => None,
        }
    }

    /// Stable symbolic name.
    pub const fn name(self) -> &'static str {
        match self {
            ProofStatus::Unproven => "Unproven",
            ProofStatus::VerifiedSource => "VerifiedSource",
            ProofStatus::VerifiedRuntime => "VerifiedRuntime",
        }
    }
}

/// Allowed foreign-axiom set for an attested manifest (`docs/design/validation-and-manifest.md` §5).
///
/// In Rattle's threat model every `extern`/foreign declaration becomes an
/// unchecked axiom (`NAME.verdict.axioms`); one false axiom voids all
/// guarantees. `VerifiedSource` manifests must declare which profile their
/// verdict's axiom list was checked against (`Q5/Q10`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AxiomProfile {
    /// No axiom attestation; only valid with `ProofStatus::Unproven`.
    #[default]
    Unspecified = 0,
    /// The verdict's axiom list is empty (no `extern`/foreign axioms).
    Empty = 1,
    /// Axioms limited to the v1 read-only syscalls (`gas_left`, `read_context`,
    /// `storage_read`, `emit_log`; `storage_scan_range` is unsupported in v1).
    SyscallsV1Pure = 2,
    /// Axioms limited to the eight v1 syscalls (IDs 1..=8).
    SyscallsV1 = 3,
}

impl AxiomProfile {
    /// Numeric encoding (stable ABI).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a byte; `None` for unknown values.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(AxiomProfile::Unspecified),
            1 => Some(AxiomProfile::Empty),
            2 => Some(AxiomProfile::SyscallsV1Pure),
            3 => Some(AxiomProfile::SyscallsV1),
            _ => None,
        }
    }

    /// Stable symbolic name.
    pub const fn name(self) -> &'static str {
        match self {
            AxiomProfile::Unspecified => "unspecified",
            AxiomProfile::Empty => "empty",
            AxiomProfile::SyscallsV1Pure => "syscalls-v1-pure",
            AxiomProfile::SyscallsV1 => "syscalls-v1",
        }
    }
}

/// blake3 digest of the canonical empty axiom manifest (zero input bytes).
pub const AXIOM_MANIFEST_EMPTY_HASH_V1: [u8; 32] = [
    0xaf, 0x13, 0x49, 0xb9, 0x5f, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9, 0x49,
    0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f, 0x32, 0x62,
];

impl core::fmt::Display for ProofStatus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// Canonical v1 contract deployment manifest for `.rvm` bytecode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractDeployManifestV1 {
    /// Must equal [`MANIFEST_SCHEMA_VERSION_V1`] (2).
    pub schema_version: u16,
    /// Must equal [`PROFILE_ID_V1`] (`"rattle-vm-v1"`).
    pub profile_id: String,
    /// 40-hex Rattle compiler commit the MIR came from.
    pub rattle_commit: String,
    /// Rattle MIR encoding version (bump when the MIR pack format changes).
    pub mir_encoding: u16,
    /// Must equal [`CONTRACT_ABI_VERSION_V1`] (1).
    pub abi_version: u16,
    /// Must equal [`GAS_SCHEDULE_ID_V1`] (`"gas-v1"`).
    pub gas_schedule_id: String,
    /// Accepted range: `1..=TRANSLATOR_VERSION_V1`; older translators remain valid.
    /// Runtime verification claims require equality (CONVENTIONS §15).
    pub translator_version: u16,
    /// Honest verification label.
    pub proof_status: ProofStatus,
    /// Axiom-pinning policy declared by the attestation (Unspecified for Unproven).
    pub allowed_axiom_profile: AxiomProfile,
    /// blake3 digest of the canonical sorted axiom list; all-zero for Unproven.
    pub axiom_manifest_hash: [u8; 32],
    /// blake3 digest of the canonical MIR input/spec checked by the attestation;
    /// all-zero for Unproven.
    pub mir_hash: [u8; 32],
    /// blake3 digest over canonical bytecode bytes without MANIFEST section.
    pub bytecode_hash: [u8; 32],
    /// Strictly increasing, unique function indices callable from the host.
    pub entry_points: Vec<u32>,
}

impl Default for ContractDeployManifestV1 {
    fn default() -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION_V1,
            profile_id: String::from(PROFILE_ID_V1),
            rattle_commit: String::new(),
            mir_encoding: 0,
            abi_version: CONTRACT_ABI_VERSION_V1,
            gas_schedule_id: String::from(GAS_SCHEDULE_ID_V1),
            translator_version: TRANSLATOR_VERSION_V1,
            proof_status: ProofStatus::Unproven,
            allowed_axiom_profile: AxiomProfile::Unspecified,
            axiom_manifest_hash: [0u8; 32],
            mir_hash: [0u8; 32],
            bytecode_hash: [0u8; 32],
            entry_points: Vec::new(),
        }
    }
}

impl ContractDeployManifestV1 {
    /// Validate the manifest fields against the frozen v1 constants and
    /// structural rules. Returns `ErrorCode::BadManifest` on any mismatch.
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION_V1 {
            return Err(ErrorCode::BadManifest);
        }
        if self.profile_id.as_str() != PROFILE_ID_V1 {
            return Err(ErrorCode::BadManifest);
        }
        if self.abi_version != CONTRACT_ABI_VERSION_V1 {
            return Err(ErrorCode::BadManifest);
        }
        if self.gas_schedule_id.as_str() != GAS_SCHEDULE_ID_V1 {
            return Err(ErrorCode::BadManifest);
        }
        if self.translator_version == 0 || self.translator_version > TRANSLATOR_VERSION_V1 {
            return Err(ErrorCode::BadManifest);
        }
        if !is_hex_commit(&self.rattle_commit) {
            return Err(ErrorCode::BadManifest);
        }
        self.validate_axiom_pin()?;
        if self.entry_points.len() > MAX_ENTRY_POINTS_V1 as usize
            || self.entry_points.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(ErrorCode::BadManifest);
        }
        Ok(())
    }

    /// Structural axiom-pinning rules: Unproven carries no pin; a non-Unproven
    /// manifest must name a profile and non-zero digest, with Empty pinned to
    /// the blake3 digest of the empty axiom list.
    fn validate_axiom_pin(&self) -> Result<(), ErrorCode> {
        let hash_zero = self.axiom_manifest_hash.iter().all(|b| *b == 0);
        let mir_zero = self.mir_hash.iter().all(|b| *b == 0);
        if self.proof_status == ProofStatus::Unproven {
            return if self.allowed_axiom_profile == AxiomProfile::Unspecified
                && hash_zero
                && mir_zero
            {
                Ok(())
            } else {
                Err(ErrorCode::BadManifest)
            };
        }
        if self.allowed_axiom_profile == AxiomProfile::Unspecified || hash_zero || mir_zero {
            return Err(ErrorCode::BadManifest);
        }
        if self.allowed_axiom_profile == AxiomProfile::Empty
            && self.axiom_manifest_hash != AXIOM_MANIFEST_EMPTY_HASH_V1
        {
            return Err(ErrorCode::BadManifest);
        }
        Ok(())
    }

    /// Encode in the canonical binary layout documented on the type.
    /// Validates fields first.
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        self.validate()?;
        let profile = self.profile_id.as_bytes();
        let gas = self.gas_schedule_id.as_bytes();
        let commit = self.rattle_commit.as_bytes();
        if profile.len() > MAX_PROFILE_ID_LEN_V1 as usize
            || gas.len() > MAX_GAS_SCHEDULE_ID_LEN_V1 as usize
            || commit.len() > MAX_RATTLE_COMMIT_LEN_V1 as usize
        {
            return Err(ErrorCode::BadManifest);
        }
        let entry_count = self.entry_points.len() as u32;
        let mut out = Vec::with_capacity(
            4 * 2
                + 8
                + 3
                + 3 * 2
                + profile.len()
                + gas.len()
                + commit.len()
                + 96
                + 4
                + 4 * self.entry_points.len(),
        );
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&self.abi_version.to_le_bytes());
        out.extend_from_slice(&self.mir_encoding.to_le_bytes());
        out.extend_from_slice(&self.translator_version.to_le_bytes());
        out.push(self.proof_status.as_u8());
        out.push(self.allowed_axiom_profile.as_u8());
        out.extend_from_slice(&[0u8, 0u8]);
        write_len_prefixed(profile, &mut out)?;
        write_len_prefixed(gas, &mut out)?;
        write_len_prefixed(commit, &mut out)?;
        out.extend_from_slice(&self.bytecode_hash);
        out.extend_from_slice(&self.axiom_manifest_hash);
        out.extend_from_slice(&self.mir_hash);
        out.extend_from_slice(&entry_count.to_le_bytes());
        for &entry in self.entry_points.iter() {
            out.extend_from_slice(&entry.to_le_bytes());
        }
        Ok(out)
    }

    /// Decode canonical manifest bytes. Structural/UTF-8/length checks only;
    /// call [`Self::validate`] (or [`decode_valid`]) to check v1 constants.
    pub fn decode(bytes: &[u8]) -> Result<Self, ErrorCode> {
        let mut pos = 0usize;
        let schema_version = read_u16_le(bytes, pos).ok_or(ErrorCode::BadManifest)?;
        pos += 2;
        let abi_version = read_u16_le(bytes, pos).ok_or(ErrorCode::BadManifest)?;
        pos += 2;
        let mir_encoding = read_u16_le(bytes, pos).ok_or(ErrorCode::BadManifest)?;
        pos += 2;
        let translator_version = read_u16_le(bytes, pos).ok_or(ErrorCode::BadManifest)?;
        pos += 2;
        let status_raw = bytes.get(pos).copied().ok_or(ErrorCode::BadManifest)?;
        pos += 1;
        let proof_status = ProofStatus::from_u8(status_raw).ok_or(ErrorCode::BadManifest)?;
        let profile_raw = bytes.get(pos).copied().ok_or(ErrorCode::BadManifest)?;
        pos += 1;
        let allowed_axiom_profile =
            AxiomProfile::from_u8(profile_raw).ok_or(ErrorCode::BadManifest)?;
        let reserved = bytes.get(pos..pos + 2).ok_or(ErrorCode::BadManifest)?;
        if reserved[0] != 0 || reserved[1] != 0 {
            return Err(ErrorCode::BadManifest);
        }
        pos += 2;
        let profile_id = read_bounded_string(bytes, &mut pos, MAX_PROFILE_ID_LEN_V1 as usize)?;
        let gas_schedule_id =
            read_bounded_string(bytes, &mut pos, MAX_GAS_SCHEDULE_ID_LEN_V1 as usize)?;
        let rattle_commit =
            read_bounded_string(bytes, &mut pos, MAX_RATTLE_COMMIT_LEN_V1 as usize)?;
        let hash_slice = bytes.get(pos..pos + 32).ok_or(ErrorCode::BadManifest)?;
        let mut bytecode_hash = [0u8; 32];
        bytecode_hash.copy_from_slice(hash_slice);
        pos += 32;
        let axiom_slice = bytes.get(pos..pos + 32).ok_or(ErrorCode::BadManifest)?;
        let mut axiom_manifest_hash = [0u8; 32];
        axiom_manifest_hash.copy_from_slice(axiom_slice);
        pos += 32;
        let mir_slice = bytes.get(pos..pos + 32).ok_or(ErrorCode::BadManifest)?;
        let mut mir_hash = [0u8; 32];
        mir_hash.copy_from_slice(mir_slice);
        pos += 32;
        let entry_count = read_u32_le(bytes, pos).ok_or(ErrorCode::BadManifest)?;
        pos += 4;
        if entry_count > MAX_ENTRY_POINTS_V1 {
            return Err(ErrorCode::BadManifest);
        }
        let needed = (entry_count as usize)
            .checked_mul(4)
            .ok_or(ErrorCode::BadManifest)?;
        let remaining = bytes.len().saturating_sub(pos);
        if remaining < needed {
            return Err(ErrorCode::BadManifest);
        }
        let mut entry_points = Vec::with_capacity(entry_count as usize);
        for _ in 0..entry_count {
            let entry = read_u32_le(bytes, pos).ok_or(ErrorCode::BadManifest)?;
            pos += 4;
            entry_points.push(entry);
        }
        if pos != bytes.len() {
            return Err(ErrorCode::BadManifest);
        }
        Ok(Self {
            schema_version,
            profile_id,
            rattle_commit,
            mir_encoding,
            abi_version,
            gas_schedule_id,
            translator_version,
            proof_status,
            allowed_axiom_profile,
            axiom_manifest_hash,
            mir_hash,
            bytecode_hash,
            entry_points,
        })
    }

    /// Decode and validate against the v1 constants.
    pub fn decode_valid(bytes: &[u8]) -> Result<Self, ErrorCode> {
        let manifest = Self::decode(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }
}

/// Write `u16` LE length (checked against `u16::MAX`) then bytes.
fn write_len_prefixed(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), ErrorCode> {
    let len = u16::try_from(bytes.len()).map_err(|_| ErrorCode::BadManifest)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Read `u16` LE length-prefixed UTF-8 string, bounded by `max_len`.
fn read_bounded_string(bytes: &[u8], pos: &mut usize, max_len: usize) -> Result<String, ErrorCode> {
    let len = read_u16_le(bytes, *pos).ok_or(ErrorCode::BadManifest)? as usize;
    *pos += 2;
    if len > max_len {
        return Err(ErrorCode::BadManifest);
    }
    let end = (*pos).checked_add(len).ok_or(ErrorCode::BadManifest)?;
    let slice = bytes.get(*pos..end).ok_or(ErrorCode::BadManifest)?;
    let text = core::str::from_utf8(slice).map_err(|_| ErrorCode::BadManifest)?;
    *pos = end;
    Ok(String::from(text))
}

/// True when `s` is exactly 40 ASCII hex characters.
fn is_hex_commit(s: &str) -> bool {
    if s.len() != RATTLE_COMMIT_HEX_LEN {
        return false;
    }
    for b in s.as_bytes() {
        if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::read_u16_le;

    fn sample() -> ContractDeployManifestV1 {
        ContractDeployManifestV1 {
            schema_version: 2,
            profile_id: String::from("rattle-vm-v1"),
            rattle_commit: String::from("0123456789abcdef0123456789abcdef01234567"),
            mir_encoding: 3,
            abi_version: 1,
            gas_schedule_id: String::from("gas-v1"),
            translator_version: 1,
            proof_status: ProofStatus::Unproven,
            allowed_axiom_profile: AxiomProfile::Unspecified,
            axiom_manifest_hash: [0u8; 32],
            mir_hash: [0u8; 32],
            bytecode_hash: [7u8; 32],
            entry_points: alloc::vec![0u32, 2, 7],
        }
    }

    #[test]
    fn manifest_round_trip() {
        let m = sample();
        m.validate().expect("valid");
        let bytes = m.encode().expect("encodes");
        let decoded = ContractDeployManifestV1::decode_valid(&bytes).expect("decodes");
        assert_eq!(decoded, m);
    }

    #[test]
    fn entry_points_must_be_strictly_increasing() {
        for entries in [alloc::vec![0, 0], alloc::vec![2, 1], alloc::vec![0, 2, 2]] {
            let mut manifest = sample();
            manifest.entry_points = entries;
            assert_eq!(manifest.validate(), Err(ErrorCode::BadManifest));
            assert_eq!(manifest.encode(), Err(ErrorCode::BadManifest));
        }
        for entries in [alloc::vec![], alloc::vec![0], alloc::vec![0, 2, u32::MAX]] {
            let mut manifest = sample();
            manifest.entry_points = entries;
            assert_eq!(manifest.validate(), Ok(()));
        }
        // decode() is structural; decode_valid() also enforces canonical ordering.
        let mut bytes = sample().encode().expect("valid encoding");
        let last = bytes.len() - 4;
        bytes[last..].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            ContractDeployManifestV1::decode_valid(&bytes),
            Err(ErrorCode::BadManifest)
        );
    }

    #[test]
    fn manifest_layout_prefix() {
        let m = sample();
        let bytes = m.encode().expect("encodes");
        assert_eq!(read_u16_le(&bytes, 0), Some(2)); // schema
        assert_eq!(read_u16_le(&bytes, 2), Some(1)); // abi
        assert_eq!(read_u16_le(&bytes, 4), Some(3)); // mir_encoding
        assert_eq!(read_u16_le(&bytes, 6), Some(1)); // translator
        assert_eq!(bytes.get(8).copied(), Some(0)); // proof_status Unproven
        assert_eq!(bytes.get(9).copied(), Some(0)); // axiom profile Unspecified
        assert_eq!(&bytes[10..12], &[0, 0]); // reserved
        assert_eq!(read_u16_le(&bytes, 12), Some(12)); // profile len
        assert_eq!(&bytes[14..26], b"rattle-vm-v1");
    }

    #[test]
    fn manifest_rejects_bad_fields() {
        let mut m = sample();
        m.schema_version = 3;
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
        let mut m = sample();
        m.mir_hash = [1u8; 32];
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
        let mut m = sample();
        m.profile_id = String::from("other");
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
        let mut m = sample();
        m.gas_schedule_id = String::from("gas-v2");
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
        let mut m = sample();
        m.abi_version = 2;
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
        let mut m = sample();
        m.translator_version = 2;
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
        let mut m = sample();
        m.rattle_commit = String::from("abc");
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
        let mut m = sample();
        m.rattle_commit = String::from("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz");
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
        let mut m = sample();
        m.entry_points = alloc::vec![0u32; 5000];
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
    }

    #[test]
    fn axiom_profile_round_trip() {
        for (raw, profile) in [
            (0u8, AxiomProfile::Unspecified),
            (1, AxiomProfile::Empty),
            (2, AxiomProfile::SyscallsV1Pure),
            (3, AxiomProfile::SyscallsV1),
        ] {
            assert_eq!(AxiomProfile::from_u8(raw), Some(profile));
            assert_eq!(profile.as_u8(), raw);
            assert_eq!(
                profile.name(),
                match profile {
                    AxiomProfile::Unspecified => "unspecified",
                    AxiomProfile::Empty => "empty",
                    AxiomProfile::SyscallsV1Pure => "syscalls-v1-pure",
                    AxiomProfile::SyscallsV1 => "syscalls-v1",
                }
            );
        }
        assert_eq!(AxiomProfile::from_u8(4), None);
        assert_eq!(AxiomProfile::default(), AxiomProfile::Unspecified);
    }

    #[test]
    fn axiom_pinning_rules() {
        // Unproven: no attestation, so no axiom pin is permitted.
        let mut m = sample();
        m.allowed_axiom_profile = AxiomProfile::Empty;
        m.axiom_manifest_hash = AXIOM_MANIFEST_EMPTY_HASH_V1;
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest));
        m.proof_status = ProofStatus::VerifiedSource;
        m.mir_hash = [5u8; 32];
        m.validate().expect("VerifiedSource + Empty + empty digest");
        let bytes = m.encode().expect("encodes");
        let decoded = ContractDeployManifestV1::decode_valid(&bytes).expect("decodes");
        assert_eq!(decoded, m);
        assert_eq!(decoded.allowed_axiom_profile, AxiomProfile::Empty);
        assert_eq!(decoded.axiom_manifest_hash, AXIOM_MANIFEST_EMPTY_HASH_V1);
        assert_eq!(decoded.mir_hash, [5u8; 32]);

        // VerifiedSource needs a declared profile, a non-zero digest, and the
        // pinned empty-list digest for the Empty profile.
        let mut m = sample();
        m.proof_status = ProofStatus::VerifiedSource;
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest)); // Unspecified
        m.allowed_axiom_profile = AxiomProfile::Empty;
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest)); // zero hash
        m.axiom_manifest_hash = [9u8; 32];
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest)); // wrong Empty digest
        m.allowed_axiom_profile = AxiomProfile::SyscallsV1Pure;
        assert_eq!(m.validate(), Err(ErrorCode::BadManifest)); // zero mir_hash
        m.mir_hash = [5u8; 32];
        m.validate()
            .expect("non-empty profile accepts non-zero digests");

        // VerifiedRuntime is structurally pinnable; vm-validate rejects it.
        m.proof_status = ProofStatus::VerifiedRuntime;
        m.validate().expect("pinnable");

        // Unknown profile byte rejected by decode.
        let mut bytes = sample().encode().expect("encodes");
        bytes[9] = 4;
        assert_eq!(
            ContractDeployManifestV1::decode_valid(&bytes),
            Err(ErrorCode::BadManifest)
        );
    }

    #[test]
    fn decode_rejects_truncation_and_trailing() {
        let bytes = sample().encode().expect("encodes");
        assert_eq!(
            ContractDeployManifestV1::decode(&bytes[..bytes.len() - 1]),
            Err(ErrorCode::BadManifest)
        );
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            ContractDeployManifestV1::decode(&longer),
            Err(ErrorCode::BadManifest)
        );
    }

    #[test]
    fn proof_status_round_trip() {
        for (raw, status) in [
            (0u8, ProofStatus::Unproven),
            (1, ProofStatus::VerifiedSource),
            (2, ProofStatus::VerifiedRuntime),
        ] {
            assert_eq!(ProofStatus::from_u8(raw), Some(status));
            assert_eq!(status.as_u8(), raw);
            assert_eq!(
                status.name(),
                match status {
                    ProofStatus::Unproven => "Unproven",
                    ProofStatus::VerifiedSource => "VerifiedSource",
                    ProofStatus::VerifiedRuntime => "VerifiedRuntime",
                }
            );
        }
        assert_eq!(ProofStatus::from_u8(3), None);
        assert_eq!(ProofStatus::default(), ProofStatus::Unproven);
    }
}
