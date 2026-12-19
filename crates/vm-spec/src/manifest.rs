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
//! | 6 | reserved | 3 zero bytes |
//! | 7 | `profile_id` | `u16` len + bytes (`"rattle-vm-v1"`) |
//! | 8 | `gas_schedule_id` | `u16` len + bytes (`"gas-v1"`) |
//! | 9 | `rattle_commit` | `u16` len + bytes (40 ASCII hex) |
//! | 10 | `bytecode_hash` | 32 bytes (`[u8; 32]`) |
//! | 11 | `entry_points` | `u32` count + `count` * `u32` |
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
//! `vm_validate::canonical_hash_bytes(bytecode)`; neither `vm-validate` nor
//! `vm-spec` has a hash dependency.
//!
//! ## `proof_status` semantics
//!
//! - `Unproven` — nothing checked (default / honest label for everything today).
//! - `VerifiedSource` — Rattle checked the MIR contracts/proofs for this source;
//!   the VM refinement theorem does **not** cover execution here.
//! - `VerifiedRuntime` — `VerifiedSource` **and** the VM refinement theorem
//!   covers this bytecode/profile/gas version. Not achievable in v1.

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofStatus {
    /// Nothing checked. Default.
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

impl Default for ProofStatus {
    fn default() -> Self {
        ProofStatus::Unproven
    }
}

impl core::fmt::Display for ProofStatus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// Canonical v1 contract deployment manifest for `.rvm` bytecode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractDeployManifestV1 {
    /// Must equal [`MANIFEST_SCHEMA_VERSION_V1`] (1).
    pub schema_version: u16,
    /// Must equal [`PROFILE_ID_V1`] (`"rattle-vm-v1"`).
    pub profile_id: String,
    /// 40-hex commit of `github.com/anthropics/rattle` the MIR came from.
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
        if self.entry_points.len() > MAX_ENTRY_POINTS_V1 as usize
            || self.entry_points.windows(2).any(|pair| pair[0] >= pair[1])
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
                + 32
                + 4
                + 4 * self.entry_points.len(),
        );
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&self.abi_version.to_le_bytes());
        out.extend_from_slice(&self.mir_encoding.to_le_bytes());
        out.extend_from_slice(&self.translator_version.to_le_bytes());
        out.push(self.proof_status.as_u8());
        out.extend_from_slice(&[0u8, 0u8, 0u8]);
        write_len_prefixed(profile, &mut out)?;
        write_len_prefixed(gas, &mut out)?;
        write_len_prefixed(commit, &mut out)?;
        out.extend_from_slice(&self.bytecode_hash);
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
        let reserved = bytes.get(pos..pos + 3).ok_or(ErrorCode::BadManifest)?;
        if reserved[0] != 0 || reserved[1] != 0 || reserved[2] != 0 {
            return Err(ErrorCode::BadManifest);
        }
        pos += 3;
        let profile_id = read_bounded_string(bytes, &mut pos, MAX_PROFILE_ID_LEN_V1 as usize)?;
        let gas_schedule_id =
            read_bounded_string(bytes, &mut pos, MAX_GAS_SCHEDULE_ID_LEN_V1 as usize)?;
        let rattle_commit =
            read_bounded_string(bytes, &mut pos, MAX_RATTLE_COMMIT_LEN_V1 as usize)?;
        let hash_slice = bytes.get(pos..pos + 32).ok_or(ErrorCode::BadManifest)?;
        let mut bytecode_hash = [0u8; 32];
        bytecode_hash.copy_from_slice(hash_slice);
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
        let ok = matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F');
        if !ok {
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
            schema_version: 1,
            profile_id: String::from("rattle-vm-v1"),
            rattle_commit: String::from("0123456789abcdef0123456789abcdef01234567"),
            mir_encoding: 3,
            abi_version: 1,
            gas_schedule_id: String::from("gas-v1"),
            translator_version: 1,
            proof_status: ProofStatus::Unproven,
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
        assert_eq!(read_u16_le(&bytes, 0), Some(1)); // schema
        assert_eq!(read_u16_le(&bytes, 2), Some(1)); // abi
        assert_eq!(read_u16_le(&bytes, 4), Some(3)); // mir_encoding
        assert_eq!(read_u16_le(&bytes, 6), Some(1)); // translator
        assert_eq!(bytes.get(8).copied(), Some(0)); // proof_status Unproven
        assert_eq!(&bytes[9..12], &[0, 0, 0]); // reserved
        assert_eq!(read_u16_le(&bytes, 12), Some(12)); // profile len
        assert_eq!(&bytes[14..26], b"rattle-vm-v1");
    }

    #[test]
    fn manifest_rejects_bad_fields() {
        let mut m = sample();
        m.schema_version = 2;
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
