//! Hand-decoded v1 host request envelopes (abi-and-lifecycle §2.3, §3.3, §4).
//!
//! These decoders are strict and allocation-free: exact length, little-endian
//! fields, bounded lengths, and no trailing bytes. Structural validation of the
//! manifest itself remains in `vm-spec`/`vm-validate`; decoding failures map to
//! `HostCode::BadRequest` (700).

use alloc::vec::Vec;
use vm_interp::abi::HostCode;
use vm_memory::LinearMemory;
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_VIEW_V1};
use vm_spec::limits::{
    MAX_BYTECODE_BYTES_V1, MAX_CALL_ARGS_BYTES_V1, MAX_GUEST_ADDRESSABLE_BYTES_V1,
    MAX_RETURN_BYTES_V1,
};
use vm_spec::{ErrorCode, CONTRACT_ABI_VERSION_V1};

/// Request-envelope manifest cap ("a few KiB"; abi-and-lifecycle §2.3).
/// Canonical manifest validation still enforces its own field/length rules.
pub const MAX_INSTALL_MANIFEST_BYTES_V1: u64 = 4096;

const PROGRAM_ID_BYTES: usize = 32;
const CALL_HEADER_BYTES: usize = 2 + PROGRAM_ID_BYTES + 4 + 4;

/// Decoded `InstallRequestV1` (§2.3): `u16 abi_version`, bytecode, manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallRequestV1<'a> {
    pub abi_version: u16,
    pub bytecode: &'a [u8],
    pub manifest: &'a [u8],
    /// Optional fixed 96-byte attestation trailer: `signature[64] || pubkey[32]`.
    pub attestation: Option<&'a [u8]>,
}

/// Decoded `CallRequestV1` (§4): fixed 42-byte header + opaque args bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallRequestV1<'a> {
    pub abi_version: u16,
    pub program_id: [u8; PROGRAM_ID_BYTES],
    pub entry_selector: u32,
    pub args: &'a [u8],
}

/// Decoded `ProgramInfoRequestV1` (§3.3): 34 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramInfoRequestV1 {
    pub abi_version: u16,
    pub program_id: [u8; PROGRAM_ID_BYTES],
}

fn take_u16(input: &[u8], offset: &mut usize) -> Result<u16, HostCode> {
    let end = offset.checked_add(2).ok_or(HostCode::BadRequest)?;
    let bytes = input.get(*offset..end).ok_or(HostCode::BadRequest)?;
    *offset = end;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn take_u32(input: &[u8], offset: &mut usize) -> Result<u32, HostCode> {
    let end = offset.checked_add(4).ok_or(HostCode::BadRequest)?;
    let bytes = input.get(*offset..end).ok_or(HostCode::BadRequest)?;
    *offset = end;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn take_bytes<'a>(input: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8], HostCode> {
    let end = offset.checked_add(len).ok_or(HostCode::BadRequest)?;
    let bytes = input.get(*offset..end).ok_or(HostCode::BadRequest)?;
    *offset = end;
    Ok(bytes)
}

/// Canonical `.rvm` digest committed to by `manifest.bytecode_hash` (`docs/design/validation-and-manifest.md` §7).
///
/// Feeds the reconstructed manifest-free header/directory prefix then payload
/// to blake3, so an embedded `MANIFEST` cannot change the hashed form.
pub fn canonical_bytecode_hash(bytecode: &[u8]) -> Result<[u8; 32], ErrorCode> {
    let (prefix, payload) = vm_interp::canonical_hash_parts(bytecode)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&prefix);
    hasher.update(payload);
    Ok(*hasher.finalize().as_bytes())
}

impl<'a> InstallRequestV1<'a> {
    /// Decode a canonical `InstallRequestV1`; any deviation is `700 BadRequest`.
    pub fn decode(input: &'a [u8]) -> Result<Self, HostCode> {
        let mut offset = 0usize;
        let abi_version = take_u16(input, &mut offset)?;
        if abi_version != CONTRACT_ABI_VERSION_V1 {
            return Err(HostCode::BadRequest);
        }
        let bytecode_len = take_u32(input, &mut offset)? as usize;
        if bytecode_len as u64 > MAX_BYTECODE_BYTES_V1 {
            return Err(HostCode::BadRequest);
        }
        let bytecode = take_bytes(input, &mut offset, bytecode_len)?;
        let manifest_len = take_u32(input, &mut offset)? as usize;
        if manifest_len as u64 > MAX_INSTALL_MANIFEST_BYTES_V1 {
            return Err(HostCode::BadRequest);
        }
        let manifest = take_bytes(input, &mut offset, manifest_len)?;
        let attestation = if offset == input.len() {
            None
        } else {
            let rest = &input[offset..];
            if rest.len() != 96 {
                return Err(HostCode::BadRequest);
            }
            Some(rest)
        };
        Ok(Self {
            abi_version,
            bytecode,
            manifest,
            attestation,
        })
    }

    /// Validate the install payload before persisting any program bytes:
    /// manifest fields (`abi-and-lifecycle` §2.3 steps 3-4), manifest-free
    /// canonical validation, canonical digest equality, and the EXPORTS mirror.
    pub fn validate(&self) -> Result<(), HostCode> {
        let manifest = vm_spec::manifest::ContractDeployManifestV1::decode_valid(self.manifest)
            .map_err(|_| HostCode::InstallRejected)?;
        vm_interp::validate_manifest_fields(&manifest).map_err(|_| HostCode::InstallRejected)?;
        let program = vm_interp::validate_bytecode_manifest_free(self.bytecode)
            .map_err(|_| HostCode::InstallRejected)?;
        let digest =
            canonical_bytecode_hash(self.bytecode).map_err(|_| HostCode::InstallRejected)?;
        vm_interp::validate_manifest(&manifest, &digest).map_err(|_| HostCode::InstallRejected)?;
        if program.exports.len() != manifest.entry_points.len() {
            return Err(HostCode::InstallRejected);
        }
        for (entry, expected) in program.exports.iter().zip(manifest.entry_points.iter()) {
            if entry.func_idx != *expected {
                return Err(HostCode::InstallRejected);
            }
        }
        Ok(())
    }
}

impl<'a> CallRequestV1<'a> {
    /// Reject selectors outside the installed manifest's entry_points list (702).
    pub fn validate_against_manifest(
        &self,
        manifest: &vm_spec::manifest::ContractDeployManifestV1,
    ) -> Result<(), HostCode> {
        if self.entry_selector as usize >= manifest.entry_points.len() {
            return Err(HostCode::BadSelector);
        }
        Ok(())
    }

    /// Decode a canonical `CallRequestV1`; header length is 42 bytes.
    pub fn decode(input: &'a [u8]) -> Result<Self, HostCode> {
        if input.len() < CALL_HEADER_BYTES {
            return Err(HostCode::BadRequest);
        }
        let mut offset = 0usize;
        let abi_version = take_u16(input, &mut offset)?;
        if abi_version != CONTRACT_ABI_VERSION_V1 {
            return Err(HostCode::BadRequest);
        }
        let program_id_bytes = take_bytes(input, &mut offset, PROGRAM_ID_BYTES)?;
        let mut program_id = [0u8; PROGRAM_ID_BYTES];
        program_id.copy_from_slice(program_id_bytes);
        let entry_selector = take_u32(input, &mut offset)?;
        let args_len = take_u32(input, &mut offset)? as usize;
        if args_len as u64 > MAX_CALL_ARGS_BYTES_V1 {
            return Err(HostCode::BadRequest);
        }
        let args = take_bytes(input, &mut offset, args_len)?;
        if offset != input.len() {
            return Err(HostCode::BadRequest);
        }
        Ok(Self {
            abi_version,
            program_id,
            entry_selector,
            args,
        })
    }
}

impl ProgramInfoRequestV1 {
    /// Decode the exact 34-byte `ProgramInfoRequestV1`.
    pub fn decode(input: &[u8]) -> Result<Self, HostCode> {
        let mut offset = 0usize;
        let abi_version = take_u16(input, &mut offset)?;
        if abi_version != CONTRACT_ABI_VERSION_V1 {
            return Err(HostCode::BadRequest);
        }
        let pid_bytes = take_bytes(input, &mut offset, PROGRAM_ID_BYTES)?;
        let mut program_id = [0u8; PROGRAM_ID_BYTES];
        program_id.copy_from_slice(pid_bytes);
        if offset != input.len() {
            return Err(HostCode::BadRequest);
        }
        Ok(Self {
            abi_version,
            program_id,
        })
    }
}

/// Failure from descriptor-driven return copy-out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnCopyError {
    /// Host ABI failure (e.g. `HostCode::ReturnTooLarge` 708).
    Host(HostCode),
    /// VM guest-memory fault (3xx).
    Vm(ErrorCode),
}

/// Decode a depth-0 return descriptor and return the guest bytes it names.
///
/// Precedence follows abi-and-lifecycle §5.4/§5.5: `out_len` cap (708) is
/// checked before address/range faults (3xx); an address-space overflow or
/// address beyond `MAX_GUEST_ADDRESSABLE_BYTES_V1` is `BadAddress` (302), and a
/// valid address whose end exceeds the mapped memory is `OutOfBounds` (303).
pub fn copy_return_bytes(descriptor: u64, guest_memory: &[u8]) -> Result<&[u8], ReturnCopyError> {
    let (out_ptr, out_len) = vm_interp::abi::decode_return_descriptor(descriptor);
    if u64::from(out_len) > MAX_RETURN_BYTES_V1 {
        return Err(ReturnCopyError::Host(HostCode::ReturnTooLarge));
    }
    let end = u64::from(out_ptr) + u64::from(out_len);
    if end > MAX_GUEST_ADDRESSABLE_BYTES_V1 {
        return Err(ReturnCopyError::Vm(ErrorCode::BadAddress));
    }
    let start = out_ptr as usize;
    let end = end as usize;
    if end > guest_memory.len() {
        return Err(ReturnCopyError::Vm(ErrorCode::OutOfBounds));
    }
    Ok(&guest_memory[start..end])
}

/// Resolve a host request selector against the validated `EXPORTS` table.
///
/// Missing selectors and an entry whose `is_view` flag does not match the
/// invoked export kind both return `HostCode::BadSelector` (702).
pub fn resolve_export_selector(
    exports: &[ExportEntry],
    selector: u32,
    view_mode: bool,
) -> Result<ExportEntry, HostCode> {
    let entry = exports
        .iter()
        .find(|entry| entry.selector_id == selector)
        .copied()
        .ok_or(HostCode::BadSelector)?;
    if (entry.flags & EXPORT_FLAG_VIEW_V1 != 0) != view_mode {
        return Err(HostCode::BadSelector);
    }
    Ok(entry)
}

pub fn copy_return_bytes_from_guest(
    descriptor: u64,
    memory: &LinearMemory,
) -> Result<Vec<u8>, ReturnCopyError> {
    let (ptr, len) = vm_interp::abi::decode_return_descriptor(descriptor);
    if u64::from(len) > MAX_RETURN_BYTES_V1 {
        return Err(ReturnCopyError::Host(HostCode::ReturnTooLarge));
    }
    let end = u64::from(ptr) + u64::from(len);
    if end > MAX_GUEST_ADDRESSABLE_BYTES_V1 {
        return Err(ReturnCopyError::Vm(ErrorCode::BadAddress));
    }
    memory.slice(ptr, len as usize).map_err(ReturnCopyError::Vm)
}

pub const MAX_ERROR_MESSAGE_BYTES: usize = 18;

fn append_ascii(out: &mut [u8; MAX_ERROR_MESSAGE_BYTES], len: &mut usize, bytes: &[u8]) {
    for byte in bytes {
        if let Some(slot) = out.get_mut(*len) {
            *slot = *byte;
            *len += 1;
        }
    }
}

fn append_decimal(value: u32, out: &mut [u8; MAX_ERROR_MESSAGE_BYTES], len: &mut usize) {
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    let mut remaining = value;
    loop {
        digits[count] = b'0' + (remaining % 10) as u8;
        count += 1;
        remaining /= 10;
        if remaining == 0 {
            break;
        }
    }
    for index in (0..count).rev() {
        append_ascii(out, len, &digits[index..index + 1]);
    }
}

/// Render the canonical host-facing VM failure message.
pub fn encode_vm_error_message(code: vm_spec::ErrorCode) -> ([u8; MAX_ERROR_MESSAGE_BYTES], usize) {
    let mut out = [0u8; MAX_ERROR_MESSAGE_BYTES];
    let mut len = 0usize;
    append_ascii(&mut out, &mut len, b"RVM-ERR ");
    append_decimal(code.as_u32(), &mut out, &mut len);
    (out, len)
}

/// Render the canonical host-facing host-ABI failure message.
pub fn encode_host_error_message(code: HostCode) -> ([u8; MAX_ERROR_MESSAGE_BYTES], usize) {
    let mut out = [0u8; MAX_ERROR_MESSAGE_BYTES];
    let mut len = 0usize;
    append_ascii(&mut out, &mut len, b"RVM-HOST-ERR ");
    append_decimal(code.as_u32(), &mut out, &mut len);
    (out, len)
}

/// Encode a return-descriptor copy failure for the host failure path.
pub fn encode_return_copy_error(error: ReturnCopyError) -> ([u8; MAX_ERROR_MESSAGE_BYTES], usize) {
    match error {
        ReturnCopyError::Host(code) => encode_host_error_message(code),
        ReturnCopyError::Vm(code) => encode_vm_error_message(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_copy_errors_encode_canonical_host_and_vm_messages() {
        let (host_out, host_len) =
            encode_return_copy_error(ReturnCopyError::Host(HostCode::ReturnTooLarge));
        assert_eq!(&host_out[..host_len], b"RVM-HOST-ERR 708");
        let (vm_out, vm_len) = encode_return_copy_error(ReturnCopyError::Vm(ErrorCode::BadAddress));
        assert_eq!(&vm_out[..vm_len], b"RVM-ERR 302");
        assert!(host_len <= MAX_ERROR_MESSAGE_BYTES);
        assert!(vm_len <= MAX_ERROR_MESSAGE_BYTES);
    }

    #[test]
    fn call_request_selector_is_bounded_by_manifest_entry_points() {
        let mut manifest = vm_spec::manifest::ContractDeployManifestV1::default();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 32]);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let selector_zero = CallRequestV1::decode(&bytes).expect("selector zero decodes");
        assert_eq!(
            selector_zero.validate_against_manifest(&manifest),
            Err(HostCode::BadSelector)
        );
        manifest.entry_points.push(0);
        assert_eq!(selector_zero.validate_against_manifest(&manifest), Ok(()));
        let mut selector_one_bytes = bytes.clone();
        selector_one_bytes[34..38].copy_from_slice(&1u32.to_le_bytes());
        let selector_one =
            CallRequestV1::decode(&selector_one_bytes).expect("selector one decodes");
        assert_eq!(
            selector_one.validate_against_manifest(&manifest),
            Err(HostCode::BadSelector)
        );
    }

    #[test]
    fn guest_return_copy_handles_valid_slices_and_precedence() {
        let mut memory = LinearMemory::new(64);
        memory.copy_into(4, b"abc").expect("init guest bytes");
        let descriptor = vm_interp::abi::encode_return_descriptor(4, 3);
        assert_eq!(
            copy_return_bytes_from_guest(descriptor, &memory).expect("valid return"),
            b"abc".to_vec()
        );
        let over_cap =
            vm_interp::abi::encode_return_descriptor(u32::MAX, (MAX_RETURN_BYTES_V1 as u32) + 1);
        assert_eq!(
            copy_return_bytes_from_guest(over_cap, &memory),
            Err(ReturnCopyError::Host(HostCode::ReturnTooLarge))
        );
        let bad_address = vm_interp::abi::encode_return_descriptor(0x8000_0000, 1);
        assert_eq!(
            copy_return_bytes_from_guest(bad_address, &memory),
            Err(ReturnCopyError::Vm(ErrorCode::BadAddress))
        );
        let out_of_bounds = vm_interp::abi::encode_return_descriptor(60, 8);
        assert_eq!(
            copy_return_bytes_from_guest(out_of_bounds, &memory),
            Err(ReturnCopyError::Vm(ErrorCode::OutOfBounds))
        );
    }

    #[test]
    fn selector_resolution_matches_export_view_flags_and_rejects_missing() {
        let exports = [
            ExportEntry {
                selector_id: 0,
                func_idx: 3,
                flags: 0,
            },
            ExportEntry {
                selector_id: 7,
                func_idx: 5,
                flags: EXPORT_FLAG_VIEW_V1,
            },
            ExportEntry {
                selector_id: 9,
                func_idx: 6,
                flags: EXPORT_FLAG_VIEW_V1,
            },
        ];
        assert_eq!(resolve_export_selector(&exports, 0, false), Ok(exports[0]));
        assert_eq!(resolve_export_selector(&exports, 7, true), Ok(exports[1]));
        assert_eq!(resolve_export_selector(&exports, 9, true), Ok(exports[2]));
        assert_eq!(
            resolve_export_selector(&exports, 0, true),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_export_selector(&exports, 7, false),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_export_selector(&exports, 9, false),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_export_selector(&exports, 8, false),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_export_selector(&[], 0, false),
            Err(HostCode::BadSelector)
        );
    }

    #[test]
    fn copy_return_bytes_handles_valid_and_memory_faults() {
        let memory = b"0123456789";
        let descriptor = vm_interp::abi::encode_return_descriptor(4, 3);
        assert_eq!(copy_return_bytes(descriptor, memory), Ok(&memory[4..7]));
        let empty = vm_interp::abi::encode_return_descriptor(10, 0);
        assert_eq!(copy_return_bytes(empty, memory), Ok(&memory[10..10]));
        let high = vm_interp::abi::encode_return_descriptor(0x8000_0000, 1);
        assert_eq!(
            copy_return_bytes(high, memory),
            Err(ReturnCopyError::Vm(ErrorCode::BadAddress))
        );
        let overflow = vm_interp::abi::encode_return_descriptor(u32::MAX, 1);
        assert_eq!(
            copy_return_bytes(overflow, memory),
            Err(ReturnCopyError::Vm(ErrorCode::BadAddress))
        );
        let past_end = vm_interp::abi::encode_return_descriptor(4, 8);
        assert_eq!(
            copy_return_bytes(past_end, memory),
            Err(ReturnCopyError::Vm(ErrorCode::OutOfBounds))
        );
    }

    #[test]
    fn return_descriptor_size_cap_wins_before_address_faults() {
        let memory = b"0123456789";
        let too_big =
            vm_interp::abi::encode_return_descriptor(u32::MAX, (MAX_RETURN_BYTES_V1 as u32) + 1);
        assert_eq!(
            copy_return_bytes(too_big, memory),
            Err(ReturnCopyError::Host(HostCode::ReturnTooLarge))
        );
        let too_big_high =
            vm_interp::abi::encode_return_descriptor(0x8000_0000, (MAX_RETURN_BYTES_V1 as u32) + 1);
        assert_eq!(
            copy_return_bytes(too_big_high, memory),
            Err(ReturnCopyError::Host(HostCode::ReturnTooLarge))
        );
    }
    use alloc::string::String;

    fn valid_install_manifest(bytecode: &[u8]) -> vm_spec::manifest::ContractDeployManifestV1 {
        let entry_points = alloc::vec![0u32];
        vm_spec::manifest::ContractDeployManifestV1 {
            rattle_commit: String::from("0123456789abcdef0123456789abcdef01234567"),
            mir_encoding: 1,
            bytecode_hash: canonical_bytecode_hash(bytecode).expect("canonical digest"),
            entry_points,
            ..vm_spec::manifest::ContractDeployManifestV1::default()
        }
    }

    fn encode_install_request(
        bytecode: &[u8],
        manifest: &vm_spec::manifest::ContractDeployManifestV1,
    ) -> Vec<u8> {
        let manifest_bytes = manifest.encode().expect("manifest encodes");
        encode_install(CONTRACT_ABI_VERSION_V1, bytecode, &manifest_bytes)
    }

    #[test]
    fn install_request_validate_rejects_invalid_manifest_or_bytecode() {
        let bytecode = include_bytes!("../tests/fixtures/return42.rvm");
        let manifest = valid_install_manifest(bytecode);
        let manifest_bytes = manifest.encode().expect("valid manifest encodes");

        let bytes = encode_install_request(bytecode, &manifest);
        let request = InstallRequestV1::decode(&bytes).expect("valid install request decodes");
        assert_eq!(request.validate(), Ok(()));

        let mut bad_manifest = Vec::new();
        bad_manifest.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
        bad_manifest.extend_from_slice(&(bytecode.len() as u32).to_le_bytes());
        bad_manifest.extend_from_slice(bytecode);
        bad_manifest.extend_from_slice(&3u32.to_le_bytes());
        bad_manifest.extend_from_slice(b"bad");
        let request = InstallRequestV1::decode(&bad_manifest).expect("bad manifest decodes opaque");
        assert_eq!(request.validate(), Err(HostCode::InstallRejected));

        let bad_bytecode = b"\x00";
        let mut bad_program = Vec::new();
        bad_program.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
        bad_program.extend_from_slice(&(bad_bytecode.len() as u32).to_le_bytes());
        bad_program.extend_from_slice(bad_bytecode);
        bad_program.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
        bad_program.extend_from_slice(&manifest_bytes);
        let request = InstallRequestV1::decode(&bad_program).expect("bad bytecode decodes opaque");
        assert_eq!(request.validate(), Err(HostCode::InstallRejected));

        let mut mirror_manifest = valid_install_manifest(bytecode);
        mirror_manifest.entry_points = Vec::new();
        let mirror_bytes = mirror_manifest.encode().expect("mirror manifest encodes");
        let mut bad_mirror = Vec::new();
        bad_mirror.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
        bad_mirror.extend_from_slice(&(bytecode.len() as u32).to_le_bytes());
        bad_mirror.extend_from_slice(bytecode);
        bad_mirror.extend_from_slice(&(mirror_bytes.len() as u32).to_le_bytes());
        bad_mirror.extend_from_slice(&mirror_bytes);
        let request = InstallRequestV1::decode(&bad_mirror).expect("mirror request decodes");
        assert_eq!(request.validate(), Err(HostCode::InstallRejected));

        // Canonical digest mismatch and the reserved zero digest are rejected.
        let mut wrong_hash = valid_install_manifest(bytecode);
        wrong_hash.bytecode_hash[0] ^= 0x01;
        let wrong_hash_request = encode_install_request(bytecode, &wrong_hash);
        let request =
            InstallRequestV1::decode(&wrong_hash_request).expect("wrong hash request decodes");
        assert_eq!(request.validate(), Err(HostCode::InstallRejected));

        let mut zero_hash = valid_install_manifest(bytecode);
        zero_hash.bytecode_hash = [0u8; 32];
        let zero_hash_request = encode_install_request(bytecode, &zero_hash);
        let request =
            InstallRequestV1::decode(&zero_hash_request).expect("zero hash request decodes");
        assert_eq!(request.validate(), Err(HostCode::InstallRejected));

        // vm-validate manifest fields reject zero mir_encoding and VerifiedRuntime.
        let mut zero_encoding = valid_install_manifest(bytecode);
        zero_encoding.mir_encoding = 0;
        let zero_encoding_request = encode_install_request(bytecode, &zero_encoding);
        let request = InstallRequestV1::decode(&zero_encoding_request)
            .expect("zero encoding request decodes");
        assert_eq!(request.validate(), Err(HostCode::InstallRejected));

        let mut runtime_claim = valid_install_manifest(bytecode);
        runtime_claim.proof_status = vm_spec::manifest::ProofStatus::VerifiedRuntime;
        runtime_claim.allowed_axiom_profile = vm_spec::manifest::AxiomProfile::Empty;
        runtime_claim.axiom_manifest_hash = vm_spec::manifest::AXIOM_MANIFEST_EMPTY_HASH_V1;
        runtime_claim.mir_hash = [1u8; 32];
        let runtime_claim_request = encode_install_request(bytecode, &runtime_claim);
        let request = InstallRequestV1::decode(&runtime_claim_request)
            .expect("runtime claim request decodes");
        assert_eq!(request.validate(), Err(HostCode::InstallRejected));
    }

    #[test]
    fn canonical_error_messages_encode_without_panic() {
        for raw in [
            100u32, 104, 109, 110, 200, 204, 300, 304, 400, 402, 500, 503, 600, 603,
        ] {
            let code = vm_spec::ErrorCode::from_u32(raw).expect("assigned VM error code");
            let (buffer, len) = encode_vm_error_message(code);
            let expected = format!("RVM-ERR {raw}");
            assert_eq!(&buffer[..len], expected.as_bytes());
            assert!(len <= MAX_ERROR_MESSAGE_BYTES);
        }
        for raw in 700u32..=708 {
            let code = HostCode::from_u32(raw).expect("assigned host error code");
            let (buffer, len) = encode_host_error_message(code);
            let expected = format!("RVM-HOST-ERR {raw}");
            assert_eq!(&buffer[..len], expected.as_bytes());
            assert!(len <= MAX_ERROR_MESSAGE_BYTES);
        }
    }

    fn push_u16(out: &mut [u8], at: usize, value: u16) {
        out[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn push_u32(out: &mut [u8], at: usize, value: u32) {
        out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn encode_install(abi: u16, bytecode: &[u8], manifest: &[u8]) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec::Vec::new();
        v.extend_from_slice(&abi.to_le_bytes());
        v.extend_from_slice(&(bytecode.len() as u32).to_le_bytes());
        v.extend_from_slice(bytecode);
        v.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
        v.extend_from_slice(manifest);
        v
    }

    fn encode_call(
        abi: u16,
        program_id: [u8; 32],
        selector: u32,
        args: &[u8],
    ) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec::Vec::new();
        v.extend_from_slice(&abi.to_le_bytes());
        v.extend_from_slice(&program_id);
        v.extend_from_slice(&selector.to_le_bytes());
        v.extend_from_slice(&(args.len() as u32).to_le_bytes());
        v.extend_from_slice(args);
        v
    }

    #[test]
    fn install_request_roundtrips_and_rejects_truncations_trailing_and_caps() {
        let bytecode = [0x52u8, 0x56, 0x4d, 0x01];
        let manifest = [1u8, 2, 3];
        let valid = encode_install(1, &bytecode, &manifest);
        let decoded = InstallRequestV1::decode(&valid).expect("valid install decodes");
        assert_eq!(decoded.abi_version, 1);
        assert_eq!(decoded.bytecode, bytecode.as_slice());
        assert_eq!(decoded.manifest, manifest.as_slice());

        for prefix in 0..valid.len() {
            assert_eq!(
                InstallRequestV1::decode(&valid[..prefix]),
                Err(HostCode::BadRequest)
            );
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            InstallRequestV1::decode(&trailing),
            Err(HostCode::BadRequest)
        );
        assert_eq!(
            InstallRequestV1::decode(&encode_install(2, &bytecode, &manifest)),
            Err(HostCode::BadRequest)
        );

        let mut oversized_bytecode = alloc::vec::Vec::new();
        oversized_bytecode.extend_from_slice(&1u16.to_le_bytes());
        oversized_bytecode.extend_from_slice(&((MAX_BYTECODE_BYTES_V1 as u32) + 1).to_le_bytes());
        assert_eq!(
            InstallRequestV1::decode(&oversized_bytecode),
            Err(HostCode::BadRequest)
        );

        let mut oversized_manifest = alloc::vec::Vec::new();
        oversized_manifest.extend_from_slice(&1u16.to_le_bytes());
        oversized_manifest.extend_from_slice(&0u32.to_le_bytes());
        oversized_manifest
            .extend_from_slice(&((MAX_INSTALL_MANIFEST_BYTES_V1 as u32) + 1).to_le_bytes());
        assert_eq!(
            InstallRequestV1::decode(&oversized_manifest),
            Err(HostCode::BadRequest)
        );
    }

    #[test]
    fn call_request_roundtrips_and_rejects_truncations_trailing_and_caps() {
        let mut program_id = [0u8; 32];
        for (i, b) in program_id.iter_mut().enumerate() {
            *b = i as u8;
        }
        let args = [7u8, 8, 9, 10];
        let valid = encode_call(1, program_id, 0x1234_5678, &args);
        assert_eq!(valid.len(), CALL_HEADER_BYTES + args.len());
        let decoded = CallRequestV1::decode(&valid).expect("valid call decodes");
        assert_eq!(decoded.abi_version, 1);
        assert_eq!(decoded.program_id, program_id);
        assert_eq!(decoded.entry_selector, 0x1234_5678);
        assert_eq!(decoded.args, args.as_slice());

        for prefix in 0..valid.len() {
            assert_eq!(
                CallRequestV1::decode(&valid[..prefix]),
                Err(HostCode::BadRequest)
            );
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(CallRequestV1::decode(&trailing), Err(HostCode::BadRequest));
        assert_eq!(
            CallRequestV1::decode(&encode_call(2, program_id, 0, &args)),
            Err(HostCode::BadRequest)
        );

        let mut too_short_args = valid.clone();
        push_u32(&mut too_short_args, 2 + 32 + 4, 0);
        assert_eq!(
            CallRequestV1::decode(&too_short_args),
            Err(HostCode::BadRequest)
        );
        let mut too_long_args = valid.clone();
        push_u32(&mut too_long_args, 2 + 32 + 4, 5);
        assert_eq!(
            CallRequestV1::decode(&too_long_args),
            Err(HostCode::BadRequest)
        );

        let mut oversized = alloc::vec::Vec::new();
        oversized.extend_from_slice(&1u16.to_le_bytes());
        oversized.extend_from_slice(&program_id);
        oversized.extend_from_slice(&0u32.to_le_bytes());
        oversized.extend_from_slice(&((MAX_CALL_ARGS_BYTES_V1 as u32) + 1).to_le_bytes());
        assert_eq!(CallRequestV1::decode(&oversized), Err(HostCode::BadRequest));
    }

    #[test]
    fn program_info_request_is_exact_34_bytes() {
        let program_id = [42u8; 32];
        let mut valid = alloc::vec::Vec::new();
        valid.extend_from_slice(&1u16.to_le_bytes());
        valid.extend_from_slice(&program_id);
        assert_eq!(valid.len(), 34);
        let decoded = ProgramInfoRequestV1::decode(&valid).expect("valid info decodes");
        assert_eq!(decoded.program_id, program_id);
        for prefix in 0..valid.len() {
            assert_eq!(
                ProgramInfoRequestV1::decode(&valid[..prefix]),
                Err(HostCode::BadRequest)
            );
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            ProgramInfoRequestV1::decode(&trailing),
            Err(HostCode::BadRequest)
        );
        push_u16(&mut valid, 0, 2);
        assert_eq!(
            ProgramInfoRequestV1::decode(&valid),
            Err(HostCode::BadRequest)
        );
    }

    #[test]
    fn deterministic_malformed_byte_fuzz_never_panics_and_honors_invariants() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for len in 0..80usize {
            for _ in 0..4 {
                let mut bytes = alloc::vec![0u8; len];
                for b in bytes.iter_mut() {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    *b = (state >> 32) as u8;
                }
                if let Ok(req) = InstallRequestV1::decode(&bytes) {
                    assert_eq!(req.abi_version, CONTRACT_ABI_VERSION_V1);
                    assert!(req.bytecode.len() as u64 <= MAX_BYTECODE_BYTES_V1);
                    assert!(req.manifest.len() as u64 <= MAX_INSTALL_MANIFEST_BYTES_V1);
                    assert_eq!(
                        4 + 4 + req.bytecode.len() + 4 + req.manifest.len(),
                        bytes.len()
                    );
                }
                if let Ok(req) = CallRequestV1::decode(&bytes) {
                    assert_eq!(req.abi_version, CONTRACT_ABI_VERSION_V1);
                    assert!(req.args.len() as u64 <= MAX_CALL_ARGS_BYTES_V1);
                    assert_eq!(CALL_HEADER_BYTES + req.args.len(), bytes.len());
                }
                if let Ok(req) = ProgramInfoRequestV1::decode(&bytes) {
                    assert_eq!(req.abi_version, CONTRACT_ABI_VERSION_V1);
                    assert_eq!(bytes.len(), 34);
                }
            }
        }
    }
}
