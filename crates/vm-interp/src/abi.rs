//! Host-ABI failure codes for rattle-vm v1.
//!
//! Trusted ABI definitions: frozen numeric assignments and names from
//! `docs/design/CONVENTIONS.md` §15 and
//! `docs/design/abi-and-lifecycle.md` §10.2. These are separate from
//! `vm_spec::ErrorCode`, the only interpreter trap type. Host wrappers live in
//! `rattle-near`; its `abi_wire` and lifecycle paths emit these codes through
//! the canonical `RVM-HOST-ERR` framing.

/// Host-ABI failure (7xx), not a VM trap or success status.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostCode {
    /// Malformed request envelope, wrong ABI version, trailing bytes, oversize, or bad program ID length.
    BadRequest = 700,
    /// State mode: missing program or all-zero program ID.
    UnknownProgram = 701,
    /// Entry selector is outside the manifest's entry points.
    BadSelector = 702,
    /// Raw argument size over cap, input slice exceeds Heap, or entry signature mismatch.
    BadEntryArgs = 703,
    /// Stored bytecode/manifest/hash mismatch, incompatible manifest IDs, or embedded hash mismatch.
    ProgramMismatch = 704,
    /// Install policy refusal, invalid manifest/hash/structure, or VerifiedRuntime claim.
    InstallRejected = 705,
    /// Prepaid gas cannot supply a VM budget (zero or below the pinned floor).
    BudgetUnavailable = 706,
    /// Operation is not compiled into this build.
    UnsupportedOperation = 707,
    /// Encoded return exceeds MAX_RETURN_BYTES_V1.
    ReturnTooLarge = 708,
}

impl HostCode {
    /// Stable numeric ABI code.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Decode an assigned code; reject all other values.
    pub const fn from_u32(code: u32) -> Option<Self> {
        match code {
            700 => Some(Self::BadRequest),
            701 => Some(Self::UnknownProgram),
            702 => Some(Self::BadSelector),
            703 => Some(Self::BadEntryArgs),
            704 => Some(Self::ProgramMismatch),
            705 => Some(Self::InstallRejected),
            706 => Some(Self::BudgetUnavailable),
            707 => Some(Self::UnsupportedOperation),
            708 => Some(Self::ReturnTooLarge),
            _ => None,
        }
    }

    /// Stable symbolic name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::BadRequest => "BadRequest",
            Self::UnknownProgram => "UnknownProgram",
            Self::BadSelector => "BadSelector",
            Self::BadEntryArgs => "BadEntryArgs",
            Self::ProgramMismatch => "ProgramMismatch",
            Self::InstallRejected => "InstallRejected",
            Self::BudgetUnavailable => "BudgetUnavailable",
            Self::UnsupportedOperation => "UnsupportedOperation",
            Self::ReturnTooLarge => "ReturnTooLarge",
        }
    }
}

/// Pack the v1 raw-bytes entry return descriptor: `out_ptr` in bits 0..=31
/// and `out_len` in bits 32..=63 (little-endian halves).
pub const fn encode_return_descriptor(out_ptr: u32, out_len: u32) -> u64 {
    (out_ptr as u64) | ((out_len as u64) << 32)
}

/// Unpack a v1 return descriptor into `(out_ptr, out_len)`.
pub const fn decode_return_descriptor(word: u64) -> (u32, u32) {
    (word as u32, (word >> 32) as u32)
}

impl core::fmt::Display for HostCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::HostCode;

    #[test]
    fn assigned_codes_round_trip_with_exact_names() {
        let cases = [
            (HostCode::BadRequest, 700, "BadRequest"),
            (HostCode::UnknownProgram, 701, "UnknownProgram"),
            (HostCode::BadSelector, 702, "BadSelector"),
            (HostCode::BadEntryArgs, 703, "BadEntryArgs"),
            (HostCode::ProgramMismatch, 704, "ProgramMismatch"),
            (HostCode::InstallRejected, 705, "InstallRejected"),
            (HostCode::BudgetUnavailable, 706, "BudgetUnavailable"),
            (HostCode::UnsupportedOperation, 707, "UnsupportedOperation"),
            (HostCode::ReturnTooLarge, 708, "ReturnTooLarge"),
        ];
        for (code, number, name) in cases {
            assert_eq!(code.as_u32(), number);
            assert_eq!(HostCode::from_u32(number), Some(code));
            assert_eq!(code.name(), name);
            assert_eq!(std::format!("{code}"), name);
            assert_eq!(vm_spec::ErrorCode::from_u32(number), None);
        }
    }

    #[test]
    fn return_descriptor_round_trips() {
        for (ptr, len) in [(0u32, 0u32), (0x1000, 8), (u32::MAX, u32::MAX)] {
            let word = super::encode_return_descriptor(ptr, len);
            assert_eq!(super::decode_return_descriptor(word), (ptr, len));
        }
        assert_eq!(
            super::encode_return_descriptor(0x1234, 0x56),
            0x0000_0056_0000_1234
        );
    }

    #[test]
    fn unassigned_codes_are_rejected() {
        for number in (0..700).chain(709..=1000).chain([u32::MAX]) {
            assert_eq!(HostCode::from_u32(number), None);
        }
    }
}
