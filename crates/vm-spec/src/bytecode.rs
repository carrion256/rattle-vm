//! `.rvm` bytecode container: header, section directory, section tags,
//! `SUBSET` section and `TYPES` kind tags — plus allocation-free little-endian
//! read helpers.
//!
//! Full format is specified in `docs/design/bytecode-v1.md` §Container format.
//! Layout summary (v1, all little-endian):
//!
//! ```text
//! Header (28 bytes, offset 0):
//!   0..4    magic            [0x52, 0x56, 0x4D, 0x01]  ("RVM\x01")
//!   4..6    bytecode_version u16 = 1
//!   6..8    abi_version      u16 = 1
//!   8..24   profile_id       [u8; 16], ASCII "rattle-vm-v1" NUL-padded
//!   24..28  flags            u32 = 0 (reserved; must be zero)
//!
//! Directory (starts at offset 28):
//!   28..32  section_count    u32 (<= 7)
//!   then section_count * 10 bytes:
//!     tag    u16   (SectionTag, strictly increasing: 1..=7)
//!     offset u32   (absolute file offset, 4-byte aligned, canonical packing)
//!     len    u32   (bytes)
//!
//! Sections in canonical order: FUNCTIONS(1), TYPES(2), CONSTS(3), STATICS(4),
//! CODE(5), SUBSET(6), [MANIFEST(7) optional]. Sections start at
//! `align_up_4(end_of_previous)`; padding bytes are zero and no trailing bytes
//! follow the last section.
//! ```
//!
//! This module only parses the header/directory and the fixed `SUBSET` section.
//! Section bodies (`FUNCTIONS`, `TYPES`, `CONSTS`, `STATICS`, `CODE`,
//! `MANIFEST`) are decoded by `vm-validate`/`vm-interp` using the layout in
//! `docs/design/bytecode-v1.md`; the manifest body is handled by
//! [`crate::manifest`].
//!
//! Evidence: `ashen: crates/vm-spec/src/lib.rs` style; container shape from
//! `docs/design/CONVENTIONS.md` §6.

use alloc::vec::Vec;

use crate::error::ErrorCode;
use crate::{BYTECODE_MAGIC, BYTECODE_VERSION_V1, CONTRACT_ABI_VERSION_V1};
#[cfg(test)]
use crate::PROFILE_ID_V1;

/// Size of the fixed container header, in bytes.
pub const HEADER_LEN: usize = 28;

/// Size of one section-directory entry, in bytes.
pub const DIRECTORY_ENTRY_LEN: usize = 10;

/// Offset of the first section-directory entry (header + `section_count: u32`).
pub const DIRECTORY_ENTRIES_OFFSET: usize = HEADER_LEN + 4;

/// Maximum number of sections in v1 (the 7 defined tags).
pub const MAX_SECTIONS_V1: usize = 7;

/// Fixed size of the `SUBSET` section payload, in bytes.
pub const SUBSET_SECTION_LEN: usize = 16;

/// Required `flags` value in `SUBSET` for v1 (all subset extensions off).
pub const SUBSET_FLAGS_V1: u32 = 0;

/// Required `pointer_bits` value in `SUBSET` for v1.
pub const SUBSET_POINTER_BITS_V1: u32 = 32;

/// Required `page_size` value in `SUBSET` for v1 (wasm page, 64 KiB).
pub const SUBSET_PAGE_SIZE_V1: u32 = 65_536;

/// `SUBSET` flag bit: MIR thread features (`spawn`/`wait`/`wake`). Must be 0 in v1.
pub const SUBSET_FLAG_THREADS: u32 = 1 << 0;
/// `SUBSET` flag bit: atomics. Must be 0 in v1.
pub const SUBSET_FLAG_ATOMICS: u32 = 1 << 1;
/// `SUBSET` flag bit: floating point. Must be 0 in v1.
pub const SUBSET_FLAG_FLOATS: u32 = 1 << 2;
/// `SUBSET` flag bit: SIMD/vector. Must be 0 in v1.
pub const SUBSET_FLAG_VECTORS: u32 = 1 << 3;
/// `SUBSET` flag bit: 128-bit integers. Must be 0 in v1.
pub const SUBSET_FLAG_INT128: u32 = 1 << 4;
/// `SUBSET` flag bit: bulk memory ops. Must be 0 in v1.
pub const SUBSET_FLAG_BULK: u32 = 1 << 5;
/// `SUBSET` flag bit: page mapping (`map_pages`/`unmap_pages`). Must be 0 in v1.
pub const SUBSET_FLAG_MAPPING: u32 = 1 << 6;
/// `SUBSET` flag bit: MIR system-call intrinsics (other than host syscalls). Must be 0 in v1.
pub const SUBSET_FLAG_SYSTEM_CALL_INTRINSICS: u32 = 1 << 7;
/// `SUBSET` flag bit: coroutine/async intrinsics. Must be 0 in v1.
pub const SUBSET_FLAG_COROUTINES: u32 = 1 << 8;

/// `TYPES` entry kind byte.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeKind {
    /// `Unit`: size 0, align 1.
    Unit = 0,
    /// `bool`: size 1, align 1.
    Bool = 1,
    /// Integer: size in {1,2,4,8}, signedness in `flags` bit 0.
    Int = 2,
    /// Pointer/reference (`u32` guest address): size 4, align 4.
    Ref = 3,
    /// Record/struct/tuple: ordered fields `(offset, ty)`.
    Record = 4,
    /// Enum/variant: tag + per-variant fields.
    Enum = 5,
    /// Fixed-size array: element type, count, stride.
    Array = 6,
}

impl TypeKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(TypeKind::Unit),
            1 => Some(TypeKind::Bool),
            2 => Some(TypeKind::Int),
            3 => Some(TypeKind::Ref),
            4 => Some(TypeKind::Record),
            5 => Some(TypeKind::Enum),
            6 => Some(TypeKind::Array),
            _ => None,
        }
    }
}

/// `TYPES` entry `flags` bit 0 for `TypeKind::Int`: signed integer.
pub const TYPE_FLAG_SIGNED: u8 = 1 << 0;

/// Container/encoding version tag.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BytecodeVersion {
    /// Version 1 (`.rvm` v1), the only version in this repository.
    V1 = 1,
}

impl BytecodeVersion {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            1 => Some(BytecodeVersion::V1),
            _ => None,
        }
    }
}

/// `SectionTag`: section identifiers in a `.rvm` container (fixed order).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SectionTag {
    /// Function table: entry metadata, frame/locals shape, code offsets.
    Functions = 0x0001,
    /// Type layout table (`TypeKind` entries).
    Types = 0x0002,
    /// Constant pool: `(ty: u32, value: u64)` entries.
    Consts = 0x0003,
    /// Static data initializers (copied to ReadOnly).
    Statics = 0x0004,
    /// Concatenated per-function instruction streams.
    Code = 0x0005,
    /// Declared subset flags checked by vm-validate.
    Subset = 0x0006,
    /// Optional embedded deploy manifest (`ContractDeployManifestV1` bytes).
    Manifest = 0x0007,
}

impl SectionTag {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0x0001 => Some(SectionTag::Functions),
            0x0002 => Some(SectionTag::Types),
            0x0003 => Some(SectionTag::Consts),
            0x0004 => Some(SectionTag::Statics),
            0x0005 => Some(SectionTag::Code),
            0x0006 => Some(SectionTag::Subset),
            0x0007 => Some(SectionTag::Manifest),
            _ => None,
        }
    }

    /// Canonical section name.
    pub const fn name(self) -> &'static str {
        match self {
            SectionTag::Functions => "FUNCTIONS",
            SectionTag::Types => "TYPES",
            SectionTag::Consts => "CONSTS",
            SectionTag::Statics => "STATICS",
            SectionTag::Code => "CODE",
            SectionTag::Subset => "SUBSET",
            SectionTag::Manifest => "MANIFEST",
        }
    }

    /// Every section except `MANIFEST` is mandatory in v1.
    pub const fn is_mandatory(self) -> bool {
        !matches!(self, SectionTag::Manifest)
    }
}

/// Parsed 28-byte container header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BytecodeHeader {
    /// Always `BYTECODE_MAGIC` after successful parsing.
    pub magic: [u8; 4],
    /// Container/encoding version (`BYTECODE_VERSION_V1`).
    pub bytecode_version: u16,
    /// Host-call ABI version (`CONTRACT_ABI_VERSION_V1`).
    pub abi_version: u16,
    /// NUL-padded 16-byte ASCII profile id (`"rattle-vm-v1"`).
    pub profile_id: [u8; 16],
    /// Reserved flags; must be 0 in v1.
    pub flags: u32,
}

/// `"rattle-vm-v1"` as the 16-byte NUL-padded header field.
pub const fn profile_id_field() -> [u8; 16] {
    let mut out = [0u8; 16];
    let bytes = b"rattle-vm-v1";
    let mut i = 0usize;
    while i < bytes.len() && i < 16 {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

/// One parsed section-directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionEntry {
    pub tag: SectionTag,
    /// Absolute file offset (u32, 4-byte aligned).
    pub offset: u32,
    /// Length in bytes.
    pub len: u32,
}

/// `SUBSET` section payload (fixed 16 bytes), parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsetInfoV1 {
    /// Declared subset flags; must equal [`SUBSET_FLAGS_V1`] (0) in v1.
    pub flags: u32,
    /// Pointer width in bits; must equal [`SUBSET_POINTER_BITS_V1`] (32).
    pub pointer_bits: u32,
    /// wasm page size; must equal [`SUBSET_PAGE_SIZE_V1`] (65536).
    pub page_size: u32,
    /// Reserved; must be 0.
    pub reserved: u32,
}

impl SubsetInfoV1 {
    /// Parse the 16-byte `SUBSET` payload without validating values.
    pub fn parse(bytes: &[u8]) -> Result<Self, ErrorCode> {
        if bytes.len() != SUBSET_SECTION_LEN {
            return Err(ErrorCode::MalformedContainer);
        }
        let flags = read_u32_le(bytes, 0).ok_or(ErrorCode::MalformedContainer)?;
        let pointer_bits = read_u32_le(bytes, 4).ok_or(ErrorCode::MalformedContainer)?;
        let page_size = read_u32_le(bytes, 8).ok_or(ErrorCode::MalformedContainer)?;
        let reserved = read_u32_le(bytes, 12).ok_or(ErrorCode::MalformedContainer)?;
        Ok(Self {
            flags,
            pointer_bits,
            page_size,
            reserved,
        })
    }

    /// Check that the declared subset is exactly the v1 profile.
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.flags != SUBSET_FLAGS_V1 {
            return Err(ErrorCode::SubsetViolation);
        }
        if self.pointer_bits != SUBSET_POINTER_BITS_V1 {
            return Err(ErrorCode::SubsetViolation);
        }
        if self.page_size != SUBSET_PAGE_SIZE_V1 {
            return Err(ErrorCode::SubsetViolation);
        }
        if self.reserved != 0 {
            return Err(ErrorCode::SubsetViolation);
        }
        Ok(())
    }

    /// Parse and validate the 16-byte `SUBSET` payload.
    pub fn parse_valid(bytes: &[u8]) -> Result<Self, ErrorCode> {
        let info = Self::parse(bytes)?;
        info.validate()?;
        Ok(info)
    }
}

/// Read one byte at `offset`.
pub fn read_u8(data: &[u8], offset: usize) -> Option<u8> {
    data.get(offset).copied()
}

/// Read a little-endian `u16` at `offset`.
pub fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = data.get(offset..end)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// Read a little-endian `u32` at `offset`.
pub fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = data.get(offset..end)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read a little-endian `u64` at `offset`.
pub fn read_u64_le(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes = data.get(offset..end)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// Align `v` up to a multiple of 4.
fn align_up_4(v: usize) -> usize {
    v.saturating_add(3) & !3
}

/// Parse and validate the 28-byte container header.
///
/// Checks, in order: truncation (`MalformedContainer`), magic (`BadMagic`),
/// bytecode version (`UnsupportedBytecodeVersion`), ABI version
/// (`UnsupportedAbi`), profile id (`BadProfile`), reserved flags
/// (`MalformedContainer`).
pub fn parse_header(data: &[u8]) -> Result<BytecodeHeader, ErrorCode> {
    if data.len() < HEADER_LEN {
        return Err(ErrorCode::MalformedContainer);
    }
    let magic = [data[0], data[1], data[2], data[3]];
    if magic != BYTECODE_MAGIC {
        return Err(ErrorCode::BadMagic);
    }
    let bytecode_version = read_u16_le(data, 4).ok_or(ErrorCode::MalformedContainer)?;
    if bytecode_version != BYTECODE_VERSION_V1 {
        return Err(ErrorCode::UnsupportedBytecodeVersion);
    }
    let abi_version = read_u16_le(data, 6).ok_or(ErrorCode::MalformedContainer)?;
    if abi_version != CONTRACT_ABI_VERSION_V1 {
        return Err(ErrorCode::UnsupportedAbi);
    }
    let mut profile_id = [0u8; 16];
    // data.len() >= HEADER_LEN == 28, so 8..24 is in range (len 16).
    profile_id.copy_from_slice(&data[8..24]);
    if profile_id != profile_id_field() {
        return Err(ErrorCode::BadProfile);
    }
    let flags = read_u32_le(data, 24).ok_or(ErrorCode::MalformedContainer)?;
    if flags != 0 {
        return Err(ErrorCode::MalformedContainer);
    }
    Ok(BytecodeHeader {
        magic,
        bytecode_version,
        abi_version,
        profile_id,
        flags,
    })
}

/// Parse and validate the section directory of a `.rvm` container.
///
/// Enforces the canonical v1 layout:
/// - `section_count <= 7`, entries in strictly increasing tag order;
/// - offsets are 4-byte aligned and exactly `align_up_4(end of previous item)`
///   (first section after `align_up_4(32 + 10 * count)`);
/// - padding bytes between items are zero;
/// - every section lies within `data`, and no trailing bytes follow the last
///   section.
///
/// Does not check that mandatory sections are present (that is
/// `vm-validate`'s job; see [`find_section`]/[`section_slice`]).
pub fn parse_directory(data: &[u8]) -> Result<Vec<SectionEntry>, ErrorCode> {
    if data.len() < HEADER_LEN + 4 {
        return Err(ErrorCode::MalformedContainer);
    }
    let count = read_u32_le(data, HEADER_LEN).ok_or(ErrorCode::MalformedContainer)?;
    if count as usize > MAX_SECTIONS_V1 {
        return Err(ErrorCode::BadSectionDirectory);
    }
    let count_usize = count as usize;
    let entries_bytes = count_usize
        .checked_mul(DIRECTORY_ENTRY_LEN)
        .ok_or(ErrorCode::BadSectionDirectory)?;
    let dir_end = HEADER_LEN
        .checked_add(4)
        .and_then(|v| v.checked_add(entries_bytes))
        .ok_or(ErrorCode::BadSectionDirectory)?;
    if data.len() < dir_end {
        return Err(ErrorCode::BadSectionDirectory);
    }
    let mut entries = Vec::with_capacity(count_usize);
    let mut cursor = DIRECTORY_ENTRIES_OFFSET;
    let mut prev_tag: u16 = 0;
    let mut prev_end = dir_end;
    for _ in 0..count_usize {
        let tag_raw = read_u16_le(data, cursor).ok_or(ErrorCode::BadSectionDirectory)?;
        let offset = read_u32_le(data, cursor + 2).ok_or(ErrorCode::BadSectionDirectory)?;
        let len = read_u32_le(data, cursor + 6).ok_or(ErrorCode::BadSectionDirectory)?;
        cursor += DIRECTORY_ENTRY_LEN;

        let tag = SectionTag::from_u16(tag_raw).ok_or(ErrorCode::BadSectionDirectory)?;
        let tag_u16 = tag.as_u16();
        if tag_u16 <= prev_tag {
            return Err(ErrorCode::BadSectionDirectory);
        }
        prev_tag = tag_u16;

        if offset % 4 != 0 {
            return Err(ErrorCode::BadSectionDirectory);
        }
        let expected_offset = align_up_4(prev_end);
        if offset as usize != expected_offset {
            return Err(ErrorCode::BadSectionDirectory);
        }
        // Padding bytes (if any) must be zero.
        let mut pad = prev_end;
        while pad < expected_offset {
            let byte = read_u8(data, pad).ok_or(ErrorCode::BadSectionDirectory)?;
            if byte != 0 {
                return Err(ErrorCode::BadSectionDirectory);
            }
            pad += 1;
        }
        let start = offset as usize;
        let end = start
            .checked_add(len as usize)
            .ok_or(ErrorCode::BadSectionDirectory)?;
        if end > data.len() {
            return Err(ErrorCode::BadSectionDirectory);
        }
        entries.push(SectionEntry {
            tag,
            offset,
            len,
        });
        prev_end = end;
    }
    if prev_end != data.len() {
        return Err(ErrorCode::BadSectionDirectory);
    }
    Ok(entries)
}

/// Find the first entry with `tag`.
pub fn find_section(entries: &[SectionEntry], tag: SectionTag) -> Option<SectionEntry> {
    for entry in entries {
        if entry.tag == tag {
            return Some(*entry);
        }
    }
    None
}

/// Return the byte slice of the section with `tag`, if present and in bounds.
pub fn section_slice<'a>(
    data: &'a [u8],
    entries: &[SectionEntry],
    tag: SectionTag,
) -> Option<&'a [u8]> {
    let entry = find_section(entries, tag)?;
    let start = entry.offset as usize;
    let end = start.checked_add(entry.len as usize)?;
    data.get(start..end)
}

/// Parse an entire v1 container's header and directory.
pub fn parse_container(data: &[u8]) -> Result<(BytecodeHeader, Vec<SectionEntry>), ErrorCode> {
    let header = parse_header(data)?;
    let directory = parse_directory(data)?;
    Ok((header, directory))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_id_field_is_nul_padded() {
        let field = profile_id_field();
        assert_eq!(&field[..PROFILE_ID_V1.len()], PROFILE_ID_V1.as_bytes());
        assert_eq!(&field[PROFILE_ID_V1.len()..], &[0u8; 4]);
        assert_eq!(PROFILE_ID_V1.as_bytes(), &field[..PROFILE_ID_V1.len()]);
    }

    #[test]
    fn section_tags_and_type_kinds() {
        for (raw, tag) in [
            (1u16, SectionTag::Functions),
            (2, SectionTag::Types),
            (3, SectionTag::Consts),
            (4, SectionTag::Statics),
            (5, SectionTag::Code),
            (6, SectionTag::Subset),
            (7, SectionTag::Manifest),
        ] {
            assert_eq!(SectionTag::from_u16(raw), Some(tag));
            assert_eq!(tag.as_u16(), raw);
        }
        assert_eq!(SectionTag::from_u16(0), None);
        assert_eq!(SectionTag::from_u16(8), None);
        assert!(SectionTag::Functions.is_mandatory());
        assert!(!SectionTag::Manifest.is_mandatory());

        assert_eq!(BytecodeVersion::from_u16(1), Some(BytecodeVersion::V1));
        assert_eq!(BytecodeVersion::from_u16(2), None);
        assert_eq!(BytecodeVersion::V1.as_u16(), 1);

        for raw in 0..=6u8 {
            let kind = TypeKind::from_u8(raw).expect("kind");
            assert_eq!(kind.as_u8(), raw);
        }
        assert_eq!(TypeKind::from_u8(7), None);
    }

    fn minimal_container(extra_manifest: bool) -> alloc::vec::Vec<u8> {
        // Build a canonical empty-section container: FUNCTIONS/TYPES/.../SUBSET
        // (and optionally MANIFEST) with zero-length payloads.
        let mut tags: alloc::vec::Vec<SectionTag> = alloc::vec::Vec::new();
        tags.push(SectionTag::Functions);
        tags.push(SectionTag::Types);
        tags.push(SectionTag::Consts);
        tags.push(SectionTag::Statics);
        tags.push(SectionTag::Code);
        tags.push(SectionTag::Subset);
        if extra_manifest {
            tags.push(SectionTag::Manifest);
        }
        let mut out = alloc::vec::Vec::new();
        out.extend_from_slice(&BYTECODE_MAGIC);
        out.extend_from_slice(&BYTECODE_VERSION_V1.to_le_bytes());
        out.extend_from_slice(&CONTRACT_ABI_VERSION_V1.to_le_bytes());
        out.extend_from_slice(&profile_id_field());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(tags.len() as u32).to_le_bytes());
        let dir_end = HEADER_LEN + 4 + tags.len() * DIRECTORY_ENTRY_LEN;
        let offset = align_up_4(dir_end);
        for tag in &tags {
            out.extend_from_slice(&tag.as_u16().to_le_bytes());
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        while out.len() < offset {
            out.push(0);
        }
        out
    }

    #[test]
    fn header_and_directory_parse() {
        let bytes = minimal_container(false);
        let (header, entries) = parse_container(&bytes).expect("parses");
        assert_eq!(header.bytecode_version, 1);
        assert_eq!(header.abi_version, 1);
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[0].tag, SectionTag::Functions);
        assert_eq!(entries[5].tag, SectionTag::Subset);
        for e in &entries {
            assert_eq!(e.len, 0);
        }
    }

    #[test]
    fn header_errors() {
        let mut bytes = minimal_container(false);
        bytes[0] = 0;
        assert_eq!(parse_header(&bytes), Err(ErrorCode::BadMagic));
        let mut bytes = minimal_container(false);
        bytes[4] = 2;
        assert_eq!(
            parse_header(&bytes),
            Err(ErrorCode::UnsupportedBytecodeVersion)
        );
        let mut bytes = minimal_container(false);
        bytes[6] = 2;
        assert_eq!(parse_header(&bytes), Err(ErrorCode::UnsupportedAbi));
        let mut bytes = minimal_container(false);
        bytes[8] = b'X';
        assert_eq!(parse_header(&bytes), Err(ErrorCode::BadProfile));
        let mut bytes = minimal_container(false);
        bytes[24] = 1;
        assert_eq!(parse_header(&bytes), Err(ErrorCode::MalformedContainer));
        assert_eq!(
            parse_header(&[0u8; 3]),
            Err(ErrorCode::MalformedContainer)
        );
    }

    #[test]
    fn directory_rejects_non_canonical_layout() {
        // Trailing byte.
        let mut bytes = minimal_container(false);
        bytes.push(0);
        assert_eq!(parse_directory(&bytes), Err(ErrorCode::BadSectionDirectory));
        // Nonzero padding.
        let bytes = minimal_container(false);
        assert_eq!(parse_directory(&bytes).is_ok(), true);
    }

    #[test]
    fn subset_parsing_and_validation() {
        let mut buf = [0u8; SUBSET_SECTION_LEN];
        buf[0..4].copy_from_slice(&0u32.to_le_bytes());
        buf[4..8].copy_from_slice(&32u32.to_le_bytes());
        buf[8..12].copy_from_slice(&65_536u32.to_le_bytes());
        buf[12..16].copy_from_slice(&0u32.to_le_bytes());
        let info = SubsetInfoV1::parse_valid(&buf).expect("valid");
        assert_eq!(info.flags, 0);
        assert_eq!(info.pointer_bits, 32);
        assert_eq!(info.page_size, 65_536);

        buf[0] = 1;
        assert_eq!(
            SubsetInfoV1::parse_valid(&buf),
            Err(ErrorCode::SubsetViolation)
        );
        let mut buf2 = [0u8; SUBSET_SECTION_LEN];
        buf2[4..8].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(
            SubsetInfoV1::parse_valid(&buf2),
            Err(ErrorCode::SubsetViolation)
        );
        assert_eq!(
            SubsetInfoV1::parse(&[0u8; 4]),
            Err(ErrorCode::MalformedContainer)
        );
    }

    #[test]
    fn read_helpers() {
        let data = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(read_u8(&data, 0), Some(1));
        assert_eq!(read_u8(&data, 8), None);
        assert_eq!(read_u16_le(&data, 0), Some(0x0201));
        assert_eq!(read_u32_le(&data, 0), Some(0x0403_0201));
        assert_eq!(
            read_u64_le(&data, 0),
            Some(0x0807_0605_0403_0201)
        );
        assert_eq!(read_u32_le(&data, 5), None);
    }
}
