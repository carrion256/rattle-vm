#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Deploy-time structural validation for **rattle-vm v1**: `.rvm` containers
//! and the `ContractDeployManifestV1` manifest.
//!
//! What this crate does: re-checks the `.rvm` container laid out in
//! `docs/design/bytecode-v1.md` (header identity fields, canonical section
//! directory, mandatory sections, `SUBSET` flags, `TYPES` layouts, `CONSTS`
//! canonical values, `STATICS` packing, `FUNCTIONS` frame invariants, full
//! `CODE` decoding with operand/branch/stack checks, optional embedded
//! manifest) and validates manifest fields + the bytecode hash commitment.
//! It is defense in depth for the MIR subset gate in `rattle-mir-lower`
//! (`docs/design/CONVENTIONS.md` §5): reject at deploy, never trust at runtime.
//!
//! What this crate does **not** do (see
//! `docs/design/validation-and-manifest.md`):
//! - it cannot prove the bytecode came from MIR (the lowerer is trusted; the
//!   Phase 2 simulation theorem is the check);
//! - it cannot verify proofs or attest `proof_status` — the manifest is a
//!   claim, `Unproven` is the honest v1 default;
//! - it cannot prove the interpreter implements the bytecode semantics
//!   (that is `IsRunByVm`, `docs/design/trust-model.md` §4);
//! - it does not hash bytes: the deploy tooling feeds [`canonical_hash_parts`]'s
//!   prefix and payload to blake3 and passes the digest to [`validate_manifest`].
//!
//! This crate is `no_std` + `alloc` (it can run in host tooling or inside a
//! wasm contract for a cheap on-chain structural re-check) and is compiled into
//! `vm-interp` (re-exported as `validate_bytecode`) for the one-time on-chain
//! install check.
//!
//! Authority: `crates/vm-spec/src/{bytecode,opcodes,limits,manifest,error}.rs`,
//! `docs/design/bytecode-v1.md`. Style parity: `ashen: crates/vm-elf-validate`.

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

use vm_spec::bytecode::{
    find_section, parse_directory, parse_directory_into, parse_exports, parse_header, read_u16_le,
    read_u32_le, section_slice, ExportEntry, SectionEntry, SectionTag, SubsetInfoV1,
    DIRECTORY_ENTRIES_OFFSET, DIRECTORY_ENTRY_LEN, EXPORT_FLAGS_KNOWN_V1,
    EXPORT_FLAG_ALLOW_DEPOSIT_V1, HEADER_LEN, MAX_SECTIONS_V1,
};
use vm_spec::error::ErrorCode;
use vm_spec::limits::ResourceLimits;
use vm_spec::manifest::ContractDeployManifestV1;

mod code;
mod manifest_check;
mod reader;
mod tables;
mod types;
pub mod view;

#[cfg(kani)]
mod kani;
#[cfg(test)]
mod mutation_corpus;
#[cfg(test)]
mod tests;

pub use crate::manifest_check::{
    validate_manifest, validate_manifest_fields, validate_manifest_for_program,
};
pub use crate::view::{
    ConstMeta, FieldMeta, FunctionMeta, LocalMeta, StaticMeta, TypeLayout, TypeMeta,
    ValidatedProgram, VariantMeta,
};

/// Mandatory v1 sections in canonical directory order (MANIFEST is optional).
const MANDATORY_TAGS: [SectionTag; 7] = [
    SectionTag::Functions,
    SectionTag::Types,
    SectionTag::Consts,
    SectionTag::Statics,
    SectionTag::Code,
    SectionTag::Subset,
    SectionTag::Exports,
];

/// Validate a `.rvm` container against the v1 defaults in
/// [`ResourceLimits::default_limits`].
///
/// Returns the parsed [`ValidatedProgram`] view on success, or the first
/// `1xx` [`ErrorCode`] encountered (see `docs/design/validation-and-manifest.md`
/// for the error-code table and check order).
pub fn validate(bytes: &[u8]) -> Result<ValidatedProgram<'_>, ErrorCode> {
    validate_with_limits(bytes, &ResourceLimits::default_limits())
}

/// On-chain install entry: validate a manifest-free .rvm (mandatory seven
/// sections, no optional embedded MANIFEST) so blake3 over
/// [`canonical_hash_parts`] hashes the stored bytes and no embedded/external
/// manifest split-brain is possible. Returns BadManifest (113) if an embedded MANIFEST is present.
pub fn validate_manifest_free(bytes: &[u8]) -> Result<ValidatedProgram<'_>, ErrorCode> {
    let program = validate(bytes)?;
    if program.manifest_bytes.is_some() {
        return Err(ErrorCode::BadManifest);
    }
    Ok(program)
}

/// Validate a `.rvm` container against caller-supplied resource limits.
pub fn validate_with_limits<'a>(
    bytes: &'a [u8],
    limits: &ResourceLimits,
) -> Result<ValidatedProgram<'a>, ErrorCode> {
    if bytes.len() as u64 > limits.max_bytecode_bytes {
        return Err(ErrorCode::MalformedContainer);
    }

    let header = parse_header(bytes)?;
    let section_entries = parse_directory_checked(bytes)?;

    // Every mandatory section must be present; parse_directory already rejects
    // unknown tags, out-of-order tags, and any duplicate tag (pre-scanned to
    // return DuplicateSection).
    for tag in MANDATORY_TAGS.iter() {
        if find_section(&section_entries, *tag).is_none() {
            return Err(ErrorCode::MissingSection);
        }
    }

    let subset_bytes = section_slice(bytes, &section_entries, SectionTag::Subset)
        .ok_or(ErrorCode::MissingSection)?;
    let subset = SubsetInfoV1::parse_valid(subset_bytes)?;

    let functions_bytes = section_slice(bytes, &section_entries, SectionTag::Functions)
        .ok_or(ErrorCode::MissingSection)?;
    let types_bytes = section_slice(bytes, &section_entries, SectionTag::Types)
        .ok_or(ErrorCode::MissingSection)?;
    let consts_bytes = section_slice(bytes, &section_entries, SectionTag::Consts)
        .ok_or(ErrorCode::MissingSection)?;
    let statics_bytes = section_slice(bytes, &section_entries, SectionTag::Statics)
        .ok_or(ErrorCode::MissingSection)?;
    let code_bytes = section_slice(bytes, &section_entries, SectionTag::Code)
        .ok_or(ErrorCode::MissingSection)?;
    let exports_bytes = section_slice(bytes, &section_entries, SectionTag::Exports)
        .ok_or(ErrorCode::MissingSection)?;

    let type_table = types::parse_types(types_bytes, limits)?;
    let constants = tables::parse_consts(consts_bytes, &type_table, limits)?;
    let statics = tables::parse_statics(statics_bytes, limits)?;
    let mut readonly_bytes = 0;
    for entry in &statics {
        let end = u64::from(entry.offset)
            .checked_add(u64::from(entry.size))
            .ok_or(ErrorCode::MalformedContainer)?;
        readonly_bytes = readonly_bytes.max(end);
    }
    if !limits.layout_fits_for(readonly_bytes) {
        return Err(ErrorCode::MalformedContainer);
    }
    let functions = tables::parse_functions(
        functions_bytes,
        &type_table,
        code_bytes.len() as u32,
        limits,
    )?;

    let exports = validate_exports(exports_bytes, functions.len() as u32, limits.max_exports)?;
    let ref_flags = crate::types::type_ref_flags(&type_table);
    for entry in exports.iter() {
        let func = functions
            .get(entry.func_idx as usize)
            .ok_or(ErrorCode::BadFunctionTable)?;
        if ref_flags
            .get(func.return_ty as usize)
            .copied()
            .unwrap_or(false)
        {
            return Err(ErrorCode::BadFunctionTable);
        }
        for local in func.locals.iter().take(func.param_count as usize) {
            if ref_flags.get(local.ty as usize).copied().unwrap_or(false) {
                return Err(ErrorCode::BadFunctionTable);
            }
        }
    }

    for func in functions.iter() {
        let start = func.code_offset as usize;
        let end = start
            .checked_add(func.code_len as usize)
            .ok_or(ErrorCode::BadFunctionTable)?;
        let slice = code_bytes
            .get(start..end)
            .ok_or(ErrorCode::BadFunctionTable)?;
        code::validate_function(
            slice,
            func,
            &type_table,
            &constants,
            &functions,
            statics.len() as u32,
        )?;
    }

    let manifest_bytes = section_slice(bytes, &section_entries, SectionTag::Manifest);
    let manifest = match manifest_bytes {
        Some(raw) => {
            let decoded = ContractDeployManifestV1::decode_valid(raw)?;
            manifest_check::validate_manifest_fields(&decoded)?;
            // `manifest.entry_points` is an off-chain/registry mirror of the
            // mandatory EXPORTS table; bytecode is authoritative at runtime.
            let mut mirror: Vec<u32> = Vec::with_capacity(exports.len());
            for entry in exports.iter() {
                mirror.push(entry.func_idx);
            }
            if decoded.entry_points != mirror {
                return Err(ErrorCode::BadManifest);
            }
            Some(decoded)
        }
        None => None,
    };

    Ok(ValidatedProgram {
        header,
        section_entries,
        functions_bytes,
        types_bytes,
        consts_bytes,
        statics_bytes,
        code_bytes,
        exports_bytes,
        exports,
        subset,
        manifest_bytes,
        manifest,
        type_count: type_table.len() as u32,
        const_count: constants.len() as u32,
        static_count: statics.len() as u32,
        function_count: functions.len() as u32,
        types: type_table,
        functions,
        constants,
        statics,
    })
}

/// Parse the directory, reporting duplicate section tags as
/// [`ErrorCode::DuplicateSection`] before `vm-spec`'s canonical-order check
/// collapses them into `BadSectionDirectory`.
fn parse_directory_checked(data: &[u8]) -> Result<Vec<SectionEntry>, ErrorCode> {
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
    let dir_end = DIRECTORY_ENTRIES_OFFSET
        .checked_add(entries_bytes)
        .ok_or(ErrorCode::BadSectionDirectory)?;
    if data.len() < dir_end {
        return Err(ErrorCode::BadSectionDirectory);
    }
    let mut seen_tags: u64 = 0;
    for index in 0..count_usize {
        let entry_offset = DIRECTORY_ENTRIES_OFFSET + index * DIRECTORY_ENTRY_LEN;
        let tag_raw = read_u16_le(data, entry_offset).ok_or(ErrorCode::BadSectionDirectory)?;
        if (1..=8).contains(&tag_raw) {
            let bit = 1u64 << tag_raw;
            if seen_tags & bit != 0 {
                return Err(ErrorCode::DuplicateSection);
            }
            seen_tags |= bit;
        }
    }
    parse_directory(data)
}

/// Validate the mandatory `EXPORTS` table: framed exactly, selector ids
/// strictly increasing and unique, every `func_idx` in range, only known
/// flags. Returns the entries for callers that need the exported surface.
fn validate_exports(
    bytes: &[u8],
    function_count: u32,
    max_exports: u32,
) -> Result<Vec<ExportEntry>, ErrorCode> {
    let entries = parse_exports(bytes)?;
    if entries.is_empty() || entries.len() as u32 > max_exports {
        return Err(ErrorCode::BadFunctionTable);
    }
    let mut prev_selector: Option<u32> = None;
    for entry in entries.iter() {
        if let Some(prev) = prev_selector {
            if entry.selector_id <= prev {
                return Err(ErrorCode::BadFunctionTable);
            }
        }
        prev_selector = Some(entry.selector_id);
        if entry.func_idx >= function_count {
            return Err(ErrorCode::BadFunctionTable);
        }
        if entry.flags & !EXPORT_FLAGS_KNOWN_V1 != 0 {
            return Err(ErrorCode::BadFunctionTable);
        }
        if entry.is_view() && entry.flags & EXPORT_FLAG_ALLOW_DEPOSIT_V1 != 0 {
            return Err(ErrorCode::BadFunctionTable);
        }
    }
    Ok(entries)
}

fn align_up_4(value: usize) -> Result<usize, ErrorCode> {
    let rounded = value.checked_add(3).ok_or(ErrorCode::BadSectionDirectory)? & !3usize;
    Ok(rounded)
}

/// Length of the canonical header, seven-entry directory, and first-section
/// alignment padding returned by [`canonical_hash_parts`].
pub const CANONICAL_HASH_PREFIX_LEN: usize =
    (HEADER_LEN + 4 + MANDATORY_TAGS.len() * DIRECTORY_ENTRY_LEN + 3) & !3;

/// The two borrowed parts a manifest's `bytecode_hash` commits to:
/// a fixed canonical header + seven-entry directory prefix (`[u8; 104]`,
/// including zero alignment padding before `FUNCTIONS`), followed by the
/// borrowed canonical payload of sections `FUNCTIONS..EXPORTS` (4-byte
/// aligned, zero padding between sections, no trailing bytes).
///
/// A container with an embedded `MANIFEST` section has an 8-entry directory
/// and therefore different section offsets, so the hashable form is
/// *reconstructed* without that section. The mandatory payload bytes are
/// identical in both layouts (the directory shrinks by one 10-byte entry and
/// offsets shift by 8), so this function returns them borrowed directly from
/// `bytes` with no heap allocation. Deploy tooling feeds `prefix` then
/// `payload` to blake3 in order and compares the digest with
/// `manifest.bytecode_hash`.
pub fn canonical_hash_parts(
    bytes: &[u8],
) -> Result<([u8; CANONICAL_HASH_PREFIX_LEN], &[u8]), ErrorCode> {
    if bytes.len() as u64 > ResourceLimits::default_limits().max_bytecode_bytes {
        return Err(ErrorCode::MalformedContainer);
    }
    let _header = parse_header(bytes)?;
    let mut directory = [SectionEntry {
        tag: SectionTag::Functions,
        offset: 0,
        len: 0,
    }; MAX_SECTIONS_V1];
    let count = parse_directory_into(bytes, &mut directory)?;
    let entries = &directory[..count];

    let section_count = MANDATORY_TAGS.len();
    let mut prefix = [0u8; CANONICAL_HASH_PREFIX_LEN];
    prefix[..HEADER_LEN].copy_from_slice(&bytes[..HEADER_LEN]);
    prefix[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&(section_count as u32).to_le_bytes());

    let mut cursor = CANONICAL_HASH_PREFIX_LEN;
    let mut payload_start = usize::MAX;
    let mut payload_end = 0usize;
    let mut canonical_end = 0usize;
    for (index, tag) in MANDATORY_TAGS.iter().enumerate() {
        let entry = find_section(entries, *tag).ok_or(ErrorCode::MissingSection)?;
        let slice = section_slice(bytes, entries, *tag).ok_or(ErrorCode::MissingSection)?;
        if slice.len() > u32::MAX as usize || cursor > u32::MAX as usize {
            return Err(ErrorCode::BadSectionDirectory);
        }
        let end = cursor
            .checked_add(slice.len())
            .ok_or(ErrorCode::BadSectionDirectory)?;
        let directory_pos = DIRECTORY_ENTRIES_OFFSET + index * DIRECTORY_ENTRY_LEN;
        prefix[directory_pos..directory_pos + 2].copy_from_slice(&tag.as_u16().to_le_bytes());
        prefix[directory_pos + 2..directory_pos + 6]
            .copy_from_slice(&(cursor as u32).to_le_bytes());
        prefix[directory_pos + 6..directory_pos + 10]
            .copy_from_slice(&(slice.len() as u32).to_le_bytes());
        if index == 0 {
            payload_start = entry.offset as usize;
        }
        payload_end = entry
            .offset
            .checked_add(entry.len)
            .ok_or(ErrorCode::BadSectionDirectory)? as usize;
        canonical_end = end;
        if index + 1 < section_count {
            cursor = align_up_4(end)?;
        }
    }
    if payload_start > payload_end || payload_end > bytes.len() {
        return Err(ErrorCode::BadSectionDirectory);
    }
    let payload_len = payload_end
        .checked_sub(payload_start)
        .ok_or(ErrorCode::BadSectionDirectory)?;
    let expected_end = CANONICAL_HASH_PREFIX_LEN
        .checked_add(payload_len)
        .ok_or(ErrorCode::BadSectionDirectory)?;
    if canonical_end != expected_end {
        return Err(ErrorCode::BadSectionDirectory);
    }
    Ok((prefix, &bytes[payload_start..payload_end]))
}
