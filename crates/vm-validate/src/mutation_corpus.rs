//! Systematic deterministic malformed/mutation corpus for `vm-validate` (Covey #3329).
//!
//! Covers positive controls and deterministic negative mutations across:
//! - container header, directory, duplicate/misordered/missing tags, offsets/alignment,
//!   oversized lengths, padding, trailing bytes, and full-byte truncation sweeps;
//! - every section body: `TYPES`, `CONSTS`, `STATICS`, `FUNCTIONS`, `CODE`, `EXPORTS`,
//!   `SUBSET`, and `MANIFEST`;
//! - malformed function blocks, stack depth/type joins, storage LIFO balance, and
//!   noncanonical `SWITCH` encodings;
//! - stacked corruptions verifying deterministic validation-order precedence and
//!   panic-freedom across multi-fault combinations and deterministic PRNG byte sweeps.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{
    canonical_hash_parts, validate, validate_manifest, validate_manifest_fields,
    validate_manifest_for_program, validate_manifest_free, validate_with_limits,
    CANONICAL_HASH_PREFIX_LEN,
};
use vm_spec::bytecode::{
    find_section, parse_directory, profile_id_field, SectionTag, TypeKind,
    DIRECTORY_ENTRIES_OFFSET, DIRECTORY_ENTRY_LEN, EXPORT_FLAG_ALLOW_DEPOSIT_V1,
    EXPORT_FLAG_VIEW_V1, HEADER_LEN, SUBSET_FLAG_ATOMICS, SUBSET_FLAG_BULK, SUBSET_FLAG_COROUTINES,
    SUBSET_FLAG_FLOATS, SUBSET_FLAG_INT128, SUBSET_FLAG_MAPPING,
    SUBSET_FLAG_SYSTEM_CALL_INTRINSICS, SUBSET_FLAG_THREADS, SUBSET_FLAG_VECTORS, TYPE_FLAG_SIGNED,
};
use vm_spec::limits::{
    ResourceLimits, MAX_EXPORTS_V1, MAX_FIELDS_PER_TYPE_V1, MAX_PARAMS_PER_FUNCTION_V1,
    MAX_PROJECTIONS_PER_PLACE_V1, MAX_SWITCH_ENTRIES_V1, MAX_SWITCH_TOTAL_KEYS_V1,
    MAX_TYPE_DEPTH_V1,
};
use vm_spec::manifest::{
    AxiomProfile, ContractDeployManifestV1, ProofStatus, AXIOM_MANIFEST_EMPTY_HASH_V1,
    MAX_ENTRY_POINTS_V1,
};
use vm_spec::opcodes::{AbortKind, ArithMode, ArithType, Opcode, OperandTag, ProjectionTag};
use vm_spec::syscalls::v1::Syscall;
use vm_spec::{
    ErrorCode, BYTECODE_MAGIC, BYTECODE_VERSION_V1, CONTRACT_ABI_VERSION_V1, GAS_SCHEDULE_ID_V1,
    PROFILE_ID_V1,
};

// ---------------------------------------------------------------------------
// Assertion helpers (panic-free + documented 1xx ErrorCode verification)
// ---------------------------------------------------------------------------

#[track_caller]
fn assert_no_panic_rejects(label: &str, bytes: &[u8], expected: ErrorCode) {
    assert!(
        expected.is_validation(),
        "{label}: expected error {expected:?} is not a documented 1xx validation code"
    );
    let outcome = std::panic::catch_unwind(|| validate(bytes))
        .unwrap_or_else(|_| panic!("{label}: validate() panicked on malformed input"));
    assert_eq!(
        outcome.as_ref().err().copied(),
        Some(expected),
        "{label}: expected {expected:?}, got {outcome:?}"
    );
}

#[track_caller]
fn assert_no_panic_rejects_with_limits(
    label: &str,
    bytes: &[u8],
    limits: &ResourceLimits,
    expected: ErrorCode,
) {
    assert!(
        expected.is_validation(),
        "{label}: expected error {expected:?} is not a documented 1xx validation code"
    );
    let outcome = std::panic::catch_unwind(|| validate_with_limits(bytes, limits))
        .unwrap_or_else(|_| panic!("{label}: validate_with_limits() panicked on malformed input"));
    assert_eq!(
        outcome.as_ref().err().copied(),
        Some(expected),
        "{label}: expected {expected:?}, got {outcome:?}"
    );
}

#[track_caller]
fn assert_no_panic_rejects_any_1xx(label: &str, bytes: &[u8]) -> ErrorCode {
    let outcome = std::panic::catch_unwind(|| validate(bytes))
        .unwrap_or_else(|_| panic!("{label}: validate() panicked on malformed input"));
    match outcome {
        Ok(_) => panic!("{label}: expected validation rejection, but input was accepted"),
        Err(code) => {
            assert!(
                code.is_validation() && ErrorCode::from_u32(code.as_u32()) == Some(code),
                "{label}: rejected with non-validation or undocumented code {code:?}"
            );
            code
        }
    }
}

#[track_caller]
fn assert_no_panic_all_entrypoints(label: &str, bytes: &[u8]) {
    let r_val = std::panic::catch_unwind(|| validate(bytes))
        .unwrap_or_else(|_| panic!("{label}: validate() panicked"));
    if let Err(code) = r_val {
        assert!(
            code.is_validation() && ErrorCode::from_u32(code.as_u32()) == Some(code),
            "{label}: validate() returned undocumented code {code:?}"
        );
    }
    let r_mf = std::panic::catch_unwind(|| validate_manifest_free(bytes))
        .unwrap_or_else(|_| panic!("{label}: validate_manifest_free() panicked"));
    if let Err(code) = r_mf {
        assert!(
            code.is_validation() && ErrorCode::from_u32(code.as_u32()) == Some(code),
            "{label}: validate_manifest_free() returned undocumented code {code:?}"
        );
    }
    let r_ch = std::panic::catch_unwind(|| canonical_hash_parts(bytes))
        .unwrap_or_else(|_| panic!("{label}: canonical_hash_parts() panicked"));
    if let Err(code) = r_ch {
        assert!(
            code.is_validation() && ErrorCode::from_u32(code.as_u32()) == Some(code),
            "{label}: canonical_hash_parts() returned undocumented code {code:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Deterministic encoding & container builders
// ---------------------------------------------------------------------------

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

#[derive(Clone)]
struct ContainerParts {
    functions: Vec<u8>,
    types: Vec<u8>,
    consts: Vec<u8>,
    statics: Vec<u8>,
    code: Vec<u8>,
    subset: Vec<u8>,
    exports: Vec<u8>,
    manifest: Option<Vec<u8>>,
}

impl ContainerParts {
    fn into_sections(self) -> Vec<(SectionTag, Vec<u8>)> {
        let mut sections = vec![
            (SectionTag::Functions, self.functions),
            (SectionTag::Types, self.types),
            (SectionTag::Consts, self.consts),
            (SectionTag::Statics, self.statics),
            (SectionTag::Code, self.code),
            (SectionTag::Subset, self.subset),
            (SectionTag::Exports, self.exports),
        ];
        if let Some(m) = self.manifest {
            sections.push((SectionTag::Manifest, m));
        }
        sections
    }

    fn build(self) -> Vec<u8> {
        pack_sections(&self.into_sections())
    }
}

fn pack_sections(sections: &[(SectionTag, Vec<u8>)]) -> Vec<u8> {
    let raw: Vec<(u16, Vec<u8>)> = sections
        .iter()
        .map(|(tag, body)| (tag.as_u16(), body.clone()))
        .collect();
    pack_raw_sections(&raw)
}

fn pack_raw_sections(sections: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&BYTECODE_MAGIC);
    push_u16(&mut out, BYTECODE_VERSION_V1);
    push_u16(&mut out, CONTRACT_ABI_VERSION_V1);
    out.extend_from_slice(&profile_id_field());
    push_u32(&mut out, 0);
    push_u32(&mut out, sections.len() as u32);

    let dir_end = HEADER_LEN + 4 + sections.len() * DIRECTORY_ENTRY_LEN;
    let mut offsets = Vec::with_capacity(sections.len());
    let mut cursor = align4(dir_end);
    for (_, body) in sections {
        offsets.push(cursor);
        cursor = align4(cursor + body.len());
    }
    for (idx, (tag, body)) in sections.iter().enumerate() {
        push_u16(&mut out, *tag);
        push_u32(&mut out, offsets[idx] as u32);
        push_u32(&mut out, body.len() as u32);
    }
    let first = align4(dir_end);
    while out.len() < first {
        out.push(0);
    }
    for (idx, (_, body)) in sections.iter().enumerate() {
        while out.len() < offsets[idx] {
            out.push(0);
        }
        out.extend_from_slice(body);
        if idx + 1 < sections.len() {
            let next = align4(out.len());
            while out.len() < next {
                out.push(0);
            }
        }
    }
    out
}

fn enc_unit() -> Vec<u8> {
    let mut out = vec![TypeKind::Unit.as_u8(), 0];
    push_u32(&mut out, 0);
    push_u32(&mut out, 1);
    out
}

fn enc_bool() -> Vec<u8> {
    let mut out = vec![TypeKind::Bool.as_u8(), 0];
    push_u32(&mut out, 1);
    push_u32(&mut out, 1);
    out
}

fn enc_int(size: u32, signed: bool) -> Vec<u8> {
    let mut out = vec![
        TypeKind::Int.as_u8(),
        if signed { TYPE_FLAG_SIGNED } else { 0 },
    ];
    push_u32(&mut out, size);
    push_u32(&mut out, size);
    out
}

fn enc_ref() -> Vec<u8> {
    let mut out = vec![TypeKind::Ref.as_u8(), 0];
    push_u32(&mut out, 4);
    push_u32(&mut out, 4);
    out
}

fn enc_record(size: u32, align: u32, fields: &[(u32, u32)]) -> Vec<u8> {
    let mut out = vec![TypeKind::Record.as_u8(), 0];
    push_u32(&mut out, size);
    push_u32(&mut out, align);
    push_u32(&mut out, fields.len() as u32);
    for &(offset, ty) in fields {
        push_u32(&mut out, offset);
        push_u32(&mut out, ty);
    }
    out
}

fn enc_enum(
    size: u32,
    align: u32,
    tag_offset: u32,
    tag_size: u8,
    variants: &[(u64, &[(u32, u32)])],
) -> Vec<u8> {
    let mut out = vec![TypeKind::Enum.as_u8(), 0];
    push_u32(&mut out, size);
    push_u32(&mut out, align);
    push_u32(&mut out, tag_offset);
    out.push(tag_size);
    push_u32(&mut out, variants.len() as u32);
    for &(disc, fields) in variants {
        push_u64(&mut out, disc);
        push_u32(&mut out, fields.len() as u32);
        for &(offset, ty) in fields {
            push_u32(&mut out, offset);
            push_u32(&mut out, ty);
        }
    }
    out
}

fn enc_array(size: u32, align: u32, elem_ty: u32, count: u32, elem_stride: u32) -> Vec<u8> {
    let mut out = vec![TypeKind::Array.as_u8(), 0];
    push_u32(&mut out, size);
    push_u32(&mut out, align);
    push_u32(&mut out, elem_ty);
    push_u32(&mut out, count);
    push_u32(&mut out, elem_stride);
    out
}

fn enc_types(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, entries.len() as u32);
    for entry in entries {
        out.extend_from_slice(entry);
    }
    out
}

fn enc_consts(entries: &[(u32, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, entries.len() as u32);
    for &(ty, val) in entries {
        push_u32(&mut out, ty);
        push_u64(&mut out, val);
    }
    out
}

fn enc_statics(entries: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, entries.len() as u32);
    for &(align, offset, data) in entries {
        push_u32(&mut out, align);
        push_u32(&mut out, offset);
        push_u32(&mut out, data.len() as u32);
        out.extend_from_slice(data);
    }
    out
}

#[derive(Clone)]
struct FnDef {
    code_offset: u32,
    code_len: u32,
    param_count: u32,
    local_count: u32,
    local_bytes: u32,
    temp_bytes: u32,
    max_stack: u32,
    max_storage_depth: u32,
    return_ty: u32,
    locals: Vec<(u32, u32, u32)>,
}

fn enc_functions(defs: &[FnDef]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, defs.len() as u32);
    for d in defs {
        push_u32(&mut out, d.code_offset);
        push_u32(&mut out, d.code_len);
        push_u32(&mut out, d.param_count);
        push_u32(&mut out, d.local_count);
        push_u32(&mut out, d.local_bytes);
        push_u32(&mut out, d.temp_bytes);
        push_u32(&mut out, d.max_stack);
        push_u32(&mut out, d.max_storage_depth);
        push_u32(&mut out, d.return_ty);
        for &(offset, size, ty) in &d.locals {
            push_u32(&mut out, offset);
            push_u32(&mut out, size);
            push_u32(&mut out, ty);
        }
    }
    out
}

fn enc_subset(flags: u32, pointer_bits: u32, page_size: u32, reserved: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    push_u32(&mut out, flags);
    push_u32(&mut out, pointer_bits);
    push_u32(&mut out, page_size);
    push_u32(&mut out, reserved);
    out
}

fn enc_exports(entries: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, entries.len() as u32);
    for &(selector, func_idx, flags) in entries {
        push_u32(&mut out, selector);
        push_u32(&mut out, func_idx);
        push_u32(&mut out, flags);
    }
    out
}

fn make_manifest(entry_points: Vec<u32>, proof: ProofStatus) -> ContractDeployManifestV1 {
    let (allowed_axiom_profile, axiom_manifest_hash, mir_hash) = match proof {
        ProofStatus::Unproven => (AxiomProfile::Unspecified, [0u8; 32], [0u8; 32]),
        _ => (
            AxiomProfile::Empty,
            AXIOM_MANIFEST_EMPTY_HASH_V1,
            [0xA5; 32],
        ),
    };
    ContractDeployManifestV1 {
        schema_version: 2,
        profile_id: String::from(PROFILE_ID_V1),
        rattle_commit: String::from("0123456789abcdef0123456789abcdef01234567"),
        mir_encoding: 1,
        abi_version: 1,
        gas_schedule_id: String::from(GAS_SCHEDULE_ID_V1),
        translator_version: 1,
        proof_status: proof,
        allowed_axiom_profile,
        axiom_manifest_hash,
        mir_hash,
        bytecode_hash: [0x5A; 32],
        entry_points,
    }
}

// ---------------------------------------------------------------------------
// Positive control fixtures
// ---------------------------------------------------------------------------

/// Rich multi-section positive control with all 7 `TypeKind`s, non-trivial
/// `CONSTS`, padded `STATICS`, 2 `FUNCTIONS` (caller + callee), non-4-byte
/// `CODE` length (forcing inter-section padding), 2 `EXPORTS`, and optional
/// embedded `MANIFEST`.
///
/// Type indices:
///   0: Unit, 1: Bool, 2: u8, 3: u16, 4: u32, 5: u64, 6: i64, 7: Ref,
///   8: Record(16, align 8, fields [(0, u64), (8, u32), (12, Bool)]),
///   9: Enum(16, align 8, tag_off=0, tag_size=1, [(0, [(8, u64)]), (1, [(4, u32)])]),
///  10: Array(12, align 4, elem=u32, count=3, stride=4)
fn rich_parts(with_manifest: bool) -> ContainerParts {
    let types = vec![
        enc_unit(),
        enc_bool(),
        enc_int(1, false),
        enc_int(2, false),
        enc_int(4, false),
        enc_int(8, false),
        enc_int(8, true),
        enc_ref(),
        enc_record(16, 8, &[(0, 5), (8, 4), (12, 1)]),
        enc_enum(16, 8, 0, 1, &[(0, &[(8, 5)]), (1, &[(4, 4)])]),
        enc_array(12, 4, 4, 3, 4),
    ];
    let consts = vec![
        (0, 0),                     // 0: Unit
        (1, 1),                     // 1: Bool true
        (2, 0xFF),                  // 2: u8 max
        (5, 42),                    // 3: u64
        (6, 0xFFFF_FFFF_FFFF_FFFF), // 4: i64(-1)
        (7, 0x0001_0000),           // 5: Ref
    ];
    // Static 0 has 3 bytes so static 1 (align=4) requires canonical offset 4,
    // and the STATICS section length (4 + 15 + 16 = 35) forces 1 padding byte
    // before CODE in the container directory.
    let statics: Vec<(u32, u32, &[u8])> = vec![(1, 0, &[0xAA, 0xBB, 0xCC]), (4, 4, &[1, 2, 3, 4])];

    // fn 0 (param u64): PUSH_CONST 3 (u64), GET_LOCAL 0 (u64), BINARY_ADD u64 Strict, CALL 1, RETURN (len = 26)
    let mut f0_code = Vec::new();
    push_u16(&mut f0_code, Opcode::PushConst.to_u16());
    push_u32(&mut f0_code, 3);
    push_u16(&mut f0_code, Opcode::GetLocal.to_u16());
    push_u32(&mut f0_code, 0);
    push_u16(&mut f0_code, Opcode::BinaryAdd.to_u16());
    f0_code.push(ArithType::U64.as_u8());
    f0_code.push(ArithMode::Strict.as_u8());
    push_u16(&mut f0_code, Opcode::Call.to_u16());
    push_u32(&mut f0_code, 1);
    push_u16(&mut f0_code, Opcode::Return.to_u16());
    assert_eq!(f0_code.len(), 24);

    // fn 1 (param u64): GET_LOCAL 0, DUP, POP, SYSCALL GAS_LEFT, POP, RETURN (len = 18)
    let mut f1_code = Vec::new();
    push_u16(&mut f1_code, Opcode::GetLocal.to_u16());
    push_u32(&mut f1_code, 0);
    push_u16(&mut f1_code, Opcode::Dup.to_u16());
    push_u16(&mut f1_code, Opcode::Pop.to_u16());
    push_u16(&mut f1_code, Opcode::Syscall.to_u16());
    push_u16(&mut f1_code, Syscall::GasLeft.id() as u16);
    push_u16(&mut f1_code, Opcode::Pop.to_u16());
    push_u16(&mut f1_code, Opcode::Return.to_u16());
    assert_eq!(f1_code.len(), 18);
    // Total code len = 42 (42 % 4 == 2), forcing 2 padding bytes before SUBSET.

    let mut code = f0_code.clone();
    code.extend_from_slice(&f1_code);

    let f0 = FnDef {
        code_offset: 0,
        code_len: f0_code.len() as u32,
        param_count: 1,
        local_count: 1,
        local_bytes: 8,
        temp_bytes: 0,
        max_stack: 2,
        max_storage_depth: 0,
        return_ty: 5,
        locals: vec![(0, 8, 5)],
    };
    let f1 = FnDef {
        code_offset: f0_code.len() as u32,
        code_len: f1_code.len() as u32,
        param_count: 1,
        local_count: 1,
        local_bytes: 8,
        temp_bytes: 0,
        max_stack: 2,
        max_storage_depth: 0,
        return_ty: 5,
        locals: vec![(0, 8, 5)],
    };

    let exports = vec![(1, 0, 0), (2, 1, EXPORT_FLAG_VIEW_V1)];
    let manifest = if with_manifest {
        Some(
            make_manifest(vec![0, 1], ProofStatus::Unproven)
                .encode()
                .expect("manifest encodes"),
        )
    } else {
        None
    };

    ContainerParts {
        functions: enc_functions(&[f0, f1]),
        types: enc_types(&types),
        consts: enc_consts(&consts),
        statics: enc_statics(&statics),
        code,
        subset: enc_subset(0, 32, 65_536, 0),
        exports: enc_exports(&exports),
        manifest,
    }
}

/// Positive control featuring a 3-arm canonical SWITCH plus conditional/unconditional
/// jumps, LABEL, and EXIT.
fn switch_parts() -> ContainerParts {
    // 0:  PUSH_CONST 0 (u64)           [6]
    // 6:  SWITCH 3 arms: (0->56, 10->64, 100->72), otherwise->80 [2+2+36+4 = 44]
    // 50: LABEL 99                     [6] (unreachable valid instruction)
    // 56: PUSH_CONST 0; RETURN         [8]
    // 64: PUSH_CONST 1; RETURN         [8]
    // 72: EXIT 56                      [6] (offset 72..78) -> adjust otherwise to 78
    // 78: ABORT UserAbort              [3] (offset 78..81)
    let mut code = Vec::new();
    push_u16(&mut code, Opcode::PushConst.to_u16());
    push_u32(&mut code, 0);
    push_u16(&mut code, Opcode::Switch.to_u16());
    push_u16(&mut code, 3);
    push_u64(&mut code, 0);
    push_u32(&mut code, 56);
    push_u64(&mut code, 10);
    push_u32(&mut code, 64);
    push_u64(&mut code, 100);
    push_u32(&mut code, 72);
    push_u32(&mut code, 78);
    assert_eq!(code.len(), 50);
    push_u16(&mut code, Opcode::Label.to_u16());
    push_u32(&mut code, 99);
    assert_eq!(code.len(), 56);
    push_u16(&mut code, Opcode::PushConst.to_u16());
    push_u32(&mut code, 0);
    push_u16(&mut code, Opcode::Return.to_u16());
    assert_eq!(code.len(), 64);
    push_u16(&mut code, Opcode::PushConst.to_u16());
    push_u32(&mut code, 1);
    push_u16(&mut code, Opcode::Return.to_u16());
    assert_eq!(code.len(), 72);
    push_u16(&mut code, Opcode::Exit.to_u16());
    push_u32(&mut code, 56);
    assert_eq!(code.len(), 78);
    push_u16(&mut code, Opcode::Abort.to_u16());
    code.push(AbortKind::UserAbort.as_u8());
    assert_eq!(code.len(), 81);

    let f0 = FnDef {
        code_offset: 0,
        code_len: code.len() as u32,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };

    ContainerParts {
        functions: enc_functions(&[f0]),
        types: enc_types(&[enc_int(8, false)]),
        consts: enc_consts(&[(0, 10), (0, 20)]),
        statics: enc_statics(&[]),
        code,
        subset: enc_subset(0, 32, 65_536, 0),
        exports: enc_exports(&[(0, 0, 0)]),
        manifest: None,
    }
}

/// Positive control exercising `PlaceEnc` projections (`Field`, `Element`,
/// `Further`, `Unaligned`), `ALLOC_STORAGE`/`FREE_STORAGE`, `CONSTRUCT`,
/// `EXTRACT`, `VARIANT_OF`, `VARIANT_AT`, `SIZE_OF`, `ALIGN_OF`, `CAST`, and `BIT_CAST`.
fn place_and_aggregate_parts() -> ContainerParts {
    // Types:
    //   0: u32, 1: u64, 2: i64, 3: Ref,
    //   4: Record(16, 8, [(0, u64), (8, u32)]),
    //   5: Enum(16, 8, tag_off=0, tag_size=1, [(0, [(8, u64)])]),
    //   6: Array(16, 4, elem=u32, count=4, stride=4)
    let types = vec![
        enc_int(4, false),
        enc_int(8, false),
        enc_int(8, true),
        enc_ref(),
        enc_record(16, 8, &[(0, 1), (8, 0)]),
        enc_enum(16, 8, 0, 1, &[(0, &[(8, 1)])]),
        enc_array(16, 4, 0, 4, 4),
    ];
    let consts = vec![(0, 1), (1, 99), (3, 0x0001_0000)];

    // Locals: 0: Ref, 1: Record(16 bytes)
    let mut code = Vec::new();
    // ALLOC_STORAGE ty=4, local=0
    push_u16(&mut code, Opcode::AllocStorage.to_u16());
    push_u32(&mut code, 4);
    push_u32(&mut code, 0);
    // LOAD Place(local 0, ty=6 Array, [Element(const 0), Further(const 0), Unaligned]) -> u32
    push_u16(&mut code, Opcode::Load.to_u16());
    code.push(OperandTag::Local.as_u8());
    push_u32(&mut code, 0);
    push_u32(&mut code, 6);
    push_u16(&mut code, 3);
    code.push(ProjectionTag::Element.as_u8());
    code.push(OperandTag::Const.as_u8());
    push_u32(&mut code, 0);
    code.push(ProjectionTag::Further.as_u8());
    code.push(OperandTag::Const.as_u8());
    push_u32(&mut code, 0);
    code.push(ProjectionTag::Unaligned.as_u8());
    // PUSH_CONST 1 (u64), SWAP -> stack [u64, u32] -> CONSTRUCT Record(4, var=0)
    push_u16(&mut code, Opcode::PushConst.to_u16());
    push_u32(&mut code, 1);
    push_u16(&mut code, Opcode::Swap.to_u16());
    push_u16(&mut code, Opcode::Construct.to_u16());
    push_u32(&mut code, 4);
    push_u32(&mut code, 0);
    // SET_LOCAL 1 (Record)
    push_u16(&mut code, Opcode::SetLocal.to_u16());
    push_u32(&mut code, 1);
    // GET_LOCAL 1, EXTRACT Record field 0 (u64), BIT_CAST u64->i64, CAST i64->u64
    push_u16(&mut code, Opcode::GetLocal.to_u16());
    push_u32(&mut code, 1);
    push_u16(&mut code, Opcode::Extract.to_u16());
    push_u32(&mut code, 4);
    push_u32(&mut code, 0);
    push_u32(&mut code, 0);
    push_u16(&mut code, Opcode::BitCast.to_u16());
    push_u32(&mut code, 1);
    push_u32(&mut code, 2);
    push_u16(&mut code, Opcode::Cast.to_u16());
    push_u32(&mut code, 2);
    push_u32(&mut code, 1);
    // VARIANT_AT Place(const 2 Ref, ty=5 Enum, []) -> u32; POP
    push_u16(&mut code, Opcode::VariantAt.to_u16());
    code.push(OperandTag::Const.as_u8());
    push_u32(&mut code, 2);
    push_u32(&mut code, 5);
    push_u16(&mut code, 0);
    push_u16(&mut code, Opcode::Pop.to_u16());
    // SIZE_OF 4, POP; ALIGN_OF 4, POP
    push_u16(&mut code, Opcode::SizeOf.to_u16());
    push_u32(&mut code, 4);
    push_u16(&mut code, Opcode::Pop.to_u16());
    push_u16(&mut code, Opcode::AlignOf.to_u16());
    push_u32(&mut code, 4);
    push_u16(&mut code, Opcode::Pop.to_u16());
    // ADDRESS_OF Place(local 0, ty=4 Record, [Field(0, 1)]) -> Ref; POP
    push_u16(&mut code, Opcode::AddressOf.to_u16());
    code.push(OperandTag::Local.as_u8());
    push_u32(&mut code, 0);
    push_u32(&mut code, 4);
    push_u16(&mut code, 1);
    code.push(ProjectionTag::Field.as_u8());
    push_u32(&mut code, 0);
    push_u32(&mut code, 1);
    push_u16(&mut code, Opcode::Pop.to_u16());
    // FREE_STORAGE; RETURN (returns u64 on stack)
    push_u16(&mut code, Opcode::FreeStorage.to_u16());
    push_u16(&mut code, Opcode::Return.to_u16());

    let f0 = FnDef {
        code_offset: 0,
        code_len: code.len() as u32,
        param_count: 0,
        local_count: 2,
        local_bytes: 24,
        temp_bytes: 16,
        max_stack: 2,
        max_storage_depth: 1,
        return_ty: 1,
        locals: vec![(0, 8, 3), (8, 16, 4)],
    };

    ContainerParts {
        functions: enc_functions(&[f0]),
        types: enc_types(&types),
        consts: enc_consts(&consts),
        statics: enc_statics(&[]),
        code,
        subset: enc_subset(0, 32, 65_536, 0),
        exports: enc_exports(&[(0, 0, 0)]),
        manifest: None,
    }
}

fn minimal_code_parts(code: Vec<u8>, mut f0: FnDef) -> ContainerParts {
    f0.code_offset = 0;
    f0.code_len = code.len() as u32;
    ContainerParts {
        functions: enc_functions(&[f0]),
        types: enc_types(&[
            enc_unit(),
            enc_bool(),
            enc_int(1, false),
            enc_int(4, false),
            enc_int(8, false),
            enc_int(8, true),
            enc_ref(),
            enc_record(16, 8, &[(0, 4), (8, 3)]),
            enc_enum(16, 8, 0, 1, &[(0, &[(8, 4)])]),
            enc_array(12, 4, 3, 3, 4),
        ]),
        consts: enc_consts(&[(0, 0), (1, 1), (2, 7), (3, 3), (4, 42), (5, 5), (6, 0x1000)]),
        statics: enc_statics(&[(4, 0, &[1, 2, 3, 4])]),
        code,
        subset: enc_subset(0, 32, 65_536, 0),
        exports: enc_exports(&[(0, 0, 0)]),
        manifest: None,
    }
}

fn base_f0(return_ty: u32) -> FnDef {
    FnDef {
        code_offset: 0,
        code_len: 0,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 16,
        max_stack: 8,
        max_storage_depth: 2,
        return_ty,
        locals: vec![],
    }
}

// ---------------------------------------------------------------------------
// 1. Positive controls
// ---------------------------------------------------------------------------

#[test]
fn positive_controls_validate_and_hash_cleanly() {
    let base = rich_parts(false).build();
    let prog = validate(&base).expect("rich manifest-free container must validate");
    assert_eq!(prog.function_count, 2);
    assert_eq!(prog.type_count, 11);
    assert_eq!(prog.const_count, 6);
    assert_eq!(prog.static_count, 2);
    assert_eq!(prog.exports().len(), 2);
    assert!(validate_manifest_free(&base).is_ok());

    let embedded = rich_parts(true).build();
    let emb_prog = validate(&embedded).expect("rich embedded-manifest container must validate");
    assert!(emb_prog.manifest.is_some());
    assert_eq!(
        validate_manifest_free(&embedded).unwrap_err(),
        ErrorCode::BadManifest
    );
    let (prefix, payload) = canonical_hash_parts(&embedded).expect("canonical_hash_parts");
    assert_eq!(prefix.len(), CANONICAL_HASH_PREFIX_LEN);
    let mut reconstructed = Vec::from(prefix);
    reconstructed.extend_from_slice(payload);
    assert_eq!(reconstructed, base);

    let mut verified_parts = rich_parts(false);
    verified_parts.manifest = Some(
        make_manifest(vec![0, 1], ProofStatus::VerifiedSource)
            .encode()
            .expect("verified source manifest encodes"),
    );
    assert!(validate(&verified_parts.build()).is_ok());

    assert!(validate(&switch_parts().build()).is_ok());
    assert!(validate(&place_and_aggregate_parts().build()).is_ok());
}

// ---------------------------------------------------------------------------
// 2. Header mutations
// ---------------------------------------------------------------------------

#[test]
fn mutations_header() {
    let base = rich_parts(false).build();

    // Every length shorter than HEADER_LEN (0..28) -> MalformedContainer.
    for len in 0..HEADER_LEN {
        assert_no_panic_rejects(
            &format!("header_truncated_{len}"),
            &base[..len],
            ErrorCode::MalformedContainer,
        );
    }

    // Corrupt each magic byte.
    for idx in 0..4 {
        let mut mutated = base.clone();
        mutated[idx] ^= 0xFF;
        assert_no_panic_rejects(
            &format!("header_magic_byte_{idx}"),
            &mutated,
            ErrorCode::BadMagic,
        );
    }

    // Wrong bytecode_version (0, 2, u16::MAX).
    for ver in [0u16, 2, u16::MAX] {
        let mut mutated = base.clone();
        mutated[4..6].copy_from_slice(&ver.to_le_bytes());
        assert_no_panic_rejects(
            &format!("header_bytecode_version_{ver}"),
            &mutated,
            ErrorCode::UnsupportedBytecodeVersion,
        );
    }

    // Wrong abi_version (0, 2, u16::MAX).
    for abi in [0u16, 2, u16::MAX] {
        let mut mutated = base.clone();
        mutated[6..8].copy_from_slice(&abi.to_le_bytes());
        assert_no_panic_rejects(
            &format!("header_abi_version_{abi}"),
            &mutated,
            ErrorCode::UnsupportedAbi,
        );
    }

    // Corrupt every byte of the 16-byte profile_id field (including NUL padding bytes 20..24).
    for idx in 8..24 {
        let mut mutated = base.clone();
        mutated[idx] ^= 0x01;
        assert_no_panic_rejects(
            &format!("header_profile_byte_{idx}"),
            &mutated,
            ErrorCode::BadProfile,
        );
    }

    // Non-zero reserved flags at each byte 24..28 and all-ones.
    for idx in 24..28 {
        let mut mutated = base.clone();
        mutated[idx] = 1;
        assert_no_panic_rejects(
            &format!("header_flags_byte_{idx}"),
            &mutated,
            ErrorCode::MalformedContainer,
        );
    }
    let mut all_flags = base.clone();
    all_flags[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_no_panic_rejects(
        "header_flags_u32_max",
        &all_flags,
        ErrorCode::MalformedContainer,
    );

    // Oversized container length via tightened limit.
    let tight = ResourceLimits {
        max_bytecode_bytes: (base.len() - 1) as u64,
        ..ResourceLimits::default_limits()
    };
    assert_no_panic_rejects_with_limits(
        "header_container_over_max_bytecode_bytes",
        &base,
        &tight,
        ErrorCode::MalformedContainer,
    );
}

// ---------------------------------------------------------------------------
// 3. Directory, duplicate/misordered/missing tags, offsets/alignment, padding,
//    oversized lengths, and full truncation sweep
// ---------------------------------------------------------------------------

#[test]
fn mutations_directory_tags_offsets_alignment_and_padding() {
    let base = rich_parts(false).build();
    let embedded = rich_parts(true).build();

    // Truncated inside section_count (28..32).
    for len in HEADER_LEN..DIRECTORY_ENTRIES_OFFSET {
        assert_no_panic_rejects(
            &format!("dir_truncated_count_{len}"),
            &base[..len],
            ErrorCode::MalformedContainer,
        );
    }

    // section_count = 0 with exact 32-byte container -> MissingSection; with trailing bytes -> BadSectionDirectory.
    let mut zero_exact = base[..DIRECTORY_ENTRIES_OFFSET].to_vec();
    zero_exact[HEADER_LEN..DIRECTORY_ENTRIES_OFFSET].copy_from_slice(&0u32.to_le_bytes());
    assert_no_panic_rejects(
        "dir_zero_sections_exact",
        &zero_exact,
        ErrorCode::MissingSection,
    );

    let mut zero_trailing = base.clone();
    zero_trailing[HEADER_LEN..DIRECTORY_ENTRIES_OFFSET].copy_from_slice(&0u32.to_le_bytes());
    assert_no_panic_rejects(
        "dir_zero_sections_trailing",
        &zero_trailing,
        ErrorCode::BadSectionDirectory,
    );

    // section_count > MAX_SECTIONS_V1 (9, 255, u32::MAX).
    for count in [9u32, 255, u32::MAX] {
        let mut mutated = base.clone();
        mutated[HEADER_LEN..DIRECTORY_ENTRIES_OFFSET].copy_from_slice(&count.to_le_bytes());
        assert_no_panic_rejects(
            &format!("dir_count_over_max_{count}"),
            &mutated,
            ErrorCode::BadSectionDirectory,
        );
    }

    // Truncated mid-directory.
    let dir_end = DIRECTORY_ENTRIES_OFFSET + 7 * DIRECTORY_ENTRY_LEN;
    for len in (DIRECTORY_ENTRIES_OFFSET + 1)..dir_end {
        assert_no_panic_rejects(
            &format!("dir_truncated_entries_{len}"),
            &base[..len],
            ErrorCode::BadSectionDirectory,
        );
    }

    // Unknown section tags (0, 9, 0x00FF, u16::MAX).
    for bad_tag in [0u16, 9, 0x00FF, u16::MAX] {
        let mut mutated = base.clone();
        mutated[DIRECTORY_ENTRIES_OFFSET..DIRECTORY_ENTRIES_OFFSET + 2]
            .copy_from_slice(&bad_tag.to_le_bytes());
        assert_no_panic_rejects(
            &format!("dir_unknown_tag_{bad_tag}"),
            &mutated,
            ErrorCode::BadSectionDirectory,
        );
    }

    // Duplicate tags: duplicate every tag 1..=8.
    let embedded_sections = rich_parts(true).into_sections();
    for (dup_idx, (section_tag, _)) in embedded_sections.iter().enumerate() {
        let target_idx = if dup_idx == 0 { 1 } else { 0 };
        let mut mutated = embedded.clone();
        let dup_tag = section_tag.as_u16();
        let entry_pos = DIRECTORY_ENTRIES_OFFSET + target_idx * DIRECTORY_ENTRY_LEN;
        mutated[entry_pos..entry_pos + 2].copy_from_slice(&dup_tag.to_le_bytes());
        assert_no_panic_rejects(
            &format!("dir_duplicate_tag_{dup_tag}"),
            &mutated,
            ErrorCode::DuplicateSection,
        );
    }

    // Misordered tags: swap every adjacent pair in the 8-section container, plus full reverse.
    for swap_idx in 0..(embedded_sections.len() - 1) {
        let mut swapped = embedded_sections.clone();
        swapped.swap(swap_idx, swap_idx + 1);
        let bytes = pack_sections(&swapped);
        assert_no_panic_rejects(
            &format!("dir_misordered_swap_{swap_idx}"),
            &bytes,
            ErrorCode::BadSectionDirectory,
        );
    }
    let mut reversed = embedded_sections.clone();
    reversed.reverse();
    assert_no_panic_rejects(
        "dir_misordered_reversed",
        &pack_sections(&reversed),
        ErrorCode::BadSectionDirectory,
    );

    // Missing each mandatory section (1..=7) individually.
    let base_sections = rich_parts(false).into_sections();
    for omit_idx in 0..base_sections.len() {
        let mut subset_sections = base_sections.clone();
        let omitted = subset_sections.remove(omit_idx).0;
        assert_no_panic_rejects(
            &format!("dir_missing_mandatory_{}", omitted.name()),
            &pack_sections(&subset_sections),
            ErrorCode::MissingSection,
        );
    }

    // Offsets & alignment mutations on directory entries.
    let entries = parse_directory(&base).expect("valid base directory");
    for (idx, entry) in entries.iter().enumerate() {
        let entry_pos = DIRECTORY_ENTRIES_OFFSET + idx * DIRECTORY_ENTRY_LEN;

        // Unaligned offset (+1, +2, +3).
        for delta in [1u32, 2, 3] {
            let mut mutated = base.clone();
            mutated[entry_pos + 2..entry_pos + 6]
                .copy_from_slice(&entry.offset.wrapping_add(delta).to_le_bytes());
            assert_no_panic_rejects(
                &format!("dir_unaligned_offset_sec{idx}_plus{delta}"),
                &mutated,
                ErrorCode::BadSectionDirectory,
            );
        }

        // Oversized section len (+1, +4, u32::MAX).
        // Note: when a non-final section has `len % 4 != 0`, incrementing `len`
        // by 1 absorbs one inter-section zero padding byte without shifting the
        // next section's aligned offset, so the directory stays canonical and
        // the section's own parser rejects the extra trailing byte instead.
        let absorbs_padding_on_plus1 =
            idx + 1 < entries.len() && !(entry.len as usize).is_multiple_of(4);
        let plus1_expected = if absorbs_padding_on_plus1 {
            match entry.tag {
                SectionTag::Functions | SectionTag::Code => ErrorCode::BadFunctionTable,
                SectionTag::Types => ErrorCode::BadLayout,
                SectionTag::Consts => ErrorCode::BadConstPool,
                SectionTag::Statics => ErrorCode::BadStaticTable,
                SectionTag::Subset | SectionTag::Exports => ErrorCode::MalformedContainer,
                SectionTag::Manifest => ErrorCode::BadManifest,
            }
        } else {
            ErrorCode::BadSectionDirectory
        };
        for (bad_len, expected) in [
            (entry.len.saturating_add(1), plus1_expected),
            (entry.len.saturating_add(4), ErrorCode::BadSectionDirectory),
            (u32::MAX, ErrorCode::BadSectionDirectory),
        ] {
            let mut mutated = base.clone();
            mutated[entry_pos + 6..entry_pos + 10].copy_from_slice(&bad_len.to_le_bytes());
            assert_no_panic_rejects(
                &format!("dir_oversized_len_sec{idx}_{bad_len}"),
                &mutated,
                expected,
            );
        }

        // Offset + len overflow (offset = 0xFFFF_FFFC, len = 16).
        let mut overflow = base.clone();
        overflow[entry_pos + 2..entry_pos + 6].copy_from_slice(&0xFFFF_FFFCu32.to_le_bytes());
        overflow[entry_pos + 6..entry_pos + 10].copy_from_slice(&16u32.to_le_bytes());
        assert_no_panic_rejects(
            &format!("dir_offset_len_overflow_sec{idx}"),
            &overflow,
            ErrorCode::BadSectionDirectory,
        );
    }

    // Gap (+4 zero bytes) before first section and between consecutive sections.
    let mut gapped_first = base.clone();
    let first_off = entries[0].offset as usize;
    gapped_first.splice(first_off..first_off, [0u8; 4]);
    for (idx, entry) in entries.iter().enumerate() {
        let entry_pos = DIRECTORY_ENTRIES_OFFSET + idx * DIRECTORY_ENTRY_LEN;
        gapped_first[entry_pos + 2..entry_pos + 6]
            .copy_from_slice(&(entry.offset + 4).to_le_bytes());
    }
    assert_no_panic_rejects(
        "dir_gap_before_first_section",
        &gapped_first,
        ErrorCode::BadSectionDirectory,
    );

    // Overlapping sections: make section 1 start at section 0's offset.
    let mut overlapped = base.clone();
    let sec1_pos = DIRECTORY_ENTRIES_OFFSET + DIRECTORY_ENTRY_LEN;
    overlapped[sec1_pos + 2..sec1_pos + 6].copy_from_slice(&entries[0].offset.to_le_bytes());
    assert_no_panic_rejects(
        "dir_overlapping_sections",
        &overlapped,
        ErrorCode::BadSectionDirectory,
    );

    // Non-zero padding bytes:
    // 1) Between 7-entry directory (ends at 102) and first section (104): bytes 102, 103.
    for pad_pos in dir_end..align4(dir_end) {
        let mut mutated = base.clone();
        mutated[pad_pos] = 0x01;
        assert_no_panic_rejects(
            &format!("dir_nonzero_header_padding_{pad_pos}"),
            &mutated,
            ErrorCode::BadSectionDirectory,
        );
    }
    // 2) Between STATICS (len 35 -> 1 pad byte) and CODE, and between CODE (len 42 -> 2 pad bytes) and SUBSET.
    let statics_entry = find_section(&entries, SectionTag::Statics).expect("statics");
    let statics_end = (statics_entry.offset + statics_entry.len) as usize;
    assert!(statics_end < align4(statics_end));
    for pad_pos in statics_end..align4(statics_end) {
        let mut mutated = base.clone();
        mutated[pad_pos] = 0x55;
        assert_no_panic_rejects(
            &format!("dir_nonzero_statics_padding_{pad_pos}"),
            &mutated,
            ErrorCode::BadSectionDirectory,
        );
    }
    let code_entry = find_section(&entries, SectionTag::Code).expect("code");
    let code_end = (code_entry.offset + code_entry.len) as usize;
    assert!(code_end < align4(code_end));
    for pad_pos in code_end..align4(code_end) {
        let mut mutated = base.clone();
        mutated[pad_pos] = 0xAA;
        assert_no_panic_rejects(
            &format!("dir_nonzero_code_padding_{pad_pos}"),
            &mutated,
            ErrorCode::BadSectionDirectory,
        );
    }

    // Trailing bytes after last section (1 zero byte, 4 zero bytes, 1 non-zero byte).
    for (name, extra) in [
        ("trailing_1_zero", vec![0u8]),
        ("trailing_4_zero", vec![0u8; 4]),
        ("trailing_nonzero", vec![0xFF]),
    ] {
        let mut mutated = base.clone();
        mutated.extend_from_slice(&extra);
        assert_no_panic_rejects(name, &mutated, ErrorCode::BadSectionDirectory);
    }
}

#[test]
fn mutations_full_truncation_sweep() {
    for (name, container) in [
        ("rich_manifest_free", rich_parts(false).build()),
        ("rich_embedded_manifest", rich_parts(true).build()),
        ("switch_container", switch_parts().build()),
        ("place_aggregate", place_and_aggregate_parts().build()),
    ] {
        for cut in 0..container.len() {
            let slice = &container[..cut];
            let label = format!("truncate_{name}_at_{cut}");
            let _ = assert_no_panic_rejects_any_1xx(&label, slice);
            assert_no_panic_all_entrypoints(&label, slice);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. TYPES section mutations
// ---------------------------------------------------------------------------

#[test]
fn mutations_types() {
    let with_types = |raw_types: Vec<u8>| {
        let mut parts = rich_parts(false);
        parts.types = raw_types;
        parts.build()
    };

    // Empty / truncated count / trailing byte / oversized count.
    for len in 0..4 {
        assert_no_panic_rejects(
            &format!("types_truncated_count_{len}"),
            &with_types(vec![0u8; len]),
            ErrorCode::BadLayout,
        );
    }
    let mut trailing = rich_parts(false).types;
    trailing.push(0);
    assert_no_panic_rejects(
        "types_trailing_byte",
        &with_types(trailing),
        ErrorCode::BadLayout,
    );

    let mut huge_count = Vec::new();
    push_u32(&mut huge_count, u32::MAX);
    assert_no_panic_rejects(
        "types_count_u32_max",
        &with_types(huge_count),
        ErrorCode::BadLayout,
    );

    let tight_types = ResourceLimits {
        max_types: 5,
        ..ResourceLimits::default_limits()
    };
    assert_no_panic_rejects_with_limits(
        "types_over_max_types_limit",
        &rich_parts(false).build(),
        &tight_types,
        ErrorCode::BadLayout,
    );

    // Unknown TypeKind bytes.
    for kind in [7u8, 8, 255] {
        let mut entry = vec![kind, 0];
        push_u32(&mut entry, 0);
        push_u32(&mut entry, 1);
        assert_no_panic_rejects(
            &format!("types_unknown_kind_{kind}"),
            &with_types(enc_types(&[entry])),
            ErrorCode::BadLayout,
        );
    }

    // Scalar invariants: Unit, Bool, Ref, Int.
    let bad_scalars: [(&str, Vec<u8>); 14] = [
        ("unit_nonzero_flags", {
            let mut e = enc_unit();
            e[1] = 1;
            e
        }),
        ("unit_nonzero_size", {
            let mut e = enc_unit();
            e[2..6].copy_from_slice(&1u32.to_le_bytes());
            e
        }),
        ("unit_bad_align", {
            let mut e = enc_unit();
            e[6..10].copy_from_slice(&2u32.to_le_bytes());
            e
        }),
        ("bool_nonzero_flags", {
            let mut e = enc_bool();
            e[1] = 1;
            e
        }),
        ("bool_bad_size", {
            let mut e = enc_bool();
            e[2..6].copy_from_slice(&2u32.to_le_bytes());
            e
        }),
        ("bool_bad_align", {
            let mut e = enc_bool();
            e[6..10].copy_from_slice(&2u32.to_le_bytes());
            e
        }),
        ("ref_nonzero_flags", {
            let mut e = enc_ref();
            e[1] = 1;
            e
        }),
        ("ref_bad_size", {
            let mut e = enc_ref();
            e[2..6].copy_from_slice(&8u32.to_le_bytes());
            e
        }),
        ("ref_bad_align", {
            let mut e = enc_ref();
            e[6..10].copy_from_slice(&8u32.to_le_bytes());
            e
        }),
        ("int_bad_flags_bit1", {
            let mut e = enc_int(4, false);
            e[1] = 2;
            e
        }),
        ("int_size_0", {
            let mut e = vec![TypeKind::Int.as_u8(), 0];
            push_u32(&mut e, 0);
            push_u32(&mut e, 1);
            e
        }),
        ("int_size_3", {
            let mut e = vec![TypeKind::Int.as_u8(), 0];
            push_u32(&mut e, 3);
            push_u32(&mut e, 3);
            e
        }),
        ("int_size_16", {
            let mut e = vec![TypeKind::Int.as_u8(), 0];
            push_u32(&mut e, 16);
            push_u32(&mut e, 16);
            e
        }),
        ("int_align_mismatch", {
            let mut e = enc_int(8, false);
            e[6..10].copy_from_slice(&4u32.to_le_bytes());
            e
        }),
    ];
    for (name, bad) in bad_scalars {
        assert_no_panic_rejects(name, &with_types(enc_types(&[bad])), ErrorCode::BadLayout);
    }

    // Record mutations.
    let bad_records: [(&str, Vec<Vec<u8>>); 11] = [
        ("record_nonzero_flags", {
            let mut r = enc_record(8, 8, &[(0, 0)]);
            r[1] = 1;
            vec![enc_int(8, false), r]
        }),
        (
            "record_align_0",
            vec![enc_int(8, false), enc_record(8, 0, &[])],
        ),
        (
            "record_align_3",
            vec![enc_int(8, false), enc_record(6, 3, &[])],
        ),
        (
            "record_align_16",
            vec![enc_int(8, false), enc_record(16, 16, &[])],
        ),
        ("record_self_ref", vec![enc_record(8, 8, &[(0, 0)])]),
        (
            "record_forward_ref",
            vec![enc_record(8, 8, &[(0, 1)]), enc_int(8, false)],
        ),
        (
            "record_oob_ty",
            vec![enc_int(8, false), enc_record(8, 8, &[(0, 99)])],
        ),
        (
            "record_unaligned_field",
            vec![enc_int(8, false), enc_record(16, 8, &[(4, 0)])],
        ),
        (
            "record_field_overflow_u32_max",
            vec![enc_int(8, false), enc_record(16, 8, &[(u32::MAX, 0)])],
        ),
        (
            "record_overlapping_fields",
            vec![enc_int(8, false), enc_record(16, 8, &[(0, 0), (0, 0)])],
        ),
        (
            "record_partial_overlap_fields",
            vec![
                enc_int(4, false),
                enc_int(8, false),
                enc_record(16, 8, &[(0, 1), (4, 0)]),
            ],
        ),
    ];
    for (name, entries) in bad_records {
        assert_no_panic_rejects(name, &with_types(enc_types(&entries)), ErrorCode::BadLayout);
    }

    // Oversized record field_count (cap+1 and u32::MAX) without allocating gigabytes.
    for count in [MAX_FIELDS_PER_TYPE_V1 + 1, u32::MAX] {
        let mut r = vec![TypeKind::Record.as_u8(), 0];
        push_u32(&mut r, 8);
        push_u32(&mut r, 8);
        push_u32(&mut r, count);
        assert_no_panic_rejects(
            &format!("record_oversized_field_count_{count}"),
            &with_types(enc_types(&[enc_int(8, false), r])),
            ErrorCode::BadLayout,
        );
    }

    // Enum mutations.
    let bad_enums: [(&str, Vec<Vec<u8>>); 14] = [
        ("enum_nonzero_flags", {
            let mut e = enc_enum(8, 4, 0, 1, &[(0, &[])]);
            e[1] = 1;
            vec![enc_int(4, false), e]
        }),
        (
            "enum_bad_align_3",
            vec![enc_int(4, false), enc_enum(6, 3, 0, 1, &[(0, &[])])],
        ),
        (
            "enum_bad_tag_size_3",
            vec![enc_int(4, false), enc_enum(8, 4, 0, 3, &[(0, &[])])],
        ),
        (
            "enum_bad_tag_size_16",
            vec![enc_int(4, false), enc_enum(16, 8, 0, 16, &[(0, &[])])],
        ),
        (
            "enum_tag_oob",
            vec![enc_int(4, false), enc_enum(4, 4, 4, 1, &[(0, &[])])],
        ),
        (
            "enum_tag_offset_overflow",
            vec![enc_int(4, false), enc_enum(8, 4, u32::MAX, 1, &[(0, &[])])],
        ),
        (
            "enum_tagless_nonzero_offset",
            vec![enc_int(4, false), enc_enum(4, 4, 1, 0, &[])],
        ),
        (
            "enum_tagless_nonzero_disc",
            vec![enc_int(4, false), enc_enum(4, 4, 0, 0, &[(1, &[])])],
        ),
        (
            "enum_disc_overflow_u16",
            vec![enc_int(4, false), enc_enum(8, 4, 0, 2, &[(0x1_0000, &[])])],
        ),
        (
            "enum_disc_overflow_u32",
            vec![
                enc_int(4, false),
                enc_enum(8, 4, 0, 4, &[(1u64 << 32, &[])]),
            ],
        ),
        (
            "enum_duplicate_discriminants",
            vec![
                enc_int(4, false),
                enc_enum(8, 4, 0, 1, &[(7, &[]), (7, &[])]),
            ],
        ),
        (
            "enum_field_overlaps_tag",
            vec![enc_int(4, false), enc_enum(8, 4, 0, 1, &[(0, &[(0, 0)])])],
        ),
        (
            "enum_variant_fields_overlap",
            vec![
                enc_int(4, false),
                enc_enum(12, 4, 0, 1, &[(0, &[(4, 0), (4, 0)])]),
            ],
        ),
        (
            "enum_variant_forward_ref",
            vec![enc_enum(8, 4, 0, 1, &[(0, &[(4, 1)])]), enc_int(4, false)],
        ),
    ];
    for (name, entries) in bad_enums {
        assert_no_panic_rejects(name, &with_types(enc_types(&entries)), ErrorCode::BadLayout);
    }

    // Oversized enum variant_count and variant field_count.
    let mut huge_variants = vec![TypeKind::Enum.as_u8(), 0];
    push_u32(&mut huge_variants, 8);
    push_u32(&mut huge_variants, 4);
    push_u32(&mut huge_variants, 0);
    huge_variants.push(1);
    push_u32(&mut huge_variants, u32::MAX);
    assert_no_panic_rejects(
        "enum_oversized_variant_count",
        &with_types(enc_types(&[huge_variants])),
        ErrorCode::BadLayout,
    );

    let mut huge_vfields = vec![TypeKind::Enum.as_u8(), 0];
    push_u32(&mut huge_vfields, 8);
    push_u32(&mut huge_vfields, 4);
    push_u32(&mut huge_vfields, 0);
    huge_vfields.push(1);
    push_u32(&mut huge_vfields, 1);
    push_u64(&mut huge_vfields, 0);
    push_u32(&mut huge_vfields, MAX_FIELDS_PER_TYPE_V1 + 1);
    assert_no_panic_rejects(
        "enum_oversized_variant_field_count",
        &with_types(enc_types(&[huge_vfields])),
        ErrorCode::BadLayout,
    );

    // Array mutations.
    let bad_arrays: [(&str, Vec<Vec<u8>>); 9] = [
        ("array_nonzero_flags", {
            let mut a = enc_array(12, 4, 0, 3, 4);
            a[1] = 1;
            vec![enc_int(4, false), a]
        }),
        (
            "array_bad_align_3",
            vec![enc_int(4, false), enc_array(12, 3, 0, 3, 4)],
        ),
        (
            "array_size_not_multiple_of_align",
            vec![enc_int(2, false), enc_array(6, 4, 0, 3, 2)],
        ),
        ("array_self_ref", vec![enc_array(12, 4, 0, 3, 4)]),
        (
            "array_forward_ref",
            vec![enc_array(12, 4, 1, 3, 4), enc_int(4, false)],
        ),
        (
            "array_oob_elem_ty",
            vec![enc_int(4, false), enc_array(12, 4, 99, 3, 4)],
        ),
        (
            "array_stride_less_than_elem_size",
            vec![enc_int(4, false), enc_array(6, 2, 0, 3, 2)],
        ),
        (
            "array_size_mismatch_product",
            vec![enc_int(4, false), enc_array(16, 4, 0, 3, 4)],
        ),
        (
            "array_count_stride_overflow_u32",
            vec![enc_int(4, false), enc_array(0, 4, 0, 0x4000_0000, 4)],
        ),
    ];
    for (name, entries) in bad_arrays {
        assert_no_panic_rejects(name, &with_types(enc_types(&entries)), ErrorCode::BadLayout);
    }

    // Type nesting depth cap via Arrays (MAX_TYPE_DEPTH_V1 = 64 -> 65 nested fails).
    let mut deep_arrays = vec![enc_int(4, false)];
    for i in 1..=MAX_TYPE_DEPTH_V1 {
        deep_arrays.push(enc_array(4, 4, i - 1, 1, 4));
    }
    assert_no_panic_rejects(
        "types_array_depth_over_cap",
        &with_types(enc_types(&deep_arrays)),
        ErrorCode::BadLayout,
    );

    // Truncation at every byte inside a valid TYPES section.
    let valid_types = rich_parts(false).types;
    for cut in 0..valid_types.len() {
        assert_no_panic_rejects(
            &format!("types_truncated_at_{cut}"),
            &with_types(valid_types[..cut].to_vec()),
            ErrorCode::BadLayout,
        );
    }
}

// ---------------------------------------------------------------------------
// 5. CONSTANTS (CONSTS) section mutations
// ---------------------------------------------------------------------------

#[test]
fn mutations_constants() {
    let with_consts = |raw_consts: Vec<u8>| {
        let mut parts = rich_parts(false);
        parts.consts = raw_consts;
        parts.build()
    };

    // Empty / truncated count / truncated entry / trailing byte.
    let valid_consts = rich_parts(false).consts;
    for cut in 0..valid_consts.len() {
        if cut < 4 || (cut - 4) % 12 != 0 {
            assert_no_panic_rejects(
                &format!("consts_truncated_at_{cut}"),
                &with_consts(valid_consts[..cut].to_vec()),
                ErrorCode::BadConstPool,
            );
        }
    }
    let mut trailing = valid_consts.clone();
    trailing.push(0);
    assert_no_panic_rejects(
        "consts_trailing_byte",
        &with_consts(trailing),
        ErrorCode::BadConstPool,
    );

    // Oversized count (u32::MAX and tightened limit).
    let mut huge_count = Vec::new();
    push_u32(&mut huge_count, u32::MAX);
    assert_no_panic_rejects(
        "consts_count_u32_max",
        &with_consts(huge_count),
        ErrorCode::BadConstPool,
    );
    let tight_consts = ResourceLimits {
        max_constants: 2,
        ..ResourceLimits::default_limits()
    };
    assert_no_panic_rejects_with_limits(
        "consts_over_max_constants_limit",
        &rich_parts(false).build(),
        &tight_consts,
        ErrorCode::BadConstPool,
    );

    // Out-of-range type index, aggregate types, and non-canonical scalar bit patterns.
    // rich_parts types: 0=Unit, 1=Bool, 2=u8, 3=u16, 4=u32, 5=u64, 6=i64, 7=Ref, 8=Record, 9=Enum, 10=Array
    let bad_entries: [(&str, u32, u64); 12] = [
        ("const_oob_type", 99, 0),
        ("const_record_type", 8, 0),
        ("const_enum_type", 9, 0),
        ("const_array_type", 10, 0),
        ("const_unit_nonzero", 0, 1),
        ("const_unit_max", 0, u64::MAX),
        ("const_bool_2", 1, 2),
        ("const_bool_max", 1, u64::MAX),
        ("const_u8_256", 2, 256),
        ("const_u16_65536", 3, 65_536),
        ("const_u32_over", 4, 1u64 << 32),
        ("const_ref_over_u32_max", 7, (u32::MAX as u64) + 1),
    ];
    for (name, ty, val) in bad_entries {
        assert_no_panic_rejects(
            name,
            &with_consts(enc_consts(&[(ty, val)])),
            ErrorCode::BadConstPool,
        );
    }

    // Signed narrow int must be zero-extended in low bits, NOT sign-extended.
    let mut parts = rich_parts(false);
    parts.types = enc_types(&[enc_int(1, true)]); // i8
    parts.consts = enc_consts(&[(0, 0xFFFF_FFFF_FFFF_FFFF)]); // non-canonical i8(-1)
    assert_no_panic_rejects(
        "const_i8_sign_extended",
        &parts.build(),
        ErrorCode::BadConstPool,
    );
}

// ---------------------------------------------------------------------------
// 6. STATICS section mutations
// ---------------------------------------------------------------------------

#[test]
fn mutations_statics() {
    let with_statics = |raw_statics: Vec<u8>| {
        let mut parts = rich_parts(false);
        parts.statics = raw_statics;
        parts.build()
    };

    // Truncation at every byte of valid STATICS.
    let valid_statics = rich_parts(false).statics;
    for cut in 0..valid_statics.len() {
        assert_no_panic_rejects(
            &format!("statics_truncated_at_{cut}"),
            &with_statics(valid_statics[..cut].to_vec()),
            ErrorCode::BadStaticTable,
        );
    }
    let mut trailing = valid_statics.clone();
    trailing.push(0);
    assert_no_panic_rejects(
        "statics_trailing_byte",
        &with_statics(trailing),
        ErrorCode::BadStaticTable,
    );

    // Oversized count (u32::MAX and tightened limit).
    let mut huge_count = Vec::new();
    push_u32(&mut huge_count, u32::MAX);
    assert_no_panic_rejects(
        "statics_count_u32_max",
        &with_statics(huge_count),
        ErrorCode::BadStaticTable,
    );
    let tight_statics = ResourceLimits {
        max_statics: 1,
        ..ResourceLimits::default_limits()
    };
    assert_no_panic_rejects_with_limits(
        "statics_over_max_statics_limit",
        &rich_parts(false).build(),
        &tight_statics,
        ErrorCode::BadStaticTable,
    );

    // Bad alignments.
    for align in [0u32, 3, 5, 16, u32::MAX] {
        assert_no_panic_rejects(
            &format!("statics_bad_align_{align}"),
            &with_statics(enc_statics(&[(align, 0, &[1])])),
            ErrorCode::BadStaticTable,
        );
    }

    // Unaligned offset, non-zero first offset, gap between statics, overlapping statics.
    assert_no_panic_rejects(
        "statics_unaligned_offset",
        &with_statics(enc_statics(&[(4, 2, &[1, 2])])),
        ErrorCode::BadStaticTable,
    );
    assert_no_panic_rejects(
        "statics_first_offset_nonzero",
        &with_statics(enc_statics(&[(4, 4, &[1, 2, 3, 4])])),
        ErrorCode::BadStaticTable,
    );
    assert_no_panic_rejects(
        "statics_gap_between_entries",
        &with_statics(enc_statics(&[(1, 0, &[1, 2, 3]), (4, 8, &[4, 5, 6, 7])])),
        ErrorCode::BadStaticTable,
    );
    assert_no_panic_rejects(
        "statics_overlapping_entries",
        &with_statics(enc_statics(&[
            (4, 0, &[1, 2, 3, 4, 5, 6, 7, 8]),
            (4, 4, &[9, 10]),
        ])),
        ErrorCode::BadStaticTable,
    );

    // Oversized static size exceeding remaining section bytes and u32::MAX.
    for bad_size in [100u32, u32::MAX] {
        let mut raw = Vec::new();
        push_u32(&mut raw, 1);
        push_u32(&mut raw, 4);
        push_u32(&mut raw, 0);
        push_u32(&mut raw, bad_size);
        raw.extend_from_slice(&[1, 2, 3, 4]);
        assert_no_panic_rejects(
            &format!("statics_oversized_len_{bad_size}"),
            &with_statics(raw),
            ErrorCode::BadStaticTable,
        );
    }

    // Static total exceeds max_memory_bytes -> BadStaticTable.
    let tiny_mem = ResourceLimits {
        max_memory_bytes: 7,
        max_heap_bytes: 0,
        max_storage_bytes: 0,
        max_stack_bytes: 0,
        ..ResourceLimits::default_limits()
    };
    assert_no_panic_rejects_with_limits(
        "statics_exceed_max_memory_bytes",
        &rich_parts(false).build(),
        &tiny_mem,
        ErrorCode::BadStaticTable,
    );
}

// ---------------------------------------------------------------------------
// 7. FUNCTIONS section mutations
// ---------------------------------------------------------------------------

#[test]
fn mutations_functions() {
    let with_fns = |raw_fns: Vec<u8>| {
        let mut parts = rich_parts(false);
        parts.functions = raw_fns;
        parts.build()
    };

    // Empty / truncated / trailing bytes.
    let valid_fns = rich_parts(false).functions;
    for cut in 0..valid_fns.len() {
        assert_no_panic_rejects(
            &format!("functions_truncated_at_{cut}"),
            &with_fns(valid_fns[..cut].to_vec()),
            ErrorCode::BadFunctionTable,
        );
    }
    let mut trailing = valid_fns.clone();
    trailing.push(0);
    assert_no_panic_rejects(
        "functions_trailing_byte",
        &with_fns(trailing),
        ErrorCode::BadFunctionTable,
    );

    // function_count == 0, oversized u32::MAX, and over tightened limit.
    assert_no_panic_rejects(
        "functions_count_zero",
        &with_fns(enc_functions(&[])),
        ErrorCode::BadFunctionTable,
    );
    let mut huge_count = Vec::new();
    push_u32(&mut huge_count, u32::MAX);
    assert_no_panic_rejects(
        "functions_count_u32_max",
        &with_fns(huge_count),
        ErrorCode::BadFunctionTable,
    );
    let tight_fns = ResourceLimits {
        max_functions: 1,
        ..ResourceLimits::default_limits()
    };
    assert_no_panic_rejects_with_limits(
        "functions_over_max_functions_limit",
        &rich_parts(false).build(),
        &tight_fns,
        ErrorCode::BadFunctionTable,
    );

    // Helper for mutating fn 0 / fn 1 metadata of rich_parts.
    let mutate_rich_fn = |f: fn(&mut FnDef, &mut FnDef)| {
        let mut parts = rich_parts(false);
        let mut f0 = FnDef {
            code_offset: 0,
            code_len: 24,
            param_count: 1,
            local_count: 1,
            local_bytes: 8,
            temp_bytes: 0,
            max_stack: 2,
            max_storage_depth: 0,
            return_ty: 5,
            locals: vec![(0, 8, 5)],
        };
        let mut f1 = FnDef {
            code_offset: 24,
            code_len: 18,
            param_count: 1,
            local_count: 1,
            local_bytes: 8,
            temp_bytes: 0,
            max_stack: 2,
            max_storage_depth: 0,
            return_ty: 5,
            locals: vec![(0, 8, 5)],
        };
        f(&mut f0, &mut f1);
        parts.functions = enc_functions(&[f0, f1]);
        parts.build()
    };

    type FnPairMutator = fn(&mut FnDef, &mut FnDef);
    let cases: [(&str, FnPairMutator); 21] = [
        ("fn_code_len_zero", |f0, _| f0.code_len = 0),
        ("fn0_nonzero_code_offset", |f0, _| f0.code_offset = 2),
        ("fn1_code_offset_gap", |_, f1| f1.code_offset = 26),
        ("fn1_code_offset_overlap", |_, f1| f1.code_offset = 20),
        ("fn_code_sum_short", |_, f1| f1.code_len = 16),
        ("fn_code_sum_long", |_, f1| f1.code_len = 20),
        ("fn_code_sum_overflow_u32", |_, f1| f1.code_len = u32::MAX),
        ("fn_param_gt_local", |f0, _| f0.param_count = 2),
        ("fn_param_over_shape_cap", |f0, _| {
            f0.param_count = MAX_PARAMS_PER_FUNCTION_V1 + 1;
            f0.local_count = MAX_PARAMS_PER_FUNCTION_V1 + 1;
        }),
        ("fn_local_count_u32_max", |f0, _| f0.local_count = u32::MAX),
        ("fn_max_stack_over_limit", |f0, _| f0.max_stack = 16_385),
        ("fn_max_storage_depth_over_limit", |f0, _| {
            f0.max_storage_depth = 65
        }),
        ("fn_local_bytes_unaligned", |f0, _| f0.local_bytes = 4),
        ("fn_temp_bytes_unaligned", |f0, _| f0.temp_bytes = 4),
        ("fn_return_ty_oob", |f0, _| f0.return_ty = 99),
        ("fn_local_ty_oob", |f0, _| f0.locals = vec![(0, 8, 99)]),
        ("fn_local_offset_nonzero", |f0, _| {
            f0.locals = vec![(8, 8, 5)]
        }),
        ("fn_local_scalar_wrong_size", |f0, _| {
            f0.locals = vec![(0, 4, 5)]
        }),
        ("fn_local_bytes_mismatch", |f0, _| f0.local_bytes = 16),
        ("fn_max_stack_underdeclared", |f0, _| f0.max_stack = 1),
        ("fn_frame_bytes_overflow_limit", |f0, _| {
            f0.temp_bytes = 1024 * 1024 + 8
        }),
    ];
    for (name, mutator) in cases {
        assert_no_panic_rejects(name, &mutate_rich_fn(mutator), ErrorCode::BadFunctionTable);
    }

    // Aggregate local wrong size (Array of 12 bytes must have local size 16, not 12).
    let mut agg_local = place_and_aggregate_parts();
    let mut f0 = FnDef {
        code_offset: 0,
        code_len: agg_local.code.len() as u32,
        param_count: 0,
        local_count: 2,
        local_bytes: 20,
        temp_bytes: 16,
        max_stack: 2,
        max_storage_depth: 1,
        return_ty: 1,
        locals: vec![(0, 8, 3), (8, 12, 6)], // 12 != align_up_8(16)
    };
    agg_local.functions = enc_functions(core::slice::from_ref(&f0));
    assert_no_panic_rejects(
        "fn_aggregate_local_unrounded_size",
        &agg_local.build(),
        ErrorCode::BadFunctionTable,
    );

    // Insufficient temp_bytes for CONSTRUCT (needs 16, declared 8).
    let mut bad_temp = place_and_aggregate_parts();
    f0.local_bytes = 24;
    f0.locals = vec![(0, 8, 3), (8, 16, 4)];
    f0.temp_bytes = 8;
    bad_temp.functions = enc_functions(core::slice::from_ref(&f0));
    assert_no_panic_rejects(
        "fn_temp_bytes_underdeclared_for_construct",
        &bad_temp.build(),
        ErrorCode::BadFunctionTable,
    );

    // Insufficient max_storage_depth for ALLOC_STORAGE (needs 1, declared 0).
    let mut bad_storage = place_and_aggregate_parts();
    f0.temp_bytes = 16;
    f0.max_storage_depth = 0;
    bad_storage.functions = enc_functions(core::slice::from_ref(&f0));
    assert_no_panic_rejects(
        "fn_max_storage_depth_underdeclared",
        &bad_storage.build(),
        ErrorCode::BadFunctionTable,
    );

    // Aggregate param transitively containing Ref via Array or Enum is rejected.
    for (name, agg_ty) in [
        ("fn_array_of_ref_param", enc_array(8, 4, 0, 2, 4)),
        (
            "fn_enum_with_ref_param",
            enc_enum(8, 4, 0, 1, &[(0, &[(4, 0)])]),
        ),
    ] {
        let mut unreachable = Vec::new();
        push_u16(&mut unreachable, Opcode::Unreachable.to_u16());
        let f_export = FnDef {
            code_offset: 0,
            code_len: 2,
            param_count: 0,
            local_count: 0,
            local_bytes: 0,
            temp_bytes: 0,
            max_stack: 0,
            max_storage_depth: 0,
            return_ty: 1,
            locals: vec![],
        };
        let f_helper = FnDef {
            code_offset: 2,
            code_len: 2,
            param_count: 1,
            local_count: 1,
            local_bytes: 8,
            temp_bytes: 0,
            max_stack: 0,
            max_storage_depth: 0,
            return_ty: 1,
            locals: vec![(0, 8, 2)],
        };
        let mut code = unreachable.clone();
        code.extend_from_slice(&unreachable);
        let parts = ContainerParts {
            functions: enc_functions(&[f_export, f_helper]),
            types: enc_types(&[enc_ref(), enc_int(8, false), agg_ty]),
            consts: enc_consts(&[]),
            statics: enc_statics(&[]),
            code,
            subset: enc_subset(0, 32, 65_536, 0),
            exports: enc_exports(&[(0, 0, 0)]),
            manifest: None,
        };
        assert_no_panic_rejects(name, &parts.build(), ErrorCode::BadFunctionTable);
    }
}

// ---------------------------------------------------------------------------
// 8. CODE section mutations: opcodes, operands, blocks, stack depths/joins
// ---------------------------------------------------------------------------

#[test]
fn mutations_code_opcodes_operands_blocks_and_stack() {
    // 8a. Unassigned & reserved opcodes across every prefix group.
    for op in [
        0x0008u16, 0x00FF, 0x0105, 0x0202, 0x0306, 0x0408, 0x040F, 0x042B, 0x0504, 0x0605, 0x0701,
        0x0801, 0x0900, 0x09FF, 0xFFFF,
    ] {
        let mut code = Vec::new();
        push_u16(&mut code, op);
        assert_no_panic_rejects(
            &format!("code_unassigned_opcode_{op:#06x}"),
            &minimal_code_parts(code, base_f0(4)).build(),
            ErrorCode::BadOpcode,
        );
    }

    // 8b. Truncated opcode (1 byte) and truncated operands for major instruction families.
    let truncated_streams: [(&str, Vec<u8>); 12] = [
        ("trunc_1byte_opcode", vec![0x00]),
        ("trunc_jump", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Jump.to_u16());
            c.extend_from_slice(&[0, 0]);
            c
        }),
        ("trunc_abort", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Abort.to_u16());
            c
        }),
        ("trunc_push_const", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::PushConst.to_u16());
            c.push(0);
            c
        }),
        ("trunc_binary_add_mode", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::BinaryAdd.to_u16());
            c.push(ArithType::U64.as_u8());
            c
        }),
        ("trunc_cast", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Cast.to_u16());
            push_u32(&mut c, 4);
            c
        }),
        ("trunc_construct", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Construct.to_u16());
            push_u32(&mut c, 7);
            c
        }),
        ("trunc_extract", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Extract.to_u16());
            push_u32(&mut c, 7);
            push_u32(&mut c, 0);
            c
        }),
        ("trunc_place_header", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Load.to_u16());
            c.push(OperandTag::Const.as_u8());
            push_u32(&mut c, 6);
            c
        }),
        ("trunc_place_field_proj", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Load.to_u16());
            c.push(OperandTag::Const.as_u8());
            push_u32(&mut c, 6);
            push_u32(&mut c, 7);
            push_u16(&mut c, 1);
            c.push(ProjectionTag::Field.as_u8());
            push_u32(&mut c, 0);
            c
        }),
        ("trunc_alloc_storage", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::AllocStorage.to_u16());
            push_u32(&mut c, 4);
            c
        }),
        ("trunc_syscall", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Syscall.to_u16());
            c.push(1);
            c
        }),
    ];
    for (name, code) in truncated_streams {
        assert_no_panic_rejects(
            name,
            &minimal_code_parts(code, base_f0(4)).build(),
            ErrorCode::BadCode,
        );
    }

    // 8c. Bad inline indices, tags, arithmetic/cast/place/syscall operands.
    for bad_nprj in [MAX_PROJECTIONS_PER_PLACE_V1 + 1, u16::MAX] {
        let mut c = Vec::new();
        push_u16(&mut c, Opcode::Load.to_u16());
        c.push(OperandTag::Const.as_u8());
        push_u32(&mut c, 6);
        push_u32(&mut c, 4);
        push_u16(&mut c, bad_nprj);
        push_u16(&mut c, Opcode::Unreachable.to_u16());
        assert_no_panic_rejects(
            &format!("op_place_oversized_nprj_{bad_nprj}"),
            &minimal_code_parts(c, base_f0(4)).build(),
            ErrorCode::BadCode,
        );
    }

    let bad_operands: [(&str, Vec<u8>, ErrorCode); 24] = [
        (
            "op_abort_bad_kind",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Abort.to_u16());
                c.push(5);
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_push_const_oob",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::PushConst.to_u16());
                push_u32(&mut c, 99);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_push_static_oob",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::PushStatic.to_u16());
                push_u32(&mut c, 1);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_call_oob",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Call.to_u16());
                push_u32(&mut c, 5);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_syscall_id_0",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Syscall.to_u16());
                push_u16(&mut c, 0);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_syscall_id_12",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Syscall.to_u16());
                push_u16(&mut c, 12);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_syscall_id_64",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Syscall.to_u16());
                push_u16(&mut c, 64);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_place_bad_operand_tag",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Load.to_u16());
                c.push(2);
                push_u32(&mut c, 0);
                push_u32(&mut c, 4);
                push_u16(&mut c, 0);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadCode,
        ),
        (
            "op_place_bad_proj_tag",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Load.to_u16());
                c.push(OperandTag::Const.as_u8());
                push_u32(&mut c, 6);
                push_u32(&mut c, 7);
                push_u16(&mut c, 1);
                c.push(4);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadCode,
        ),
        (
            "op_place_field_on_scalar",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Load.to_u16());
                c.push(OperandTag::Const.as_u8());
                push_u32(&mut c, 6);
                push_u32(&mut c, 4);
                push_u16(&mut c, 1);
                c.push(ProjectionTag::Field.as_u8());
                push_u32(&mut c, 0);
                push_u32(&mut c, 0);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_place_element_on_record",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Load.to_u16());
                c.push(OperandTag::Const.as_u8());
                push_u32(&mut c, 6);
                push_u32(&mut c, 7);
                push_u16(&mut c, 1);
                c.push(ProjectionTag::Element.as_u8());
                c.push(OperandTag::Const.as_u8());
                push_u32(&mut c, 3);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_variant_at_on_record",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::VariantAt.to_u16());
                c.push(OperandTag::Const.as_u8());
                push_u32(&mut c, 6);
                push_u32(&mut c, 7);
                push_u16(&mut c, 0);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_arith_bad_ty_raw",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::BinaryAdd.to_u16());
                c.push(9);
                c.push(0);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadCode,
        ),
        (
            "op_arith_bad_mode_raw",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::BinaryAdd.to_u16());
                c.push(ArithType::U64.as_u8());
                c.push(3);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadCode,
        ),
        (
            "op_arith_bool_on_add",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::BinaryAdd.to_u16());
                c.push(ArithType::Bool.as_u8());
                c.push(0);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_arith_non_strict_on_bit_and",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::BinaryBitAnd.to_u16());
                c.push(ArithType::U64.as_u8());
                c.push(ArithMode::Wrapping.as_u8());
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_arith_saturating_shl",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::BinaryShl.to_u16());
                c.push(ArithType::U64.as_u8());
                c.push(ArithMode::Saturating.as_u8());
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_unary_abs_unsigned",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::UnaryAbs.to_u16());
                c.push(ArithType::U64.as_u8());
                c.push(0);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_cast_int_to_bool",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Cast.to_u16());
                push_u32(&mut c, 4);
                push_u32(&mut c, 1);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_bitcast_mismatched_size",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::BitCast.to_u16());
                push_u32(&mut c, 3);
                push_u32(&mut c, 4);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_bitcast_int_to_ref",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::BitCast.to_u16());
                push_u32(&mut c, 3);
                push_u32(&mut c, 6);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_construct_nonzero_variant_on_record",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Construct.to_u16());
                push_u32(&mut c, 7);
                push_u32(&mut c, 1);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_extract_on_array",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::Extract.to_u16());
                push_u32(&mut c, 9);
                push_u32(&mut c, 0);
                push_u32(&mut c, 0);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
        (
            "op_variant_of_on_scalar",
            {
                let mut c = Vec::new();
                push_u16(&mut c, Opcode::VariantOf.to_u16());
                push_u32(&mut c, 4);
                push_u16(&mut c, Opcode::Unreachable.to_u16());
                c
            },
            ErrorCode::BadOpcode,
        ),
    ];
    for (name, code, expected) in bad_operands {
        assert_no_panic_rejects(
            name,
            &minimal_code_parts(code, base_f0(4)).build(),
            expected,
        );
    }

    // 8d. Malformed blocks, branch targets (including unreachable dead code),
    //     stack underflows, stack depth mismatches, and loop/storage imbalances.

    // Missing terminator: ends on LABEL, ends on JUMP_IF_ZERO.
    let mut ends_on_label = Vec::new();
    push_u16(&mut ends_on_label, Opcode::Label.to_u16());
    push_u32(&mut ends_on_label, 1);
    assert_no_panic_rejects(
        "block_ends_on_label",
        &minimal_code_parts(ends_on_label, base_f0(4)).build(),
        ErrorCode::BadCode,
    );

    let mut ends_on_jiz = Vec::new();
    push_u16(&mut ends_on_jiz, Opcode::PushConst.to_u16());
    push_u32(&mut ends_on_jiz, 1);
    push_u16(&mut ends_on_jiz, Opcode::JumpIfZero.to_u16());
    push_u32(&mut ends_on_jiz, 0);
    assert_no_panic_rejects(
        "block_ends_on_jump_if_zero",
        &minimal_code_parts(ends_on_jiz, base_f0(4)).build(),
        ErrorCode::BadCode,
    );

    // Dead/unreachable code with bad branch target must still be rejected.
    let mut dead_bad_jump = Vec::new();
    push_u16(&mut dead_bad_jump, Opcode::Unreachable.to_u16());
    push_u16(&mut dead_bad_jump, Opcode::Exit.to_u16());
    push_u32(&mut dead_bad_jump, 3); // mid-instruction!
    push_u16(&mut dead_bad_jump, Opcode::Unreachable.to_u16());
    assert_no_panic_rejects(
        "block_unreachable_bad_exit_target",
        &minimal_code_parts(dead_bad_jump, base_f0(4)).build(),
        ErrorCode::BadBranchTarget,
    );

    // Target == u32::MAX.
    let mut jump_u32_max = Vec::new();
    push_u16(&mut jump_u32_max, Opcode::Jump.to_u16());
    push_u32(&mut jump_u32_max, u32::MAX);
    assert_no_panic_rejects(
        "block_jump_target_u32_max",
        &minimal_code_parts(jump_u32_max, base_f0(4)).build(),
        ErrorCode::BadBranchTarget,
    );

    // Stack underflows: DUP at 0, SWAP at 1, POP at 0, BINARY_ADD at 1, SYSCALL arity 2 at 1.
    let underflows: [(&str, Vec<u8>); 5] = [
        ("stack_underflow_dup", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Dup.to_u16());
            push_u16(&mut c, Opcode::Unreachable.to_u16());
            c
        }),
        ("stack_underflow_swap_depth1", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::PushConst.to_u16());
            push_u32(&mut c, 4);
            push_u16(&mut c, Opcode::Swap.to_u16());
            push_u16(&mut c, Opcode::Unreachable.to_u16());
            c
        }),
        ("stack_underflow_pop", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::Pop.to_u16());
            push_u16(&mut c, Opcode::Unreachable.to_u16());
            c
        }),
        ("stack_underflow_binary_add", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::PushConst.to_u16());
            push_u32(&mut c, 4);
            push_u16(&mut c, Opcode::BinaryAdd.to_u16());
            c.push(ArithType::U64.as_u8());
            c.push(0);
            push_u16(&mut c, Opcode::Unreachable.to_u16());
            c
        }),
        ("stack_underflow_syscall_arity2", {
            let mut c = Vec::new();
            push_u16(&mut c, Opcode::PushConst.to_u16());
            push_u32(&mut c, 4);
            push_u16(&mut c, Opcode::Syscall.to_u16());
            push_u16(&mut c, Syscall::StorageRemove.id() as u16);
            push_u16(&mut c, Opcode::Unreachable.to_u16());
            c
        }),
    ];
    for (name, code) in underflows {
        assert_no_panic_rejects(
            name,
            &minimal_code_parts(code, base_f0(4)).build(),
            ErrorCode::BadCode,
        );
    }

    // Branch join with mismatched stack depth (depth 1 vs depth 2).
    let mut depth_mismatch = Vec::new();
    push_u16(&mut depth_mismatch, Opcode::PushConst.to_u16()); // 0..6 Bool
    push_u32(&mut depth_mismatch, 1);
    push_u16(&mut depth_mismatch, Opcode::JumpIfZero.to_u16()); // 6..12 -> 24
    push_u32(&mut depth_mismatch, 24);
    push_u16(&mut depth_mismatch, Opcode::PushConst.to_u16()); // 12..18 u64
    push_u32(&mut depth_mismatch, 4);
    push_u16(&mut depth_mismatch, Opcode::Jump.to_u16()); // 18..24 -> 36
    push_u32(&mut depth_mismatch, 36);
    push_u16(&mut depth_mismatch, Opcode::PushConst.to_u16()); // 24..30 u64
    push_u32(&mut depth_mismatch, 4);
    push_u16(&mut depth_mismatch, Opcode::PushConst.to_u16()); // 30..36 u64
    push_u32(&mut depth_mismatch, 4);
    push_u16(&mut depth_mismatch, Opcode::Return.to_u16()); // 36..38
    assert_no_panic_rejects(
        "stack_join_depth_mismatch",
        &minimal_code_parts(depth_mismatch, base_f0(4)).build(),
        ErrorCode::BadCode,
    );

    // Loop back-edge with growing stack depth (0 -> 1 -> jump 0).
    let mut loop_grow = Vec::new();
    push_u16(&mut loop_grow, Opcode::PushConst.to_u16());
    push_u32(&mut loop_grow, 4);
    push_u16(&mut loop_grow, Opcode::Jump.to_u16());
    push_u32(&mut loop_grow, 0);
    assert_no_panic_rejects(
        "stack_loop_depth_growth",
        &minimal_code_parts(loop_grow, base_f0(4)).build(),
        ErrorCode::BadCode,
    );

    // Unbalanced WithStorage across conditional branch join.
    let mut storage_join_mismatch = Vec::new();
    push_u16(&mut storage_join_mismatch, Opcode::PushConst.to_u16()); // 0..6 Bool
    push_u32(&mut storage_join_mismatch, 1);
    push_u16(&mut storage_join_mismatch, Opcode::JumpIfZero.to_u16()); // 6..12 -> 22
    push_u32(&mut storage_join_mismatch, 22);
    push_u16(&mut storage_join_mismatch, Opcode::AllocStorage.to_u16()); // 12..22
    push_u32(&mut storage_join_mismatch, 4);
    push_u32(&mut storage_join_mismatch, 0);
    push_u16(&mut storage_join_mismatch, Opcode::Unreachable.to_u16()); // 22..24
    let mut f_storage = base_f0(4);
    f_storage.local_count = 1;
    f_storage.local_bytes = 8;
    f_storage.locals = vec![(0, 8, 6)]; // Ref local
    assert_no_panic_rejects(
        "storage_join_depth_mismatch",
        &minimal_code_parts(storage_join_mismatch, f_storage.clone()).build(),
        ErrorCode::BadCode,
    );

    // Loop leaking ALLOC_STORAGE on back-edge.
    let mut storage_loop_leak = Vec::new();
    push_u16(&mut storage_loop_leak, Opcode::AllocStorage.to_u16()); // 0..10
    push_u32(&mut storage_loop_leak, 4);
    push_u32(&mut storage_loop_leak, 0);
    push_u16(&mut storage_loop_leak, Opcode::Jump.to_u16()); // 10..16 -> 0
    push_u32(&mut storage_loop_leak, 0);
    assert_no_panic_rejects(
        "storage_loop_leak",
        &minimal_code_parts(storage_loop_leak, f_storage).build(),
        ErrorCode::BadCode,
    );
}

// ---------------------------------------------------------------------------
// 9. Noncanonical SWITCH mutations
// ---------------------------------------------------------------------------

#[test]
fn mutations_noncanonical_switches() {
    let base = switch_parts().build();
    let entries = parse_directory(&base).expect("valid switch directory");
    let code_off = find_section(&entries, SectionTag::Code)
        .expect("code")
        .offset as usize;
    // In switch_parts():
    //   0..6   PUSH_CONST 0
    //   6..8   SWITCH opcode
    //   8..10  n_entries = 3
    //  10..22  arm 0: key=0 (10..18), target=56 (18..22)
    //  22..34  arm 1: key=10 (22..30), target=64 (30..34)
    //  34..46  arm 2: key=100 (34..42), target=72 (42..46)
    //  46..50  otherwise=78

    // Duplicate keys (arm 1 key = 0 == arm 0 key).
    let mut dup_key = base.clone();
    dup_key[code_off + 22..code_off + 30].copy_from_slice(&0u64.to_le_bytes());
    assert_no_panic_rejects("switch_duplicate_key", &dup_key, ErrorCode::BadCode);

    // Unsorted keys (arm 2 key = 5 < arm 1 key = 10).
    let mut unsorted = base.clone();
    unsorted[code_off + 34..code_off + 42].copy_from_slice(&5u64.to_le_bytes());
    assert_no_panic_rejects("switch_unsorted_keys", &unsorted, ErrorCode::BadCode);

    // Oversized n_entries (MAX_SWITCH_TOTAL_KEYS_V1 + 1, MAX_SWITCH_ENTRIES_V1 + 1, u16::MAX).
    for bad_n in [
        (MAX_SWITCH_TOTAL_KEYS_V1 + 1) as u16,
        MAX_SWITCH_ENTRIES_V1 + 1,
        u16::MAX,
    ] {
        let mut mutated = base.clone();
        mutated[code_off + 8..code_off + 10].copy_from_slice(&bad_n.to_le_bytes());
        assert_no_panic_rejects(
            &format!("switch_oversized_n_entries_{bad_n}"),
            &mutated,
            ErrorCode::BadCode,
        );
    }

    // n_entries exceeds remaining bytes in slice (claims 10 entries in 81-byte code).
    let mut trunc_table = base.clone();
    trunc_table[code_off + 8..code_off + 10].copy_from_slice(&10u16.to_le_bytes());
    assert_no_panic_rejects(
        "switch_count_exceeds_remaining_bytes",
        &trunc_table,
        ErrorCode::BadCode,
    );

    // Missing otherwise target (truncated right after last arm).
    let mut no_otherwise = Vec::new();
    push_u16(&mut no_otherwise, Opcode::PushConst.to_u16());
    push_u32(&mut no_otherwise, 4);
    push_u16(&mut no_otherwise, Opcode::Switch.to_u16());
    push_u16(&mut no_otherwise, 1);
    push_u64(&mut no_otherwise, 0);
    push_u32(&mut no_otherwise, 0);
    assert_no_panic_rejects(
        "switch_missing_otherwise",
        &minimal_code_parts(no_otherwise, base_f0(4)).build(),
        ErrorCode::BadCode,
    );

    // Bad arm targets: mid-instruction, == code_len, > code_len.
    for (name, target) in [
        ("switch_arm_mid_instruction", 57u32),
        ("switch_arm_eq_code_len", 81u32),
        ("switch_arm_gt_code_len", 500u32),
    ] {
        let mut mutated = base.clone();
        mutated[code_off + 18..code_off + 22].copy_from_slice(&target.to_le_bytes());
        assert_no_panic_rejects(name, &mutated, ErrorCode::BadBranchTarget);
    }

    // Bad otherwise targets: mid-instruction, == code_len, > code_len.
    for (name, target) in [
        ("switch_otherwise_mid_instruction", 79u32),
        ("switch_otherwise_eq_code_len", 81u32),
        ("switch_otherwise_gt_code_len", 999u32),
    ] {
        let mut mutated = base.clone();
        mutated[code_off + 46..code_off + 50].copy_from_slice(&target.to_le_bytes());
        assert_no_panic_rejects(name, &mutated, ErrorCode::BadBranchTarget);
    }

    // Non-int-like scrutinees: Unit (const 0), Ref (const 6), and empty stack.
    for (name, const_idx) in [
        ("switch_unit_scrutinee", 0u32),
        ("switch_ref_scrutinee", 6u32),
    ] {
        let mut c = Vec::new();
        push_u16(&mut c, Opcode::PushConst.to_u16());
        push_u32(&mut c, const_idx);
        push_u16(&mut c, Opcode::Switch.to_u16());
        push_u16(&mut c, 0);
        push_u32(&mut c, 14);
        push_u16(&mut c, Opcode::Unreachable.to_u16());
        assert_no_panic_rejects(
            name,
            &minimal_code_parts(c, base_f0(4)).build(),
            ErrorCode::BadCode,
        );
    }

    let mut empty_stack = Vec::new();
    push_u16(&mut empty_stack, Opcode::Switch.to_u16());
    push_u16(&mut empty_stack, 0);
    push_u32(&mut empty_stack, 8);
    push_u16(&mut empty_stack, Opcode::Unreachable.to_u16());
    assert_no_panic_rejects(
        "switch_empty_stack",
        &minimal_code_parts(empty_stack, base_f0(4)).build(),
        ErrorCode::BadCode,
    );
}

// ---------------------------------------------------------------------------
// 10. EXPORTS section mutations
// ---------------------------------------------------------------------------

#[test]
fn mutations_exports() {
    let with_exports = |raw_exports: Vec<u8>| {
        let mut parts = rich_parts(false);
        parts.exports = raw_exports;
        parts.build()
    };

    // Framing errors -> MalformedContainer.
    for len in 0..4 {
        assert_no_panic_rejects(
            &format!("exports_truncated_count_{len}"),
            &with_exports(vec![0u8; len]),
            ErrorCode::MalformedContainer,
        );
    }
    let valid_exports = rich_parts(false).exports;
    for cut in 4..valid_exports.len() {
        assert_no_panic_rejects(
            &format!("exports_truncated_body_{cut}"),
            &with_exports(valid_exports[..cut].to_vec()),
            ErrorCode::MalformedContainer,
        );
    }
    let mut trailing = valid_exports.clone();
    trailing.push(0);
    assert_no_panic_rejects(
        "exports_trailing_byte",
        &with_exports(trailing),
        ErrorCode::MalformedContainer,
    );
    for huge in [MAX_EXPORTS_V1 + 1, u32::MAX] {
        let mut raw = Vec::new();
        push_u32(&mut raw, huge);
        assert_no_panic_rejects(
            &format!("exports_oversized_count_{huge}"),
            &with_exports(raw),
            ErrorCode::MalformedContainer,
        );
    }

    // Semantic errors -> BadFunctionTable.
    assert_no_panic_rejects(
        "exports_empty_table",
        &with_exports(enc_exports(&[])),
        ErrorCode::BadFunctionTable,
    );
    let tight_exports = ResourceLimits {
        max_exports: 1,
        ..ResourceLimits::default_limits()
    };
    assert_no_panic_rejects_with_limits(
        "exports_over_max_exports_limit",
        &rich_parts(false).build(),
        &tight_exports,
        ErrorCode::BadFunctionTable,
    );
    assert_no_panic_rejects(
        "exports_duplicate_selector",
        &with_exports(enc_exports(&[(5, 0, 0), (5, 1, 0)])),
        ErrorCode::BadFunctionTable,
    );
    assert_no_panic_rejects(
        "exports_unsorted_selector",
        &with_exports(enc_exports(&[(5, 0, 0), (2, 1, 0)])),
        ErrorCode::BadFunctionTable,
    );
    assert_no_panic_rejects(
        "exports_func_idx_oob",
        &with_exports(enc_exports(&[(0, 2, 0)])),
        ErrorCode::BadFunctionTable,
    );
    for bad_flags in [
        1u32 << 2,
        1u32 << 31,
        u32::MAX,
        EXPORT_FLAG_VIEW_V1 | EXPORT_FLAG_ALLOW_DEPOSIT_V1,
    ] {
        assert_no_panic_rejects(
            &format!("exports_bad_flags_{bad_flags:#x}"),
            &with_exports(enc_exports(&[(0, 0, bad_flags)])),
            ErrorCode::BadFunctionTable,
        );
    }
}

// ---------------------------------------------------------------------------
// 11. SUBSET section mutations
// ---------------------------------------------------------------------------

#[test]
fn mutations_subset() {
    let with_subset = |raw_subset: Vec<u8>| {
        let mut parts = rich_parts(false);
        parts.subset = raw_subset;
        parts.build()
    };

    // Wrong length -> MalformedContainer.
    for len in [0usize, 1, 4, 15, 17, 20] {
        assert_no_panic_rejects(
            &format!("subset_wrong_len_{len}"),
            &with_subset(vec![0u8; len]),
            ErrorCode::MalformedContainer,
        );
    }

    // Every individual disallowed flag bit plus reserved high bits -> SubsetViolation.
    let all_bad_flags = [
        SUBSET_FLAG_THREADS,
        SUBSET_FLAG_ATOMICS,
        SUBSET_FLAG_FLOATS,
        SUBSET_FLAG_VECTORS,
        SUBSET_FLAG_INT128,
        SUBSET_FLAG_BULK,
        SUBSET_FLAG_MAPPING,
        SUBSET_FLAG_SYSTEM_CALL_INTRINSICS,
        SUBSET_FLAG_COROUTINES,
        1 << 9,
        1 << 31,
        u32::MAX,
    ];
    for flags in all_bad_flags {
        assert_no_panic_rejects(
            &format!("subset_bad_flags_{flags:#x}"),
            &with_subset(enc_subset(flags, 32, 65_536, 0)),
            ErrorCode::SubsetViolation,
        );
    }

    // Bad pointer_bits.
    for ptr_bits in [0u32, 16, 64, u32::MAX] {
        assert_no_panic_rejects(
            &format!("subset_bad_pointer_bits_{ptr_bits}"),
            &with_subset(enc_subset(0, ptr_bits, 65_536, 0)),
            ErrorCode::SubsetViolation,
        );
    }

    // Bad page_size.
    for page_size in [0u32, 4096, 32_768, 131_072, u32::MAX] {
        assert_no_panic_rejects(
            &format!("subset_bad_page_size_{page_size}"),
            &with_subset(enc_subset(0, 32, page_size, 0)),
            ErrorCode::SubsetViolation,
        );
    }

    // Non-zero reserved word.
    for reserved in [1u32, 0x0100, 0x0001_0000, 0x8000_0000, u32::MAX] {
        assert_no_panic_rejects(
            &format!("subset_nonzero_reserved_{reserved:#x}"),
            &with_subset(enc_subset(0, 32, 65_536, reserved)),
            ErrorCode::SubsetViolation,
        );
    }
}

// ---------------------------------------------------------------------------
// 12. MANIFEST section mutations (embedded + external APIs)
// ---------------------------------------------------------------------------

#[test]
fn mutations_manifest() {
    let with_manifest = |raw_manifest: Vec<u8>| {
        let mut parts = rich_parts(false);
        parts.manifest = Some(raw_manifest);
        parts.build()
    };

    let valid_raw = make_manifest(vec![0, 1], ProofStatus::Unproven)
        .encode()
        .expect("encodes");

    // Truncate embedded manifest at EVERY byte boundary 0..len.
    for cut in 0..valid_raw.len() {
        assert_no_panic_rejects(
            &format!("manifest_truncated_at_{cut}"),
            &with_manifest(valid_raw[..cut].to_vec()),
            ErrorCode::BadManifest,
        );
    }

    // Trailing byte after valid manifest.
    let mut trailing = valid_raw.clone();
    trailing.push(0);
    assert_no_panic_rejects(
        "manifest_trailing_byte",
        &with_manifest(trailing),
        ErrorCode::BadManifest,
    );

    // Mutate fixed header bytes of embedded manifest:
    //   0..2 schema_version, 2..4 abi_version, 4..6 mir_encoding, 6..8 translator_version,
    //   8 proof_status, 9 allowed_axiom_profile, 10..12 reserved
    let header_mutations: [(&str, usize, Vec<u8>); 14] = [
        ("manifest_schema_0", 0, 0u16.to_le_bytes().to_vec()),
        ("manifest_schema_1", 0, 1u16.to_le_bytes().to_vec()),
        ("manifest_schema_3", 0, 3u16.to_le_bytes().to_vec()),
        ("manifest_abi_0", 2, 0u16.to_le_bytes().to_vec()),
        ("manifest_abi_2", 2, 2u16.to_le_bytes().to_vec()),
        ("manifest_mir_encoding_0", 4, 0u16.to_le_bytes().to_vec()),
        ("manifest_translator_0", 6, 0u16.to_le_bytes().to_vec()),
        ("manifest_translator_2", 6, 2u16.to_le_bytes().to_vec()),
        ("manifest_proof_verified_runtime", 8, vec![2]),
        ("manifest_proof_unknown_3", 8, vec![3]),
        ("manifest_proof_unknown_255", 8, vec![255]),
        ("manifest_axiom_unknown_4", 9, vec![4]),
        ("manifest_reserved_byte0", 10, vec![1]),
        ("manifest_reserved_byte1", 11, vec![1]),
    ];
    for (name, offset, patch) in header_mutations {
        let mut raw = valid_raw.clone();
        raw[offset..offset + patch.len()].copy_from_slice(&patch);
        assert_no_panic_rejects(name, &with_manifest(raw), ErrorCode::BadManifest);
    }

    // String length & UTF-8 mutations:
    //   profile_id starts at 12 (len=12, bytes 14..26)
    //   gas_schedule_id starts at 26 (len=6, bytes 28..34)
    //   rattle_commit starts at 34 (len=40, bytes 36..76)
    for (name, len_off, bad_len) in [
        ("manifest_profile_len_oversized", 12usize, 65u16),
        ("manifest_profile_len_u16_max", 12, u16::MAX),
        ("manifest_gas_len_oversized", 26, 33),
        ("manifest_gas_len_u16_max", 26, u16::MAX),
        ("manifest_commit_len_oversized", 34, 65),
        ("manifest_commit_len_u16_max", 34, u16::MAX),
    ] {
        let mut raw = valid_raw.clone();
        raw[len_off..len_off + 2].copy_from_slice(&bad_len.to_le_bytes());
        assert_no_panic_rejects(name, &with_manifest(raw), ErrorCode::BadManifest);
    }
    for (name, byte_off, bad_byte) in [
        ("manifest_profile_bad_utf8", 14usize, 0xFFu8),
        ("manifest_gas_bad_utf8", 28, 0xFF),
        ("manifest_commit_bad_utf8", 36, 0xFF),
        ("manifest_commit_non_hex", 36, b'g'),
    ] {
        let mut raw = valid_raw.clone();
        raw[byte_off] = bad_byte;
        assert_no_panic_rejects(name, &with_manifest(raw), ErrorCode::BadManifest);
    }

    // Unproven with non-zero axiom_manifest_hash (offset 108..140) or mir_hash (140..172).
    let mut nonzero_axiom = valid_raw.clone();
    nonzero_axiom[108] = 1;
    assert_no_panic_rejects(
        "manifest_unproven_nonzero_axiom_hash",
        &with_manifest(nonzero_axiom),
        ErrorCode::BadManifest,
    );
    let mut nonzero_mir = valid_raw.clone();
    nonzero_mir[140] = 1;
    assert_no_panic_rejects(
        "manifest_unproven_nonzero_mir_hash",
        &with_manifest(nonzero_mir),
        ErrorCode::BadManifest,
    );

    // entry_count oversized (> MAX_ENTRY_POINTS_V1 and u32::MAX) at offset 172..176.
    for bad_count in [MAX_ENTRY_POINTS_V1 + 1, u32::MAX, 10] {
        let mut raw = valid_raw.clone();
        raw[172..176].copy_from_slice(&bad_count.to_le_bytes());
        assert_no_panic_rejects(
            &format!("manifest_bad_entry_count_{bad_count}"),
            &with_manifest(raw),
            ErrorCode::BadManifest,
        );
    }

    // Valid manifest encoding, but entry_points disagrees with EXPORTS ([0, 1]).
    for (name, eps) in [
        ("manifest_mirror_empty", vec![]),
        ("manifest_mirror_missing_one", vec![0]),
        ("manifest_mirror_wrong_idx", vec![0, 2]),
        ("manifest_mirror_extra", vec![0, 1, 2]),
    ] {
        let raw = make_manifest(eps, ProofStatus::Unproven)
            .encode()
            .expect("encodes");
        assert_no_panic_rejects(name, &with_manifest(raw), ErrorCode::BadManifest);
    }

    // External manifest APIs: validate_manifest_fields / validate_manifest / validate_manifest_for_program.
    let mut bad_vs = make_manifest(vec![0, 1], ProofStatus::VerifiedSource);
    bad_vs.mir_hash = [0u8; 32];
    assert_eq!(
        validate_manifest_fields(&bad_vs),
        Err(ErrorCode::BadManifest)
    );
    let good_vs = make_manifest(vec![0, 1], ProofStatus::VerifiedSource);
    assert_eq!(
        validate_manifest(&good_vs, &[0x00; 32]),
        Err(ErrorCode::BadManifest)
    );
    assert_eq!(
        validate_manifest_for_program(&good_vs, &[0x5A; 32], 1),
        Err(ErrorCode::BadManifest)
    );
}

// ---------------------------------------------------------------------------
// 13. Stacked corruptions: validation-order precedence + intra-section stacks
//     + deterministic PRNG multi-byte sweep
// ---------------------------------------------------------------------------

#[test]
fn mutations_stacked_corruptions_precedence_and_multi_fault() {
    // Build a container where EVERY section body after directory is corrupt,
    // then fix layers one by one from the top of the validation pipeline to
    // prove exact deterministic precedence (`validation-and-manifest.md` §2).
    let bad_manifest_raw = vec![0xFFu8; 4];
    let bad_code = {
        let mut c = Vec::new();
        push_u16(&mut c, 0x0900); // unassigned opcode
        c.extend_from_slice(&[0u8; 40]); // keep 42-byte len
        c
    };
    let bad_exports_semantic = enc_exports(&[(2, 0, 0), (1, 1, 0)]); // unsorted
    let bad_exports_framing = vec![0xFFu8; 4]; // count = u32::MAX
    let bad_functions = enc_functions(&[]); // 0 functions
    let bad_statics = enc_statics(&[(3, 0, &[1])]); // bad align 3
    let bad_consts = enc_consts(&[(99, 0)]); // oob type
    let bad_types = enc_types(&[vec![99, 0, 0, 0, 0, 0, 1, 0, 0, 0]]); // unknown TypeKind
    let bad_subset = enc_subset(SUBSET_FLAG_THREADS, 32, 65_536, 0);

    // Start from valid rich_parts(true), replace every body with a corrupt one.
    let all_bad_parts = ContainerParts {
        functions: bad_functions.clone(),
        types: bad_types.clone(),
        consts: bad_consts.clone(),
        statics: bad_statics.clone(),
        code: bad_code.clone(),
        subset: bad_subset.clone(),
        exports: bad_exports_framing.clone(),
        manifest: Some(bad_manifest_raw.clone()),
    };

    // Layer 1: BadMagic + BadVersion + BadAbi + BadProfile + BadFlags + corrupt bodies -> BadMagic.
    let mut stack = all_bad_parts.clone().build();
    stack[0] = 0x00;
    stack[4] = 9;
    stack[6] = 9;
    stack[8] = b'!';
    stack[24] = 1;
    assert_no_panic_rejects("stack_header_magic_wins", &stack, ErrorCode::BadMagic);

    // Fix magic -> UnsupportedBytecodeVersion wins.
    stack[0] = BYTECODE_MAGIC[0];
    assert_no_panic_rejects(
        "stack_header_version_wins",
        &stack,
        ErrorCode::UnsupportedBytecodeVersion,
    );

    // Fix version -> UnsupportedAbi wins.
    stack[4] = BYTECODE_VERSION_V1 as u8;
    assert_no_panic_rejects("stack_header_abi_wins", &stack, ErrorCode::UnsupportedAbi);

    // Fix abi -> BadProfile wins.
    stack[6] = CONTRACT_ABI_VERSION_V1 as u8;
    assert_no_panic_rejects("stack_header_profile_wins", &stack, ErrorCode::BadProfile);

    // Fix profile -> header reserved flags MalformedContainer wins.
    stack[8] = b'r';
    assert_no_panic_rejects(
        "stack_header_flags_wins",
        &stack,
        ErrorCode::MalformedContainer,
    );

    // Fix flags, inject duplicate tag + misordered tags -> DuplicateSection wins.
    stack[24] = 0;
    let mut dup_and_bad = stack.clone();
    dup_and_bad[DIRECTORY_ENTRIES_OFFSET + DIRECTORY_ENTRY_LEN] =
        SectionTag::Functions.as_u16() as u8;
    dup_and_bad[DIRECTORY_ENTRIES_OFFSET + DIRECTORY_ENTRY_LEN + 1] = 0;
    assert_no_panic_rejects(
        "stack_duplicate_section_wins",
        &dup_and_bad,
        ErrorCode::DuplicateSection,
    );

    // Misordered tags + corrupt bodies -> BadSectionDirectory wins.
    let mut misordered = all_bad_parts.clone().into_sections();
    misordered.swap(0, 1);
    assert_no_panic_rejects(
        "stack_misordered_dir_wins",
        &pack_sections(&misordered),
        ErrorCode::BadSectionDirectory,
    );

    // Missing mandatory section + corrupt bodies -> MissingSection wins.
    let mut missing = all_bad_parts.clone().into_sections();
    missing.remove(0);
    assert_no_panic_rejects(
        "stack_missing_section_wins",
        &pack_sections(&missing),
        ErrorCode::MissingSection,
    );

    // Now walk through every section parser in strict documented precedence order:
    let good = rich_parts(true);
    let mut cur = all_bad_parts;
    assert_no_panic_rejects(
        "stack_subset_wins",
        &cur.clone().build(),
        ErrorCode::SubsetViolation,
    );

    cur.subset = good.subset.clone();
    assert_no_panic_rejects(
        "stack_types_wins",
        &cur.clone().build(),
        ErrorCode::BadLayout,
    );

    cur.types = good.types.clone();
    assert_no_panic_rejects(
        "stack_consts_wins",
        &cur.clone().build(),
        ErrorCode::BadConstPool,
    );

    cur.consts = good.consts.clone();
    assert_no_panic_rejects(
        "stack_statics_wins",
        &cur.clone().build(),
        ErrorCode::BadStaticTable,
    );

    cur.statics = good.statics.clone();
    assert_no_panic_rejects(
        "stack_functions_wins",
        &cur.clone().build(),
        ErrorCode::BadFunctionTable,
    );

    cur.functions = good.functions.clone();
    assert_no_panic_rejects(
        "stack_exports_framing_wins",
        &cur.clone().build(),
        ErrorCode::MalformedContainer,
    );

    cur.exports = bad_exports_semantic;
    assert_no_panic_rejects(
        "stack_exports_semantics_wins",
        &cur.clone().build(),
        ErrorCode::BadFunctionTable,
    );

    cur.exports = good.exports.clone();
    assert_no_panic_rejects(
        "stack_code_wins",
        &cur.clone().build(),
        ErrorCode::BadOpcode,
    );

    cur.code = good.code.clone();
    assert_no_panic_rejects(
        "stack_manifest_wins",
        &cur.clone().build(),
        ErrorCode::BadManifest,
    );

    // Fixing the final layer recovers the valid positive control.
    cur.manifest = good.manifest.clone();
    assert!(validate(&cur.build()).is_ok());

    // Stacked intra-section multi-faults.
    let mut multi_code = Vec::new();
    push_u16(&mut multi_code, Opcode::Switch.to_u16()); // stack underflow + unsorted + bad target + missing terminator
    push_u16(&mut multi_code, 2);
    push_u64(&mut multi_code, 9);
    push_u32(&mut multi_code, 999);
    push_u64(&mut multi_code, 3);
    push_u32(&mut multi_code, 1);
    push_u32(&mut multi_code, 777);
    assert_no_panic_rejects(
        "stack_intra_code_switch_multi",
        &minimal_code_parts(multi_code, base_f0(4)).build(),
        ErrorCode::BadCode,
    );

    let mut multi_manifest = make_manifest(vec![0, 1], ProofStatus::Unproven)
        .encode()
        .expect("encodes");
    multi_manifest[0] = 99; // bad schema
    multi_manifest[8] = 2; // VerifiedRuntime
    multi_manifest[10] = 1; // reserved nonzero
    multi_manifest.truncate(multi_manifest.len() - 3); // truncated
    let mut parts_mm = rich_parts(false);
    parts_mm.manifest = Some(multi_manifest);
    assert_no_panic_rejects(
        "stack_intra_manifest_multi",
        &parts_mm.build(),
        ErrorCode::BadManifest,
    );
}

#[test]
fn mutations_deterministic_prng_stacked_byte_sweep() {
    // Deterministic SplitMix64 PRNG (no external dependencies).
    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn next_usize(&mut self, bound: usize) -> usize {
            (self.next_u64() as usize) % bound
        }
    }

    let controls: [(&str, Vec<u8>); 4] = [
        ("rich_base", rich_parts(false).build()),
        ("rich_embedded", rich_parts(true).build()),
        ("switch", switch_parts().build()),
        ("place_agg", place_and_aggregate_parts().build()),
    ];

    // Phase A: Every single-byte XOR flip across header, directory, and SUBSET
    // on every positive control MUST reject with a documented 1xx ErrorCode.
    for (name, base) in &controls {
        let entries = parse_directory(base).expect("valid control directory");
        let dir_end = DIRECTORY_ENTRIES_OFFSET + entries.len() * DIRECTORY_ENTRY_LEN;
        let subset = find_section(&entries, SectionTag::Subset).expect("subset");
        let subset_start = subset.offset as usize;
        let subset_end = subset_start + subset.len as usize;

        for pos in 0..dir_end {
            let mut mutated = base.clone();
            mutated[pos] ^= 0x01;
            let _ =
                assert_no_panic_rejects_any_1xx(&format!("flip_{name}_hdr_dir_{pos}"), &mutated);
        }
        for pos in subset_start..subset_end {
            let mut mutated = base.clone();
            mutated[pos] ^= 0x01;
            let _ = assert_no_panic_rejects_any_1xx(&format!("flip_{name}_subset_{pos}"), &mutated);
        }
    }

    // Phase B: 256 deterministic stacked multi-op mutations per positive control
    // (1024 stacked mutations total): combine 2..=6 random flips, word overwrites,
    // insertions, deletions, or truncations; assert zero panics and valid 1xx errors.
    let mut rng = SplitMix64(0x3329_CAFE_BABE_1337);
    let mut rejected_count: usize = 0;
    let total_cases = controls.len() * 256;

    for (name, base) in &controls {
        for seed_idx in 0..256usize {
            let mut mutated = base.clone();
            let ops = 2 + rng.next_usize(5);
            for _ in 0..ops {
                if mutated.is_empty() {
                    break;
                }
                match rng.next_usize(5) {
                    0 => {
                        // Bit flip.
                        let pos = rng.next_usize(mutated.len());
                        let bit = 1u8 << (rng.next_usize(8) as u8);
                        mutated[pos] ^= bit;
                    }
                    1 => {
                        // Interesting boundary u32 overwrite (0, 1, u32::MAX, 0x8000_0000).
                        if mutated.len() >= 4 {
                            let pos = rng.next_usize(mutated.len() - 3);
                            let vals = [0u32, 1, u32::MAX, 0x8000_0000, 0x0001_0000];
                            let v = vals[rng.next_usize(vals.len())];
                            mutated[pos..pos + 4].copy_from_slice(&v.to_le_bytes());
                        }
                    }
                    2 => {
                        // Byte deletion.
                        let pos = rng.next_usize(mutated.len());
                        mutated.remove(pos);
                    }
                    3 => {
                        // Byte insertion.
                        let pos = rng.next_usize(mutated.len() + 1);
                        let b = (rng.next_u64() & 0xFF) as u8;
                        mutated.insert(pos, b);
                    }
                    _ => {
                        // Tail truncation.
                        let new_len = rng.next_usize(mutated.len());
                        mutated.truncate(new_len);
                    }
                }
            }
            let label = format!("prng_stack_{name}_seed{seed_idx}");
            assert_no_panic_all_entrypoints(&label, &mutated);
            if validate(&mutated).is_err() {
                rejected_count += 1;
            }
        }
    }
    // Stacked multi-op mutations over a canonical packed container should reject
    // virtually every generated case (sanely verify the sweep isn't vacuous).
    assert!(
        rejected_count * 100 >= total_cases * 95,
        "expected >=95% rejection rate in stacked PRNG sweep, got {rejected_count}/{total_cases}"
    );
}
