use alloc::vec;
use alloc::vec::Vec;

use crate::{
    canonical_hash_parts, validate, validate_manifest, validate_manifest_for_program,
    validate_manifest_free, CANONICAL_HASH_PREFIX_LEN,
};
use vm_spec::bytecode::{
    find_section, parse_directory, profile_id_field, SectionTag, TypeKind,
    DIRECTORY_ENTRIES_OFFSET, DIRECTORY_ENTRY_LEN, HEADER_LEN,
};
use vm_spec::manifest::{
    AxiomProfile, ContractDeployManifestV1, ProofStatus, AXIOM_MANIFEST_EMPTY_HASH_V1,
};
use vm_spec::{
    ErrorCode, BYTECODE_MAGIC, BYTECODE_VERSION_V1, CONTRACT_ABI_VERSION_V1, GAS_SCHEDULE_ID_V1,
    PROFILE_ID_V1,
};

#[test]
fn layout_rejects_aligned_readonly_over_capacity() {
    let bytes = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[(1, 0, vec![42])],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    let mut limits = vm_spec::limits::ResourceLimits {
        max_memory_bytes: 65_536,
        max_bytecode_bytes: 65_536,
        max_heap_bytes: 0,
        max_storage_bytes: 0,
        max_stack_bytes: 8,
        ..vm_spec::limits::ResourceLimits::default_limits()
    };
    assert_eq!(
        crate::validate_with_limits(&bytes, &limits).unwrap_err(),
        ErrorCode::MalformedContainer
    );
    limits.max_memory_bytes = 131_071;
    assert_eq!(
        crate::validate_with_limits(&bytes, &limits).unwrap_err(),
        ErrorCode::MalformedContainer
    );
    // RETURN CONST needs one operand slot, so reserve eight stack bytes; the
    // reserved null page (64 KiB) plus one wasm-aligned ReadOnly page fit at
    // 131_080 bytes.
    limits.max_memory_bytes = 131_080;
    assert!(crate::validate_with_limits(&bytes, &limits).is_ok());
}

#[test]
fn layout_rejects_aligned_executable_over_capacity() {
    let bytes = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    let mut limits = vm_spec::limits::ResourceLimits {
        max_memory_bytes: 65_535,
        max_bytecode_bytes: 65_535,
        max_heap_bytes: 0,
        max_storage_bytes: 0,
        max_stack_bytes: 8,
        ..vm_spec::limits::ResourceLimits::default_limits()
    };
    assert_eq!(
        crate::validate_with_limits(&bytes, &limits).unwrap_err(),
        ErrorCode::MalformedContainer
    );
    limits.max_memory_bytes = 65_544;
    assert!(crate::validate_with_limits(&bytes, &limits).is_ok());
}

#[test]
fn shape_caps_record_and_enum_fields() {
    use vm_spec::limits::MAX_FIELDS_PER_TYPE_V1;
    for count in [MAX_FIELDS_PER_TYPE_V1, MAX_FIELDS_PER_TYPE_V1 + 1] {
        for is_enum in [false, true] {
            let fields: Vec<_> = (0..count).map(|i| (i + u32::from(is_enum), 0)).collect();
            let aggregate = if is_enum {
                let mut entry = vec![TypeKind::Enum.as_u8(), 0];
                push_u32(&mut entry, count + 1);
                push_u32(&mut entry, 1);
                push_u32(&mut entry, 0); // tag offset
                entry.push(1); // tag size
                push_u32(&mut entry, 1); // variants
                push_u64(&mut entry, 0); // discriminant
                push_u32(&mut entry, count);
                for (offset, ty) in &fields {
                    push_u32(&mut entry, *offset);
                    push_u32(&mut entry, *ty);
                }
                entry
            } else {
                record_type(count, 1, &fields)
            };
            let bytes = build(
                &[int_type(1, false), aggregate],
                &[(0, 7)],
                &[],
                &[return_const_spec()],
                code_return_const(0),
                None,
            );
            if count == MAX_FIELDS_PER_TYPE_V1 {
                assert!(validate(&bytes).is_ok());
            } else {
                assert_eq!(validate(&bytes).unwrap_err(), ErrorCode::BadLayout);
            }
        }
    }
}

#[test]
fn shape_caps_function_params() {
    use vm_spec::limits::MAX_PARAMS_PER_FUNCTION_V1;
    for count in [MAX_PARAMS_PER_FUNCTION_V1, MAX_PARAMS_PER_FUNCTION_V1 + 1] {
        let mut spec = return_const_spec();
        spec.param_count = count;
        spec.local_count = count;
        spec.local_bytes = count * 8;
        spec.locals = (0..count).map(|i| (i * 8, 8, 0)).collect();
        let bytes = build(
            &[int_type(8, false)],
            &[(0, 7)],
            &[],
            &[spec],
            code_return_const(0),
            None,
        );
        if count == MAX_PARAMS_PER_FUNCTION_V1 {
            assert!(validate(&bytes).is_ok());
        } else {
            assert_eq!(validate(&bytes).unwrap_err(), ErrorCode::BadFunctionTable);
        }
    }
}

fn shape_switch_container(entries: u16) -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0100); // selector
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0003);
    let target = 6 + 2 + 2 + 12 * u32::from(entries) + 4;
    push_u16(&mut code, entries);
    for key in 0..entries {
        push_u64(&mut code, u64::from(key));
        push_u32(&mut code, target);
    }
    push_u32(&mut code, target);
    code.extend(code_return_const(0));
    let mut spec = return_const_spec();
    spec.code_len = code.len() as u32;
    build(&[int_type(8, false)], &[(0, 7)], &[], &[spec], code, None)
}

#[test]
fn shape_caps_switch_entries() {
    use vm_spec::limits::MAX_SWITCH_TOTAL_KEYS_V1;
    let cap = MAX_SWITCH_TOTAL_KEYS_V1 as u16;
    assert!(validate(&shape_switch_container(cap)).is_ok());
    assert_eq!(
        validate(&shape_switch_container(cap + 1)).unwrap_err(),
        ErrorCode::BadCode
    );
}

#[test]
fn shape_caps_total_switch_keys_per_function() {
    fn two_switches(first: u16, second: u16) -> Vec<u8> {
        let mut code = Vec::new();
        let target = 28 + 12 * u32::from(first) + 12 * u32::from(second);
        let emit_switch = |code: &mut Vec<u8>, entries: u16| {
            push_u16(code, 0x0003); // SWITCH
            push_u16(code, entries);
            for key in 0..entries {
                push_u64(code, u64::from(key));
                push_u32(code, target);
            }
            push_u32(code, target);
        };
        push_u16(&mut code, 0x0100); // PUSH_CONST for first switch
        push_u32(&mut code, 0);
        emit_switch(&mut code, first);
        push_u16(&mut code, 0x0100); // PUSH_CONST for second switch
        push_u32(&mut code, 0);
        emit_switch(&mut code, second);
        code.extend(code_return_const(0));
        let mut spec = return_const_spec();
        spec.code_len = code.len() as u32;
        build(&[int_type(8, false)], &[(0, 7)], &[], &[spec], code, None)
    }
    assert!(validate(&two_switches(512, 512)).is_ok());
    assert_eq!(
        validate(&two_switches(513, 512)).unwrap_err(),
        ErrorCode::BadCode
    );
}

#[test]
fn switch_requires_sorted_unique_keys() {
    let bytes = shape_switch_container(2);
    let entries = parse_directory(&bytes).expect("directory");
    let code_offset = find_section(&entries, SectionTag::Code)
        .expect("code")
        .offset as usize;
    // First flattened entry key sits at code offset 6 + 2 + 2 = 10.
    let mut mutated = bytes.clone();
    mutated[code_offset + 10] = 9; // keys become 9 then 1 (unsorted)
    assert_eq!(validate(&mutated).unwrap_err(), ErrorCode::BadCode);
}

#[test]
fn shape_caps_place_projections() {
    use vm_spec::limits::MAX_PROJECTIONS_PER_PLACE_V1;
    for count in [
        MAX_PROJECTIONS_PER_PLACE_V1,
        MAX_PROJECTIONS_PER_PLACE_V1 + 1,
    ] {
        let mut code = Vec::new();
        push_u16(&mut code, 0x0300); // LOAD
        code.push(1); // Const pointer
        push_u32(&mut code, 0);
        push_u32(&mut code, 0);
        push_u16(&mut code, count);
        code.extend(core::iter::repeat_n(3, count as usize)); // Unaligned
        push_u16(&mut code, 0); // RETURN
        let mut spec = return_const_spec();
        spec.code_offset = 8;
        spec.code_len = code.len() as u32;
        let mut dummy = return_const_spec();
        dummy.return_ty = 1;
        let mut all_code = code_return_const(1);
        all_code.extend(code);
        let bytes = build_with_exports(
            &[ref_type(), int_type(8, false)],
            &[(0, 0), (1, 7)],
            &[],
            &[dummy, spec],
            all_code,
            &[(0, 0, 0)],
            None,
        );
        if count == MAX_PROJECTIONS_PER_PLACE_V1 {
            assert!(validate(&bytes).is_ok());
        } else {
            assert_eq!(validate(&bytes).unwrap_err(), ErrorCode::BadCode);
        }
    }
}

#[test]
fn place_pointer_operand_must_be_ref() {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0300); // LOAD
    code.push(1); // Const pointer
    push_u32(&mut code, 0);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0);
    push_u16(&mut code, 0x0000); // RETURN
    let mut spec = return_const_spec();
    spec.code_len = code.len() as u32;
    spec.max_stack = 1;
    // u32-sized Int constants are not valid PlaceEnc pointers; only Ref is.
    let bytes = build(
        &[int_type(4, false)],
        &[(0, 0)],
        &[],
        &[spec.clone()],
        code.clone(),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadOpcode));
    spec.code_offset = 8;
    let mut dummy = return_const_spec();
    dummy.return_ty = 1;
    let mut all_code = code_return_const(1);
    all_code.extend(code);
    let bytes = build_with_exports(
        &[ref_type(), int_type(8, false)],
        &[(0, 0), (1, 7)],
        &[],
        &[dummy, spec],
        all_code,
        &[(0, 0, 0)],
        None,
    );
    assert!(validate(&bytes).is_ok());
}

#[test]
fn entry_signatures_and_aggregate_params_are_ref_free() {
    fn unreachable_spec(return_ty: u32, param: bool) -> FnSpec {
        FnSpec {
            code_offset: 0,
            code_len: 2,
            param_count: u32::from(param),
            local_count: u32::from(param),
            local_bytes: if param { 8 } else { 0 },
            temp_bytes: 0,
            max_stack: 0,
            max_storage_depth: 0,
            return_ty,
            locals: if param { vec![(0, 8, 0)] } else { vec![] },
        }
    }
    let mut unreachable = Vec::new();
    push_u16(&mut unreachable, 0x0007);

    // Exported Ref result.
    let bytes = build(
        &[ref_type()],
        &[],
        &[],
        &[unreachable_spec(0, false)],
        unreachable.clone(),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadFunctionTable));

    // Exported Ref parameter.
    let bytes = build(
        &[ref_type(), int_type(8, false)],
        &[],
        &[],
        &[unreachable_spec(1, true)],
        unreachable.clone(),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadFunctionTable));

    // Exported aggregate result transitively containing Ref.
    let types = vec![ref_type(), int_type(8, false), record_type(8, 4, &[(0, 0)])];
    let bytes = build(
        &types,
        &[],
        &[],
        &[unreachable_spec(2, false)],
        unreachable.clone(),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadFunctionTable));

    // Internal aggregate parameter containing Ref is rejected even when the
    // exported function has a Ref-free signature.
    let mut dummy = return_const_spec();
    dummy.return_ty = 1;
    let mut helper = unreachable_spec(1, false);
    helper.code_offset = 8;
    helper.param_count = 1;
    helper.local_count = 1;
    helper.local_bytes = 8;
    helper.locals = vec![(0, 8, 2)];
    let mut code = code_return_const(0);
    code.extend(unreachable.clone());
    let bytes = build_with_exports(
        &types,
        &[(1, 7)],
        &[],
        &[dummy.clone(), helper.clone()],
        code.clone(),
        &[(0, 0, 0)],
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadFunctionTable));

    // The same internal signature without Ref is accepted.
    let mut ok_types = types;
    ok_types[2] = record_type(8, 4, &[(0, 1)]);
    let bytes = build_with_exports(
        &ok_types,
        &[(1, 7)],
        &[],
        &[dummy, helper],
        code,
        &[(0, 0, 0)],
        None,
    );
    assert!(validate(&bytes).is_ok());
}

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

/// Build a canonical `.rvm` container from section bodies in canonical order.
fn build_container_raw(sections: &[(SectionTag, Vec<u8>)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&BYTECODE_MAGIC);
    push_u16(&mut out, BYTECODE_VERSION_V1);
    push_u16(&mut out, CONTRACT_ABI_VERSION_V1);
    out.extend_from_slice(&profile_id_field());
    push_u32(&mut out, 0);
    push_u32(&mut out, sections.len() as u32);

    let dir_end = HEADER_LEN + 4 + sections.len() * DIRECTORY_ENTRY_LEN;
    let mut entries: Vec<(u16, u32, u32)> = Vec::new();
    let mut offset = align4(dir_end);
    for (tag, body) in sections.iter() {
        entries.push((tag.as_u16(), offset as u32, body.len() as u32));
        offset = align4(offset + body.len());
    }
    for (tag, off, len) in entries.iter() {
        push_u16(&mut out, *tag);
        push_u32(&mut out, *off);
        push_u32(&mut out, *len);
    }
    let first = align4(dir_end);
    while out.len() < first {
        out.push(0);
    }
    for (index, (_, body)) in sections.iter().enumerate() {
        let target = entries[index].1 as usize;
        while out.len() < target {
            out.push(0);
        }
        out.extend_from_slice(body);
        if index + 1 < sections.len() {
            let next = align4(out.len());
            while out.len() < next {
                out.push(0);
            }
        }
    }
    out
}

fn scalar_type(kind: TypeKind, size: u32, signed: bool) -> Vec<u8> {
    let mut entry: Vec<u8> = Vec::new();
    entry.push(kind.as_u8());
    entry.push(if signed {
        vm_spec::bytecode::TYPE_FLAG_SIGNED
    } else {
        0
    });
    push_u32(&mut entry, size);
    push_u32(&mut entry, size);
    entry
}

fn ref_type() -> Vec<u8> {
    scalar_type(TypeKind::Ref, 4, false)
}

fn int_type(size: u32, signed: bool) -> Vec<u8> {
    scalar_type(TypeKind::Int, size, signed)
}

fn record_type(size: u32, align: u32, fields: &[(u32, u32)]) -> Vec<u8> {
    let mut entry: Vec<u8> = Vec::new();
    entry.push(TypeKind::Record.as_u8());
    entry.push(0);
    push_u32(&mut entry, size);
    push_u32(&mut entry, align);
    push_u32(&mut entry, fields.len() as u32);
    for (offset, ty) in fields.iter() {
        push_u32(&mut entry, *offset);
        push_u32(&mut entry, *ty);
    }
    entry
}

fn types_body(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    push_u32(&mut body, entries.len() as u32);
    for entry in entries.iter() {
        body.extend_from_slice(entry);
    }
    body
}

fn consts_body(entries: &[(u32, u64)]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    push_u32(&mut body, entries.len() as u32);
    for (ty, value) in entries.iter() {
        push_u32(&mut body, *ty);
        push_u64(&mut body, *value);
    }
    body
}

fn statics_body(entries: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    // (align, offset, bytes) written verbatim; callers choose canonical offsets.
    let mut body: Vec<u8> = Vec::new();
    push_u32(&mut body, entries.len() as u32);
    for (align, offset, bytes) in entries.iter() {
        push_u32(&mut body, *align);
        push_u32(&mut body, *offset);
        push_u32(&mut body, bytes.len() as u32);
        body.extend_from_slice(bytes);
    }
    body
}

#[derive(Clone)]
struct FnSpec {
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

fn functions_body(specs: &[FnSpec]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    push_u32(&mut body, specs.len() as u32);
    for spec in specs.iter() {
        push_u32(&mut body, spec.code_offset);
        push_u32(&mut body, spec.code_len);
        push_u32(&mut body, spec.param_count);
        push_u32(&mut body, spec.local_count);
        push_u32(&mut body, spec.local_bytes);
        push_u32(&mut body, spec.temp_bytes);
        push_u32(&mut body, spec.max_stack);
        push_u32(&mut body, spec.max_storage_depth);
        push_u32(&mut body, spec.return_ty);
        for (offset, size, ty) in spec.locals.iter() {
            push_u32(&mut body, *offset);
            push_u32(&mut body, *size);
            push_u32(&mut body, *ty);
        }
    }
    body
}

fn valid_subset() -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    push_u32(&mut body, 0); // flags
    push_u32(&mut body, 32); // pointer_bits
    push_u32(&mut body, 65_536); // page_size
    push_u32(&mut body, 0); // reserved
    body
}

fn exports_body(entries: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    push_u32(&mut body, entries.len() as u32);
    for (selector, func_idx, flags) in entries.iter() {
        push_u32(&mut body, *selector);
        push_u32(&mut body, *func_idx);
        push_u32(&mut body, *flags);
    }
    body
}

/// Assemble a complete container from typed parts with an explicit export list.
fn build_with_exports(
    types: &[Vec<u8>],
    consts: &[(u32, u64)],
    statics: &[(u32, u32, Vec<u8>)],
    specs: &[FnSpec],
    code: Vec<u8>,
    exports: &[(u32, u32, u32)],
    manifest: Option<Vec<u8>>,
) -> Vec<u8> {
    let mut sections: Vec<(SectionTag, Vec<u8>)> = vec![
        (SectionTag::Functions, functions_body(specs)),
        (SectionTag::Types, types_body(types)),
        (SectionTag::Consts, consts_body(consts)),
        (SectionTag::Statics, statics_body(statics)),
        (SectionTag::Code, code),
        (SectionTag::Subset, valid_subset()),
        (SectionTag::Exports, exports_body(exports)),
    ];
    if let Some(m) = manifest {
        sections.push((SectionTag::Manifest, m));
    }
    build_container_raw(&sections)
}

/// Assemble a complete container from typed parts.
fn build(
    types: &[Vec<u8>],
    consts: &[(u32, u64)],
    statics: &[(u32, u32, Vec<u8>)],
    specs: &[FnSpec],
    code: Vec<u8>,
    manifest: Option<Vec<u8>>,
) -> Vec<u8> {
    let exports: Vec<(u32, u32, u32)> = if specs.is_empty() {
        vec![]
    } else {
        vec![(0, 0, 0)]
    };
    build_with_exports(types, consts, statics, specs, code, &exports, manifest)
}

fn code_return_const(const_index: u32) -> Vec<u8> {
    let mut code: Vec<u8> = Vec::new();
    push_u16(&mut code, 0x0100); // PUSH_CONST
    push_u32(&mut code, const_index);
    push_u16(&mut code, 0x0000); // RETURN
    code
}

fn code_add() -> Vec<u8> {
    let mut code: Vec<u8> = Vec::new();
    push_u16(&mut code, 0x0200); // GET_LOCAL
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0200); // GET_LOCAL
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0410); // BINARY_ADD
    code.push(3); // ty = U64
    code.push(0); // mode = Strict
    push_u16(&mut code, 0x0000); // RETURN
    code
}

fn code_abort() -> Vec<u8> {
    let mut code: Vec<u8> = Vec::new();
    push_u16(&mut code, 0x0006); // ABORT
    code.push(0); // UserAbort
    code
}

fn return_const_spec() -> FnSpec {
    FnSpec {
        code_offset: 0,
        code_len: 8,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    }
}

fn valid_return_const() -> Vec<u8> {
    build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    )
}

fn valid_add() -> Vec<u8> {
    let spec = FnSpec {
        code_offset: 0,
        code_len: 18,
        param_count: 2,
        local_count: 2,
        local_bytes: 16,
        temp_bytes: 0,
        max_stack: 2,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![(0, 8, 0), (8, 8, 0)],
    };
    build(&[int_type(8, false)], &[], &[], &[spec], code_add(), None)
}

fn valid_abort() -> Vec<u8> {
    let spec = FnSpec {
        code_offset: 0,
        code_len: 3,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 0,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    build(&[int_type(8, false)], &[], &[], &[spec], code_abort(), None)
}

fn code_section_offset(bytes: &[u8]) -> usize {
    let entries = parse_directory(bytes).expect("valid directory");
    find_section(&entries, SectionTag::Code)
        .expect("code section")
        .offset as usize
}

fn subset_section_offset(bytes: &[u8]) -> usize {
    let entries = parse_directory(bytes).expect("valid directory");
    find_section(&entries, SectionTag::Subset)
        .expect("subset section")
        .offset as usize
}

fn sample_manifest(entry_points: Vec<u32>, proof: ProofStatus) -> ContractDeployManifestV1 {
    let (allowed_axiom_profile, axiom_manifest_hash, mir_hash) = match proof {
        ProofStatus::Unproven => (AxiomProfile::Unspecified, [0u8; 32], [0u8; 32]),
        _ => (AxiomProfile::Empty, AXIOM_MANIFEST_EMPTY_HASH_V1, [5u8; 32]),
    };
    ContractDeployManifestV1 {
        schema_version: 2,
        profile_id: alloc::string::String::from(PROFILE_ID_V1),
        rattle_commit: alloc::string::String::from("0123456789abcdef0123456789abcdef01234567"),
        mir_encoding: 1,
        abi_version: 1,
        gas_schedule_id: alloc::string::String::from(GAS_SCHEDULE_ID_V1),
        translator_version: 1,
        proof_status: proof,
        allowed_axiom_profile,
        axiom_manifest_hash,
        mir_hash,
        bytecode_hash: [7u8; 32],
        entry_points,
    }
}

#[test]
fn accepts_valid_containers() {
    let rc_bytes = valid_return_const();
    let returned = validate(&rc_bytes).expect("return const validates");
    assert_eq!(returned.function_count, 1);
    assert_eq!(returned.type_count, 1);
    assert_eq!(returned.const_count, 1);
    assert_eq!(returned.constants[0].value, 7);
    assert_eq!(returned.functions[0].max_stack, 1);
    assert_eq!(returned.function_code(0).expect("code").len(), 8);

    let add_bytes = valid_add();
    let added = validate(&add_bytes).expect("add validates");
    assert_eq!(added.functions[0].local_count, 2);
    assert_eq!(added.functions[0].param_count, 2);
    assert_eq!(added.functions[0].locals[1].offset, 8);

    let abort_bytes = valid_abort();
    let aborted = validate(&abort_bytes).expect("abort validates");
    assert_eq!(aborted.functions[0].max_stack, 0);
}

#[test]
fn rejects_bad_header_and_junk() {
    let mut bytes = valid_return_const();
    bytes[0] = 0;
    assert_eq!(validate(&bytes), Err(ErrorCode::BadMagic));

    let mut bytes = valid_return_const();
    bytes[4] = 2;
    assert_eq!(validate(&bytes), Err(ErrorCode::UnsupportedBytecodeVersion));

    let mut bytes = valid_return_const();
    bytes[6] = 2;
    assert_eq!(validate(&bytes), Err(ErrorCode::UnsupportedAbi));

    let mut bytes = valid_return_const();
    bytes[8] = b'X';
    assert_eq!(validate(&bytes), Err(ErrorCode::BadProfile));

    let mut bytes = valid_return_const();
    bytes[24] = 1;
    assert_eq!(validate(&bytes), Err(ErrorCode::MalformedContainer));

    assert_eq!(validate(&[0u8; 10]), Err(ErrorCode::MalformedContainer));

    let mut bytes = valid_return_const();
    bytes.push(0);
    assert_eq!(validate(&bytes), Err(ErrorCode::BadSectionDirectory));
}

#[test]
fn rejects_duplicate_section_tag() {
    // Change the directory entry for TYPES into a second FUNCTIONS tag.
    let mut bytes = valid_return_const();
    bytes[DIRECTORY_ENTRIES_OFFSET + DIRECTORY_ENTRY_LEN] = SectionTag::Functions.as_u16() as u8;
    bytes[DIRECTORY_ENTRIES_OFFSET + DIRECTORY_ENTRY_LEN + 1] = 0;
    assert_eq!(validate(&bytes), Err(ErrorCode::DuplicateSection));
}

#[test]
fn rejects_missing_mandatory_section() {
    let spec = return_const_spec();
    let sections: Vec<(SectionTag, Vec<u8>)> = vec![
        (SectionTag::Functions, functions_body(&[spec])),
        (SectionTag::Types, types_body(&[int_type(8, false)])),
        (SectionTag::Consts, consts_body(&[(0, 7)])),
        (SectionTag::Statics, statics_body(&[])),
        (SectionTag::Code, code_return_const(0)),
        // SUBSET deliberately omitted.
    ];
    let bytes = build_container_raw(&sections);
    assert_eq!(validate(&bytes), Err(ErrorCode::MissingSection));
}

#[test]
fn rejects_subset_violation() {
    let mut bytes = valid_return_const();
    let offset = subset_section_offset(&bytes);
    bytes[offset] = 1; // flags = threads
    assert_eq!(validate(&bytes), Err(ErrorCode::SubsetViolation));

    let mut bytes = valid_return_const();
    let offset = subset_section_offset(&bytes);
    bytes[offset + 4] = 64; // pointer_bits != 32
    assert_eq!(validate(&bytes), Err(ErrorCode::SubsetViolation));
}

#[test]
fn rejects_bad_code_and_operands() {
    // Unassigned/reserved opcode 0x0900.
    let mut bytes = valid_return_const();
    let offset = code_section_offset(&bytes);
    bytes[offset] = 0x00;
    bytes[offset + 1] = 0x09;
    assert_eq!(validate(&bytes), Err(ErrorCode::BadOpcode));

    // Local index out of range in GET_LOCAL.
    let mut code: Vec<u8> = Vec::new();
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 5);
    push_u16(&mut code, 0x0000);
    let spec = FnSpec {
        code_offset: 0,
        code_len: 8,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    let bytes = build(&[int_type(8, false)], &[], &[], &[spec], code, None);
    assert_eq!(validate(&bytes), Err(ErrorCode::BadOpcode));

    // Branch target not on an instruction boundary.
    let mut code: Vec<u8> = Vec::new();
    push_u16(&mut code, 0x0001); // JUMP
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0000); // RETURN
    let spec = FnSpec {
        code_offset: 0,
        code_len: 8,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 0,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    let bytes = build(&[int_type(8, false)], &[], &[], &[spec], code, None);
    assert_eq!(validate(&bytes), Err(ErrorCode::BadBranchTarget));

    // RETURN pops from an empty stack.
    let spec = FnSpec {
        code_offset: 0,
        code_len: 2,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    let bytes = build(
        &[int_type(8, false)],
        &[],
        &[],
        &[spec],
        vec![0x00u8, 0x00u8],
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadCode));

    // Function does not end in a terminator (falls off the end).
    let mut code: Vec<u8> = Vec::new();
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 0);
    let spec = FnSpec {
        code_offset: 0,
        code_len: 6,
        param_count: 0,
        local_count: 1,
        local_bytes: 8,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![(0, 8, 0)],
    };
    let bytes = build(&[int_type(8, false)], &[], &[], &[spec], code, None);
    assert_eq!(validate(&bytes), Err(ErrorCode::BadCode));
}

#[test]
fn rejects_bad_function_metadata() {
    // Declared max_stack does not cover the reachable depth.
    let mut spec = return_const_spec();
    spec.max_stack = 0;
    let bytes = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[],
        &[spec],
        code_return_const(0),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadFunctionTable));

    // Code slices do not cover the CODE section exactly.
    let mut spec = return_const_spec();
    spec.code_len = 6;
    let bytes = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[],
        &[spec],
        code_return_const(0),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadFunctionTable));

    // Local storage is not canonically packed (offset gap).
    let spec = FnSpec {
        code_offset: 0,
        code_len: 18,
        param_count: 2,
        local_count: 2,
        local_bytes: 24,
        temp_bytes: 0,
        max_stack: 2,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![(0, 8, 0), (16, 8, 0)],
    };
    let bytes = build(&[int_type(8, false)], &[], &[], &[spec], code_add(), None);
    assert_eq!(validate(&bytes), Err(ErrorCode::BadFunctionTable));
}

#[test]
fn rejects_bad_const_pool() {
    // u8 constant with value 256 is not canonical.
    let spec = return_const_spec();
    let bytes = build(
        &[int_type(1, false)],
        &[(0, 256)],
        &[],
        &[spec],
        code_return_const(0),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadConstPool));

    // Constant with an aggregate type.
    let bytes = build(
        &[record_type(0, 1, &[])],
        &[(0, 0)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadConstPool));
}

#[test]
fn rejects_bad_layout_and_statics() {
    // Field at offset 16 with 8-byte size exceeds the 16-byte record.
    let bytes = build(
        &[int_type(8, false), record_type(16, 8, &[(16, 0)])],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    // return_const references const 0 which does not exist -> set consts empty.
    // Use a code that just returns a local instead: keep it simple by giving
    // the record program a valid constant body is irrelevant; we only need the
    // TYPES check to fire first.
    assert_eq!(validate(&bytes), Err(ErrorCode::BadLayout));

    // Static offset 2 is not the canonical aligned offset (expected 0).
    let bytes = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[(4, 2, vec![])],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadStaticTable));

    // Non-power-of-two static alignment.
    let bytes = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[(3, 0, vec![])],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadStaticTable));
}

#[test]
fn validates_manifests() {
    let good = sample_manifest(vec![0], ProofStatus::Unproven);
    assert_eq!(validate_manifest(&good, &[7u8; 32]), Ok(()));
    assert_eq!(
        validate_manifest(&good, &[8u8; 32]),
        Err(ErrorCode::BadManifest)
    );
    assert_eq!(validate_manifest_for_program(&good, &[7u8; 32], 1), Ok(()));
    assert_eq!(
        validate_manifest_for_program(&good, &[7u8; 32], 0),
        Err(ErrorCode::BadManifest)
    );
    let out_of_range = sample_manifest(vec![3], ProofStatus::Unproven);
    assert_eq!(
        validate_manifest_for_program(&out_of_range, &[7u8; 32], 1),
        Err(ErrorCode::BadManifest)
    );
}

#[track_caller]
fn assert_bad_manifest(mutate: impl FnOnce(&mut ContractDeployManifestV1)) {
    let mut bad = sample_manifest(vec![0], ProofStatus::Unproven);
    mutate(&mut bad);
    assert_eq!(
        validate_manifest(&bad, &[7u8; 32]),
        Err(ErrorCode::BadManifest)
    );
}

#[test]
fn manifest_rejects_invalid_fields() {
    assert_bad_manifest(|m| m.schema_version = 3);
    assert_bad_manifest(|m| m.profile_id = alloc::string::String::from("other"));
    assert_bad_manifest(|m| m.gas_schedule_id = alloc::string::String::from("gas-v2"));
    assert_bad_manifest(|m| m.abi_version = 2);
    assert_bad_manifest(|m| m.translator_version = 2);
    assert_bad_manifest(|m| m.rattle_commit = alloc::string::String::from("abc"));
    assert_bad_manifest(|m| m.mir_encoding = 0);
}

#[test]
fn manifest_checks_proof_status() {
    let runtime = sample_manifest(vec![0], ProofStatus::VerifiedRuntime);
    assert_eq!(
        validate_manifest(&runtime, &[7u8; 32]),
        Err(ErrorCode::BadManifest)
    );

    let source = sample_manifest(vec![0], ProofStatus::VerifiedSource);
    assert_eq!(validate_manifest(&source, &[7u8; 32]), Ok(()));
}

#[test]
fn manifest_requires_axiom_pinning() {
    // VerifiedSource without an axiom profile/digest is rejected.
    assert_bad_manifest(|m| {
        m.proof_status = ProofStatus::VerifiedSource;
    });
    assert_bad_manifest(|m| {
        m.proof_status = ProofStatus::VerifiedSource;
        m.allowed_axiom_profile = AxiomProfile::Empty;
    });
    assert_bad_manifest(|m| {
        m.proof_status = ProofStatus::VerifiedSource;
        m.allowed_axiom_profile = AxiomProfile::Empty;
        m.axiom_manifest_hash = [9u8; 32]; // must equal the empty-list digest
    });
    // Unproven must not carry an axiom pin.
    assert_bad_manifest(|m| {
        m.allowed_axiom_profile = AxiomProfile::SyscallsV1Pure;
    });
    // Non-empty profiles accept a non-zero attested digest.
    let mut pinned = sample_manifest(vec![0], ProofStatus::VerifiedSource);
    pinned.allowed_axiom_profile = AxiomProfile::SyscallsV1Pure;
    pinned.axiom_manifest_hash = [9u8; 32];
    assert_eq!(validate_manifest(&pinned, &[7u8; 32]), Ok(()));
}

#[test]
fn manifest_rejects_duplicate_and_unsorted_entry_points() {
    for entries in [vec![0, 0], vec![1, 0]] {
        let manifest = sample_manifest(entries, ProofStatus::Unproven);
        assert_eq!(
            validate_manifest_for_program(&manifest, &[7u8; 32], 2),
            Err(ErrorCode::BadManifest)
        );
    }

    // Bypass encode's field validation to exercise the embedded-manifest path.
    let mut raw = sample_manifest(vec![0, 1], ProofStatus::Unproven)
        .encode()
        .expect("valid manifest");
    let last = raw.len() - 4;
    raw[last..].copy_from_slice(&0u32.to_le_bytes());
    let embedded = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        Some(raw),
    );
    assert_eq!(validate(&embedded).unwrap_err(), ErrorCode::BadManifest);
}

#[test]
fn manifest_free_install_rejects_embedded_manifest() {
    let base = valid_return_const();
    assert!(validate_manifest_free(&base).is_ok());
    let manifest = sample_manifest(vec![0], ProofStatus::Unproven)
        .encode()
        .expect("encodes");
    let embedded = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        Some(manifest),
    );
    assert!(validate(&embedded).is_ok());
    assert_eq!(
        validate_manifest_free(&embedded).unwrap_err(),
        ErrorCode::BadManifest
    );
}

#[test]
fn embedded_manifest_round_trip_and_canonical_hash() {
    let base = valid_return_const();
    let manifest = sample_manifest(vec![0], ProofStatus::Unproven);
    let manifest_bytes = manifest.encode().expect("encodes");
    let embedded = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        Some(manifest_bytes),
    );
    // Container with an embedded manifest still validates structurally.
    let program = validate(&embedded).expect("embedded manifest validates");
    assert_eq!(program.manifest, Some(manifest));

    // The manifest's bytecode_hash commits to the container without MANIFEST.
    let (prefix, payload) = canonical_hash_parts(&embedded).expect("canonical parts");
    assert_eq!(prefix.len(), CANONICAL_HASH_PREFIX_LEN);
    assert_eq!(prefix.len(), 104);
    // The payload is borrowed from the input, not copied.
    let input_start = embedded.as_ptr() as usize;
    let payload_start = payload.as_ptr() as usize;
    assert!(payload_start >= input_start && payload_start < input_start + embedded.len());
    let mut canonical = Vec::from(prefix);
    canonical.extend_from_slice(payload);
    assert_eq!(canonical, base);
    let oversize =
        vec![
            0u8;
            vm_spec::limits::ResourceLimits::default_limits().max_bytecode_bytes as usize + 1
        ];
    assert_eq!(
        canonical_hash_parts(&oversize).unwrap_err(),
        ErrorCode::MalformedContainer
    );
    let (base_prefix, base_payload) = canonical_hash_parts(&base).expect("canonical parts");
    assert_eq!(base_prefix.len(), CANONICAL_HASH_PREFIX_LEN);
    let mut roundtrip = Vec::from(base_prefix);
    roundtrip.extend_from_slice(base_payload);
    assert_eq!(roundtrip, base);

    // Manifest entry point out of range is caught at validation.
    let bad_manifest = sample_manifest(vec![4], ProofStatus::Unproven);
    let bad_embedded = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        Some(bad_manifest.encode().expect("encodes")),
    );
    assert_eq!(validate(&bad_embedded), Err(ErrorCode::BadManifest));
}

#[test]
fn exports_table_is_mandatory_and_validated() {
    let spec = return_const_spec();
    let sections: Vec<(SectionTag, Vec<u8>)> = vec![
        (
            SectionTag::Functions,
            functions_body(core::slice::from_ref(&spec)),
        ),
        (SectionTag::Types, types_body(&[int_type(8, false)])),
        (SectionTag::Consts, consts_body(&[(0, 7)])),
        (SectionTag::Statics, statics_body(&[])),
        (SectionTag::Code, code_return_const(0)),
        (SectionTag::Subset, valid_subset()),
    ];
    assert_eq!(
        validate(&build_container_raw(&sections)),
        Err(ErrorCode::MissingSection)
    );

    let legal = build(
        &[int_type(8, false)],
        &[(0, 7)],
        &[],
        &[spec],
        code_return_const(0),
        None,
    );
    let exports_offset = {
        let entries = parse_directory(&legal).expect("directory");
        find_section(&entries, SectionTag::Exports)
            .expect("exports")
            .offset as usize
    };
    let mut bad = legal.clone();
    bad.push(0);
    assert_eq!(validate(&bad), Err(ErrorCode::BadSectionDirectory));
    // Framing must match the count exactly.
    let mut bad = legal.clone();
    bad[exports_offset] = 2;
    assert_eq!(validate(&bad), Err(ErrorCode::MalformedContainer));
    // Out-of-range function index.
    let mut bad = legal.clone();
    bad[exports_offset + 8] = 1;
    assert_eq!(validate(&bad), Err(ErrorCode::BadFunctionTable));
    // Unknown flag bit (bit 2).
    let mut bad = legal.clone();
    bad[exports_offset + 12] = 4;
    assert_eq!(validate(&bad), Err(ErrorCode::BadFunctionTable));
}

#[test]
fn enum_tags_accept_tagless_and_eight_byte_discriminants() {
    fn enum_entry(
        size: u32,
        align: u32,
        tag_offset: u32,
        tag_size: u8,
        variants: &[(u64, Vec<(u32, u32)>)],
    ) -> Vec<u8> {
        let mut entry = vec![TypeKind::Enum.as_u8(), 0];
        push_u32(&mut entry, size);
        push_u32(&mut entry, align);
        push_u32(&mut entry, tag_offset);
        entry.push(tag_size);
        push_u32(&mut entry, variants.len() as u32);
        for (disc, fields) in variants {
            push_u64(&mut entry, *disc);
            push_u32(&mut entry, fields.len() as u32);
            for (off, ty) in fields {
                push_u32(&mut entry, *off);
                push_u32(&mut entry, *ty);
            }
        }
        entry
    }
    let ok = enum_entry(16, 8, 0, 8, &[((1u64 << 40) + 3, Vec::new())]);
    let bytes = build(
        &[int_type(8, false), ok],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    assert!(validate(&bytes).is_ok());

    let tagless = enum_entry(0, 1, 0, 0, &[]);
    let bytes = build(
        &[int_type(8, false), tagless],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    assert!(validate(&bytes).is_ok());

    let oversized = enum_entry(8, 4, 0, 1, &[(256, Vec::new())]);
    let bytes = build(
        &[int_type(8, false), oversized],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadLayout));

    let two_tagless = enum_entry(0, 1, 0, 0, &[(0, Vec::new()), (1, Vec::new())]);
    let bytes = build(
        &[int_type(8, false), two_tagless],
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadLayout));
}

#[test]
fn type_depth_cap_is_enforced() {
    fn nested_records(count: u32) -> Vec<Vec<u8>> {
        let mut entries = vec![int_type(8, false)];
        for i in 1..=count {
            entries.push(record_type(8, 8, &[(0, i - 1)]));
        }
        entries
    }
    let ok_types = nested_records(63);
    let bytes = build(
        &ok_types,
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    assert!(validate(&bytes).is_ok());
    let deep_types = nested_records(64);
    let bytes = build(
        &deep_types,
        &[(0, 7)],
        &[],
        &[return_const_spec()],
        code_return_const(0),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadLayout));
}

#[test]
fn trailing_zero_sized_field_at_offset_size_is_valid() {
    let mut unit = vec![TypeKind::Unit.as_u8(), 0];
    push_u32(&mut unit, 0);
    push_u32(&mut unit, 1);
    let record = record_type(8, 8, &[(0, 1), (8, 0)]);
    let spec = FnSpec {
        code_offset: 0,
        code_len: 8,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 1,
        locals: vec![],
    };
    let bytes = build(
        &[unit, int_type(8, false), record],
        &[(1, 0)],
        &[],
        &[spec],
        code_return_const(0),
        None,
    );
    assert!(validate(&bytes).is_ok());
}

#[test]
fn validator_enforces_storage_lifo_balance_and_depth() {
    let mut ref_ty = vec![TypeKind::Ref.as_u8(), 0];
    push_u32(&mut ref_ty, 4);
    push_u32(&mut ref_ty, 4);
    let int_ty = int_type(8, false);
    let types = [ref_ty, int_ty];

    // ALLOC_STORAGE ty=1, local=0; FREE_STORAGE; PUSH_CONST 0; RETURN
    let mut balanced = Vec::new();
    push_u16(&mut balanced, 0x0304);
    push_u32(&mut balanced, 1);
    push_u32(&mut balanced, 0);
    push_u16(&mut balanced, 0x0305);
    push_u16(&mut balanced, 0x0100);
    push_u32(&mut balanced, 0);
    push_u16(&mut balanced, 0x0000);
    let spec = FnSpec {
        code_offset: 0,
        code_len: balanced.len() as u32,
        param_count: 0,
        local_count: 1,
        local_bytes: 8,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 1,
        return_ty: 1,
        locals: vec![(0, 8, 0)],
    };
    let bytes = build(&types, &[(1, 0)], &[], &[spec], balanced, None);
    assert!(validate(&bytes).is_ok());

    // FREE_STORAGE without a matching allocation is a LIFO underflow.
    let mut underflow = Vec::new();
    push_u16(&mut underflow, 0x0305);
    push_u16(&mut underflow, 0x0100);
    push_u32(&mut underflow, 0);
    push_u16(&mut underflow, 0x0000);
    let spec = FnSpec {
        code_offset: 0,
        code_len: underflow.len() as u32,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 1,
        locals: vec![],
    };
    let bytes = build(&types, &[(1, 0)], &[], &[spec], underflow, None);
    assert_eq!(validate(&bytes), Err(ErrorCode::BadCode));

    // Two live blocks need max_storage_depth >= 2.
    let mut nested = Vec::new();
    push_u16(&mut nested, 0x0304);
    push_u32(&mut nested, 1);
    push_u32(&mut nested, 0);
    push_u16(&mut nested, 0x0304);
    push_u32(&mut nested, 1);
    push_u32(&mut nested, 0);
    push_u16(&mut nested, 0x0305);
    push_u16(&mut nested, 0x0305);
    push_u16(&mut nested, 0x0100);
    push_u32(&mut nested, 0);
    push_u16(&mut nested, 0x0000);
    let spec_one = FnSpec {
        code_offset: 0,
        code_len: nested.len() as u32,
        param_count: 0,
        local_count: 1,
        local_bytes: 8,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 1,
        return_ty: 1,
        locals: vec![(0, 8, 0)],
    };
    let bytes = build(
        &types,
        &[(1, 0)],
        &[],
        core::slice::from_ref(&spec_one),
        nested.clone(),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadFunctionTable));
    let spec_two = FnSpec {
        max_storage_depth: 2,
        ..spec_one
    };
    let bytes = build(&types, &[(1, 0)], &[], &[spec_two], nested, None);
    assert!(validate(&bytes).is_ok());
}
#[test]
fn typed_stack_rejects_scalar_ref_as_aggregate_pointer() {
    let types = vec![int_type(8, false), ref_type(), record_type(8, 8, &[(0, 0)])];
    let mut code = Vec::new();
    push_u16(&mut code, 0x0200); // GET_LOCAL 0 (Ref)
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0201); // SET_LOCAL 1 (Record)
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0007); // UNREACHABLE
    let spec = FnSpec {
        code_offset: 0,
        code_len: code.len() as u32,
        param_count: 0,
        local_count: 2,
        local_bytes: 16,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![(0, 8, 1), (8, 8, 2)],
    };
    let bytes = build(
        &types,
        &[],
        &[],
        core::slice::from_ref(&spec),
        code.clone(),
        None,
    );
    assert_eq!(validate(&bytes), Err(ErrorCode::BadCode));

    // BIT_CAST Ref->Ref cannot launder a scalar pointer into an AggPtr.
    let mut cast_code = Vec::new();
    push_u16(&mut cast_code, 0x0200);
    push_u32(&mut cast_code, 0);
    push_u16(&mut cast_code, 0x0503); // BIT_CAST Ref -> Ref
    push_u32(&mut cast_code, 1);
    push_u32(&mut cast_code, 1);
    push_u16(&mut cast_code, 0x0201);
    push_u32(&mut cast_code, 1);
    push_u16(&mut cast_code, 0x0007);
    let cast_spec = FnSpec {
        code_len: cast_code.len() as u32,
        ..spec
    };
    let bytes = build(&types, &[], &[], &[cast_spec], cast_code, None);
    assert_eq!(validate(&bytes), Err(ErrorCode::BadCode));

    // Aggregate-local copy with matching Agg type is accepted.
    let mut ok_code = Vec::new();
    push_u16(&mut ok_code, 0x0200);
    push_u32(&mut ok_code, 0);
    push_u16(&mut ok_code, 0x0201);
    push_u32(&mut ok_code, 0);
    push_u16(&mut ok_code, 0x0007);
    let ok_spec = FnSpec {
        code_offset: 0,
        code_len: ok_code.len() as u32,
        param_count: 0,
        local_count: 1,
        local_bytes: 8,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![(0, 8, 2)],
    };
    let bytes = build(&types, &[], &[], &[ok_spec], ok_code, None);
    assert!(validate(&bytes).is_ok());
}

#[test]
fn typed_stack_checks_locals_returns_casts_and_switches() {
    let bool_ty = scalar_type(TypeKind::Bool, 1, false);
    let int8 = int_type(8, false);
    let int16 = int_type(2, false);

    // Bool return accepts a Bool const, rejects an Int const.
    let code = code_return_const(0);
    let mut spec = return_const_spec();
    spec.code_len = code.len() as u32;
    let ok = build(
        core::slice::from_ref(&bool_ty),
        &[(0, 1)],
        &[],
        &[spec.clone()],
        code.clone(),
        None,
    );
    assert!(validate(&ok).is_ok());
    let bad = build(
        &[bool_ty.clone(), int8.clone()],
        &[(1, 1)],
        &[],
        &[spec.clone()],
        code.clone(),
        None,
    );
    assert_eq!(validate(&bad), Err(ErrorCode::BadCode));

    // Bool constants must be canonical (2 is rejected at CONSTS parse).
    let bad_const = build(
        core::slice::from_ref(&bool_ty),
        &[(0, 2)],
        &[],
        &[spec.clone()],
        code.clone(),
        None,
    );
    assert_eq!(validate(&bad_const), Err(ErrorCode::BadConstPool));

    // SET_LOCAL requires the exact local scalar type.
    let mut local_code = Vec::new();
    push_u16(&mut local_code, 0x0100);
    push_u32(&mut local_code, 0);
    push_u16(&mut local_code, 0x0201);
    push_u32(&mut local_code, 0);
    push_u16(&mut local_code, 0x0007);
    let mut local_spec = return_const_spec();
    local_spec.code_len = local_code.len() as u32;
    local_spec.local_count = 1;
    local_spec.local_bytes = 8;
    local_spec.locals = vec![(0, 8, 0)];
    let ok_local = build(
        &[int8.clone(), int16.clone()],
        &[(0, 7)],
        &[],
        &[local_spec.clone()],
        local_code.clone(),
        None,
    );
    assert!(validate(&ok_local).is_ok());
    let bad_local = build(
        &[int8.clone(), int16.clone()],
        &[(1, 7)],
        &[],
        &[local_spec],
        local_code,
        None,
    );
    assert_eq!(validate(&bad_local), Err(ErrorCode::BadCode));

    // CAST Bool -> Int narrows the type; SET_LOCAL into a narrower local fails.
    let mut cast_code = Vec::new();
    push_u16(&mut cast_code, 0x0100);
    push_u32(&mut cast_code, 0);
    push_u16(&mut cast_code, 0x0500); // CAST
    push_u32(&mut cast_code, 2);
    push_u32(&mut cast_code, 1); // to int16
    push_u16(&mut cast_code, 0x0201);
    push_u32(&mut cast_code, 0); // local0 is int8
    push_u16(&mut cast_code, 0x0007);
    let mut cast_spec = return_const_spec();
    cast_spec.code_len = cast_code.len() as u32;
    cast_spec.local_count = 1;
    cast_spec.local_bytes = 8;
    cast_spec.locals = vec![(0, 8, 0)];
    let cast_types = vec![int8.clone(), int16.clone(), bool_ty.clone()];
    let bad_cast = build(
        &cast_types,
        &[(2, 1)],
        &[],
        &[cast_spec],
        cast_code.clone(),
        None,
    );
    assert_eq!(validate(&bad_cast), Err(ErrorCode::BadCode));
    let mut ok_cast = cast_code;
    ok_cast[12..16].copy_from_slice(&0u32.to_le_bytes()); // to_ty = int8
    let mut ok_cast_spec = return_const_spec();
    ok_cast_spec.code_len = ok_cast.len() as u32;
    ok_cast_spec.local_count = 1;
    ok_cast_spec.local_bytes = 8;
    ok_cast_spec.locals = vec![(0, 8, 0)];
    let ok_cast_bytes = build(&cast_types, &[(2, 1)], &[], &[ok_cast_spec], ok_cast, None);
    assert!(validate(&ok_cast_bytes).is_ok());

    // SWITCH scrutinee must be integer-like; Ref is rejected.
    let mut switch_code = Vec::new();
    push_u16(&mut switch_code, 0x0100);
    push_u32(&mut switch_code, 0);
    push_u16(&mut switch_code, 0x0003);
    push_u16(&mut switch_code, 0);
    push_u32(&mut switch_code, 14);
    push_u16(&mut switch_code, 0x0007);
    let mut switch_spec = return_const_spec();
    switch_spec.code_len = switch_code.len() as u32;
    switch_spec.max_stack = 1;
    let mut bad_switch_spec = switch_spec.clone();
    bad_switch_spec.return_ty = 1;
    let bad_switch = build(
        &[ref_type(), int8.clone()],
        &[(0, 0)],
        &[],
        &[bad_switch_spec],
        switch_code.clone(),
        None,
    );
    assert_eq!(validate(&bad_switch), Err(ErrorCode::BadCode));
    let ok_switch = build(
        &[int8.clone(), ref_type()],
        &[(0, 0)],
        &[],
        &[switch_spec],
        switch_code,
        None,
    );
    assert!(validate(&ok_switch).is_ok());
}

#[test]
fn typed_stack_checks_call_arguments_and_returns() {
    let int8 = int_type(8, false);
    let int16 = int_type(2, false);
    let mut f0 = Vec::new();
    push_u16(&mut f0, 0x0100);
    push_u32(&mut f0, 0);
    push_u16(&mut f0, 0x0700);
    push_u32(&mut f0, 1);
    push_u16(&mut f0, 0x0000);
    let f0_len = f0.len() as u32;
    let mut f1 = Vec::new();
    push_u16(&mut f1, 0x0200);
    push_u32(&mut f1, 0);
    push_u16(&mut f1, 0x0000);
    let f1_len = f1.len() as u32;
    let code = [f0.clone(), f1.clone()].concat();
    let callee = FnSpec {
        code_offset: f0_len,
        code_len: f1_len,
        param_count: 1,
        local_count: 1,
        local_bytes: 8,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![(0, 8, 0)],
    };
    let caller = FnSpec {
        code_offset: 0,
        code_len: f0_len,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    let ok = build(
        &[int8.clone(), int16.clone()],
        &[(0, 7)],
        &[],
        &[caller.clone(), callee.clone()],
        code.clone(),
        None,
    );
    assert!(validate(&ok).is_ok());

    // Wrong argument type (int16 pushed for int8 parameter).
    let bad_arg = build(
        &[int8.clone(), int16.clone()],
        &[(1, 7)],
        &[],
        &[caller.clone(), callee.clone()],
        code.clone(),
        None,
    );
    assert_eq!(validate(&bad_arg), Err(ErrorCode::BadCode));

    // Callee returns int16, caller expects/returns int8.
    let mut callee16 = callee.clone();
    callee16.return_ty = 1;
    callee16.locals = vec![(0, 8, 1)];
    let bad_ret = build(
        &[int8.clone(), int16.clone()],
        &[(0, 7)],
        &[],
        &[caller, callee16],
        code,
        None,
    );
    assert_eq!(validate(&bad_ret), Err(ErrorCode::BadCode));
}

#[test]
fn typed_stack_checks_branch_join_types() {
    let int8 = int_type(8, false);
    let int16 = int_type(2, false);
    let bool_ty = scalar_type(TypeKind::Bool, 1, false);
    let mut code = Vec::new();
    push_u16(&mut code, 0x0100); // Bool const
    push_u32(&mut code, 2);
    push_u16(&mut code, 0x0002); // JUMP_IF_ZERO target 24
    push_u32(&mut code, 24);
    push_u16(&mut code, 0x0100); // int8 const
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0001); // JUMP target 30
    push_u32(&mut code, 30);
    push_u16(&mut code, 0x0100); // int16 const
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0102); // POP
    push_u16(&mut code, 0x0007); // UNREACHABLE
    let mut spec = return_const_spec();
    spec.code_len = code.len() as u32;
    spec.max_stack = 1;
    let bad = build(
        &[int8.clone(), int16.clone(), bool_ty.clone()],
        &[(0, 1), (1, 2), (2, 1)],
        &[],
        &[spec.clone()],
        code.clone(),
        None,
    );
    assert_eq!(validate(&bad), Err(ErrorCode::BadCode));

    // Same type on both arms validates.
    let mut good = code;
    good[26..30].copy_from_slice(&0u32.to_le_bytes()); // int8 const index
    let ok = build(
        &[int8, int16, bool_ty],
        &[(0, 1), (1, 2), (2, 1)],
        &[],
        &[spec],
        good,
        None,
    );
    assert!(validate(&ok).is_ok());
}

#[test]
fn typed_stack_checks_store_construct_and_extract_types() {
    let int8 = int_type(8, false);
    let int16 = int_type(2, false);
    let record = record_type(8, 8, &[(0, 0)]);
    let mut code = Vec::new();
    push_u16(&mut code, 0x0100);
    push_u32(&mut code, 1); // int16 const
    push_u16(&mut code, 0x0301); // STORE place (ptr const2 Ref, ty int8)
    code.push(1);
    push_u32(&mut code, 2);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0);
    push_u16(&mut code, 0x0007);
    let mut spec = return_const_spec();
    spec.code_len = code.len() as u32;
    spec.max_stack = 1;
    let types = vec![int8.clone(), int16.clone(), record.clone(), ref_type()];
    let bad_store = build(
        &types,
        &[(0, 7), (1, 7), (3, 0)],
        &[],
        &[spec.clone()],
        code.clone(),
        None,
    );
    assert_eq!(validate(&bad_store), Err(ErrorCode::BadCode));
    let mut ok_store = code;
    ok_store[2..6].copy_from_slice(&0u32.to_le_bytes()); // int8 const
    let ok_store_bytes = build(
        &types,
        &[(0, 7), (1, 7), (3, 0)],
        &[],
        &[spec.clone()],
        ok_store,
        None,
    );
    assert!(validate(&ok_store_bytes).is_ok());

    // CONSTRUCT field type must match.
    let mut construct = Vec::new();
    push_u16(&mut construct, 0x0100);
    push_u32(&mut construct, 0);
    push_u16(&mut construct, 0x0600);
    push_u32(&mut construct, 2);
    push_u32(&mut construct, 0);
    push_u16(&mut construct, 0x0007);
    let mut cspec = return_const_spec();
    cspec.code_len = construct.len() as u32;
    cspec.max_stack = 1;
    cspec.temp_bytes = 8;
    let bad_construct = build(
        &types,
        &[(0, 7), (1, 7)],
        &[],
        &[cspec.clone()],
        construct.clone(),
        None,
    );
    assert!(validate(&bad_construct).is_ok());
    construct[6..10].copy_from_slice(&1u32.to_le_bytes());
    let bad_construct = build(
        &types,
        &[(0, 7), (1, 7)],
        &[],
        &[cspec.clone()],
        construct.clone(),
        None,
    );
    assert_eq!(validate(&bad_construct), Err(ErrorCode::BadCode));
    construct[6..10].copy_from_slice(&0u32.to_le_bytes());
    let ok_construct = build(&types, &[(0, 7), (1, 7)], &[], &[cspec], construct, None);
    assert!(validate(&ok_construct).is_ok());

    // EXTRACT aggregate operand must be Agg(record), not Ref.
    let mut extract = Vec::new();
    push_u16(&mut extract, 0x0200);
    push_u32(&mut extract, 0);
    push_u16(&mut extract, 0x0601);
    push_u32(&mut extract, 2);
    push_u32(&mut extract, 0);
    push_u32(&mut extract, 0);
    push_u16(&mut extract, 0x0007);
    let mut espec = return_const_spec();
    espec.code_len = extract.len() as u32;
    espec.max_stack = 1;
    espec.local_count = 1;
    espec.local_bytes = 8;
    espec.locals = vec![(0, 8, 3)]; // Ref local, not aggregate
    let bad_extract = build(&types, &[], &[], &[espec.clone()], extract.clone(), None);
    assert_eq!(validate(&bad_extract), Err(ErrorCode::BadCode));
    let mut ok_extract_spec = espec;
    ok_extract_spec.locals = vec![(0, 8, 2)];
    let ok_extract = build(&types, &[], &[], &[ok_extract_spec], extract, None);
    assert!(validate(&ok_extract).is_ok());
}

#[test]
fn rejects_branch_targets_equal_to_code_len() {
    // JUMP target == code_len.
    let mut jump = Vec::new();
    push_u16(&mut jump, vm_spec::opcodes::Opcode::Jump.to_u16());
    push_u32(&mut jump, 8);
    push_u16(&mut jump, vm_spec::opcodes::Opcode::Return.to_u16());
    let jump_spec = FnSpec {
        code_offset: 0,
        code_len: 8,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 0,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    let jump_bytes = build(&[int_type(8, false)], &[], &[], &[jump_spec], jump, None);
    assert_eq!(validate(&jump_bytes), Err(ErrorCode::BadBranchTarget));

    // JUMP_IF_ZERO target == code_len.
    let mut branch = Vec::new();
    push_u16(&mut branch, vm_spec::opcodes::Opcode::PushConst.to_u16());
    push_u32(&mut branch, 0);
    push_u16(&mut branch, vm_spec::opcodes::Opcode::JumpIfZero.to_u16());
    push_u32(&mut branch, 14);
    push_u16(&mut branch, vm_spec::opcodes::Opcode::Return.to_u16());
    let branch_spec = FnSpec {
        code_offset: 0,
        code_len: 14,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 2,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    let branch_bytes = build(
        &[int_type(8, false)],
        &[(0, 0)],
        &[],
        &[branch_spec],
        branch,
        None,
    );
    assert_eq!(validate(&branch_bytes), Err(ErrorCode::BadBranchTarget));

    // SWITCH otherwise target == code_len.
    let mut switch = Vec::new();
    push_u16(&mut switch, vm_spec::opcodes::Opcode::PushConst.to_u16());
    push_u32(&mut switch, 0);
    push_u16(&mut switch, vm_spec::opcodes::Opcode::Switch.to_u16());
    push_u16(&mut switch, 0);
    push_u32(&mut switch, 16);
    push_u16(&mut switch, vm_spec::opcodes::Opcode::Return.to_u16());
    let switch_spec = FnSpec {
        code_offset: 0,
        code_len: 16,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 2,
        max_storage_depth: 0,
        return_ty: 0,
        locals: vec![],
    };
    let switch_bytes = build(
        &[int_type(8, false)],
        &[(0, 0)],
        &[],
        &[switch_spec],
        switch,
        None,
    );
    assert_eq!(validate(&switch_bytes), Err(ErrorCode::BadBranchTarget));
}
