//! Deterministic mutated-valid-bytecode regression suite for the validator.
//!
//! Every case starts from a validated conformance seed and applies a single
//! deterministic mutation that must be rejected with a structured ErrorCode,
//! never accepted and never panic.

use std::panic::{catch_unwind, AssertUnwindSafe};

use vm_conformance::corpus::vectors_v1;
use vm_interp::validate_bytecode;
use vm_spec::bytecode::{
    SectionTag, DIRECTORY_ENTRIES_OFFSET, DIRECTORY_ENTRY_LEN, HEADER_LEN, SUBSET_FLAG_ATOMICS,
    SUBSET_FLAG_BULK, SUBSET_FLAG_FLOATS, SUBSET_FLAG_INT128, SUBSET_FLAG_THREADS,
    SUBSET_FLAG_VECTORS,
};

const TAG_FUNCTIONS: u16 = SectionTag::Functions.as_u16();
const TAG_TYPES: u16 = SectionTag::Types.as_u16();
const TAG_CONSTS: u16 = SectionTag::Consts.as_u16();
const TAG_STATICS: u16 = SectionTag::Statics.as_u16();
const TAG_CODE: u16 = SectionTag::Code.as_u16();
const TAG_SUBSET: u16 = SectionTag::Subset.as_u16();
const TAG_EXPORTS: u16 = SectionTag::Exports.as_u16();

struct MutationCase {
    name: String,
    bytes: Vec<u8>,
}

fn seed(name: &str) -> Vec<u8> {
    vectors_v1()
        .into_iter()
        .find(|vector| vector.name == name)
        .unwrap_or_else(|| panic!("missing conformance seed {name}"))
        .bytecode
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn section_range(bytes: &[u8], tag: u16) -> Option<(usize, usize)> {
    if bytes.len() < HEADER_LEN + 4 {
        return None;
    }
    let count = read_u32(bytes, HEADER_LEN) as usize;
    for index in 0..count {
        let entry = DIRECTORY_ENTRIES_OFFSET + index * DIRECTORY_ENTRY_LEN;
        if entry + DIRECTORY_ENTRY_LEN > bytes.len() {
            return None;
        }
        if read_u16(bytes, entry) == tag {
            return Some((
                read_u32(bytes, entry + 2) as usize,
                read_u32(bytes, entry + 6) as usize,
            ));
        }
    }
    None
}

fn section(bytes: &[u8], tag: u16) -> (usize, usize) {
    section_range(bytes, tag).expect("seed lacks required section")
}

fn directory_entry(bytes: &[u8], tag: u16) -> usize {
    let count = read_u32(bytes, HEADER_LEN) as usize;
    for index in 0..count {
        let entry = DIRECTORY_ENTRIES_OFFSET + index * DIRECTORY_ENTRY_LEN;
        if read_u16(bytes, entry) == tag {
            return entry;
        }
    }
    panic!("seed lacks directory entry for tag {tag}");
}

fn push_case(
    cases: &mut Vec<MutationCase>,
    seed: &[u8],
    name: impl Into<String>,
    mutate: impl FnOnce(&mut Vec<u8>),
) {
    let name = name.into();
    let mut bytes = seed.to_vec();
    mutate(&mut bytes);
    assert_ne!(
        bytes.as_slice(),
        seed,
        "mutation {name} must change the seed bytes"
    );
    cases.push(MutationCase { name, bytes });
}

fn assert_rejected(seed_name: &str, cases: &[MutationCase]) {
    for case in cases {
        let context = format!("{seed_name}:{}", case.name);
        let outcome = catch_unwind(AssertUnwindSafe(|| validate_bytecode(&case.bytes)));
        match outcome {
            Ok(Ok(_)) => panic!("validator accepted mutation {context}"),
            Ok(Err(code)) => assert_ne!(
                code.as_u32(),
                0,
                "validator returned a zero structured error for {context}"
            ),
            Err(_) => panic!("validator panicked on mutation {context}"),
        }
    }
}

#[test]
fn rejects_header_and_directory_mutations() {
    let seed = seed("return_const_7");
    let (code_off, _) = section(&seed, TAG_CODE);
    let mut cases = Vec::new();

    push_case(&mut cases, &seed, "header.empty", |b| b.clear());
    push_case(&mut cases, &seed, "header.truncated_3_bytes", |b| {
        b.truncate(3)
    });
    push_case(&mut cases, &seed, "header.truncated_missing_last", |b| {
        b.truncate(HEADER_LEN - 1)
    });
    push_case(&mut cases, &seed, "header.bad_magic", |b| b[0] ^= 0x01);
    push_case(&mut cases, &seed, "header.bytecode_version_2", |b| {
        write_u16(b, 4, 2)
    });
    push_case(&mut cases, &seed, "header.abi_version_2", |b| {
        write_u16(b, 6, 2)
    });
    push_case(&mut cases, &seed, "header.profile_id_corrupted", |b| {
        b[8] = 0xFF
    });
    push_case(&mut cases, &seed, "header.flags_reserved_nonzero", |b| {
        write_u32(b, 24, 1)
    });
    push_case(&mut cases, &seed, "directory.section_count_zero", |b| {
        write_u32(b, HEADER_LEN, 0)
    });
    push_case(&mut cases, &seed, "directory.section_count_nine", |b| {
        write_u32(b, HEADER_LEN, 9)
    });
    push_case(&mut cases, &seed, "directory.truncated_entry", |b| {
        b.truncate(DIRECTORY_ENTRIES_OFFSET + 5)
    });
    push_case(&mut cases, &seed, "directory.unknown_tag", |b| {
        write_u16(b, DIRECTORY_ENTRIES_OFFSET, 0x0009)
    });
    push_case(&mut cases, &seed, "directory.duplicate_tag", |b| {
        let first = read_u16(b, DIRECTORY_ENTRIES_OFFSET);
        write_u16(b, DIRECTORY_ENTRIES_OFFSET + DIRECTORY_ENTRY_LEN, first);
    });
    push_case(&mut cases, &seed, "directory.unsorted_tags", |b| {
        let first = read_u16(b, DIRECTORY_ENTRIES_OFFSET);
        let second = read_u16(b, DIRECTORY_ENTRIES_OFFSET + DIRECTORY_ENTRY_LEN);
        write_u16(b, DIRECTORY_ENTRIES_OFFSET, second);
        write_u16(b, DIRECTORY_ENTRIES_OFFSET + DIRECTORY_ENTRY_LEN, first);
    });
    push_case(&mut cases, &seed, "directory.offset_unaligned", |b| {
        let offset = read_u32(b, DIRECTORY_ENTRIES_OFFSET + 2);
        write_u32(b, DIRECTORY_ENTRIES_OFFSET + 2, offset + 1);
    });
    push_case(&mut cases, &seed, "directory.offset_past_end", |b| {
        let end = b.len() as u32 + 1;
        write_u32(b, DIRECTORY_ENTRIES_OFFSET + 2, end);
    });
    push_case(&mut cases, &seed, "directory.len_overflow", |b| {
        write_u32(b, DIRECTORY_ENTRIES_OFFSET + 6, u32::MAX)
    });
    push_case(&mut cases, &seed, "container.trailing_byte", |b| b.push(0));
    push_case(&mut cases, &seed, "container.truncated_mid", |b| {
        let half = b.len() / 2;
        b.truncate(half)
    });
    push_case(&mut cases, &seed, "container.drop_last_byte", |b| {
        b.pop();
    });
    push_case(&mut cases, &seed, "container.insert_code_byte", |b| {
        b.insert(code_off + 1, 0)
    });
    push_case(&mut cases, &seed, "container.remove_code_byte", |b| {
        b.remove(code_off);
    });

    assert_eq!(cases.len(), 22);
    assert_rejected("return_const_7", &cases);
}

#[test]
fn rejects_subset_violations() {
    let seed = seed("return_const_7");
    let (subset_off, subset_len) = section(&seed, TAG_SUBSET);
    assert_eq!(subset_len, 16);
    let subset_entry = directory_entry(&seed, TAG_SUBSET);
    let mut cases = Vec::new();

    for (name, flag) in [
        ("subset.flags_threads", SUBSET_FLAG_THREADS),
        ("subset.flags_atomics", SUBSET_FLAG_ATOMICS),
        ("subset.flags_floats", SUBSET_FLAG_FLOATS),
        ("subset.flags_vectors", SUBSET_FLAG_VECTORS),
        ("subset.flags_int128", SUBSET_FLAG_INT128),
        ("subset.flags_bulk", SUBSET_FLAG_BULK),
    ] {
        push_case(&mut cases, &seed, name, move |b| {
            write_u32(b, subset_off, flag)
        });
    }
    push_case(&mut cases, &seed, "subset.flags_unknown", |b| {
        write_u32(b, subset_off, 1 << 31)
    });
    push_case(&mut cases, &seed, "subset.pointer_bits_64", |b| {
        write_u32(b, subset_off + 4, 64)
    });
    push_case(&mut cases, &seed, "subset.page_size_4096", |b| {
        write_u32(b, subset_off + 8, 4096)
    });
    push_case(&mut cases, &seed, "subset.reserved_nonzero", |b| {
        write_u32(b, subset_off + 12, 1)
    });
    push_case(&mut cases, &seed, "subset.len_short", |b| {
        write_u32(b, subset_entry + 6, subset_len as u32 - 1)
    });
    push_case(&mut cases, &seed, "subset.len_long", |b| {
        write_u32(b, subset_entry + 6, subset_len as u32 + 1)
    });

    assert_eq!(cases.len(), 12);
    assert_rejected("return_const_7", &cases);
}

#[test]
fn rejects_instruction_and_index_violations() {
    let seed = seed("return_const_7");
    let (functions_off, functions_len) = section(&seed, TAG_FUNCTIONS);
    let (types_off, types_len) = section(&seed, TAG_TYPES);
    let (consts_off, consts_len) = section(&seed, TAG_CONSTS);
    let (statics_off, statics_len) = section(&seed, TAG_STATICS);
    let (code_off, code_len) = section(&seed, TAG_CODE);
    let (exports_off, exports_len) = section(&seed, TAG_EXPORTS);
    let functions_entry = directory_entry(&seed, TAG_FUNCTIONS);
    let types_entry = directory_entry(&seed, TAG_TYPES);
    let consts_entry = directory_entry(&seed, TAG_CONSTS);
    let statics_entry = directory_entry(&seed, TAG_STATICS);
    let code_entry = directory_entry(&seed, TAG_CODE);
    let exports_entry = directory_entry(&seed, TAG_EXPORTS);
    let const_count = read_u32(&seed, consts_off);
    let function_count = read_u32(&seed, functions_off);
    let mut cases = Vec::new();

    for (name, opcode) in [
        ("opcode.unassigned_0008", 0x0008u16),
        ("opcode.reserved_0900", 0x0900u16),
        ("opcode.unknown_ffff", 0xFFFFu16),
    ] {
        push_case(&mut cases, &seed, name, move |b| {
            write_u16(b, code_off, opcode)
        });
    }
    push_case(&mut cases, &seed, "opcode.second_return_invalid", |b| {
        write_u16(b, code_off + 6, 0x0008)
    });
    push_case(&mut cases, &seed, "branch.jump_target_at_code_len", |b| {
        write_u16(b, code_off, 0x0001);
        write_u32(b, code_off + 2, code_len as u32);
    });
    push_case(
        &mut cases,
        &seed,
        "branch.jump_if_zero_target_at_code_len",
        |b| {
            write_u16(b, code_off, 0x0002);
            write_u32(b, code_off + 2, code_len as u32);
        },
    );
    push_case(&mut cases, &seed, "const.index_out_of_range", |b| {
        write_u32(b, code_off + 2, const_count)
    });
    push_case(&mut cases, &seed, "const.type_index_out_of_range", |b| {
        write_u32(b, consts_off + 4, u32::MAX)
    });
    push_case(&mut cases, &seed, "consts.count_two_without_entry", |b| {
        write_u32(b, consts_off, 2)
    });
    push_case(
        &mut cases,
        &seed,
        "consts.count_zero_breaks_const_ref",
        |b| write_u32(b, consts_off, 0),
    );
    push_case(&mut cases, &seed, "types.unknown_kind", |b| {
        b[types_off + 4] = 0xFF
    });
    push_case(&mut cases, &seed, "types.align_not_power_of_two", |b| {
        write_u32(b, types_off + 10, 3)
    });
    push_case(&mut cases, &seed, "types.size_wrong_for_scalar", |b| {
        write_u32(b, types_off + 6, 7)
    });
    push_case(&mut cases, &seed, "types.count_two_without_entry", |b| {
        write_u32(b, types_off, 2)
    });
    push_case(
        &mut cases,
        &seed,
        "functions.count_two_without_entry",
        |b| write_u32(b, functions_off, 2),
    );
    push_case(
        &mut cases,
        &seed,
        "function.param_count_exceeds_locals",
        |b| write_u32(b, functions_off + 12, 1),
    );
    push_case(&mut cases, &seed, "function.code_len_mismatch", |b| {
        write_u32(b, functions_off + 8, code_len as u32 + 1)
    });
    push_case(&mut cases, &seed, "function.code_offset_nonzero", |b| {
        write_u32(b, functions_off + 4, 1)
    });
    push_case(&mut cases, &seed, "function.return_ty_out_of_range", |b| {
        write_u32(b, functions_off + 36, u32::MAX)
    });
    push_case(&mut cases, &seed, "function.local_bytes_unaligned", |b| {
        write_u32(b, functions_off + 20, 1)
    });
    push_case(
        &mut cases,
        &seed,
        "statics.count_nonzero_without_entry",
        |b| write_u32(b, statics_off, 1),
    );
    push_case(&mut cases, &seed, "exports.count_two_without_entry", |b| {
        write_u32(b, exports_off, 2)
    });
    push_case(&mut cases, &seed, "exports.func_idx_out_of_range", |b| {
        write_u32(b, exports_off + 8, function_count)
    });
    push_case(&mut cases, &seed, "exports.flags_unknown_bit", |b| {
        write_u32(b, exports_off + 12, 1 << 2)
    });
    push_case(&mut cases, &seed, "payload.functions_len_short", |b| {
        write_u32(b, functions_entry + 6, functions_len as u32 - 1)
    });
    push_case(&mut cases, &seed, "payload.types_len_short", |b| {
        write_u32(b, types_entry + 6, types_len as u32 - 1)
    });
    push_case(&mut cases, &seed, "payload.consts_len_short", |b| {
        write_u32(b, consts_entry + 6, consts_len as u32 - 1)
    });
    push_case(&mut cases, &seed, "payload.statics_len_short", |b| {
        write_u32(b, statics_entry + 6, statics_len as u32 - 1)
    });
    push_case(&mut cases, &seed, "payload.code_len_short", |b| {
        write_u32(b, code_entry + 6, code_len as u32 - 1)
    });
    push_case(&mut cases, &seed, "payload.code_len_zero", |b| {
        write_u32(b, code_entry + 6, 0)
    });
    push_case(&mut cases, &seed, "payload.exports_len_short", |b| {
        write_u32(b, exports_entry + 6, exports_len as u32 - 1)
    });

    assert_eq!(cases.len(), 31);
    assert_rejected("return_const_7", &cases);
}

#[test]
fn rejects_second_seed_local_metadata_mutations() {
    let seed = seed("raw_entry_returns_input_len");
    let (functions_off, _) = section(&seed, TAG_FUNCTIONS);
    let (types_off, _) = section(&seed, TAG_TYPES);
    let type_count = read_u32(&seed, types_off);
    let locals_off = functions_off + 4 + 9 * 4;
    let mut cases = Vec::new();

    push_case(&mut cases, &seed, "function.local_count_truncated", |b| {
        write_u32(b, functions_off + 16, 3)
    });
    push_case(
        &mut cases,
        &seed,
        "function.param_count_exceeds_locals",
        |b| write_u32(b, functions_off + 12, 3),
    );
    push_case(&mut cases, &seed, "function.local_type_out_of_range", |b| {
        write_u32(b, locals_off + 8, type_count)
    });
    push_case(&mut cases, &seed, "function.local_size_zero", |b| {
        write_u32(b, locals_off + 4, 0)
    });
    push_case(&mut cases, &seed, "function.local_offset_mismatch", |b| {
        write_u32(b, locals_off + 12, 0)
    });
    push_case(&mut cases, &seed, "function.local_bytes_mismatch", |b| {
        write_u32(b, functions_off + 20, 8)
    });

    assert_eq!(cases.len(), 6);
    assert_rejected("raw_entry_returns_input_len", &cases);
}

fn valid_vector_seeds() -> Vec<(String, Vec<u8>)> {
    vectors_v1()
        .into_iter()
        .map(|vector| {
            assert!(
                validate_bytecode(&vector.bytecode).is_ok(),
                "seed {} must validate before mutation",
                vector.name
            );
            (vector.name.to_owned(), vector.bytecode)
        })
        .collect()
}

#[test]
fn byte_flips_across_all_valid_vectors_never_panic_or_accept_invalid_fields() {
    for (seed_name, seed) in valid_vector_seeds() {
        let section_count = read_u32(&seed, HEADER_LEN) as usize;
        let directory_end = DIRECTORY_ENTRIES_OFFSET + section_count * DIRECTORY_ENTRY_LEN;
        let (subset_off, subset_len) = section(&seed, TAG_SUBSET);
        let (functions_off, _) = section(&seed, TAG_FUNCTIONS);
        let (code_off, code_len) = section(&seed, TAG_CODE);
        let (consts_off, _) = section(&seed, TAG_CONSTS);
        let const_count = read_u32(&seed, consts_off);
        let mut cases = Vec::new();

        for offset in 0..directory_end {
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.byte_flip.header_directory_{offset}"),
                move |b| b[offset] ^= 0xFF,
            );
        }
        for relative in 0..subset_len {
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.byte_flip.subset_{relative}"),
                move |b| b[subset_off + relative] ^= 0xFF,
            );
        }
        assert!(code_len >= 2, "seed {seed_name} has no opcode bytes");
        for (label, offset) in [("opcode_low", code_off), ("opcode_high", code_off + 1)] {
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.byte_flip.{label}"),
                move |b| b[offset] ^= 0xFF,
            );
        }
        let return_ty_high = functions_off + 4 + 8 * 4 + 3;
        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.byte_flip.return_ty_high"),
            move |b| b[return_ty_high] ^= 0xFF,
        );
        if const_count > 0 {
            let const_ty_high = consts_off + 4 + 3;
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.byte_flip.const_ty_high"),
                move |b| b[const_ty_high] ^= 0xFF,
            );
        }

        assert_rejected(&seed_name, &cases);
    }
}

#[test]
fn truncation_and_splice_mutations_across_all_valid_vectors_are_rejected() {
    for (seed_name, seed) in valid_vector_seeds() {
        let section_count = read_u32(&seed, HEADER_LEN) as usize;
        let first_section_off = read_u32(&seed, DIRECTORY_ENTRIES_OFFSET + 2) as usize;
        let (code_off, _) = section(&seed, TAG_CODE);
        let len = seed.len();
        let mut cases = Vec::new();

        let mut truncation_positions = vec![
            0,
            1,
            3,
            HEADER_LEN - 1,
            HEADER_LEN,
            DIRECTORY_ENTRIES_OFFSET,
            DIRECTORY_ENTRIES_OFFSET + 5,
            first_section_off,
            code_off,
            len / 2,
            len - 1,
        ];
        truncation_positions.retain(|&position| position < len);
        truncation_positions.sort_unstable();
        truncation_positions.dedup();
        for position in truncation_positions {
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.truncate_{position}"),
                move |b| b.truncate(position),
            );
        }

        let insert_positions = [
            0,
            DIRECTORY_ENTRIES_OFFSET,
            first_section_off,
            code_off,
            len,
        ];
        for position in insert_positions {
            assert!(position <= len);
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.splice_insert_{position}"),
                move |b| b.insert(position, 0xFF),
            );
        }

        let remove_positions = [
            0,
            DIRECTORY_ENTRIES_OFFSET,
            first_section_off,
            code_off,
            len - 1,
        ];
        for position in remove_positions {
            assert!(position < len);
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.splice_remove_{position}"),
                move |b| {
                    b.remove(position);
                },
            );
        }

        assert!(section_count > 0);
        assert_rejected(&seed_name, &cases);
    }
}

#[test]
fn count_offset_and_index_changes_across_all_valid_vectors_are_rejected() {
    for (seed_name, seed) in valid_vector_seeds() {
        let section_count = read_u32(&seed, HEADER_LEN);
        let (functions_off, _) = section(&seed, TAG_FUNCTIONS);
        let (types_off, _) = section(&seed, TAG_TYPES);
        let (consts_off, _) = section(&seed, TAG_CONSTS);
        let (statics_off, _) = section(&seed, TAG_STATICS);
        let (code_off, code_len) = section(&seed, TAG_CODE);
        let (exports_off, _) = section(&seed, TAG_EXPORTS);
        let function_count = read_u32(&seed, functions_off);
        let type_count = read_u32(&seed, types_off);
        let const_count = read_u32(&seed, consts_off);
        let first_entry_offset = read_u32(&seed, DIRECTORY_ENTRIES_OFFSET + 2);
        let first_entry_len = read_u32(&seed, DIRECTORY_ENTRIES_OFFSET + 6);
        let mut cases = Vec::new();

        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.count.directory_plus_one"),
            move |b| write_u32(b, HEADER_LEN, section_count + 1),
        );
        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.count.directory_zero"),
            |b| write_u32(b, HEADER_LEN, 0),
        );
        for (label, section_off) in [
            ("types_plus_one", types_off),
            ("consts_plus_one", consts_off),
            ("functions_plus_one", functions_off),
            ("statics_plus_one", statics_off),
            ("exports_plus_one", exports_off),
        ] {
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.count.{label}"),
                move |b| {
                    let count = read_u32(b, section_off);
                    write_u32(b, section_off, count + 1);
                },
            );
        }
        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.offset.directory_first_plus_one"),
            move |b| write_u32(b, DIRECTORY_ENTRIES_OFFSET + 2, first_entry_offset + 1),
        );
        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.offset.directory_first_len_minus_one"),
            move |b| write_u32(b, DIRECTORY_ENTRIES_OFFSET + 6, first_entry_len - 1),
        );
        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.offset.function_code_offset_plus_one"),
            move |b| write_u32(b, functions_off + 4, 1),
        );
        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.offset.function_code_len_plus_one"),
            move |b| write_u32(b, functions_off + 8, code_len as u32 + 1),
        );
        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.index.function_return_ty_out_of_range"),
            move |b| write_u32(b, functions_off + 36, type_count),
        );
        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.index.function_param_count_exceeds_locals"),
            move |b| {
                let local_count = read_u32(b, functions_off + 16);
                write_u32(b, functions_off + 12, local_count + 1);
            },
        );
        push_case(
            &mut cases,
            &seed,
            format!("{seed_name}.index.export_func_idx_out_of_range"),
            move |b| write_u32(b, exports_off + 8, function_count),
        );
        if const_count > 0 {
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.index.const_type_out_of_range"),
                move |b| write_u32(b, consts_off + 4, type_count),
            );
        }
        for (label, opcode) in [
            ("opcode.unassigned_0008", 0x0008u16),
            ("opcode.reserved_0900", 0x0900u16),
            ("opcode.unknown_ffff", 0xFFFFu16),
        ] {
            push_case(
                &mut cases,
                &seed,
                format!("{seed_name}.{label}"),
                move |b| write_u16(b, code_off, opcode),
            );
        }

        assert_rejected(&seed_name, &cases);
    }
}
