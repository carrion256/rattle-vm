//! The hand-authored canonical example: `fn add(a: u32, b: u32) -> u32 { a + b }`
//! (`docs/design/lowering.md` §10), as a [`MirProgram`] and as the exact
//! [`ProgramImage`] / `.rvm` bytes the lowerer must produce for it.
//!
//! Nothing here is generated from a Rattle checkout: the MIR mirror is written
//! by hand and the bytecode is assembled with `crate::encode`, so the tests
//! pin the encoding (268-byte container, 30-byte `CODE`, offsets in
//! `docs/design/lowering.md` §11) against `vm-spec`'s parser.

use crate::encode::{ins_get_local, ins_return, ins_set_local, ins_ty_mode};
use crate::layout::{subset_v1, FunctionMeta, LocalLayout, ProgramImage, TypeLayout};
use crate::mir::{
    BinaryOp, Entry, Function, Generics, IntTy, MirProgram, Mode, Operand, Rvalue, Statement, Ty,
};
use vm_spec::bytecode::ExportEntry;
use vm_spec::opcodes::{ArithMode, ArithType, Opcode};

/// The `add` function as MIR (after specialization: no generics, no witness):
/// `locals: [a, b, tmp]` = `[0, 1, 2]`;
/// `Assign(2, Binary(Add(Strict), u32, Copy(0), Copy(1)))`; `Return(Copy(2))`.
pub fn add_function() -> Function {
    Function {
        id: 1,
        name: String::from("add"),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U32),
        variables: vec![Ty::Int(IntTy::U32)],
        entry: Entry::Start,
        body: vec![
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(0),
                    Operand::Copy(1),
                ),
            ),
            Statement::Return(Operand::Copy(2)),
        ],
    }
}

/// The `add` example as a `MirProgram` (one function, no declarations).
pub fn add_program() -> MirProgram {
    MirProgram {
        functions: vec![add_function()],
        declarations: Vec::new(),
        roots: vec![1],
        target: crate::mir::TargetProfile::RATTLE_VM_V1,
    }
}

/// The 30-byte `CODE` slice for `add`, instruction by instruction:
/// `GET_LOCAL 0` (6) ; `GET_LOCAL 1` (6) ; `BINARY_ADD U32 Strict` (4) ;
/// `SET_LOCAL 2` (6) ; `GET_LOCAL 2` (6) ; `RETURN` (2).
pub fn add_code() -> Vec<u8> {
    let mut code = Vec::new();
    ins_get_local(&mut code, 0);
    ins_get_local(&mut code, 1);
    ins_ty_mode(
        &mut code,
        Opcode::BinaryAdd,
        ArithType::U32,
        ArithMode::Strict,
    );
    ins_set_local(&mut code, 2);
    ins_get_local(&mut code, 2);
    ins_return(&mut code);
    code
}

/// The `add` example as a `ProgramImage`: one `FUNCTIONS` entry, one `TYPES`
/// entry (`Int u32`), empty `CONSTS`/`STATICS`, the 30-byte `CODE`, v1 `SUBSET`.
pub fn add_image() -> ProgramImage {
    let code = add_code();
    let u32_ty = 0u32;
    ProgramImage {
        functions: vec![FunctionMeta {
            code_offset: 0,
            code_len: code.len() as u32,
            param_count: 2,
            local_count: 3,
            local_bytes: 24,
            temp_bytes: 0,
            max_stack: 2,
            max_storage_depth: 0,
            return_ty: u32_ty,
            locals: vec![
                LocalLayout {
                    offset: 0,
                    size: 8,
                    ty: u32_ty,
                },
                LocalLayout {
                    offset: 8,
                    size: 8,
                    ty: u32_ty,
                },
                LocalLayout {
                    offset: 16,
                    size: 8,
                    ty: u32_ty,
                },
            ],
        }],
        types: vec![TypeLayout::int(32, false)],
        consts: Vec::new(),
        statics: Vec::new(),
        code,
        subset: subset_v1(),
        exports: vec![ExportEntry {
            selector_id: 0,
            func_idx: 0,
            flags: 0,
        }],
    }
}

/// The canonical 268-byte `.rvm` container for `add` (no `MANIFEST` section).
pub fn add_container() -> Vec<u8> {
    add_image().encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{gate_program, validate_limits};
    use vm_spec::bytecode::{
        parse_container, parse_exports, section_slice, SectionTag, SubsetInfoV1,
    };
    use vm_spec::manifest::ProofStatus;

    #[test]
    fn example_mir_is_in_the_subset() {
        let program = add_program();
        assert_eq!(gate_program(&program), Ok(()));
        assert_eq!(validate_limits(&program), Ok(()));
        let function = add_function();
        assert_eq!(function.local_count(), 3);
        assert_eq!(function.local_ty(0), Some(Ty::Int(IntTy::U32)));
        assert_eq!(function.local_ty(2), Some(Ty::Int(IntTy::U32)));
        assert_eq!(function.body.len(), 2);
        assert_eq!(function.body[0].kind(), crate::gate::StatementKind::Assign);
        assert_eq!(function.body[1].kind(), crate::gate::StatementKind::Return);
    }

    #[test]
    fn example_code_is_30_bytes() {
        let code = add_code();
        assert_eq!(code.len(), 30);
        assert_eq!(
            code,
            vec![
                0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x10, 0x04,
                0x02, 0x00, 0x01, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ]
        );
        assert_eq!(add_image().functions[0].code_len, 30);
        assert_eq!(add_image().functions[0].encoded_len(), 72);
    }

    #[test]
    fn example_container_layout() {
        let bytes = add_container();
        assert_eq!(bytes.len(), 268);
        let (header, entries) = parse_container(&bytes).expect("canonical");
        assert_eq!(header.bytecode_version, 1);
        assert_eq!(header.abi_version, 1);
        assert_eq!(entries.len(), 7);
        let expected = [
            (SectionTag::Functions, 104u32, 76u32),
            (SectionTag::Types, 180, 14),
            (SectionTag::Consts, 196, 4),
            (SectionTag::Statics, 200, 4),
            (SectionTag::Code, 204, 30),
            (SectionTag::Subset, 236, 16),
            (SectionTag::Exports, 252, 16),
        ];
        for (entry, (tag, offset, len)) in entries.iter().zip(expected.iter()) {
            assert_eq!(entry.tag, *tag);
            assert_eq!(entry.offset, *offset);
            assert_eq!(entry.len, *len);
        }
        let code = section_slice(&bytes, &entries, SectionTag::Code).expect("code");
        assert_eq!(code, add_code().as_slice());
        let subset = section_slice(&bytes, &entries, SectionTag::Subset).expect("subset");
        assert_eq!(subset.len(), 16);
        let info = SubsetInfoV1::parse_valid(subset).expect("v1 subset");
        assert_eq!(info.pointer_bits, 32);
        assert_eq!(info.page_size, 65_536);
        assert_eq!(info.flags, 0);

        let exports_bytes = section_slice(&bytes, &entries, SectionTag::Exports).expect("exports");
        assert_eq!(
            parse_exports(exports_bytes).expect("exports parse"),
            vec![ExportEntry {
                selector_id: 0,
                func_idx: 0,
                flags: 0,
            }]
        );

        let functions = section_slice(&bytes, &entries, SectionTag::Functions).expect("fns");
        assert_eq!(&functions[0..4], &[1, 0, 0, 0]);
        // code_offset 0, code_len 30, param_count 2, local_count 3, local_bytes 24
        assert_eq!(&functions[4..8], &0u32.to_le_bytes());
        assert_eq!(&functions[8..12], &30u32.to_le_bytes());
        assert_eq!(&functions[12..16], &2u32.to_le_bytes());
        assert_eq!(&functions[16..20], &3u32.to_le_bytes());
        assert_eq!(&functions[20..24], &24u32.to_le_bytes());
        assert_eq!(functions.len(), 76);

        let types = section_slice(&bytes, &entries, SectionTag::Types).expect("types");
        assert_eq!(&types[0..4], &1u32.to_le_bytes());
        // kind Int(2), flags 0, size 4, align 4
        assert_eq!(&types[4..14], &[2, 0, 4, 0, 0, 0, 4, 0, 0, 0]);
        assert_eq!(TypeLayout::int(32, false).encoded_len(), 10);

        let consts = section_slice(&bytes, &entries, SectionTag::Consts).expect("consts");
        assert_eq!(consts, [0, 0, 0, 0]);
        let statics = section_slice(&bytes, &entries, SectionTag::Statics).expect("statics");
        assert_eq!(statics, [0, 0, 0, 0]);
    }

    #[test]
    fn example_manifest_covers_the_manifestless_container() {
        let image = add_image();
        let hash = [0xAB; 32]; // stand-in: deploy tooling computes blake3 over image.encode()
        let mut manifest = crate::deploy::build_manifest(
            "0123456789abcdef0123456789abcdef01234567",
            crate::MIR_ENCODING_V1,
            vec![0],
            crate::deploy::proof_status_for_verdict(true, true),
            vm_spec::manifest::AxiomProfile::Empty,
            vm_spec::manifest::AXIOM_MANIFEST_EMPTY_HASH_V1,
            [5u8; 32],
        )
        .expect("manifest");
        crate::deploy::set_bytecode_hash(&mut manifest, hash);
        assert_eq!(manifest.proof_status, ProofStatus::VerifiedSource);
        let with_manifest = image.encode_with_manifest(&manifest).expect("container");
        let (_, entries) = parse_container(&with_manifest).expect("canonical");
        assert_eq!(entries.len(), 8);
        assert_eq!(entries[7].tag, SectionTag::Manifest);
        assert_eq!(manifest.bytecode_hash, hash);
        // The hash input is the 268-byte manifest-less container.
        assert_eq!(image.encode().len(), 268);
    }
}
