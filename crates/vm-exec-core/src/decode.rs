//! Instruction decoder for bytecode v1 (`docs/design/bytecode-v1.md` §2/§5).
//!
//! `decode_at(code, offset)` decodes one instruction starting at byte offset
//! `offset` of a **function's `CODE` slice** (`code` must already be sliced to
//! the function: branch targets and `pc` are offsets relative to that slice,
//! `docs/design/bytecode-v1.md` §3.7). Every `vm_spec::opcodes::Opcode`
//! variant is covered; its inline operands are read per the fixed-width
//! little-endian encodings documented in `vm_spec::opcodes` (no LEB128 in v1).
//!
//! Error mapping:
//! - unassigned/reserved opcode numbers, unknown operand/projection tags,
//!   invalid `ArithType`/`ArithMode`/`AbortKind` bytes → `ErrorCode::BadOpcode` (107);
//! - truncated instruction bytes or an `offset` at/after the end of `code` →
//!   `ErrorCode::BadCode` (116).
//!
//! `SYSCALL` ids are decoded syntactically (any `u16`); the *validity* of the
//! id (1..=11) is checked at execution time (`IllegalSyscall` 500) and by
//! `vm-validate` at deploy time (`docs/design/bytecode-v1.md` §6.7: "illegal/
//! unassigned ID → IllegalSyscall (500) (also rejected by validation)").

#[cfg(test)]
use alloc::vec::Vec;

use vm_spec::bytecode::read_u64_le;
use vm_spec::bytecode::{read_u16_le, read_u32_le};
use vm_spec::error::ErrorCode;
use vm_spec::limits::{MAX_PROJECTIONS_PER_PLACE_V1, MAX_SWITCH_ENTRIES_V1};
use vm_spec::opcodes::{AbortKind, ArithMode, ArithType, Opcode, OperandTag, ProjectionTag};

use crate::op::{
    DecodedOp, Operand, OperandRef, PlaceEnc, PlaceProjections, Projection, SwitchTable,
};
use crate::state::VmError;

/// Bounds-checked little-endian cursor over an instruction stream.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[inline(always)]
    fn u8(&mut self) -> Result<u8, ErrorCode> {
        let byte = *self.data.get(self.pos).ok_or(ErrorCode::BadCode)?;
        self.pos += 1;
        Ok(byte)
    }

    #[inline(always)]
    fn u16(&mut self) -> Result<u16, ErrorCode> {
        let v = read_u16_le(self.data, self.pos).ok_or(ErrorCode::BadCode)?;
        self.pos += 2;
        Ok(v)
    }

    #[inline(always)]
    fn u32(&mut self) -> Result<u32, ErrorCode> {
        let v = read_u32_le(self.data, self.pos).ok_or(ErrorCode::BadCode)?;
        self.pos += 4;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64, ErrorCode> {
        let v = read_u64_le(self.data, self.pos).ok_or(ErrorCode::BadCode)?;
        self.pos += 8;
        Ok(v)
    }

    /// `OperandRef` = `u8` tag + `u32` index (5 bytes).
    fn operand_ref(&mut self) -> Result<OperandRef, ErrorCode> {
        let tag_raw = self.u8()?;
        let index = self.u32()?;
        let tag = OperandTag::from_u8(tag_raw).ok_or(ErrorCode::BadOpcode)?;
        match tag {
            OperandTag::Local => Ok(OperandRef::Local(index)),
            OperandTag::Const => Ok(OperandRef::Const(index)),
        }
    }

    /// `PlaceEnc` = `OperandRef ptr` + `u32 ty` + `u16 nprj` + projections.
    fn place_enc(&mut self, operand: &mut Operand) -> Result<(), ErrorCode> {
        let ptr = self.operand_ref()?;
        let ty = self.u32()?;
        let nprj = self.u16()?;
        if nprj > MAX_PROJECTIONS_PER_PLACE_V1 {
            return Err(ErrorCode::BadCode);
        }
        *operand = Operand::Place(PlaceEnc {
            ptr,
            ty,
            projections: PlaceProjections::new(),
        });
        let Operand::Place(place) = operand else {
            return Err(ErrorCode::InternalError);
        };
        let mut i: u32 = 0;
        while i < nprj as u32 {
            let tag_raw = self.u8()?;
            let tag = ProjectionTag::from_u8(tag_raw).ok_or(ErrorCode::BadOpcode)?;
            let projection = match tag {
                ProjectionTag::Field => {
                    let variant = self.u32()?;
                    let field = self.u32()?;
                    Projection::Field { variant, field }
                }
                ProjectionTag::Element => Projection::Element(self.operand_ref()?),
                ProjectionTag::Further => Projection::Further(self.operand_ref()?),
                ProjectionTag::Unaligned => Projection::Unaligned,
            };
            if !place.projections.try_push(projection) {
                return Err(ErrorCode::BadCode);
            }
            i += 1;
        }
        Ok(())
    }
}

fn decode_switch(cur: &mut Cursor<'_>, base_offset: u32) -> Result<SwitchTable, ErrorCode> {
    let n_entries = cur.u16()?;
    if n_entries > MAX_SWITCH_ENTRIES_V1 {
        return Err(ErrorCode::BadCode);
    }
    // Bound allocation by the bytes still available (12 bytes per entry + the
    // 4-byte otherwise target, already accounted for by Cursor).
    if (n_entries as usize) > cur.remaining() / 12 {
        return Err(ErrorCode::BadCode);
    }
    let entries_offset = base_offset
        .checked_add(u32::try_from(cur.pos).map_err(|_| ErrorCode::BadCode)?)
        .ok_or(ErrorCode::BadCode)?;
    let mut i: u32 = 0;
    let mut prev: Option<u64> = None;
    while i < n_entries as u32 {
        let key = cur.u64()?;
        let _target = cur.u32()?;
        if let Some(p) = prev {
            if key <= p {
                return Err(ErrorCode::BadCode);
            }
        }
        prev = Some(key);
        i += 1;
    }
    let otherwise_target = cur.u32()?;
    Ok(SwitchTable {
        entries_offset,
        n_entries,
        otherwise_target,
    })
}

/// Decode one instruction at `offset` in the per-function `code` slice.
///
/// Returns the decoded opcode, total encoded byte length (including the
/// 2-byte opcode) and decoded operands. Does not validate branch targets,
/// index bounds or stack discipline (`vm-validate`'s job).
pub fn decode_at(code: &[u8], offset: u32) -> Result<DecodedOp, VmError> {
    let mut op = DecodedOp::scratch();
    decode_into(code, offset, &mut op)?;
    Ok(op)
}

impl DecodedOp {
    pub(super) fn scratch() -> Self {
        Self {
            opcode: Opcode::Return,
            len: 0,
            operand: Operand::None,
        }
    }
}

// Assign within each arm: MVP Wasm otherwise copies space for 16 place
// projections even for operand-less opcodes. Only consume the slot on success.
#[inline(always)]
pub(super) fn decode_into(code: &[u8], offset: u32, op: &mut DecodedOp) -> Result<(), VmError> {
    let start = offset as usize;
    let tail = code.get(start..).ok_or(ErrorCode::BadCode)?;
    let mut cur = Cursor::new(tail);
    let raw = cur.u16()?;
    let opcode = Opcode::from_u16(raw).ok_or(ErrorCode::BadOpcode)?;

    match opcode {
        // 0x00xx control
        Opcode::Return
        | Opcode::Unreachable
        | Opcode::Pop
        | Opcode::Dup
        | Opcode::Swap
        | Opcode::FreeStorage
        | Opcode::PtrEq
        | Opcode::PtrNe => op.operand = Operand::None,
        Opcode::Jump | Opcode::JumpIfZero | Opcode::Exit => {
            op.operand = Operand::Target(cur.u32()?)
        }
        Opcode::Label => op.operand = Operand::Label(cur.u32()?),
        Opcode::Abort => {
            let raw_kind = cur.u8()?;
            let kind = AbortKind::from_u8(raw_kind).ok_or(ErrorCode::BadOpcode)?;
            op.operand = Operand::Abort(kind)
        }
        Opcode::Switch => op.operand = Operand::Switch(decode_switch(&mut cur, offset)?),

        // 0x01xx stack / const / exchange
        Opcode::PushConst => op.operand = Operand::ConstIndex(cur.u32()?),
        Opcode::PushStatic => op.operand = Operand::StaticIndex(cur.u32()?),

        // 0x02xx locals
        Opcode::GetLocal | Opcode::SetLocal => op.operand = Operand::Local(cur.u32()?),

        // 0x03xx memory
        Opcode::Load | Opcode::Store | Opcode::AddressOf | Opcode::VariantAt => {
            cur.place_enc(&mut op.operand)?
        }
        Opcode::AllocStorage => {
            let ty = cur.u32()?;
            let local = cur.u32()?;
            op.operand = Operand::AllocStorage { ty, local }
        }

        // 0x04xx integer arithmetic / logic: all unary ops are `ty: u8, mode: u8`
        Opcode::UnaryNeg
        | Opcode::UnaryNot
        | Opcode::UnaryAbs
        | Opcode::UnaryLeadingZeros
        | Opcode::UnaryTrailingZeros
        | Opcode::UnaryCountOnes
        | Opcode::UnarySwapBytes
        | Opcode::UnaryReverseBits => {
            let raw_ty = cur.u8()?;
            let ty = ArithType::from_u8(raw_ty).ok_or(ErrorCode::BadOpcode)?;
            let raw_mode = cur.u8()?;
            let mode = ArithMode::from_u8(raw_mode).ok_or(ErrorCode::BadOpcode)?;
            let mode_allowed = match opcode {
                Opcode::UnaryNeg | Opcode::UnaryAbs => true,
                _ => mode == ArithMode::Strict,
            };
            if !mode_allowed {
                return Err(ErrorCode::BadOpcode.into());
            }
            op.operand = Operand::UnaryArith { ty, mode }
        }
        Opcode::BinaryAdd
        | Opcode::BinarySub
        | Opcode::BinaryMul
        | Opcode::BinaryDiv
        | Opcode::BinaryRem
        | Opcode::BinaryMin
        | Opcode::BinaryMax
        | Opcode::BinaryBitAnd
        | Opcode::BinaryBitOr
        | Opcode::BinaryBitXor
        | Opcode::BinaryBitNand
        | Opcode::BinaryShl
        | Opcode::BinaryShr
        | Opcode::BinaryRotateLeft
        | Opcode::BinaryRotateRight
        | Opcode::BinaryBitDeposit
        | Opcode::BinaryBitExtract
        | Opcode::BinaryCarrylessMul
        | Opcode::BinaryEq
        | Opcode::BinaryNe
        | Opcode::BinaryLt
        | Opcode::BinaryLe
        | Opcode::BinaryGt
        | Opcode::BinaryGe
        | Opcode::BinaryThreeWay => {
            let raw_ty = cur.u8()?;
            let ty = ArithType::from_u8(raw_ty).ok_or(ErrorCode::BadOpcode)?;
            let raw_mode = cur.u8()?;
            let mode = ArithMode::from_u8(raw_mode).ok_or(ErrorCode::BadOpcode)?;
            let mode_allowed = match opcode {
                Opcode::BinaryAdd
                | Opcode::BinarySub
                | Opcode::BinaryMul
                | Opcode::BinaryDiv
                | Opcode::BinaryRem => true,
                Opcode::BinaryShl | Opcode::BinaryShr => mode != ArithMode::Saturating,
                _ => mode == ArithMode::Strict,
            };
            if !mode_allowed {
                return Err(ErrorCode::BadOpcode.into());
            }
            op.operand = Operand::BinaryArith { ty, mode }
        }

        // 0x05xx casts
        Opcode::Cast | Opcode::TruncatingCast | Opcode::SaturatingCast | Opcode::BitCast => {
            let from_ty = cur.u32()?;
            let to_ty = cur.u32()?;
            op.operand = Operand::Cast { from_ty, to_ty }
        }

        // 0x06xx aggregates / layout queries
        Opcode::Construct => {
            let ty = cur.u32()?;
            let variant = cur.u32()?;
            op.operand = Operand::Construct { ty, variant }
        }
        Opcode::Extract => {
            let ty = cur.u32()?;
            let variant = cur.u32()?;
            let field = cur.u32()?;
            op.operand = Operand::Extract { ty, variant, field }
        }
        Opcode::VariantOf | Opcode::SizeOf | Opcode::AlignOf => {
            op.operand = Operand::TypeIndex(cur.u32()?)
        }

        // 0x07xx calls
        Opcode::Call => op.operand = Operand::Call(cur.u32()?),

        // 0x08xx host / syscall
        Opcode::Syscall => op.operand = Operand::Syscall(cur.u16()?),
    }

    op.opcode = opcode;
    op.len = u32::try_from(cur.pos).map_err(|_| ErrorCode::BadCode)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_spec::opcodes::Opcode;

    #[test]
    fn shape_caps_place_projections() {
        for count in [
            MAX_PROJECTIONS_PER_PLACE_V1,
            MAX_PROJECTIONS_PER_PLACE_V1 + 1,
        ] {
            let mut bytes = Opcode::Load.to_u16().to_le_bytes().to_vec();
            bytes.push(1);
            bytes.extend_from_slice(&le32(0));
            bytes.extend_from_slice(&le32(0));
            bytes.extend_from_slice(&le16(count));
            bytes.extend(core::iter::repeat_n(3, count as usize));
            if count == MAX_PROJECTIONS_PER_PLACE_V1 {
                assert!(decode_at(&bytes, 0).is_ok());
            } else {
                assert_eq!(decode_at(&bytes, 0).unwrap_err().code(), ErrorCode::BadCode);
                // Invalid first tag proves the count is checked before projection decoding.
                bytes[13] = 255;
                assert_eq!(decode_at(&bytes, 0).unwrap_err().code(), ErrorCode::BadCode);
            }
        }
    }

    #[test]
    fn rejects_invalid_mode_bytes_for_non_mode_ops() {
        fn binary_bytes(op: Opcode, mode: ArithMode) -> Vec<u8> {
            let mut bytes = op.to_u16().to_le_bytes().to_vec();
            bytes.push(ArithType::U32.as_u8());
            bytes.push(mode.as_u8());
            bytes
        }
        assert_eq!(
            decode_at(&binary_bytes(Opcode::BinaryMin, ArithMode::Wrapping), 0)
                .unwrap_err()
                .code(),
            ErrorCode::BadOpcode
        );
        assert_eq!(
            decode_at(&binary_bytes(Opcode::BinaryShl, ArithMode::Saturating), 0)
                .unwrap_err()
                .code(),
            ErrorCode::BadOpcode
        );
        assert!(decode_at(&binary_bytes(Opcode::BinaryAdd, ArithMode::Wrapping), 0).is_ok());
        let mut unary = Opcode::UnaryNot.to_u16().to_le_bytes().to_vec();
        unary.push(ArithType::U32.as_u8());
        unary.push(ArithMode::Wrapping.as_u8());
        assert_eq!(
            decode_at(&unary, 0).unwrap_err().code(),
            ErrorCode::BadOpcode
        );
        let mut neg = Opcode::UnaryNeg.to_u16().to_le_bytes().to_vec();
        neg.push(ArithType::U32.as_u8());
        neg.push(ArithMode::Wrapping.as_u8());
        assert!(decode_at(&neg, 0).is_ok());
    }

    fn switch_bytes(entries: u16) -> Vec<u8> {
        let mut bytes = Opcode::Switch.to_u16().to_le_bytes().to_vec();
        bytes.extend_from_slice(&le16(entries));
        for key in 0..entries {
            bytes.extend_from_slice(&le64(u64::from(key)));
            bytes.extend_from_slice(&le32(0));
        }
        bytes.extend_from_slice(&le32(0));
        bytes
    }

    #[test]
    fn shape_caps_switch_entries() {
        assert!(decode_at(&switch_bytes(MAX_SWITCH_ENTRIES_V1), 0).is_ok());
        assert_eq!(
            decode_at(&switch_bytes(MAX_SWITCH_ENTRIES_V1 + 1), 0)
                .unwrap_err()
                .code(),
            ErrorCode::BadCode
        );
    }

    #[test]
    fn switch_rejects_unsorted_or_duplicate_keys() {
        let mut bytes = Opcode::Switch.to_u16().to_le_bytes().to_vec();
        bytes.extend_from_slice(&le16(2));
        bytes.extend_from_slice(&le64(5));
        bytes.extend_from_slice(&le32(0));
        bytes.extend_from_slice(&le64(5));
        bytes.extend_from_slice(&le32(0));
        bytes.extend_from_slice(&le32(0));
        assert_eq!(decode_at(&bytes, 0).unwrap_err().code(), ErrorCode::BadCode);
    }

    fn le16(v: u16) -> [u8; 2] {
        v.to_le_bytes()
    }
    fn le32(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }
    fn le64(v: u64) -> [u8; 8] {
        v.to_le_bytes()
    }

    #[test]
    fn decodes_return_and_unreachable() {
        let op = decode_at(&[0x00, 0x00], 0).expect("return");
        assert_eq!(op.opcode, Opcode::Return);
        assert_eq!(op.len, 2);
        assert_eq!(op.operand, Operand::None);

        let op2 = decode_at(&[0x07, 0x00], 0).expect("unreachable");
        assert_eq!(op2.opcode, Opcode::Unreachable);
        assert_eq!(op2.len, 2);
    }

    #[test]
    fn decodes_jump_target_and_label() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&le16(Opcode::Jump.to_u16()));
        bytes.extend_from_slice(&le32(0x1234));
        bytes.extend_from_slice(&le16(Opcode::Label.to_u16()));
        bytes.extend_from_slice(&le32(7));
        let op = decode_at(&bytes, 0).expect("jump");
        assert_eq!(op.opcode, Opcode::Jump);
        assert_eq!(op.len, 6);
        assert_eq!(op.operand, Operand::Target(0x1234));
        let op2 = decode_at(&bytes, 6).expect("label");
        assert_eq!(op2.opcode, Opcode::Label);
        assert_eq!(op2.len, 6);
        assert_eq!(op2.operand, Operand::Label(7));
    }

    #[test]
    fn decodes_push_const_get_local_abort() {
        let mut push_const = Vec::new();
        push_const.extend_from_slice(&le16(Opcode::PushConst.to_u16()));
        push_const.extend_from_slice(&le32(7));
        let op = decode_at(&push_const, 0).expect("push_const");
        assert_eq!(op.opcode, Opcode::PushConst);
        assert_eq!(op.len, 6);
        assert_eq!(op.operand, Operand::ConstIndex(7));

        let mut get_local = Vec::new();
        get_local.extend_from_slice(&le16(Opcode::GetLocal.to_u16()));
        get_local.extend_from_slice(&le32(3));
        let op2 = decode_at(&get_local, 0).expect("get_local");
        assert_eq!(op2.opcode, Opcode::GetLocal);
        assert_eq!(op2.operand, Operand::Local(3));

        let mut abort = Vec::new();
        abort.extend_from_slice(&le16(Opcode::Abort.to_u16()));
        abort.push(4u8);
        let op3 = decode_at(&abort, 0).expect("abort");
        assert_eq!(op3.opcode, Opcode::Abort);
        assert_eq!(op3.len, 3);
        assert_eq!(op3.operand, Operand::Abort(AbortKind::TableOverflow));
    }

    #[test]
    fn decodes_worked_example_binary_add_and_return() {
        // docs/design/bytecode-v1.md §9: GET_LOCAL 0; GET_LOCAL 1;
        // BINARY_ADD ty=U64(3), mode=Strict(0); RETURN.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&le16(Opcode::GetLocal.to_u16()));
        bytes.extend_from_slice(&le32(0));
        bytes.extend_from_slice(&le16(Opcode::GetLocal.to_u16()));
        bytes.extend_from_slice(&le32(1));
        bytes.extend_from_slice(&[0x10, 0x04, 0x03, 0x00]);
        bytes.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(bytes.len(), 18);

        let op0 = decode_at(&bytes, 0).expect("get_local 0");
        assert_eq!(op0.len, 6);
        assert_eq!(op0.operand, Operand::Local(0));
        let op1 = decode_at(&bytes, 6).expect("get_local 1");
        assert_eq!(op1.operand, Operand::Local(1));
        let op2 = decode_at(&bytes, 12).expect("add");
        assert_eq!(op2.opcode, Opcode::BinaryAdd);
        assert_eq!(op2.len, 4);
        assert_eq!(
            op2.operand,
            Operand::BinaryArith {
                ty: ArithType::U64,
                mode: ArithMode::Strict
            }
        );
        let op3 = decode_at(&bytes, 16).expect("return");
        assert_eq!(op3.opcode, Opcode::Return);
        assert_eq!(op3.len, 2);
    }

    #[test]
    fn decodes_unary_abs_and_size_of_align_of() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&le16(Opcode::UnaryAbs.to_u16()));
        bytes.extend_from_slice(&[7, 2]);
        bytes.extend_from_slice(&le16(Opcode::SizeOf.to_u16()));
        bytes.extend_from_slice(&le32(5));
        let op = decode_at(&bytes, 0).expect("abs");
        assert_eq!(op.opcode, Opcode::UnaryAbs);
        assert_eq!(op.len, 4);
        assert_eq!(
            op.operand,
            Operand::UnaryArith {
                ty: ArithType::I64,
                mode: ArithMode::Saturating
            }
        );
        let op2 = decode_at(&bytes, 4).expect("size_of");
        assert_eq!(op2.opcode, Opcode::SizeOf);
        assert_eq!(op2.operand, Operand::TypeIndex(5));
    }

    #[test]
    fn decodes_switch_entry_table() {
        // One flattened entry: key 5 -> target 36; otherwise -> 40.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&le16(Opcode::Switch.to_u16()));
        bytes.extend_from_slice(&le16(1)); // n_entries
        bytes.extend_from_slice(&le64(5)); // key
        bytes.extend_from_slice(&le32(36)); // entry target
        bytes.extend_from_slice(&le32(40)); // otherwise target
        let op = decode_at(&bytes, 0).expect("switch");
        assert_eq!(op.opcode, Opcode::Switch);
        assert_eq!(op.len, 20);
        match &op.operand {
            Operand::Switch(table) => {
                assert_eq!(table.len(), 1);
                let entry = table.entry(&bytes, 0).expect("entry 0");
                assert_eq!(entry.key, 5u64);
                assert_eq!(entry.target, 36);
                assert_eq!(table.otherwise_target, 40);
            }
            other => panic!("expected switch, got {:?}", other),
        }
    }

    #[test]
    fn decodes_place_enc_with_field_projection() {
        // LOAD with ptr=Local(0), ty=1, nprj=1, Field{variant 0, field 1}.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&le16(Opcode::Load.to_u16()));
        bytes.push(0u8); // OperandTag::Local
        bytes.extend_from_slice(&le32(0));
        bytes.extend_from_slice(&le32(1));
        bytes.extend_from_slice(&le16(1));
        bytes.push(0u8); // ProjectionTag::Field
        bytes.extend_from_slice(&le32(0));
        bytes.extend_from_slice(&le32(1));
        let op = decode_at(&bytes, 0).expect("load");
        assert_eq!(op.opcode, Opcode::Load);
        assert_eq!(op.len, 22);
        match &op.operand {
            Operand::Place(place) => {
                assert_eq!(place.ptr, OperandRef::Local(0));
                assert_eq!(place.ty, 1);
                assert_eq!(place.projections.len(), 1);
                assert_eq!(
                    place.projections[0],
                    Projection::Field {
                        variant: 0,
                        field: 1
                    }
                );
            }
            other => panic!("expected place, got {:?}", other),
        }
    }

    #[test]
    fn decodes_element_further_unaligned_projections() {
        // STORE with ptr=Const(2), ty=3, nprj=3: Element(Local(4)), Further(Const(1)), Unaligned.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&le16(Opcode::Store.to_u16()));
        bytes.push(1u8); // OperandTag::Const
        bytes.extend_from_slice(&le32(2));
        bytes.extend_from_slice(&le32(3));
        bytes.extend_from_slice(&le16(3));
        bytes.push(1u8); // Element
        bytes.push(0u8); // OperandTag::Local
        bytes.extend_from_slice(&le32(4));
        bytes.push(2u8); // Further
        bytes.push(1u8); // OperandTag::Const
        bytes.extend_from_slice(&le32(1));
        bytes.push(3u8); // Unaligned
        let op = decode_at(&bytes, 0).expect("store");
        assert_eq!(op.opcode, Opcode::Store);
        let expected_len = 2 + 11 + (1 + 5) + (1 + 5) + 1;
        assert_eq!(op.len as usize, expected_len);
        match &op.operand {
            Operand::Place(place) => {
                assert_eq!(place.ptr, OperandRef::Const(2));
                assert_eq!(place.ty, 3);
                assert_eq!(place.projections.len(), 3);
                assert_eq!(
                    place.projections[0],
                    Projection::Element(OperandRef::Local(4))
                );
                assert_eq!(
                    place.projections[1],
                    Projection::Further(OperandRef::Const(1))
                );
                assert_eq!(place.projections[2], Projection::Unaligned);
            }
            other => panic!("expected place, got {:?}", other),
        }
    }

    #[test]
    fn decodes_alloc_storage_construct_extract_call_syscall() {
        let mut bytes = Vec::new();
        // ALLOC_STORAGE ty=2, local=1
        bytes.extend_from_slice(&le16(Opcode::AllocStorage.to_u16()));
        bytes.extend_from_slice(&le32(2));
        bytes.extend_from_slice(&le32(1));
        // CONSTRUCT ty=4, variant=1
        bytes.extend_from_slice(&le16(Opcode::Construct.to_u16()));
        bytes.extend_from_slice(&le32(4));
        bytes.extend_from_slice(&le32(1));
        // EXTRACT ty=4, variant=1, field=2
        bytes.extend_from_slice(&le16(Opcode::Extract.to_u16()));
        bytes.extend_from_slice(&le32(4));
        bytes.extend_from_slice(&le32(1));
        bytes.extend_from_slice(&le32(2));
        // CALL fn_index=9
        bytes.extend_from_slice(&le16(Opcode::Call.to_u16()));
        bytes.extend_from_slice(&le32(9));
        // SYSCALL id=3
        bytes.extend_from_slice(&le16(Opcode::Syscall.to_u16()));
        bytes.extend_from_slice(&le16(3));

        let alloc = decode_at(&bytes, 0).expect("alloc");
        assert_eq!(alloc.opcode, Opcode::AllocStorage);
        assert_eq!(alloc.len, 10);
        assert_eq!(alloc.operand, Operand::AllocStorage { ty: 2, local: 1 });

        let construct = decode_at(&bytes, 10).expect("construct");
        assert_eq!(construct.opcode, Opcode::Construct);
        assert_eq!(construct.len, 10);
        assert_eq!(construct.operand, Operand::Construct { ty: 4, variant: 1 });

        let extract = decode_at(&bytes, 20).expect("extract");
        assert_eq!(extract.opcode, Opcode::Extract);
        assert_eq!(extract.len, 14);
        assert_eq!(
            extract.operand,
            Operand::Extract {
                ty: 4,
                variant: 1,
                field: 2
            }
        );

        let call = decode_at(&bytes, 34).expect("call");
        assert_eq!(call.opcode, Opcode::Call);
        assert_eq!(call.len, 6);
        assert_eq!(call.operand, Operand::Call(9));

        let syscall = decode_at(&bytes, 40).expect("syscall");
        assert_eq!(syscall.opcode, Opcode::Syscall);
        assert_eq!(syscall.len, 4);
        assert_eq!(syscall.operand, Operand::Syscall(3));
    }

    #[test]
    fn decodes_casts() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&le16(Opcode::TruncatingCast.to_u16()));
        bytes.extend_from_slice(&le32(1));
        bytes.extend_from_slice(&le32(2));
        let op = decode_at(&bytes, 0).expect("cast");
        assert_eq!(op.opcode, Opcode::TruncatingCast);
        assert_eq!(op.len, 10);
        assert_eq!(
            op.operand,
            Operand::Cast {
                from_ty: 1,
                to_ty: 2
            }
        );
    }

    #[test]
    fn rejects_unassigned_opcodes_with_bad_opcode() {
        for raw in [0x0008u16, 0x00FF, 0x0105, 0x0701, 0x0801, 0x0900, 0xFFFF] {
            let bytes = raw.to_le_bytes();
            match decode_at(&bytes, 0) {
                Err(err) => assert_eq!(err.code(), ErrorCode::BadOpcode),
                Ok(op) => panic!("unexpected decode of {:?}", op),
            }
        }
    }

    #[test]
    fn rejects_truncated_and_bad_operand_bytes() {
        // Opcode only, missing the u32 target.
        let bytes = le16(Opcode::Jump.to_u16());
        match decode_at(&bytes, 0) {
            Err(err) => assert_eq!(err.code(), ErrorCode::BadCode),
            Ok(op) => panic!("unexpected decode of {:?}", op),
        }
        // Invalid OperandTag 2 in a PlaceEnc.
        let mut bad_tag = Vec::new();
        bad_tag.extend_from_slice(&le16(Opcode::Load.to_u16()));
        bad_tag.push(2u8);
        bad_tag.extend_from_slice(&le32(0));
        bad_tag.extend_from_slice(&le32(0));
        bad_tag.extend_from_slice(&le16(0));
        match decode_at(&bad_tag, 0) {
            Err(err) => assert_eq!(err.code(), ErrorCode::BadOpcode),
            Ok(op) => panic!("unexpected decode of {:?}", op),
        }
        // Invalid ArithType 9.
        let bad_ty = [0x10, 0x04, 0x09, 0x00];
        match decode_at(&bad_ty, 0) {
            Err(err) => assert_eq!(err.code(), ErrorCode::BadOpcode),
            Ok(op) => panic!("unexpected decode of {:?}", op),
        }
        // Invalid AbortKind 5.
        let bad_abort = [0x06, 0x00, 0x05];
        match decode_at(&bad_abort, 0) {
            Err(err) => assert_eq!(err.code(), ErrorCode::BadOpcode),
            Ok(op) => panic!("unexpected decode of {:?}", op),
        }
        // Offset past the end.
        match decode_at(&[0x00, 0x00], 2) {
            Err(err) => assert_eq!(err.code(), ErrorCode::BadCode),
            Ok(op) => panic!("unexpected decode of {:?}", op),
        }
    }
}
