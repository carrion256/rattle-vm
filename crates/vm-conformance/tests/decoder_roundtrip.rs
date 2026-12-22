//! Decoder round-trip properties for every v1 opcode.

use vm_exec_core::decode::decode_at;
use vm_exec_core::op::{DecodedOp, Operand, OperandRef, PlaceEnc, Projection, SwitchTable};
use vm_spec::opcodes::{AbortKind, ArithMode, ArithType, Opcode, ALL_OPCODES};
use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;

const DECODE_OFFSET: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExpectedOperand {
    Plain(Operand),
    Place(PlaceExpect),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlaceExpect {
    ptr: OperandRef,
    ty: u32,
    projections: Vec<Projection>,
}

struct OperandSpec {
    bytes: Vec<u8>,
    expected: ExpectedOperand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocumentedEffect {
    Fixed { pops: u32, pushes: u32 },
    CallParamCount,
    ConstructFieldCount,
}

fn u16_bytes(v: u16) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn u32_bytes(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn arith_bytes() -> Vec<u8> {
    // ArithType::U64 = 3, ArithMode::Strict = 0.
    vec![3, 0]
}

fn place_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    // ptr = Const(2): tag 1 followed by u32 index.
    bytes.push(1);
    bytes.extend_from_slice(&u32_bytes(2));
    // ty = 3, nprj = 4.
    bytes.extend_from_slice(&u32_bytes(3));
    bytes.extend_from_slice(&u16_bytes(4));
    // Field { variant: 1, field: 2 }: tag 0 + two u32s.
    bytes.push(0);
    bytes.extend_from_slice(&u32_bytes(1));
    bytes.extend_from_slice(&u32_bytes(2));
    // Element(Local(4)): tag 1 + OperandRef tag 0 + u32 4.
    bytes.push(1);
    bytes.push(0);
    bytes.extend_from_slice(&u32_bytes(4));
    // Further(Const(5)): tag 2 + OperandRef tag 1 + u32 5.
    bytes.push(2);
    bytes.push(1);
    bytes.extend_from_slice(&u32_bytes(5));
    // Unaligned: tag 3.
    bytes.push(3);
    bytes
}

fn place_expect() -> PlaceExpect {
    PlaceExpect {
        ptr: OperandRef::Const(2),
        ty: 3,
        projections: vec![
            Projection::Field {
                variant: 1,
                field: 2,
            },
            Projection::Element(OperandRef::Local(4)),
            Projection::Further(OperandRef::Const(5)),
            Projection::Unaligned,
        ],
    }
}

fn switch_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&u16_bytes(2));
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&u32_bytes(10));
    bytes.extend_from_slice(&9u64.to_le_bytes());
    bytes.extend_from_slice(&u32_bytes(20));
    bytes.extend_from_slice(&u32_bytes(30));
    bytes
}

fn operand_spec(opcode: Opcode) -> OperandSpec {
    let plain = |operand: Operand| OperandSpec {
        bytes: Vec::new(),
        expected: ExpectedOperand::Plain(operand),
    };
    match opcode {
        Opcode::Return
        | Opcode::Unreachable
        | Opcode::Pop
        | Opcode::Dup
        | Opcode::Swap
        | Opcode::FreeStorage
        | Opcode::PtrEq
        | Opcode::PtrNe => plain(Operand::None),
        Opcode::Jump | Opcode::JumpIfZero | Opcode::Exit => OperandSpec {
            bytes: u32_bytes(0x1122_3344),
            expected: ExpectedOperand::Plain(Operand::Target(0x1122_3344)),
        },
        Opcode::Label => OperandSpec {
            bytes: u32_bytes(0x5566_7788),
            expected: ExpectedOperand::Plain(Operand::Label(0x5566_7788)),
        },
        Opcode::Abort => OperandSpec {
            bytes: vec![0u8],
            expected: ExpectedOperand::Plain(Operand::Abort(AbortKind::UserAbort)),
        },
        Opcode::Switch => OperandSpec {
            bytes: switch_bytes(),
            expected: ExpectedOperand::Plain(Operand::Switch(SwitchTable {
                entries_offset: DECODE_OFFSET + 4,
                n_entries: 2,
                otherwise_target: 30,
            })),
        },
        Opcode::PushConst => OperandSpec {
            bytes: u32_bytes(5),
            expected: ExpectedOperand::Plain(Operand::ConstIndex(5)),
        },
        Opcode::PushStatic => OperandSpec {
            bytes: u32_bytes(9),
            expected: ExpectedOperand::Plain(Operand::StaticIndex(9)),
        },
        Opcode::GetLocal | Opcode::SetLocal => OperandSpec {
            bytes: u32_bytes(6),
            expected: ExpectedOperand::Plain(Operand::Local(6)),
        },
        Opcode::Load | Opcode::Store | Opcode::AddressOf | Opcode::VariantAt => OperandSpec {
            bytes: place_bytes(),
            expected: ExpectedOperand::Place(place_expect()),
        },
        Opcode::AllocStorage => OperandSpec {
            bytes: {
                let mut b = u32_bytes(3);
                b.extend_from_slice(&u32_bytes(5));
                b
            },
            expected: ExpectedOperand::Plain(Operand::AllocStorage { ty: 3, local: 5 }),
        },
        Opcode::UnaryNeg
        | Opcode::UnaryNot
        | Opcode::UnaryAbs
        | Opcode::UnaryLeadingZeros
        | Opcode::UnaryTrailingZeros
        | Opcode::UnaryCountOnes
        | Opcode::UnarySwapBytes
        | Opcode::UnaryReverseBits => OperandSpec {
            bytes: arith_bytes(),
            expected: ExpectedOperand::Plain(Operand::UnaryArith {
                ty: ArithType::U64,
                mode: ArithMode::Strict,
            }),
        },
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
        | Opcode::BinaryThreeWay => OperandSpec {
            bytes: arith_bytes(),
            expected: ExpectedOperand::Plain(Operand::BinaryArith {
                ty: ArithType::U64,
                mode: ArithMode::Strict,
            }),
        },
        Opcode::Cast | Opcode::TruncatingCast | Opcode::SaturatingCast | Opcode::BitCast => {
            OperandSpec {
                bytes: {
                    let mut b = u32_bytes(3);
                    b.extend_from_slice(&u32_bytes(4));
                    b
                },
                expected: ExpectedOperand::Plain(Operand::Cast {
                    from_ty: 3,
                    to_ty: 4,
                }),
            }
        }
        Opcode::Construct => OperandSpec {
            bytes: {
                let mut b = u32_bytes(3);
                b.extend_from_slice(&u32_bytes(1));
                b
            },
            expected: ExpectedOperand::Plain(Operand::Construct { ty: 3, variant: 1 }),
        },
        Opcode::Extract => OperandSpec {
            bytes: {
                let mut b = u32_bytes(3);
                b.extend_from_slice(&u32_bytes(1));
                b.extend_from_slice(&u32_bytes(2));
                b
            },
            expected: ExpectedOperand::Plain(Operand::Extract {
                ty: 3,
                variant: 1,
                field: 2,
            }),
        },
        Opcode::VariantOf | Opcode::SizeOf | Opcode::AlignOf => OperandSpec {
            bytes: u32_bytes(3),
            expected: ExpectedOperand::Plain(Operand::TypeIndex(3)),
        },
        Opcode::Call => OperandSpec {
            bytes: u32_bytes(3),
            expected: ExpectedOperand::Plain(Operand::Call(3)),
        },
        Opcode::Syscall => OperandSpec {
            bytes: u16_bytes(3),
            expected: ExpectedOperand::Plain(Operand::Syscall(3)),
        },
    }
}

fn documented_effect(opcode: Opcode) -> DocumentedEffect {
    use DocumentedEffect::Fixed;
    match opcode {
        Opcode::Return => Fixed { pops: 1, pushes: 0 },
        Opcode::Jump
        | Opcode::Exit
        | Opcode::Label
        | Opcode::Abort
        | Opcode::Unreachable
        | Opcode::Swap
        | Opcode::AllocStorage
        | Opcode::FreeStorage => Fixed { pops: 0, pushes: 0 },
        Opcode::JumpIfZero | Opcode::Switch | Opcode::Pop | Opcode::SetLocal | Opcode::Store => {
            Fixed { pops: 1, pushes: 0 }
        }
        Opcode::PushConst
        | Opcode::PushStatic
        | Opcode::Dup
        | Opcode::GetLocal
        | Opcode::Load
        | Opcode::AddressOf
        | Opcode::VariantAt
        | Opcode::SizeOf
        | Opcode::AlignOf => Fixed { pops: 0, pushes: 1 },
        Opcode::UnaryNeg
        | Opcode::UnaryNot
        | Opcode::UnaryAbs
        | Opcode::UnaryLeadingZeros
        | Opcode::UnaryTrailingZeros
        | Opcode::UnaryCountOnes
        | Opcode::UnarySwapBytes
        | Opcode::UnaryReverseBits
        | Opcode::Cast
        | Opcode::TruncatingCast
        | Opcode::SaturatingCast
        | Opcode::BitCast
        | Opcode::Extract
        | Opcode::VariantOf => Fixed { pops: 1, pushes: 1 },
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
        | Opcode::BinaryThreeWay
        | Opcode::PtrEq
        | Opcode::PtrNe => Fixed { pops: 2, pushes: 1 },
        Opcode::Construct => DocumentedEffect::ConstructFieldCount,
        Opcode::Call => DocumentedEffect::CallParamCount,
        Opcode::Syscall => Fixed {
            pops: v1::arity(3).expect("STORAGE_READ assigned"),
            pushes: 1,
        },
    }
}

fn decoded_stack_effect(decoded: &DecodedOp) -> DocumentedEffect {
    match decoded.opcode {
        Opcode::Construct => DocumentedEffect::ConstructFieldCount,
        Opcode::Call => DocumentedEffect::CallParamCount,
        Opcode::Syscall => match &decoded.operand {
            Operand::Syscall(id) => {
                let arity = v1::arity(u32::from(*id)).expect("assigned syscall id");
                DocumentedEffect::Fixed {
                    pops: arity,
                    pushes: 1,
                }
            }
            other => panic!("SYSCALL decoded with unexpected operand {other:?}"),
        },
        opcode => documented_effect(opcode),
    }
}

fn assert_operand(decoded: &DecodedOp, expected: &ExpectedOperand) {
    match expected {
        ExpectedOperand::Plain(operand) => assert_eq!(&decoded.operand, operand),
        ExpectedOperand::Place(place) => match &decoded.operand {
            Operand::Place(PlaceEnc {
                ptr,
                ty,
                projections,
            }) => {
                assert_eq!(*ptr, place.ptr);
                assert_eq!(*ty, place.ty);
                assert_eq!(projections.as_slice(), place.projections.as_slice());
            }
            other => panic!("expected Place operand, got {other:?}"),
        },
    }
}

#[test]
fn every_all_opcodes_entry_round_trips_operands_and_stack_effects() {
    assert_eq!(ALL_OPCODES.len(), 67, "ALL_OPCODES coverage count");

    for &opcode in &ALL_OPCODES {
        let spec = operand_spec(opcode);
        let mut code = vec![0xAA; DECODE_OFFSET as usize];
        code.extend_from_slice(&opcode.to_u16().to_le_bytes());
        code.extend_from_slice(&spec.bytes);

        let decoded = decode_at(&code, DECODE_OFFSET)
            .unwrap_or_else(|error| panic!("{opcode:?} failed to decode: {error:?}"));

        assert_eq!(decoded.opcode, opcode);
        assert_eq!(
            decoded.len,
            2 + u32::try_from(spec.bytes.len()).expect("operand length fits u32"),
            "{opcode:?} decoded length"
        );
        assert_operand(&decoded, &spec.expected);
        assert_eq!(
            decoded_stack_effect(&decoded),
            documented_effect(opcode),
            "{opcode:?} stack effect"
        );
    }
}

#[test]
fn unassigned_and_reserved_opcodes_decode_to_bad_opcode() {
    let unassigned = [
        0x0008u16, 0x00FF, 0x0105, 0x0202, 0x0306, 0x0408, 0x040F, 0x042B, 0x0504, 0x0605, 0x0701,
        0x0801, 0x0900, 0x09FF, 0x0A00, 0xFFFF,
    ];

    for raw in unassigned {
        assert_eq!(
            Opcode::from_u16(raw),
            None,
            "0x{raw:04X} must be unassigned"
        );
        let bytes = raw.to_le_bytes();
        let error = decode_at(&bytes, 0).expect_err("unassigned opcode must fail");
        assert_eq!(
            error.code(),
            ErrorCode::BadOpcode,
            "0x{raw:04X} must return BadOpcode"
        );
    }
}
