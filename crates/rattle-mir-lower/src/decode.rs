//! Decoders for Rattle packed MIR files (docs/design/lowering.md section 2).
//!
//! Implements the outer Rattle encoding container (file header, Versions, limits
//! with checksums, Bodies/ MirFile payloads) and the inner mir::Pack wire format
//! for Function/Declaration. Evidence: OpenRattle 163b03906d4975a2dda42ca4547afa9171dc39f6
//! compiler/encoding/src/{file,encoder,decoder,compact,checksum}.rt,
//! compiler/cli/src/{header,disk,exports,mir_file}.rt,
//! compiler/backend/bodies/src/{stored,bodies,directory}.rt,
//! compiler/mir/src/{bytes,pack,raw,list,body,rvalue,operator,ty,item,constant,stored,packed}.rt.
//!
//! What is trusted here: nothing. All lengths/counts/discriminants are
//! slice-bounded and checked; malformed input returns LowerError::Malformed or
//! LowerError::LimitExceeded and never panics.

use crate::error::LowerError;
use crate::mir::{
    AbortKind, Arm, BinaryOp, Body, BulkOp, Constant, Declaration, DeclarationKind, Entry, Format,
    Function, FunctionRef, GenericArg, Generics, IntTy, Intrinsic, ItemId, MirProgram, Mode,
    Operand, Ordering, Place, Projection, Repr, Rvalue, Statement, Static, TargetProfile, Term, Ty,
    TypeDefinition, UnaryOp, VectorOp, WideOp,
};

const MAX_DECODE_DEPTH: u32 = 128;
const EXPECTED_TYPE_DEPTH: u32 = 128;

fn malformed(context: impl Into<String>) -> LowerError {
    LowerError::Malformed(context.into())
}

fn limit(what: &'static str, found: u64, max: u64) -> LowerError {
    LowerError::limit(what, found, max)
}

// ---- Rattle file checksum (encoding/src/checksum.rt) -----------------------

const FOR_WORD: u64 = 0xd6b1_4c93_7e25_a8f7;
const FOR_STATE: u64 = 0x8f3a_d52c_69e4_1b7d;

fn mix_lane(state: u64, word: u64) -> u64 {
    (state ^ word.wrapping_mul(FOR_WORD))
        .rotate_left(29)
        .wrapping_mul(FOR_STATE)
}

fn mix_block(mut lanes: [u64; 4], block: &[u8; 32]) -> [u64; 4] {
    for (index, lane) in lanes.iter_mut().enumerate() {
        let start = index * 8;
        let mut word = [0u8; 8];
        word.copy_from_slice(&block[start..start + 8]);
        *lane = mix_lane(*lane, u64::from_le_bytes(word));
    }
    lanes
}

pub(crate) fn checksum(bytes: &[u8]) -> [u8; 8] {
    let mut lanes = [FOR_STATE; 4];
    let (chunks, remainder) = bytes.as_chunks::<32>();
    for block in chunks {
        lanes = mix_block(lanes, block);
    }
    let mut padded = [0u8; 32];
    padded[..remainder.len()].copy_from_slice(remainder);
    lanes = mix_block(lanes, &padded);
    let mut hash = bytes.len() as u64;
    for lane in lanes {
        hash = mix_lane(hash, lane);
    }
    hash.to_le_bytes()
}

fn strip_checksum<'a>(file: &'a [u8], context: &str) -> Result<&'a [u8], LowerError> {
    if file.len() < 8 {
        return Err(malformed(format!("{context}: truncated checksum")));
    }
    let split = file.len() - 8;
    let (payload, sum) = file.split_at(split);
    if sum != checksum(payload) {
        return Err(malformed(format!("{context}: bad checksum")));
    }
    Ok(payload)
}

fn read_to_bytes_u32(bytes: &[u8], context: &str) -> Result<u32, LowerError> {
    if bytes.len() != 12 {
        return Err(malformed(format!("{context}: expected 12 bytes")));
    }
    let payload = strip_checksum(bytes, context)?;
    let mut raw = [0u8; 4];
    raw.copy_from_slice(payload);
    Ok(u32::from_le_bytes(raw))
}

// ---- Outer encoding (compiler/encoding) -----------------------------------

#[derive(Clone)]
struct OuterReader<'a> {
    bytes: &'a [u8],
}

impl<'a> OuterReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        OuterReader { bytes }
    }

    fn remaining(&self) -> usize {
        self.bytes.len()
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn read_raw(&mut self, len: usize) -> Result<&'a [u8], LowerError> {
        if len > self.bytes.len() {
            return Err(malformed("outer encoding: unexpected end of file"));
        }
        let (first, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(first)
    }

    fn read_u8(&mut self) -> Result<u8, LowerError> {
        Ok(self.read_raw(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, LowerError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(malformed("outer encoding: invalid bool byte")),
        }
    }

    fn read_u32(&mut self) -> Result<u32, LowerError> {
        let mut array = [0u8; 4];
        array.copy_from_slice(self.read_raw(4)?);
        Ok(u32::from_le_bytes(array))
    }

    fn read_u64(&mut self) -> Result<u64, LowerError> {
        let mut array = [0u8; 8];
        array.copy_from_slice(self.read_raw(8)?);
        Ok(u64::from_le_bytes(array))
    }

    fn read_compact_u32(&mut self) -> Result<u32, LowerError> {
        let first = self.read_u8()?;
        if first < 255 {
            return Ok(first as u32);
        }
        let value = self.read_u32()?;
        if value < 255 {
            return Err(malformed("outer encoding: non-canonical compact u32"));
        }
        Ok(value)
    }

    fn read_count(&mut self) -> Result<usize, LowerError> {
        let count = self.read_compact_u32()? as usize;
        if count > self.remaining() {
            return Err(malformed(format!(
                "outer encoding: list count {count} exceeds remaining {} bytes",
                self.remaining()
            )));
        }
        Ok(count)
    }

    fn read_short_bytes(&mut self) -> Result<&'a [u8], LowerError> {
        let len = self.read_compact_u32()? as usize;
        self.read_raw(len)
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], LowerError> {
        let len = self.read_u32()? as usize;
        self.read_raw(len)
    }

    fn read_long_bytes(&mut self) -> Result<&'a [u8], LowerError> {
        let len = self.read_u64()?;
        let len = usize::try_from(len)
            .map_err(|_| malformed("outer encoding: long byte string length overflow"))?;
        self.read_raw(len)
    }

    fn read_str(&mut self) -> Result<String, LowerError> {
        let bytes = self.read_short_bytes()?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| malformed("outer encoding: invalid UTF-8 string"))
    }
}

fn parse_header(file: &[u8]) -> Result<(&[u8], &[u8]), LowerError> {
    let rest = file
        .strip_prefix(b"rattle ")
        .ok_or_else(|| malformed("file header: missing rattle prefix"))?;
    let space = rest
        .iter()
        .position(|byte| *byte == b' ')
        .ok_or_else(|| malformed("file header: missing compiler separator"))?;
    let compiler = &rest[..space];
    let after = &rest[space + 1..];
    let newline = after
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| malformed("file header: missing kind newline"))?;
    let kind = &after[..newline];
    let rest = &after[newline + 1..];
    if compiler.len() != 16 || !compiler.iter().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(malformed("file header: malformed compiler source hash"));
    }
    Ok((kind, rest))
}

fn split_versions(bytes: &[u8]) -> Result<&[u8], LowerError> {
    let mut reader = OuterReader::new(bytes);
    let len = reader.read_u64()?;
    let len =
        usize::try_from(len).map_err(|_| malformed("file versions: length does not fit usize"))?;
    let encoded = reader.read_raw(len)?;
    // Versions are compared by link_versions; the lowerer has no dependency
    // database, so the encoded map is accepted as opaque and bounded here.
    let _ = encoded;
    Ok(reader.bytes)
}

fn parse_limits(bytes: &[u8]) -> Result<(&[u8], u32), LowerError> {
    if bytes.len() < 12 {
        return Err(malformed("file limits: truncated CompilationConfig"));
    }
    let (head, rest) = bytes.split_at(12);
    let depth = read_to_bytes_u32(head, "file limits")?;
    if depth != EXPECTED_TYPE_DEPTH {
        return Err(malformed(format!(
            "file limits: CompilationConfig max_type_depth {depth} does not match expected {EXPECTED_TYPE_DEPTH}"
        )));
    }
    Ok((rest, depth))
}

fn check_file_header<'a>(
    file: &'a [u8],
    expected_kind: &[u8],
) -> Result<(usize, &'a [u8]), LowerError> {
    let (kind, after_header) = parse_header(file)?;
    if kind != expected_kind {
        return Err(malformed(format!(
            "file header: wrong kind {:?}, expected {:?}",
            String::from_utf8_lossy(kind),
            String::from_utf8_lossy(expected_kind)
        )));
    }
    let after_versions = split_versions(after_header)?;
    let (after_limits, _) = parse_limits(after_versions)?;
    let consumed = file.len() - after_limits.len();
    Ok((consumed, after_limits))
}

// ---- Inner mir::Pack decoding ---------------------------------------------

#[derive(Clone)]
struct PackReader<'a> {
    bytes: &'a [u8],
}

impl<'a> PackReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        PackReader { bytes }
    }

    fn remaining(&self) -> usize {
        self.bytes.len()
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn read_raw(&mut self, len: usize) -> Result<&'a [u8], LowerError> {
        if len > self.bytes.len() {
            return Err(malformed("mir pack: unexpected end of bytes"));
        }
        let (first, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(first)
    }

    fn read_u8(&mut self) -> Result<u8, LowerError> {
        Ok(self.read_raw(1)?[0])
    }

    fn read_u32_fixed(&mut self) -> Result<u32, LowerError> {
        let mut array = [0u8; 4];
        array.copy_from_slice(self.read_raw(4)?);
        Ok(u32::from_le_bytes(array))
    }

    fn read_u64_fixed(&mut self) -> Result<u64, LowerError> {
        let mut array = [0u8; 8];
        array.copy_from_slice(self.read_raw(8)?);
        Ok(u64::from_le_bytes(array))
    }

    fn read_u32(&mut self) -> Result<u32, LowerError> {
        let first = self.read_u8()?;
        if first < 255 {
            return Ok(first as u32);
        }
        let value = self.read_u32_fixed()?;
        if value < 255 {
            return Err(malformed("mir pack: non-canonical compact u32"));
        }
        Ok(value)
    }

    fn read_u64(&mut self) -> Result<u64, LowerError> {
        self.read_u64_fixed()
    }

    fn read_u128(&mut self) -> Result<u128, LowerError> {
        match self.read_u8()? {
            0 => Ok(self.read_u32()? as u128),
            1 => Ok(self.read_u64()? as u128),
            2 => {
                let low = self.read_u64()? as u128;
                let high = self.read_u64()? as u128;
                Ok(low + (high << 64))
            }
            _ => Err(malformed("mir pack: invalid u128 tag")),
        }
    }

    fn read_i64(&mut self) -> Result<i64, LowerError> {
        let negative = self.read_u8()?;
        if negative > 1 {
            return Err(malformed("mir pack: invalid i64 sign byte"));
        }
        let distance = self.read_u64()?;
        let distance = i64::try_from(distance)
            .map_err(|_| malformed("mir pack: i64 distance out of range"))?;
        if negative == 1 {
            Ok(-1 - distance)
        } else {
            Ok(distance)
        }
    }

    fn read_counted(&mut self) -> Result<&'a [u8], LowerError> {
        let len = self.read_u32_fixed()? as usize;
        self.read_raw(len)
    }

    fn read_option_tag(&mut self) -> Result<bool, LowerError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(malformed("mir pack: invalid Option tag")),
        }
    }

    fn read_raw_list(&mut self) -> Result<(u32, PackReader<'a>), LowerError> {
        let first = self.read_u32()?;
        if first == 0 {
            return Ok((0, PackReader::new(&self.bytes[..0])));
        }
        let count = first - 1;
        let bytes = self.read_counted()?;
        if count as usize > bytes.len() {
            return Err(malformed(format!(
                "mir pack: raw list count {count} exceeds {} element bytes",
                bytes.len()
            )));
        }
        Ok((count, PackReader::new(bytes)))
    }

    fn read_list<T>(
        &mut self,
        depth: u32,
        mut parse: impl FnMut(&mut PackReader<'a>, u32) -> Result<T, LowerError>,
    ) -> Result<Vec<T>, LowerError> {
        let (count, mut inner) = self.read_raw_list()?;
        if count == 0 && !inner.is_empty() {
            return Err(malformed("mir pack: empty list carries trailing bytes"));
        }
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(parse(&mut inner, depth + 1)?);
        }
        Ok(items)
    }
}

fn check_depth(depth: u32) -> Result<(), LowerError> {
    if depth > MAX_DECODE_DEPTH {
        return Err(limit("decode_depth", depth as u64, MAX_DECODE_DEPTH as u64));
    }
    Ok(())
}

fn expect_exhausted(reader: &PackReader<'_>, context: &str) -> Result<(), LowerError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(malformed(format!(
            "{context}: {} trailing bytes",
            reader.remaining()
        )))
    }
}

fn parse_bool_pack(reader: &mut PackReader<'_>) -> Result<bool, LowerError> {
    match reader.read_u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(malformed("mir pack: invalid bool byte")),
    }
}

fn parse_int_ty(reader: &mut PackReader<'_>, depth: u32) -> Result<IntTy, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(IntTy::U8),
        1 => Ok(IntTy::U16),
        2 => Ok(IntTy::U32),
        3 => Ok(IntTy::U64),
        4 => Ok(IntTy::U128),
        5 => Ok(IntTy::I8),
        6 => Ok(IntTy::I16),
        7 => Ok(IntTy::I32),
        8 => Ok(IntTy::I64),
        9 => Ok(IntTy::I128),
        _ => Err(malformed("mir pack: invalid IntTy discriminant")),
    }
}

fn parse_format(reader: &mut PackReader<'_>, depth: u32) -> Result<Format, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Format::Binary32),
        1 => Ok(Format::Binary64),
        _ => Err(malformed("mir pack: invalid Format discriminant")),
    }
}

fn parse_ty(reader: &mut PackReader<'_>, depth: u32) -> Result<Ty, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Ty::Unit),
        1 => Ok(Ty::Bool),
        2 => Ok(Ty::Usize),
        3 => Ok(Ty::Isize),
        4 => Ok(Ty::RawPointer),
        5 => Ok(Ty::NonNull),
        6 => Ok(Ty::Int(parse_int_ty(reader, depth + 1)?)),
        7 => Ok(Ty::Float(parse_format(reader, depth + 1)?)),
        8 => Ok(Ty::MaybeNan(parse_format(reader, depth + 1)?)),
        9 => Ok(Ty::Term(reader.read_u32()?)),
        _ => Err(malformed("mir pack: invalid Ty discriminant")),
    }
}

fn parse_term(reader: &mut PackReader<'_>, depth: u32) -> Result<Term, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Term::Type(parse_ty(reader, depth + 1)?)),
        1 => Ok(Term::FixedArray(
            parse_ty(reader, depth + 1)?,
            reader.read_u64()?,
        )),
        2 => Ok(Term::FixedSimd(
            parse_ty(reader, depth + 1)?,
            reader.read_u32()?,
        )),
        3 => Ok(Term::MaybeUninit(parse_ty(reader, depth + 1)?)),
        4 => {
            let id = reader.read_u64()?;
            let args = reader.read_list(depth, |inner, d| {
                check_depth(d)?;
                inner.read_u32()
            })?;
            Ok(Term::Named(id, args))
        }
        5 => Ok(Term::Const(reader.read_u64()?)),
        6 => Ok(Term::Array(reader.read_u32()?, reader.read_u32()?)),
        7 => Ok(Term::Simd(reader.read_u32()?, reader.read_u32()?)),
        8 => {
            let id = reader.read_u64()?;
            let args = reader.read_list(depth, |inner, d| {
                check_depth(d)?;
                inner.read_u32()
            })?;
            Ok(Term::Impl(id, args))
        }
        9 => Ok(Term::Part(reader.read_u32()?, reader.read_u32()?)),
        10 => {
            let witness = reader.read_u32()?;
            let args = reader.read_list(depth, |inner, d| {
                check_depth(d)?;
                inner.read_u32()
            })?;
            Ok(Term::Apply(witness, args))
        }
        _ => Err(malformed("mir pack: invalid Term discriminant")),
    }
}

fn parse_generics(reader: &mut PackReader<'_>, depth: u32) -> Result<Generics, LowerError> {
    check_depth(depth)?;
    let parameter_count = reader.read_u32()?;
    let terms = reader.read_list(depth, |inner, d| parse_term(inner, d))?;
    Ok(Generics {
        parameter_count,
        terms,
    })
}

fn parse_operand(reader: &mut PackReader<'_>, depth: u32) -> Result<Operand, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Operand::Copy(reader.read_u32()?)),
        1 => Ok(Operand::Constant(
            parse_ty(reader, depth + 1)?,
            reader.read_u64()?,
        )),
        2 => Ok(Operand::WideConstant(
            parse_ty(reader, depth + 1)?,
            reader.read_u128()?,
        )),
        _ => Err(malformed("mir pack: invalid Operand discriminant")),
    }
}

fn parse_projection(reader: &mut PackReader<'_>, depth: u32) -> Result<Projection, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Projection::Field(reader.read_u32()?, reader.read_u32()?)),
        1 => Ok(Projection::Element(parse_operand(reader, depth + 1)?)),
        2 => Ok(Projection::Further(parse_operand(reader, depth + 1)?)),
        3 => Ok(Projection::Unaligned),
        _ => Err(malformed("mir pack: invalid Projection discriminant")),
    }
}

fn parse_place(reader: &mut PackReader<'_>, depth: u32) -> Result<Place, LowerError> {
    check_depth(depth)?;
    let pointer = parse_operand(reader, depth + 1)?;
    let ty = parse_ty(reader, depth + 1)?;
    let projections = reader.read_list(depth, |inner, d| parse_projection(inner, d))?;
    Ok(Place {
        pointer,
        ty,
        projections,
    })
}

fn parse_generic_arg(reader: &mut PackReader<'_>, depth: u32) -> Result<GenericArg, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(GenericArg::Known(reader.read_u32()?)),
        1 => Ok(GenericArg::FromTable(parse_operand(reader, depth + 1)?)),
        2 => Ok(GenericArg::TablePart(
            parse_operand(reader, depth + 1)?,
            reader.read_u32()?,
        )),
        _ => Err(malformed("mir pack: invalid GenericArg discriminant")),
    }
}

fn parse_function_ref(reader: &mut PackReader<'_>, depth: u32) -> Result<FunctionRef, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => {
            let id = reader.read_u64()?;
            let args = reader.read_list(depth, |inner, d| parse_generic_arg(inner, d))?;
            Ok(FunctionRef::Function(id, args))
        }
        1 => {
            let witness = parse_generic_arg(reader, depth + 1)?;
            let trait_id = reader.read_u64()?;
            let method = reader.read_u32()?;
            let args = reader.read_list(depth, |inner, d| parse_generic_arg(inner, d))?;
            Ok(FunctionRef::Method(witness, trait_id, method, args))
        }
        2 => Ok(FunctionRef::Indirect(parse_operand(reader, depth + 1)?)),
        3 => Ok(FunctionRef::IndirectC(parse_operand(reader, depth + 1)?)),
        _ => Err(malformed("mir pack: invalid FunctionRef discriminant")),
    }
}

fn parse_mode(reader: &mut PackReader<'_>, depth: u32) -> Result<Mode, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Mode::Strict),
        1 => Ok(Mode::Wrapping),
        2 => Ok(Mode::Saturating),
        3 => Ok(Mode::AnyNan),
        _ => Err(malformed("mir pack: invalid Mode discriminant")),
    }
}

fn parse_rounding(
    reader: &mut PackReader<'_>,
    depth: u32,
) -> Result<crate::mir::Rounding, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(crate::mir::Rounding::TowardZero),
        1 => Ok(crate::mir::Rounding::TowardNegative),
        2 => Ok(crate::mir::Rounding::TowardPositive),
        3 => Ok(crate::mir::Rounding::TiesAway),
        4 => Ok(crate::mir::Rounding::TiesEven),
        _ => Err(malformed("mir pack: invalid Rounding discriminant")),
    }
}

fn parse_unary_op(reader: &mut PackReader<'_>, depth: u32) -> Result<UnaryOp, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(UnaryOp::Neg),
        1 => Ok(UnaryOp::Not),
        2 => Ok(UnaryOp::Abs(parse_mode(reader, depth + 1)?)),
        3 => Ok(UnaryOp::LeadingZeros),
        4 => Ok(UnaryOp::TrailingZeros),
        5 => Ok(UnaryOp::CountOnes),
        6 => Ok(UnaryOp::SwapBytes),
        7 => Ok(UnaryOp::ReverseBits),
        8 => Ok(UnaryOp::IsNan),
        9 => Ok(UnaryOp::Canonical),
        10 => Ok(UnaryOp::Sqrt(parse_mode(reader, depth + 1)?)),
        11 => Ok(UnaryOp::ToWhole(
            parse_mode(reader, depth + 1)?,
            parse_rounding(reader, depth + 1)?,
        )),
        _ => Err(malformed("mir pack: invalid UnaryOp discriminant")),
    }
}

fn parse_binary_op(reader: &mut PackReader<'_>, depth: u32) -> Result<BinaryOp, LowerError> {
    check_depth(depth)?;
    let with_mode = |reader: &mut PackReader<'_>, ctor: fn(Mode) -> BinaryOp| {
        Ok(ctor(parse_mode(reader, depth + 1)?))
    };
    match reader.read_u8()? {
        0 => with_mode(reader, BinaryOp::Add),
        1 => with_mode(reader, BinaryOp::Sub),
        2 => with_mode(reader, BinaryOp::Mul),
        3 => with_mode(reader, BinaryOp::Div),
        4 => with_mode(reader, BinaryOp::Rem),
        5 => with_mode(reader, BinaryOp::Min),
        6 => with_mode(reader, BinaryOp::Max),
        7 => with_mode(reader, BinaryOp::Minimum),
        8 => with_mode(reader, BinaryOp::Maximum),
        9 => Ok(BinaryOp::CopySign),
        10 => Ok(BinaryOp::BitAnd),
        11 => Ok(BinaryOp::BitOr),
        12 => Ok(BinaryOp::BitXor),
        13 => Ok(BinaryOp::BitNand),
        14 => with_mode(reader, BinaryOp::Shl),
        15 => with_mode(reader, BinaryOp::Shr),
        16 => Ok(BinaryOp::RotateLeft),
        17 => Ok(BinaryOp::RotateRight),
        18 => Ok(BinaryOp::BitDeposit),
        19 => Ok(BinaryOp::BitExtract),
        20 => Ok(BinaryOp::CarrylessMul),
        21 => Ok(BinaryOp::Eq),
        22 => Ok(BinaryOp::Ne),
        23 => Ok(BinaryOp::Lt),
        24 => Ok(BinaryOp::Le),
        25 => Ok(BinaryOp::Gt),
        26 => Ok(BinaryOp::Ge),
        27 => Ok(BinaryOp::ThreeWay),
        _ => Err(malformed("mir pack: invalid BinaryOp discriminant")),
    }
}

fn parse_wide_op(reader: &mut PackReader<'_>, depth: u32) -> Result<WideOp, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(WideOp::OverflowingAdd),
        1 => Ok(WideOp::OverflowingSub),
        2 => Ok(WideOp::OverflowingMul),
        3 => Ok(WideOp::WideningMul),
        4 => Ok(WideOp::WideningCarrylessMul),
        _ => Err(malformed("mir pack: invalid WideOp discriminant")),
    }
}

fn parse_bulk_op(reader: &mut PackReader<'_>, depth: u32) -> Result<BulkOp, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(BulkOp::CopyBytes),
        1 => Ok(BulkOp::CopyNonoverlapping),
        2 => Ok(BulkOp::FillBytes),
        3 => Ok(BulkOp::CompareBytes),
        _ => Err(malformed("mir pack: invalid BulkOp discriminant")),
    }
}

fn parse_ordering(reader: &mut PackReader<'_>, depth: u32) -> Result<Ordering, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Ordering::AcquireRelease),
        1 => Ok(Ordering::SeqCst),
        _ => Err(malformed("mir pack: invalid Ordering discriminant")),
    }
}

fn parse_intrinsic(reader: &mut PackReader<'_>, depth: u32) -> Result<Intrinsic, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Intrinsic::Wide(
            parse_wide_op(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
        )),
        1 => Ok(Intrinsic::FunnelShl),
        2 => Ok(Intrinsic::FunnelShr),
        3 => Ok(Intrinsic::Select(parse_ty(reader, depth + 1)?)),
        4 => Ok(Intrinsic::Repeat(parse_ty(reader, depth + 1)?)),
        5 => Ok(Intrinsic::BlackBox(parse_ty(reader, depth + 1)?)),
        6 => Ok(Intrinsic::Transmute(
            parse_ty(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
        )),
        7 => Ok(Intrinsic::Prefetch),
        8 => Ok(Intrinsic::SpinLoop),
        9 => Ok(Intrinsic::Offset),
        10 => Ok(Intrinsic::Distance),
        11 => Ok(Intrinsic::Addr),
        12 => Ok(Intrinsic::WithAddr),
        13 => Ok(Intrinsic::ExposeProvenance),
        14 => Ok(Intrinsic::WithExposedProvenance),
        15 => Ok(Intrinsic::MapPages),
        16 => Ok(Intrinsic::UnmapPages),
        17 => Ok(Intrinsic::AtomicLoad(
            parse_ordering(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
        )),
        18 => Ok(Intrinsic::AtomicStore(
            parse_ordering(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
        )),
        19 => Ok(Intrinsic::Swap(
            parse_ordering(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
        )),
        20 => Ok(Intrinsic::CompareExchange(
            parse_ordering(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
        )),
        21 => Ok(Intrinsic::Fetch(
            parse_binary_op(reader, depth + 1)?,
            parse_ordering(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
        )),
        22 => Ok(Intrinsic::Fence),
        23 => Ok(Intrinsic::Spawn),
        24 => Ok(Intrinsic::Wait),
        25 => Ok(Intrinsic::Wake),
        26 => {
            let bytes = reader.read_counted()?;
            Ok(Intrinsic::SystemCall(bytes.to_vec()))
        }
        27 => Ok(Intrinsic::RemapPages),
        _ => Err(malformed("mir pack: invalid Intrinsic discriminant")),
    }
}

fn parse_mask(reader: &mut PackReader<'_>, depth: u32) -> Result<(), LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0..=3 => {
            let _ = parse_operand(reader, depth + 1)?;
            Ok(())
        }
        _ => Err(malformed("mir pack: invalid Mask discriminant")),
    }
}

fn parse_vector_op(reader: &mut PackReader<'_>, depth: u32) -> Result<VectorOp, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => {
            let _ = parse_rvalue(reader, depth + 1)?;
            Ok(VectorOp::EachLane)
        }
        1 => {
            let _ = parse_rvalue(reader, depth + 1)?;
            Ok(VectorOp::AllOnesIf)
        }
        2 => Ok(VectorOp::LaneIndices),
        3 => {
            parse_mask(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::Select)
        }
        4 => {
            let _ = parse_binary_op(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::Fold)
        }
        5 => {
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::GetLane)
        }
        6 => {
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::SetLane)
        }
        7 => {
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            let _ = reader.read_list(depth, |inner, d| {
                check_depth(d)?;
                inner.read_u32()
            })?;
            Ok(VectorOp::Shuffle)
        }
        8 => {
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::ShuffleBy)
        }
        9 => {
            if reader.read_option_tag()? {
                let _ = reader.read_u32()?;
            }
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::Swizzle)
        }
        10 => {
            parse_mask(reader, depth + 1)?;
            Ok(VectorOp::ToBools)
        }
        11 => {
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::ToBitmask)
        }
        12 => {
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::FromArray)
        }
        13 => {
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::ToArray)
        }
        14 => {
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::Reinterpret)
        }
        15 => {
            parse_mask(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::MaskedLoad)
        }
        16 => {
            parse_mask(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::Gather)
        }
        17 => {
            parse_mask(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::MaskedStore)
        }
        18 => {
            parse_mask(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::Scatter)
        }
        19 => {
            let _ = parse_operand(reader, depth + 1)?;
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::Sha256Rounds)
        }
        20 => {
            let _ = parse_operand(reader, depth + 1)?;
            Ok(VectorOp::Sha256Schedule)
        }
        _ => Err(malformed("mir pack: invalid VectorOp discriminant")),
    }
}

fn parse_rvalue(reader: &mut PackReader<'_>, depth: u32) -> Result<Rvalue, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Rvalue::Operand(parse_operand(reader, depth + 1)?)),
        1 => Ok(Rvalue::Unary(
            parse_unary_op(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        2 => Ok(Rvalue::Binary(
            parse_binary_op(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        3 => Ok(Rvalue::MulAdd(
            parse_mode(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        4 => Ok(Rvalue::Cast(
            parse_ty(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        5 => Ok(Rvalue::TruncatingCast(
            parse_ty(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        6 => Ok(Rvalue::SaturatingCast(
            parse_ty(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        7 => Ok(Rvalue::BitCast(
            parse_ty(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        8 => Ok(Rvalue::RoundingCast(
            parse_mode(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
            parse_ty(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        9 => Ok(Rvalue::ChooseBits(
            parse_format(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        10 => {
            let ty = parse_ty(reader, depth + 1)?;
            let variant = reader.read_u32()?;
            let fields = reader.read_list(depth, |inner, d| parse_operand(inner, d))?;
            Ok(Rvalue::Construct(ty, variant, fields))
        }
        11 => Ok(Rvalue::Extract(
            parse_operand(reader, depth + 1)?,
            reader.read_u32()?,
            reader.read_u32()?,
        )),
        12 => Ok(Rvalue::VariantOf(parse_operand(reader, depth + 1)?)),
        13 => Ok(Rvalue::Load(parse_place(reader, depth + 1)?)),
        14 => Ok(Rvalue::AddressOf(parse_place(reader, depth + 1)?)),
        15 => Ok(Rvalue::VariantAt(parse_place(reader, depth + 1)?)),
        16 => Ok(Rvalue::SizeOf(parse_ty(reader, depth + 1)?)),
        17 => Ok(Rvalue::AlignOf(parse_ty(reader, depth + 1)?)),
        18 => Ok(Rvalue::SizeFrom(parse_generic_arg(reader, depth + 1)?)),
        19 => Ok(Rvalue::AlignFrom(parse_generic_arg(reader, depth + 1)?)),
        20 => Ok(Rvalue::ConstValue(reader.read_u32()?)),
        21 => Ok(Rvalue::IsSame(
            parse_generic_arg(reader, depth + 1)?,
            parse_generic_arg(reader, depth + 1)?,
        )),
        22 => Ok(Rvalue::FunctionPointer(parse_function_ref(
            reader,
            depth + 1,
        )?)),
        23 => Ok(Rvalue::CFunctionPointer(reader.read_u64()?)),
        24 => Ok(Rvalue::TablePointer(reader.read_u32()?)),
        25 => Ok(Rvalue::StaticPointer(reader.read_u64()?)),
        26 => Ok(Rvalue::ThreadLocalPointer(reader.read_u64()?)),
        27 => {
            let intrinsic = parse_intrinsic(reader, depth + 1)?;
            let operands = reader.read_list(depth, |inner, d| parse_operand(inner, d))?;
            Ok(Rvalue::Intrinsic(intrinsic, operands))
        }
        _ => Err(malformed("mir pack: invalid Rvalue discriminant")),
    }
}

fn parse_abort_kind(reader: &mut PackReader<'_>, depth: u32) -> Result<AbortKind, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(AbortKind::UserAbort),
        1 => Ok(AbortKind::StackOverflow),
        2 => Ok(AbortKind::HeapOverflow),
        3 => Ok(AbortKind::TypeOverflow),
        4 => Ok(AbortKind::TableOverflow),
        _ => Err(malformed("mir pack: invalid AbortKind discriminant")),
    }
}

fn parse_arm(reader: &mut PackReader<'_>, depth: u32) -> Result<Arm, LowerError> {
    check_depth(depth)?;
    let keys = reader.read_list(depth, |inner, d| {
        check_depth(d)?;
        inner.read_u128()
    })?;
    let body = parse_body(reader, depth + 1)?;
    Ok(Arm { keys, body })
}

fn parse_body(reader: &mut PackReader<'_>, depth: u32) -> Result<Body, LowerError> {
    check_depth(depth)?;
    let (count, mut inner) = reader.read_raw_list()?;
    if count == 0 && !inner.is_empty() {
        return Err(malformed("mir pack: empty body carries trailing bytes"));
    }
    let mut body = Vec::new();
    for _ in 0..count {
        body.push(parse_statement(&mut inner, depth + 1)?);
    }
    Ok(body)
}

fn parse_statement(reader: &mut PackReader<'_>, depth: u32) -> Result<Statement, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Statement::Assign(
            reader.read_u32()?,
            parse_rvalue(reader, depth + 1)?,
        )),
        1 => Ok(Statement::Store(
            parse_place(reader, depth + 1)?,
            parse_operand(reader, depth + 1)?,
        )),
        2 => Ok(Statement::Vector(
            reader.read_u32()?,
            parse_vector_op(reader, depth + 1)?,
        )),
        3 => Ok(Statement::Bulk(
            reader.read_u32()?,
            parse_bulk_op(reader, depth + 1)?,
            reader.read_list(depth, |inner, d| parse_operand(inner, d))?,
        )),
        4 => Ok(Statement::Call(
            reader.read_u32()?,
            parse_function_ref(reader, depth + 1)?,
            reader.read_list(depth, |inner, d| parse_operand(inner, d))?,
        )),
        5 => Ok(Statement::ReadConstant(
            reader.read_u32()?,
            parse_generic_arg(reader, depth + 1)?,
            reader.read_u64()?,
            reader.read_u32()?,
        )),
        6 => Ok(Statement::WithStorage(
            reader.read_u32()?,
            parse_ty(reader, depth + 1)?,
            parse_body(reader, depth + 1)?,
        )),
        7 => Ok(Statement::WithWitness(
            parse_operand(reader, depth + 1)?,
            reader.read_u64()?,
            reader.read_list(depth, |inner, d| parse_term(inner, d))?,
            reader.read_list(depth, |inner, d| parse_ty(inner, d))?,
            parse_body(reader, depth + 1)?,
        )),
        8 => Ok(Statement::Cond(
            parse_operand(reader, depth + 1)?,
            parse_body(reader, depth + 1)?,
            parse_body(reader, depth + 1)?,
        )),
        9 => Ok(Statement::Switch(
            parse_operand(reader, depth + 1)?,
            reader.read_list(depth, |inner, d| parse_arm(inner, d))?,
            parse_body(reader, depth + 1)?,
        )),
        10 => Ok(Statement::Block(parse_body(reader, depth + 1)?)),
        11 => Ok(Statement::Loop(parse_body(reader, depth + 1)?)),
        12 => Ok(Statement::Exit(reader.read_u32()?)),
        13 => Ok(Statement::Return(parse_operand(reader, depth + 1)?)),
        14 => Ok(Statement::Label(reader.read_u32()?)),
        15 => Ok(Statement::Abort(parse_abort_kind(reader, depth + 1)?)),
        16 => Ok(Statement::Unreachable),
        _ => Err(malformed("mir pack: invalid Statement discriminant")),
    }
}

fn parse_entry(reader: &mut PackReader<'_>, depth: u32) -> Result<Entry, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Entry::Start),
        1 => {
            let _ = parse_place(reader, depth + 1)?;
            let _ = reader.read_u32()?;
            let _ = reader.read_u32()?;
            Ok(Entry::Resume)
        }
        _ => Err(malformed("mir pack: invalid Entry discriminant")),
    }
}

fn parse_constants(reader: &mut PackReader<'_>, depth: u32) -> Result<Vec<Constant>, LowerError> {
    check_depth(depth)?;
    let (count, mut inner) = reader.read_raw_list()?;
    if count == 0 {
        let mut constants = Vec::new();
        while !inner.is_empty() {
            let byte = inner.read_u8()?;
            constants.push(Constant::Scalar(Ty::Int(IntTy::U8), byte as u128));
        }
        return Ok(constants);
    }
    let mut constants = Vec::new();
    for _ in 0..count {
        constants.push(parse_constant(&mut inner, depth + 1)?);
    }
    Ok(constants)
}

fn parse_constant(reader: &mut PackReader<'_>, depth: u32) -> Result<Constant, LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => Ok(Constant::Scalar(
            parse_ty(reader, depth + 1)?,
            reader.read_u128()?,
        )),
        1 => {
            let ty = parse_ty(reader, depth + 1)?;
            let variant = reader.read_u32()?;
            let fields = parse_constants(reader, depth + 1)?;
            Ok(Constant::Aggregate(ty, variant, fields))
        }
        2 => {
            let id = reader.read_u64()?;
            let args = reader.read_list(depth, |inner, d| {
                check_depth(d)?;
                inner.read_u32()
            })?;
            Ok(Constant::Function(id, args))
        }
        3 => Ok(Constant::Table(reader.read_u32()?)),
        4 => Ok(Constant::Static(reader.read_u64()?, reader.read_u64()?)),
        5 => {
            let ty = parse_ty(reader, depth + 1)?;
            let count = reader.read_u64()?;
            let (repeated_count, mut repeated) = reader.read_raw_list()?;
            if repeated_count != 1 {
                return Err(malformed(format!(
                    "mir pack: Repeated list has {repeated_count} elements, expected 1"
                )));
            }
            let element = parse_constant(&mut repeated, depth + 1)?;
            Ok(Constant::Repeat(ty, count, Box::new(element)))
        }
        _ => Err(malformed("mir pack: invalid Constant discriminant")),
    }
}

fn parse_repr(reader: &mut PackReader<'_>, depth: u32) -> Result<Repr, LowerError> {
    check_depth(depth)?;
    let orders = reader.read_list(depth, |inner, d| {
        inner.read_list(d, |item, dd| {
            check_depth(dd)?;
            item.read_u32()
        })
    })?;
    let discriminants = reader.read_list(depth, |inner, d| {
        check_depth(d)?;
        inner.read_i64()
    })?;
    let tag = if reader.read_option_tag()? {
        Some(parse_int_ty(reader, depth + 1)?)
    } else {
        None
    };
    let align = reader.read_u64()?;
    let valid = if reader.read_option_tag()? {
        Some((reader.read_u64()?, reader.read_u64()?))
    } else {
        None
    };
    Ok(Repr {
        orders,
        discriminants,
        tag,
        align,
        valid,
    })
}

fn parse_impl_constant(reader: &mut PackReader<'_>, depth: u32) -> Result<(), LowerError> {
    check_depth(depth)?;
    match reader.read_u8()? {
        0 => {
            let _ = reader.read_u64()?;
            Ok(())
        }
        1 => {
            let _ = reader.read_u32()?;
            let _ = reader.read_u64()?;
            let _ = reader.read_u32()?;
            Ok(())
        }
        2 => {
            let _ = reader.read_u32()?;
            Ok(())
        }
        _ => Err(malformed("mir pack: invalid ImplConstant discriminant")),
    }
}

fn parse_impl(reader: &mut PackReader<'_>, depth: u32) -> Result<(), LowerError> {
    check_depth(depth)?;
    let _ = reader.read_u64()?;
    let _ = parse_generics(reader, depth + 1)?;
    let _ = reader.read_list(depth, |inner, d| {
        check_depth(d)?;
        inner.read_u32()
    })?;
    let _ = reader.read_list(depth, |inner, d| parse_impl_constant(inner, d))?;
    let _ = reader.read_list(depth, |inner, d| {
        check_depth(d)?;
        let _ = inner.read_u64()?;
        inner.read_list(d, |item, dd| {
            check_depth(dd)?;
            item.read_u32()
        })
    })?;
    Ok(())
}

fn parse_type_definition(
    reader: &mut PackReader<'_>,
    depth: u32,
) -> Result<TypeDefinition, LowerError> {
    check_depth(depth)?;
    let generics = parse_generics(reader, depth + 1)?;
    let variants = reader.read_list(depth, |inner, d| {
        inner.read_list(d, |field, dd| parse_ty(field, dd))
    })?;
    let repr = parse_repr(reader, depth + 1)?;
    let hides_niche = parse_bool_pack(reader)?;
    Ok(TypeDefinition {
        generics,
        variants,
        repr,
        hides_niche,
    })
}

pub(crate) fn decode_function(
    id: ItemId,
    name: String,
    bytes: &[u8],
) -> Result<Function, LowerError> {
    let mut reader = PackReader::new(bytes);
    let generics = parse_generics(&mut reader, 0)?;
    let parameters = reader.read_list(0, |inner, d| parse_ty(inner, d))?;
    let result = parse_ty(&mut reader, 0)?;
    let variables = reader.read_list(0, |inner, d| parse_ty(inner, d))?;
    let entry = parse_entry(&mut reader, 0)?;
    let body = parse_body(&mut reader, 0)?;
    expect_exhausted(&reader, "packed function")?;
    Ok(Function {
        id,
        name,
        generics,
        parameters,
        result,
        variables,
        entry,
        body,
    })
}

pub(crate) fn decode_declaration(
    id: ItemId,
    name: &str,
    bytes: &[u8],
) -> Result<Declaration, LowerError> {
    let mut reader = PackReader::new(bytes);
    let kind = match reader.read_u8()? {
        0 => DeclarationKind::Type(parse_type_definition(&mut reader, 0)?),
        1 => {
            parse_impl(&mut reader, 0)?;
            DeclarationKind::Impl
        }
        2 => {
            let _terms = reader.read_list(0, |inner, d| parse_term(inner, d))?;
            let _ty = parse_ty(&mut reader, 0)?;
            DeclarationKind::ThreadLocal
        }
        3 => {
            let static_id = reader.read_u64()?;
            let terms = reader.read_list(0, |inner, d| parse_term(inner, d))?;
            let ty = parse_ty(&mut reader, 0)?;
            let initial = parse_constant(&mut reader, 0)?;
            let writable = parse_bool_pack(&mut reader)?;
            DeclarationKind::Static(Static {
                id: static_id,
                name: name.to_owned(),
                terms,
                ty,
                initial,
                writable,
            })
        }
        _ => return Err(malformed("mir pack: invalid Declaration discriminant")),
    };
    expect_exhausted(&reader, "packed declaration")?;
    Ok(Declaration {
        id,
        name: name.to_owned(),
        kind,
    })
}

// ---- Bodies export decoding -----------------------------------------------

struct StoredDefined {
    id: ItemId,
    name: String,
    function_bytes: Vec<u8>,
}

fn parse_defined_stored(reader: &mut OuterReader<'_>) -> Result<StoredDefined, LowerError> {
    let id = reader.read_u64()?;
    let name = reader.read_str()?;
    if reader.read_bool()? {
        let _header = reader.read_bytes()?;
    }
    if !reader.read_bool()? {
        return Err(malformed(format!(
            "bodies fallback: defined item {name} has missing source"
        )));
    }
    let function_bytes = reader.read_bytes()?.to_vec();
    // Hint: three bools.
    for _ in 0..3 {
        let _ = reader.read_bool()?;
    }
    if reader.read_bool()? {
        let _ = reader.read_u32()?;
    }
    let _loop_depth = reader.read_u32()?;
    let _references = reader.read_bytes()?;
    Ok(StoredDefined {
        id,
        name,
        function_bytes,
    })
}

struct StoredDeclared {
    id: ItemId,
    name: String,
    bytes: Vec<u8>,
}

fn parse_declared_stored(reader: &mut OuterReader<'_>) -> Result<StoredDeclared, LowerError> {
    let id = reader.read_u64()?;
    let name = reader.read_str()?;
    let bytes = reader.read_bytes()?.to_vec();
    Ok(StoredDeclared { id, name, bytes })
}

fn parse_file_units(
    reader: &mut OuterReader<'_>,
    functions: &mut Vec<Function>,
    declarations: &mut Vec<Declaration>,
) -> Result<(), LowerError> {
    let function_count = reader.read_count()?;
    for _ in 0..function_count {
        let id = reader.read_u64()?;
        let name = reader.read_str()?;
        let bytes = reader.read_bytes()?;
        functions.push(decode_function(id, name, bytes)?);
    }
    let declaration_count = reader.read_count()?;
    for _ in 0..declaration_count {
        let id = reader.read_u64()?;
        let name = reader.read_str()?;
        let bytes = reader.read_bytes()?;
        declarations.push(decode_declaration(id, &name, bytes)?);
    }
    Ok(())
}

fn decode_bodies_payload(payload: &[u8]) -> Result<MirProgram, LowerError> {
    let mut reader = OuterReader::new(payload);
    let mut stored_functions = Vec::new();
    let function_count = reader.read_count()?;
    for _ in 0..function_count {
        stored_functions.push(parse_defined_stored(&mut reader)?);
    }
    let mut stored_declarations = Vec::new();
    let declaration_count = reader.read_count()?;
    for _ in 0..declaration_count {
        stored_declarations.push(parse_declared_stored(&mut reader)?);
    }
    let root_count = reader.read_count()?;
    let mut roots = Vec::new();
    for _ in 0..root_count {
        roots.push(reader.read_u64()?);
    }
    let foreign_count = reader.read_count()?;
    if foreign_count != 0 {
        for _ in 0..foreign_count {
            let _ = reader.read_str()?;
        }
        return Err(malformed(format!(
            "bodies fallback: foreign list is not empty ({foreign_count} names)"
        )));
    }
    let linked_count = reader.read_count()?;
    for _ in 0..linked_count {
        stored_functions.push(parse_defined_stored(&mut reader)?);
    }
    if !reader.is_empty() {
        return Err(malformed(format!(
            "bodies payload: {} trailing bytes",
            reader.remaining()
        )));
    }
    let mut functions = Vec::new();
    for stored in stored_functions {
        functions.push(decode_function(
            stored.id,
            stored.name,
            &stored.function_bytes,
        )?);
    }
    let mut declarations = Vec::new();
    for stored in stored_declarations {
        declarations.push(decode_declaration(stored.id, &stored.name, &stored.bytes)?);
    }
    Ok(MirProgram {
        functions,
        declarations,
        roots,
        target: TargetProfile::RATTLE_VM_V1,
    })
}

fn bodies_without_directory(file: &[u8]) -> Result<&[u8], LowerError> {
    if file.len() < 24 {
        return Err(malformed("bodies file: truncated directory footer"));
    }
    let footer_at = file.len() - 24;
    let footer = &file[footer_at..];
    let _own_len = read_to_bytes_u32(&footer[0..12], "bodies directory length")?;
    let all_len = read_to_bytes_u32(&footer[12..24], "bodies total length")?;
    let end = footer_at
        .checked_sub(all_len as usize)
        .ok_or_else(|| malformed("bodies file: directory length exceeds file"))?;
    Ok(&file[..end])
}

/// Decode a Rattle rattle bodies export file into the MIR mirror.
pub fn decode_bodies_bytes(file: &[u8]) -> Result<MirProgram, LowerError> {
    let (header_len, after_limits) = check_file_header(file, b"bodies")?;
    let truncated = bodies_without_directory(file)?;
    if truncated.len() < header_len {
        return Err(malformed(
            "bodies file: directory/footer truncates into the header",
        ));
    }
    let bodies_chunk = &truncated[header_len..];
    let payload = strip_checksum(bodies_chunk, "bodies payload")?;
    let _ = after_limits;
    decode_bodies_payload(payload)
}

// ---- MirFile decoding -----------------------------------------------------

fn decode_mir_payload(payload: &[u8]) -> Result<MirProgram, LowerError> {
    let mut reader = OuterReader::new(payload);
    let config = reader.read_u32()?;
    if config != EXPECTED_TYPE_DEPTH {
        return Err(malformed(format!(
            "MirFile: CompilationConfig max_type_depth {config} does not match expected {EXPECTED_TYPE_DEPTH}"
        )));
    }
    let main = reader.read_u64()?;
    let unit_count = reader.read_count()?;
    let mut functions = Vec::new();
    let mut declarations = Vec::new();
    for _ in 0..unit_count {
        parse_file_units(&mut reader, &mut functions, &mut declarations)?;
    }
    let run_count = reader.read_count()?;
    for _ in 0..run_count {
        let _bytes = reader.read_long_bytes()?;
        let _zeros = reader.read_u64()?;
    }
    if !reader.is_empty() {
        return Err(malformed(format!(
            "MirFile payload: {} trailing bytes",
            reader.remaining()
        )));
    }
    Ok(MirProgram {
        functions,
        declarations,
        roots: vec![main],
        target: TargetProfile::RATTLE_VM_V1,
    })
}

/// Decode a Rattle rattle verdict --mir MirFile into the MIR mirror.
pub fn decode_mir_bytes(file: &[u8]) -> Result<MirProgram, LowerError> {
    let (header_len, _) = check_file_header(file, b"mir")?;
    let remainder = &file[header_len..];
    let payload = strip_checksum(remainder, "MirFile payload")?;
    decode_mir_payload(payload)
}

/// Decode either file kind into the MIR mirror.
pub fn decode_file_bytes(file: &[u8]) -> Result<MirProgram, LowerError> {
    let (kind, _) = parse_header(file)?;
    match kind {
        b"bodies" => decode_bodies_bytes(file),
        b"mir" => decode_mir_bytes(file),
        other => Err(malformed(format!(
            "file header: unsupported kind {:?}",
            String::from_utf8_lossy(other)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RETURN42_BODIES: &[u8] = include_bytes!("../../../tests/fixtures/return42.bodies");

    #[test]
    fn checksum_matches_fixture_limits_and_bodies() {
        let file = RETURN42_BODIES;
        let (_, after_header) = parse_header(file).expect("header");
        let after_versions = split_versions(after_header).expect("versions");
        let (rest, depth) = parse_limits(after_versions).expect("limits");
        assert_eq!(depth, 128);
        assert!(rest.len() > 8);
        let payload = strip_checksum(&rest[..rest.len() - 24], "bodies").expect("bodies checksum");
        assert_eq!(payload.len(), 113);
        assert_eq!(checksum(payload), checksum(&rest[..rest.len() - 24 - 8]));
        assert_eq!(
            checksum(&[0x80, 0, 0, 0]),
            [0xde, 0xf4, 0x05, 0xde, 0xc1, 0x87, 0x2b, 0xc5]
        );
    }

    #[test]
    fn decodes_the_phase0_bodies_fixture() {
        let program = decode_bodies_bytes(RETURN42_BODIES).expect("fixture decodes");
        assert_eq!(program.functions.len(), 1);
        let function = &program.functions[0];
        assert_eq!(function.name, "return42::main");
        assert_eq!(function.result, Ty::Int(IntTy::U8));
        assert_eq!(function.parameters.len(), 0);
        assert_eq!(function.variables.len(), 9);
        assert_eq!(function.variables[0], Ty::Int(IntTy::U8));
        assert_eq!(function.variables[1], Ty::NonNull);
        assert_eq!(function.variables[4], Ty::Int(IntTy::U32));
        assert_eq!(function.body.len(), 2);
        assert_eq!(
            function.body[0],
            Statement::Assign(
                0,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U8), 42))
            )
        );
        assert_eq!(function.body[1], Statement::Return(Operand::Copy(0)));
        assert!(program.declarations.is_empty());
        assert!(program.roots.is_empty());
        assert_eq!(program.target, TargetProfile::RATTLE_VM_V1);
    }

    #[test]
    fn rejects_corrupted_bodies_fixture() {
        let mut file = RETURN42_BODIES.to_vec();
        let middle = file.len() / 2;
        file[middle] ^= 0x01;
        assert!(decode_bodies_bytes(&file).is_err());
        assert!(decode_file_bytes(&file[..20]).is_err());
        assert!(decode_mir_bytes(RETURN42_BODIES).is_err());
    }

    fn push_outer_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_outer_list(out: &mut Vec<u8>, count: usize) {
        if count < 255 {
            out.push(count as u8);
        } else {
            out.push(255);
            push_outer_u32(out, count as u32);
        }
    }

    fn push_outer_str(out: &mut Vec<u8>, value: &str) {
        push_outer_list(out, value.len());
        out.extend_from_slice(value.as_bytes());
    }

    fn push_with_checksum(out: &mut Vec<u8>, payload: &[u8]) {
        out.extend_from_slice(payload);
        out.extend_from_slice(&checksum(payload));
    }

    fn tiny_function_bytes() -> Vec<u8> {
        // Generics { parameter_count: 0, terms: [] }, parameters [], result
        // Int(U8), variables [], Entry::Start, body [Return(Copy(0))].
        vec![0, 0, 0, 6, 0, 0, 0, 0x02, 0x06, 0, 0, 0, 13, 0, 0, 0, 0, 0]
    }

    #[test]
    fn decodes_a_synthetic_mir_file() {
        let function_bytes = tiny_function_bytes();
        let mut payload = Vec::new();
        push_outer_u32(&mut payload, 128);
        payload.extend_from_slice(&7u64.to_le_bytes());
        push_outer_list(&mut payload, 1); // one Unit
        push_outer_list(&mut payload, 1); // one Named<PackedFunction>
        payload.extend_from_slice(&7u64.to_le_bytes());
        push_outer_str(&mut payload, "app::main");
        push_outer_u32(&mut payload, function_bytes.len() as u32);
        payload.extend_from_slice(&function_bytes);
        push_outer_list(&mut payload, 0); // no declarations
        push_outer_list(&mut payload, 0); // no hints/runs

        let mut file = b"rattle a557fe8609490d52 mir\n".to_vec();
        file.extend_from_slice(&0u64.to_le_bytes());
        push_with_checksum(&mut file, &128u32.to_le_bytes());
        push_with_checksum(&mut file, &payload);
        let program = decode_mir_bytes(&file).expect("MirFile decodes");
        assert_eq!(program.roots, vec![7]);
        assert_eq!(program.functions.len(), 1);
        assert_eq!(program.functions[0].id, 7);
        assert_eq!(program.functions[0].name, "app::main");
        assert_eq!(program.functions[0].result, Ty::Int(IntTy::U8));
        assert_eq!(program.functions[0].body.len(), 1);
        assert_eq!(
            program.functions[0].body[0],
            Statement::Return(Operand::Copy(0))
        );
    }
}
