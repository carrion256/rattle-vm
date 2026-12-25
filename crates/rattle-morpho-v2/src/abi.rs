//! Canonical EVM ABI codec for the Morpho Vault V2 router and permit helpers.
//!
//! Implements deterministic, `no_std + alloc`, `unsafe`-free, panic-free
//! encoding and decoding for the EVM ABI types used by Morpho Vault V2
//! (`uint256`, `address`, `bool`, `bytes32`, `bytes`, and `bytes[]`), enforcing
//! canonical padding, checked arithmetic, and [`MAX_ABI_BYTES`] bounds on every
//! input and output buffer.

use alloc::vec::Vec;

use crate::crypto::keccak256;
use crate::types::{ensure, Address, Bytes, Bytes32, VaultError, VaultResult, MAX_ABI_BYTES};
use crate::u256::U256;

const WORD_SIZE: usize = 32;
const SELECTOR_SIZE: usize = 4;

/// Computes the 4-byte EVM function selector (`keccak256(signature)[0..4]`).
pub fn selector(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

/// Supported canonical EVM ABI argument values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiArg {
    Uint(U256),
    Address(Address),
    Bool(bool),
    Bytes32(Bytes32),
    Bytes(Bytes),
    BytesArray(Vec<Bytes>),
}

/// Encodes ABI arguments into the canonical EVM arguments region (without a
/// 4-byte function selector).
///
/// Static arguments are written inline into the head section (32 bytes each in
/// argument order). Dynamic arguments (`Bytes` and `BytesArray`) store a
/// 32-byte big-endian byte offset from the start of the arguments region in
/// their head slot, with zero-padded 32-byte-aligned tails appended in input
/// order.
///
/// Returns [`VaultError::InvalidInput`] on arithmetic overflow or if the
/// encoded length would exceed [`MAX_ABI_BYTES`].
pub fn encode_arguments(args: &[AbiArg]) -> VaultResult<Bytes> {
    let head_len = args
        .len()
        .checked_mul(WORD_SIZE)
        .ok_or(VaultError::InvalidInput)?;
    ensure(head_len <= MAX_ABI_BYTES, VaultError::InvalidInput)?;

    let mut total_len = head_len;
    for arg in args {
        let tail_len = match arg {
            AbiArg::Uint(_) | AbiArg::Address(_) | AbiArg::Bool(_) | AbiArg::Bytes32(_) => 0,
            AbiArg::Bytes(bytes) => bytes_tail_len(bytes)?,
            AbiArg::BytesArray(items) => bytes_array_tail_len(items)?,
        };
        total_len = total_len
            .checked_add(tail_len)
            .ok_or(VaultError::InvalidInput)?;
        ensure(total_len <= MAX_ABI_BYTES, VaultError::InvalidInput)?;
    }

    let tails_cap = total_len
        .checked_sub(head_len)
        .ok_or(VaultError::InvalidInput)?;
    let mut out = Vec::with_capacity(total_len);
    let mut tails = Vec::with_capacity(tails_cap);

    for arg in args {
        match arg {
            AbiArg::Uint(value) => out.extend_from_slice(&value.to_be_bytes()),
            AbiArg::Address(addr) => {
                out.extend_from_slice(&[0u8; 12]);
                out.extend_from_slice(addr);
            }
            AbiArg::Bool(flag) => {
                out.extend_from_slice(&[0u8; 31]);
                out.push(u8::from(*flag));
            }
            AbiArg::Bytes32(word) => out.extend_from_slice(word),
            AbiArg::Bytes(bytes) => {
                let offset = head_len
                    .checked_add(tails.len())
                    .ok_or(VaultError::InvalidInput)?;
                out.extend_from_slice(&usize_to_word(offset)?);
                append_bytes_tail(&mut tails, bytes)?;
            }
            AbiArg::BytesArray(items) => {
                let offset = head_len
                    .checked_add(tails.len())
                    .ok_or(VaultError::InvalidInput)?;
                out.extend_from_slice(&usize_to_word(offset)?);
                append_bytes_array_tail(&mut tails, items)?;
            }
        }
    }

    out.extend_from_slice(&tails);
    ensure(
        out.len() == total_len && out.len() <= MAX_ABI_BYTES,
        VaultError::InvalidInput,
    )?;
    Ok(out)
}

/// Encodes a full EVM function call: 4-byte [`selector`] followed by
/// [`encode_arguments`].
///
/// Offsets inside dynamic argument heads are relative to the start of the
/// arguments region (immediately after the 4-byte selector). Returns
/// [`VaultError::InvalidInput`] if the total encoded call exceeds
/// [`MAX_ABI_BYTES`].
pub fn encode_call(signature: &str, args: &[AbiArg]) -> VaultResult<Bytes> {
    let encoded_args = encode_arguments(args)?;
    let total_len = SELECTOR_SIZE
        .checked_add(encoded_args.len())
        .ok_or(VaultError::InvalidInput)?;
    ensure(total_len <= MAX_ABI_BYTES, VaultError::InvalidInput)?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&selector(signature));
    out.extend_from_slice(&encoded_args);
    Ok(out)
}

/// Decodes a single 32-byte big-endian `uint256` at `offset` within `data`.
pub fn decode_uint256(data: &[u8], offset: usize) -> VaultResult<U256> {
    let word = read_word_at(data, offset)?;
    Ok(U256::from_be_bytes(word))
}

/// Decodes a canonical 20-byte EVM `address` at `offset` within `data`.
///
/// The high 12 bytes of the 32-byte word must be zero.
pub fn decode_address(data: &[u8], offset: usize) -> VaultResult<Address> {
    let word = read_word_at(data, offset)?;
    ensure(word[..12].iter().all(|&b| b == 0), VaultError::InvalidInput)?;
    word[12..WORD_SIZE]
        .try_into()
        .map_err(|_| VaultError::InvalidInput)
}

/// Decodes a canonical `bool` at `offset` within `data`.
///
/// The 32-byte word must equal `0` (`false`) or `1` (`true`).
pub fn decode_bool(data: &[u8], offset: usize) -> VaultResult<bool> {
    let word = read_word_at(data, offset)?;
    ensure(
        word[..WORD_SIZE - 1].iter().all(|&b| b == 0),
        VaultError::InvalidInput,
    )?;
    match word[WORD_SIZE - 1] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(VaultError::InvalidInput),
    }
}

/// Decodes a 32-byte fixed `bytes32` word at `offset` within `data`.
pub fn decode_bytes32(data: &[u8], offset: usize) -> VaultResult<Bytes32> {
    read_word_at(data, offset)
}

/// Sequential reader over an EVM ABI-encoded arguments region.
#[derive(Debug, Clone, Copy)]
pub struct AbiReader<'a> {
    data: &'a [u8],
    head_pos: usize,
}

impl<'a> AbiReader<'a> {
    /// Creates a reader over an ABI arguments region.
    ///
    /// Rejects inputs whose length is not a multiple of 32 bytes or exceeds
    /// [`MAX_ABI_BYTES`].
    pub fn new(data: &'a [u8]) -> VaultResult<Self> {
        ensure(
            data.len() <= MAX_ABI_BYTES && data.len().is_multiple_of(WORD_SIZE),
            VaultError::InvalidInput,
        )?;
        Ok(Self { data, head_pos: 0 })
    }

    /// Splits a 4-byte function selector from full calldata and returns a
    /// validated [`AbiReader`] over the trailing arguments region.
    pub fn selector(data: &'a [u8]) -> VaultResult<([u8; 4], AbiReader<'a>)> {
        ensure(
            data.len() >= SELECTOR_SIZE && data.len() <= MAX_ABI_BYTES,
            VaultError::InvalidInput,
        )?;
        let (sel_slice, args_slice) = data.split_at(SELECTOR_SIZE);
        let sel: [u8; 4] = sel_slice.try_into().map_err(|_| VaultError::InvalidInput)?;
        let reader = Self::new(args_slice)?;
        Ok((sel, reader))
    }

    /// Reads the next raw 32-byte head word.
    pub fn read_raw_word(&mut self) -> VaultResult<[u8; 32]> {
        let next = self
            .head_pos
            .checked_add(WORD_SIZE)
            .ok_or(VaultError::InvalidInput)?;
        let word = read_word_at(self.data, self.head_pos)?;
        self.head_pos = next;
        Ok(word)
    }

    /// Reads the next `uint256` head word.
    pub fn read_u256(&mut self) -> VaultResult<U256> {
        let next = self
            .head_pos
            .checked_add(WORD_SIZE)
            .ok_or(VaultError::InvalidInput)?;
        let value = decode_uint256(self.data, self.head_pos)?;
        self.head_pos = next;
        Ok(value)
    }

    /// Reads the next `address` head word (high 12 bytes must be zero).
    pub fn read_address(&mut self) -> VaultResult<Address> {
        let next = self
            .head_pos
            .checked_add(WORD_SIZE)
            .ok_or(VaultError::InvalidInput)?;
        let value = decode_address(self.data, self.head_pos)?;
        self.head_pos = next;
        Ok(value)
    }

    /// Reads the next `bool` head word (must be `0` or `1`).
    pub fn read_bool(&mut self) -> VaultResult<bool> {
        let next = self
            .head_pos
            .checked_add(WORD_SIZE)
            .ok_or(VaultError::InvalidInput)?;
        let value = decode_bool(self.data, self.head_pos)?;
        self.head_pos = next;
        Ok(value)
    }

    /// Reads the next `bytes32` head word.
    pub fn read_bytes32(&mut self) -> VaultResult<Bytes32> {
        self.read_raw_word()
    }

    /// Reads the next dynamic `bytes` argument by following its head offset.
    pub fn read_bytes(&mut self) -> VaultResult<Bytes> {
        let next = self
            .head_pos
            .checked_add(WORD_SIZE)
            .ok_or(VaultError::InvalidInput)?;
        let offset_word = read_word_at(self.data, self.head_pos)?;
        let offset = word_to_usize(offset_word)?;
        ensure(
            offset >= next && offset <= self.data.len() && offset.is_multiple_of(WORD_SIZE),
            VaultError::InvalidInput,
        )?;
        let bytes = decode_bytes_at(self.data, offset)?;
        self.head_pos = next;
        Ok(bytes)
    }

    /// Reads the next dynamic `bytes[]` argument by following its head offset.
    pub fn read_bytes_array(&mut self) -> VaultResult<Vec<Bytes>> {
        let next = self
            .head_pos
            .checked_add(WORD_SIZE)
            .ok_or(VaultError::InvalidInput)?;
        let offset_word = read_word_at(self.data, self.head_pos)?;
        let array_offset = word_to_usize(offset_word)?;
        ensure(
            array_offset >= next
                && array_offset <= self.data.len()
                && array_offset.is_multiple_of(WORD_SIZE),
            VaultError::InvalidInput,
        )?;

        let count_word = read_word_at(self.data, array_offset)?;
        let count = word_to_usize(count_word)?;
        let body_start = array_offset
            .checked_add(WORD_SIZE)
            .ok_or(VaultError::InvalidInput)?;
        let body = self
            .data
            .get(body_start..)
            .ok_or(VaultError::InvalidInput)?;

        let heads_len = count
            .checked_mul(WORD_SIZE)
            .ok_or(VaultError::InvalidInput)?;
        ensure(heads_len <= body.len(), VaultError::InvalidInput)?;

        let mut items = Vec::with_capacity(count);
        let mut total_payload: usize = 0;

        for i in 0..count {
            let elem_head_off = i.checked_mul(WORD_SIZE).ok_or(VaultError::InvalidInput)?;
            let elem_off_word = read_word_at(body, elem_head_off)?;
            let elem_off = word_to_usize(elem_off_word)?;
            ensure(
                elem_off >= heads_len
                    && elem_off <= body.len()
                    && elem_off.is_multiple_of(WORD_SIZE),
                VaultError::InvalidInput,
            )?;

            let elem = decode_bytes_at(body, elem_off)?;
            total_payload = total_payload
                .checked_add(elem.len())
                .ok_or(VaultError::InvalidInput)?;
            ensure(total_payload <= MAX_ABI_BYTES, VaultError::InvalidInput)?;
            items.push(elem);
        }

        self.head_pos = next;
        Ok(items)
    }
}

fn pad_to_word(len: usize) -> VaultResult<usize> {
    let rem = len % WORD_SIZE;
    if rem == 0 {
        Ok(len)
    } else {
        len.checked_add(WORD_SIZE - rem)
            .ok_or(VaultError::InvalidInput)
    }
}

fn usize_to_word(value: usize) -> VaultResult<[u8; 32]> {
    let as_u64 = u64::try_from(value).map_err(|_| VaultError::InvalidInput)?;
    Ok(U256::from_u64(as_u64).to_be_bytes())
}

fn word_to_usize(word: [u8; 32]) -> VaultResult<usize> {
    let as_u64 = U256::from_be_bytes(word)
        .checked_to_u64()
        .map_err(|_| VaultError::InvalidInput)?;
    usize::try_from(as_u64).map_err(|_| VaultError::InvalidInput)
}

fn read_word_at(data: &[u8], offset: usize) -> VaultResult<[u8; 32]> {
    ensure(data.len() <= MAX_ABI_BYTES, VaultError::InvalidInput)?;
    let end = offset
        .checked_add(WORD_SIZE)
        .ok_or(VaultError::InvalidInput)?;
    let slice = data.get(offset..end).ok_or(VaultError::InvalidInput)?;
    slice.try_into().map_err(|_| VaultError::InvalidInput)
}

fn bytes_tail_len(bytes: &[u8]) -> VaultResult<usize> {
    let padded = pad_to_word(bytes.len())?;
    let total = WORD_SIZE
        .checked_add(padded)
        .ok_or(VaultError::InvalidInput)?;
    ensure(total <= MAX_ABI_BYTES, VaultError::InvalidInput)?;
    Ok(total)
}

fn bytes_array_tail_len(items: &[Bytes]) -> VaultResult<usize> {
    let heads_len = items
        .len()
        .checked_mul(WORD_SIZE)
        .ok_or(VaultError::InvalidInput)?;
    let mut total = WORD_SIZE
        .checked_add(heads_len)
        .ok_or(VaultError::InvalidInput)?;
    ensure(total <= MAX_ABI_BYTES, VaultError::InvalidInput)?;

    for item in items {
        let item_len = bytes_tail_len(item)?;
        total = total
            .checked_add(item_len)
            .ok_or(VaultError::InvalidInput)?;
        ensure(total <= MAX_ABI_BYTES, VaultError::InvalidInput)?;
    }

    Ok(total)
}

fn append_bytes_tail(dst: &mut Vec<u8>, bytes: &[u8]) -> VaultResult<()> {
    dst.extend_from_slice(&usize_to_word(bytes.len())?);
    dst.extend_from_slice(bytes);
    let padded = pad_to_word(bytes.len())?;
    let pad_bytes = padded
        .checked_sub(bytes.len())
        .ok_or(VaultError::InvalidInput)?;
    dst.resize(
        dst.len()
            .checked_add(pad_bytes)
            .ok_or(VaultError::InvalidInput)?,
        0,
    );
    Ok(())
}

fn append_bytes_array_tail(dst: &mut Vec<u8>, items: &[Bytes]) -> VaultResult<()> {
    dst.extend_from_slice(&usize_to_word(items.len())?);
    let elem_heads_len = items
        .len()
        .checked_mul(WORD_SIZE)
        .ok_or(VaultError::InvalidInput)?;
    let mut elem_tails = Vec::new();

    for item in items {
        let elem_offset = elem_heads_len
            .checked_add(elem_tails.len())
            .ok_or(VaultError::InvalidInput)?;
        dst.extend_from_slice(&usize_to_word(elem_offset)?);
        append_bytes_tail(&mut elem_tails, item)?;
    }

    dst.extend_from_slice(&elem_tails);
    Ok(())
}

fn decode_bytes_at(region: &[u8], offset: usize) -> VaultResult<Bytes> {
    let len_word = read_word_at(region, offset)?;
    let len = word_to_usize(len_word)?;
    ensure(len <= MAX_ABI_BYTES, VaultError::InvalidInput)?;

    let payload_start = offset
        .checked_add(WORD_SIZE)
        .ok_or(VaultError::InvalidInput)?;
    let padded_len = pad_to_word(len)?;
    let payload_end = payload_start
        .checked_add(len)
        .ok_or(VaultError::InvalidInput)?;
    let padded_end = payload_start
        .checked_add(padded_len)
        .ok_or(VaultError::InvalidInput)?;
    ensure(padded_end <= region.len(), VaultError::InvalidInput)?;

    let pad_slice = region
        .get(payload_end..padded_end)
        .ok_or(VaultError::InvalidInput)?;
    ensure(pad_slice.iter().all(|&b| b == 0), VaultError::InvalidInput)?;

    let payload = region
        .get(payload_start..payload_end)
        .ok_or(VaultError::InvalidInput)?;
    Ok(payload.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_address(seed: u8) -> Address {
        let mut addr = [0u8; 20];
        for (i, byte) in addr.iter_mut().enumerate() {
            *byte = seed.wrapping_add(i as u8);
        }
        addr
    }

    fn sample_bytes32(seed: u8) -> Bytes32 {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = seed.wrapping_add(i as u8);
        }
        out
    }

    #[test]
    fn selector_known_standard_signatures() {
        assert_eq!(
            selector("transfer(address,uint256)"),
            [0xa9, 0x05, 0x9c, 0xbb]
        );
        assert_eq!(
            selector("approve(address,uint256)"),
            [0x09, 0x5e, 0xa7, 0xb3]
        );
        assert_eq!(
            selector("transferFrom(address,address,uint256)"),
            [0x23, 0xb8, 0x72, 0xdd]
        );
        assert_eq!(
            selector("deposit(uint256,address)"),
            [0x6e, 0x55, 0x3f, 0x65]
        );
        assert_eq!(
            selector("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"),
            [0xd5, 0x05, 0xac, 0xcf]
        );
        assert_eq!(selector("multicall(bytes[])"), [0xac, 0x96, 0x50, 0xd8]);
        assert_eq!(selector("totalAssets()"), [0x01, 0xe1, 0xd1, 0x14]);
    }

    #[test]
    fn roundtrip_all_variants_and_multiple_dynamic_args() {
        let u_val = U256::from_be_bytes(sample_bytes32(0x10));
        let addr = sample_address(0x40);
        let b32 = sample_bytes32(0x80);
        let dyn_a = b"morpho".to_vec();
        let dyn_empty = Vec::new();
        let dyn_exact_32 = vec![0xab; 32];
        let dyn_arr = vec![
            b"call0".to_vec(),
            Vec::new(),
            vec![0x55; 32],
            vec![0x77; 33],
        ];

        let args = [
            AbiArg::Uint(u_val),
            AbiArg::Address(addr),
            AbiArg::Bool(true),
            AbiArg::Bool(false),
            AbiArg::Bytes32(b32),
            AbiArg::Bytes(dyn_a.clone()),
            AbiArg::Bytes(dyn_empty.clone()),
            AbiArg::Bytes(dyn_exact_32.clone()),
            AbiArg::BytesArray(dyn_arr.clone()),
            AbiArg::BytesArray(Vec::new()),
        ];

        let encoded = encode_arguments(&args).unwrap();
        assert_eq!(encoded.len() % 32, 0);

        let mut reader = AbiReader::new(&encoded).unwrap();
        assert_eq!(reader.read_u256().unwrap(), u_val);
        assert_eq!(reader.read_address().unwrap(), addr);
        assert!(reader.read_bool().unwrap());
        assert!(!reader.read_bool().unwrap());
        assert_eq!(reader.read_bytes32().unwrap(), b32);
        assert_eq!(reader.read_bytes().unwrap(), dyn_a);
        assert_eq!(reader.read_bytes().unwrap(), dyn_empty);
        assert_eq!(reader.read_bytes().unwrap(), dyn_exact_32);
        assert_eq!(reader.read_bytes_array().unwrap(), dyn_arr);
        assert_eq!(reader.read_bytes_array().unwrap(), Vec::<Bytes>::new());

        // Direct offset helpers match head slots.
        assert_eq!(decode_uint256(&encoded, 0).unwrap(), u_val);
        assert_eq!(decode_address(&encoded, 32).unwrap(), addr);
        assert!(decode_bool(&encoded, 64).unwrap());
        assert!(!decode_bool(&encoded, 96).unwrap());
        assert_eq!(decode_bytes32(&encoded, 128).unwrap(), b32);
    }

    #[test]
    fn exact_canonical_layout_offsets_and_padding() {
        let addr = sample_address(0x01);
        let args = [
            AbiArg::Bytes(b"abc".to_vec()),
            AbiArg::Uint(U256::from_u64(42)),
            AbiArg::Bytes(b"".to_vec()),
            AbiArg::Address(addr),
        ];

        let encoded = encode_arguments(&args).unwrap();

        // 4 head words = 128 bytes
        // tail[0] ("abc"): 32-byte len (3) + 32-byte padded payload = 64 bytes at offset 128
        // tail[2] (""):    32-byte len (0) + 0 payload = 32 bytes at offset 192
        // total = 224 bytes
        assert_eq!(encoded.len(), 224);
        assert_eq!(decode_uint256(&encoded, 0).unwrap(), U256::from_u64(128));
        assert_eq!(decode_uint256(&encoded, 32).unwrap(), U256::from_u64(42));
        assert_eq!(decode_uint256(&encoded, 64).unwrap(), U256::from_u64(192));
        assert_eq!(&encoded[96..108], &[0u8; 12]);
        assert_eq!(&encoded[108..128], &addr);

        // tail[0]
        assert_eq!(decode_uint256(&encoded, 128).unwrap(), U256::from_u64(3));
        assert_eq!(&encoded[160..163], b"abc");
        assert_eq!(&encoded[163..192], &[0u8; 29]);

        // tail[2]
        assert_eq!(decode_uint256(&encoded, 192).unwrap(), U256::ZERO);
    }

    #[test]
    fn exact_canonical_bytes_array_layout() {
        let call = encode_call(
            "multicall(bytes[])",
            &[AbiArg::BytesArray(vec![b"abc".to_vec(), b"de".to_vec()])],
        )
        .unwrap();

        let (sel, mut reader) = AbiReader::selector(&call).unwrap();
        assert_eq!(sel, [0xac, 0x96, 0x50, 0xd8]);

        let args = &call[4..];
        // Head: 1 word -> offset 32 (relative to start of args region)
        // Array tail at 32:
        //   32..64:   count = 2
        //   64..96:   elem[0] offset = 64 (relative to byte 64)
        //   96..128:  elem[1] offset = 128 (relative to byte 64)
        //   128..160: elem[0] len = 3
        //   160..192: "abc" + 29 zero bytes
        //   192..224: elem[1] len = 2
        //   224..256: "de" + 30 zero bytes
        assert_eq!(args.len(), 256);
        assert_eq!(decode_uint256(args, 0).unwrap(), U256::from_u64(32));
        assert_eq!(decode_uint256(args, 32).unwrap(), U256::from_u64(2));
        assert_eq!(decode_uint256(args, 64).unwrap(), U256::from_u64(64));
        assert_eq!(decode_uint256(args, 96).unwrap(), U256::from_u64(128));
        assert_eq!(decode_uint256(args, 128).unwrap(), U256::from_u64(3));
        assert_eq!(&args[160..163], b"abc");
        assert_eq!(&args[163..192], &[0u8; 29]);
        assert_eq!(decode_uint256(args, 192).unwrap(), U256::from_u64(2));
        assert_eq!(&args[224..226], b"de");
        assert_eq!(&args[226..256], &[0u8; 30]);

        assert_eq!(
            reader.read_bytes_array().unwrap(),
            vec![b"abc".to_vec(), b"de".to_vec()]
        );
    }

    #[test]
    fn encode_call_and_selector_split_zero_and_static_args() {
        let empty_call = encode_call("totalAssets()", &[]).unwrap();
        assert_eq!(empty_call.len(), 4);
        let (sel, mut reader) = AbiReader::selector(&empty_call).unwrap();
        assert_eq!(sel, [0x01, 0xe1, 0xd1, 0x14]);
        assert_eq!(reader.read_raw_word(), Err(VaultError::InvalidInput));

        let receiver = sample_address(0x22);
        let assets = U256::from_u64(1_000_000);
        let deposit_call = encode_call(
            "deposit(uint256,address)",
            &[AbiArg::Uint(assets), AbiArg::Address(receiver)],
        )
        .unwrap();
        assert_eq!(deposit_call.len(), 4 + 64);

        let (sel, mut reader) = AbiReader::selector(&deposit_call).unwrap();
        assert_eq!(sel, [0x6e, 0x55, 0x3f, 0x65]);
        assert_eq!(reader.read_u256().unwrap(), assets);
        assert_eq!(reader.read_address().unwrap(), receiver);
        assert_eq!(reader.read_u256(), Err(VaultError::InvalidInput));
    }

    #[test]
    fn reader_read_raw_word_advances_sequentially() {
        let w0 = sample_bytes32(0x01);
        let w1 = sample_bytes32(0x90);
        let encoded = encode_arguments(&[AbiArg::Bytes32(w0), AbiArg::Bytes32(w1)]).unwrap();
        let mut reader = AbiReader::new(&encoded).unwrap();
        assert_eq!(reader.read_raw_word().unwrap(), w0);
        assert_eq!(reader.read_raw_word().unwrap(), w1);
        assert_eq!(reader.read_raw_word(), Err(VaultError::InvalidInput));
    }

    #[test]
    fn malformed_short_and_non_multiple_lengths_rejected() {
        for len in [0usize, 1, 2, 3] {
            let short = vec![0u8; len];
            assert_eq!(
                AbiReader::selector(&short).unwrap_err(),
                VaultError::InvalidInput
            );
        }

        // Selector followed by non-multiple-of-32 arguments region.
        for bad_args_len in [1usize, 15, 31, 33, 63] {
            let bad = vec![0u8; 4 + bad_args_len];
            assert_eq!(
                AbiReader::selector(&bad).unwrap_err(),
                VaultError::InvalidInput
            );
            let bad_args = vec![0u8; bad_args_len];
            assert_eq!(
                AbiReader::new(&bad_args).unwrap_err(),
                VaultError::InvalidInput
            );
        }

        // Oversize buffers rejected.
        let oversize_args = vec![0u8; MAX_ABI_BYTES + 32];
        assert_eq!(
            AbiReader::new(&oversize_args).unwrap_err(),
            VaultError::InvalidInput
        );
        let oversize_call = vec![0u8; MAX_ABI_BYTES + 4];
        assert_eq!(
            AbiReader::selector(&oversize_call).unwrap_err(),
            VaultError::InvalidInput
        );
    }

    #[test]
    fn malformed_address_high_bits_and_noncanonical_bool_rejected() {
        // Non-zero byte in each of the high 12 address bytes fails without advancing head_pos.
        for bad_idx in 0..12 {
            let mut word = [0u8; 32];
            word[bad_idx] = 0x01;
            let mut reader = AbiReader::new(&word).unwrap();
            assert_eq!(reader.read_address(), Err(VaultError::InvalidInput));
            assert_eq!(decode_address(&word, 0), Err(VaultError::InvalidInput));
            // Reader cursor unchanged after failed read.
            assert_eq!(reader.read_raw_word().unwrap(), word);
        }

        // Non-canonical booleans: values >= 2 or non-zero high bytes.
        for bad_last in [2u8, 3, 0x80, 0xff] {
            let mut word = [0u8; 32];
            word[31] = bad_last;
            let mut reader = AbiReader::new(&word).unwrap();
            assert_eq!(reader.read_bool(), Err(VaultError::InvalidInput));
            assert_eq!(decode_bool(&word, 0), Err(VaultError::InvalidInput));
            assert_eq!(reader.read_raw_word().unwrap(), word);
        }

        for bad_high in [0usize, 15, 30] {
            let mut word = [0u8; 32];
            word[bad_high] = 1;
            word[31] = 1;
            let mut reader = AbiReader::new(&word).unwrap();
            assert_eq!(reader.read_bool(), Err(VaultError::InvalidInput));
        }
    }

    #[test]
    fn malformed_bytes_offsets_lengths_overflows_and_padding_rejected() {
        // Out-of-bounds offset (points past end).
        let mut oob = [0u8; 64];
        oob[..32].copy_from_slice(&U256::from_u64(64).to_be_bytes());
        assert_eq!(
            AbiReader::new(&oob).unwrap().read_bytes(),
            Err(VaultError::InvalidInput)
        );

        // Self-referential / backward offset (offset = 0 < next head_pos 32).
        let backward = [0u8; 64];
        assert_eq!(
            AbiReader::new(&backward).unwrap().read_bytes(),
            Err(VaultError::InvalidInput)
        );

        // Unaligned offset (offset = 33).
        let mut unaligned = [0u8; 96];
        unaligned[..32].copy_from_slice(&U256::from_u64(33).to_be_bytes());
        assert_eq!(
            AbiReader::new(&unaligned).unwrap().read_bytes(),
            Err(VaultError::InvalidInput)
        );

        // Integer overflow in offset: U256::MAX and usize::MAX.
        for huge in [
            U256::MAX,
            U256::from_u64(u64::MAX),
            U256::from_u64(usize::MAX as u64),
        ] {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&huge.to_be_bytes());
            assert_eq!(
                AbiReader::new(&buf).unwrap().read_bytes(),
                Err(VaultError::InvalidInput)
            );
        }

        // Integer overflow / oversize in bytes length word.
        for bad_len in [
            U256::from_u64(33), // exceeds available 32-byte payload
            U256::from_u64((MAX_ABI_BYTES + 1) as u64),
            U256::from_u64((usize::MAX - 10) as u64),
            U256::from_u64(u64::MAX),
            U256::MAX,
        ] {
            let mut buf = [0u8; 96];
            buf[..32].copy_from_slice(&U256::from_u64(32).to_be_bytes());
            buf[32..64].copy_from_slice(&bad_len.to_be_bytes());
            assert_eq!(
                AbiReader::new(&buf).unwrap().read_bytes(),
                Err(VaultError::InvalidInput)
            );
        }

        // Non-zero trailing padding byte in `bytes` tail.
        let mut dirty_pad = encode_arguments(&[AbiArg::Bytes(b"hi".to_vec())]).unwrap();
        let last = dirty_pad.len() - 1;
        dirty_pad[last] = 0x01;
        assert_eq!(
            AbiReader::new(&dirty_pad).unwrap().read_bytes(),
            Err(VaultError::InvalidInput)
        );
    }

    #[test]
    fn malformed_bytes_array_offsets_lengths_and_aliasing_rejected() {
        // Huge array length causing count * 32 overflow or exceeding buffer.
        for bad_count in [
            U256::from_u64(1), // 0 bytes follow count word
            U256::from_u64((MAX_ABI_BYTES / 32 + 1) as u64),
            U256::from_u64((usize::MAX / 32 + 1) as u64),
            U256::from_u64(u64::MAX),
            U256::MAX,
        ] {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&U256::from_u64(32).to_be_bytes());
            buf[32..64].copy_from_slice(&bad_count.to_be_bytes());
            assert_eq!(
                AbiReader::new(&buf).unwrap().read_bytes_array(),
                Err(VaultError::InvalidInput)
            );
        }

        // Element offset pointing into element head table (0 < heads_len = 32).
        let mut bad_elem_off = [0u8; 128];
        bad_elem_off[..32].copy_from_slice(&U256::from_u64(32).to_be_bytes()); // array offset
        bad_elem_off[32..64].copy_from_slice(&U256::from_u64(1).to_be_bytes()); // count = 1
        bad_elem_off[64..96].copy_from_slice(&U256::ZERO.to_be_bytes()); // elem[0] offset = 0
        assert_eq!(
            AbiReader::new(&bad_elem_off).unwrap().read_bytes_array(),
            Err(VaultError::InvalidInput)
        );

        // Element offset overflow / out of bounds.
        for huge in [U256::from_u64(96), U256::from_u64(u64::MAX), U256::MAX] {
            let mut buf = [0u8; 128];
            buf[..32].copy_from_slice(&U256::from_u64(32).to_be_bytes());
            buf[32..64].copy_from_slice(&U256::from_u64(1).to_be_bytes());
            buf[64..96].copy_from_slice(&huge.to_be_bytes());
            assert_eq!(
                AbiReader::new(&buf).unwrap().read_bytes_array(),
                Err(VaultError::InvalidInput)
            );
        }

        // Aliasing amplification bomb: 20 elements all pointing to the same 1024-byte tail
        // fits in < MAX_ABI_BYTES on the wire, but would decode 20 KiB > MAX_ABI_BYTES.
        let count = 20usize;
        let payload_len = 1024usize;
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&U256::from_u64(32).to_be_bytes()); // outer offset = 32
        bomb.extend_from_slice(&U256::from_u64(count as u64).to_be_bytes()); // count = 20
        let shared_elem_off = (count * 32) as u64;
        for _ in 0..count {
            bomb.extend_from_slice(&U256::from_u64(shared_elem_off).to_be_bytes());
        }
        bomb.extend_from_slice(&U256::from_u64(payload_len as u64).to_be_bytes());
        bomb.resize(bomb.len() + payload_len, 0xaa);
        assert!(bomb.len() <= MAX_ABI_BYTES);
        assert_eq!(
            AbiReader::new(&bomb).unwrap().read_bytes_array(),
            Err(VaultError::InvalidInput)
        );
    }

    #[test]
    fn encode_enforces_max_abi_bytes_bounds() {
        // Exact boundary for static args: 512 * 32 = 16384 = MAX_ABI_BYTES.
        let max_static = vec![AbiArg::Uint(U256::ONE); MAX_ABI_BYTES / 32];
        let encoded_max = encode_arguments(&max_static).unwrap();
        assert_eq!(encoded_max.len(), MAX_ABI_BYTES);
        // With 4-byte selector, exceeds MAX_ABI_BYTES.
        assert_eq!(
            encode_call("f()", &max_static),
            Err(VaultError::InvalidInput)
        );

        // One more static arg exceeds MAX_ABI_BYTES.
        let over_static = vec![AbiArg::Uint(U256::ONE); MAX_ABI_BYTES / 32 + 1];
        assert_eq!(
            encode_arguments(&over_static),
            Err(VaultError::InvalidInput)
        );

        // Exact fit for single dynamic bytes: 32 (head) + 32 (len) + (MAX_ABI_BYTES - 64) = MAX_ABI_BYTES.
        let exact_bytes = vec![0x33u8; MAX_ABI_BYTES - 64];
        let enc_exact = encode_arguments(&[AbiArg::Bytes(exact_bytes.clone())]).unwrap();
        assert_eq!(enc_exact.len(), MAX_ABI_BYTES);
        assert_eq!(
            AbiReader::new(&enc_exact).unwrap().read_bytes().unwrap(),
            exact_bytes
        );

        // One byte larger rounds up by 32 -> exceeds MAX_ABI_BYTES.
        let over_bytes = vec![0x33u8; MAX_ABI_BYTES - 63];
        assert_eq!(
            encode_arguments(&[AbiArg::Bytes(over_bytes)]),
            Err(VaultError::InvalidInput)
        );

        // Oversize bytes[] rejected.
        let over_array = vec![vec![0x44u8; 4096]; 5];
        assert_eq!(
            encode_arguments(&[AbiArg::BytesArray(over_array)]),
            Err(VaultError::InvalidInput)
        );
    }

    #[test]
    fn decode_helpers_handle_bounds_and_overflow() {
        let data = [0u8; 32];
        assert_eq!(decode_uint256(&data, 0), Ok(U256::ZERO));
        assert_eq!(decode_uint256(&data, 1), Err(VaultError::InvalidInput));
        assert_eq!(decode_uint256(&data, 32), Err(VaultError::InvalidInput));
        assert_eq!(
            decode_uint256(&data, usize::MAX),
            Err(VaultError::InvalidInput)
        );

        let too_big = vec![0u8; MAX_ABI_BYTES + 32];
        assert_eq!(decode_uint256(&too_big, 0), Err(VaultError::InvalidInput));
    }
}
