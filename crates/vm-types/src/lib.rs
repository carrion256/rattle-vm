#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Primitive shared types for **rattle-vm** (a contract VM executing a subset
//! of Rattle MIR as bytecode inside a WASM interpreter).
//!
//! What is trusted here: nothing executes; this crate only names the numeric
//! vocabulary every other crate shares. See `docs/design/CONVENTIONS.md` §1–§4
//! and `docs/design/bytecode-v1.md`.
//!
//! Conventions fixed by `docs/design/CONVENTIONS.md`:
//! - `Gas`, `Word`, `Value` slots are 64-bit (`u64`).
//! - Guest addresses are 32-bit (`u32`): wasm32 linear memory, little-endian.
//! - Single-threaded; no atomics, no floats, no 128-bit MIR integers.
//!
//! References (evidence, not vendored):
//! - `rattle: compiler/mir/src/rvalue.rt` (`Local`, `Operand`, `Constant(Ty,u64)`)
//! - `rattle: compiler/mir/src/ty.rt` (`IntTy`, `Ty`)
//! - `ashen: crates/vm-types/src/lib.rs` (type alias naming parity)

/// Gas is measured in abstract `gas-v1` cycles (`docs/design/CONVENTIONS.md` §9).
pub type Gas = u64;

/// A 64-bit machine word / value slot.
///
/// Scalar MIR values (`bool`, `i8..i64`, `u8..u64`, `usize`, `isize`, pointers)
/// live in a `Word`. Canonical slot representation is documented on [`Value`].
pub type Word = u64;

/// A value-stack or local slot. Same width as [`Word`].
///
/// Canonical invariant for every slot (enforced by the lowerer and interpreter):
/// - `bool`: `0` (false) or `1` (true).
/// - integer of width `N` bits (8/16/32/64): the raw two's-complement bit
///   pattern in the low `N` bits, **zero-extended** to 64 bits. For example
///   `i8(-1)` is the slot value `0x00FF` (255), not `0xFFFF_FFFF_FFFF_FFFF`.
///   Arithmetic knows signedness from the instruction's type operand.
/// - pointer / reference / `u32` guest address: value in the low 32 bits,
///   upper 32 bits zero (`GuestAddr`).
/// - aggregate (record/enum/array): a `GuestAddr` pointing to the aggregate's
///   memory block, low 32 bits, upper 32 bits zero. See `bytecode-v1.md` §Values.
/// - `Unit`: `0`.
///
/// This invariant is what makes `Switch` key comparison, `SET_LOCAL` scalar
/// stores and `PUSH_CONST` deterministic (see `docs/design/bytecode-v1.md`).
pub type Value = Word;

/// Guest linear-memory address. wasm32 memory; wasm pages are 64 KiB.
///
/// Matches the MIR target's `pointer_size = bits32`
/// (`rattle: logic/semantics/language/src/Target.antt`; cited in
/// `docs/research/feasibility-brief.md`).
pub type GuestAddr = u32;

/// Host syscall identifier (`docs/design/CONVENTIONS.md` §7).
pub type SyscallId = u32;

/// Numeric status / trap / error code (`docs/design/CONVENTIONS.md` §8).
pub type StatusCode = u32;

/// Bytes in a [`Word`].
pub const WORD_BYTES: usize = 8;

/// Bytes in a [`GuestAddr`].
pub const GUEST_ADDR_BYTES: usize = 4;

/// Maximum length of a NEAR account identifier (bytes).
pub const ACCOUNT_ID_MAX_LEN: usize = 64;

/// Minimum length of a NEAR account identifier (bytes).
pub const ACCOUNT_ID_MIN_LEN: usize = 2;

/// Version byte of [`ReadContextV1`].
pub const READ_CONTEXT_VERSION_V1: u8 = 1;

/// Maximum Borsh-encoded size of a [`ReadContextV1`], in bytes:
/// `1 + (4+64) + (4+64) + 16 + 8 + 8 = 169`.
pub const READ_CONTEXT_BORSH_MAX_LEN: usize = 169;

/// Errors produced when constructing or encoding host context values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextError {
    /// Zero-length account identifier.
    AccountIdEmpty,
    /// Account identifier shorter than [`ACCOUNT_ID_MIN_LEN`].
    AccountIdTooShort { len: usize },
    /// Account identifier longer than [`ACCOUNT_ID_MAX_LEN`].
    AccountIdTooLong { len: usize },
    /// Account identifier has a byte outside the NEAR allowlist
    /// (`a-z`, `0-9`, `.`, `_`, `-`).
    AccountIdBadChar { index: usize, byte: u8 },
    /// First byte of the account identifier is not `a-z` or `0-9`.
    AccountIdFirstNotAlnum { byte: u8 },
    /// Last byte of the account identifier is not `a-z` or `0-9`.
    AccountIdLastNotAlnum { byte: u8 },
    /// Output buffer passed to `encode_borsh` is too small.
    BufferTooSmall { needed: usize, available: usize },
    /// `ReadContextV1::version` is not [`READ_CONTEXT_VERSION_V1`].
    UnsupportedVersion { version: u8 },
}

/// A NEAR-style account identifier stored inline (no allocation).
///
/// Validation follows the NEAR account-id rules relevant to a contract host:
/// length 2..=64 bytes, bytes in `a-z`, `0-9`, `.`, `_`, `-`, with first and
/// last bytes alphanumeric (`a-z`/`0-9`). ASCII only, so [`Self::as_str`]
/// always succeeds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccountIdV1 {
    len: u8,
    bytes: [u8; ACCOUNT_ID_MAX_LEN],
}

impl AccountIdV1 {
    /// The zero-length (unset) identifier.
    pub const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0u8; ACCOUNT_ID_MAX_LEN],
        }
    }

    /// Validate and copy `bytes` into an identifier.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContextError> {
        if bytes.is_empty() {
            return Err(ContextError::AccountIdEmpty);
        }
        if bytes.len() < ACCOUNT_ID_MIN_LEN {
            return Err(ContextError::AccountIdTooShort { len: bytes.len() });
        }
        if bytes.len() > ACCOUNT_ID_MAX_LEN {
            return Err(ContextError::AccountIdTooLong { len: bytes.len() });
        }
        // Length is in 2..=64 here, so first/last indexing is safe.
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if !is_alnum(first) {
            return Err(ContextError::AccountIdFirstNotAlnum { byte: first });
        }
        if !is_alnum(last) {
            return Err(ContextError::AccountIdLastNotAlnum { byte: last });
        }
        for (index, &byte) in bytes.iter().enumerate() {
            if !is_account_char(byte) {
                return Err(ContextError::AccountIdBadChar { index, byte });
            }
        }
        let mut out = [0u8; ACCOUNT_ID_MAX_LEN];
        // bytes.len() <= ACCOUNT_ID_MAX_LEN checked above.
        out[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            len: bytes.len() as u8,
            bytes: out,
        })
    }

    /// Bytes of the identifier.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// ASCII string of the identifier (empty when unset).
    pub fn as_str(&self) -> &str {
        match core::str::from_utf8(self.as_bytes()) {
            Ok(s) => s,
            // Every byte was validated ASCII in `from_bytes`; the only
            // non-ASCII case is the default empty value, which is valid UTF-8.
            Err(_) => "",
        }
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// True when unset/empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for AccountIdV1 {
    fn default() -> Self {
        Self::empty()
    }
}

impl core::fmt::Debug for AccountIdV1 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("AccountIdV1").field(&self.as_str()).finish()
    }
}

/// Whether `byte` may start/end an account id (`a-z` or `0-9`).
fn is_alnum(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'0'..=b'9')
}

/// Whether `byte` may appear anywhere in an account id.
fn is_account_char(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')
}

/// Host context for a contract call (v1), returned by `READ_CONTEXT`.
///
/// Fields mirror the task's host context surface, keeping ashen's naming
/// (`ashen: crates/vm-types/src/lib.rs` `ReadContextV1`) and NEAR primitives:
/// predecessor account, sender account (the transaction signer), attached
/// deposit in yoctoNEAR (`u128`, NEAR's native token amount; the guest VM has
/// no 128-bit MIR arithmetic — the value is carried as bytes), block height
/// (NEAR `block_height`) and block timestamp (NEAR `block_timestamp`, ns since
/// epoch).
///
/// ## Borsh-compatible guest encoding (`encode_borsh`)
///
/// Order and widths are fixed, all integers little-endian (Borsh spec):
///
/// | Order | Field | Encoding |
/// |---|---|---|
/// | 1 | `version` | `u8` (`1`) |
/// | 2 | `predecessor_account_id` | `u32` len + UTF-8/ASCII bytes (len <= 64) |
/// | 3 | `sender_account_id` | `u32` len + bytes |
/// | 4 | `attached_deposit` | `u128` LE, 16 bytes |
/// | 5 | `block_height` | `u64` LE, 8 bytes |
/// | 6 | `block_timestamp` | `u64` LE, 8 bytes |
///
/// Total encoded length is [`Self::borsh_len`], at most
/// [`READ_CONTEXT_BORSH_MAX_LEN`] (169) bytes. There is no trailing padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadContextV1 {
    /// Must equal [`READ_CONTEXT_VERSION_V1`].
    pub version: u8,
    /// Account that sent the receipt (immediate predecessor).
    pub predecessor_account_id: AccountIdV1,
    /// Transaction signer (origin of the receipt chain).
    pub sender_account_id: AccountIdV1,
    /// Attached deposit, yoctoNEAR (u128 LE in Borsh encoding).
    pub attached_deposit: u128,
    /// Block height.
    pub block_height: u64,
    /// Block timestamp (nanoseconds since Unix epoch, as NEAR reports).
    pub block_timestamp: u64,
}

impl Default for ReadContextV1 {
    fn default() -> Self {
        Self {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: AccountIdV1::empty(),
            sender_account_id: AccountIdV1::empty(),
            attached_deposit: 0,
            block_height: 0,
            block_timestamp: 0,
        }
    }
}

impl ReadContextV1 {
    /// Number of bytes [`Self::encode_borsh`] writes (without needing the output buffer).
    pub fn borsh_len(&self) -> usize {
        let pred = self.predecessor_account_id.len();
        let sender = self.sender_account_id.len();
        // 1 version + 4+pred + 4+sender + 16 deposit + 8 height + 8 timestamp.
        1 + 4 + pred + 4 + sender + 16 + 8 + 8
    }

    /// Encode this context into `out` in the Borsh-compatible layout documented
    /// on the type. Returns the number of bytes written (`self.borsh_len()`).
    ///
    /// Rejects a wrong version, an empty predecessor or sender account
    /// ([`ContextError::AccountIdEmpty`]), or an undersized buffer without
    /// writing to `out`.
    ///
    /// Allocation-free: callers provide a buffer of at least
    /// [`READ_CONTEXT_BORSH_MAX_LEN`] bytes (or [`Self::borsh_len`]).
    pub fn encode_borsh(&self, out: &mut [u8]) -> Result<usize, ContextError> {
        if self.version != READ_CONTEXT_VERSION_V1 {
            return Err(ContextError::UnsupportedVersion {
                version: self.version,
            });
        }
        if self.predecessor_account_id.is_empty() || self.sender_account_id.is_empty() {
            return Err(ContextError::AccountIdEmpty);
        }
        let needed = self.borsh_len();
        if out.len() < needed {
            return Err(ContextError::BufferTooSmall {
                needed,
                available: out.len(),
            });
        }
        let mut off = 0usize;
        out[off] = self.version;
        off += 1;
        write_borsh_string(self.predecessor_account_id.as_bytes(), out, &mut off);
        write_borsh_string(self.sender_account_id.as_bytes(), out, &mut off);
        let deposit = self.attached_deposit.to_le_bytes();
        out[off..off + 16].copy_from_slice(&deposit);
        off += 16;
        let height = self.block_height.to_le_bytes();
        out[off..off + 8].copy_from_slice(&height);
        off += 8;
        let timestamp = self.block_timestamp.to_le_bytes();
        out[off..off + 8].copy_from_slice(&timestamp);
        off += 8;
        Ok(off)
    }
}

/// Write a Borsh string (`u32` LE length + bytes) at `off`, advancing `off`.
///
/// Caller guarantees `out.len() >= *off + 4 + bytes.len()` (checked by
/// [`ReadContextV1::encode_borsh`] via [`ReadContextV1::borsh_len`]).
fn write_borsh_string(bytes: &[u8], out: &mut [u8], off: &mut usize) {
    let len = bytes.len() as u32;
    out[*off..*off + 4].copy_from_slice(&len.to_le_bytes());
    *off += 4;
    let end = *off + bytes.len();
    out[*off..end].copy_from_slice(bytes);
    *off = end;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_id_validation_accepts_near_names() {
        let id = AccountIdV1::from_bytes(b"alice.near").expect("valid");
        assert_eq!(id.as_str(), "alice.near");
        assert_eq!(id.len(), 10);
        let id2 = AccountIdV1::from_bytes(b"a0-b_c").expect("valid");
        assert_eq!(id2.as_str(), "a0-b_c");
    }

    #[test]
    fn account_id_validation_rejects_bad_names() {
        assert_eq!(
            AccountIdV1::from_bytes(b""),
            Err(ContextError::AccountIdEmpty)
        );
        assert_eq!(
            AccountIdV1::from_bytes(b"a"),
            Err(ContextError::AccountIdTooShort { len: 1 })
        );
        assert_eq!(
            AccountIdV1::from_bytes(b"Alice"),
            Err(ContextError::AccountIdFirstNotAlnum { byte: b'A' })
        );
        assert_eq!(
            AccountIdV1::from_bytes(b"alice."),
            Err(ContextError::AccountIdLastNotAlnum { byte: b'.' })
        );
        let too_long = [b'a'; 65];
        assert_eq!(
            AccountIdV1::from_bytes(&too_long),
            Err(ContextError::AccountIdTooLong { len: 65 })
        );
    }

    #[test]
    fn read_context_borsh_layout() {
        let ctx = ReadContextV1 {
            version: 1,
            predecessor_account_id: AccountIdV1::from_bytes(b"bob").expect("valid"),
            sender_account_id: AccountIdV1::from_bytes(b"alice").expect("valid"),
            attached_deposit: 1,
            block_height: 42,
            block_timestamp: 1_700_000_000_000_000_000,
        };
        assert_eq!(ctx.borsh_len(), 1 + 4 + 3 + 4 + 5 + 16 + 8 + 8);
        let mut buf = [0u8; READ_CONTEXT_BORSH_MAX_LEN];
        let n = ctx.encode_borsh(&mut buf).expect("encodes");
        assert_eq!(n, ctx.borsh_len());
        // version
        assert_eq!(buf[0], 1);
        // predecessor string: len 3 LE then "bob"
        assert_eq!(&buf[1..5], &[3, 0, 0, 0]);
        assert_eq!(&buf[5..8], b"bob");
        // sender string: len 5 LE then "alice"
        assert_eq!(&buf[8..12], &[5, 0, 0, 0]);
        assert_eq!(&buf[12..17], b"alice");
        // deposit u128 LE = 1
        assert_eq!(buf[17], 1);
        assert_eq!(buf[18], 0);
        // height 42
        assert_eq!(&buf[33..41], &42u64.to_le_bytes());
        // timestamp
        assert_eq!(&buf[41..49], &1_700_000_000_000_000_000u64.to_le_bytes());
    }

    #[test]
    fn read_context_encode_rejects_small_buffer_and_bad_version() {
        let ctx = ReadContextV1 {
            predecessor_account_id: AccountIdV1::from_bytes(b"bob").expect("valid"),
            sender_account_id: AccountIdV1::from_bytes(b"alice").expect("valid"),
            ..ReadContextV1::default()
        };
        let mut small = [0u8; 8];
        let err = ctx.encode_borsh(&mut small);
        assert_eq!(
            err,
            Err(ContextError::BufferTooSmall {
                needed: ctx.borsh_len(),
                available: 8
            })
        );
        let bad = ReadContextV1 {
            version: 2,
            ..ReadContextV1::default()
        };
        let mut buf = [0u8; READ_CONTEXT_BORSH_MAX_LEN];
        assert_eq!(
            bad.encode_borsh(&mut buf),
            Err(ContextError::UnsupportedVersion { version: 2 })
        );
    }

    #[test]
    fn read_context_encode_rejects_empty_predecessor() {
        let ctx = ReadContextV1 {
            sender_account_id: AccountIdV1::from_bytes(b"alice").expect("valid"),
            ..ReadContextV1::default()
        };
        let mut buf = [0xA5u8; READ_CONTEXT_BORSH_MAX_LEN];
        assert_eq!(
            ctx.encode_borsh(&mut buf),
            Err(ContextError::AccountIdEmpty)
        );
        assert!(buf.iter().all(|&b| b == 0xA5));
    }

    #[test]
    fn read_context_encode_rejects_empty_sender() {
        let ctx = ReadContextV1 {
            predecessor_account_id: AccountIdV1::from_bytes(b"bob").expect("valid"),
            ..ReadContextV1::default()
        };
        let mut buf = [0xA5u8; READ_CONTEXT_BORSH_MAX_LEN];
        assert_eq!(
            ctx.encode_borsh(&mut buf),
            Err(ContextError::AccountIdEmpty)
        );
        assert!(buf.iter().all(|&b| b == 0xA5));
    }
}
