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

// Field-selective `READ_CONTEXT` mask bits (ascending bit order = wire order).
/// Mask bit: `predecessor_account_id` (call-only; `ProhibitedInView` on NEAR).
pub const READ_CONTEXT_FIELD_PREDECESSOR: u64 = 1 << 0;
/// Mask bit: `signer_account_id` (original transaction signer; call-only
/// because `env::signer_account_id` panics `ProhibitedInView` in view calls).
pub const READ_CONTEXT_FIELD_SIGNER: u64 = 1 << 1;
/// Mask bit: `attached_deposit`.
pub const READ_CONTEXT_FIELD_ATTACHED_DEPOSIT: u64 = 1 << 2;
/// Mask bit: `block_height`.
pub const READ_CONTEXT_FIELD_BLOCK_HEIGHT: u64 = 1 << 3;
/// Mask bit: `block_timestamp`.
pub const READ_CONTEXT_FIELD_BLOCK_TIMESTAMP: u64 = 1 << 4;
/// Mask bit: `block_index`.
pub const READ_CONTEXT_FIELD_BLOCK_INDEX: u64 = 1 << 5;
/// Mask bit: `epoch_height`.
pub const READ_CONTEXT_FIELD_EPOCH_HEIGHT: u64 = 1 << 6;
/// Mask bit: `random_seed` (32 bytes).
pub const READ_CONTEXT_FIELD_RANDOM_SEED: u64 = 1 << 7;
/// Mask bit: `current_account_id`.
pub const READ_CONTEXT_FIELD_CURRENT_ACCOUNT: u64 = 1 << 8;
/// Mask bit: `storage_usage`.
pub const READ_CONTEXT_FIELD_STORAGE_USAGE: u64 = 1 << 9;
/// Mask bit: `account_balance`.
pub const READ_CONTEXT_FIELD_ACCOUNT_BALANCE: u64 = 1 << 10;
/// Every field bit defined for v1; unknown bits are rejected.
pub const READ_CONTEXT_FIELDS_KNOWN_V1: u64 = (1 << 11) - 1;
/// Call-only fields: predecessor, signer and attached deposit. NEAR view
/// calls trap `ProhibitedInView` on these host imports, so a view-mode
/// `READ_CONTEXT` rejects them with `ContextFault` (600) and never calls them.
pub const READ_CONTEXT_FIELDS_CALL_ONLY_V1: u64 = READ_CONTEXT_FIELD_PREDECESSOR
    | READ_CONTEXT_FIELD_SIGNER
    | READ_CONTEXT_FIELD_ATTACHED_DEPOSIT;

/// Fields a view-mode call may request: every defined field except the
/// call-only predecessor, signer and attached deposit.
pub const READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1: u64 =
    READ_CONTEXT_FIELDS_KNOWN_V1 & !READ_CONTEXT_FIELDS_CALL_ONLY_V1;
/// Every defined field (full-context encoding).
pub const READ_CONTEXT_ALL_FIELDS_V1: u64 = READ_CONTEXT_FIELDS_KNOWN_V1;

/// Maximum encoded size of a field-selective [`ReadContextV1`], in bytes:
/// `1 version + 4 mask + (4+64)*3 accounts + 16 deposit + 8*5 u64 + 32 seed + 16 balance = 313`.
pub const READ_CONTEXT_BORSH_MAX_LEN: usize = 313;

/// Errors produced when constructing or encoding host context values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextError {
    /// Zero-length account identifier.
    AccountIdEmpty,
    /// `READ_CONTEXT` mask contains bits not defined in v1.
    UnknownFieldMask { mask: u64 },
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

    /// Copy a host-authenticated account id (NEAR validates ids at its host
    /// boundary). Only the v1 length bound (1..=64 bytes) is enforced; the
    /// legacy charset regex is deliberately not re-run so a future NEAR
    /// syntax extension cannot brick valid callers (`docs/design/syscalls-v1.md`
    /// §4.2/§7). Off-chain harnesses and tests use strict `from_bytes`.
    pub fn from_host_bytes(bytes: &[u8]) -> Result<Self, ContextError> {
        if bytes.is_empty() {
            return Err(ContextError::AccountIdEmpty);
        }
        if bytes.len() > ACCOUNT_ID_MAX_LEN {
            return Err(ContextError::AccountIdTooLong { len: bytes.len() });
        }
        let mut out = [0u8; ACCOUNT_ID_MAX_LEN];
        out[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            len: bytes.len() as u8,
            bytes: out,
        })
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
/// predecessor account (immediate caller, `env::predecessor_account_id`),
/// signer account (original transaction signer,
/// `env::signer_account_id` — not the immediate caller; do not conflate them
/// with an EVM-style `msg.sender`), attached deposit in yoctoNEAR (`u128`,
/// NEAR's native token amount; the guest VM has no 128-bit MIR arithmetic —
/// the value is carried as bytes), block height (NEAR `block_height`) and
/// block timestamp (NEAR `block_timestamp`, ns since epoch).
///
/// ## Field-selective guest encoding (`encode_selected` / `encode_borsh`)
///
/// `READ_CONTEXT` carries a `u64` field mask (`READ_CONTEXT_FIELD_*`); the
/// adapter queries **only** the selected host fields, so a view call can read
/// `block_height` or `current_account_id` without touching the call-only
/// `predecessor_account_id`/`signer_account_id` host imports (which panic with
/// `ProhibitedInView` on NEAR), and view mode rejects the call-only bits
/// (predecessor, signer, attached_deposit). Unknown mask bits are rejected.
///
/// Encoding, all integers little-endian:
///
/// ```text
/// u8  version = 1
/// u32 field_mask                 -- echoed request mask
/// for each field bit set, in ascending bit order:
///   predecessor_account_id / signer_account_id / current_account_id:
///       u32 len + ASCII bytes (len <= 64)
///   attached_deposit:      u128 LE, 16 bytes
///   block_height / block_timestamp / block_index / epoch_height / storage_usage:
///       u64 LE, 8 bytes
///   random_seed:           32 bytes
///   account_balance:       u128 LE, 16 bytes
/// ```
///
/// Total encoded length is [`Self::encoded_len`], at most
/// [`READ_CONTEXT_BORSH_MAX_LEN`] (313) bytes. There is no trailing padding.
/// `encode_borsh` encodes all fields ([`READ_CONTEXT_ALL_FIELDS_V1`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadContextV1 {
    /// Must equal [`READ_CONTEXT_VERSION_V1`].
    pub version: u8,
    /// Account that sent the receipt (immediate predecessor).
    pub predecessor_account_id: AccountIdV1,
    /// Transaction signer (origin of the receipt chain).
    pub signer_account_id: AccountIdV1,
    /// Attached deposit, yoctoNEAR (u128 LE in encoding).
    pub attached_deposit: u128,
    /// Block height.
    pub block_height: u64,
    /// Block timestamp (nanoseconds since Unix epoch, as NEAR reports).
    pub block_timestamp: u64,
    /// Block index (NEAR `block_index`).
    pub block_index: u64,
    /// Epoch height (NEAR `epoch_height`).
    pub epoch_height: u64,
    /// Random seed (NEAR `random_seed`, 32 bytes).
    pub random_seed: [u8; 32],
    /// Current contract account id (NEAR `current_account_id`).
    pub current_account_id: AccountIdV1,
    /// Storage usage in bytes (NEAR `storage_usage`).
    pub storage_usage: u64,
    /// Account balance in yoctoNEAR (NEAR `account_balance`, u128 LE).
    pub account_balance: u128,
}

impl Default for ReadContextV1 {
    fn default() -> Self {
        Self {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: AccountIdV1::empty(),
            signer_account_id: AccountIdV1::empty(),
            attached_deposit: 0,
            block_height: 0,
            block_timestamp: 0,
            block_index: 0,
            epoch_height: 0,
            random_seed: [0u8; 32],
            current_account_id: AccountIdV1::empty(),
            storage_usage: 0,
            account_balance: 0,
        }
    }
}

impl ReadContextV1 {
    /// Number of bytes [`Self::encode_selected`] writes for `mask`.
    pub fn encoded_len(&self, mask: u64) -> usize {
        let mut len = 1 + 4;
        if mask & READ_CONTEXT_FIELD_PREDECESSOR != 0 {
            len += 4 + self.predecessor_account_id.len();
        }
        if mask & READ_CONTEXT_FIELD_SIGNER != 0 {
            len += 4 + self.signer_account_id.len();
        }
        if mask & READ_CONTEXT_FIELD_ATTACHED_DEPOSIT != 0 {
            len += 16;
        }
        if mask & READ_CONTEXT_FIELD_BLOCK_HEIGHT != 0 {
            len += 8;
        }
        if mask & READ_CONTEXT_FIELD_BLOCK_TIMESTAMP != 0 {
            len += 8;
        }
        if mask & READ_CONTEXT_FIELD_BLOCK_INDEX != 0 {
            len += 8;
        }
        if mask & READ_CONTEXT_FIELD_EPOCH_HEIGHT != 0 {
            len += 8;
        }
        if mask & READ_CONTEXT_FIELD_RANDOM_SEED != 0 {
            len += 32;
        }
        if mask & READ_CONTEXT_FIELD_CURRENT_ACCOUNT != 0 {
            len += 4 + self.current_account_id.len();
        }
        if mask & READ_CONTEXT_FIELD_STORAGE_USAGE != 0 {
            len += 8;
        }
        if mask & READ_CONTEXT_FIELD_ACCOUNT_BALANCE != 0 {
            len += 16;
        }
        len
    }

    /// Number of bytes [`Self::encode_borsh`] writes (all defined fields).
    pub fn borsh_len(&self) -> usize {
        self.encoded_len(READ_CONTEXT_ALL_FIELDS_V1)
    }

    /// Encode all defined fields; equivalent to
    /// `encode_selected(READ_CONTEXT_ALL_FIELDS_V1, out)`.
    pub fn encode_borsh(&self, out: &mut [u8]) -> Result<usize, ContextError> {
        self.encode_selected(READ_CONTEXT_ALL_FIELDS_V1, out)
    }

    /// Encode the fields selected by `mask` into `out`. Returns bytes written.
    ///
    /// Rejects a wrong version, an unknown mask bit
    /// ([`ContextError::UnknownFieldMask`]), an empty account id for a selected
    /// account field ([`ContextError::AccountIdEmpty`]), or an undersized
    /// buffer without writing to `out`.
    pub fn encode_selected(&self, mask: u64, out: &mut [u8]) -> Result<usize, ContextError> {
        if self.version != READ_CONTEXT_VERSION_V1 {
            return Err(ContextError::UnsupportedVersion {
                version: self.version,
            });
        }
        if mask & !READ_CONTEXT_FIELDS_KNOWN_V1 != 0 {
            return Err(ContextError::UnknownFieldMask { mask });
        }
        let needed = self.encoded_len(mask);
        if out.len() < needed {
            return Err(ContextError::BufferTooSmall {
                needed,
                available: out.len(),
            });
        }
        // Validate all selected account fields before writing anything so a
        // failed encode leaves the caller's buffer untouched (J.8).
        if mask & READ_CONTEXT_FIELD_PREDECESSOR != 0
            && self.predecessor_account_id.is_empty()
        {
            return Err(ContextError::AccountIdEmpty);
        }
        if mask & READ_CONTEXT_FIELD_SIGNER != 0 && self.signer_account_id.is_empty() {
            return Err(ContextError::AccountIdEmpty);
        }
        if mask & READ_CONTEXT_FIELD_CURRENT_ACCOUNT != 0
            && self.current_account_id.is_empty()
        {
            return Err(ContextError::AccountIdEmpty);
        }
        let mut off = 0usize;
        out[off] = self.version;
        off += 1;
        out[off..off + 4].copy_from_slice(&(mask as u32).to_le_bytes());
        off += 4;
        if mask & READ_CONTEXT_FIELD_PREDECESSOR != 0 {
            if self.predecessor_account_id.is_empty() {
                return Err(ContextError::AccountIdEmpty);
            }
            write_borsh_string(self.predecessor_account_id.as_bytes(), out, &mut off);
        }
        if mask & READ_CONTEXT_FIELD_SIGNER != 0 {
            if self.signer_account_id.is_empty() {
                return Err(ContextError::AccountIdEmpty);
            }
            write_borsh_string(self.signer_account_id.as_bytes(), out, &mut off);
        }
        if mask & READ_CONTEXT_FIELD_ATTACHED_DEPOSIT != 0 {
            let deposit = self.attached_deposit.to_le_bytes();
            out[off..off + 16].copy_from_slice(&deposit);
            off += 16;
        }
        if mask & READ_CONTEXT_FIELD_BLOCK_HEIGHT != 0 {
            out[off..off + 8].copy_from_slice(&self.block_height.to_le_bytes());
            off += 8;
        }
        if mask & READ_CONTEXT_FIELD_BLOCK_TIMESTAMP != 0 {
            out[off..off + 8].copy_from_slice(&self.block_timestamp.to_le_bytes());
            off += 8;
        }
        if mask & READ_CONTEXT_FIELD_BLOCK_INDEX != 0 {
            out[off..off + 8].copy_from_slice(&self.block_index.to_le_bytes());
            off += 8;
        }
        if mask & READ_CONTEXT_FIELD_EPOCH_HEIGHT != 0 {
            out[off..off + 8].copy_from_slice(&self.epoch_height.to_le_bytes());
            off += 8;
        }
        if mask & READ_CONTEXT_FIELD_RANDOM_SEED != 0 {
            out[off..off + 32].copy_from_slice(&self.random_seed);
            off += 32;
        }
        if mask & READ_CONTEXT_FIELD_CURRENT_ACCOUNT != 0 {
            if self.current_account_id.is_empty() {
                return Err(ContextError::AccountIdEmpty);
            }
            write_borsh_string(self.current_account_id.as_bytes(), out, &mut off);
        }
        if mask & READ_CONTEXT_FIELD_STORAGE_USAGE != 0 {
            out[off..off + 8].copy_from_slice(&self.storage_usage.to_le_bytes());
            off += 8;
        }
        if mask & READ_CONTEXT_FIELD_ACCOUNT_BALANCE != 0 {
            let balance = self.account_balance.to_le_bytes();
            out[off..off + 16].copy_from_slice(&balance);
            off += 16;
        }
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
    fn host_authenticated_account_ids_only_check_length() {
        // Live adapters rely on NEAR to authenticate ids; a future syntax
        // extension (e.g. uppercase/@) must still encode without ContextFault.
        let id = AccountIdV1::from_host_bytes(b"Future@AccountID").expect("host id");
        assert_eq!(id.as_bytes(), b"Future@AccountID");
        assert_eq!(
            AccountIdV1::from_host_bytes(b""),
            Err(ContextError::AccountIdEmpty)
        );
        let too_long = [b'a'; 65];
        assert_eq!(
            AccountIdV1::from_host_bytes(&too_long),
            Err(ContextError::AccountIdTooLong { len: 65 })
        );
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
            signer_account_id: AccountIdV1::from_bytes(b"alice").expect("valid"),
            attached_deposit: 1,
            block_height: 42,
            block_timestamp: 1_700_000_000_000_000_000,
            block_index: 7,
            epoch_height: 9,
            random_seed: [0xAB; 32],
            current_account_id: AccountIdV1::from_bytes(b"carol").expect("valid"),
            storage_usage: 1234,
            account_balance: 5,
        };
        let full = 1 + 4 + (4 + 3) + (4 + 5) + 16 + 8 + 8 + 8 + 8 + 32 + (4 + 5) + 8 + 16;
        assert_eq!(ctx.borsh_len(), full);
        let mut buf = [0u8; READ_CONTEXT_BORSH_MAX_LEN];
        let n = ctx.encode_borsh(&mut buf).expect("encodes");
        assert_eq!(n, ctx.borsh_len());
        assert_eq!(buf[0], 1);
        assert_eq!(&buf[1..5], &(READ_CONTEXT_ALL_FIELDS_V1 as u32).to_le_bytes());
        assert_eq!(&buf[5..9], &[3, 0, 0, 0]);
        assert_eq!(&buf[9..12], b"bob");
        assert_eq!(&buf[12..16], &[5, 0, 0, 0]);
        assert_eq!(&buf[16..21], b"alice");
        assert_eq!(buf[21], 1);
        assert_eq!(&buf[37..45], &42u64.to_le_bytes());
        assert_eq!(&buf[45..53], &1_700_000_000_000_000_000u64.to_le_bytes());
        assert_eq!(&buf[53..61], &7u64.to_le_bytes());
        assert_eq!(&buf[61..69], &9u64.to_le_bytes());
        assert_eq!(&buf[69..101], &[0xABu8; 32]);
        assert_eq!(&buf[101..105], &[5, 0, 0, 0]);
        assert_eq!(&buf[105..110], b"carol");
        assert_eq!(&buf[110..118], &1234u64.to_le_bytes());
        assert_eq!(&buf[118..134], &5u128.to_le_bytes());
    }

    #[test]
    fn read_context_field_mask_is_selective_and_rejects_unknown_bits() {
        let ctx = ReadContextV1 {
            block_height: 42,
            block_index: 7,
            ..ReadContextV1::default()
        };
        let mask = READ_CONTEXT_FIELD_BLOCK_HEIGHT | READ_CONTEXT_FIELD_BLOCK_INDEX;
        let mut buf = [0u8; READ_CONTEXT_BORSH_MAX_LEN];
        let n = ctx.encode_selected(mask, &mut buf).expect("selected");
        assert_eq!(n, ctx.encoded_len(mask));
        assert_eq!(n, 1 + 4 + 8 + 8);
        assert_eq!(buf[0], 1);
        assert_eq!(&buf[1..5], &(mask as u32).to_le_bytes());
        assert_eq!(&buf[5..13], &42u64.to_le_bytes());
        assert_eq!(&buf[13..21], &7u64.to_le_bytes());
        assert_eq!(
            ctx.encode_selected(1 << 40, &mut buf),
            Err(ContextError::UnknownFieldMask { mask: 1 << 40 })
        );
        assert_eq!(READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 & READ_CONTEXT_FIELD_PREDECESSOR, 0);
        assert_eq!(READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 & READ_CONTEXT_FIELD_SIGNER, 0);
        assert_eq!(READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 & READ_CONTEXT_FIELD_ATTACHED_DEPOSIT, 0);
        assert_eq!(
            READ_CONTEXT_FIELDS_CALL_ONLY_V1,
            READ_CONTEXT_FIELD_PREDECESSOR
                | READ_CONTEXT_FIELD_SIGNER
                | READ_CONTEXT_FIELD_ATTACHED_DEPOSIT
        );
        assert_ne!(READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 & READ_CONTEXT_FIELD_BLOCK_HEIGHT, 0);
    }

    #[test]
    fn read_context_encode_rejects_small_buffer_and_bad_version() {
        let ctx = ReadContextV1 {
            predecessor_account_id: AccountIdV1::from_bytes(b"bob").expect("valid"),
            signer_account_id: AccountIdV1::from_bytes(b"alice").expect("valid"),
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
            signer_account_id: AccountIdV1::from_bytes(b"alice").expect("valid"),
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
    fn read_context_encode_rejects_empty_signer() {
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
