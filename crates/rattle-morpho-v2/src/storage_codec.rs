//! Deterministic key-value storage trait, in-memory store, and key/value codec
//! for the Morpho Vault V2 kernel suite.
//!
//! # Trust boundary
//!
//! This module is pure `no_std + alloc` deterministic state encoding. It owns
//! no host I/O, no cryptographic signatures, and no vault business logic. All
//! key encodings are injective (up to Keccak-256 collision resistance for
//! hashed fields) and bounded to `1..=MAX_KEY_BYTES` (1024 bytes), matching
//! `vm-spec`'s `MAX_STORAGE_KEY_BYTES_V1`.
//!
//! # Key binary layout
//!
//! Every key begins with a 4-byte domain prefix (`b"mv2\x01"`) followed by a
//! 1-byte kind tag:
//!
//! - `0x01` (`scalar_key`):
//!   `b"mv2\x01" || 0x01 || lp32(module) || lp32(name)`
//! - `0x02` (`map_key`):
//!   `b"mv2\x01" || 0x02 || lp32(module) || lp32(name) || lp32(key)`
//! - `0x03` (`pair_map_key`):
//!   `b"mv2\x01" || 0x03 || lp32(module) || lp32(name) || lp32(k1) || lp32(k2)`
//! - `0x04` (`array_key`):
//!   `b"mv2\x01" || 0x04 || lp32(module) || lp32(name) || index_be64`
//! - `0x05` (`action_key`):
//!   `b"mv2\x01" || 0x05 || lp32(module) || lp32(name) || keccak256(action)`
//! - `0xFF` (overflow compression, emitted automatically whenever any direct
//!   key above would exceed [`MAX_KEY_BYTES`]):
//!   `b"mv2\x01" || 0xFF || keccak256(b"mv2\x01" || kind || lp64(part_0) || ... || fixed_suffix)`
//!
//! Where:
//! - `lp32(bytes)` is `(bytes.len() as u32).to_le_bytes() || bytes`. Because
//!   direct encoding is used only when total length `<= 1024`, every `lp32`
//!   length fits losslessly in `u32`.
//! - `lp64(bytes)` is `(bytes.len() as u64).to_le_bytes() || bytes`.
//! - `index_be64` is `index.to_be_bytes()` (8 bytes, big-endian) so
//!   lexicographic `BTreeMap` ordering matches numeric array index order.
//! - `keccak256(action)` is the 32-byte Keccak-256 digest of `action` computed
//!   via `sha3::Keccak256`.
//!
//! # Value binary layout
//!
//! - `u64`: 8-byte little-endian (`0` when absent).
//! - `u32`: 4-byte little-endian (`0` when absent).
//! - `bool`: 1 byte (`0x00` = `false`, `0x01` = `true`; `false` when absent;
//!   any other byte or length is [`VaultError::StorageFailure`]).
//! - [`Address`]: 20 raw bytes (`[0u8; 20]` when absent).
//! - [`Bytes32`]: 32 raw bytes (`[0u8; 32]` when absent).
//! - [`Bytes`]: raw bytes up to [`MAX_VALUE_BYTES`] (empty `Vec` when absent).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use sha3::{Digest, Keccak256};

use crate::types::{Address, Bytes, Bytes32, VaultError, VaultResult};

/// Maximum encoded storage key length in bytes (matches `MAX_STORAGE_KEY_BYTES_V1`).
pub const MAX_KEY_BYTES: usize = 1024;

/// Maximum storage value length accepted by `get_bytes` / `put_bytes`
/// (matches `MAX_STORAGE_VALUE_BYTES_V1`).
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

const KEY_DOMAIN_PREFIX: &[u8; 4] = b"mv2\x01";
const KIND_SCALAR: u8 = 0x01;
const KIND_MAP: u8 = 0x02;
const KIND_PAIR_MAP: u8 = 0x03;
const KIND_ARRAY: u8 = 0x04;
const KIND_ACTION: u8 = 0x05;
const KIND_HASHED_OVERFLOW: u8 = 0xFF;

/// Deterministic byte-oriented key-value storage port for vault kernels.
pub trait VaultStorage {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>>;
    fn put(&mut self, key: &[u8], value: &[u8]);
    fn del(&mut self, key: &[u8]);
}

/// Deterministic in-memory [`VaultStorage`] backed by a [`BTreeMap`].
#[derive(Default, Clone, PartialEq, Eq, Debug)]
pub struct MemoryStorage {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl MemoryStorage {
    /// Creates an empty in-memory storage map.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Returns the number of stored key-value entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all entries from storage.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Returns a deterministic, lexicographically ordered iterator over stored entries.
    pub fn iter(&self) -> alloc::collections::btree_map::Iter<'_, Vec<u8>, Vec<u8>> {
        self.entries.iter()
    }
}

impl VaultStorage for MemoryStorage {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.entries.get(key).cloned()
    }

    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.entries.insert(key.to_vec(), value.to_vec());
    }

    fn del(&mut self, key: &[u8]) {
        self.entries.remove(key);
    }
}

fn encode_key(kind: u8, parts: &[&[u8]], fixed_suffix: &[u8]) -> Vec<u8> {
    let mut total_len = KEY_DOMAIN_PREFIX
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(fixed_suffix.len()));

    for part in parts {
        total_len = total_len
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(part.len()));
    }

    if let Some(len) = total_len {
        if len <= MAX_KEY_BYTES {
            let mut out = Vec::with_capacity(len);
            out.extend_from_slice(KEY_DOMAIN_PREFIX);
            out.push(kind);
            for part in parts {
                let part_len = u32::try_from(part.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&part_len.to_le_bytes());
                out.extend_from_slice(part);
            }
            out.extend_from_slice(fixed_suffix);
            return out;
        }
    }

    let mut hasher = Keccak256::new();
    hasher.update(KEY_DOMAIN_PREFIX);
    hasher.update([kind]);
    for part in parts {
        let part_len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        hasher.update(part_len.to_le_bytes());
        hasher.update(part);
    }
    hasher.update(fixed_suffix);
    let digest: [u8; 32] = hasher.finalize().into();

    let mut out = Vec::with_capacity(KEY_DOMAIN_PREFIX.len() + 1 + digest.len());
    out.extend_from_slice(KEY_DOMAIN_PREFIX);
    out.push(KIND_HASHED_OVERFLOW);
    out.extend_from_slice(&digest);
    out
}

/// Encodes a domain-separated key for a scalar field `(module, name)`.
pub fn scalar_key(module: &str, name: &str) -> Vec<u8> {
    encode_key(KIND_SCALAR, &[module.as_bytes(), name.as_bytes()], &[])
}

/// Encodes a domain-separated key for a single-key map `(module, name, key)`.
pub fn map_key(module: &str, name: &str, key: &[u8]) -> Vec<u8> {
    encode_key(KIND_MAP, &[module.as_bytes(), name.as_bytes(), key], &[])
}

/// Encodes a domain-separated key for a two-key map `(module, name, k1, k2)`.
pub fn pair_map_key(module: &str, name: &str, k1: &[u8], k2: &[u8]) -> Vec<u8> {
    encode_key(
        KIND_PAIR_MAP,
        &[module.as_bytes(), name.as_bytes(), k1, k2],
        &[],
    )
}

/// Encodes a domain-separated key for an indexed array entry `(module, name, index)`.
///
/// The `index` is encoded in 8-byte big-endian order so lexicographic `BTreeMap`
/// iteration preserves ascending numeric index order for non-overflow keys.
pub fn array_key(module: &str, name: &str, index: u64) -> Vec<u8> {
    let idx = index.to_be_bytes();
    encode_key(KIND_ARRAY, &[module.as_bytes(), name.as_bytes()], &idx)
}

/// Encodes a domain-separated key for an action buffer `(module, name, keccak256(action))`.
pub fn action_key(module: &str, name: &str, action: &[u8]) -> Vec<u8> {
    let digest: [u8; 32] = Keccak256::digest(action).into();
    encode_key(KIND_ACTION, &[module.as_bytes(), name.as_bytes()], &digest)
}

fn validate_key(key: &[u8]) -> VaultResult<()> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(VaultError::StorageFailure);
    }
    Ok(())
}

/// Reads an 8-byte little-endian `u64`, defaulting to `0` when absent.
pub fn get_u64<S: VaultStorage + ?Sized>(storage: &S, key: &[u8]) -> VaultResult<u64> {
    validate_key(key)?;
    match storage.get(key) {
        None => Ok(0),
        Some(raw) => {
            let bytes: [u8; 8] = raw
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::StorageFailure)?;
            Ok(u64::from_le_bytes(bytes))
        }
    }
}

/// Writes an 8-byte little-endian `u64`.
pub fn put_u64<S: VaultStorage + ?Sized>(
    storage: &mut S,
    key: &[u8],
    value: u64,
) -> VaultResult<()> {
    validate_key(key)?;
    storage.put(key, &value.to_le_bytes());
    Ok(())
}

/// Reads a 4-byte little-endian `u32`, defaulting to `0` when absent.
pub fn get_u32<S: VaultStorage + ?Sized>(storage: &S, key: &[u8]) -> VaultResult<u32> {
    validate_key(key)?;
    match storage.get(key) {
        None => Ok(0),
        Some(raw) => {
            let bytes: [u8; 4] = raw
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::StorageFailure)?;
            Ok(u32::from_le_bytes(bytes))
        }
    }
}

/// Writes a 4-byte little-endian `u32`.
pub fn put_u32<S: VaultStorage + ?Sized>(
    storage: &mut S,
    key: &[u8],
    value: u32,
) -> VaultResult<()> {
    validate_key(key)?;
    storage.put(key, &value.to_le_bytes());
    Ok(())
}

/// Reads a canonical 1-byte boolean (`0x00` or `0x01`), defaulting to `false` when absent.
pub fn get_bool<S: VaultStorage + ?Sized>(storage: &S, key: &[u8]) -> VaultResult<bool> {
    validate_key(key)?;
    match storage.get(key) {
        None => Ok(false),
        Some(raw) => match raw.as_slice() {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(VaultError::StorageFailure),
        },
    }
}

/// Writes a canonical 1-byte boolean (`0x00` for `false`, `0x01` for `true`).
pub fn put_bool<S: VaultStorage + ?Sized>(
    storage: &mut S,
    key: &[u8],
    value: bool,
) -> VaultResult<()> {
    validate_key(key)?;
    storage.put(key, &[u8::from(value)]);
    Ok(())
}

/// Reads a 20-byte [`Address`], defaulting to `[0u8; 20]` when absent.
pub fn get_address<S: VaultStorage + ?Sized>(storage: &S, key: &[u8]) -> VaultResult<Address> {
    validate_key(key)?;
    match storage.get(key) {
        None => Ok([0u8; 20]),
        Some(raw) => raw
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::StorageFailure),
    }
}

/// Writes a 20-byte [`Address`].
pub fn put_address<S: VaultStorage + ?Sized>(
    storage: &mut S,
    key: &[u8],
    value: Address,
) -> VaultResult<()> {
    validate_key(key)?;
    storage.put(key, &value);
    Ok(())
}

/// Reads a 32-byte [`Bytes32`], defaulting to `[0u8; 32]` when absent.
pub fn get_bytes32<S: VaultStorage + ?Sized>(storage: &S, key: &[u8]) -> VaultResult<Bytes32> {
    validate_key(key)?;
    match storage.get(key) {
        None => Ok([0u8; 32]),
        Some(raw) => raw
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::StorageFailure),
    }
}

/// Writes a 32-byte [`Bytes32`].
pub fn put_bytes32<S: VaultStorage + ?Sized>(
    storage: &mut S,
    key: &[u8],
    value: Bytes32,
) -> VaultResult<()> {
    validate_key(key)?;
    storage.put(key, &value);
    Ok(())
}

/// Reads a raw byte vector up to [`MAX_VALUE_BYTES`], defaulting to an empty `Vec` when absent.
pub fn get_bytes<S: VaultStorage + ?Sized>(storage: &S, key: &[u8]) -> VaultResult<Bytes> {
    validate_key(key)?;
    match storage.get(key) {
        None => Ok(Vec::new()),
        Some(raw) => {
            if raw.len() > MAX_VALUE_BYTES {
                return Err(VaultError::StorageFailure);
            }
            Ok(raw)
        }
    }
}

/// Writes a raw byte slice of length `<= MAX_VALUE_BYTES`.
pub fn put_bytes<S: VaultStorage + ?Sized>(
    storage: &mut S,
    key: &[u8],
    value: &[u8],
) -> VaultResult<()> {
    validate_key(key)?;
    if value.len() > MAX_VALUE_BYTES {
        return Err(VaultError::StorageFailure);
    }
    storage.put(key, value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::MAX_ACTION_BYTES;
    use alloc::vec;

    #[test]
    fn memory_storage_ordering_overwrite_delete_and_clear() {
        let mut store = MemoryStorage::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(store, MemoryStorage::default());

        store.put(b"k_c", b"3");
        store.put(b"k_a", b"1");
        store.put(b"k_b", b"2");
        assert!(!store.is_empty());
        assert_eq!(store.len(), 3);

        // Deterministic lexicographic BTreeMap iteration order.
        let ordered: Vec<(&[u8], &[u8])> = store
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();
        assert_eq!(
            ordered,
            vec![
                (b"k_a".as_slice(), b"1".as_slice()),
                (b"k_b".as_slice(), b"2".as_slice()),
                (b"k_c".as_slice(), b"3".as_slice()),
            ]
        );

        // Overwrite existing key preserves cardinality and updates value.
        store.put(b"k_b", b"22");
        assert_eq!(store.len(), 3);
        assert_eq!(store.get(b"k_b"), Some(b"22".to_vec()));

        // Clone and equality.
        let cloned = store.clone();
        assert_eq!(store, cloned);

        // Delete existing and missing keys.
        store.del(b"k_b");
        assert_eq!(store.len(), 2);
        assert_eq!(store.get(b"k_b"), None);
        store.del(b"missing");
        assert_eq!(store.len(), 2);
        assert_ne!(store, cloned);

        // Clear empties all state.
        store.clear();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(store.get(b"k_a"), None);
    }

    #[test]
    fn keys_disambiguate_kinds_and_component_boundaries() {
        // Cross-kind disambiguation even with empty payloads.
        let k_scalar = scalar_key("vault", "field");
        let k_map = map_key("vault", "field", b"");
        let k_pair = pair_map_key("vault", "field", b"", b"");
        let k_arr = array_key("vault", "field", 0);
        let k_act = action_key("vault", "field", b"");

        let all = [&k_scalar, &k_map, &k_pair, &k_arr, &k_act];
        for i in 0..all.len() {
            assert!(!all[i].is_empty() && all[i].len() <= MAX_KEY_BYTES);
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j], "kinds {i} and {j} must not collide");
            }
        }

        // Length-prefix disambiguation across (module, name) boundary.
        assert_ne!(scalar_key("ab", "c"), scalar_key("a", "bc"));
        assert_ne!(scalar_key("a:b", "c"), scalar_key("a", "b:c"));
        assert_ne!(scalar_key("a\0b", "c"), scalar_key("a", "b\0c"));

        // Length-prefix disambiguation across (k1, k2) boundary.
        assert_ne!(
            pair_map_key("erc20", "allowance", b"ab", b"c"),
            pair_map_key("erc20", "allowance", b"a", b"bc")
        );
        assert_ne!(
            pair_map_key("erc20", "allowance", b"", b"abc"),
            pair_map_key("erc20", "allowance", b"abc", b"")
        );

        // Map key cannot spoof pair_map_key by embedding length prefixes.
        let spoofed_map_payload = [
            1u32.to_le_bytes().as_slice(),
            b"a",
            1u32.to_le_bytes().as_slice(),
            b"b",
        ]
        .concat();
        assert_ne!(
            map_key("m", "n", &spoofed_map_payload),
            pair_map_key("m", "n", b"a", b"b")
        );
    }

    #[test]
    fn array_key_preserves_numeric_order_in_btreemap() {
        let indices = [0u64, 1, 2, 255, 256, 65535, 65536, u64::MAX];
        let mut store = MemoryStorage::new();
        for &idx in indices.iter().rev() {
            let k = array_key("adapters", "list", idx);
            assert!(k.len() <= MAX_KEY_BYTES);
            put_u64(&mut store, &k, idx).unwrap();
        }

        let read_back: Vec<u64> = store
            .iter()
            .map(|(_, v)| u64::from_le_bytes(v.as_slice().try_into().unwrap()))
            .collect();
        assert_eq!(read_back, indices);
    }

    #[test]
    fn action_key_embeds_keccak256_digest_and_bounds_large_actions() {
        // Known Ethereum Keccak-256("") test vector.
        let empty_keccak: [u8; 32] = [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70,
        ];
        let k_empty = action_key("timelock", "exec", b"");
        assert!(k_empty.len() <= MAX_KEY_BYTES);
        assert_eq!(&k_empty[k_empty.len() - 32..], &empty_keccak);

        // Non-empty action matches sha3::Keccak256 directly.
        let payload = b"setCurator(address):0x11223344";
        let expected_digest: [u8; 32] = Keccak256::digest(payload).into();
        let k_payload = action_key("timelock", "exec", payload);
        assert_eq!(&k_payload[k_payload.len() - 32..], &expected_digest);

        // Distinct actions and distinct (module, name) scopes do not collide.
        assert_ne!(k_empty, k_payload);
        assert_ne!(
            action_key("timelock", "exec", payload),
            action_key("timelock", "other", payload)
        );
        assert_ne!(
            action_key("a", "bc", payload),
            action_key("ab", "c", payload)
        );

        // Large action exceeding MAX_KEY_BYTES (up to and beyond MAX_ACTION_BYTES)
        // stays compact and direct because only the 32-byte digest is embedded.
        let large_a = vec![0xAA; MAX_ACTION_BYTES];
        let mut large_b = large_a.clone();
        large_b[MAX_ACTION_BYTES - 1] = 0xAB;

        let ka = action_key("timelock", "executable_at", &large_a);
        let kb = action_key("timelock", "executable_at", &large_b);
        assert!(ka.len() <= MAX_KEY_BYTES);
        assert!(kb.len() <= MAX_KEY_BYTES);
        assert_eq!(ka[4], KIND_ACTION);
        assert_ne!(ka, kb);
    }

    #[test]
    fn oversize_keys_compress_deterministically_within_1024_bytes() {
        // Direct layout for map_key("m", "n", key) has overhead:
        // 4 (domain) + 1 (kind) + 4 + 1 ("m") + 4 + 1 ("n") + 4 (key len) = 19 bytes.
        let exact_fit = vec![0x42; MAX_KEY_BYTES - 19];
        let k_exact = map_key("m", "n", &exact_fit);
        assert_eq!(k_exact.len(), MAX_KEY_BYTES);
        assert_eq!(k_exact[4], KIND_MAP);

        // One byte longer triggers overflow hashing -> 37 bytes with KIND_HASHED_OVERFLOW.
        let over_a = vec![0x42; MAX_KEY_BYTES - 18];
        let mut over_b = over_a.clone();
        over_b[0] = 0x43;

        let k_over_a = map_key("m", "n", &over_a);
        let k_over_b = map_key("m", "n", &over_b);
        assert_eq!(k_over_a.len(), 37);
        assert_eq!(k_over_b.len(), 37);
        assert_eq!(k_over_a[4], KIND_HASHED_OVERFLOW);
        assert_ne!(k_over_a, k_over_b);
        assert_ne!(k_over_a, k_exact);

        // Cross-kind oversize keys remain disambiguated via kind inside the hash preimage.
        let k_pair_over = pair_map_key("m", "n", &over_a, b"");
        assert_eq!(k_pair_over.len(), 37);
        assert_eq!(k_pair_over[4], KIND_HASHED_OVERFLOW);
        assert_ne!(k_over_a, k_pair_over);
    }

    #[test]
    fn typed_helpers_defaults_and_roundtrips() {
        let mut store = MemoryStorage::new();

        // u64
        let k_u64 = scalar_key("vault", "u64");
        assert_eq!(get_u64(&store, &k_u64), Ok(0));
        for val in [0u64, 1, 0x0102_0304_0506_0708, u64::MAX] {
            put_u64(&mut store, &k_u64, val).unwrap();
            assert_eq!(store.get(&k_u64), Some(val.to_le_bytes().to_vec()));
            assert_eq!(get_u64(&store, &k_u64), Ok(val));
        }

        // u32
        let k_u32 = scalar_key("vault", "u32");
        assert_eq!(get_u32(&store, &k_u32), Ok(0));
        for val in [0u32, 1, 0x0102_0304, u32::MAX] {
            put_u32(&mut store, &k_u32, val).unwrap();
            assert_eq!(store.get(&k_u32), Some(val.to_le_bytes().to_vec()));
            assert_eq!(get_u32(&store, &k_u32), Ok(val));
        }

        // bool
        let k_bool = scalar_key("vault", "bool");
        assert_eq!(get_bool(&store, &k_bool), Ok(false));
        put_bool(&mut store, &k_bool, true).unwrap();
        assert_eq!(store.get(&k_bool), Some(vec![1]));
        assert_eq!(get_bool(&store, &k_bool), Ok(true));
        put_bool(&mut store, &k_bool, false).unwrap();
        assert_eq!(store.get(&k_bool), Some(vec![0]));
        assert_eq!(get_bool(&store, &k_bool), Ok(false));

        // Address
        let k_addr = scalar_key("vault", "owner");
        assert_eq!(get_address(&store, &k_addr), Ok([0u8; 20]));
        let addr: Address = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
        ];
        put_address(&mut store, &k_addr, addr).unwrap();
        assert_eq!(get_address(&store, &k_addr), Ok(addr));

        // Bytes32
        let k_b32 = scalar_key("vault", "id");
        assert_eq!(get_bytes32(&store, &k_b32), Ok([0u8; 32]));
        let mut b32: Bytes32 = [0u8; 32];
        for (i, slot) in b32.iter_mut().enumerate() {
            *slot = i as u8;
        }
        put_bytes32(&mut store, &k_b32, b32).unwrap();
        assert_eq!(get_bytes32(&store, &k_b32), Ok(b32));

        // Bytes
        let k_bytes = scalar_key("vault", "liquidity_data");
        assert_eq!(get_bytes(&store, &k_bytes), Ok(Vec::new()));
        put_bytes(&mut store, &k_bytes, b"").unwrap();
        assert_eq!(get_bytes(&store, &k_bytes), Ok(Vec::new()));
        put_bytes(&mut store, &k_bytes, b"hello morpho").unwrap();
        assert_eq!(get_bytes(&store, &k_bytes), Ok(b"hello morpho".to_vec()));

        // Trait-object (`dyn VaultStorage`) compatibility.
        let dyn_store: &mut dyn VaultStorage = &mut store;
        put_u64(dyn_store, &k_u64, 99).unwrap();
        assert_eq!(get_u64(dyn_store, &k_u64), Ok(99));
    }

    #[test]
    fn typed_helpers_reject_malformed_values_and_keys() {
        let mut store = MemoryStorage::new();
        let k = scalar_key("vault", "corrupt");

        // u64 malformed lengths
        for bad in [vec![], vec![0u8; 7], vec![0u8; 9]] {
            store.put(&k, &bad);
            assert_eq!(get_u64(&store, &k), Err(VaultError::StorageFailure));
        }

        // u32 malformed lengths
        for bad in [vec![], vec![0u8; 3], vec![0u8; 5]] {
            store.put(&k, &bad);
            assert_eq!(get_u32(&store, &k), Err(VaultError::StorageFailure));
        }

        // bool malformed lengths and non-canonical byte values
        for bad in [vec![], vec![2], vec![0xFF], vec![0, 1]] {
            store.put(&k, &bad);
            assert_eq!(get_bool(&store, &k), Err(VaultError::StorageFailure));
        }

        // Address malformed lengths
        for bad in [vec![], vec![0u8; 19], vec![0u8; 21]] {
            store.put(&k, &bad);
            assert_eq!(get_address(&store, &k), Err(VaultError::StorageFailure));
        }

        // Bytes32 malformed lengths
        for bad in [vec![], vec![0u8; 31], vec![0u8; 33]] {
            store.put(&k, &bad);
            assert_eq!(get_bytes32(&store, &k), Err(VaultError::StorageFailure));
        }

        // Bytes oversized value on read and write
        let oversized_val = vec![0xEE; MAX_VALUE_BYTES + 1];
        let k_bytes = scalar_key("vault", "big");
        assert_eq!(
            put_bytes(&mut store, &k_bytes, &oversized_val),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(store.get(&k_bytes), None);
        store.put(&k_bytes, &oversized_val);
        assert_eq!(get_bytes(&store, &k_bytes), Err(VaultError::StorageFailure));

        // Empty and >MAX_KEY_BYTES keys rejected across all helpers.
        let bad_keys = [vec![], vec![b'x'; MAX_KEY_BYTES + 1]];
        for bad_key in &bad_keys {
            assert_eq!(get_u64(&store, bad_key), Err(VaultError::StorageFailure));
            assert_eq!(
                put_u64(&mut store, bad_key, 1),
                Err(VaultError::StorageFailure)
            );
            assert_eq!(get_u32(&store, bad_key), Err(VaultError::StorageFailure));
            assert_eq!(
                put_u32(&mut store, bad_key, 1),
                Err(VaultError::StorageFailure)
            );
            assert_eq!(get_bool(&store, bad_key), Err(VaultError::StorageFailure));
            assert_eq!(
                put_bool(&mut store, bad_key, true),
                Err(VaultError::StorageFailure)
            );
            assert_eq!(
                get_address(&store, bad_key),
                Err(VaultError::StorageFailure)
            );
            assert_eq!(
                put_address(&mut store, bad_key, [0u8; 20]),
                Err(VaultError::StorageFailure)
            );
            assert_eq!(
                get_bytes32(&store, bad_key),
                Err(VaultError::StorageFailure)
            );
            assert_eq!(
                put_bytes32(&mut store, bad_key, [0u8; 32]),
                Err(VaultError::StorageFailure)
            );
            assert_eq!(get_bytes(&store, bad_key), Err(VaultError::StorageFailure));
            assert_eq!(
                put_bytes(&mut store, bad_key, b"x"),
                Err(VaultError::StorageFailure)
            );
        }
    }
}
