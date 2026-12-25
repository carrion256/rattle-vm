//! Deterministic instance-scoped storage namespacing for the Morpho Vault V2
//! kernel suite.
//!
//! # Trust boundary
//!
//! Pure `no_std + alloc` deterministic key-prefixing wrapper over
//! [`VaultStorage`]. Performs no host I/O, owns no vault business logic, and
//! never panics on invalid inputs.
//!
//! # Key binary layout
//!
//! Every namespaced key is encoded injectively as:
//!
//! ```text
//! NAMESPACE_DOMAIN || lp32(instance_id) || lp32(key)
//! ```
//!
//! where:
//! - [`NAMESPACE_DOMAIN`] is the 13-byte domain separator `b"mv2-instance\x02"`,
//!   disjoint from `storage_codec`'s `b"mv2\x01"` prefix.
//! - `lp32(bytes)` is `(bytes.len() as u32).to_le_bytes() || bytes`.
//! - `instance_id` must be `1..=MAX_INSTANCE_ID_BYTES` (1..=64 bytes).
//! - `key` must be `0..=MAX_KEY_BYTES` (0..=1024 bytes).

use alloc::vec::Vec;

use crate::storage_codec::{VaultStorage, MAX_KEY_BYTES};
use crate::types::{VaultError, VaultResult};

/// Domain separator prefix for instance-scoped vault storage keys.
pub const NAMESPACE_DOMAIN: &[u8] = b"mv2-instance\x02";

/// Maximum allowed length in bytes for a vault instance identifier.
pub const MAX_INSTANCE_ID_BYTES: usize = 64;

fn validate_instance_id(instance_id: &[u8]) -> VaultResult<()> {
    if instance_id.is_empty() || instance_id.len() > MAX_INSTANCE_ID_BYTES {
        return Err(VaultError::InvalidInput);
    }
    Ok(())
}

/// Deterministically encodes `(instance_id, key)` into a collision-free
/// namespaced storage key.
///
/// Layout: `NAMESPACE_DOMAIN || u32_le(instance_id.len()) || instance_id || u32_le(key.len()) || key`.
///
/// Rejects empty or `> MAX_INSTANCE_ID_BYTES` (64) instance ids and keys
/// exceeding `MAX_KEY_BYTES` (1024) with [`VaultError::InvalidInput`].
pub fn prefixed_key(instance_id: &[u8], key: &[u8]) -> VaultResult<Vec<u8>> {
    validate_instance_id(instance_id)?;
    if key.len() > MAX_KEY_BYTES {
        return Err(VaultError::InvalidInput);
    }

    let id_len = u32::try_from(instance_id.len()).map_err(|_| VaultError::InvalidInput)?;
    let key_len = u32::try_from(key.len()).map_err(|_| VaultError::InvalidInput)?;

    let total_len = NAMESPACE_DOMAIN
        .len()
        .checked_add(4)
        .and_then(|n| n.checked_add(instance_id.len()))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(key.len()))
        .ok_or(VaultError::InvalidInput)?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(NAMESPACE_DOMAIN);
    out.extend_from_slice(&id_len.to_le_bytes());
    out.extend_from_slice(instance_id);
    out.extend_from_slice(&key_len.to_le_bytes());
    out.extend_from_slice(key);
    Ok(out)
}

/// Instance-scoped [`VaultStorage`] wrapper that isolates all reads, writes,
/// and deletes under a deterministic per-instance key prefix.
///
/// Keys stored outside this instance's prefix in the underlying storage remain
/// invisible through [`VaultStorage`] and untouched by mutations.
#[derive(Debug)]
pub struct NamespacedStorage<'a, S: VaultStorage + ?Sized> {
    inner: &'a mut S,
    instance_id: Vec<u8>,
}

impl<'a, S: VaultStorage + ?Sized> NamespacedStorage<'a, S> {
    /// Creates a new instance-scoped view over `inner`.
    ///
    /// Rejects empty or `> MAX_INSTANCE_ID_BYTES` (64) `instance_id` values
    /// with [`VaultError::InvalidInput`] without touching `inner`.
    pub fn new(inner: &'a mut S, instance_id: &[u8]) -> VaultResult<Self> {
        validate_instance_id(instance_id)?;
        Ok(Self {
            inner,
            instance_id: instance_id.to_vec(),
        })
    }

    /// Returns the validated instance identifier for this namespace.
    pub fn instance_id(&self) -> &[u8] {
        &self.instance_id
    }

    /// Returns a shared reference to the underlying storage.
    pub fn inner(&self) -> &S {
        self.inner
    }

    /// Returns a mutable reference to the underlying storage.
    pub fn inner_mut(&mut self) -> &mut S {
        self.inner
    }
}

impl<S: VaultStorage + ?Sized> VaultStorage for NamespacedStorage<'_, S> {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let prefixed = prefixed_key(&self.instance_id, key).ok()?;
        self.inner.get(&prefixed)
    }

    fn put(&mut self, key: &[u8], value: &[u8]) {
        if let Ok(prefixed) = prefixed_key(&self.instance_id, key) {
            self.inner.put(&prefixed, value);
        }
    }

    fn del(&mut self, key: &[u8]) {
        if let Ok(prefixed) = prefixed_key(&self.instance_id, key) {
            self.inner.del(&prefixed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_codec::{
        get_u64, map_key, put_u64, scalar_key, MemoryStorage, MAX_KEY_BYTES,
    };
    use alloc::vec;

    #[test]
    fn two_instances_isolate_state_on_shared_memory_storage() {
        let mut backing = MemoryStorage::new();
        let owner_key = scalar_key("authority", "owner");
        let counter_key = scalar_key("vault", "counter");

        {
            let mut vault_a = NamespacedStorage::new(&mut backing, b"vault-a").unwrap();
            vault_a.put(&owner_key, b"owner-a");
            put_u64(&mut vault_a, &counter_key, 100).unwrap();
        }

        {
            let mut vault_b = NamespacedStorage::new(&mut backing, b"vault-b").unwrap();
            assert_eq!(vault_b.get(&owner_key), None);
            assert_eq!(get_u64(&vault_b, &counter_key), Ok(0));

            vault_b.put(&owner_key, b"owner-b");
            put_u64(&mut vault_b, &counter_key, 200).unwrap();
        }

        {
            let mut vault_a = NamespacedStorage::new(&mut backing, b"vault-a").unwrap();
            assert_eq!(vault_a.get(&owner_key), Some(b"owner-a".to_vec()));
            assert_eq!(get_u64(&vault_a, &counter_key), Ok(100));

            // Deleting in vault-a must not affect vault-b.
            vault_a.del(&owner_key);
            assert_eq!(vault_a.get(&owner_key), None);
        }

        {
            let vault_b = NamespacedStorage::new(&mut backing, b"vault-b").unwrap();
            assert_eq!(vault_b.get(&owner_key), Some(b"owner-b".to_vec()));
            assert_eq!(get_u64(&vault_b, &counter_key), Ok(200));
        }

        // 1 remaining key for vault-a + 2 keys for vault-b.
        assert_eq!(backing.len(), 3);
    }

    #[test]
    fn same_instance_overwrite_and_delete_roundtrip() {
        let mut backing = MemoryStorage::new();
        let mut ns = NamespacedStorage::new(&mut backing, b"inst-rw").unwrap();

        assert_eq!(ns.get(b"k"), None);
        ns.put(b"k", b"v1");
        assert_eq!(ns.get(b"k"), Some(b"v1".to_vec()));

        // Overwrite keeps entry count stable and replaces payload.
        ns.put(b"k", b"v2-longer");
        assert_eq!(ns.get(b"k"), Some(b"v2-longer".to_vec()));
        assert_eq!(ns.inner().len(), 1);

        // Empty key and empty value round-trip cleanly under the prefix.
        ns.put(b"", b"");
        assert_eq!(ns.get(b""), Some(Vec::new()));
        assert_eq!(ns.inner().len(), 2);

        // Delete removes only the targeted key; deleting a missing key is a no-op.
        ns.del(b"k");
        assert_eq!(ns.get(b"k"), None);
        assert_eq!(ns.get(b""), Some(Vec::new()));
        assert_eq!(ns.inner().len(), 1);

        ns.del(b"never-existed");
        assert_eq!(ns.inner().len(), 1);

        ns.del(b"");
        assert_eq!(ns.get(b""), None);
        assert!(ns.inner().is_empty());
    }

    #[test]
    fn underlying_keys_carry_prefix_and_leave_external_keys_untouched() {
        let mut backing = MemoryStorage::new();
        let external_raw = b"external-key";
        let external_codec = scalar_key("authority", "owner");
        backing.put(external_raw, b"raw-value");
        backing.put(&external_codec, b"unprefixed-owner");

        {
            let mut ns = NamespacedStorage::new(&mut backing, b"vault-1").unwrap();
            assert_eq!(ns.instance_id(), b"vault-1");

            // Keys outside the namespace are invisible and protected from deletion.
            assert_eq!(ns.get(external_raw), None);
            assert_eq!(ns.get(&external_codec), None);
            ns.del(external_raw);
            ns.del(&external_codec);
            assert_eq!(ns.inner().get(external_raw), Some(b"raw-value".to_vec()));
            assert_eq!(
                ns.inner().get(&external_codec),
                Some(b"unprefixed-owner".to_vec())
            );

            // Writing the same logical keys stores them under prefixed keys without
            // mutating the unprefixed entries.
            ns.put(external_raw, b"namespaced-value");
            ns.put(&external_codec, b"namespaced-owner");

            assert_eq!(ns.get(external_raw), Some(b"namespaced-value".to_vec()));
            assert_eq!(ns.get(&external_codec), Some(b"namespaced-owner".to_vec()));
            assert_eq!(ns.inner().get(external_raw), Some(b"raw-value".to_vec()));
            assert_eq!(
                ns.inner().get(&external_codec),
                Some(b"unprefixed-owner".to_vec())
            );

            // Direct mutation via inner_mut delegates untouched outside the namespace.
            ns.inner_mut().put(b"outside-via-mut", b"ok");
        }

        let expected_raw = prefixed_key(b"vault-1", external_raw).unwrap();
        let expected_codec = prefixed_key(b"vault-1", &external_codec).unwrap();
        assert!(expected_raw.starts_with(NAMESPACE_DOMAIN));
        assert!(expected_codec.starts_with(NAMESPACE_DOMAIN));

        assert_eq!(
            backing.get(&expected_raw),
            Some(b"namespaced-value".to_vec())
        );
        assert_eq!(
            backing.get(&expected_codec),
            Some(b"namespaced-owner".to_vec())
        );
        assert_eq!(backing.get(external_raw), Some(b"raw-value".to_vec()));
        assert_eq!(
            backing.get(&external_codec),
            Some(b"unprefixed-owner".to_vec())
        );
        assert_eq!(backing.get(b"outside-via-mut"), Some(b"ok".to_vec()));
        assert_eq!(backing.len(), 5);
    }

    #[test]
    fn prefix_collision_and_boundary_disambiguation() {
        // Concatenation boundary ambiguity is impossible due to fixed-width length prefixes.
        assert_ne!(
            prefixed_key(b"ab", b"c").unwrap(),
            prefixed_key(b"a", b"bc").unwrap()
        );
        assert_ne!(
            prefixed_key(b"a\0b", b"c").unwrap(),
            prefixed_key(b"a", b"b\0c").unwrap()
        );
        assert_ne!(
            prefixed_key(b"a:", b"b").unwrap(),
            prefixed_key(b"a", b":b").unwrap()
        );
        assert_ne!(
            prefixed_key(b"a", b"").unwrap(),
            prefixed_key(b"a", b"\0").unwrap()
        );

        // Embedding a fake length prefix inside key cannot spoof another instance_id.
        let spoofed_key = [1u32.to_le_bytes().as_slice(), b"b"].concat();
        assert_ne!(
            prefixed_key(b"a", &spoofed_key).unwrap(),
            prefixed_key(b"ab", b"").unwrap()
        );

        // Namespaced keys never collide with storage_codec domain (`b"mv2\x01"`).
        let codec_k = scalar_key("m", "n");
        let ns_k = prefixed_key(b"m", b"n").unwrap();
        assert_ne!(codec_k, ns_k);
        assert!(ns_k.starts_with(NAMESPACE_DOMAIN));

        // Exact layout & deterministic output on minimum and maximum valid bounds.
        let min_id = [0x01u8; 1];
        let min_out = prefixed_key(&min_id, b"").unwrap();
        assert_eq!(min_out.len(), NAMESPACE_DOMAIN.len() + 4 + 1 + 4);
        assert_eq!(min_out, prefixed_key(&min_id, b"").unwrap());

        let max_id = [0xAAu8; MAX_INSTANCE_ID_BYTES];
        let max_key = vec![0xBBu8; MAX_KEY_BYTES];
        let max_out = prefixed_key(&max_id, &max_key).unwrap();
        assert_eq!(
            max_out.len(),
            NAMESPACE_DOMAIN.len() + 4 + MAX_INSTANCE_ID_BYTES + 4 + MAX_KEY_BYTES
        );
        assert_eq!(&max_out[..NAMESPACE_DOMAIN.len()], NAMESPACE_DOMAIN);
        assert_eq!(
            &max_out[NAMESPACE_DOMAIN.len()..NAMESPACE_DOMAIN.len() + 4],
            &(MAX_INSTANCE_ID_BYTES as u32).to_le_bytes()
        );
        let key_len_offset = NAMESPACE_DOMAIN.len() + 4 + MAX_INSTANCE_ID_BYTES;
        assert_eq!(
            &max_out[key_len_offset..key_len_offset + 4],
            &(MAX_KEY_BYTES as u32).to_le_bytes()
        );
        assert_eq!(&max_out[key_len_offset + 4..], max_key.as_slice());
    }

    #[test]
    fn invalid_ids_and_keys_fail_without_partial_writes_or_panics() {
        let mut backing = MemoryStorage::new();
        backing.put(b"sentinel", b"untouched");
        let snapshot = backing.clone();

        // Empty and >64-byte instance ids fail in both new() and prefixed_key().
        let too_long_id = [b'i'; MAX_INSTANCE_ID_BYTES + 1];
        assert_eq!(
            NamespacedStorage::new(&mut backing, b"").unwrap_err(),
            VaultError::InvalidInput
        );
        assert_eq!(
            NamespacedStorage::new(&mut backing, &too_long_id).unwrap_err(),
            VaultError::InvalidInput
        );
        assert_eq!(backing, snapshot);

        assert_eq!(prefixed_key(b"", b"k"), Err(VaultError::InvalidInput));
        assert_eq!(
            prefixed_key(&too_long_id, b"k"),
            Err(VaultError::InvalidInput)
        );

        // Keys exceeding MAX_KEY_BYTES fail cleanly in prefixed_key().
        let too_long_key = vec![b'k'; MAX_KEY_BYTES + 1];
        assert_eq!(
            prefixed_key(b"valid", &too_long_key),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            prefixed_key(b"valid", &vec![0xFF; MAX_KEY_BYTES * 4]),
            Err(VaultError::InvalidInput)
        );

        // VaultStorage operations with oversized keys neither panic nor mutate backing.
        let mut ns = NamespacedStorage::new(&mut backing, b"valid").unwrap();
        ns.put(&too_long_key, b"ignored");
        assert_eq!(ns.get(&too_long_key), None);
        ns.del(&too_long_key);
        assert_eq!(*ns.inner(), snapshot);
    }

    #[test]
    fn works_with_dyn_vault_storage_and_exact_max_codec_key() {
        let mut backing = MemoryStorage::new();
        let exact_max_key = map_key("m", "n", &vec![0x42; MAX_KEY_BYTES - 19]);
        assert_eq!(exact_max_key.len(), MAX_KEY_BYTES);

        {
            let dyn_store: &mut dyn VaultStorage = &mut backing;
            let mut ns_a = NamespacedStorage::new(dyn_store, b"dyn-a").unwrap();
            put_u64(&mut ns_a, &exact_max_key, 42).unwrap();
            assert_eq!(get_u64(&ns_a, &exact_max_key), Ok(42));
        }

        {
            let dyn_store: &mut dyn VaultStorage = &mut backing;
            let ns_b = NamespacedStorage::new(dyn_store, b"dyn-b").unwrap();
            assert_eq!(get_u64(&ns_b, &exact_max_key), Ok(0));
        }

        let expected = prefixed_key(b"dyn-a", &exact_max_key).unwrap();
        assert_eq!(backing.get(&expected), Some(42u64.to_le_bytes().to_vec()));
    }
}
