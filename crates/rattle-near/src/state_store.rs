//! Storage-backed state-mode lifecycle helpers (`abi-and-lifecycle` §6/§9).
//!
//! Production backends supply the NEAR storage host imports; tests use a
//! deterministic in-memory store. All guest operations are prefixed with the
//! 33-byte `0x01 || program_id` namespace from `storage_keys`.

use crate::near_host::{NearHostBackend, WasmNearBackend};
use crate::policy::{AttesterRegistryV1, InstallPolicyV1, ProgramQuotaV1, ProgramStakeRecordV1};
#[cfg(test)]
use crate::storage_keys::guest_storage_key;
use crate::storage_keys::{
    config_key, manifest_record_key, program_record_key, quota_record_key, stake_record_key,
    ATTESTERS_CONFIG_NAME, INSTALL_POLICY_CONFIG_NAME,
};
use alloc::vec::Vec;
use vm_interp::abi::HostCode;

/// Cap on one storage record read from the NEAR host register.
pub const MAX_STATE_VALUE_BYTES: u64 = 2 * 1024 * 1024;

/// StateStore backed by real NEAR `env` storage imports.
#[derive(Debug, Clone, Copy, Default)]
pub struct NearStateStore;

impl StateStore for NearStateStore {
    fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, HostCode> {
        let mut backend = WasmNearBackend;
        backend
            .storage_read(key, MAX_STATE_VALUE_BYTES)
            .map_err(|_| HostCode::ProgramMismatch)
    }

    fn write(&mut self, key: &[u8], value: &[u8]) -> Result<(), HostCode> {
        let mut backend = WasmNearBackend;
        backend
            .storage_write(key, value)
            .map_err(|_| HostCode::InstallRejected)
    }

    fn remove(&mut self, key: &[u8]) -> Result<(), HostCode> {
        let mut backend = WasmNearBackend;
        backend
            .storage_remove(key)
            .map_err(|_| HostCode::ProgramMismatch)
    }
}

/// Minimal storage host contract needed by the state-mode lifecycle.
pub trait StateStore {
    fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, HostCode>;
    fn write(&mut self, key: &[u8], value: &[u8]) -> Result<(), HostCode>;
    fn remove(&mut self, key: &[u8]) -> Result<(), HostCode>;
}

pub fn store_program(
    store: &mut impl StateStore,
    program_id: &[u8; 32],
    bytecode: &[u8],
) -> Result<(), HostCode> {
    store.write(&program_record_key(program_id), bytecode)
}

pub fn store_manifest(
    store: &mut impl StateStore,
    program_id: &[u8; 32],
    manifest: &[u8],
) -> Result<(), HostCode> {
    store.write(&manifest_record_key(program_id), manifest)
}

pub fn read_program(
    store: &impl StateStore,
    program_id: &[u8; 32],
) -> Result<Option<Vec<u8>>, HostCode> {
    store.read(&program_record_key(program_id))
}

pub fn read_manifest(
    store: &impl StateStore,
    program_id: &[u8; 32],
) -> Result<Option<Vec<u8>>, HostCode> {
    store.read(&manifest_record_key(program_id))
}

pub fn load_installed_program(
    store: &impl StateStore,
    program_id: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), HostCode> {
    let bytecode = read_program(store, program_id)?.ok_or(HostCode::UnknownProgram)?;
    let manifest = read_manifest(store, program_id)?.ok_or(HostCode::UnknownProgram)?;
    Ok((bytecode, manifest))
}

/// Store both records for a program. The manifest is written first; callers
/// must treat a host write failure as a failed install and may retry/remove.
pub fn store_program_and_manifest(
    store: &mut impl StateStore,
    program_id: &[u8; 32],
    bytecode: &[u8],
    manifest: &[u8],
) -> Result<(), HostCode> {
    store_manifest(store, program_id, manifest)?;
    store_program(store, program_id, bytecode)
}

/// Remove the program and manifest records for an installed program.
pub fn remove_program_and_manifest(
    store: &mut impl StateStore,
    program_id: &[u8; 32],
) -> Result<(), HostCode> {
    store.remove(&manifest_record_key(program_id))?;
    store.remove(&program_record_key(program_id))?;
    store.remove(&stake_record_key(program_id))?;
    store.remove(&quota_record_key(program_id))
}

/// Read the configured install policy, defaulting to owner-only (contract self).
pub fn read_install_policy(store: &impl StateStore) -> Result<InstallPolicyV1, HostCode> {
    match store.read(&config_key(INSTALL_POLICY_CONFIG_NAME))? {
        None => Ok(InstallPolicyV1::default()),
        Some(bytes) => InstallPolicyV1::decode(&bytes).map_err(|_| HostCode::ProgramMismatch),
    }
}

/// Persist the contract's install policy under `0x00 || 0xFE || "install_policy"`.
pub fn store_install_policy(
    store: &mut impl StateStore,
    policy: &InstallPolicyV1,
) -> Result<(), HostCode> {
    store.write(&config_key(INSTALL_POLICY_CONFIG_NAME), &policy.encode())
}

/// Read a program's runtime storage-stake ledger (`0x00 || program_id || 0x03`).
pub fn read_program_stake(
    store: &impl StateStore,
    program_id: &[u8; 32],
) -> Result<Option<ProgramStakeRecordV1>, HostCode> {
    match store.read(&stake_record_key(program_id))? {
        None => Ok(None),
        Some(bytes) => ProgramStakeRecordV1::decode(&bytes).map(Some),
    }
}

/// Persist a program's runtime storage-stake ledger (`0x00 || program_id || 0x03`).
pub fn store_program_stake(
    store: &mut impl StateStore,
    program_id: &[u8; 32],
    stake: &ProgramStakeRecordV1,
) -> Result<(), HostCode> {
    store.write(&stake_record_key(program_id), &stake.encode())
}

/// Read the on-chain ed25519 attester registry (`0x00 || 0xFE || "attesters"`).
pub fn read_attesters(store: &impl StateStore) -> Result<AttesterRegistryV1, HostCode> {
    match store.read(&config_key(ATTESTERS_CONFIG_NAME))? {
        None => Ok(AttesterRegistryV1::default()),
        Some(bytes) => AttesterRegistryV1::decode(&bytes).map_err(|_| HostCode::ProgramMismatch),
    }
}

/// Persist the on-chain ed25519 attester registry (`0x00 || 0xFE || "attesters"`).
pub fn store_attesters(
    store: &mut impl StateStore,
    registry: &AttesterRegistryV1,
) -> Result<(), HostCode> {
    store.write(&config_key(ATTESTERS_CONFIG_NAME), &registry.encode())
}

/// Read a program's subscription/call-quota record (`0x00 || program_id || 0x04`).
pub fn read_program_quota(
    store: &impl StateStore,
    program_id: &[u8; 32],
) -> Result<Option<ProgramQuotaV1>, HostCode> {
    match store.read(&quota_record_key(program_id))? {
        None => Ok(None),
        Some(bytes) => ProgramQuotaV1::decode(&bytes).map(Some),
    }
}

/// Persist a program's subscription/call-quota record (`0x00 || program_id || 0x04`).
pub fn store_program_quota(
    store: &mut impl StateStore,
    program_id: &[u8; 32],
    quota: &ProgramQuotaV1,
) -> Result<(), HostCode> {
    store.write(&quota_record_key(program_id), &quota.encode())
}

#[cfg(test)]
pub fn guest_storage_read(
    store: &impl StateStore,
    program_id: &[u8; 32],
    guest_key: &[u8],
) -> Result<Option<Vec<u8>>, HostCode> {
    store.read(&guest_storage_key(program_id, guest_key))
}

#[cfg(test)]
pub fn guest_storage_write(
    store: &mut impl StateStore,
    program_id: &[u8; 32],
    guest_key: &[u8],
    value: &[u8],
) -> Result<(), HostCode> {
    store.write(&guest_storage_key(program_id, guest_key), value)
}

#[cfg(test)]
pub fn guest_storage_remove(
    store: &mut impl StateStore,
    program_id: &[u8; 32],
    guest_key: &[u8],
) -> Result<(), HostCode> {
    store.remove(&guest_storage_key(program_id, guest_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemoryStore {
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    }

    impl MemoryStore {
        fn new() -> Self {
            Self {
                entries: Vec::new(),
            }
        }
    }

    impl StateStore for MemoryStore {
        fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, HostCode> {
            for (k, v) in &self.entries {
                if k.as_slice() == key {
                    return Ok(Some(v.clone()));
                }
            }
            Ok(None)
        }

        fn write(&mut self, key: &[u8], value: &[u8]) -> Result<(), HostCode> {
            for (k, v) in &mut self.entries {
                if k.as_slice() == key {
                    *v = value.to_vec();
                    return Ok(());
                }
            }
            self.entries.push((key.to_vec(), value.to_vec()));
            Ok(())
        }

        fn remove(&mut self, key: &[u8]) -> Result<(), HostCode> {
            self.entries.retain(|(k, _)| k.as_slice() != key);
            Ok(())
        }
    }

    #[test]
    fn program_and_manifest_records_roundtrip_and_are_isolated() {
        let mut store = MemoryStore::new();
        let pid_a = [0x11u8; 32];
        let pid_b = [0x22u8; 32];
        store_program(&mut store, &pid_a, b"program-a").expect("store program");
        store_manifest(&mut store, &pid_a, b"manifest-a").expect("store manifest");
        assert_eq!(
            read_program(&store, &pid_a).expect("read"),
            Some(b"program-a".to_vec())
        );
        assert_eq!(
            read_manifest(&store, &pid_a).expect("read"),
            Some(b"manifest-a".to_vec())
        );
        assert_eq!(read_program(&store, &pid_b).expect("read"), None);
        assert_eq!(read_manifest(&store, &pid_b).expect("read"), None);
        store_program(&mut store, &pid_a, b"program-a2").expect("overwrite");
        assert_eq!(
            read_program(&store, &pid_a).expect("read"),
            Some(b"program-a2".to_vec())
        );
    }

    #[test]
    fn load_installed_program_requires_program_and_manifest_records() {
        let mut store = MemoryStore::new();
        let pid = [0x33u8; 32];
        assert_eq!(
            load_installed_program(&store, &pid),
            Err(HostCode::UnknownProgram)
        );
        store_program(&mut store, &pid, b"program").expect("store program");
        assert_eq!(
            load_installed_program(&store, &pid),
            Err(HostCode::UnknownProgram)
        );
        store_manifest(&mut store, &pid, b"manifest").expect("store manifest");
        assert_eq!(
            load_installed_program(&store, &pid),
            Ok((b"program".to_vec(), b"manifest".to_vec()))
        );
    }

    #[test]
    fn store_and_remove_install_records_roundtrip() {
        let mut store = MemoryStore::new();
        let pid = [0x44u8; 32];
        store_program_and_manifest(&mut store, &pid, b"bytecode-v1", b"manifest-v1")
            .expect("store install records");
        assert_eq!(
            load_installed_program(&store, &pid),
            Ok((b"bytecode-v1".to_vec(), b"manifest-v1".to_vec()))
        );
        remove_program_and_manifest(&mut store, &pid).expect("remove install records");
        assert_eq!(
            load_installed_program(&store, &pid),
            Err(HostCode::UnknownProgram)
        );
        remove_program_and_manifest(&mut store, &pid).expect("remove idempotent");
    }

    #[test]
    fn guest_storage_is_program_scoped_and_cannot_touch_control_records() {
        let mut store = MemoryStore::new();
        let pid_a = [0x11u8; 32];
        let pid_b = [0x22u8; 32];
        store_program(&mut store, &pid_a, b"program").expect("store program");
        store_manifest(&mut store, &pid_a, b"manifest").expect("store manifest");
        guest_storage_write(&mut store, &pid_a, b"key", b"value").expect("write");
        assert_eq!(
            guest_storage_read(&store, &pid_a, b"key").expect("read"),
            Some(b"value".to_vec())
        );
        assert_eq!(
            guest_storage_read(&store, &pid_b, b"key").expect("read"),
            None
        );
        let hostile = [0x00u8, 0x01, 0xFE, b'/', b'.', b'.', 0x00, 0xFF];
        guest_storage_write(&mut store, &pid_a, &hostile, b"shadow").expect("write hostile");
        assert_eq!(
            guest_storage_read(&store, &pid_a, &hostile).expect("read"),
            Some(b"shadow".to_vec())
        );
        assert_eq!(
            read_program(&store, &pid_a).expect("read"),
            Some(b"program".to_vec())
        );
        assert_eq!(
            read_manifest(&store, &pid_a).expect("read"),
            Some(b"manifest".to_vec())
        );
        guest_storage_remove(&mut store, &pid_a, b"key").expect("remove");
        assert_eq!(
            guest_storage_read(&store, &pid_a, b"key").expect("read"),
            None
        );
        assert_eq!(
            read_program(&store, &pid_a).expect("read"),
            Some(b"program".to_vec())
        );
    }

    #[test]
    fn installed_program_replays_calls_deterministically() {
        use crate::abi_wire::canonical_bytecode_hash;
        use crate::dispatch::resolve_call_entry;
        use vm_spec::manifest::ContractDeployManifestV1;

        let bytecode = include_bytes!("../tests/fixtures/return42.rvm");
        let digest = canonical_bytecode_hash(bytecode).expect("canonical digest");
        let entry_points = alloc::vec![0u32];
        let manifest = ContractDeployManifestV1 {
            rattle_commit: String::from("0123456789abcdef0123456789abcdef01234567"),
            mir_encoding: 1,
            bytecode_hash: digest,
            entry_points,
            ..ContractDeployManifestV1::default()
        };
        let manifest_bytes = manifest.encode().expect("manifest encodes");
        vm_interp::validate_manifest(&manifest, &digest).expect("manifest matches digest");

        let mut store = MemoryStore::new();
        store_program_and_manifest(&mut store, &digest, bytecode, &manifest_bytes)
            .expect("install records stored");
        let (stored_bytecode, stored_manifest) =
            load_installed_program(&store, &digest).expect("installed program loads");
        assert_eq!(stored_bytecode, bytecode);
        assert_eq!(stored_manifest, manifest_bytes);
        let loaded = ContractDeployManifestV1::decode_valid(&stored_manifest)
            .expect("stored manifest decodes");
        let entry_fn =
            resolve_call_entry(&stored_bytecode, &loaded, 0, false).expect("call entry resolves");
        assert_eq!(entry_fn, 0);

        let mut replay = Vec::new();
        for _ in 0..2 {
            let mut interp = vm_interp::Interpreter::new(&stored_bytecode, 131_072, 1_000_000)
                .expect("bytecode loads");
            let mut host = vm_syscalls::TestSyscallHandler::new();
            let reason = interp.run(&mut host, 100).expect("call runs");
            replay.push((reason, interp.gas.consumed()));
        }
        assert_eq!(replay[0], replay[1]);
        assert_eq!(replay[0].0, vm_exec_core::ExitReason::Return(42));
    }
}
