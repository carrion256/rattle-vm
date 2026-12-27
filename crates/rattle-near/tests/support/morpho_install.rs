//! Exercise the same state-mode wire request and durable records as a standalone install.
use rattle_near::{
    abi_wire::canonical_bytecode_hash,
    lifecycle::handle_install,
    state_store::{load_installed_program, StateStore},
};
use std::collections::BTreeMap;
use vm_interp::abi::HostCode;
use vm_spec::{manifest::ContractDeployManifestV1, CONTRACT_ABI_VERSION_V1};

#[derive(Default)]
struct Store(BTreeMap<Vec<u8>, Vec<u8>>);

impl StateStore for Store {
    fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, HostCode> {
        Ok(self.0.get(key).cloned())
    }

    fn write(&mut self, key: &[u8], value: &[u8]) -> Result<(), HostCode> {
        self.0.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn remove(&mut self, key: &[u8]) -> Result<(), HostCode> {
        self.0.remove(key);
        Ok(())
    }
}

pub fn manifest_for(bytecode: &[u8], expected_exports: usize) -> ContractDeployManifestV1 {
    let program = vm_interp::validate_bytecode_manifest_free(bytecode).unwrap();
    assert_eq!(program.exports.len(), expected_exports);
    let id = canonical_bytecode_hash(bytecode).unwrap();
    // Mirror the actual selector order, never sort or deduplicate the manifest independently.
    let manifest = ContractDeployManifestV1 {
        rattle_commit: "163b03906d4975a2dda42ca4547afa9171dc39f6".into(),
        mir_encoding: rattle_mir_lower::MIR_ENCODING_V1,
        bytecode_hash: id,
        entry_points: program.exports.iter().map(|entry| entry.func_idx).collect(),
        ..Default::default()
    };
    assert!(manifest
        .entry_points
        .windows(2)
        .all(|pair| pair[0] < pair[1]));
    manifest
}

pub fn round_trip(bytecode: &[u8], encoded: &[u8], expected_exports: usize) {
    let manifest = manifest_for(bytecode, expected_exports);
    let id = manifest.bytecode_hash;
    let mut request = CONTRACT_ABI_VERSION_V1.to_le_bytes().to_vec();
    for field in [bytecode, encoded] {
        request.extend_from_slice(&u32::try_from(field.len()).unwrap().to_le_bytes());
        request.extend_from_slice(field);
    }
    let mut store = Store::default();
    handle_install(&mut store, &request).unwrap();
    let (code, record) = load_installed_program(&store, &id).unwrap();
    assert_eq!(code, bytecode);
    assert_eq!(record, encoded);
    assert_eq!(
        ContractDeployManifestV1::decode_valid(&record).unwrap(),
        manifest
    );
}
