//! Mandatory NEAR storage namespace prefixes for state-mode contracts.
//!
//! Layouts follow `docs/design/abi-and-lifecycle.md` §9: control records use
//! `0x00 || program_id || subkey`, guest storage uses
//! `0x01 || program_id || guest_key`, config keys use `0x00 || 0xFE || name`,
//! and build-info keys use `0x00 || 0xFF || name`. Guest keys are data, so
//! prefixing is structural and cannot be influenced by guest bytes.

use alloc::vec::Vec;

pub const CONTROL_PREFIX: u8 = 0x00;
pub const GUEST_PREFIX: u8 = 0x01;
pub const CONFIG_PREFIX: u8 = 0xFE;
pub const BUILD_PREFIX: u8 = 0xFF;
pub const PROGRAM_RECORD_SUBKEY: u8 = 0x01;
pub const MANIFEST_RECORD_SUBKEY: u8 = 0x02;
pub const STAKE_RECORD_SUBKEY: u8 = 0x03;
pub const QUOTA_RECORD_SUBKEY: u8 = 0x04;
pub const INSTALL_POLICY_CONFIG_NAME: &[u8] = b"install_policy";
pub const ATTESTERS_CONFIG_NAME: &[u8] = b"attesters";
pub const PROGRAM_ID_BYTES: usize = 32;
pub const GUEST_PREFIX_BYTES: usize = 1 + PROGRAM_ID_BYTES;

/// Control record key for `.rvm` bytes: `0x00 || program_id || 0x01`.
pub fn program_record_key(program_id: &[u8; PROGRAM_ID_BYTES]) -> [u8; 34] {
    let mut key = [0u8; 34];
    key[0] = CONTROL_PREFIX;
    key[1..33].copy_from_slice(program_id);
    key[33] = PROGRAM_RECORD_SUBKEY;
    key
}

/// Control record key for manifest bytes: `0x00 || program_id || 0x02`.
pub fn manifest_record_key(program_id: &[u8; PROGRAM_ID_BYTES]) -> [u8; 34] {
    let mut key = [0u8; 34];
    key[0] = CONTROL_PREFIX;
    key[1..33].copy_from_slice(program_id);
    key[33] = MANIFEST_RECORD_SUBKEY;
    key
}

/// Control record key for per-program storage-stake accounting: `0x00 || program_id || 0x03`.
pub fn stake_record_key(program_id: &[u8; PROGRAM_ID_BYTES]) -> [u8; 34] {
    let mut key = [0u8; 34];
    key[0] = CONTROL_PREFIX;
    key[1..33].copy_from_slice(program_id);
    key[33] = STAKE_RECORD_SUBKEY;
    key
}

/// Control record key for per-program subscription/call quota: `0x00 || program_id || 0x04`.
pub fn quota_record_key(program_id: &[u8; PROGRAM_ID_BYTES]) -> [u8; 34] {
    let mut key = [0u8; 34];
    key[0] = CONTROL_PREFIX;
    key[1..33].copy_from_slice(program_id);
    key[33] = QUOTA_RECORD_SUBKEY;
    key
}

/// Guest-visible storage key: `0x01 || program_id || guest_key`.
pub fn guest_storage_key(program_id: &[u8; PROGRAM_ID_BYTES], guest_key: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(GUEST_PREFIX_BYTES + guest_key.len());
    key.push(GUEST_PREFIX);
    key.extend_from_slice(program_id);
    key.extend_from_slice(guest_key);
    key
}

/// Contract config key: `0x00 || 0xFE || name`.
pub fn config_key(name: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + name.len());
    key.push(CONTROL_PREFIX);
    key.push(CONFIG_PREFIX);
    key.extend_from_slice(name);
    key
}

/// Build-info key: `0x00 || 0xFF || name`.
pub fn build_info_key(name: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + name.len());
    key.push(CONTROL_PREFIX);
    key.push(BUILD_PREFIX);
    key.extend_from_slice(name);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_record_keys_are_domain_separated() {
        let pid = [0xAAu8; PROGRAM_ID_BYTES];
        let program = program_record_key(&pid);
        let manifest = manifest_record_key(&pid);
        assert_eq!(program.len(), 34);
        assert_eq!(program[0], CONTROL_PREFIX);
        assert_eq!(&program[1..33], &pid[..]);
        assert_eq!(program[33], PROGRAM_RECORD_SUBKEY);
        assert_eq!(manifest.len(), 34);
        assert_eq!(manifest[0], CONTROL_PREFIX);
        assert_eq!(&manifest[1..33], &pid[..]);
        assert_eq!(manifest[33], MANIFEST_RECORD_SUBKEY);
        assert_ne!(program, manifest);
    }

    #[test]
    fn guest_keys_are_always_prefixed_and_never_collide_with_control_keys() {
        let pid_a = [0x11u8; PROGRAM_ID_BYTES];
        let pid_b = [0x22u8; PROGRAM_ID_BYTES];
        let hostile_guests: [&[u8]; 4] = [
            &[],
            &[0x00, 0xFE, b'.', b'.', b'/', b'/', b'.', b'.', 0x00, 0xFF],
            &[0x01, 0x02, 0x03],
            &[0xFF],
        ];
        for guest in hostile_guests {
            let key_a = guest_storage_key(&pid_a, guest);
            let key_b = guest_storage_key(&pid_b, guest);
            assert_eq!(key_a.len(), GUEST_PREFIX_BYTES + guest.len());
            assert_eq!(key_a[0], GUEST_PREFIX);
            assert_eq!(&key_a[1..33], &pid_a[..]);
            assert_eq!(&key_a[33..], guest);
            assert_eq!(key_b[0], GUEST_PREFIX);
            assert_eq!(&key_b[1..33], &pid_b[..]);
            assert_ne!(key_a, key_b);
            assert_ne!(key_a.as_slice(), &program_record_key(&pid_a)[..]);
            assert_ne!(key_a.as_slice(), &manifest_record_key(&pid_a)[..]);
        }
        let max_guest = [0x77u8; 1024];
        let max_key = guest_storage_key(&pid_a, &max_guest);
        assert_eq!(max_key.len(), 33 + 1024);
    }

    #[test]
    fn config_and_build_keys_use_reserved_prefixes() {
        let config = config_key(b"install_policy");
        assert_eq!(&config[..2], &[CONTROL_PREFIX, CONFIG_PREFIX]);
        assert_eq!(&config[2..], b"install_policy");
        let build = build_info_key(b"vm_version");
        assert_eq!(&build[..2], &[CONTROL_PREFIX, BUILD_PREFIX]);
        assert_eq!(&build[2..], b"vm_version");
        assert_ne!(config, build);
    }
}
