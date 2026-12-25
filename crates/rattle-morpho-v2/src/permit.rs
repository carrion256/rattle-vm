//! EIP-2612 permit digest and signer-recovery helpers for the Morpho Vault V2
//! kernel reference suite.
//!
//! # Trust boundary and Morpho Vault V2 alignment
//!
//! Pure `no_std + alloc`, `unsafe`-free, panic-free EIP-712 / EIP-2612 hashing
//! and secp256k1 signer recovery over [`crate::abi`] and [`crate::crypto`].
//!
//! Semantics mirror Morpho Vault V2 (`/tmp/morpho-vault-v2/src/VaultV2.sol` and
//! `/tmp/morpho-vault-v2/src/libraries/ConstantsLib.sol`):
//!
//! - **Minimal EIP-712 domain (no `name` or `version`):** Because `VaultV2.sol`
//!   allows the owner to mutate `name` via `setName`, `ConstantsLib.sol` defines
//!   `DOMAIN_TYPEHASH = keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`
//!   and `VaultV2.DOMAIN_SEPARATOR()` computes
//!   `keccak256(abi.encode(DOMAIN_TYPEHASH, block.chainid, address(this)))`.
//!   Accordingly, this module defines no `DOMAIN_VERSION` constant and
//!   [`domain_separator`] takes only `(chain_id, verifying_contract)`.
//! - **Permit struct hash:** Matches `ConstantsLib.sol`
//!   `PERMIT_TYPEHASH = keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")`
//!   and `VaultV2.permit`
//!   `keccak256(abi.encode(PERMIT_TYPEHASH, _owner, spender, shares, nonce, deadline))`.
//! - **EIP-712 digest:** Matches `VaultV2.permit`
//!   `keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), hashStruct))`.
//! - **Signature recovery and malleability:** Delegates to [`PrecompilePort::ecrecover`]
//!   / [`crate::crypto::ecrecover`] (EVM precompile `0x01` semantics). Matches
//!   `VaultV2.sol` (`/// @dev Signature malleability is not explicitly prevented
//!   but it is not a problem thanks to the nonce.`): high-`s` signatures
//!   (`n / 2 < s < n`) recover the same signer as EVM `ecrecover`, while invalid
//!   `v`, zero or out-of-range `r`/`s`, non-curve `r`, point-at-infinity, or a
//!   zero recovered address fail with [`VaultError::InvalidSigner`].
//!
//! # Caller obligations (no storage mutation here)
//!
//! This module performs **no** storage reads or writes (no `allowance` or
//! `nonces` mutation). The share-token / vault router calling these helpers is
//! responsible for:
//!
//! 1. Checking `deadline >= block.timestamp` (returning
//!    [`VaultError::PermitDeadlineExpired`] otherwise, matching `VaultV2.permit`).
//! 2. Reading and incrementing `nonces[owner]` (e.g. via
//!    `crate::share_token::next_nonce`) so replays—including malleable high-`s`
//!    twins—are rejected, and reverting atomically if signature verification fails.
//! 3. Updating `allowance[owner][spender] = value` (e.g. via
//!    `crate::share_token::set_allowance`) only after deadline, nonce, and
//!    [`check_permit_signature`] succeed.

use crate::abi::{encode_arguments, AbiArg};
use crate::crypto::{PrecompilePort, SoftwarePrecompile};
use crate::types::{ensure, Address, Bytes32, VaultError, VaultResult};
use crate::u256::U256;

const ZERO_ADDRESS: Address = [0u8; 20];
const EIP712_PREFIX: [u8; 2] = [0x19, 0x01];

/// Morpho Vault V2 EIP-712 domain typehash (`ConstantsLib.sol`).
///
/// Equals `keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`.
/// `VaultV2.sol` intentionally omits `name` and `version` because vault `name`
/// is mutable via `setName`.
pub const DOMAIN_TYPEHASH: Bytes32 = [
    0x47, 0xe7, 0x95, 0x34, 0xa2, 0x45, 0x95, 0x2e, 0x8b, 0x16, 0x89, 0x3a, 0x33, 0x6b, 0x85, 0xa3,
    0xd9, 0xea, 0x9f, 0xa8, 0xc5, 0x73, 0xf3, 0xd8, 0x03, 0xaf, 0xb9, 0x2a, 0x79, 0x46, 0x92, 0x18,
];

/// EIP-2612 permit struct typehash (`ConstantsLib.sol`).
///
/// Equals `keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")`.
pub const PERMIT_TYPEHASH: Bytes32 = [
    0x6e, 0x71, 0xed, 0xae, 0x12, 0xb1, 0xb9, 0x7f, 0x4d, 0x1f, 0x60, 0x37, 0x0f, 0xef, 0x10, 0x10,
    0x5f, 0xa2, 0xfa, 0xae, 0x01, 0x26, 0x11, 0x4a, 0x16, 0x9c, 0x64, 0x84, 0x5d, 0x61, 0x26, 0xc9,
];

/// Computes the Morpho Vault V2 EIP-712 domain separator using the software
/// Keccak-256 precompile.
///
/// Matches `VaultV2.sol::DOMAIN_SEPARATOR()`:
/// `keccak256(abi.encode(DOMAIN_TYPEHASH, chain_id, verifying_contract))`.
///
/// `VaultV2.sol` intentionally omits `name` and `version` from its EIP-712
/// domain (3 static ABI words = 96 bytes).
pub fn domain_separator(chain_id: U256, verifying_contract: Address) -> Bytes32 {
    domain_separator_with_port(&mut SoftwarePrecompile, chain_id, verifying_contract)
}

/// Computes the Morpho Vault V2 EIP-712 domain separator via `precompile`.
///
/// Matches `VaultV2.sol::DOMAIN_SEPARATOR()`:
/// `keccak256(abi.encode(DOMAIN_TYPEHASH, chain_id, verifying_contract))`.
pub fn domain_separator_with_port<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    chain_id: U256,
    verifying_contract: Address,
) -> Bytes32 {
    match encode_arguments(&[
        AbiArg::Bytes32(DOMAIN_TYPEHASH),
        AbiArg::Uint(chain_id),
        AbiArg::Address(verifying_contract),
    ]) {
        Ok(encoded) => precompile.keccak256(&encoded),
        Err(_) => {
            // Unreachable: 3 static ABI words = 96 bytes <= MAX_ABI_BYTES (16384).
            // Panic-free fallback with identical canonical 96-byte ABI layout.
            let mut buf = [0u8; 96];
            buf[0..32].copy_from_slice(&DOMAIN_TYPEHASH);
            buf[32..64].copy_from_slice(&chain_id.to_be_bytes());
            buf[76..96].copy_from_slice(&verifying_contract);
            precompile.keccak256(&buf)
        }
    }
}

/// Computes the EIP-2612 permit struct hash using the software Keccak-256
/// precompile.
///
/// Matches `VaultV2.sol::permit`:
/// `keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonce, deadline))`.
pub fn permit_struct_hash(
    owner: Address,
    spender: Address,
    value: U256,
    nonce: U256,
    deadline: U256,
) -> VaultResult<Bytes32> {
    permit_struct_hash_with_port(
        &mut SoftwarePrecompile,
        owner,
        spender,
        value,
        nonce,
        deadline,
    )
}

/// Computes the EIP-2612 permit struct hash via `precompile`.
///
/// Matches `VaultV2.sol::permit`:
/// `keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonce, deadline))`.
pub fn permit_struct_hash_with_port<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    owner: Address,
    spender: Address,
    value: U256,
    nonce: U256,
    deadline: U256,
) -> VaultResult<Bytes32> {
    let encoded = encode_arguments(&[
        AbiArg::Bytes32(PERMIT_TYPEHASH),
        AbiArg::Address(owner),
        AbiArg::Address(spender),
        AbiArg::Uint(value),
        AbiArg::Uint(nonce),
        AbiArg::Uint(deadline),
    ])?;
    Ok(precompile.keccak256(&encoded))
}

/// Computes the final EIP-712 signing digest using the software Keccak-256
/// precompile.
///
/// Matches `VaultV2.sol::permit`:
/// `keccak256(0x19 || 0x01 || domain_separator || struct_hash)`.
pub fn permit_digest(domain_separator: &Bytes32, struct_hash: &Bytes32) -> Bytes32 {
    permit_digest_with_port(&mut SoftwarePrecompile, domain_separator, struct_hash)
}

/// Computes the final EIP-712 signing digest via `precompile`.
///
/// Matches `VaultV2.sol::permit`:
/// `keccak256(0x19 || 0x01 || domain_separator || struct_hash)`.
pub fn permit_digest_with_port<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    domain_separator: &Bytes32,
    struct_hash: &Bytes32,
) -> Bytes32 {
    let mut payload = [0u8; 66];
    payload[0..2].copy_from_slice(&EIP712_PREFIX);
    payload[2..34].copy_from_slice(domain_separator);
    payload[34..66].copy_from_slice(struct_hash);
    precompile.keccak256(&payload)
}

/// Recovers the 20-byte EVM signer address for an EIP-2612 permit using the
/// software precompile implementation.
///
/// Returns [`VaultError::InvalidSigner`] if `ecrecover` returns `None` or
/// recovers the zero address `[0u8; 20]`. Does not check `recovered == owner`
/// (use [`check_permit_signature`] for full `VaultV2.permit` signer equality),
/// does not check `deadline`, and does not mutate nonce or allowance storage.
#[allow(clippy::too_many_arguments)]
pub fn recover_permit_signer(
    domain_separator: &Bytes32,
    owner: Address,
    spender: Address,
    value: U256,
    nonce: U256,
    deadline: U256,
    v: u8,
    r: &Bytes32,
    s: &Bytes32,
) -> VaultResult<Address> {
    recover_permit_signer_with_port(
        &mut SoftwarePrecompile,
        domain_separator,
        owner,
        spender,
        value,
        nonce,
        deadline,
        v,
        r,
        s,
    )
}

/// Recovers the 20-byte EVM signer address for an EIP-2612 permit via
/// `precompile`.
///
/// Returns [`VaultError::InvalidSigner`] if `precompile.ecrecover` returns
/// `None` or recovers `[0u8; 20]`. Callers are responsible for enforcing
/// `deadline`, nonce consumption, and allowance updates.
#[allow(clippy::too_many_arguments)]
pub fn recover_permit_signer_with_port<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    domain_separator: &Bytes32,
    owner: Address,
    spender: Address,
    value: U256,
    nonce: U256,
    deadline: U256,
    v: u8,
    r: &Bytes32,
    s: &Bytes32,
) -> VaultResult<Address> {
    let struct_hash =
        permit_struct_hash_with_port(precompile, owner, spender, value, nonce, deadline)?;
    let digest = permit_digest_with_port(precompile, domain_separator, &struct_hash);
    let recovered = precompile
        .ecrecover(&digest, v, r, s)
        .ok_or(VaultError::InvalidSigner)?;
    ensure(recovered != ZERO_ADDRESS, VaultError::InvalidSigner)?;
    Ok(recovered)
}

/// Verifies an EIP-2612 permit signature against `owner` using the software
/// precompile implementation.
///
/// Matches `VaultV2.sol::permit`:
/// `require(recoveredAddress != address(0) && recoveredAddress == _owner, ErrorsLib.InvalidSigner())`.
///
/// Callers must independently enforce `deadline >= block.timestamp`
/// ([`VaultError::PermitDeadlineExpired`]), consume `nonces[owner]`, and update
/// `allowance[owner][spender]`.
#[allow(clippy::too_many_arguments)]
pub fn check_permit_signature(
    domain_separator: &Bytes32,
    owner: Address,
    spender: Address,
    value: U256,
    nonce: U256,
    deadline: U256,
    v: u8,
    r: &Bytes32,
    s: &Bytes32,
) -> VaultResult<()> {
    check_permit_signature_with_port(
        &mut SoftwarePrecompile,
        domain_separator,
        owner,
        spender,
        value,
        nonce,
        deadline,
        v,
        r,
        s,
    )
}

/// Verifies an EIP-2612 permit signature against `owner` via `precompile`.
///
/// Matches `VaultV2.sol::permit`:
/// `require(recoveredAddress != address(0) && recoveredAddress == _owner, ErrorsLib.InvalidSigner())`.
///
/// Callers must independently enforce `deadline >= block.timestamp`
/// ([`VaultError::PermitDeadlineExpired`]), consume `nonces[owner]`, and update
/// `allowance[owner][spender]`.
#[allow(clippy::too_many_arguments)]
pub fn check_permit_signature_with_port<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    domain_separator: &Bytes32,
    owner: Address,
    spender: Address,
    value: U256,
    nonce: U256,
    deadline: U256,
    v: u8,
    r: &Bytes32,
    s: &Bytes32,
) -> VaultResult<()> {
    let recovered = recover_permit_signer_with_port(
        precompile,
        domain_separator,
        owner,
        spender,
        value,
        nonce,
        deadline,
        v,
        r,
        s,
    )?;
    ensure(
        recovered != ZERO_ADDRESS && recovered == owner,
        VaultError::InvalidSigner,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ecrecover, keccak256};
    use k256::ecdsa::SigningKey;

    /// secp256k1 curve order `n`.
    const SECP256K1_N: Bytes32 = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    fn address_from_signing_key(key: &SigningKey) -> Address {
        let encoded = key.verifying_key().to_encoded_point(false);
        let hash = keccak256(&encoded.as_bytes()[1..65]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash[12..32]);
        addr
    }

    fn sign_digest_evm(key: &SigningKey, digest: &Bytes32) -> (u8, Bytes32, Bytes32) {
        let (sig, recid) = key.sign_prehash_recoverable(digest).expect("sign prehash");
        assert!(
            !recid.is_x_reduced(),
            "test vector unexpectedly reduced x-coordinate"
        );
        let bytes = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[0..32]);
        s.copy_from_slice(&bytes[32..64]);
        let v = 27 + u8::from(recid.is_y_odd());
        (v, r, s)
    }

    /// Big-endian 256-bit subtraction `a - b` (requires `a >= b`).
    fn sub_be_u256(a: &Bytes32, b: &Bytes32) -> Bytes32 {
        let mut out = [0u8; 32];
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let lhs = u16::from(a[i]);
            let rhs = u16::from(b[i]) + borrow;
            if lhs >= rhs {
                out[i] = (lhs - rhs) as u8;
                borrow = 0;
            } else {
                out[i] = (lhs + 256 - rhs) as u8;
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0, "underflow in sub_be_u256");
        out
    }

    fn sample_address(seed: u8) -> Address {
        let mut addr = [0u8; 20];
        for (i, slot) in addr.iter_mut().enumerate() {
            *slot = seed.wrapping_add(i as u8);
        }
        addr
    }

    #[test]
    fn typehashes_match_known_keccak256_digests() {
        // ConstantsLib.sol: keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")
        assert_eq!(
            DOMAIN_TYPEHASH,
            keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)")
        );
        assert_eq!(
            DOMAIN_TYPEHASH,
            [
                0x47, 0xe7, 0x95, 0x34, 0xa2, 0x45, 0x95, 0x2e, 0x8b, 0x16, 0x89, 0x3a, 0x33, 0x6b,
                0x85, 0xa3, 0xd9, 0xea, 0x9f, 0xa8, 0xc5, 0x73, 0xf3, 0xd8, 0x03, 0xaf, 0xb9, 0x2a,
                0x79, 0x46, 0x92, 0x18,
            ]
        );

        // ConstantsLib.sol: keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")
        assert_eq!(
            PERMIT_TYPEHASH,
            keccak256(
                b"Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
            )
        );
        assert_eq!(
            PERMIT_TYPEHASH,
            [
                0x6e, 0x71, 0xed, 0xae, 0x12, 0xb1, 0xb9, 0x7f, 0x4d, 0x1f, 0x60, 0x37, 0x0f, 0xef,
                0x10, 0x10, 0x5f, 0xa2, 0xfa, 0xae, 0x01, 0x26, 0x11, 0x4a, 0x16, 0x9c, 0x64, 0x84,
                0x5d, 0x61, 0x26, 0xc9,
            ]
        );
    }

    #[test]
    fn domain_separator_abi_layout_and_field_sensitivity() {
        let chain_id = U256::from_u64(1);
        let vault = sample_address(0x42);

        // Exact VaultV2.sol abi.encode(DOMAIN_TYPEHASH, block.chainid, address(this)): 3 * 32 = 96 bytes.
        let mut expected_preimage = [0u8; 96];
        expected_preimage[0..32].copy_from_slice(&DOMAIN_TYPEHASH);
        expected_preimage[32..64].copy_from_slice(&chain_id.to_be_bytes());
        expected_preimage[64..76].copy_from_slice(&[0u8; 12]);
        expected_preimage[76..96].copy_from_slice(&vault);
        let expected = keccak256(&expected_preimage);

        let actual = domain_separator(chain_id, vault);
        assert_eq!(actual.len(), 32);
        assert_eq!(actual, expected);

        // Changing chain_id or verifying_contract changes the domain separator.
        assert_ne!(domain_separator(U256::from_u64(8453), vault), actual);
        assert_ne!(domain_separator(chain_id, sample_address(0x43)), actual);
    }

    #[test]
    fn permit_struct_hash_and_digest_exact_abi_layout() {
        let owner = sample_address(0x10);
        let spender = sample_address(0x20);
        let value = U256::from_u128(1_234_567_890_000_000_000_000);
        let nonce = U256::from_u64(7);
        let deadline = U256::from_u64(1_800_000_000);

        // Exact VaultV2.sol abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonce, deadline): 6 * 32 = 192 bytes.
        let mut struct_preimage = [0u8; 192];
        struct_preimage[0..32].copy_from_slice(&PERMIT_TYPEHASH);
        struct_preimage[44..64].copy_from_slice(&owner);
        struct_preimage[76..96].copy_from_slice(&spender);
        struct_preimage[96..128].copy_from_slice(&value.to_be_bytes());
        struct_preimage[128..160].copy_from_slice(&nonce.to_be_bytes());
        struct_preimage[160..192].copy_from_slice(&deadline.to_be_bytes());
        let expected_struct_hash = keccak256(&struct_preimage);

        let actual_struct_hash = permit_struct_hash(owner, spender, value, nonce, deadline)
            .expect("permit_struct_hash succeeds");
        assert_eq!(actual_struct_hash.len(), 32);
        assert_eq!(actual_struct_hash, expected_struct_hash);

        // Field order matters: swapping owner/spender or nonce/deadline changes the struct hash.
        assert_ne!(
            permit_struct_hash(spender, owner, value, nonce, deadline).unwrap(),
            actual_struct_hash
        );
        assert_ne!(
            permit_struct_hash(owner, spender, value, deadline, nonce).unwrap(),
            actual_struct_hash
        );
        assert_ne!(
            permit_struct_hash(owner, spender, nonce, value, deadline).unwrap(),
            actual_struct_hash
        );

        // Exact EIP-712 digest: keccak256(0x19 || 0x01 || domain_separator || struct_hash) (66 bytes).
        let dom = domain_separator(U256::from_u64(1), sample_address(0x99));
        let mut digest_preimage = [0u8; 66];
        digest_preimage[0] = 0x19;
        digest_preimage[1] = 0x01;
        digest_preimage[2..34].copy_from_slice(&dom);
        digest_preimage[34..66].copy_from_slice(&actual_struct_hash);
        let expected_digest = keccak256(&digest_preimage);

        let actual_digest = permit_digest(&dom, &actual_struct_hash);
        assert_eq!(actual_digest.len(), 32);
        assert_eq!(actual_digest, expected_digest);

        // Swapping domain_separator and struct_hash yields a distinct digest.
        assert_ne!(permit_digest(&actual_struct_hash, &dom), actual_digest);
    }

    #[test]
    fn sign_and_recover_permit_signer_both_parities() {
        let secret = [0x17u8; 32];
        let key = SigningKey::from_bytes((&secret).into()).expect("valid secret key");
        let owner = address_from_signing_key(&key);
        let spender = sample_address(0x55);
        let vault = sample_address(0xaa);
        let dom = domain_separator(U256::from_u64(1), vault);
        let deadline = U256::from_u64(2_000_000_000);

        let mut saw_v27 = false;
        let mut saw_v28 = false;

        for i in 0u64..32 {
            let value = U256::from_u64(1_000_000 + i);
            let nonce = U256::from_u64(i);
            let struct_hash = permit_struct_hash(owner, spender, value, nonce, deadline).unwrap();
            let digest = permit_digest(&dom, &struct_hash);
            let (v, r, s) = sign_digest_evm(&key, &digest);
            if v == 27 {
                saw_v27 = true;
            } else if v == 28 {
                saw_v28 = true;
            } else {
                panic!("unexpected v={v}");
            }

            let recovered =
                recover_permit_signer(&dom, owner, spender, value, nonce, deadline, v, &r, &s)
                    .expect("recover signer");
            assert_eq!(recovered, owner);

            check_permit_signature(&dom, owner, spender, value, nonce, deadline, v, &r, &s)
                .expect("valid permit signature");
        }

        assert!(saw_v27, "expected at least one v=27 signature");
        assert!(saw_v28, "expected at least one v=28 signature");
    }

    #[test]
    fn tampered_permit_fields_and_signature_rejected() {
        let secret = [0x29u8; 32];
        let key = SigningKey::from_bytes((&secret).into()).expect("valid secret key");
        let owner = address_from_signing_key(&key);
        let spender = sample_address(0x31);
        let vault = sample_address(0x77);
        let dom = domain_separator(U256::from_u64(1), vault);
        let value = U256::from_u64(500_000);
        let nonce = U256::from_u64(3);
        let deadline = U256::from_u64(1_900_000_000);

        let struct_hash = permit_struct_hash(owner, spender, value, nonce, deadline).unwrap();
        let digest = permit_digest(&dom, &struct_hash);
        let (v, r, s) = sign_digest_evm(&key, &digest);

        // Baseline succeeds.
        assert_eq!(
            recover_permit_signer(&dom, owner, spender, value, nonce, deadline, v, &r, &s),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(&dom, owner, spender, value, nonce, deadline, v, &r, &s),
            Ok(())
        );

        // Wrong owner (both non-zero and zero).
        let other_owner = sample_address(0x88);
        assert_ne!(other_owner, owner);
        assert_ne!(
            recover_permit_signer(
                &dom,
                other_owner,
                spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Ok(other_owner)
        );
        assert_eq!(
            check_permit_signature(
                &dom,
                other_owner,
                spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(
            check_permit_signature(
                &dom,
                ZERO_ADDRESS,
                spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Err(VaultError::InvalidSigner)
        );

        // Wrong domain (different chain_id or different verifying_contract).
        let wrong_chain_dom = domain_separator(U256::from_u64(10), vault);
        assert_ne!(
            recover_permit_signer(
                &wrong_chain_dom,
                owner,
                spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(
                &wrong_chain_dom,
                owner,
                spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Err(VaultError::InvalidSigner)
        );

        let wrong_vault_dom = domain_separator(U256::from_u64(1), sample_address(0x78));
        assert_eq!(
            check_permit_signature(
                &wrong_vault_dom,
                owner,
                spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Err(VaultError::InvalidSigner)
        );

        // Wrong spender.
        let wrong_spender = sample_address(0x32);
        assert_ne!(
            recover_permit_signer(
                &dom,
                owner,
                wrong_spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(
                &dom,
                owner,
                wrong_spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Err(VaultError::InvalidSigner)
        );

        // Wrong value.
        let wrong_value = U256::from_u64(500_001);
        assert_ne!(
            recover_permit_signer(
                &dom,
                owner,
                spender,
                wrong_value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(
                &dom,
                owner,
                spender,
                wrong_value,
                nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Err(VaultError::InvalidSigner)
        );

        // Wrong nonce (also models replay after nonce increment).
        let wrong_nonce = U256::from_u64(4);
        assert_ne!(
            recover_permit_signer(
                &dom,
                owner,
                spender,
                value,
                wrong_nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(
                &dom,
                owner,
                spender,
                value,
                wrong_nonce,
                deadline,
                v,
                &r,
                &s
            ),
            Err(VaultError::InvalidSigner)
        );

        // Wrong deadline.
        let wrong_deadline = U256::from_u64(1_900_000_001);
        assert_ne!(
            recover_permit_signer(
                &dom,
                owner,
                spender,
                value,
                nonce,
                wrong_deadline,
                v,
                &r,
                &s
            ),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(
                &dom,
                owner,
                spender,
                value,
                nonce,
                wrong_deadline,
                v,
                &r,
                &s
            ),
            Err(VaultError::InvalidSigner)
        );

        // Wrong parity v (27 <-> 28) recovers a different address.
        let flipped_v = if v == 27 { 28 } else { 27 };
        assert_ne!(
            recover_permit_signer(&dom, owner, spender, value, nonce, deadline, flipped_v, &r, &s),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(&dom, owner, spender, value, nonce, deadline, flipped_v, &r, &s),
            Err(VaultError::InvalidSigner)
        );

        // Out-of-domain v values fail with InvalidSigner.
        for bad_v in [0u8, 1, 2, 26, 29, 35, 36, 255] {
            assert_eq!(
                recover_permit_signer(&dom, owner, spender, value, nonce, deadline, bad_v, &r, &s),
                Err(VaultError::InvalidSigner),
                "bad_v={bad_v}"
            );
            assert_eq!(
                check_permit_signature(&dom, owner, spender, value, nonce, deadline, bad_v, &r, &s),
                Err(VaultError::InvalidSigner),
                "bad_v={bad_v}"
            );
        }

        // Mutated r and mutated s fail verification (either InvalidSigner or wrong address).
        let mut bad_r = r;
        bad_r[31] ^= 0x01;
        assert_ne!(
            recover_permit_signer(&dom, owner, spender, value, nonce, deadline, v, &bad_r, &s),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(&dom, owner, spender, value, nonce, deadline, v, &bad_r, &s),
            Err(VaultError::InvalidSigner)
        );

        let mut bad_s = s;
        bad_s[31] ^= 0x01;
        assert_ne!(
            recover_permit_signer(&dom, owner, spender, value, nonce, deadline, v, &r, &bad_s),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(&dom, owner, spender, value, nonce, deadline, v, &r, &bad_s),
            Err(VaultError::InvalidSigner)
        );
    }

    #[test]
    fn zero_out_of_range_and_high_s_match_crypto_ecrecover() {
        let secret = [0x3du8; 32];
        let key = SigningKey::from_bytes((&secret).into()).expect("valid secret key");
        let owner = address_from_signing_key(&key);
        let spender = sample_address(0x61);
        let dom = domain_separator(U256::from_u64(1), sample_address(0x62));
        let value = U256::WAD;
        let nonce = U256::ZERO;
        let deadline = U256::MAX;

        let struct_hash = permit_struct_hash(owner, spender, value, nonce, deadline).unwrap();
        let digest = permit_digest(&dom, &struct_hash);
        let (v, r, s) = sign_digest_evm(&key, &digest);

        let zero = [0u8; 32];
        let max = [0xffu8; 32];
        let mut n_plus_one = SECP256K1_N;
        n_plus_one[31] += 1;
        let mut non_curve_r = [0u8; 32];
        non_curve_r[31] = 5;

        // Zero, >= n, and non-curve scalars all return InvalidSigner without panicking,
        // matching crate::crypto::ecrecover returning None.
        let bad_pairs = [
            (v, zero, s),
            (v, r, zero),
            (v, zero, zero),
            (v, SECP256K1_N, s),
            (v, r, SECP256K1_N),
            (v, n_plus_one, s),
            (v, r, n_plus_one),
            (v, max, s),
            (v, r, max),
            (27, non_curve_r, s),
            (28, non_curve_r, s),
        ];
        for (bv, br, bs) in bad_pairs {
            assert_eq!(ecrecover(&digest, bv, &br, &bs), None);
            assert_eq!(
                recover_permit_signer(&dom, owner, spender, value, nonce, deadline, bv, &br, &bs),
                Err(VaultError::InvalidSigner)
            );
            assert_eq!(
                check_permit_signature(&dom, owner, spender, value, nonce, deadline, bv, &br, &bs),
                Err(VaultError::InvalidSigner)
            );
        }

        // High-s twin (flipped_v, r, n - s) recovers the same signer, matching both
        // crate::crypto::ecrecover (EVM precompile 0x01) and VaultV2.sol::permit.
        let high_s = sub_be_u256(&SECP256K1_N, &s);
        let flipped_v = if v == 27 { 28 } else { 27 };
        assert_eq!(ecrecover(&digest, flipped_v, &r, &high_s), Some(owner));
        assert_eq!(
            recover_permit_signer(
                &dom, owner, spender, value, nonce, deadline, flipped_v, &r, &high_s
            ),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(
                &dom, owner, spender, value, nonce, deadline, flipped_v, &r, &high_s
            ),
            Ok(())
        );

        // High-s with unflipped v does NOT recover owner.
        assert_ne!(
            recover_permit_signer(&dom, owner, spender, value, nonce, deadline, v, &r, &high_s),
            Ok(owner)
        );
        assert_eq!(
            check_permit_signature(&dom, owner, spender, value, nonce, deadline, v, &r, &high_s),
            Err(VaultError::InvalidSigner)
        );
    }

    #[test]
    fn custom_precompile_port_delegation_and_zero_address_guard() {
        struct CountingPort {
            keccak_calls: usize,
            ecrecover_calls: usize,
            forced_signer: Option<Option<Address>>,
        }

        impl PrecompilePort for CountingPort {
            fn keccak256(&mut self, data: &[u8]) -> [u8; 32] {
                self.keccak_calls += 1;
                keccak256(data)
            }

            fn ecrecover(
                &mut self,
                digest: &[u8; 32],
                v: u8,
                r: &[u8; 32],
                s: &[u8; 32],
            ) -> Option<Address> {
                self.ecrecover_calls += 1;
                match self.forced_signer {
                    Some(forced) => forced,
                    None => ecrecover(digest, v, r, s),
                }
            }
        }

        let secret = [0x4bu8; 32];
        let key = SigningKey::from_bytes((&secret).into()).expect("valid secret key");
        let owner = address_from_signing_key(&key);
        let spender = sample_address(0x90);
        let vault = sample_address(0x91);
        let value = U256::from_u64(42);
        let nonce = U256::from_u64(1);
        let deadline = U256::from_u64(9_999_999);

        let mut port = CountingPort {
            keccak_calls: 0,
            ecrecover_calls: 0,
            forced_signer: None,
        };
        let dom = domain_separator_with_port(&mut port, U256::from_u64(1), vault);
        assert_eq!(port.keccak_calls, 1);

        let struct_hash = permit_struct_hash(owner, spender, value, nonce, deadline).unwrap();
        let digest = permit_digest(&dom, &struct_hash);
        let (v, r, s) = sign_digest_evm(&key, &digest);

        check_permit_signature_with_port(
            &mut port, &dom, owner, spender, value, nonce, deadline, v, &r, &s,
        )
        .expect("custom port accepts valid permit");
        // domain_separator (1) + struct_hash (1) + permit_digest (1) = 3 keccak calls; 1 ecrecover.
        assert_eq!(port.keccak_calls, 3);
        assert_eq!(port.ecrecover_calls, 1);

        // Even if a custom PrecompilePort returns Some([0u8; 20]) and owner is [0u8; 20],
        // both recover_permit_signer_with_port and check_permit_signature_with_port reject it.
        let mut zero_port = CountingPort {
            keccak_calls: 0,
            ecrecover_calls: 0,
            forced_signer: Some(Some(ZERO_ADDRESS)),
        };
        assert_eq!(
            recover_permit_signer_with_port(
                &mut zero_port,
                &dom,
                ZERO_ADDRESS,
                spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s,
            ),
            Err(VaultError::InvalidSigner)
        );
        assert_eq!(
            check_permit_signature_with_port(
                &mut zero_port,
                &dom,
                ZERO_ADDRESS,
                spender,
                value,
                nonce,
                deadline,
                v,
                &r,
                &s,
            ),
            Err(VaultError::InvalidSigner)
        );
    }
}
