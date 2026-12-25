//! Cryptographic primitives and precompile port for Morpho Vault V2 kernels.
//!
//! Provides `no_std` Keccak-256 hashing (`sha3::Keccak256`) and EVM-compatible
//! secp256k1 public-key recovery (`ecrecover`, modeled on EVM precompile `0x01`)
//! behind the [`PrecompilePort`] boundary trait, with [`SoftwarePrecompile`] as
//! the deterministic software implementation.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha3::{Digest, Keccak256};

use crate::types::Address;

/// Host/precompile port for cryptographic primitives used by vault kernels.
///
/// Kernels call through this trait so software execution, test doubles, and
/// host-accelerated precompiles share one deterministic interface.
pub trait PrecompilePort {
    /// Compute the 32-byte Keccak-256 digest of `data`.
    fn keccak256(&mut self, data: &[u8]) -> [u8; 32];

    /// Recover the 20-byte EVM address that signed `digest` with `(v, r, s)`.
    ///
    /// Returns `None` when `v`, `r`, `s`, or curve recovery is invalid.
    fn ecrecover(
        &mut self,
        digest: &[u8; 32],
        v: u8,
        r: &[u8; 32],
        s: &[u8; 32],
    ) -> Option<Address>;
}

/// Pure-Rust software implementation of [`PrecompilePort`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwarePrecompile;

impl PrecompilePort for SoftwarePrecompile {
    fn keccak256(&mut self, data: &[u8]) -> [u8; 32] {
        keccak256(data)
    }

    fn ecrecover(
        &mut self,
        digest: &[u8; 32],
        v: u8,
        r: &[u8; 32],
        s: &[u8; 32],
    ) -> Option<Address> {
        ecrecover(digest, v, r, s)
    }
}

/// Compute the Ethereum/EVM Keccak-256 digest (not NIST SHA3-256) of `data`.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// EVM-compatible secp256k1 `ecrecover` (precompile `0x01` semantics).
///
/// Accepts `v == 27` (even `R.y`) or `v == 28` (odd `R.y`), and big-endian
/// 32-byte scalars `r` and `s` in `1..n` (where `n` is the secp256k1 curve
/// order). Returns `None` without panicking for any invalid `v`, zero or
/// out-of-range `r`/`s`, non-curve `r`, or point-at-infinity recovery.
///
/// The recovered uncompressed SEC1 public key `[0x04, x (32B), y (32B)]` is
/// hashed over `pubkey[1..65]` with [`keccak256`], returning the trailing 20
/// bytes as the EVM [`Address`].
///
/// # High-`s` handling
///
/// Matches EVM precompile `0x01`: high-`s` signatures (`n / 2 < s < n`) are
/// accepted by normalizing `(r, s, is_y_odd)` to `(r, n - s, !is_y_odd)` before
/// invoking `k256` recovery (whose internal verification check rejects high-`s`).
/// On secp256k1, `-R` has the same x-coordinate `r` and opposite y-parity, so
/// `r^-1 * ((n - s)(-R) - zG) == r^-1 * (sR - zG)` recovers the exact same
/// public key and address.
///
/// Callers requiring EIP-2 / ERC-2612 signature-malleability protection (such
/// as `permit`) must independently enforce `s <= secp256k1n / 2`
/// (`0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0`).
pub fn ecrecover(digest: &[u8; 32], v: u8, r: &[u8; 32], s: &[u8; 32]) -> Option<Address> {
    let is_y_odd = match v {
        27 => false,
        28 => true,
        _ => return None,
    };

    // Enforces 1 <= r < n and 1 <= s < n (big-endian).
    let signature = Signature::from_scalars(*r, *s).ok()?;

    // Normalize high-s with flipped y-parity to satisfy k256's low-s
    // verification while preserving exact EVM precompile 0x01 semantics.
    let (signature, is_y_odd) = match signature.normalize_s() {
        Some(normalized) => (normalized, !is_y_odd),
        None => (signature, is_y_odd),
    };

    let recovery_id = RecoveryId::new(is_y_odd, false);
    let verifying_key = VerifyingKey::recover_from_prehash(digest, &signature, recovery_id).ok()?;

    let encoded = verifying_key.to_encoded_point(false);
    let bytes = encoded.as_bytes();
    if bytes.len() != 65 || bytes.first() != Some(&0x04) {
        return None;
    }

    let pubkey_xy = bytes.get(1..65)?;
    let hash = keccak256(pubkey_xy);
    hash.get(12..32)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    /// secp256k1 curve order `n`.
    const SECP256K1_N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    /// secp256k1 generator `G.x` (y-coordinate is even, so `v = 27` recovers `R = G`).
    const SECP256K1_GX: [u8; 32] = [
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
        0x17, 0x98,
    ];

    fn address_from_signing_key(key: &SigningKey) -> Address {
        let encoded = key.verifying_key().to_encoded_point(false);
        let hash = keccak256(&encoded.as_bytes()[1..65]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash[12..32]);
        addr
    }

    fn sign_digest_evm(key: &SigningKey, digest: &[u8; 32]) -> (u8, [u8; 32], [u8; 32]) {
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

    /// Big-endian 256-bit subtraction `a - b`, assuming `a >= b`.
    fn sub_be_u256(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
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

    #[test]
    fn keccak256_empty_known_digest() {
        let expected: [u8; 32] = [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70,
        ];
        assert_eq!(keccak256(b""), expected);

        let mut port = SoftwarePrecompile;
        assert_eq!(port.keccak256(b""), expected);
    }

    #[test]
    fn keccak256_abc_known_digest() {
        let expected: [u8; 32] = [
            0x4e, 0x03, 0x65, 0x7a, 0xea, 0x45, 0xa9, 0x4f, 0xc7, 0xd4, 0x7b, 0xa8, 0x26, 0xc8,
            0xd6, 0x67, 0xc0, 0xd1, 0xe6, 0xe3, 0x3a, 0x64, 0xa0, 0x36, 0xec, 0x44, 0xf5, 0x8f,
            0xa1, 0x2d, 0x6c, 0x45,
        ];
        assert_eq!(keccak256(b"abc"), expected);

        let mut port = SoftwarePrecompile;
        assert_eq!(port.keccak256(b"abc"), expected);
    }

    #[test]
    fn ecrecover_known_ethereum_vector() {
        // Independent Ethereum signing vector (ethers-rs / web3.js):
        // privkey: 0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318
        // address: 0x2c7536E3605D9C16a7a3D7b1898e529396a65c23
        let msg: [u8; 42] = [
            0xe9, 0x80, 0x85, 0x04, 0xe3, 0xb2, 0x92, 0x00, 0x83, 0x1e, 0x84, 0x80, 0x94, 0xf0,
            0x10, 0x9f, 0xc8, 0xdf, 0x28, 0x30, 0x27, 0xb6, 0x28, 0x5c, 0xc8, 0x89, 0xf5, 0xaa,
            0x62, 0x4e, 0xac, 0x1f, 0x55, 0x84, 0x3b, 0x9a, 0xca, 0x00, 0x80, 0x01, 0x80, 0x80,
        ];
        let digest = keccak256(&msg);
        let r: [u8; 32] = [
            0xc9, 0xcf, 0x86, 0x33, 0x3b, 0xcb, 0x06, 0x5d, 0x14, 0x00, 0x32, 0xec, 0xaa, 0xb5,
            0xd9, 0x28, 0x1b, 0xde, 0x80, 0xf2, 0x1b, 0x96, 0x87, 0xb3, 0xe9, 0x41, 0x61, 0xde,
            0x42, 0xd5, 0x18, 0x95,
        ];
        let s: [u8; 32] = [
            0x72, 0x7a, 0x10, 0x8a, 0x0b, 0x8d, 0x10, 0x14, 0x65, 0x41, 0x40, 0x33, 0xc3, 0xf7,
            0x05, 0xa9, 0xc7, 0xb8, 0x26, 0xe5, 0x96, 0x76, 0x60, 0x46, 0xee, 0x11, 0x83, 0xdb,
            0xc8, 0xae, 0xaa, 0x68,
        ];
        let expected_addr: Address = [
            0x2c, 0x75, 0x36, 0xe3, 0x60, 0x5d, 0x9c, 0x16, 0xa7, 0xa3, 0xd7, 0xb1, 0x89, 0x8e,
            0x52, 0x93, 0x96, 0xa6, 0x5c, 0x23,
        ];

        assert_eq!(ecrecover(&digest, 27, &r, &s), Some(expected_addr));

        let mut port = SoftwarePrecompile;
        assert_eq!(port.ecrecover(&digest, 27, &r, &s), Some(expected_addr));
    }

    #[test]
    fn ecrecover_signed_digest_both_parities_and_high_s() {
        let secret = [0x11u8; 32];
        let key = SigningKey::from_bytes((&secret).into()).expect("valid secret key");
        let expected_addr = address_from_signing_key(&key);

        let mut saw_v27 = false;
        let mut saw_v28 = false;
        let mut port = SoftwarePrecompile;

        for i in 0u8..32 {
            let digest = keccak256(&[b'm', b's', b'g', i]);
            let (v, r, s) = sign_digest_evm(&key, &digest);
            assert!(v == 27 || v == 28);
            if v == 27 {
                saw_v27 = true;
            } else {
                saw_v28 = true;
            }

            // Standard low-s recovery.
            assert_eq!(ecrecover(&digest, v, &r, &s), Some(expected_addr));
            assert_eq!(port.ecrecover(&digest, v, &r, &s), Some(expected_addr));

            // Malleable high-s twin (r, n - s, v ^ 1) recovers the exact same address,
            // matching EVM precompile 0x01 semantics.
            let high_s = sub_be_u256(&SECP256K1_N, &s);
            let flipped_v = if v == 27 { 28 } else { 27 };
            assert_eq!(
                ecrecover(&digest, flipped_v, &r, &high_s),
                Some(expected_addr)
            );
        }

        assert!(saw_v27, "expected at least one v=27 signature");
        assert!(saw_v28, "expected at least one v=28 signature");
    }

    #[test]
    fn ecrecover_rejects_bad_v() {
        let secret = [0x22u8; 32];
        let key = SigningKey::from_bytes((&secret).into()).expect("valid secret key");
        let digest = keccak256(b"morpho-v2-permit");
        let (_, r, s) = sign_digest_evm(&key, &digest);

        for bad_v in [0u8, 1, 2, 26, 29, 30, 35, 36, 255] {
            assert_eq!(ecrecover(&digest, bad_v, &r, &s), None, "v={bad_v}");
        }
    }

    #[test]
    fn ecrecover_rejects_bad_r_and_s() {
        let secret = [0x33u8; 32];
        let key = SigningKey::from_bytes((&secret).into()).expect("valid secret key");
        let digest = keccak256(b"morpho-v2-bad-scalars");
        let (v, valid_r, valid_s) = sign_digest_evm(&key, &digest);

        let zero = [0u8; 32];
        let max = [0xffu8; 32];
        let mut n_plus_one = SECP256K1_N;
        n_plus_one[31] += 1;

        // Zero and out-of-range r (>= n).
        assert_eq!(ecrecover(&digest, v, &zero, &valid_s), None);
        assert_eq!(ecrecover(&digest, v, &SECP256K1_N, &valid_s), None);
        assert_eq!(ecrecover(&digest, v, &n_plus_one, &valid_s), None);
        assert_eq!(ecrecover(&digest, v, &max, &valid_s), None);

        // Zero and out-of-range s (>= n).
        assert_eq!(ecrecover(&digest, v, &valid_r, &zero), None);
        assert_eq!(ecrecover(&digest, v, &valid_r, &SECP256K1_N), None);
        assert_eq!(ecrecover(&digest, v, &valid_r, &n_plus_one), None);
        assert_eq!(ecrecover(&digest, v, &valid_r, &max), None);

        // Both invalid.
        assert_eq!(ecrecover(&digest, v, &zero, &zero), None);
        assert_eq!(ecrecover(&digest, v, &max, &max), None);

        // x = 5 has 5^3 + 7 = 132 which is not a quadratic residue mod p on secp256k1,
        // so point decompression fails cleanly without panic.
        let mut non_curve_r = [0u8; 32];
        non_curve_r[31] = 5;
        assert_eq!(ecrecover(&digest, 27, &non_curve_r, &valid_s), None);
        assert_eq!(ecrecover(&digest, 28, &non_curve_r, &valid_s), None);
    }

    #[test]
    fn ecrecover_wrong_digest_and_point_at_infinity() {
        let secret = [0x44u8; 32];
        let key = SigningKey::from_bytes((&secret).into()).expect("valid secret key");
        let expected_addr = address_from_signing_key(&key);
        let digest = keccak256(b"original-digest");
        let (v, r, s) = sign_digest_evm(&key, &digest);

        // For a different digest, ECDSA recovery yields a different address
        // (not the signer's address).
        let mut wrong_digest = digest;
        wrong_digest[0] ^= 0x01;
        let recovered = ecrecover(&wrong_digest, v, &r, &s);
        assert_ne!(recovered, Some(expected_addr));

        // Degenerate digest where s*R == z*G (R = G, s = 1, z = 1):
        // Q = r^-1 * (1*G - 1*G) = O (point at infinity) => must return None.
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(ecrecover(&one, 27, &SECP256K1_GX, &one), None);
    }
}
