//! Test keys only: fixed nonce for deterministic fixture signatures.
use rattle_morpho_v2::{
    crypto::{ecrecover, keccak256},
    types::{Address, Bytes32},
    u256::U256,
};
/// secp256k1 curve order `n`.
const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// secp256k1 generator `G.x` (even `G.y`, so `k = 1` has `v = 27`).
const SECP256K1_GX: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

pub(super) fn secp_n() -> U256 {
    U256::from_be_bytes(SECP256K1_N)
}

fn mod_n(x: U256) -> U256 {
    let n = secp_n();
    if x >= n {
        x.checked_sub(n).expect("x >= n")
    } else {
        x
    }
}

fn add_mod_n(a: U256, b: U256) -> U256 {
    let n = secp_n();
    let a = mod_n(a);
    let b = mod_n(b);
    let gap = n.checked_sub(b).expect("b < n");
    if a >= gap {
        a.checked_sub(gap).expect("a >= n - b")
    } else {
        a.checked_add(b).expect("a + b < n")
    }
}

fn mul_mod_n(a: U256, b: U256) -> U256 {
    let mut acc = U256::ZERO;
    let mut base = mod_n(a);
    let bytes = b.to_be_bytes();
    for &byte in bytes.iter().rev() {
        for bit in 0..8 {
            if (byte >> bit) & 1 == 1 {
                acc = add_mod_n(acc, base);
            }
            base = add_mod_n(base, base);
        }
    }
    acc
}

/// Deterministic real secp256k1 signature with `k = 1` (`R = G`, `r = G.x`, `v = 27`,
/// `s = (z + r * d) mod n`). Verifies directly under `k256` in `ecrecover`.
pub(super) fn sign_digest_evm(privkey: U256, digest: &Bytes32) -> (u8, Bytes32, Bytes32) {
    let r = U256::from_be_bytes(SECP256K1_GX);
    let z = mod_n(U256::from_be_bytes(*digest));
    let rd = mul_mod_n(r, mod_n(privkey));
    let s = add_mod_n(z, rd);
    assert!(!s.is_zero(), "degenerate s == 0");
    (27, SECP256K1_GX, s.to_be_bytes())
}

/// Derives the exact Ethereum address of `privkey` via `ecrecover` over a fixed prehash.
pub(super) fn address_for_privkey(privkey: U256) -> Address {
    let probe = keccak256(b"rattle-morpho-v2:addr-probe");
    let (v, r, s) = sign_digest_evm(privkey, &probe);
    ecrecover(&probe, v, &r, &s).expect("valid secp256k1 key recovers address")
}

pub(super) fn permit_digest_for(
    owner: Address,
    spender: Address,
    value: U256,
    nonce: U256,
    deadline: U256,
    chain_id: U256,
    contract: Address,
) -> Bytes32 {
    let dom = rattle_morpho_v2::permit::domain_separator(chain_id, contract);
    let sh = rattle_morpho_v2::permit::permit_struct_hash(owner, spender, value, nonce, deadline)
        .expect("struct hash");
    rattle_morpho_v2::permit::permit_digest(&dom, &sh)
}
