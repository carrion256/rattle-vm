use crate::crypto::PrecompilePort;
use crate::types::{Address, Bytes32};
use crate::u256::U256;

const PREFIX: [u8; 2] = [0x19, 0x01];

pub fn domain_separator<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    domain_typehash: &Bytes32,
    chain_id: U256,
    verifying_contract: Address,
) -> Bytes32 {
    let mut payload = [0u8; 96];
    payload[0..32].copy_from_slice(domain_typehash);
    payload[32..64].copy_from_slice(&chain_id.to_be_bytes());
    payload[76..96].copy_from_slice(&verifying_contract);
    precompile.keccak256(&payload)
}

pub fn digest<P: PrecompilePort + ?Sized>(
    precompile: &mut P,
    domain_separator: &Bytes32,
    struct_hash: &Bytes32,
) -> Bytes32 {
    let mut payload = [0u8; 66];
    payload[0..2].copy_from_slice(&PREFIX);
    payload[2..34].copy_from_slice(domain_separator);
    payload[34..66].copy_from_slice(struct_hash);
    precompile.keccak256(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{encode_arguments, AbiArg};
    use crate::crypto::{keccak256, SoftwarePrecompile};

    #[test]
    fn domain_and_digest_match_canonical_encoding() {
        let typehash = [0x11; 32];
        let chain_id = U256::from_u64(42);
        let contract = [0x22; 20];
        let expected_domain = keccak256(
            &encode_arguments(&[
                AbiArg::Bytes32(typehash),
                AbiArg::Uint(chain_id),
                AbiArg::Address(contract),
            ])
            .unwrap(),
        );
        let domain = domain_separator(&mut SoftwarePrecompile, &typehash, chain_id, contract);
        assert_eq!(domain, expected_domain);

        let struct_hash = [0x33; 32];
        let mut payload = [0u8; 66];
        payload[0..2].copy_from_slice(&PREFIX);
        payload[2..34].copy_from_slice(&domain);
        payload[34..66].copy_from_slice(&struct_hash);
        assert_eq!(
            digest(&mut SoftwarePrecompile, &domain, &struct_hash),
            keccak256(&payload)
        );
    }
}
