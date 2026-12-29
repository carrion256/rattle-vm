//! Reference kernel suite for a Morpho Vault V2-compatible vault.
//!
//! Each module owns one small deterministic state machine operating on
//! explicit kernel storage (`storage_codec`) and abstract host ports
//! (`ports`). Kernel composition stays synchronous; the suite itself performs
//! no NEAR calls, receipts, or promise transfers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]

extern crate alloc;

pub mod abi;
pub mod adapter;
pub mod allocation;
pub mod authority;
pub mod blue;
pub mod caps;
pub mod crypto;
pub mod erc4626;
pub mod fees;
pub mod gates;
pub mod kernels;
pub mod mock_adapter;
pub mod namespaced_storage;
pub mod permit;
pub mod ports;
pub mod router;
pub mod share_token;
pub mod storage_codec;
pub mod timelock;
pub mod transactional_ports;
pub mod types;
pub mod u256;
pub mod whitelist_gates;

#[cfg(test)]
extern crate std;
