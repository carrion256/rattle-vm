//! Reference kernel suite for a Morpho Vault V2-compatible vault.
//!
//! Each module owns one small deterministic state machine operating on
//! explicit kernel storage (`storage_codec`) and abstract host ports
//! (`ports`). Kernel composition stays synchronous; the suite itself performs
//! no NEAR calls, receipts, or promise transfers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

extern crate alloc;

pub mod types;
pub mod u256;
pub mod blue;
pub mod storage_codec;
pub mod crypto;
pub mod abi;
pub mod ports;
pub mod authority;
pub mod timelock;
pub mod gates;
pub mod whitelist_gates;
pub mod adapter;
pub mod share_token;
pub mod caps;
pub mod fees;
pub mod allocation;
pub mod permit;
pub mod erc4626;
pub mod router;
pub mod mock_adapter;
pub mod namespaced_storage;
pub mod transactional_ports;

#[cfg(test)]
extern crate std;
