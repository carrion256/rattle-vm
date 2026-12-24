//! Registry install policy and per-program storage-stake accounting
//! (`docs/design/abi-and-lifecycle.md` §§2.3, 9.6; `docs/design/security-review.md`
//! §§E.4, E.9, J.3, 12).
//!
//! Trusted here: host-side install authorization (owner-only by default, or
//! open-deposit covering NEAR storage rent + balance headroom) and per-program
//! runtime storage-stake bounds enforced before guest `STORAGE_WRITE` effects.

use alloc::vec::Vec;
use vm_interp::abi::HostCode;
use vm_spec::ErrorCode;
use vm_types::{
    AccountIdV1, READ_CONTEXT_FIELD_ACCOUNT_BALANCE, READ_CONTEXT_FIELD_ATTACHED_DEPOSIT,
    READ_CONTEXT_FIELD_CURRENT_ACCOUNT, READ_CONTEXT_FIELD_PREDECESSOR,
    READ_CONTEXT_FIELD_STORAGE_USAGE,
};

use crate::near_host::NearHostBackend;

/// NEAR protocol 88 storage staking price: 10^19 yoctoNEAR per byte (0.00001 NEAR/byte).
pub const NEAR_STORAGE_BYTE_COST_V1: u128 = 10_000_000_000_000_000_000;

/// Conservative per-record NEAR trie overhead in bytes (40 bytes per key/value record).
pub const STORAGE_RECORD_OVERHEAD_BYTES_V1: u64 = 40;

/// Control key length for `0x00 || program_id[32] || subkey`.
const CONTROL_KEY_BYTES: u64 = 34;

/// Encoded byte length of `ProgramStakeRecordV1` (`covered_bytes: u64, used_bytes: u64`).
pub const STAKE_RECORD_ENCODED_LEN: usize = 16;

const POLICY_TAG_OWNER_ONLY: u8 = 0;
const POLICY_TAG_OPEN_DEPOSIT: u8 = 1;
const POLICY_TAG_OPEN_DEPOSIT_WITH_FEE: u8 = 2;

/// Maximum number of ed25519 attester public keys in `AttesterRegistryV1`.
pub const MAX_ATTESTERS_V1: usize = 32;

/// Encoded byte length of `ProgramQuotaV1` (`remaining_calls: u64, expires_at_ns: u64`).
pub const QUOTA_RECORD_ENCODED_LEN: usize = 16;

/// Domain separation prefix for canonical attestation signing preimages.
pub const ATTESTATION_DOMAIN_V1: &[u8] = b"rattle-vm-attest-v1\0";

/// Caller and account context inspected by `__vm_install` and policy updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallCallerContext {
    pub current_account_id: AccountIdV1,
    pub predecessor_account_id: AccountIdV1,
    pub attached_deposit: u128,
    pub storage_usage: u64,
    pub account_balance: u128,
}

impl InstallCallerContext {
    /// Construct an owner-self context for unit/replay callers where the
    /// contract account itself invokes install with zero deposit.
    pub fn self_owner() -> Self {
        let acct = AccountIdV1::from_bytes(b"self.near").unwrap_or_else(|_| AccountIdV1::empty());
        Self {
            current_account_id: acct,
            predecessor_account_id: acct,
            attached_deposit: 0,
            storage_usage: 0,
            account_balance: 0,
        }
    }

    /// Read the authenticated install caller context from the NEAR host backend.
    pub fn from_backend<B: NearHostBackend>(backend: &mut B) -> Result<Self, HostCode> {
        let mask = READ_CONTEXT_FIELD_CURRENT_ACCOUNT
            | READ_CONTEXT_FIELD_PREDECESSOR
            | READ_CONTEXT_FIELD_ATTACHED_DEPOSIT
            | READ_CONTEXT_FIELD_STORAGE_USAGE
            | READ_CONTEXT_FIELD_ACCOUNT_BALANCE;
        let ctx = backend
            .context(mask)
            .map_err(|_| HostCode::InstallRejected)?;
        if ctx.current_account_id.is_empty() || ctx.predecessor_account_id.is_empty() {
            return Err(HostCode::InstallRejected);
        }
        Ok(Self {
            current_account_id: ctx.current_account_id,
            predecessor_account_id: ctx.predecessor_account_id,
            attached_deposit: ctx.attached_deposit,
            storage_usage: ctx.storage_usage,
            account_balance: ctx.account_balance,
        })
    }
}

/// Registry install authorization policy stored at `0x00 || 0xFE || "install_policy"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallPolicyV1 {
    /// Only the designated owner (`None` = `current_account_id`) may install.
    OwnerOnly { owner: Option<AccountIdV1> },
    /// Anyone may install if `attached_deposit` covers storage rent (bytecode +
    /// manifest + stake metadata) and account balance retains `min_balance_buffer`
    /// above total post-install storage stake.
    OpenDeposit {
        storage_byte_cost: u128,
        min_balance_buffer: u128,
    },
    /// Open deposit with an explicit flat protocol fee routed to `treasury`.
    OpenDepositWithFee {
        storage_byte_cost: u128,
        min_balance_buffer: u128,
        protocol_fee_yocto: u128,
        treasury: AccountIdV1,
    },
}

impl Default for InstallPolicyV1 {
    fn default() -> Self {
        Self::OwnerOnly { owner: None }
    }
}

/// Result of an accepted install policy check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallAdmission {
    /// Initial per-program runtime storage-stake budget (`Some` in `OpenDeposit*`
    /// modes, `None` in `OwnerOnly` mode).
    pub runtime_stake: Option<ProgramStakeRecordV1>,
    /// Optional protocol fee transfer `(treasury, amount_yocto)` when
    /// `OpenDepositWithFee` is active and `protocol_fee_yocto > 0`.
    pub protocol_fee_transfer: Option<(AccountIdV1, u128)>,
}

/// Total storage bytes required to persist a program, its manifest, and its
/// stake record under NEAR trie accounting (checked arithmetic).
pub fn required_install_storage_bytes(
    bytecode_len: usize,
    manifest_len: usize,
    include_stake_record: bool,
) -> Result<u64, HostCode> {
    let program_entry = CONTROL_KEY_BYTES
        .checked_add(bytecode_len as u64)
        .and_then(|v| v.checked_add(STORAGE_RECORD_OVERHEAD_BYTES_V1))
        .ok_or(HostCode::InstallRejected)?;
    let manifest_entry = CONTROL_KEY_BYTES
        .checked_add(manifest_len as u64)
        .and_then(|v| v.checked_add(STORAGE_RECORD_OVERHEAD_BYTES_V1))
        .ok_or(HostCode::InstallRejected)?;
    let stake_entry = if include_stake_record {
        CONTROL_KEY_BYTES
            .checked_add(STAKE_RECORD_ENCODED_LEN as u64)
            .and_then(|v| v.checked_add(STORAGE_RECORD_OVERHEAD_BYTES_V1))
            .ok_or(HostCode::InstallRejected)?
    } else {
        0
    };
    program_entry
        .checked_add(manifest_entry)
        .and_then(|v| v.checked_add(stake_entry))
        .ok_or(HostCode::InstallRejected)
}

/// Minimum attached deposit (yoctoNEAR) required to cover install storage rent.
pub fn required_install_deposit(
    bytecode_len: usize,
    manifest_len: usize,
    storage_byte_cost: u128,
) -> Result<u128, HostCode> {
    if storage_byte_cost == 0 {
        return Err(HostCode::InstallRejected);
    }
    let bytes = required_install_storage_bytes(bytecode_len, manifest_len, true)?;
    u128::from(bytes)
        .checked_mul(storage_byte_cost)
        .ok_or(HostCode::InstallRejected)
}

impl InstallPolicyV1 {
    /// True when `caller` is the contract owner under this policy.
    ///
    /// In `OwnerOnly { owner: Some(acct) }`, the owner is `acct`; otherwise the
    /// owner is `caller.current_account_id`.
    pub fn is_owner(&self, caller: &InstallCallerContext) -> bool {
        if caller.predecessor_account_id.is_empty() || caller.current_account_id.is_empty() {
            return false;
        }
        match self {
            Self::OwnerOnly { owner: Some(acct) } => caller.predecessor_account_id == *acct,
            Self::OwnerOnly { owner: None }
            | Self::OpenDeposit { .. }
            | Self::OpenDepositWithFee { .. } => {
                caller.predecessor_account_id == caller.current_account_id
            }
        }
    }

    /// Enforce install authorization, storage-rent deposit coverage, and
    /// post-install balance headroom before any validation or durable write.
    pub fn check_install(
        &self,
        caller: &InstallCallerContext,
        bytecode_len: usize,
        manifest_len: usize,
    ) -> Result<InstallAdmission, HostCode> {
        match *self {
            Self::OwnerOnly { .. } => {
                if !self.is_owner(caller) {
                    return Err(HostCode::InstallRejected);
                }
                Ok(InstallAdmission {
                    runtime_stake: None,
                    protocol_fee_transfer: None,
                })
            }
            Self::OpenDeposit {
                storage_byte_cost,
                min_balance_buffer,
            } => Self::check_open_deposit_inner(
                caller,
                bytecode_len,
                manifest_len,
                storage_byte_cost,
                min_balance_buffer,
                0,
                None,
            ),
            Self::OpenDepositWithFee {
                storage_byte_cost,
                min_balance_buffer,
                protocol_fee_yocto,
                treasury,
            } => {
                if treasury.is_empty() {
                    return Err(HostCode::InstallRejected);
                }
                let transfer = if protocol_fee_yocto > 0 {
                    Some((treasury, protocol_fee_yocto))
                } else {
                    None
                };
                Self::check_open_deposit_inner(
                    caller,
                    bytecode_len,
                    manifest_len,
                    storage_byte_cost,
                    min_balance_buffer,
                    protocol_fee_yocto,
                    transfer,
                )
            }
        }
    }

    fn check_open_deposit_inner(
        caller: &InstallCallerContext,
        bytecode_len: usize,
        manifest_len: usize,
        storage_byte_cost: u128,
        min_balance_buffer: u128,
        protocol_fee_yocto: u128,
        protocol_fee_transfer: Option<(AccountIdV1, u128)>,
    ) -> Result<InstallAdmission, HostCode> {
        if storage_byte_cost == 0 {
            return Err(HostCode::InstallRejected);
        }
        let install_bytes = required_install_storage_bytes(bytecode_len, manifest_len, true)?;
        let install_rent = u128::from(install_bytes)
            .checked_mul(storage_byte_cost)
            .ok_or(HostCode::InstallRejected)?;
        let total_required = install_rent
            .checked_add(protocol_fee_yocto)
            .ok_or(HostCode::InstallRejected)?;
        if caller.attached_deposit < total_required {
            return Err(HostCode::InstallRejected);
        }
        let post_usage = caller
            .storage_usage
            .checked_add(install_bytes)
            .ok_or(HostCode::InstallRejected)?;
        let post_storage_stake = u128::from(post_usage)
            .checked_mul(storage_byte_cost)
            .ok_or(HostCode::InstallRejected)?;
        let required_balance = post_storage_stake
            .checked_add(min_balance_buffer)
            .and_then(|v| v.checked_add(protocol_fee_yocto))
            .ok_or(HostCode::InstallRejected)?;
        if caller.account_balance < required_balance {
            return Err(HostCode::InstallRejected);
        }
        let surplus_deposit = caller.attached_deposit - total_required;
        let covered_bytes_u128 = surplus_deposit / storage_byte_cost;
        let covered_bytes = u64::try_from(covered_bytes_u128).unwrap_or(u64::MAX);
        Ok(InstallAdmission {
            runtime_stake: Some(ProgramStakeRecordV1 {
                covered_bytes,
                used_bytes: 0,
            }),
            protocol_fee_transfer,
        })
    }

    /// Canonical little-endian encoding for `0x00 || 0xFE || "install_policy"`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::OwnerOnly { owner: None } => {
                out.push(POLICY_TAG_OWNER_ONLY);
                out.push(0);
            }
            Self::OwnerOnly { owner: Some(acct) } => {
                out.push(POLICY_TAG_OWNER_ONLY);
                let bytes = acct.as_bytes();
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
            Self::OpenDeposit {
                storage_byte_cost,
                min_balance_buffer,
            } => {
                out.push(POLICY_TAG_OPEN_DEPOSIT);
                out.extend_from_slice(&storage_byte_cost.to_le_bytes());
                out.extend_from_slice(&min_balance_buffer.to_le_bytes());
            }
            Self::OpenDepositWithFee {
                storage_byte_cost,
                min_balance_buffer,
                protocol_fee_yocto,
                treasury,
            } => {
                out.push(POLICY_TAG_OPEN_DEPOSIT_WITH_FEE);
                out.extend_from_slice(&storage_byte_cost.to_le_bytes());
                out.extend_from_slice(&min_balance_buffer.to_le_bytes());
                out.extend_from_slice(&protocol_fee_yocto.to_le_bytes());
                let bytes = treasury.as_bytes();
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
        }
        out
    }

    /// Strict canonical decoder; rejects trailing bytes, zero byte cost, or invalid account IDs.
    pub fn decode(bytes: &[u8]) -> Result<Self, HostCode> {
        let tag = *bytes.first().ok_or(HostCode::BadRequest)?;
        match tag {
            POLICY_TAG_OWNER_ONLY => {
                let len = usize::from(*bytes.get(1).ok_or(HostCode::BadRequest)?);
                if bytes.len() != 2 + len {
                    return Err(HostCode::BadRequest);
                }
                if len == 0 {
                    Ok(Self::OwnerOnly { owner: None })
                } else {
                    let acct = AccountIdV1::from_host_bytes(&bytes[2..2 + len])
                        .map_err(|_| HostCode::BadRequest)?;
                    Ok(Self::OwnerOnly { owner: Some(acct) })
                }
            }
            POLICY_TAG_OPEN_DEPOSIT => {
                if bytes.len() != 1 + 16 + 16 {
                    return Err(HostCode::BadRequest);
                }
                let mut cost_buf = [0u8; 16];
                cost_buf.copy_from_slice(&bytes[1..17]);
                let storage_byte_cost = u128::from_le_bytes(cost_buf);
                if storage_byte_cost == 0 {
                    return Err(HostCode::BadRequest);
                }
                let mut buf = [0u8; 16];
                buf.copy_from_slice(&bytes[17..33]);
                let min_balance_buffer = u128::from_le_bytes(buf);
                Ok(Self::OpenDeposit {
                    storage_byte_cost,
                    min_balance_buffer,
                })
            }
            POLICY_TAG_OPEN_DEPOSIT_WITH_FEE => {
                if bytes.len() < 1 + 16 + 16 + 16 + 1 {
                    return Err(HostCode::BadRequest);
                }
                let mut cost_buf = [0u8; 16];
                cost_buf.copy_from_slice(&bytes[1..17]);
                let storage_byte_cost = u128::from_le_bytes(cost_buf);
                if storage_byte_cost == 0 {
                    return Err(HostCode::BadRequest);
                }
                let mut buf = [0u8; 16];
                buf.copy_from_slice(&bytes[17..33]);
                let min_balance_buffer = u128::from_le_bytes(buf);
                let mut fee_buf = [0u8; 16];
                fee_buf.copy_from_slice(&bytes[33..49]);
                let protocol_fee_yocto = u128::from_le_bytes(fee_buf);
                let len = usize::from(bytes[49]);
                if len == 0 || bytes.len() != 50 + len {
                    return Err(HostCode::BadRequest);
                }
                let treasury = AccountIdV1::from_host_bytes(&bytes[50..50 + len])
                    .map_err(|_| HostCode::BadRequest)?;
                Ok(Self::OpenDepositWithFee {
                    storage_byte_cost,
                    min_balance_buffer,
                    protocol_fee_yocto,
                    treasury,
                })
            }
            _ => Err(HostCode::BadRequest),
        }
    }
}

/// Per-program runtime storage-stake ledger (`0x00 || program_id || 0x03`).
///
/// Enforces that guest `STORAGE_WRITE` growth stays within `covered_bytes`
/// funded by the program's install deposit; `STORAGE_REMOVE` releases `used_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProgramStakeRecordV1 {
    /// Total guest storage bytes covered by the program's funded stake.
    pub covered_bytes: u64,
    /// Guest storage bytes currently charged against `covered_bytes`.
    pub used_bytes: u64,
}

impl ProgramStakeRecordV1 {
    /// Remaining guest storage bytes available before hitting the stake cap.
    pub const fn remaining_bytes(&self) -> u64 {
        self.covered_bytes.saturating_sub(self.used_bytes)
    }

    /// Worst-case byte growth for one guest `STORAGE_WRITE(prefixed_key, value)`.
    pub fn worst_case_write_bytes(
        prefixed_key_len: usize,
        value_len: usize,
    ) -> Result<u64, ErrorCode> {
        (prefixed_key_len as u64)
            .checked_add(value_len as u64)
            .and_then(|v| v.checked_add(STORAGE_RECORD_OVERHEAD_BYTES_V1))
            .ok_or(ErrorCode::StorageFault)
    }

    /// Verify before the host effect that adding `added_bytes` fits `covered_bytes`.
    pub fn check_write_growth(&self, added_bytes: u64) -> Result<(), ErrorCode> {
        let next = self
            .used_bytes
            .checked_add(added_bytes)
            .ok_or(ErrorCode::StorageFault)?;
        if next > self.covered_bytes {
            return Err(ErrorCode::StorageFault);
        }
        Ok(())
    }

    /// Record committed storage growth after `STORAGE_WRITE` succeeds.
    pub fn record_write_delta(&mut self, added_bytes: u64) -> Result<(), ErrorCode> {
        let next = self
            .used_bytes
            .checked_add(added_bytes)
            .ok_or(ErrorCode::StorageFault)?;
        if next > self.covered_bytes {
            return Err(ErrorCode::StorageFault);
        }
        self.used_bytes = next;
        Ok(())
    }

    /// Release storage bytes freed by `STORAGE_REMOVE` or shrinking overwrite.
    pub fn release_removed_bytes(&mut self, freed_bytes: u64) {
        self.used_bytes = self.used_bytes.saturating_sub(freed_bytes);
    }

    /// Canonical 16-byte little-endian encoding.
    pub fn encode(&self) -> [u8; STAKE_RECORD_ENCODED_LEN] {
        let mut out = [0u8; STAKE_RECORD_ENCODED_LEN];
        out[0..8].copy_from_slice(&self.covered_bytes.to_le_bytes());
        out[8..16].copy_from_slice(&self.used_bytes.to_le_bytes());
        out
    }

    /// Strict 16-byte little-endian decoder.
    pub fn decode(bytes: &[u8]) -> Result<Self, HostCode> {
        if bytes.len() != STAKE_RECORD_ENCODED_LEN {
            return Err(HostCode::ProgramMismatch);
        }
        let mut covered = [0u8; 8];
        covered.copy_from_slice(&bytes[0..8]);
        let mut used = [0u8; 8];
        used.copy_from_slice(&bytes[8..16]);
        let covered_bytes = u64::from_le_bytes(covered);
        let used_bytes = u64::from_le_bytes(used);
        if used_bytes > covered_bytes {
            return Err(HostCode::ProgramMismatch);
        }
        Ok(Self {
            covered_bytes,
            used_bytes,
        })
    }
}

/// On-chain ed25519 attester public-key set (`0x00 || 0xFE || "attesters"`).
///
/// Keys are stored sorted strictly ascending and unique, capped at
/// [`MAX_ATTESTERS_V1`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AttesterRegistryV1 {
    pub pubkeys: Vec<[u8; 32]>,
}

impl AttesterRegistryV1 {
    /// Validate and construct a canonical sorted, unique attester set.
    pub fn new(pubkeys: Vec<[u8; 32]>) -> Result<Self, HostCode> {
        if pubkeys.len() > MAX_ATTESTERS_V1 {
            return Err(HostCode::BadRequest);
        }
        for pair in pubkeys.windows(2) {
            if pair[0] >= pair[1] {
                return Err(HostCode::BadRequest);
            }
        }
        Ok(Self { pubkeys })
    }

    /// True if `pubkey` is registered as an authorized attester.
    pub fn contains(&self, pubkey: &[u8; 32]) -> bool {
        self.pubkeys.binary_search(pubkey).is_ok()
    }

    /// Build the canonical domain-separated signing preimage for
    /// `(bytecode_hash, manifest_bytes)`.
    pub fn attestation_preimage(bytecode_hash: &[u8; 32], manifest_bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ATTESTATION_DOMAIN_V1.len() + 32 + manifest_bytes.len());
        out.extend_from_slice(ATTESTATION_DOMAIN_V1);
        out.extend_from_slice(bytecode_hash);
        out.extend_from_slice(manifest_bytes);
        out
    }

    /// Canonical little-endian encoding: `version(1) || count(u16) || pubkeys`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.pubkeys.len() * 32);
        out.push(1u8);
        out.extend_from_slice(&(self.pubkeys.len() as u16).to_le_bytes());
        for key in &self.pubkeys {
            out.extend_from_slice(key);
        }
        out
    }

    /// Strict canonical decoder; rejects wrong version, oversize, unsorted,
    /// duplicate, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, HostCode> {
        if bytes.len() < 3 || bytes[0] != 1u8 {
            return Err(HostCode::BadRequest);
        }
        let count = usize::from(u16::from_le_bytes([bytes[1], bytes[2]]));
        if count > MAX_ATTESTERS_V1 || bytes.len() != 3 + count * 32 {
            return Err(HostCode::BadRequest);
        }
        let mut pubkeys = Vec::with_capacity(count);
        for chunk in bytes[3..].as_chunks::<32>().0 {
            pubkeys.push(*chunk);
        }
        Self::new(pubkeys)
    }
}

/// Per-program subscription / call-quota record (`0x00 || program_id || 0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramQuotaV1 {
    pub remaining_calls: u64,
    /// Expiration timestamp in nanoseconds (`0` = no expiry).
    pub expires_at_ns: u64,
}

impl ProgramQuotaV1 {
    /// Enforce quota + expiry and decrement `remaining_calls` by 1.
    pub fn consume_call(&mut self, now_ns: u64) -> Result<(), HostCode> {
        if self.expires_at_ns != 0 && now_ns >= self.expires_at_ns {
            return Err(HostCode::InstallRejected);
        }
        let next = self
            .remaining_calls
            .checked_sub(1)
            .ok_or(HostCode::InstallRejected)?;
        self.remaining_calls = next;
        Ok(())
    }

    pub fn encode(&self) -> [u8; QUOTA_RECORD_ENCODED_LEN] {
        let mut out = [0u8; QUOTA_RECORD_ENCODED_LEN];
        out[0..8].copy_from_slice(&self.remaining_calls.to_le_bytes());
        out[8..16].copy_from_slice(&self.expires_at_ns.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, HostCode> {
        if bytes.len() != QUOTA_RECORD_ENCODED_LEN {
            return Err(HostCode::ProgramMismatch);
        }
        let mut rem_buf = [0u8; 8];
        rem_buf.copy_from_slice(&bytes[0..8]);
        let mut exp_buf = [0u8; 8];
        exp_buf.copy_from_slice(&bytes[8..16]);
        Ok(Self {
            remaining_calls: u64::from_le_bytes(rem_buf),
            expires_at_ns: u64::from_le_bytes(exp_buf),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(
        predecessor: &[u8],
        deposit: u128,
        usage: u64,
        balance: u128,
    ) -> InstallCallerContext {
        InstallCallerContext {
            current_account_id: AccountIdV1::from_bytes(b"registry.near").expect("registry"),
            predecessor_account_id: AccountIdV1::from_bytes(predecessor).expect("pred"),
            attached_deposit: deposit,
            storage_usage: usage,
            account_balance: balance,
        }
    }

    #[test]
    fn owner_only_policy_defaults_to_contract_self_and_blocks_others() {
        let policy = InstallPolicyV1::default();
        assert_eq!(policy, InstallPolicyV1::OwnerOnly { owner: None });
        assert_eq!(
            policy.check_install(&caller(b"registry.near", 0, 0, 0), 220, 180),
            Ok(InstallAdmission {
                runtime_stake: None,
                protocol_fee_transfer: None,
            })
        );
        assert_eq!(
            policy.check_install(
                &caller(b"attacker.near", u128::MAX / 2, 0, u128::MAX),
                220,
                180
            ),
            Err(HostCode::InstallRejected)
        );

        let named = InstallPolicyV1::OwnerOnly {
            owner: Some(AccountIdV1::from_bytes(b"admin.near").expect("admin")),
        };
        assert!(named
            .check_install(&caller(b"admin.near", 0, 0, 0), 220, 180)
            .is_ok());
        assert_eq!(
            named.check_install(&caller(b"registry.near", 0, 0, 0), 220, 180),
            Err(HostCode::InstallRejected)
        );
    }

    #[test]
    fn open_deposit_enforces_exact_rent_balance_buffer_and_computes_surplus_stake() {
        let policy = InstallPolicyV1::OpenDeposit {
            storage_byte_cost: NEAR_STORAGE_BYTE_COST_V1,
            min_balance_buffer: 1_000 * NEAR_STORAGE_BYTE_COST_V1,
        };
        let min_dep = required_install_deposit(220, 180, NEAR_STORAGE_BYTE_COST_V1).expect("dep");
        let install_bytes = required_install_storage_bytes(220, 180, true).expect("bytes");
        let exact_balance = u128::from(install_bytes + 1_000) * NEAR_STORAGE_BYTE_COST_V1;

        // 1 yocto short of rent -> rejected.
        assert_eq!(
            policy.check_install(
                &caller(b"alice.near", min_dep - 1, 0, exact_balance),
                220,
                180
            ),
            Err(HostCode::InstallRejected)
        );
        // Sufficient deposit, but account balance 1 yocto below buffer -> rejected.
        assert_eq!(
            policy.check_install(
                &caller(b"alice.near", min_dep, 0, exact_balance - 1),
                220,
                180
            ),
            Err(HostCode::InstallRejected)
        );
        // Exact deposit + surplus for 256 bytes of guest storage -> accepted with covered_bytes = 256.
        let extra = 256 * NEAR_STORAGE_BYTE_COST_V1;
        let admitted = policy
            .check_install(
                &caller(b"alice.near", min_dep + extra, 0, exact_balance + extra),
                220,
                180,
            )
            .expect("admitted");
        assert_eq!(
            admitted.runtime_stake,
            Some(ProgramStakeRecordV1 {
                covered_bytes: 256,
                used_bytes: 0,
            })
        );
    }

    #[test]
    fn policy_and_stake_encodings_roundtrip_and_reject_malformed() {
        for policy in [
            InstallPolicyV1::OwnerOnly { owner: None },
            InstallPolicyV1::OwnerOnly {
                owner: Some(AccountIdV1::from_bytes(b"owner.near").expect("owner")),
            },
            InstallPolicyV1::OpenDeposit {
                storage_byte_cost: NEAR_STORAGE_BYTE_COST_V1,
                min_balance_buffer: 42,
            },
        ] {
            let encoded = policy.encode();
            assert_eq!(InstallPolicyV1::decode(&encoded), Ok(policy));
            let mut trailing = encoded.clone();
            trailing.push(0);
            assert_eq!(
                InstallPolicyV1::decode(&trailing),
                Err(HostCode::BadRequest)
            );
        }
        assert_eq!(InstallPolicyV1::decode(&[]), Err(HostCode::BadRequest));
        let zero_cost = InstallPolicyV1::OpenDeposit {
            storage_byte_cost: 0,
            min_balance_buffer: 0,
        }
        .encode();
        assert_eq!(
            InstallPolicyV1::decode(&zero_cost),
            Err(HostCode::BadRequest)
        );

        let mut stake = ProgramStakeRecordV1 {
            covered_bytes: 200,
            used_bytes: 50,
        };
        assert_eq!(stake.remaining_bytes(), 150);
        assert_eq!(stake.check_write_growth(150), Ok(()));
        assert_eq!(stake.check_write_growth(151), Err(ErrorCode::StorageFault));
        assert_eq!(stake.record_write_delta(150), Ok(()));
        assert_eq!(stake.remaining_bytes(), 0);
        stake.release_removed_bytes(70);
        assert_eq!(stake.used_bytes, 130);
        let enc = stake.encode();
        assert_eq!(ProgramStakeRecordV1::decode(&enc), Ok(stake));
        let invalid = ProgramStakeRecordV1 {
            covered_bytes: 10,
            used_bytes: 20,
        }
        .encode();
        assert_eq!(
            ProgramStakeRecordV1::decode(&invalid),
            Err(HostCode::ProgramMismatch)
        );
    }

    #[test]
    fn open_deposit_with_fee_enforces_fee_plus_rent_and_routes_treasury() {
        let treasury = AccountIdV1::from_bytes(b"treasury.near").expect("treasury");
        let policy = InstallPolicyV1::OpenDepositWithFee {
            storage_byte_cost: NEAR_STORAGE_BYTE_COST_V1,
            min_balance_buffer: 1_000,
            protocol_fee_yocto: 500_000,
            treasury,
        };
        let encoded = policy.encode();
        assert_eq!(InstallPolicyV1::decode(&encoded), Ok(policy));

        let rent = required_install_deposit(128, 64, NEAR_STORAGE_BYTE_COST_V1).expect("rent");
        let mut caller = InstallCallerContext::self_owner();
        caller.predecessor_account_id = AccountIdV1::from_bytes(b"alice.near").expect("alice");
        caller.attached_deposit = rent + 500_000 - 1;
        caller.account_balance = rent + 500_000 + 1_000;
        // Negative control: 1 yocto short of rent + fee is rejected.
        assert_eq!(
            policy.check_install(&caller, 128, 64),
            Err(HostCode::InstallRejected)
        );

        // Positive control: exact rent + fee + 10 bytes surplus succeeds and routes fee.
        caller.attached_deposit = rent + 500_000 + 10 * NEAR_STORAGE_BYTE_COST_V1;
        let admission = policy
            .check_install(&caller, 128, 64)
            .expect("funded install");
        assert_eq!(admission.protocol_fee_transfer, Some((treasury, 500_000)));
        assert_eq!(
            admission.runtime_stake,
            Some(ProgramStakeRecordV1 {
                covered_bytes: 10,
                used_bytes: 0
            })
        );
    }

    #[test]
    fn attester_registry_and_program_quota_enforce_invariants() {
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let reg = AttesterRegistryV1::new(alloc::vec![k1, k2]).expect("sorted unique");
        assert!(reg.contains(&k1));
        assert!(reg.contains(&k2));
        assert!(!reg.contains(&[0x33u8; 32]));
        assert_eq!(AttesterRegistryV1::decode(&reg.encode()), Ok(reg));

        // Negative controls: unsorted and duplicate keys rejected.
        assert_eq!(
            AttesterRegistryV1::new(alloc::vec![k2, k1]),
            Err(HostCode::BadRequest)
        );
        assert_eq!(
            AttesterRegistryV1::new(alloc::vec![k1, k1]),
            Err(HostCode::BadRequest)
        );

        let preimage = AttesterRegistryV1::attestation_preimage(&[0xAAu8; 32], b"manifest");
        assert!(preimage.starts_with(ATTESTATION_DOMAIN_V1));
        assert_eq!(preimage.len(), ATTESTATION_DOMAIN_V1.len() + 32 + 8);

        let mut quota = ProgramQuotaV1 {
            remaining_calls: 1,
            expires_at_ns: 1_000,
        };
        assert_eq!(ProgramQuotaV1::decode(&quota.encode()), Ok(quota));
        // Negative control: expired timestamp rejected without decrementing.
        assert_eq!(quota.consume_call(1_000), Err(HostCode::InstallRejected));
        assert_eq!(quota.remaining_calls, 1);
        // Positive control: before expiry succeeds and decrements.
        assert_eq!(quota.consume_call(999), Ok(()));
        assert_eq!(quota.remaining_calls, 0);
        // Negative control: exhausted quota rejected.
        assert_eq!(quota.consume_call(999), Err(HostCode::InstallRejected));
    }
}
