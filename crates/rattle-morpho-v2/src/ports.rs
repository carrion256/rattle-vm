//! Abstract host port traits and deterministic in-memory asset mock for the
//! Morpho Vault V2 kernel suite.
//!
//! # Trust boundary
//!
//! Kernels in `rattle-morpho-v2` perform no direct host I/O, external contract
//! calls, or token transfers. Every interaction with the underlying ERC-20
//! asset, allocation adapters, adapter registry, and cryptographic precompiles
//! crosses one of the synchronous traits in this module:
//!
//! - [`AssetPort`] — underlying ERC-20 custody (`decimals`, `balance_of`,
//!   `transfer`, `transfer_from`).
//! - [`AdapterPort`] — synchronous adapter `allocate`, `deallocate`, and
//!   `real_assets` queries returning [`AllocationResultV1`].
//! - [`AdapterRegistryPort`] — adapter allowlist membership check.
//! - [`PrecompilePort`] — re-exported from [`crate::crypto`] for `keccak256`
//!   and `ecrecover`.
//!
//! [`MemoryAssetPort`] provides a deterministic, `no_std + alloc`, panic-free
//! in-memory implementation of [`AssetPort`] for reference execution and tests.
//! Following Solmate/Morpho ERC-20 conventions, zero-amount transfers are valid
//! and `[0u8; 20]` is treated as an ordinary address by the mock (kernel-level
//! `ZeroAddress` guards belong in the vault kernels themselves).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

pub use crate::crypto::PrecompilePort;
use crate::types::{ensure, Address, Bytes32, VaultError, VaultResult};
use crate::u256::{I256, U256};

/// Result returned by [`AdapterPort::allocate`] and [`AdapterPort::deallocate`].
///
/// Mirrors Morpho Vault V2's `(bytes32[] ids, int256 change)` return tuple:
/// `ids` identifies every cap id affected by the operation and `change` is the
/// signed asset allocation delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationResultV1 {
    pub ids: Vec<Bytes32>,
    pub change: I256,
}

/// Abstract port for the vault's underlying ERC-20 asset token.
pub trait AssetPort {
    /// Returns the token's decimal precision (e.g. `6` for USDC, `18` for WETH).
    fn decimals(&self) -> u8;

    /// Returns the current token balance held by `account`.
    fn balance_of(&mut self, account: Address) -> VaultResult<U256>;

    /// Transfers `amount` tokens from `from` to `to`.
    fn transfer(&mut self, from: Address, to: Address, amount: U256) -> VaultResult<()>;

    /// Transfers `amount` tokens from `from` to `to` using `spender`'s allowance.
    fn transfer_from(
        &mut self,
        spender: Address,
        from: Address,
        to: Address,
        amount: U256,
    ) -> VaultResult<()>;
}

/// Abstract port for Morpho Vault V2 allocation adapters.
pub trait AdapterPort {
    /// Allocates `assets` into `adapter` with opaque `data`, originating
    /// `selector`, and `sender`.
    fn allocate(
        &mut self,
        adapter: Address,
        data: &[u8],
        assets: U256,
        selector: [u8; 4],
        sender: Address,
    ) -> VaultResult<AllocationResultV1>;

    /// Deallocates `assets` from `adapter` with opaque `data`, originating
    /// `selector`, and `sender`.
    fn deallocate(
        &mut self,
        adapter: Address,
        data: &[u8],
        assets: U256,
        selector: [u8; 4],
        sender: Address,
    ) -> VaultResult<AllocationResultV1>;

    /// Queries the current underlying asset value held by `adapter`.
    fn real_assets(&self, adapter: Address) -> VaultResult<U256>;
}

/// Abstract port for checking whether an adapter is registered in the
/// configured adapter registry.
pub trait AdapterRegistryPort {
    /// Returns `true` if `adapter` is present in the registry.
    fn is_in_registry(&self, adapter: Address) -> bool;
}

/// Deterministic in-memory ERC-20 implementation of [`AssetPort`].
///
/// Backed by [`BTreeMap`] for deterministic iteration and canonical equality
/// (zero balances and zero allowances are omitted from the maps). All state
/// transitions validate preconditions before mutating so failed calls leave
/// balances, allowances, and `total_supply` unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryAssetPort {
    decimals: u8,
    balances: BTreeMap<Address, U256>,
    allowances: BTreeMap<(Address, Address), U256>,
    total_supply: U256,
}

impl MemoryAssetPort {
    /// Creates an empty in-memory asset token with `decimals` decimal places.
    pub fn new(decimals: u8) -> Self {
        Self {
            decimals,
            balances: BTreeMap::new(),
            allowances: BTreeMap::new(),
            total_supply: U256::ZERO,
        }
    }

    /// Mints `amount` new tokens to `to`, updating `total_supply`.
    ///
    /// Fails with [`VaultError::ArithmeticOverflow`] without mutating state if
    /// `total_supply + amount` or `balance(to) + amount` exceeds `U256::MAX`.
    pub fn mint(&mut self, to: Address, amount: U256) -> VaultResult<()> {
        let new_supply = self.total_supply.checked_add(amount)?;
        let new_balance = self.raw_balance(to).checked_add(amount)?;
        self.total_supply = new_supply;
        self.set_balance(to, new_balance);
        Ok(())
    }

    /// Sets `spender`'s allowance to spend `owner`'s tokens to `amount`.
    ///
    /// Setting `U256::MAX` grants an infinite allowance that is not decremented
    /// by [`AssetPort::transfer_from`].
    pub fn set_allowance(&mut self, owner: Address, spender: Address, amount: U256) {
        if amount.is_zero() {
            self.allowances.remove(&(owner, spender));
        } else {
            self.allowances.insert((owner, spender), amount);
        }
    }

    /// Returns the remaining allowance granted by `owner` to `spender`.
    pub fn allowance(&self, owner: Address, spender: Address) -> U256 {
        self.allowances
            .get(&(owner, spender))
            .copied()
            .unwrap_or(U256::ZERO)
    }

    /// Returns the total minted supply.
    pub fn total_supply(&self) -> U256 {
        self.total_supply
    }

    /// Returns `account`'s balance directly without requiring `&mut self`.
    pub fn raw_balance(&self, account: Address) -> U256 {
        self.balances.get(&account).copied().unwrap_or(U256::ZERO)
    }

    fn set_balance(&mut self, account: Address, balance: U256) {
        if balance.is_zero() {
            self.balances.remove(&account);
        } else {
            self.balances.insert(account, balance);
        }
    }

    fn apply_transfer(&mut self, from: Address, to: Address, amount: U256) -> VaultResult<()> {
        let from_balance = self.raw_balance(from);
        ensure(from_balance >= amount, VaultError::InsufficientBalance)?;
        if amount.is_zero() || from == to {
            return Ok(());
        }
        let new_from = from_balance.checked_sub(amount)?;
        let new_to = self.raw_balance(to).checked_add(amount)?;
        self.set_balance(from, new_from);
        self.set_balance(to, new_to);
        Ok(())
    }
}

impl AssetPort for MemoryAssetPort {
    fn decimals(&self) -> u8 {
        self.decimals
    }

    fn balance_of(&mut self, account: Address) -> VaultResult<U256> {
        Ok(self.raw_balance(account))
    }

    fn transfer(&mut self, from: Address, to: Address, amount: U256) -> VaultResult<()> {
        self.apply_transfer(from, to, amount)
    }

    fn transfer_from(
        &mut self,
        spender: Address,
        from: Address,
        to: Address,
        amount: U256,
    ) -> VaultResult<()> {
        let current_allowance = self.allowance(from, spender);
        let new_allowance = if current_allowance == U256::MAX {
            U256::MAX
        } else {
            ensure(
                current_allowance >= amount,
                VaultError::InsufficientAllowance,
            )?;
            current_allowance.checked_sub(amount)?
        };

        self.apply_transfer(from, to, amount)?;

        if current_allowance != U256::MAX && !amount.is_zero() {
            self.set_allowance(from, spender, new_allowance);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SoftwarePrecompile;
    use crate::types::Bytes;
    use alloc::collections::BTreeSet;
    use alloc::vec;

    const ALICE: Address = [0x01; 20];
    const BOB: Address = [0x02; 20];
    const CAROL: Address = [0x03; 20];
    const VAULT: Address = [0x10; 20];
    const ADAPTER_A: Address = [0xA1; 20];
    const ADAPTER_B: Address = [0xA2; 20];

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    #[derive(Debug, Default)]
    struct MockAdapterHost {
        registered: BTreeSet<Address>,
        real: BTreeMap<Address, U256>,
        last_call: Option<(Address, Bytes, [u8; 4], Address)>,
    }

    impl MockAdapterHost {
        fn register(&mut self, adapter: Address) {
            self.registered.insert(adapter);
        }
    }

    impl AdapterRegistryPort for MockAdapterHost {
        fn is_in_registry(&self, adapter: Address) -> bool {
            self.registered.contains(&adapter)
        }
    }

    impl AdapterPort for MockAdapterHost {
        fn allocate(
            &mut self,
            adapter: Address,
            data: &[u8],
            assets: U256,
            selector: [u8; 4],
            sender: Address,
        ) -> VaultResult<AllocationResultV1> {
            ensure(
                self.is_in_registry(adapter),
                VaultError::NotInAdapterRegistry,
            )?;
            let current = self.real.get(&adapter).copied().unwrap_or(U256::ZERO);
            let updated = current.checked_add(assets)?;
            self.real.insert(adapter, updated);
            self.last_call = Some((adapter, data.to_vec(), selector, sender));
            Ok(AllocationResultV1 {
                ids: vec![[adapter[0]; 32]],
                change: I256::from_u256(assets),
            })
        }

        fn deallocate(
            &mut self,
            adapter: Address,
            data: &[u8],
            assets: U256,
            selector: [u8; 4],
            sender: Address,
        ) -> VaultResult<AllocationResultV1> {
            ensure(
                self.is_in_registry(adapter),
                VaultError::NotInAdapterRegistry,
            )?;
            let current = self.real.get(&adapter).copied().unwrap_or(U256::ZERO);
            ensure(current >= assets, VaultError::AdapterFailure)?;
            let updated = current.checked_sub(assets)?;
            self.real.insert(adapter, updated);
            self.last_call = Some((adapter, data.to_vec(), selector, sender));
            Ok(AllocationResultV1 {
                ids: vec![[adapter[0]; 32]],
                change: I256::from_parts(true, assets),
            })
        }

        fn real_assets(&self, adapter: Address) -> VaultResult<U256> {
            ensure(self.is_in_registry(adapter), VaultError::NotAdapter)?;
            Ok(self.real.get(&adapter).copied().unwrap_or(U256::ZERO))
        }
    }

    #[test]
    fn new_decimals_mint_balance_and_total_supply() {
        let mut token = MemoryAssetPort::new(6);
        assert_eq!(token.decimals(), 6);
        assert_eq!(token.total_supply(), U256::ZERO);
        assert_eq!(token.raw_balance(ALICE), U256::ZERO);
        assert_eq!(token.balance_of(ALICE), Ok(U256::ZERO));

        token.mint(ALICE, u(1_000)).unwrap();
        token.mint(BOB, u(2_500)).unwrap();
        token.mint(ALICE, u(500)).unwrap();

        assert_eq!(token.raw_balance(ALICE), u(1_500));
        assert_eq!(token.balance_of(ALICE), Ok(u(1_500)));
        assert_eq!(token.raw_balance(BOB), u(2_500));
        assert_eq!(token.balance_of(BOB), Ok(u(2_500)));
        assert_eq!(token.raw_balance(CAROL), U256::ZERO);
        assert_eq!(token.total_supply(), u(4_000));
    }

    #[test]
    fn transfer_success_insufficient_and_self_transfer() {
        let mut token = MemoryAssetPort::new(18);
        token.mint(ALICE, u(1_000)).unwrap();

        // Standard transfer preserves total_supply and moves balance.
        token.transfer(ALICE, BOB, u(400)).unwrap();
        assert_eq!(token.raw_balance(ALICE), u(600));
        assert_eq!(token.raw_balance(BOB), u(400));
        assert_eq!(token.total_supply(), u(1_000));

        // Insufficient balance rejects without mutating balances.
        assert_eq!(
            token.transfer(ALICE, BOB, u(601)),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(token.raw_balance(ALICE), u(600));
        assert_eq!(token.raw_balance(BOB), u(400));

        // Exact-balance transfer clears sender cleanly.
        token.transfer(ALICE, BOB, u(600)).unwrap();
        assert_eq!(token.raw_balance(ALICE), U256::ZERO);
        assert_eq!(token.raw_balance(BOB), u(1_000));

        // Self-transfer within balance is a no-op; exceeding balance fails.
        token.transfer(BOB, BOB, u(1_000)).unwrap();
        assert_eq!(token.raw_balance(BOB), u(1_000));
        assert_eq!(
            token.transfer(BOB, BOB, u(1_001)),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(token.raw_balance(BOB), u(1_000));

        // Self-transfer at U256::MAX does not overflow or panic.
        let mut max_token = MemoryAssetPort::new(18);
        max_token.mint(ALICE, U256::MAX).unwrap();
        max_token.transfer(ALICE, ALICE, U256::MAX).unwrap();
        assert_eq!(max_token.raw_balance(ALICE), U256::MAX);
        assert_eq!(max_token.total_supply(), U256::MAX);
    }

    #[test]
    fn transfer_from_decrements_allowance_and_is_atomic_on_error() {
        let mut token = MemoryAssetPort::new(18);
        token.mint(ALICE, u(500)).unwrap();
        token.set_allowance(ALICE, VAULT, u(300));
        assert_eq!(token.allowance(ALICE, VAULT), u(300));

        // Partial spend decrements allowance and transfers tokens.
        token.transfer_from(VAULT, ALICE, BOB, u(120)).unwrap();
        assert_eq!(token.allowance(ALICE, VAULT), u(180));
        assert_eq!(token.raw_balance(ALICE), u(380));
        assert_eq!(token.raw_balance(BOB), u(120));

        // Exceeding remaining allowance fails with InsufficientAllowance and no mutation.
        assert_eq!(
            token.transfer_from(VAULT, ALICE, BOB, u(181)),
            Err(VaultError::InsufficientAllowance)
        );
        assert_eq!(token.allowance(ALICE, VAULT), u(180));
        assert_eq!(token.raw_balance(ALICE), u(380));
        assert_eq!(token.raw_balance(BOB), u(120));

        // Allowance sufficient, balance insufficient: fails with InsufficientBalance
        // and leaves allowance untouched.
        token.set_allowance(ALICE, VAULT, u(1_000));
        assert_eq!(
            token.transfer_from(VAULT, ALICE, BOB, u(400)),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(token.allowance(ALICE, VAULT), u(1_000));
        assert_eq!(token.raw_balance(ALICE), u(380));
        assert_eq!(token.raw_balance(BOB), u(120));

        // Spending exact remaining allowance clears it to zero.
        token.set_allowance(ALICE, VAULT, u(380));
        token.transfer_from(VAULT, ALICE, BOB, u(380)).unwrap();
        assert_eq!(token.allowance(ALICE, VAULT), U256::ZERO);
        assert_eq!(token.raw_balance(ALICE), U256::ZERO);
        assert_eq!(token.raw_balance(BOB), u(500));
    }

    #[test]
    fn transfer_from_infinite_allowance_does_not_decrement() {
        let mut token = MemoryAssetPort::new(6);
        token.mint(ALICE, u(1_000)).unwrap();
        token.set_allowance(ALICE, VAULT, U256::MAX);

        token.transfer_from(VAULT, ALICE, BOB, u(250)).unwrap();
        assert_eq!(token.allowance(ALICE, VAULT), U256::MAX);
        assert_eq!(token.raw_balance(ALICE), u(750));
        assert_eq!(token.raw_balance(BOB), u(250));

        token.transfer_from(VAULT, ALICE, CAROL, u(750)).unwrap();
        assert_eq!(token.allowance(ALICE, VAULT), U256::MAX);
        assert_eq!(token.raw_balance(ALICE), U256::ZERO);
        assert_eq!(token.raw_balance(CAROL), u(750));

        // Still checks balance even with infinite allowance.
        assert_eq!(
            token.transfer_from(VAULT, ALICE, BOB, U256::ONE),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(token.allowance(ALICE, VAULT), U256::MAX);
    }

    #[test]
    fn zero_amount_operations_succeed_without_mutation() {
        let mut token = MemoryAssetPort::new(18);
        let initial = token.clone();

        // Zero mint is a valid no-op.
        token.mint(ALICE, U256::ZERO).unwrap();
        assert_eq!(token, initial);

        // Zero transfer between zero-balance accounts succeeds.
        token.transfer(ALICE, BOB, U256::ZERO).unwrap();
        token.transfer(ALICE, ALICE, U256::ZERO).unwrap();
        assert_eq!(token, initial);

        // Zero transfer_from succeeds even with zero allowance and zero balance.
        token.transfer_from(VAULT, ALICE, BOB, U256::ZERO).unwrap();
        assert_eq!(token, initial);

        // Zero transfer_from with non-zero finite allowance leaves allowance unchanged.
        token.set_allowance(ALICE, VAULT, u(50));
        token.transfer_from(VAULT, ALICE, BOB, U256::ZERO).unwrap();
        assert_eq!(token.allowance(ALICE, VAULT), u(50));
    }

    #[test]
    fn allowances_are_isolated_by_owner_and_spender() {
        let mut token = MemoryAssetPort::new(18);
        token.mint(ALICE, u(500)).unwrap();
        token.mint(BOB, u(500)).unwrap();

        token.set_allowance(ALICE, BOB, u(200));
        assert_eq!(token.allowance(ALICE, BOB), u(200));
        assert_eq!(token.allowance(BOB, ALICE), U256::ZERO);
        assert_eq!(token.allowance(ALICE, CAROL), U256::ZERO);
        assert_eq!(token.allowance(CAROL, BOB), U256::ZERO);

        // CAROL cannot spend ALICE's funds; ALICE cannot spend BOB's funds.
        assert_eq!(
            token.transfer_from(CAROL, ALICE, CAROL, u(1)),
            Err(VaultError::InsufficientAllowance)
        );
        assert_eq!(
            token.transfer_from(ALICE, BOB, ALICE, u(1)),
            Err(VaultError::InsufficientAllowance)
        );

        // BOB spending ALICE's allowance does not touch unrelated entries.
        token.set_allowance(BOB, CAROL, u(75));
        token.transfer_from(BOB, ALICE, CAROL, u(50)).unwrap();
        assert_eq!(token.allowance(ALICE, BOB), u(150));
        assert_eq!(token.allowance(BOB, CAROL), u(75));

        // Resetting allowance to zero revokes further spends.
        token.set_allowance(ALICE, BOB, U256::ZERO);
        assert_eq!(token.allowance(ALICE, BOB), U256::ZERO);
        assert_eq!(
            token.transfer_from(BOB, ALICE, CAROL, u(1)),
            Err(VaultError::InsufficientAllowance)
        );
    }

    #[test]
    fn mint_overflow_fails_without_mutating_state() {
        let mut token = MemoryAssetPort::new(18);
        let max_minus_10 = U256::MAX.checked_sub(u(10)).unwrap();
        token.mint(ALICE, max_minus_10).unwrap();

        // Overflow on same account fails cleanly.
        assert_eq!(
            token.mint(ALICE, u(11)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(token.raw_balance(ALICE), max_minus_10);
        assert_eq!(token.total_supply(), max_minus_10);

        // Overflow on total_supply via another account also fails cleanly.
        assert_eq!(token.mint(BOB, u(11)), Err(VaultError::ArithmeticOverflow));
        assert_eq!(token.raw_balance(BOB), U256::ZERO);
        assert_eq!(token.total_supply(), max_minus_10);

        // Exact boundary mint up to U256::MAX succeeds; any further +1 overflows.
        token.mint(BOB, u(10)).unwrap();
        assert_eq!(token.raw_balance(BOB), u(10));
        assert_eq!(token.total_supply(), U256::MAX);
        assert_eq!(
            token.mint(CAROL, U256::ONE),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(token.raw_balance(CAROL), U256::ZERO);
        assert_eq!(token.total_supply(), U256::MAX);
    }

    #[test]
    fn port_traits_compose_across_asset_adapter_registry_and_precompile() {
        fn route_allocation(
            asset: &mut dyn AssetPort,
            adapters: &mut dyn AdapterPort,
            registry: &dyn AdapterRegistryPort,
            precompile: &mut dyn PrecompilePort,
            adapter: Address,
            data: &[u8],
            amount: U256,
        ) -> VaultResult<AllocationResultV1> {
            ensure(
                registry.is_in_registry(adapter),
                VaultError::NotInAdapterRegistry,
            )?;
            let selector_hash = precompile.keccak256(b"allocate(address,bytes,uint256)");
            let selector = [
                selector_hash[0],
                selector_hash[1],
                selector_hash[2],
                selector_hash[3],
            ];
            asset.transfer(VAULT, adapter, amount)?;
            adapters.allocate(adapter, data, amount, selector, VAULT)
        }

        let mut asset = MemoryAssetPort::new(6);
        asset.mint(VAULT, u(1_000)).unwrap();

        let mut host = MockAdapterHost::default();
        host.register(ADAPTER_A);
        let mut precompile = SoftwarePrecompile;

        assert!(host.is_in_registry(ADAPTER_A));
        assert!(!host.is_in_registry(ADAPTER_B));
        assert_eq!(host.real_assets(ADAPTER_A), Ok(U256::ZERO));
        assert_eq!(host.real_assets(ADAPTER_B), Err(VaultError::NotAdapter));

        // Unregistered adapter is rejected before transferring vault assets.
        assert_eq!(
            route_allocation(
                &mut asset,
                &mut host,
                &MockAdapterHost {
                    registered: BTreeSet::from([ADAPTER_A]),
                    ..MockAdapterHost::default()
                },
                &mut precompile,
                ADAPTER_B,
                b"params",
                u(250),
            ),
            Err(VaultError::NotInAdapterRegistry)
        );
        assert_eq!(asset.balance_of(VAULT), Ok(u(1_000)));

        // Registered adapter allocates and updates real_assets.
        let registry_view = MockAdapterHost {
            registered: BTreeSet::from([ADAPTER_A]),
            ..MockAdapterHost::default()
        };
        let alloc_res = route_allocation(
            &mut asset,
            &mut host,
            &registry_view,
            &mut precompile,
            ADAPTER_A,
            b"market-1",
            u(400),
        )
        .unwrap();
        assert_eq!(
            alloc_res,
            AllocationResultV1 {
                ids: vec![[ADAPTER_A[0]; 32]],
                change: I256::from_u256(u(400)),
            }
        );
        assert_eq!(asset.balance_of(VAULT), Ok(u(600)));
        assert_eq!(asset.balance_of(ADAPTER_A), Ok(u(400)));
        assert_eq!(host.real_assets(ADAPTER_A), Ok(u(400)));

        // Deallocate returns negative change and updates real_assets.
        let dealloc_res = host
            .deallocate(
                ADAPTER_A,
                b"market-1",
                u(150),
                [0xde, 0xad, 0xbe, 0xef],
                VAULT,
            )
            .unwrap();
        assert_eq!(
            dealloc_res,
            AllocationResultV1 {
                ids: vec![[ADAPTER_A[0]; 32]],
                change: I256::from_i64(-150),
            }
        );
        assert_eq!(host.real_assets(ADAPTER_A), Ok(u(250)));

        // Over-deallocation fails cleanly.
        assert_eq!(
            host.deallocate(ADAPTER_A, b"market-1", u(251), [0; 4], VAULT),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(host.real_assets(ADAPTER_A), Ok(u(250)));
    }
}
