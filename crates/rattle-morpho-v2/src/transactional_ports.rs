//! Deterministic transactional wrappers for synchronous host port traits.
//!
//! # Trust boundary
//!
//! Kernels in `rattle-morpho-v2` interact with external ERC-20 custody and
//! allocation adapters through [`AssetPort`] and [`AdapterPort`]. Because
//! storage staging alone only reverts [`crate::storage_codec::VaultStorage`]
//! mutations, callers coordinating `deposit`/`withdraw` flows or `multicall`
//! batches need a matching transaction boundary for external port side effects.
//!
//! [`TransactionalAssetPort`] and [`TransactionalAdapterPort`] provide a
//! single-level, `no_std + alloc`, `unsafe`-free, panic-free snapshot/restore
//! boundary over any [`Clone`]-able port implementation:
//!
//! - [`TransactionalAssetPort::begin`] / [`TransactionalAdapterPort::begin`]
//!   captures a deterministic clone of `inner`; nested `begin` calls while a
//!   transaction is already active fail with [`VaultError::InvalidInput`]
//!   without disturbing the active snapshot.
//! - [`TransactionalAssetPort::commit`] / [`TransactionalAdapterPort::commit`]
//!   discards the snapshot and keeps the mutated `inner` state.
//! - [`TransactionalAssetPort::rollback`] /
//!   [`TransactionalAdapterPort::rollback`] restores `inner` from the captured
//!   snapshot and clears the active transaction.
//! - `commit` and `rollback` without an active transaction fail with
//!   [`VaultError::InvalidInput`].
//! - All [`AssetPort`] and [`AdapterPort`] trait methods delegate directly to
//!   `self.inner`, so operations before `begin`, during a transaction, and
//!   after `commit`/`rollback` always observe and mutate the current `inner`
//!   state.

use crate::ports::{AdapterPort, AllocationResultV1, AssetPort};
use crate::types::{ensure, Address, VaultError, VaultResult};
use crate::u256::U256;

/// Deterministic single-level transactional wrapper around an [`AssetPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionalAssetPort<A: AssetPort + Clone> {
    inner: A,
    snapshot: Option<A>,
}

impl<A: AssetPort + Clone> TransactionalAssetPort<A> {
    /// Creates a new transactional wrapper around `inner` with no active
    /// transaction.
    pub fn new(inner: A) -> Self {
        Self {
            inner,
            snapshot: None,
        }
    }

    /// Returns a shared reference to the underlying asset port.
    pub fn inner(&self) -> &A {
        &self.inner
    }

    /// Returns a mutable reference to the underlying asset port.
    pub fn inner_mut(&mut self) -> &mut A {
        &mut self.inner
    }

    /// Begins a transaction by snapshotting a clone of the current `inner`
    /// state.
    ///
    /// Returns [`VaultError::InvalidInput`] if a transaction is already active,
    /// leaving the existing snapshot untouched.
    pub fn begin(&mut self) -> VaultResult<()> {
        ensure(self.snapshot.is_none(), VaultError::InvalidInput)?;
        self.snapshot = Some(self.inner.clone());
        Ok(())
    }

    /// Commits the active transaction by dropping the saved snapshot and
    /// keeping the current `inner` state.
    ///
    /// Returns [`VaultError::InvalidInput`] if no transaction is active.
    pub fn commit(&mut self) -> VaultResult<()> {
        ensure(self.snapshot.is_some(), VaultError::InvalidInput)?;
        self.snapshot = None;
        Ok(())
    }

    /// Rolls back the active transaction by restoring `inner` from the saved
    /// snapshot.
    ///
    /// Returns [`VaultError::InvalidInput`] if no transaction is active.
    pub fn rollback(&mut self) -> VaultResult<()> {
        let snapshot = self.snapshot.take().ok_or(VaultError::InvalidInput)?;
        self.inner = snapshot;
        Ok(())
    }

    /// Returns `true` if a transaction is currently active.
    pub fn is_active(&self) -> bool {
        self.snapshot.is_some()
    }
}

impl<A: AssetPort + Clone> AssetPort for TransactionalAssetPort<A> {
    fn decimals(&self) -> u8 {
        self.inner.decimals()
    }

    fn balance_of(&mut self, account: Address) -> VaultResult<U256> {
        self.inner.balance_of(account)
    }

    fn transfer(&mut self, from: Address, to: Address, amount: U256) -> VaultResult<()> {
        self.inner.transfer(from, to, amount)
    }

    fn transfer_from(
        &mut self,
        spender: Address,
        from: Address,
        to: Address,
        amount: U256,
    ) -> VaultResult<()> {
        self.inner.transfer_from(spender, from, to, amount)
    }
}

/// Deterministic single-level transactional wrapper around an [`AdapterPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionalAdapterPort<P: AdapterPort + Clone> {
    inner: P,
    snapshot: Option<P>,
}

impl<P: AdapterPort + Clone> TransactionalAdapterPort<P> {
    /// Creates a new transactional wrapper around `inner` with no active
    /// transaction.
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            snapshot: None,
        }
    }

    /// Returns a shared reference to the underlying adapter port.
    pub fn inner(&self) -> &P {
        &self.inner
    }

    /// Returns a mutable reference to the underlying adapter port.
    pub fn inner_mut(&mut self) -> &mut P {
        &mut self.inner
    }

    /// Begins a transaction by snapshotting a clone of the current `inner`
    /// state.
    ///
    /// Returns [`VaultError::InvalidInput`] if a transaction is already active,
    /// leaving the existing snapshot untouched.
    pub fn begin(&mut self) -> VaultResult<()> {
        ensure(self.snapshot.is_none(), VaultError::InvalidInput)?;
        self.snapshot = Some(self.inner.clone());
        Ok(())
    }

    /// Commits the active transaction by dropping the saved snapshot and
    /// keeping the current `inner` state.
    ///
    /// Returns [`VaultError::InvalidInput`] if no transaction is active.
    pub fn commit(&mut self) -> VaultResult<()> {
        ensure(self.snapshot.is_some(), VaultError::InvalidInput)?;
        self.snapshot = None;
        Ok(())
    }

    /// Rolls back the active transaction by restoring `inner` from the saved
    /// snapshot.
    ///
    /// Returns [`VaultError::InvalidInput`] if no transaction is active.
    pub fn rollback(&mut self) -> VaultResult<()> {
        let snapshot = self.snapshot.take().ok_or(VaultError::InvalidInput)?;
        self.inner = snapshot;
        Ok(())
    }

    /// Returns `true` if a transaction is currently active.
    pub fn is_active(&self) -> bool {
        self.snapshot.is_some()
    }
}

impl<P: AdapterPort + Clone> AdapterPort for TransactionalAdapterPort<P> {
    fn allocate(
        &mut self,
        adapter: Address,
        data: &[u8],
        assets: U256,
        selector: [u8; 4],
        sender: Address,
    ) -> VaultResult<AllocationResultV1> {
        self.inner.allocate(adapter, data, assets, selector, sender)
    }

    fn deallocate(
        &mut self,
        adapter: Address,
        data: &[u8],
        assets: U256,
        selector: [u8; 4],
        sender: Address,
    ) -> VaultResult<AllocationResultV1> {
        self.inner
            .deallocate(adapter, data, assets, selector, sender)
    }

    fn real_assets(&self, adapter: Address) -> VaultResult<U256> {
        self.inner.real_assets(adapter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_adapter::{MockAdapterCall, MockAdapterPort};
    use crate::ports::MemoryAssetPort;
    use crate::types::Bytes32;
    use crate::u256::I256;
    use alloc::vec;

    const ALICE: Address = [0x01; 20];
    const BOB: Address = [0x02; 20];
    const VAULT: Address = [0x10; 20];
    const ALLOCATOR: Address = [0x11; 20];
    const SENTINEL: Address = [0x22; 20];
    const ADAPTER_A: Address = [0xA1; 20];
    const ADAPTER_B: Address = [0xA2; 20];
    const ADAPTER_MISSING: Address = [0xFF; 20];

    const ID_1: Bytes32 = [0x01; 32];
    const ID_2: Bytes32 = [0x02; 32];

    const SEL_ALLOCATE: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
    const SEL_DEALLOCATE: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    fn seeded_asset_port() -> TransactionalAssetPort<MemoryAssetPort> {
        let mut inner = MemoryAssetPort::new(6);
        inner.mint(ALICE, u(1_000)).unwrap();
        inner.mint(VAULT, u(500)).unwrap();
        inner.set_allowance(ALICE, VAULT, u(400));
        TransactionalAssetPort::new(inner)
    }

    fn seeded_adapter_port() -> TransactionalAdapterPort<MockAdapterPort> {
        let mut inner = MockAdapterPort::new();
        inner
            .configure_adapter(ADAPTER_A, vec![ID_1], u(1_000), I256::from_i64(200))
            .unwrap();
        inner
            .configure_adapter(ADAPTER_B, vec![ID_2], u(2_500), I256::from_i64(-150))
            .unwrap();
        TransactionalAdapterPort::new(inner)
    }

    #[test]
    fn asset_read_delegation_and_accessors() {
        let mut port = seeded_asset_port();
        assert!(!port.is_active());
        assert_eq!(port.decimals(), 6);
        assert_eq!(port.balance_of(ALICE), Ok(u(1_000)));
        assert_eq!(port.balance_of(BOB), Ok(U256::ZERO));
        assert_eq!(port.inner().allowance(ALICE, VAULT), u(400));

        // Mutating through inner_mut is immediately visible through AssetPort delegation.
        port.inner_mut().mint(BOB, u(75)).unwrap();
        assert_eq!(port.balance_of(BOB), Ok(u(75)));

        // Delegation also works via trait object and while a transaction is active.
        port.begin().unwrap();
        assert!(port.is_active());
        {
            let dyn_port: &mut dyn AssetPort = &mut port;
            assert_eq!(dyn_port.decimals(), 6);
            assert_eq!(dyn_port.balance_of(ALICE), Ok(u(1_000)));
            assert_eq!(dyn_port.balance_of(BOB), Ok(u(75)));
        }
        port.rollback().unwrap();
        assert!(!port.is_active());
    }

    #[test]
    fn asset_transfer_and_allowance_rollback_restores_snapshot() {
        let mut port = seeded_asset_port();
        let before = port.inner().clone();

        port.begin().unwrap();
        assert!(port.is_active());

        port.transfer(VAULT, BOB, u(200)).unwrap();
        port.transfer_from(VAULT, ALICE, VAULT, u(300)).unwrap();

        assert_eq!(port.balance_of(ALICE), Ok(u(700)));
        assert_eq!(port.balance_of(VAULT), Ok(u(600)));
        assert_eq!(port.balance_of(BOB), Ok(u(200)));
        assert_eq!(port.inner().allowance(ALICE, VAULT), u(100));

        port.rollback().unwrap();
        assert!(!port.is_active());
        assert_eq!(port.inner(), &before);
        assert_eq!(port.balance_of(ALICE), Ok(u(1_000)));
        assert_eq!(port.balance_of(VAULT), Ok(u(500)));
        assert_eq!(port.balance_of(BOB), Ok(U256::ZERO));
        assert_eq!(port.inner().allowance(ALICE, VAULT), u(400));

        // Operations after rollback use the restored inner state (full allowance available).
        port.transfer_from(VAULT, ALICE, BOB, u(350)).unwrap();
        assert_eq!(port.balance_of(ALICE), Ok(u(650)));
        assert_eq!(port.balance_of(BOB), Ok(u(350)));
        assert_eq!(port.inner().allowance(ALICE, VAULT), u(50));
    }

    #[test]
    fn asset_transfer_and_allowance_commit_persists_state() {
        let mut port = seeded_asset_port();

        port.begin().unwrap();
        port.transfer_from(VAULT, ALICE, VAULT, u(250)).unwrap();
        port.transfer(VAULT, BOB, u(100)).unwrap();
        port.commit().unwrap();
        assert!(!port.is_active());

        let committed = port.inner().clone();
        assert_eq!(port.balance_of(ALICE), Ok(u(750)));
        assert_eq!(port.balance_of(VAULT), Ok(u(650)));
        assert_eq!(port.balance_of(BOB), Ok(u(100)));
        assert_eq!(port.inner().allowance(ALICE, VAULT), u(150));

        // A subsequent transaction snapshots the committed state, not the initial state.
        port.begin().unwrap();
        port.transfer_from(VAULT, ALICE, BOB, u(150)).unwrap();
        assert_eq!(port.inner().allowance(ALICE, VAULT), U256::ZERO);
        port.rollback().unwrap();
        assert_eq!(port.inner(), &committed);
        assert_eq!(port.balance_of(ALICE), Ok(u(750)));
        assert_eq!(port.inner().allowance(ALICE, VAULT), u(150));
    }

    #[test]
    fn asset_lifecycle_errors_for_nested_begin_and_inactive_commit_or_rollback() {
        let mut port = seeded_asset_port();
        let initial = port.inner().clone();

        // Commit/rollback before begin fail without mutating state.
        assert_eq!(port.commit(), Err(VaultError::InvalidInput));
        assert_eq!(port.rollback(), Err(VaultError::InvalidInput));
        assert!(!port.is_active());
        assert_eq!(port.inner(), &initial);

        // Nested begin fails without overwriting the original snapshot.
        port.begin().unwrap();
        port.transfer(ALICE, BOB, u(100)).unwrap();
        assert_eq!(port.begin(), Err(VaultError::InvalidInput));
        assert!(port.is_active());

        // Rolling back still restores the pre-first-begin snapshot.
        port.rollback().unwrap();
        assert!(!port.is_active());
        assert_eq!(port.inner(), &initial);

        // Second rollback or commit after rollback fails.
        assert_eq!(port.rollback(), Err(VaultError::InvalidInput));
        assert_eq!(port.commit(), Err(VaultError::InvalidInput));

        // Second commit or rollback after commit fails.
        port.begin().unwrap();
        port.transfer(ALICE, BOB, u(50)).unwrap();
        port.commit().unwrap();
        assert_eq!(port.commit(), Err(VaultError::InvalidInput));
        assert_eq!(port.rollback(), Err(VaultError::InvalidInput));
        assert_eq!(port.balance_of(BOB), Ok(u(50)));
    }

    #[test]
    fn adapter_read_delegation_and_accessors() {
        let mut port = seeded_adapter_port();
        assert!(!port.is_active());
        assert_eq!(port.real_assets(ADAPTER_A), Ok(u(1_000)));
        assert_eq!(port.real_assets(ADAPTER_B), Ok(u(2_500)));
        assert_eq!(
            port.real_assets(ADAPTER_MISSING),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(port.inner().call_count(ADAPTER_A), 0);

        port.inner_mut()
            .set_real_assets(ADAPTER_A, u(1_234))
            .unwrap();
        assert_eq!(port.real_assets(ADAPTER_A), Ok(u(1_234)));

        port.begin().unwrap();
        assert!(port.is_active());
        {
            let dyn_port: &dyn AdapterPort = &port;
            assert_eq!(dyn_port.real_assets(ADAPTER_A), Ok(u(1_234)));
            assert_eq!(
                dyn_port.real_assets(ADAPTER_MISSING),
                Err(VaultError::AdapterFailure)
            );
        }
        port.rollback().unwrap();
        assert!(!port.is_active());
    }

    #[test]
    fn adapter_allocate_deallocate_and_call_count_rollback_restores_snapshot() {
        let mut port = seeded_adapter_port();

        // Seed a baseline call before the transaction to verify restoration to non-zero history.
        let baseline = port
            .allocate(ADAPTER_A, b"init", u(50), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(
            baseline,
            AllocationResultV1 {
                ids: vec![ID_1],
                change: I256::from_i64(200),
            }
        );
        let before = port.inner().clone();
        assert_eq!(port.inner().call_count(ADAPTER_A), 1);
        assert_eq!(port.inner().call_count(ADAPTER_B), 0);

        port.begin().unwrap();
        let alloc_res = port
            .allocate(ADAPTER_A, b"tx-alloc", u(200), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(alloc_res.ids, vec![ID_1]);
        let dealloc_res = port
            .deallocate(ADAPTER_B, b"tx-dealloc", u(150), SEL_DEALLOCATE, SENTINEL)
            .unwrap();
        assert_eq!(
            dealloc_res,
            AllocationResultV1 {
                ids: vec![ID_2],
                change: I256::from_i64(-150),
            }
        );
        port.inner_mut()
            .set_real_assets(ADAPTER_A, u(9_999))
            .unwrap();

        assert_eq!(port.inner().call_count(ADAPTER_A), 2);
        assert_eq!(port.inner().call_count(ADAPTER_B), 1);
        assert_eq!(port.real_assets(ADAPTER_A), Ok(u(9_999)));

        port.rollback().unwrap();
        assert!(!port.is_active());
        assert_eq!(port.inner(), &before);
        assert_eq!(port.inner().call_count(ADAPTER_A), 1);
        assert_eq!(port.inner().call_count(ADAPTER_B), 0);
        assert_eq!(port.real_assets(ADAPTER_A), Ok(u(1_000)));
        assert_eq!(
            port.inner().last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: false,
                sender: ALLOCATOR,
                assets: u(50),
                data: b"init".to_vec(),
                selector: SEL_ALLOCATE,
            })
        );
        assert_eq!(port.inner().last_call(ADAPTER_B), None);

        // Post-rollback calls operate on the restored inner state.
        port.deallocate(ADAPTER_B, b"post-rb", u(75), SEL_DEALLOCATE, SENTINEL)
            .unwrap();
        assert_eq!(port.inner().call_count(ADAPTER_B), 1);
    }

    #[test]
    fn adapter_allocate_deallocate_and_call_count_commit_persists_state() {
        let mut port = seeded_adapter_port();

        port.begin().unwrap();
        port.allocate(ADAPTER_A, b"commit-a", u(200), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        port.deallocate(ADAPTER_B, b"commit-b", u(150), SEL_DEALLOCATE, SENTINEL)
            .unwrap();
        port.commit().unwrap();
        assert!(!port.is_active());

        let committed = port.inner().clone();
        assert_eq!(port.inner().call_count(ADAPTER_A), 1);
        assert_eq!(port.inner().call_count(ADAPTER_B), 1);
        assert_eq!(
            port.inner().last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: false,
                sender: ALLOCATOR,
                assets: u(200),
                data: b"commit-a".to_vec(),
                selector: SEL_ALLOCATE,
            })
        );
        assert_eq!(
            port.inner().last_call(ADAPTER_B),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: SENTINEL,
                assets: u(150),
                data: b"commit-b".to_vec(),
                selector: SEL_DEALLOCATE,
            })
        );

        // A later rolled-back transaction preserves the committed state.
        port.begin().unwrap();
        port.allocate(ADAPTER_A, b"temp", u(1), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(port.inner().call_count(ADAPTER_A), 2);
        port.rollback().unwrap();
        assert_eq!(port.inner(), &committed);
        assert_eq!(port.inner().call_count(ADAPTER_A), 1);
    }

    #[test]
    fn adapter_lifecycle_errors_for_nested_begin_and_inactive_commit_or_rollback() {
        let mut port = seeded_adapter_port();
        let initial = port.inner().clone();

        assert_eq!(port.commit(), Err(VaultError::InvalidInput));
        assert_eq!(port.rollback(), Err(VaultError::InvalidInput));
        assert!(!port.is_active());
        assert_eq!(port.inner(), &initial);

        // Nested begin fails and preserves the initial snapshot.
        port.begin().unwrap();
        port.allocate(ADAPTER_A, b"first", u(10), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(port.begin(), Err(VaultError::InvalidInput));
        assert!(port.is_active());

        port.rollback().unwrap();
        assert!(!port.is_active());
        assert_eq!(port.inner(), &initial);
        assert_eq!(port.inner().call_count(ADAPTER_A), 0);

        assert_eq!(port.rollback(), Err(VaultError::InvalidInput));
        assert_eq!(port.commit(), Err(VaultError::InvalidInput));

        port.begin().unwrap();
        port.allocate(ADAPTER_A, b"committed", u(20), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        port.commit().unwrap();
        assert_eq!(port.commit(), Err(VaultError::InvalidInput));
        assert_eq!(port.rollback(), Err(VaultError::InvalidInput));
        assert_eq!(port.inner().call_count(ADAPTER_A), 1);
    }

    #[test]
    fn coordinated_asset_and_adapter_rollback_on_later_failure() {
        let mut assets = seeded_asset_port();
        let mut adapters = seeded_adapter_port();
        let assets_before = assets.inner().clone();
        let adapters_before = adapters.inner().clone();

        assets.begin().unwrap();
        adapters.begin().unwrap();

        // Step 1 succeeds across both ports.
        assets.transfer_from(VAULT, ALICE, VAULT, u(200)).unwrap();
        adapters
            .allocate(ADAPTER_A, b"step1", u(200), SEL_ALLOCATE, VAULT)
            .unwrap();

        // Step 2 fails on an unconfigured adapter; caller rolls back both ports together.
        let step2 = adapters.allocate(ADAPTER_MISSING, b"step2", u(50), SEL_ALLOCATE, VAULT);
        assert_eq!(step2, Err(VaultError::AdapterFailure));

        assets.rollback().unwrap();
        adapters.rollback().unwrap();

        assert!(!assets.is_active());
        assert!(!adapters.is_active());
        assert_eq!(assets.inner(), &assets_before);
        assert_eq!(adapters.inner(), &adapters_before);
    }
}
