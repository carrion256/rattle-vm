//! Deterministic mock market adapter and adapter registry ports for the
//! Morpho Vault V2 kernel reference suite.
//!
//! # Trust boundary
//!
//! This module is pure `no_std + alloc`, `unsafe`-free, panic-free test and
//! reference-execution infrastructure implementing [`AdapterPort`] and
//! [`AdapterRegistryPort`] with deterministic [`BTreeMap`] state and zero
//! external calls.
//!
//! Mirrors the Solidity `IAdapter` (`allocate`, `deallocate`, `realAssets`)
//! and `IAdapterRegistry` (`isInRegistry`) host boundaries from Morpho Vault
//! V2. Each configured adapter address owns isolated `(ids, real_assets,
//! allocation_delta)` configuration plus call-recording state (`call_count`
//! and `last_call`). `allocate` and `deallocate` return the adapter's
//! configured `ids` and `allocation_delta` without implicitly mutating
//! `real_assets`, allowing tests to model interest accrual, rounding losses,
//! and `U256::MAX` boundaries explicitly via [`MockAdapterPort::set_real_assets`].

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::ports::{AdapterPort, AdapterRegistryPort, AllocationResultV1};
use crate::types::{ensure, Address, Bytes, Bytes32, VaultError, VaultResult, MAX_ADAPTERS};
use crate::u256::{I256, U256};

/// Recorded invocation of [`AdapterPort::allocate`] or [`AdapterPort::deallocate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockAdapterCall {
    /// `false` for `allocate`, `true` for `deallocate`.
    pub is_deallocate: bool,
    /// Caller address forwarded to the adapter (`msg.sender` in `VaultV2`).
    pub sender: Address,
    /// Asset amount passed to `allocate` or `deallocate`.
    pub assets: U256,
    /// Opaque adapter calldata passed to `allocate` or `deallocate`.
    pub data: Bytes,
    /// 4-byte function selector forwarded to the adapter (`msg.sig` in `VaultV2`).
    pub selector: [u8; 4],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AdapterState {
    ids: Vec<Bytes32>,
    real_assets: U256,
    allocation_delta: I256,
    call_count: u64,
    last_call: Option<MockAdapterCall>,
}

/// Deterministic in-memory implementation of [`AdapterPort`].
///
/// Supports up to [`MAX_ADAPTERS`] distinct configured adapter addresses.
/// Calling `allocate`, `deallocate`, `real_assets`, or any `set_*` helper on
/// an unconfigured adapter fails with [`VaultError::AdapterFailure`] without
/// mutating state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MockAdapterPort {
    adapters: BTreeMap<Address, AdapterState>,
}

impl MockAdapterPort {
    /// Creates an empty mock adapter port with no configured adapters.
    pub fn new() -> Self {
        Self {
            adapters: BTreeMap::new(),
        }
    }

    /// Configures or updates `adapter` with its returned cap `ids`, reported
    /// `real_assets`, and returned `allocation_delta`.
    ///
    /// Reconfiguring an existing adapter updates its `ids`, `real_assets`, and
    /// `allocation_delta` while preserving recorded call history. Adding a new
    /// adapter beyond [`MAX_ADAPTERS`] fails with [`VaultError::InvalidInput`].
    pub fn configure_adapter(
        &mut self,
        adapter: Address,
        ids: Vec<Bytes32>,
        real_assets: U256,
        allocation_delta: I256,
    ) -> VaultResult<()> {
        if let Some(state) = self.adapters.get_mut(&adapter) {
            state.ids = ids;
            state.real_assets = real_assets;
            state.allocation_delta = allocation_delta;
            return Ok(());
        }
        ensure(self.adapters.len() < MAX_ADAPTERS, VaultError::InvalidInput)?;
        self.adapters.insert(
            adapter,
            AdapterState {
                ids,
                real_assets,
                allocation_delta,
                call_count: 0,
                last_call: None,
            },
        );
        Ok(())
    }

    /// Updates the `real_assets` value reported for an already-configured `adapter`.
    ///
    /// Fails with [`VaultError::AdapterFailure`] if `adapter` is not configured.
    pub fn set_real_assets(&mut self, adapter: Address, assets: U256) -> VaultResult<()> {
        let state = self
            .adapters
            .get_mut(&adapter)
            .ok_or(VaultError::AdapterFailure)?;
        state.real_assets = assets;
        Ok(())
    }

    /// Updates the signed `allocation_delta` returned by `allocate`/`deallocate`
    /// for an already-configured `adapter`.
    ///
    /// Fails with [`VaultError::AdapterFailure`] if `adapter` is not configured.
    pub fn set_allocation_delta(&mut self, adapter: Address, change: I256) -> VaultResult<()> {
        let state = self
            .adapters
            .get_mut(&adapter)
            .ok_or(VaultError::AdapterFailure)?;
        state.allocation_delta = change;
        Ok(())
    }

    /// Updates the cap `ids` returned by `allocate`/`deallocate` for an
    /// already-configured `adapter`.
    ///
    /// Fails with [`VaultError::AdapterFailure`] if `adapter` is not configured.
    pub fn set_ids(&mut self, adapter: Address, ids: Vec<Bytes32>) -> VaultResult<()> {
        let state = self
            .adapters
            .get_mut(&adapter)
            .ok_or(VaultError::AdapterFailure)?;
        state.ids = ids;
        Ok(())
    }

    /// Returns the configured `real_assets` for `adapter`, or [`U256::ZERO`] if
    /// `adapter` is not configured.
    pub fn real_assets_raw(&self, adapter: Address) -> U256 {
        self.adapters
            .get(&adapter)
            .map(|state| state.real_assets)
            .unwrap_or(U256::ZERO)
    }

    /// Returns the number of successful `allocate` + `deallocate` calls
    /// recorded for `adapter` (`0` if unconfigured or never called).
    pub fn call_count(&self, adapter: Address) -> u64 {
        self.adapters
            .get(&adapter)
            .map(|state| state.call_count)
            .unwrap_or(0)
    }

    /// Returns the most recent `allocate` or `deallocate` call recorded for
    /// `adapter`, if any.
    pub fn last_call(&self, adapter: Address) -> Option<&MockAdapterCall> {
        self.adapters
            .get(&adapter)
            .and_then(|state| state.last_call.as_ref())
    }

    fn dispatch(
        &mut self,
        adapter: Address,
        is_deallocate: bool,
        data: &[u8],
        assets: U256,
        selector: [u8; 4],
        sender: Address,
    ) -> VaultResult<AllocationResultV1> {
        let state = self
            .adapters
            .get_mut(&adapter)
            .ok_or(VaultError::AdapterFailure)?;
        let next_count = state
            .call_count
            .checked_add(1)
            .ok_or(VaultError::ArithmeticOverflow)?;
        state.call_count = next_count;
        state.last_call = Some(MockAdapterCall {
            is_deallocate,
            sender,
            assets,
            data: data.to_vec(),
            selector,
        });
        Ok(AllocationResultV1 {
            ids: state.ids.clone(),
            change: state.allocation_delta,
        })
    }
}

impl AdapterPort for MockAdapterPort {
    fn allocate(
        &mut self,
        adapter: Address,
        data: &[u8],
        assets: U256,
        selector: [u8; 4],
        sender: Address,
    ) -> VaultResult<AllocationResultV1> {
        self.dispatch(adapter, false, data, assets, selector, sender)
    }

    fn deallocate(
        &mut self,
        adapter: Address,
        data: &[u8],
        assets: U256,
        selector: [u8; 4],
        sender: Address,
    ) -> VaultResult<AllocationResultV1> {
        self.dispatch(adapter, true, data, assets, selector, sender)
    }

    fn real_assets(&self, adapter: Address) -> VaultResult<U256> {
        self.adapters
            .get(&adapter)
            .map(|state| state.real_assets)
            .ok_or(VaultError::AdapterFailure)
    }
}

/// Deterministic in-memory implementation of [`AdapterRegistryPort`].
///
/// Backed by a [`BTreeMap`] with canonical state: unregistered entries are
/// removed so never-registered and subsequently unregistered addresses compare
/// equal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MockAdapterRegistry {
    registered: BTreeMap<Address, bool>,
}

impl MockAdapterRegistry {
    /// Creates an empty adapter registry with no registered adapters.
    pub fn new() -> Self {
        Self {
            registered: BTreeMap::new(),
        }
    }

    /// Sets whether `adapter` is registered in this registry.
    pub fn set_registered(&mut self, adapter: Address, registered: bool) {
        if registered {
            self.registered.insert(adapter, true);
        } else {
            self.registered.remove(&adapter);
        }
    }

    /// Marks `adapter` as registered.
    pub fn register(&mut self, adapter: Address) {
        self.set_registered(adapter, true);
    }

    /// Marks `adapter` as unregistered.
    pub fn unregister(&mut self, adapter: Address) {
        self.set_registered(adapter, false);
    }

    /// Returns `true` if `adapter` is currently registered.
    pub fn is_registered(&self, adapter: Address) -> bool {
        self.registered.get(&adapter).copied().unwrap_or(false)
    }
}

impl AdapterRegistryPort for MockAdapterRegistry {
    fn is_in_registry(&self, adapter: Address) -> bool {
        self.is_registered(adapter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const ADAPTER_A: Address = [0xA1; 20];
    const ADAPTER_B: Address = [0xB2; 20];
    const ADAPTER_MISSING: Address = [0xFF; 20];
    const ALLOCATOR: Address = [0x11; 20];
    const SENTINEL: Address = [0x22; 20];

    const ID_1: Bytes32 = [0x01; 32];
    const ID_2: Bytes32 = [0x02; 32];
    const ID_3: Bytes32 = [0x03; 32];

    const SEL_ALLOCATE: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
    const SEL_DEALLOCATE: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    #[test]
    fn configure_allocate_deallocate_and_real_assets() {
        let mut mock = MockAdapterPort::new();
        assert_eq!(mock, MockAdapterPort::default());

        mock.configure_adapter(ADAPTER_A, vec![ID_1, ID_2], u(1_000), I256::from_i64(250))
            .unwrap();

        assert_eq!(mock.real_assets(ADAPTER_A), Ok(u(1_000)));
        assert_eq!(mock.real_assets_raw(ADAPTER_A), u(1_000));
        assert_eq!(mock.call_count(ADAPTER_A), 0);
        assert_eq!(mock.last_call(ADAPTER_A), None);

        let alloc_res = mock
            .allocate(ADAPTER_A, b"market-a", u(250), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(
            alloc_res,
            AllocationResultV1 {
                ids: vec![ID_1, ID_2],
                change: I256::from_i64(250),
            }
        );
        // real_assets stays at its explicitly configured value until updated.
        assert_eq!(mock.real_assets(ADAPTER_A), Ok(u(1_000)));

        // Reconfigure delta, ids, and real_assets via setters before deallocate.
        mock.set_ids(ADAPTER_A, vec![ID_1]).unwrap();
        mock.set_allocation_delta(ADAPTER_A, I256::from_i64(-120))
            .unwrap();
        mock.set_real_assets(ADAPTER_A, u(1_250)).unwrap();
        assert_eq!(mock.real_assets(ADAPTER_A), Ok(u(1_250)));

        let dealloc_res = mock
            .deallocate(ADAPTER_A, b"exit-a", u(120), SEL_DEALLOCATE, SENTINEL)
            .unwrap();
        assert_eq!(
            dealloc_res,
            AllocationResultV1 {
                ids: vec![ID_1],
                change: I256::from_i64(-120),
            }
        );
        assert_eq!(mock.real_assets(ADAPTER_A), Ok(u(1_250)));
        assert_eq!(mock.call_count(ADAPTER_A), 2);

        // Reconfiguring an existing adapter updates config while keeping call history.
        mock.configure_adapter(ADAPTER_A, vec![ID_3], U256::ZERO, I256::ZERO)
            .unwrap();
        assert_eq!(mock.real_assets(ADAPTER_A), Ok(U256::ZERO));
        assert_eq!(mock.real_assets_raw(ADAPTER_A), U256::ZERO);
        assert_eq!(mock.call_count(ADAPTER_A), 2);
        let res = mock
            .allocate(ADAPTER_A, b"", U256::ZERO, SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(
            res,
            AllocationResultV1 {
                ids: vec![ID_3],
                change: I256::ZERO,
            }
        );
        assert_eq!(mock.call_count(ADAPTER_A), 3);
    }

    #[test]
    fn state_isolation_across_multiple_adapters() {
        let mut mock = MockAdapterPort::new();
        mock.configure_adapter(ADAPTER_A, vec![ID_1], u(500), I256::from_i64(50))
            .unwrap();
        mock.configure_adapter(ADAPTER_B, vec![ID_2, ID_3], u(9_000), I256::from_i64(-300))
            .unwrap();

        let res_a = mock
            .allocate(ADAPTER_A, b"a-data", u(50), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(
            res_a,
            AllocationResultV1 {
                ids: vec![ID_1],
                change: I256::from_i64(50),
            }
        );

        // Adapter B state and call history remain untouched.
        assert_eq!(mock.real_assets(ADAPTER_B), Ok(u(9_000)));
        assert_eq!(mock.call_count(ADAPTER_B), 0);
        assert_eq!(mock.last_call(ADAPTER_B), None);

        // Mutating Adapter B leaves Adapter A untouched.
        mock.set_real_assets(ADAPTER_B, u(8_700)).unwrap();
        let res_b = mock
            .deallocate(ADAPTER_B, b"b-data", u(300), SEL_DEALLOCATE, SENTINEL)
            .unwrap();
        assert_eq!(
            res_b,
            AllocationResultV1 {
                ids: vec![ID_2, ID_3],
                change: I256::from_i64(-300),
            }
        );

        assert_eq!(mock.real_assets(ADAPTER_A), Ok(u(500)));
        assert_eq!(mock.call_count(ADAPTER_A), 1);
        assert_eq!(
            mock.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: false,
                sender: ALLOCATOR,
                assets: u(50),
                data: b"a-data".to_vec(),
                selector: SEL_ALLOCATE,
            })
        );

        assert_eq!(mock.real_assets(ADAPTER_B), Ok(u(8_700)));
        assert_eq!(mock.call_count(ADAPTER_B), 1);
        assert_eq!(
            mock.last_call(ADAPTER_B),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: SENTINEL,
                assets: u(300),
                data: b"b-data".to_vec(),
                selector: SEL_DEALLOCATE,
            })
        );
    }

    #[test]
    fn missing_adapter_errors_distinguished_and_non_mutating() {
        let mut mock = MockAdapterPort::new();
        // Configure ADAPTER_A with zero real_assets to verify Ok(0) vs Err(AdapterFailure).
        mock.configure_adapter(ADAPTER_A, vec![], U256::ZERO, I256::ZERO)
            .unwrap();
        assert_eq!(mock.real_assets(ADAPTER_A), Ok(U256::ZERO));

        let before = mock.clone();
        assert_eq!(
            mock.real_assets(ADAPTER_MISSING),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(mock.real_assets_raw(ADAPTER_MISSING), U256::ZERO);
        assert_eq!(
            mock.allocate(ADAPTER_MISSING, b"x", u(10), SEL_ALLOCATE, ALLOCATOR),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(
            mock.deallocate(ADAPTER_MISSING, b"y", u(10), SEL_DEALLOCATE, SENTINEL),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(
            mock.set_real_assets(ADAPTER_MISSING, u(1)),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(
            mock.set_allocation_delta(ADAPTER_MISSING, I256::from_i64(1)),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(
            mock.set_ids(ADAPTER_MISSING, vec![ID_1]),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(mock.call_count(ADAPTER_MISSING), 0);
        assert_eq!(mock.last_call(ADAPTER_MISSING), None);
        assert_eq!(mock, before);
    }

    #[test]
    fn configure_adapter_enforces_max_adapters_bound() {
        let mut mock = MockAdapterPort::new();
        for i in 0..MAX_ADAPTERS {
            let mut addr = [0u8; 20];
            addr[19] = i as u8;
            mock.configure_adapter(addr, vec![ID_1], u(i as u64), I256::ZERO)
                .unwrap();
        }

        // Reconfiguring an existing adapter at capacity still succeeds.
        let mut existing = [0u8; 20];
        existing[19] = 0;
        mock.configure_adapter(existing, vec![ID_2], u(99), I256::from_i64(5))
            .unwrap();
        assert_eq!(mock.real_assets(existing), Ok(u(99)));

        // Adding a (MAX_ADAPTERS + 1)-th distinct adapter fails cleanly.
        let mut extra = [0u8; 20];
        extra[0] = 0xEE;
        assert_eq!(
            mock.configure_adapter(extra, vec![ID_1], U256::ONE, I256::ZERO),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(mock.real_assets(extra), Err(VaultError::AdapterFailure));
    }

    #[test]
    fn call_recording_tracks_sequence_and_last_call_payload() {
        let mut mock = MockAdapterPort::new();
        mock.configure_adapter(ADAPTER_A, vec![ID_1], u(100), I256::from_i64(10))
            .unwrap();

        mock.allocate(ADAPTER_A, &[1, 2, 3], u(42), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(mock.call_count(ADAPTER_A), 1);
        assert_eq!(
            mock.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: false,
                sender: ALLOCATOR,
                assets: u(42),
                data: vec![1, 2, 3],
                selector: SEL_ALLOCATE,
            })
        );

        mock.deallocate(ADAPTER_A, &[9, 8], u(17), SEL_DEALLOCATE, SENTINEL)
            .unwrap();
        assert_eq!(mock.call_count(ADAPTER_A), 2);
        assert_eq!(
            mock.last_call(ADAPTER_A),
            Some(&MockAdapterCall {
                is_deallocate: true,
                sender: SENTINEL,
                assets: u(17),
                data: vec![9, 8],
                selector: SEL_DEALLOCATE,
            })
        );
    }

    #[test]
    fn registry_toggling_and_canonical_equality() {
        let mut registry = MockAdapterRegistry::new();
        assert_eq!(registry, MockAdapterRegistry::default());
        assert!(!registry.is_registered(ADAPTER_A));
        assert!(!registry.is_in_registry(ADAPTER_A));

        registry.register(ADAPTER_A);
        assert!(registry.is_registered(ADAPTER_A));
        assert!(registry.is_in_registry(ADAPTER_A));
        assert!(!registry.is_registered(ADAPTER_B));
        assert!(!registry.is_in_registry(ADAPTER_B));

        registry.set_registered(ADAPTER_B, true);
        assert!(registry.is_in_registry(ADAPTER_A));
        assert!(registry.is_in_registry(ADAPTER_B));

        registry.unregister(ADAPTER_A);
        assert!(!registry.is_registered(ADAPTER_A));
        assert!(!registry.is_in_registry(ADAPTER_A));
        assert!(registry.is_in_registry(ADAPTER_B));

        registry.set_registered(ADAPTER_B, false);
        assert!(!registry.is_in_registry(ADAPTER_B));
        assert_eq!(registry, MockAdapterRegistry::new());
    }

    #[test]
    fn max_values_and_call_count_overflow_never_panic() {
        let mut mock = MockAdapterPort::new();
        let pos_max = I256::from_parts(false, U256::MAX);
        let neg_max = I256::from_parts(true, U256::MAX);

        mock.configure_adapter(ADAPTER_A, vec![ID_1], U256::MAX, pos_max)
            .unwrap();
        assert_eq!(mock.real_assets(ADAPTER_A), Ok(U256::MAX));
        assert_eq!(mock.real_assets_raw(ADAPTER_A), U256::MAX);

        let alloc_res = mock
            .allocate(ADAPTER_A, b"max", U256::MAX, SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(alloc_res.change, pos_max);
        assert_eq!(mock.real_assets(ADAPTER_A), Ok(U256::MAX));

        mock.set_allocation_delta(ADAPTER_A, neg_max).unwrap();
        let dealloc_res = mock
            .deallocate(ADAPTER_A, b"min", U256::MAX, SEL_DEALLOCATE, SENTINEL)
            .unwrap();
        assert_eq!(dealloc_res.change, neg_max);
        assert_eq!(mock.last_call(ADAPTER_A).unwrap().assets, U256::MAX);

        // Saturating/overflow boundary on internal call_count fails cleanly without panicking.
        let prev_last_call = mock.last_call(ADAPTER_A).cloned();
        mock.adapters.get_mut(&ADAPTER_A).unwrap().call_count = u64::MAX;
        assert_eq!(
            mock.allocate(ADAPTER_A, b"overflow", U256::ONE, SEL_ALLOCATE, ALLOCATOR),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(mock.call_count(ADAPTER_A), u64::MAX);
        assert_eq!(mock.last_call(ADAPTER_A), prev_last_call.as_ref());
    }

    #[test]
    fn trait_object_dispatch_works_for_port_and_registry() {
        let mut port = MockAdapterPort::new();
        port.configure_adapter(ADAPTER_A, vec![ID_1], u(777), I256::from_i64(77))
            .unwrap();
        let mut registry = MockAdapterRegistry::new();
        registry.register(ADAPTER_A);

        let adapter_dyn: &mut dyn AdapterPort = &mut port;
        let registry_dyn: &dyn AdapterRegistryPort = &registry;

        assert!(registry_dyn.is_in_registry(ADAPTER_A));
        assert_eq!(adapter_dyn.real_assets(ADAPTER_A), Ok(u(777)));
        let out = adapter_dyn
            .allocate(ADAPTER_A, b"dyn", u(77), SEL_ALLOCATE, ALLOCATOR)
            .unwrap();
        assert_eq!(
            out,
            AllocationResultV1 {
                ids: vec![ID_1],
                change: I256::from_i64(77),
            }
        );
    }
}
