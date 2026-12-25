//! Gate-policy kernel for the Morpho Vault V2 reference suite.
//!
//! Mirrors the four permissioned-token gate slots and check predicates in
//! Morpho Vault V2 (`src/VaultV2.sol`, `src/interfaces/IVaultV2.sol`, and
//! `src/interfaces/IGate.sol`):
//!
//! - `receive_shares_gate` -> [`can_receive_shares`]
//! - `send_shares_gate` -> [`can_send_shares`]
//! - `receive_assets_gate` -> [`can_receive_assets`]
//! - `send_assets_gate` -> [`can_send_assets`]
//!
//! # Trust boundary
//!
//! This module is pure `no_std` deterministic policy dispatch over
//! [`VaultStorage`] and [`GatePredicatePort`]. Caller authorization and
//! curator timelock enforcement belong to the outer authority/timelock router:
//! setters in this module write the requested gate address directly (including
//! `[0u8; 20]` to disable/clear a gate) without role checks.
//!
//! External gate calls enter exclusively through [`GatePredicatePort`]. When a
//! gate address is `[0u8; 20]`, the policy allows the operation without
//! invoking the port. In [`can_receive_assets`], `account == vault` always
//! short-circuits to `Ok(true)` before reading storage or consulting the port,
//! matching `VaultV2.canReceiveAssets` (`account == address(this) || ...`).

use crate::storage_codec::{get_address, put_address, scalar_key, VaultStorage};
use crate::types::{ensure, Address, VaultError, VaultResult};

/// Storage namespace for the gate-policy kernel.
pub const MODULE: &str = "gates";

const ZERO_ADDRESS: Address = [0u8; 20];

/// Identifies one of the four Morpho Vault V2 gate slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateKind {
    ReceiveShares,
    SendShares,
    ReceiveAssets,
    SendAssets,
}

impl GateKind {
    const fn storage_field(self) -> &'static str {
        match self {
            Self::ReceiveShares => "receive_shares_gate",
            Self::SendShares => "send_shares_gate",
            Self::ReceiveAssets => "receive_assets_gate",
            Self::SendAssets => "send_assets_gate",
        }
    }

    /// Returns the `ErrorsLib`-equivalent [`VaultError`] for a denied check on this gate.
    pub const fn denied_error(self) -> VaultError {
        match self {
            Self::ReceiveShares => VaultError::CannotReceiveShares,
            Self::SendShares => VaultError::CannotSendShares,
            Self::ReceiveAssets => VaultError::CannotReceiveAssets,
            Self::SendAssets => VaultError::CannotSendAssets,
        }
    }
}

/// Host port for evaluating external Morpho Vault V2 gate contracts (`IGate.sol`).
///
/// Implementations are invoked only when the corresponding configured gate
/// address is non-zero (and, for `can_receive_assets`, only when
/// `account != vault`).
pub trait GatePredicatePort {
    /// Evaluates `IReceiveSharesGate(gate).canReceiveShares(account)`.
    fn can_receive_shares(&self, gate: Address, account: Address) -> VaultResult<bool>;

    /// Evaluates `ISendSharesGate(gate).canSendShares(account)`.
    fn can_send_shares(&self, gate: Address, account: Address) -> VaultResult<bool>;

    /// Evaluates `IReceiveAssetsGate(gate).canReceiveAssets(account)`.
    fn can_receive_assets(&self, gate: Address, account: Address) -> VaultResult<bool>;

    /// Evaluates `ISendAssetsGate(gate).canSendAssets(account)`.
    fn can_send_assets(&self, gate: Address, account: Address) -> VaultResult<bool>;
}

/// Deterministic [`GatePredicatePort`] that allows every account for every gate.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AllowAllPredicate;

impl GatePredicatePort for AllowAllPredicate {
    fn can_receive_shares(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
        Ok(true)
    }

    fn can_send_shares(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
        Ok(true)
    }

    fn can_receive_assets(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
        Ok(true)
    }

    fn can_send_assets(&self, _gate: Address, _account: Address) -> VaultResult<bool> {
        Ok(true)
    }
}

/// Reads the configured address for `kind` (`[0u8; 20]` when unset/disabled).
pub fn gate<S: VaultStorage + ?Sized>(storage: &S, kind: GateKind) -> VaultResult<Address> {
    let key = scalar_key(MODULE, kind.storage_field());
    get_address(storage, &key)
}

/// Writes the configured address for `kind`. Passing `[0u8; 20]` clears/disables the gate.
///
/// Caller authorization and timelock validation are owned by the outer router.
pub fn set_gate<S: VaultStorage + ?Sized>(
    storage: &mut S,
    kind: GateKind,
    gate_addr: Address,
) -> VaultResult<()> {
    let key = scalar_key(MODULE, kind.storage_field());
    put_address(storage, &key, gate_addr)
}

/// Reads `receiveSharesGate` (`[0u8; 20]` when disabled).
pub fn receive_shares_gate<S: VaultStorage + ?Sized>(storage: &S) -> VaultResult<Address> {
    gate(storage, GateKind::ReceiveShares)
}

/// Reads `sendSharesGate` (`[0u8; 20]` when disabled).
pub fn send_shares_gate<S: VaultStorage + ?Sized>(storage: &S) -> VaultResult<Address> {
    gate(storage, GateKind::SendShares)
}

/// Reads `receiveAssetsGate` (`[0u8; 20]` when disabled).
pub fn receive_assets_gate<S: VaultStorage + ?Sized>(storage: &S) -> VaultResult<Address> {
    gate(storage, GateKind::ReceiveAssets)
}

/// Reads `sendAssetsGate` (`[0u8; 20]` when disabled).
pub fn send_assets_gate<S: VaultStorage + ?Sized>(storage: &S) -> VaultResult<Address> {
    gate(storage, GateKind::SendAssets)
}

/// Sets `receiveSharesGate`. Passing `[0u8; 20]` disables the gate.
///
/// Caller authorization and timelock validation are owned by the outer router.
pub fn set_receive_shares_gate<S: VaultStorage + ?Sized>(
    storage: &mut S,
    gate_addr: Address,
) -> VaultResult<()> {
    set_gate(storage, GateKind::ReceiveShares, gate_addr)
}

/// Sets `sendSharesGate`. Passing `[0u8; 20]` disables the gate.
///
/// Caller authorization and timelock validation are owned by the outer router.
pub fn set_send_shares_gate<S: VaultStorage + ?Sized>(
    storage: &mut S,
    gate_addr: Address,
) -> VaultResult<()> {
    set_gate(storage, GateKind::SendShares, gate_addr)
}

/// Sets `receiveAssetsGate`. Passing `[0u8; 20]` disables the gate.
///
/// Caller authorization and timelock validation are owned by the outer router.
pub fn set_receive_assets_gate<S: VaultStorage + ?Sized>(
    storage: &mut S,
    gate_addr: Address,
) -> VaultResult<()> {
    set_gate(storage, GateKind::ReceiveAssets, gate_addr)
}

/// Sets `sendAssetsGate`. Passing `[0u8; 20]` disables the gate.
///
/// Caller authorization and timelock validation are owned by the outer router.
pub fn set_send_assets_gate<S: VaultStorage + ?Sized>(
    storage: &mut S,
    gate_addr: Address,
) -> VaultResult<()> {
    set_gate(storage, GateKind::SendAssets, gate_addr)
}

/// Mirrors `VaultV2.canReceiveShares(account)`.
///
/// Returns `Ok(true)` without invoking `port` when `receiveSharesGate` is zero.
pub fn can_receive_shares<S: VaultStorage + ?Sized, P: GatePredicatePort + ?Sized>(
    storage: &S,
    port: &P,
    account: Address,
) -> VaultResult<bool> {
    let gate_addr = receive_shares_gate(storage)?;
    if gate_addr == ZERO_ADDRESS {
        return Ok(true);
    }
    port.can_receive_shares(gate_addr, account)
}

/// Mirrors `VaultV2.canSendShares(account)`.
///
/// Returns `Ok(true)` without invoking `port` when `sendSharesGate` is zero.
pub fn can_send_shares<S: VaultStorage + ?Sized, P: GatePredicatePort + ?Sized>(
    storage: &S,
    port: &P,
    account: Address,
) -> VaultResult<bool> {
    let gate_addr = send_shares_gate(storage)?;
    if gate_addr == ZERO_ADDRESS {
        return Ok(true);
    }
    port.can_send_shares(gate_addr, account)
}

/// Mirrors `VaultV2.canReceiveAssets(account)` with explicit `vault` (`address(this)`).
///
/// Returns `Ok(true)` immediately when `account == vault` without reading
/// storage or invoking `port`, and returns `Ok(true)` without invoking `port`
/// when `receiveAssetsGate` is zero.
pub fn can_receive_assets<S: VaultStorage + ?Sized, P: GatePredicatePort + ?Sized>(
    storage: &S,
    port: &P,
    vault: Address,
    account: Address,
) -> VaultResult<bool> {
    if account == vault {
        return Ok(true);
    }
    let gate_addr = receive_assets_gate(storage)?;
    if gate_addr == ZERO_ADDRESS {
        return Ok(true);
    }
    port.can_receive_assets(gate_addr, account)
}

/// Mirrors `VaultV2.canSendAssets(account)`.
///
/// Returns `Ok(true)` without invoking `port` when `sendAssetsGate` is zero.
pub fn can_send_assets<S: VaultStorage + ?Sized, P: GatePredicatePort + ?Sized>(
    storage: &S,
    port: &P,
    account: Address,
) -> VaultResult<bool> {
    let gate_addr = send_assets_gate(storage)?;
    if gate_addr == ZERO_ADDRESS {
        return Ok(true);
    }
    port.can_send_assets(gate_addr, account)
}

/// Enforces `can_receive_shares`, returning [`VaultError::CannotReceiveShares`] on denial.
pub fn require_can_receive_shares<S: VaultStorage + ?Sized, P: GatePredicatePort + ?Sized>(
    storage: &S,
    port: &P,
    account: Address,
) -> VaultResult<()> {
    ensure(
        can_receive_shares(storage, port, account)?,
        GateKind::ReceiveShares.denied_error(),
    )
}

/// Enforces `can_send_shares`, returning [`VaultError::CannotSendShares`] on denial.
pub fn require_can_send_shares<S: VaultStorage + ?Sized, P: GatePredicatePort + ?Sized>(
    storage: &S,
    port: &P,
    account: Address,
) -> VaultResult<()> {
    ensure(
        can_send_shares(storage, port, account)?,
        GateKind::SendShares.denied_error(),
    )
}

/// Enforces `can_receive_assets`, returning [`VaultError::CannotReceiveAssets`] on denial.
pub fn require_can_receive_assets<S: VaultStorage + ?Sized, P: GatePredicatePort + ?Sized>(
    storage: &S,
    port: &P,
    vault: Address,
    account: Address,
) -> VaultResult<()> {
    ensure(
        can_receive_assets(storage, port, vault, account)?,
        GateKind::ReceiveAssets.denied_error(),
    )
}

/// Enforces `can_send_assets`, returning [`VaultError::CannotSendAssets`] on denial.
pub fn require_can_send_assets<S: VaultStorage + ?Sized, P: GatePredicatePort + ?Sized>(
    storage: &S,
    port: &P,
    account: Address,
) -> VaultResult<()> {
    ensure(
        can_send_assets(storage, port, account)?,
        GateKind::SendAssets.denied_error(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_codec::MemoryStorage;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    fn addr(tag: u8) -> Address {
        let mut out = [0u8; 20];
        out[19] = tag;
        out
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RecordedCall {
        kind: GateKind,
        gate: Address,
        account: Address,
    }

    struct MockPort {
        response: VaultResult<bool>,
        calls: RefCell<Vec<RecordedCall>>,
    }

    impl MockPort {
        fn new(response: VaultResult<bool>) -> Self {
            Self {
                response,
                calls: RefCell::new(Vec::new()),
            }
        }

        fn record(&self, kind: GateKind, gate: Address, account: Address) -> VaultResult<bool> {
            self.calls.borrow_mut().push(RecordedCall {
                kind,
                gate,
                account,
            });
            self.response
        }

        fn take_calls(&self) -> Vec<RecordedCall> {
            core::mem::take(&mut *self.calls.borrow_mut())
        }
    }

    impl GatePredicatePort for MockPort {
        fn can_receive_shares(&self, gate: Address, account: Address) -> VaultResult<bool> {
            self.record(GateKind::ReceiveShares, gate, account)
        }

        fn can_send_shares(&self, gate: Address, account: Address) -> VaultResult<bool> {
            self.record(GateKind::SendShares, gate, account)
        }

        fn can_receive_assets(&self, gate: Address, account: Address) -> VaultResult<bool> {
            self.record(GateKind::ReceiveAssets, gate, account)
        }

        fn can_send_assets(&self, gate: Address, account: Address) -> VaultResult<bool> {
            self.record(GateKind::SendAssets, gate, account)
        }
    }

    #[test]
    fn zero_gates_allow_all_four_paths_without_invoking_port() {
        let store = MemoryStorage::new();
        let port = MockPort::new(Err(VaultError::AdapterFailure));
        let vault = addr(0xAA);

        assert_eq!(receive_shares_gate(&store), Ok(ZERO_ADDRESS));
        assert_eq!(send_shares_gate(&store), Ok(ZERO_ADDRESS));
        assert_eq!(receive_assets_gate(&store), Ok(ZERO_ADDRESS));
        assert_eq!(send_assets_gate(&store), Ok(ZERO_ADDRESS));

        for account in [ZERO_ADDRESS, addr(0x01), vault] {
            assert_eq!(can_receive_shares(&store, &port, account), Ok(true));
            assert_eq!(can_send_shares(&store, &port, account), Ok(true));
            assert_eq!(can_receive_assets(&store, &port, vault, account), Ok(true));
            assert_eq!(can_send_assets(&store, &port, account), Ok(true));

            assert_eq!(require_can_receive_shares(&store, &port, account), Ok(()));
            assert_eq!(require_can_send_shares(&store, &port, account), Ok(()));
            assert_eq!(
                require_can_receive_assets(&store, &port, vault, account),
                Ok(())
            );
            assert_eq!(require_can_send_assets(&store, &port, account), Ok(()));
        }

        assert!(port.take_calls().is_empty());
    }

    #[test]
    fn setter_getter_roundtrip_isolation_and_clearing_with_zero() {
        let mut store = MemoryStorage::new();
        let g_rs = addr(0x11);
        let g_ss = addr(0x22);
        let g_ra = addr(0x33);
        let g_sa = addr(0x44);

        set_receive_shares_gate(&mut store, g_rs).unwrap();
        set_send_shares_gate(&mut store, g_ss).unwrap();
        set_receive_assets_gate(&mut store, g_ra).unwrap();
        set_send_assets_gate(&mut store, g_sa).unwrap();

        assert_eq!(receive_shares_gate(&store), Ok(g_rs));
        assert_eq!(send_shares_gate(&store), Ok(g_ss));
        assert_eq!(receive_assets_gate(&store), Ok(g_ra));
        assert_eq!(send_assets_gate(&store), Ok(g_sa));
        assert_eq!(gate(&store, GateKind::ReceiveShares), Ok(g_rs));
        assert_eq!(gate(&store, GateKind::SendShares), Ok(g_ss));
        assert_eq!(gate(&store, GateKind::ReceiveAssets), Ok(g_ra));
        assert_eq!(gate(&store, GateKind::SendAssets), Ok(g_sa));

        // Overwrite via generic helper and verify isolation.
        let g_rs_v2 = addr(0x12);
        set_gate(&mut store, GateKind::ReceiveShares, g_rs_v2).unwrap();
        assert_eq!(receive_shares_gate(&store), Ok(g_rs_v2));
        assert_eq!(send_shares_gate(&store), Ok(g_ss));
        assert_eq!(receive_assets_gate(&store), Ok(g_ra));
        assert_eq!(send_assets_gate(&store), Ok(g_sa));

        // Clear each gate back to zero and confirm port is no longer invoked.
        let err_port = MockPort::new(Err(VaultError::AdapterFailure));
        let user = addr(0x09);
        let vault = addr(0xAA);

        set_receive_shares_gate(&mut store, ZERO_ADDRESS).unwrap();
        assert_eq!(receive_shares_gate(&store), Ok(ZERO_ADDRESS));
        assert_eq!(send_shares_gate(&store), Ok(g_ss));
        assert_eq!(can_receive_shares(&store, &err_port, user), Ok(true));

        set_send_shares_gate(&mut store, ZERO_ADDRESS).unwrap();
        assert_eq!(send_shares_gate(&store), Ok(ZERO_ADDRESS));
        assert_eq!(can_send_shares(&store, &err_port, user), Ok(true));

        set_receive_assets_gate(&mut store, ZERO_ADDRESS).unwrap();
        assert_eq!(receive_assets_gate(&store), Ok(ZERO_ADDRESS));
        assert_eq!(can_receive_assets(&store, &err_port, vault, user), Ok(true));

        set_send_assets_gate(&mut store, ZERO_ADDRESS).unwrap();
        assert_eq!(send_assets_gate(&store), Ok(ZERO_ADDRESS));
        assert_eq!(can_send_assets(&store, &err_port, user), Ok(true));

        assert!(err_port.take_calls().is_empty());

        // Dynamic trait-object compatibility for both storage and port.
        let dyn_store: &mut dyn VaultStorage = &mut store;
        set_send_assets_gate(dyn_store, g_sa).unwrap();
        let dyn_port: &dyn GatePredicatePort = &AllowAllPredicate;
        assert_eq!(can_send_assets(dyn_store, dyn_port, user), Ok(true));
    }

    #[test]
    fn nonzero_gates_invoke_port_and_propagate_true_false_and_error() {
        let mut store = MemoryStorage::new();
        let g_rs = addr(0x11);
        let g_ss = addr(0x22);
        let g_ra = addr(0x33);
        let g_sa = addr(0x44);
        let vault = addr(0xAA);

        set_receive_shares_gate(&mut store, g_rs).unwrap();
        set_send_shares_gate(&mut store, g_ss).unwrap();
        set_receive_assets_gate(&mut store, g_ra).unwrap();
        set_send_assets_gate(&mut store, g_sa).unwrap();

        for response in [Ok(true), Ok(false), Err(VaultError::AdapterFailure)] {
            for account in [addr(0x01), ZERO_ADDRESS] {
                let port = MockPort::new(response);

                assert_eq!(can_receive_shares(&store, &port, account), response);
                assert_eq!(can_send_shares(&store, &port, account), response);
                assert_eq!(can_receive_assets(&store, &port, vault, account), response);
                assert_eq!(can_send_assets(&store, &port, account), response);

                assert_eq!(
                    port.take_calls(),
                    alloc::vec![
                        RecordedCall {
                            kind: GateKind::ReceiveShares,
                            gate: g_rs,
                            account,
                        },
                        RecordedCall {
                            kind: GateKind::SendShares,
                            gate: g_ss,
                            account,
                        },
                        RecordedCall {
                            kind: GateKind::ReceiveAssets,
                            gate: g_ra,
                            account,
                        },
                        RecordedCall {
                            kind: GateKind::SendAssets,
                            gate: g_sa,
                            account,
                        },
                    ]
                );
            }
        }
    }

    #[test]
    fn require_can_maps_denials_and_propagates_port_errors() {
        let mut store = MemoryStorage::new();
        set_receive_shares_gate(&mut store, addr(0x11)).unwrap();
        set_send_shares_gate(&mut store, addr(0x22)).unwrap();
        set_receive_assets_gate(&mut store, addr(0x33)).unwrap();
        set_send_assets_gate(&mut store, addr(0x44)).unwrap();

        let vault = addr(0xAA);
        let user = addr(0x07);

        let allow = MockPort::new(Ok(true));
        assert_eq!(require_can_receive_shares(&store, &allow, user), Ok(()));
        assert_eq!(require_can_send_shares(&store, &allow, user), Ok(()));
        assert_eq!(
            require_can_receive_assets(&store, &allow, vault, user),
            Ok(())
        );
        assert_eq!(require_can_send_assets(&store, &allow, user), Ok(()));

        let deny = MockPort::new(Ok(false));
        assert_eq!(
            require_can_receive_shares(&store, &deny, user),
            Err(VaultError::CannotReceiveShares)
        );
        assert_eq!(
            require_can_send_shares(&store, &deny, user),
            Err(VaultError::CannotSendShares)
        );
        assert_eq!(
            require_can_receive_assets(&store, &deny, vault, user),
            Err(VaultError::CannotReceiveAssets)
        );
        assert_eq!(
            require_can_send_assets(&store, &deny, user),
            Err(VaultError::CannotSendAssets)
        );

        let fail = MockPort::new(Err(VaultError::AdapterFailure));
        assert_eq!(
            require_can_receive_shares(&store, &fail, user),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(
            require_can_send_shares(&store, &fail, user),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(
            require_can_receive_assets(&store, &fail, vault, user),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(
            require_can_send_assets(&store, &fail, user),
            Err(VaultError::AdapterFailure)
        );
    }

    #[test]
    fn receive_assets_allows_vault_self_before_consulting_gate_or_port() {
        let mut store = MemoryStorage::new();
        let vault = addr(0xAA);
        let user = addr(0x0B);

        set_receive_shares_gate(&mut store, addr(0x11)).unwrap();
        set_send_shares_gate(&mut store, addr(0x22)).unwrap();
        set_receive_assets_gate(&mut store, addr(0x33)).unwrap();
        set_send_assets_gate(&mut store, addr(0x44)).unwrap();

        // Vault self is always allowed to receive assets even if port denies or errors.
        let deny_port = MockPort::new(Ok(false));
        assert_eq!(
            can_receive_assets(&store, &deny_port, vault, vault),
            Ok(true)
        );
        assert_eq!(
            require_can_receive_assets(&store, &deny_port, vault, vault),
            Ok(())
        );
        assert!(deny_port.take_calls().is_empty());

        let err_port = MockPort::new(Err(VaultError::AdapterFailure));
        assert_eq!(
            can_receive_assets(&store, &err_port, vault, vault),
            Ok(true)
        );
        assert_eq!(
            require_can_receive_assets(&store, &err_port, vault, vault),
            Ok(())
        );
        assert!(err_port.take_calls().is_empty());

        // Non-vault accounts still hit the receive_assets gate.
        assert_eq!(
            can_receive_assets(&store, &deny_port, vault, user),
            Ok(false)
        );
        assert_eq!(
            can_receive_assets(&store, &err_port, vault, user),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(deny_port.take_calls().len(), 1);
        assert_eq!(err_port.take_calls().len(), 1);

        // Other three gates do NOT exempt vault self (matching VaultV2.sol).
        assert_eq!(can_receive_shares(&store, &deny_port, vault), Ok(false));
        assert_eq!(can_send_shares(&store, &deny_port, vault), Ok(false));
        assert_eq!(can_send_assets(&store, &deny_port, vault), Ok(false));
        assert_eq!(deny_port.take_calls().len(), 3);

        // Short-circuit happens even before reading receive_assets_gate storage.
        let key = scalar_key(MODULE, GateKind::ReceiveAssets.storage_field());
        store.put(&key, &[0u8; 19]);
        assert_eq!(
            can_receive_assets(&store, &err_port, vault, vault),
            Ok(true)
        );
        assert!(err_port.take_calls().is_empty());
        assert_eq!(
            can_receive_assets(&store, &err_port, vault, user),
            Err(VaultError::StorageFailure)
        );
        assert!(err_port.take_calls().is_empty());
    }

    #[test]
    fn allow_all_predicate_permits_all_four_nonzero_gates() {
        let mut store = MemoryStorage::new();
        set_receive_shares_gate(&mut store, addr(0x11)).unwrap();
        set_send_shares_gate(&mut store, addr(0x22)).unwrap();
        set_receive_assets_gate(&mut store, addr(0x33)).unwrap();
        set_send_assets_gate(&mut store, addr(0x44)).unwrap();

        let port = AllowAllPredicate;
        let vault = addr(0xAA);
        let user = addr(0x05);

        assert_eq!(can_receive_shares(&store, &port, user), Ok(true));
        assert_eq!(can_send_shares(&store, &port, user), Ok(true));
        assert_eq!(can_receive_assets(&store, &port, vault, user), Ok(true));
        assert_eq!(can_send_assets(&store, &port, user), Ok(true));
        assert_eq!(require_can_receive_shares(&store, &port, user), Ok(()));
        assert_eq!(require_can_send_shares(&store, &port, user), Ok(()));
        assert_eq!(
            require_can_receive_assets(&store, &port, vault, user),
            Ok(())
        );
        assert_eq!(require_can_send_assets(&store, &port, user), Ok(()));
    }

    #[test]
    fn corrupt_gate_storage_fails_without_invoking_port() {
        let mut store = MemoryStorage::new();
        let port = MockPort::new(Ok(true));
        let vault = addr(0xAA);
        let user = addr(0x01);

        for kind in [
            GateKind::ReceiveShares,
            GateKind::SendShares,
            GateKind::ReceiveAssets,
            GateKind::SendAssets,
        ] {
            let key = scalar_key(MODULE, kind.storage_field());
            store.put(&key, &[0xFF; 19]);
        }

        assert_eq!(receive_shares_gate(&store), Err(VaultError::StorageFailure));
        assert_eq!(send_shares_gate(&store), Err(VaultError::StorageFailure));
        assert_eq!(receive_assets_gate(&store), Err(VaultError::StorageFailure));
        assert_eq!(send_assets_gate(&store), Err(VaultError::StorageFailure));

        assert_eq!(
            can_receive_shares(&store, &port, user),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            can_send_shares(&store, &port, user),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            can_receive_assets(&store, &port, vault, user),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            can_send_assets(&store, &port, user),
            Err(VaultError::StorageFailure)
        );
        assert!(port.take_calls().is_empty());
    }
}
