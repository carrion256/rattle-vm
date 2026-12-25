//! Morpho Vault V2 role and authority kernel.
//!
//! # Trust boundary and Morpho Vault V2 alignment
//!
//! Pure `no_std + alloc` deterministic state machine over [`VaultStorage`]
//! (`storage_codec`). Performs no host I/O, emits no logs/events, and owns no
//! timelock or gate logic (the outer router applies timelocks before invoking
//! timelocked curator transitions).
//!
//! Role semantics mirror Morpho Vault V2 (`VaultV2.sol`, `IVaultV2.sol`):
//!
//! - `owner` (`set_owner`, `set_curator`, `set_is_sentinel`): only `owner` may
//!   transfer ownership, appoint/clear the curator, or toggle sentinels
//!   (`VaultV2.sol` `setOwner` / `setCurator` / `setIsSentinel`).
//! - `curator` (`set_is_allocator`): only `curator` may manage allocators
//!   (`VaultV2.sol` `submit` checks `msg.sender == curator`; `owner` is not
//!   implicitly authorized to submit curator actions). In `VaultV2.sol`,
//!   `setIsAllocator` itself checks `timelocked()`, allowing any executor after
//!   a curator-submitted timelock expires; because timelock enforcement lives
//!   in the router, this kernel enforces `caller == curator` directly.
//! - Zero-address policy: [`initialize`] rejects `ZERO_ADDRESS` for `owner` and
//!   `curator` with [`VaultError::ZeroAddress`]. Setters mirror `VaultV2.sol`
//!   ("Zero checks are not systematically performed") for target addresses
//!   (allowing ownership renunciation via `set_owner(_, ZERO_ADDRESS)` and
//!   clearing the curator via `set_curator(_, ZERO_ADDRESS)`), while all caller
//!   authorization checks reject `ZERO_ADDRESS` with [`VaultError::Unauthorized`]
//!   so uninitialized or renounced slots can never authenticate `[0u8; 20]`.
//! - Role enforcement helpers (`require_curator_or_owner`,
//!   `require_allocator_or_curator_or_owner`,
//!   `require_sentinel_curator_or_owner`) implement the exact disjunctive
//!   predicates named by their signatures for router/core convenience. Note
//!   that `VaultV2.sol` itself keeps roles strictly separated (e.g. `owner` is
//!   not implicitly a curator, sentinel, or allocator in `VaultV2.sol`).

use alloc::vec::Vec;

use crate::storage_codec::{
    get_address, get_bool, map_key, put_address, put_bool, scalar_key, VaultStorage,
};
use crate::types::{ensure, Address, VaultError, VaultResult};

/// Storage namespace for the authority kernel.
pub const MODULE: &str = "authority";

const ZERO_ADDRESS: Address = [0u8; 20];

const FIELD_INITIALIZED: &str = "initialized";
const FIELD_OWNER: &str = "owner";
const FIELD_CURATOR: &str = "curator";
const FIELD_IS_SENTINEL: &str = "is_sentinel";
const FIELD_IS_ALLOCATOR: &str = "is_allocator";

fn initialized_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_INITIALIZED)
}

fn owner_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_OWNER)
}

fn curator_key() -> Vec<u8> {
    scalar_key(MODULE, FIELD_CURATOR)
}

fn sentinel_key(account: Address) -> Vec<u8> {
    map_key(MODULE, FIELD_IS_SENTINEL, &account)
}

fn allocator_key(account: Address) -> Vec<u8> {
    map_key(MODULE, FIELD_IS_ALLOCATOR, &account)
}

fn require_curator<S: VaultStorage + ?Sized>(s: &S, caller: Address) -> VaultResult<()> {
    ensure(caller != ZERO_ADDRESS, VaultError::Unauthorized)?;
    let current_curator = get_address(s, &curator_key())?;
    ensure(caller == current_curator, VaultError::Unauthorized)
}

/// Returns the current vault owner (`[0u8; 20]` when unset or unreadable).
pub fn owner<S: VaultStorage + ?Sized>(s: &S) -> Address {
    get_address(s, &owner_key()).unwrap_or(ZERO_ADDRESS)
}

/// Returns the current vault curator (`[0u8; 20]` when unset or unreadable).
pub fn curator<S: VaultStorage + ?Sized>(s: &S) -> Address {
    get_address(s, &curator_key()).unwrap_or(ZERO_ADDRESS)
}

/// Initializes the vault `owner` and `curator` roles.
///
/// # Zero-address validation
/// Rejects `ZERO_ADDRESS` (`[0u8; 20]`) for either `owner` or `curator` with
/// [`VaultError::ZeroAddress`], leaving storage unmodified.
///
/// # Deterministic idempotence policy (strictly one-shot)
/// Initialization is tracked via the `("authority", "initialized")` boolean
/// scalar (and also guards against pre-seeded non-zero `owner` / `curator`
/// slots). Once initialized, **every** subsequent call to `initialize` —
/// regardless of whether arguments match or differ, and even if `owner` or
/// `curator` was later cleared to `ZERO_ADDRESS` — deterministically fails
/// with [`VaultError::Unauthorized`] without mutating storage.
pub fn initialize<S: VaultStorage + ?Sized>(
    s: &mut S,
    owner: Address,
    curator: Address,
) -> VaultResult<()> {
    let init_key = initialized_key();
    let own_key = owner_key();
    let cur_key = curator_key();

    let already_initialized = get_bool(s, &init_key)?
        || get_address(s, &own_key)? != ZERO_ADDRESS
        || get_address(s, &cur_key)? != ZERO_ADDRESS;
    ensure(!already_initialized, VaultError::Unauthorized)?;

    ensure(owner != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    ensure(curator != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    put_address(s, &own_key, owner)?;
    put_address(s, &cur_key, curator)?;
    put_bool(s, &init_key, true)?;
    Ok(())
}

/// Transfers vault ownership to `new_owner`.
///
/// Mirrors `VaultV2.sol::setOwner`: only the current non-zero `owner` may call.
/// Setting `new_owner` to `ZERO_ADDRESS` is allowed (ownership renunciation);
/// thereafter no caller, including `ZERO_ADDRESS`, satisfies [`require_owner`].
pub fn set_owner<S: VaultStorage + ?Sized>(
    s: &mut S,
    caller: Address,
    new_owner: Address,
) -> VaultResult<()> {
    require_owner(s, caller)?;
    put_address(s, &owner_key(), new_owner)
}

/// Sets the vault curator to `new_curator`.
///
/// Mirrors `VaultV2.sol::setCurator`: only the current non-zero `owner` may
/// call (the curator cannot reassign itself). Setting `new_curator` to
/// `ZERO_ADDRESS` is allowed and disables curator-gated setters until `owner`
/// appoints a new curator.
pub fn set_curator<S: VaultStorage + ?Sized>(
    s: &mut S,
    caller: Address,
    new_curator: Address,
) -> VaultResult<()> {
    require_owner(s, caller)?;
    put_address(s, &curator_key(), new_curator)
}

/// Returns whether `account` currently holds the sentinel role (`false` when unset or unreadable).
pub fn is_sentinel<S: VaultStorage + ?Sized>(s: &S, account: Address) -> bool {
    get_bool(s, &sentinel_key(account)).unwrap_or(false)
}

/// Grants or revokes the sentinel role for `account`.
///
/// Mirrors `VaultV2.sol::setIsSentinel`: only the current non-zero `owner` may
/// call. Target `account` is not zero-checked, matching `VaultV2.sol`
/// ("Zero checks are not systematically performed").
pub fn set_is_sentinel<S: VaultStorage + ?Sized>(
    s: &mut S,
    caller: Address,
    account: Address,
    value: bool,
) -> VaultResult<()> {
    require_owner(s, caller)?;
    put_bool(s, &sentinel_key(account), value)
}

/// Returns whether `account` currently holds the allocator role (`false` when unset or unreadable).
pub fn is_allocator<S: VaultStorage + ?Sized>(s: &S, account: Address) -> bool {
    get_bool(s, &allocator_key(account)).unwrap_or(false)
}

/// Grants or revokes the allocator role for `account`.
///
/// Mirrors `VaultV2.sol` curator-only authority for `setIsAllocator`: only the
/// current non-zero `curator` may call (not `owner`, unless `owner == curator`).
/// Timelock queueing/expiry is handled by the outer router, not this kernel.
/// Target `account` is not zero-checked, matching `VaultV2.sol`.
pub fn set_is_allocator<S: VaultStorage + ?Sized>(
    s: &mut S,
    caller: Address,
    account: Address,
    value: bool,
) -> VaultResult<()> {
    require_curator(s, caller)?;
    put_bool(s, &allocator_key(account), value)
}

/// Requires `caller` to be the current non-zero `owner`.
pub fn require_owner<S: VaultStorage + ?Sized>(s: &S, caller: Address) -> VaultResult<()> {
    ensure(caller != ZERO_ADDRESS, VaultError::Unauthorized)?;
    let current_owner = get_address(s, &owner_key())?;
    ensure(caller == current_owner, VaultError::Unauthorized)
}

/// Requires `caller` to be non-zero and either `curator` or `owner`.
pub fn require_curator_or_owner<S: VaultStorage + ?Sized>(
    s: &S,
    caller: Address,
) -> VaultResult<()> {
    ensure(caller != ZERO_ADDRESS, VaultError::Unauthorized)?;
    let is_cur = caller == get_address(s, &curator_key())?;
    let is_own = caller == get_address(s, &owner_key())?;
    ensure(is_cur || is_own, VaultError::Unauthorized)
}

/// Requires `caller` to be non-zero and an `allocator`, `curator`, or `owner`.
pub fn require_allocator_or_curator_or_owner<S: VaultStorage + ?Sized>(
    s: &S,
    caller: Address,
) -> VaultResult<()> {
    ensure(caller != ZERO_ADDRESS, VaultError::Unauthorized)?;
    let is_alloc = get_bool(s, &allocator_key(caller))?;
    let is_cur = caller == get_address(s, &curator_key())?;
    let is_own = caller == get_address(s, &owner_key())?;
    ensure(is_alloc || is_cur || is_own, VaultError::Unauthorized)
}

/// Requires `caller` to be non-zero and a `sentinel`, `curator`, or `owner`.
pub fn require_sentinel_curator_or_owner<S: VaultStorage + ?Sized>(
    s: &S,
    caller: Address,
) -> VaultResult<()> {
    ensure(caller != ZERO_ADDRESS, VaultError::Unauthorized)?;
    let is_sent = get_bool(s, &sentinel_key(caller))?;
    let is_cur = caller == get_address(s, &curator_key())?;
    let is_own = caller == get_address(s, &owner_key())?;
    ensure(is_sent || is_cur || is_own, VaultError::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_codec::MemoryStorage;

    const OWNER: Address = [0x11; 20];
    const OWNER_2: Address = [0x12; 20];
    const CURATOR: Address = [0x21; 20];
    const CURATOR_2: Address = [0x22; 20];
    const SENTINEL: Address = [0x31; 20];
    const SENTINEL_2: Address = [0x32; 20];
    const ALLOCATOR: Address = [0x41; 20];
    const ALLOCATOR_2: Address = [0x42; 20];
    const STRANGER: Address = [0x99; 20];

    fn setup() -> MemoryStorage {
        let mut s = MemoryStorage::new();
        initialize(&mut s, OWNER, CURATOR).unwrap();
        s
    }

    #[test]
    fn uninitialized_defaults_and_fail_closed_checks() {
        let mut s = MemoryStorage::new();
        assert_eq!(MODULE, "authority");
        assert_eq!(owner(&s), ZERO_ADDRESS);
        assert_eq!(curator(&s), ZERO_ADDRESS);
        assert!(!is_sentinel(&s, OWNER));
        assert!(!is_sentinel(&s, ZERO_ADDRESS));
        assert!(!is_allocator(&s, CURATOR));
        assert!(!is_allocator(&s, ZERO_ADDRESS));

        // Zero address and non-zero callers must never authenticate against uninitialized zero slots.
        for caller in [ZERO_ADDRESS, OWNER, CURATOR, STRANGER] {
            assert_eq!(require_owner(&s, caller), Err(VaultError::Unauthorized));
            assert_eq!(
                require_curator_or_owner(&s, caller),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                require_allocator_or_curator_or_owner(&s, caller),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                require_sentinel_curator_or_owner(&s, caller),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                set_owner(&mut s, caller, OWNER),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                set_curator(&mut s, caller, CURATOR),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                set_is_sentinel(&mut s, caller, SENTINEL, true),
                Err(VaultError::Unauthorized)
            );
            assert_eq!(
                set_is_allocator(&mut s, caller, ALLOCATOR, true),
                Err(VaultError::Unauthorized)
            );
        }
        assert!(s.is_empty());
    }

    #[test]
    fn initialize_sets_roles_and_rejects_zero_addresses_without_partial_writes() {
        let mut s = MemoryStorage::new();

        assert_eq!(
            initialize(&mut s, ZERO_ADDRESS, CURATOR),
            Err(VaultError::ZeroAddress)
        );
        assert!(s.is_empty());

        assert_eq!(
            initialize(&mut s, OWNER, ZERO_ADDRESS),
            Err(VaultError::ZeroAddress)
        );
        assert!(s.is_empty());

        assert_eq!(
            initialize(&mut s, ZERO_ADDRESS, ZERO_ADDRESS),
            Err(VaultError::ZeroAddress)
        );
        assert!(s.is_empty());

        initialize(&mut s, OWNER, CURATOR).unwrap();
        assert_eq!(owner(&s), OWNER);
        assert_eq!(curator(&s), CURATOR);
        assert!(!is_sentinel(&s, OWNER));
        assert!(!is_allocator(&s, CURATOR));

        // Same address for owner and curator is permitted on a fresh store.
        let mut shared = MemoryStorage::new();
        initialize(&mut shared, OWNER, OWNER).unwrap();
        assert_eq!(owner(&shared), OWNER);
        assert_eq!(curator(&shared), OWNER);
    }

    #[test]
    fn initialize_is_strictly_one_shot_even_after_renouncing_roles() {
        let mut s = setup();
        let snapshot = s.clone();

        // Identical args, different args, and zero args all fail with Unauthorized.
        assert_eq!(
            initialize(&mut s, OWNER, CURATOR),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            initialize(&mut s, OWNER_2, CURATOR_2),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            initialize(&mut s, ZERO_ADDRESS, ZERO_ADDRESS),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(s, snapshot);

        // Even if both curator and owner are cleared to ZERO_ADDRESS, re-init stays blocked.
        set_curator(&mut s, OWNER, ZERO_ADDRESS).unwrap();
        set_owner(&mut s, OWNER, ZERO_ADDRESS).unwrap();
        assert_eq!(owner(&s), ZERO_ADDRESS);
        assert_eq!(curator(&s), ZERO_ADDRESS);
        assert_eq!(
            initialize(&mut s, OWNER_2, CURATOR_2),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(owner(&s), ZERO_ADDRESS);
        assert_eq!(curator(&s), ZERO_ADDRESS);

        // Pre-seeded raw owner/curator without the initialized flag also blocks initialize.
        let mut preseeded = MemoryStorage::new();
        put_address(&mut preseeded, &owner_key(), OWNER).unwrap();
        assert_eq!(
            initialize(&mut preseeded, OWNER_2, CURATOR_2),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(owner(&preseeded), OWNER);
    }

    #[test]
    fn set_owner_success_unauthorized_and_zero_address() {
        let mut s = setup();
        set_is_sentinel(&mut s, OWNER, SENTINEL, true).unwrap();
        set_is_allocator(&mut s, CURATOR, ALLOCATOR, true).unwrap();

        // Unauthorized callers (curator, sentinel, allocator, stranger, zero).
        for bad_caller in [CURATOR, SENTINEL, ALLOCATOR, STRANGER, ZERO_ADDRESS] {
            assert_eq!(
                set_owner(&mut s, bad_caller, OWNER_2),
                Err(VaultError::Unauthorized)
            );
        }
        assert_eq!(owner(&s), OWNER);

        // No-op self-transfer succeeds.
        set_owner(&mut s, OWNER, OWNER).unwrap();
        assert_eq!(owner(&s), OWNER);

        // Authorized transfer rotates ownership; previous owner loses authority.
        set_owner(&mut s, OWNER, OWNER_2).unwrap();
        assert_eq!(owner(&s), OWNER_2);
        assert_eq!(
            set_owner(&mut s, OWNER, OWNER),
            Err(VaultError::Unauthorized)
        );

        // Zero target renounces ownership (matches VaultV2.sol); zero caller cannot reclaim.
        set_owner(&mut s, OWNER_2, ZERO_ADDRESS).unwrap();
        assert_eq!(owner(&s), ZERO_ADDRESS);
        assert_eq!(
            set_owner(&mut s, ZERO_ADDRESS, STRANGER),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            set_owner(&mut s, OWNER_2, OWNER_2),
            Err(VaultError::Unauthorized)
        );
    }

    #[test]
    fn set_curator_success_unauthorized_and_zero_address() {
        let mut s = setup();
        set_is_sentinel(&mut s, OWNER, SENTINEL, true).unwrap();
        set_is_allocator(&mut s, CURATOR, ALLOCATOR, true).unwrap();

        // Only owner may set curator (curator cannot reassign itself).
        for bad_caller in [CURATOR, SENTINEL, ALLOCATOR, STRANGER, ZERO_ADDRESS] {
            assert_eq!(
                set_curator(&mut s, bad_caller, CURATOR_2),
                Err(VaultError::Unauthorized)
            );
        }
        assert_eq!(curator(&s), CURATOR);

        // Owner rotates curator.
        set_curator(&mut s, OWNER, CURATOR_2).unwrap();
        assert_eq!(curator(&s), CURATOR_2);

        // Old curator loses allocator-management rights; new curator gains them.
        assert_eq!(
            set_is_allocator(&mut s, CURATOR, ALLOCATOR_2, true),
            Err(VaultError::Unauthorized)
        );
        set_is_allocator(&mut s, CURATOR_2, ALLOCATOR_2, true).unwrap();
        assert!(is_allocator(&s, ALLOCATOR_2));

        // Zero target clears curator (matches VaultV2.sol); zero caller cannot act as curator.
        set_curator(&mut s, OWNER, ZERO_ADDRESS).unwrap();
        assert_eq!(curator(&s), ZERO_ADDRESS);
        assert_eq!(
            set_is_allocator(&mut s, ZERO_ADDRESS, STRANGER, true),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            set_is_allocator(&mut s, CURATOR_2, ALLOCATOR_2, false),
            Err(VaultError::Unauthorized)
        );

        // Owner can appoint a curator again after clearing.
        set_curator(&mut s, OWNER, CURATOR).unwrap();
        assert_eq!(curator(&s), CURATOR);
    }

    #[test]
    fn set_is_sentinel_success_unauthorized_and_zero_address() {
        let mut s = setup();
        set_is_allocator(&mut s, CURATOR, ALLOCATOR, true).unwrap();

        // Only owner may set sentinel (curator, existing sentinel, allocator, stranger, zero fail).
        set_is_sentinel(&mut s, OWNER, SENTINEL, true).unwrap();
        assert!(is_sentinel(&s, SENTINEL));

        for bad_caller in [CURATOR, SENTINEL, ALLOCATOR, STRANGER, ZERO_ADDRESS] {
            assert_eq!(
                set_is_sentinel(&mut s, bad_caller, SENTINEL_2, true),
                Err(VaultError::Unauthorized)
            );
        }
        assert!(!is_sentinel(&s, SENTINEL_2));

        // Repeat true (no-op) and revoke to false.
        set_is_sentinel(&mut s, OWNER, SENTINEL, true).unwrap();
        assert!(is_sentinel(&s, SENTINEL));
        set_is_sentinel(&mut s, OWNER, SENTINEL, false).unwrap();
        assert!(!is_sentinel(&s, SENTINEL));

        // Zero-address target mirrors VaultV2.sol (stored in map, never authorizes zero caller).
        set_is_sentinel(&mut s, OWNER, ZERO_ADDRESS, true).unwrap();
        assert!(is_sentinel(&s, ZERO_ADDRESS));
        assert_eq!(
            require_sentinel_curator_or_owner(&s, ZERO_ADDRESS),
            Err(VaultError::Unauthorized)
        );
        set_is_sentinel(&mut s, OWNER, ZERO_ADDRESS, false).unwrap();
        assert!(!is_sentinel(&s, ZERO_ADDRESS));
    }

    #[test]
    fn set_is_allocator_success_unauthorized_and_zero_address() {
        let mut s = setup();
        set_is_sentinel(&mut s, OWNER, SENTINEL, true).unwrap();

        // Mirrors VaultV2.sol: only curator may set allocators; owner is rejected when owner != curator.
        for bad_caller in [OWNER, SENTINEL, ALLOCATOR, STRANGER, ZERO_ADDRESS] {
            assert_eq!(
                set_is_allocator(&mut s, bad_caller, ALLOCATOR, true),
                Err(VaultError::Unauthorized)
            );
        }
        assert!(!is_allocator(&s, ALLOCATOR));

        // Curator grants, repeats (no-op), and revokes allocator.
        set_is_allocator(&mut s, CURATOR, ALLOCATOR, true).unwrap();
        assert!(is_allocator(&s, ALLOCATOR));
        set_is_allocator(&mut s, CURATOR, ALLOCATOR, true).unwrap();
        assert!(is_allocator(&s, ALLOCATOR));

        // Existing allocator cannot grant/revoke allocators.
        assert_eq!(
            set_is_allocator(&mut s, ALLOCATOR, ALLOCATOR_2, true),
            Err(VaultError::Unauthorized)
        );

        set_is_allocator(&mut s, CURATOR, ALLOCATOR, false).unwrap();
        assert!(!is_allocator(&s, ALLOCATOR));

        // Zero-address target mirrors VaultV2.sol (stored in map, never authorizes zero caller).
        set_is_allocator(&mut s, CURATOR, ZERO_ADDRESS, true).unwrap();
        assert!(is_allocator(&s, ZERO_ADDRESS));
        assert_eq!(
            require_allocator_or_curator_or_owner(&s, ZERO_ADDRESS),
            Err(VaultError::Unauthorized)
        );
        set_is_allocator(&mut s, CURATOR, ZERO_ADDRESS, false).unwrap();
        assert!(!is_allocator(&s, ZERO_ADDRESS));

        // When owner == curator, the shared address may call both owner and curator setters.
        set_curator(&mut s, OWNER, OWNER).unwrap();
        set_is_allocator(&mut s, OWNER, ALLOCATOR_2, true).unwrap();
        assert!(is_allocator(&s, ALLOCATOR_2));
    }

    #[test]
    fn sentinel_and_allocator_maps_are_isolated_by_account_and_role() {
        let mut s = setup();

        // Grant sentinel to SENTINEL and allocator to ALLOCATOR; verify no cross-account or cross-role leakage.
        set_is_sentinel(&mut s, OWNER, SENTINEL, true).unwrap();
        set_is_allocator(&mut s, CURATOR, ALLOCATOR, true).unwrap();

        assert!(is_sentinel(&s, SENTINEL));
        assert!(!is_sentinel(&s, SENTINEL_2));
        assert!(!is_sentinel(&s, ALLOCATOR));
        assert!(!is_sentinel(&s, OWNER));
        assert!(!is_sentinel(&s, CURATOR));

        assert!(is_allocator(&s, ALLOCATOR));
        assert!(!is_allocator(&s, ALLOCATOR_2));
        assert!(!is_allocator(&s, SENTINEL));
        assert!(!is_allocator(&s, OWNER));
        assert!(!is_allocator(&s, CURATOR));

        // Same account holding both sentinel and allocator can have each role toggled independently.
        set_is_allocator(&mut s, CURATOR, SENTINEL, true).unwrap();
        assert!(is_sentinel(&s, SENTINEL));
        assert!(is_allocator(&s, SENTINEL));

        set_is_sentinel(&mut s, OWNER, SENTINEL, false).unwrap();
        assert!(!is_sentinel(&s, SENTINEL));
        assert!(is_allocator(&s, SENTINEL));

        // Mutating account B leaves account A untouched.
        set_is_sentinel(&mut s, OWNER, SENTINEL_2, true).unwrap();
        set_is_allocator(&mut s, CURATOR, ALLOCATOR_2, true).unwrap();
        set_is_allocator(&mut s, CURATOR, ALLOCATOR, false).unwrap();
        assert!(is_sentinel(&s, SENTINEL_2));
        assert!(!is_sentinel(&s, SENTINEL));
        assert!(!is_allocator(&s, ALLOCATOR));
        assert!(is_allocator(&s, ALLOCATOR_2));
        assert!(is_allocator(&s, SENTINEL));
    }

    #[test]
    fn role_enforcement_helpers_match_exact_permission_matrix() {
        let mut s = setup();
        set_is_sentinel(&mut s, OWNER, SENTINEL, true).unwrap();
        set_is_allocator(&mut s, CURATOR, ALLOCATOR, true).unwrap();

        // require_owner: owner only.
        assert_eq!(require_owner(&s, OWNER), Ok(()));
        for caller in [CURATOR, SENTINEL, ALLOCATOR, STRANGER, ZERO_ADDRESS] {
            assert_eq!(require_owner(&s, caller), Err(VaultError::Unauthorized));
        }

        // require_curator_or_owner: owner or curator only.
        for caller in [OWNER, CURATOR] {
            assert_eq!(require_curator_or_owner(&s, caller), Ok(()));
        }
        for caller in [SENTINEL, ALLOCATOR, STRANGER, ZERO_ADDRESS] {
            assert_eq!(
                require_curator_or_owner(&s, caller),
                Err(VaultError::Unauthorized)
            );
        }

        // require_allocator_or_curator_or_owner: allocator, curator, or owner only.
        for caller in [OWNER, CURATOR, ALLOCATOR] {
            assert_eq!(require_allocator_or_curator_or_owner(&s, caller), Ok(()));
        }
        for caller in [SENTINEL, STRANGER, ZERO_ADDRESS] {
            assert_eq!(
                require_allocator_or_curator_or_owner(&s, caller),
                Err(VaultError::Unauthorized)
            );
        }

        // require_sentinel_curator_or_owner: sentinel, curator, or owner only.
        for caller in [OWNER, CURATOR, SENTINEL] {
            assert_eq!(require_sentinel_curator_or_owner(&s, caller), Ok(()));
        }
        for caller in [ALLOCATOR, STRANGER, ZERO_ADDRESS] {
            assert_eq!(
                require_sentinel_curator_or_owner(&s, caller),
                Err(VaultError::Unauthorized)
            );
        }

        // Revoking sentinel/allocator immediately revokes helper authorization.
        set_is_sentinel(&mut s, OWNER, SENTINEL, false).unwrap();
        set_is_allocator(&mut s, CURATOR, ALLOCATOR, false).unwrap();
        assert_eq!(
            require_sentinel_curator_or_owner(&s, SENTINEL),
            Err(VaultError::Unauthorized)
        );
        assert_eq!(
            require_allocator_or_curator_or_owner(&s, ALLOCATOR),
            Err(VaultError::Unauthorized)
        );
    }

    #[test]
    fn corrupted_storage_fails_closed_and_dyn_storage_works() {
        let mut s = setup();

        // Trait-object dispatch works through &mut dyn VaultStorage / &dyn VaultStorage.
        let dyn_mut: &mut dyn VaultStorage = &mut s;
        set_is_sentinel(dyn_mut, OWNER, SENTINEL, true).unwrap();
        set_is_allocator(dyn_mut, CURATOR, ALLOCATOR, true).unwrap();
        let dyn_ref: &dyn VaultStorage = dyn_mut;
        assert_eq!(owner(dyn_ref), OWNER);
        assert_eq!(curator(dyn_ref), CURATOR);
        assert!(is_sentinel(dyn_ref, SENTINEL));
        assert!(is_allocator(dyn_ref, ALLOCATOR));
        assert_eq!(require_owner(dyn_ref, OWNER), Ok(()));

        // Corrupt owner bytes: getters fail closed to zero; Result checks surface StorageFailure.
        s.put(&owner_key(), &[0xFF; 3]);
        assert_eq!(owner(&s), ZERO_ADDRESS);
        assert_eq!(require_owner(&s, OWNER), Err(VaultError::StorageFailure));
        assert_eq!(
            require_curator_or_owner(&s, CURATOR),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            set_owner(&mut s, OWNER, OWNER_2),
            Err(VaultError::StorageFailure)
        );

        // Corrupt sentinel bool byte: getter fails closed to false; helper returns StorageFailure.
        let mut s2 = setup();
        s2.put(&sentinel_key(SENTINEL), &[0x02]);
        assert!(!is_sentinel(&s2, SENTINEL));
        assert_eq!(
            require_sentinel_curator_or_owner(&s2, SENTINEL),
            Err(VaultError::StorageFailure)
        );

        // Corrupt curator and allocator entries fail closed as well.
        let mut s3 = setup();
        s3.put(&curator_key(), &[0xAA; 4]);
        assert_eq!(curator(&s3), ZERO_ADDRESS);
        assert_eq!(
            set_is_allocator(&mut s3, CURATOR, ALLOCATOR, true),
            Err(VaultError::StorageFailure)
        );

        let mut s4 = setup();
        s4.put(&allocator_key(ALLOCATOR), &[0x09]);
        assert!(!is_allocator(&s4, ALLOCATOR));
        assert_eq!(
            require_allocator_or_curator_or_owner(&s4, ALLOCATOR),
            Err(VaultError::StorageFailure)
        );

        let mut s5 = MemoryStorage::new();
        s5.put(&initialized_key(), &[0x02]);
        assert_eq!(
            initialize(&mut s5, OWNER, CURATOR),
            Err(VaultError::StorageFailure)
        );
    }
}
