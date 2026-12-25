//! ERC-20 share-token kernel for the Morpho Vault V2 reference suite.
//!
//! Mirrors the ERC-20 metadata, balance, allowance, share supply, and ERC-2612
//! nonce state of Morpho Vault V2 (`src/VaultV2.sol`):
//!
//! - Metadata: `name`, `symbol`, `decimals`, `set_name`, `set_symbol`
//! - Supply & balances: `total_supply`, `balance_of`, `create_shares`,
//!   `delete_shares`
//! - Transfers & allowances: `allowance`, `approve`, `set_allowance`,
//!   `transfer`, `transfer_from`
//! - Permit nonces: `nonce`, `next_nonce`, `consume_nonce`
//!
//! # Trust boundary
//!
//! This module is pure `no_std + alloc` deterministic state transitions over
//! [`VaultStorage`] with checked 256-bit arithmetic (`U256`). It performs no
//! external I/O, no cryptographic signature recovery, and no event emission.
//!
//! - **Gates:** Morpho Vault V2 share-transfer gates (`canSendShares` /
//!   `canReceiveShares`) live in `crate::gates` and are enforced by the outer
//!   router around public entrypoints (`transfer`, `transfer_from`, `deposit`,
//!   `mint`, `withdraw`, `redeem`). Functions in this module are pure,
//!   gate-free ERC-20 state transitions.
//! - **Authorization:** `set_name` and `set_symbol` do not enforce the vault
//!   `owner` check; caller authorization belongs to `crate::authority` and the
//!   outer router.
//! - **Permit:** ERC-2612 deadline checks, EIP-712 digest construction, and
//!   signature verification belong to the separate permit kernel, which calls
//!   [`next_nonce`] (or [`consume_nonce`]) and [`set_allowance`].
//!
//! # Storage layout
//!
//! All keys are domain-separated under [`MODULE`] (`"share_token"`):
//!
//! - `scalar_key(MODULE, "name")`: raw UTF-8 bytes (`get_bytes` / `put_bytes`)
//! - `scalar_key(MODULE, "symbol")`: raw UTF-8 bytes (`get_bytes` / `put_bytes`)
//! - `scalar_key(MODULE, "decimals")`: 1-byte `u8` (`get_bytes` / `put_bytes`)
//! - `scalar_key(MODULE, "total_supply")`: 32-byte big-endian [`U256`]
//! - `map_key(MODULE, "balance_of", &account)`: 32-byte big-endian [`U256`]
//! - `pair_map_key(MODULE, "allowance", &owner, &spender)`: 32-byte big-endian
//!   [`U256`]
//! - `map_key(MODULE, "nonces", &owner)`: 32-byte big-endian [`U256`]

use crate::storage_codec::{
    get_bytes, get_bytes32, map_key, pair_map_key, put_bytes, put_bytes32, scalar_key, VaultStorage,
};
use crate::types::{ensure, Address, Bytes, VaultError, VaultResult, MAX_ACTION_BYTES};
use crate::u256::U256;

/// Storage namespace for the share-token kernel.
pub const MODULE: &str = "share_token";

const ZERO_ADDRESS: Address = [0u8; 20];

const FIELD_NAME: &str = "name";
const FIELD_SYMBOL: &str = "symbol";
const FIELD_DECIMALS: &str = "decimals";
const FIELD_TOTAL_SUPPLY: &str = "total_supply";
const FIELD_BALANCE_OF: &str = "balance_of";
const FIELD_ALLOWANCE: &str = "allowance";
const FIELD_NONCES: &str = "nonces";

fn validate_metadata(value: &str) -> VaultResult<()> {
    ensure(
        !value.is_empty() && value.len() <= MAX_ACTION_BYTES,
        VaultError::InvalidInput,
    )
}

fn read_u256_checked<S: VaultStorage + ?Sized>(s: &S, key: &[u8]) -> VaultResult<U256> {
    let raw = get_bytes32(s, key)?;
    Ok(U256::from_be_bytes(raw))
}

fn read_u256<S: VaultStorage + ?Sized>(s: &S, key: &[u8]) -> U256 {
    read_u256_checked(s, key).unwrap_or(U256::ZERO)
}

fn write_u256<S: VaultStorage + ?Sized>(s: &mut S, key: &[u8], value: U256) -> VaultResult<()> {
    put_bytes32(s, key, value.to_be_bytes())
}

fn compute_allowance_after_spend<S: VaultStorage + ?Sized>(
    s: &S,
    caller: Address,
    owner: Address,
    shares: U256,
) -> VaultResult<Option<U256>> {
    // Matches VaultV2.transferFrom (`if (msg.sender != from)`): self-spends do
    // not require or decrement allowance.
    if caller == owner {
        return Ok(None);
    }

    let key = pair_map_key(MODULE, FIELD_ALLOWANCE, &owner, &caller);
    let current = read_u256_checked(s, &key)?;
    if current == U256::MAX {
        // Infinite allowance (`type(uint256).max`) is never decremented.
        return Ok(None);
    }

    let remaining = current
        .checked_sub(shares)
        .map_err(|_| VaultError::InsufficientAllowance)?;
    Ok(Some(remaining))
}

/// Initializes share-token metadata (`name`, `symbol`, `decimals`) and
/// `initial_total_supply`.
///
/// Both `name` and `symbol` must be non-empty and at most [`MAX_ACTION_BYTES`]
/// bytes; invalid metadata is rejected with [`VaultError::InvalidInput`] before
/// any storage writes occur.
pub fn initialize<S: VaultStorage + ?Sized>(
    s: &mut S,
    name: &str,
    symbol: &str,
    decimals: u8,
    initial_total_supply: U256,
) -> VaultResult<()> {
    validate_metadata(name)?;
    validate_metadata(symbol)?;

    let name_key = scalar_key(MODULE, FIELD_NAME);
    let symbol_key = scalar_key(MODULE, FIELD_SYMBOL);
    let decimals_key = scalar_key(MODULE, FIELD_DECIMALS);
    let supply_key = scalar_key(MODULE, FIELD_TOTAL_SUPPLY);

    put_bytes(s, &name_key, name.as_bytes())?;
    put_bytes(s, &symbol_key, symbol.as_bytes())?;
    put_bytes(s, &decimals_key, &[decimals])?;
    write_u256(s, &supply_key, initial_total_supply)?;
    Ok(())
}

/// Returns the stored share-token name bytes (empty when unset).
pub fn name<S: VaultStorage + ?Sized>(s: &S) -> Bytes {
    let key = scalar_key(MODULE, FIELD_NAME);
    get_bytes(s, &key).unwrap_or_default()
}

/// Returns the stored share-token symbol bytes (empty when unset).
pub fn symbol<S: VaultStorage + ?Sized>(s: &S) -> Bytes {
    let key = scalar_key(MODULE, FIELD_SYMBOL);
    get_bytes(s, &key).unwrap_or_default()
}

/// Returns the stored share-token decimal precision (`0` when unset).
pub fn decimals<S: VaultStorage + ?Sized>(s: &S) -> u8 {
    let key = scalar_key(MODULE, FIELD_DECIMALS);
    match get_bytes(s, &key) {
        Ok(raw) if raw.len() == 1 => raw[0],
        _ => 0,
    }
}

/// Returns the stored total share supply (`U256::ZERO` when unset).
pub fn total_supply<S: VaultStorage + ?Sized>(s: &S) -> U256 {
    let key = scalar_key(MODULE, FIELD_TOTAL_SUPPLY);
    read_u256(s, &key)
}

/// Returns the share balance of `account` (`U256::ZERO` when unset).
pub fn balance_of<S: VaultStorage + ?Sized>(s: &S, account: Address) -> U256 {
    let key = map_key(MODULE, FIELD_BALANCE_OF, &account);
    read_u256(s, &key)
}

/// Returns the remaining allowance granted by `owner` to `spender`
/// (`U256::ZERO` when unset).
pub fn allowance<S: VaultStorage + ?Sized>(s: &S, owner: Address, spender: Address) -> U256 {
    let key = pair_map_key(MODULE, FIELD_ALLOWANCE, &owner, &spender);
    read_u256(s, &key)
}

/// Returns the current ERC-2612 permit nonce for `owner` (`U256::ZERO` when unset).
pub fn nonce<S: VaultStorage + ?Sized>(s: &S, owner: Address) -> U256 {
    let key = map_key(MODULE, FIELD_NONCES, &owner);
    read_u256(s, &key)
}

/// Updates the share-token name.
///
/// Rejects empty or `> MAX_ACTION_BYTES` strings with [`VaultError::InvalidInput`].
/// Caller authorization (`owner`) is enforced by the outer router.
pub fn set_name<S: VaultStorage + ?Sized>(s: &mut S, name: &str) -> VaultResult<()> {
    validate_metadata(name)?;
    let key = scalar_key(MODULE, FIELD_NAME);
    put_bytes(s, &key, name.as_bytes())
}

/// Updates the share-token symbol.
///
/// Rejects empty or `> MAX_ACTION_BYTES` strings with [`VaultError::InvalidInput`].
/// Caller authorization (`owner`) is enforced by the outer router.
pub fn set_symbol<S: VaultStorage + ?Sized>(s: &mut S, symbol: &str) -> VaultResult<()> {
    validate_metadata(symbol)?;
    let key = scalar_key(MODULE, FIELD_SYMBOL);
    put_bytes(s, &key, symbol.as_bytes())
}

/// Sets `allowance[owner][spender] = shares`.
///
/// Rejects `owner == [0u8; 20]` with [`VaultError::ZeroAddress`]. Matching
/// `VaultV2.approve` and `VaultV2.permit`, `spender == [0u8; 20]` is allowed
/// (a zero spender cannot execute `transfer_from` because `caller` must be
/// non-zero). Exposed for the separate ERC-2612 permit kernel.
pub fn set_allowance<S: VaultStorage + ?Sized>(
    s: &mut S,
    owner: Address,
    spender: Address,
    shares: U256,
) -> VaultResult<()> {
    ensure(owner != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    let key = pair_map_key(MODULE, FIELD_ALLOWANCE, &owner, &spender);
    write_u256(s, &key, shares)
}

/// Mirrors `VaultV2.approve(spender, shares)` for caller `owner`.
///
/// Delegates to [`set_allowance`].
pub fn approve<S: VaultStorage + ?Sized>(
    s: &mut S,
    owner: Address,
    spender: Address,
    shares: U256,
) -> VaultResult<()> {
    set_allowance(s, owner, spender, shares)
}

/// Transfers `shares` from `from` to `to` without gate checks.
///
/// Enforces non-zero `from` and `to` addresses, checked balance subtraction
/// ([`VaultError::InsufficientBalance`]), and checked recipient addition
/// ([`VaultError::ArithmeticOverflow`]). All checks complete before any storage
/// mutation, and self-transfers (`from == to`) check balance sufficiency without
/// modifying the balance.
///
/// Gate checks (`canSendShares` / `canReceiveShares`) are applied by the outer
/// router around public calls.
pub fn transfer<S: VaultStorage + ?Sized>(
    s: &mut S,
    from: Address,
    to: Address,
    shares: U256,
) -> VaultResult<()> {
    ensure(from != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    ensure(to != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let from_key = map_key(MODULE, FIELD_BALANCE_OF, &from);
    let from_balance = read_u256_checked(s, &from_key)?;
    let new_from_balance = from_balance
        .checked_sub(shares)
        .map_err(|_| VaultError::InsufficientBalance)?;

    if from == to {
        return Ok(());
    }

    let to_key = map_key(MODULE, FIELD_BALANCE_OF, &to);
    let to_balance = read_u256_checked(s, &to_key)?;
    let new_to_balance = to_balance.checked_add(shares)?;

    write_u256(s, &from_key, new_from_balance)?;
    write_u256(s, &to_key, new_to_balance)?;
    Ok(())
}

/// Transfers `shares` from `from` to `to` on behalf of `caller` without gate checks.
///
/// Mirrors `VaultV2.transferFrom(from, to, shares)` with `caller` as `msg.sender`:
///
/// - Rejects zero `caller`, `from`, or `to` with [`VaultError::ZeroAddress`].
/// - When `caller == from`, bypasses allowance checks and does not decrement
///   allowance.
/// - When `caller != from` and `allowance[from][caller] == U256::MAX`, treats
///   allowance as infinite and does not decrement it.
/// - Otherwise checks `allowance >= shares` ([`VaultError::InsufficientAllowance`]).
/// - Checks sender balance ([`VaultError::InsufficientBalance`]) and recipient
///   overflow ([`VaultError::ArithmeticOverflow`]) before committing any writes,
///   so failed transfers leave allowance and balances unchanged.
///
/// Gate checks (`canSendShares` / `canReceiveShares`) are applied by the outer
/// router around public calls.
pub fn transfer_from<S: VaultStorage + ?Sized>(
    s: &mut S,
    caller: Address,
    from: Address,
    to: Address,
    shares: U256,
) -> VaultResult<()> {
    ensure(caller != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    ensure(from != ZERO_ADDRESS, VaultError::ZeroAddress)?;
    ensure(to != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let updated_allowance = compute_allowance_after_spend(s, caller, from, shares)?;

    let from_key = map_key(MODULE, FIELD_BALANCE_OF, &from);
    let from_balance = read_u256_checked(s, &from_key)?;
    let new_from_balance = from_balance
        .checked_sub(shares)
        .map_err(|_| VaultError::InsufficientBalance)?;

    let to_update = if from == to {
        None
    } else {
        let to_key = map_key(MODULE, FIELD_BALANCE_OF, &to);
        let to_balance = read_u256_checked(s, &to_key)?;
        let new_to_balance = to_balance.checked_add(shares)?;
        Some((to_key, new_to_balance))
    };

    if let Some(remaining) = updated_allowance {
        let allowance_key = pair_map_key(MODULE, FIELD_ALLOWANCE, &from, &caller);
        write_u256(s, &allowance_key, remaining)?;
    }

    if let Some((to_key, new_to_balance)) = to_update {
        write_u256(s, &from_key, new_from_balance)?;
        write_u256(s, &to_key, new_to_balance)?;
    }

    Ok(())
}

/// Mints `shares` to `to` and increases `total_supply` by `shares`.
///
/// Mirrors `VaultV2.createShares(to, shares)`. Rejects `to == [0u8; 20]` with
/// [`VaultError::ZeroAddress`] and checks both balance and total-supply
/// addition for overflow ([`VaultError::ArithmeticOverflow`]) before writing
/// either slot.
pub fn create_shares<S: VaultStorage + ?Sized>(
    s: &mut S,
    to: Address,
    shares: U256,
) -> VaultResult<()> {
    ensure(to != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let balance_key = map_key(MODULE, FIELD_BALANCE_OF, &to);
    let supply_key = scalar_key(MODULE, FIELD_TOTAL_SUPPLY);

    let current_balance = read_u256_checked(s, &balance_key)?;
    let current_supply = read_u256_checked(s, &supply_key)?;

    let new_balance = current_balance.checked_add(shares)?;
    let new_supply = current_supply.checked_add(shares)?;

    write_u256(s, &balance_key, new_balance)?;
    write_u256(s, &supply_key, new_supply)?;
    Ok(())
}

/// Burns `shares` from `from` and decreases `total_supply` by `shares`.
///
/// Mirrors `VaultV2.deleteShares(from, shares)`. Rejects `from == [0u8; 20]`
/// with [`VaultError::ZeroAddress`], checks balance sufficiency
/// ([`VaultError::InsufficientBalance`]), and checks total-supply subtraction
/// ([`VaultError::ArithmeticOverflow`]) before writing either slot.
pub fn delete_shares<S: VaultStorage + ?Sized>(
    s: &mut S,
    from: Address,
    shares: U256,
) -> VaultResult<()> {
    ensure(from != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let balance_key = map_key(MODULE, FIELD_BALANCE_OF, &from);
    let supply_key = scalar_key(MODULE, FIELD_TOTAL_SUPPLY);

    let current_balance = read_u256_checked(s, &balance_key)?;
    let current_supply = read_u256_checked(s, &supply_key)?;

    let new_balance = current_balance
        .checked_sub(shares)
        .map_err(|_| VaultError::InsufficientBalance)?;
    let new_supply = current_supply.checked_sub(shares)?;

    write_u256(s, &balance_key, new_balance)?;
    write_u256(s, &supply_key, new_supply)?;
    Ok(())
}

/// Returns the current ERC-2612 nonce for `owner` and increments the stored
/// nonce by `1`, matching Solidity's `nonces[_owner]++` in `VaultV2.permit`.
///
/// Rejects `owner == [0u8; 20]` with [`VaultError::ZeroAddress`] and returns
/// [`VaultError::ArithmeticOverflow`] without mutating storage if the stored
/// nonce is already [`U256::MAX`].
pub fn next_nonce<S: VaultStorage + ?Sized>(s: &mut S, owner: Address) -> VaultResult<U256> {
    ensure(owner != ZERO_ADDRESS, VaultError::ZeroAddress)?;

    let key = map_key(MODULE, FIELD_NONCES, &owner);
    let current = read_u256_checked(s, &key)?;
    let incremented = current.checked_add(U256::ONE)?;
    write_u256(s, &key, incremented)?;
    Ok(current)
}

/// Alias for [`next_nonce`]: consumes and returns the current ERC-2612 nonce
/// for `owner` while advancing the stored nonce by `1`.
pub fn consume_nonce<S: VaultStorage + ?Sized>(s: &mut S, owner: Address) -> VaultResult<U256> {
    next_nonce(s, owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_codec::MemoryStorage;
    use alloc::string::String;
    use alloc::vec;

    fn addr(tag: u8) -> Address {
        let mut out = [0u8; 20];
        out[19] = tag;
        out
    }

    #[test]
    fn unset_defaults_and_initialize_getters_roundtrip() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);

        // Uninitialized defaults.
        assert!(name(&store).is_empty());
        assert!(symbol(&store).is_empty());
        assert_eq!(decimals(&store), 0);
        assert_eq!(total_supply(&store), U256::ZERO);
        assert_eq!(balance_of(&store, alice), U256::ZERO);
        assert_eq!(allowance(&store, alice, bob), U256::ZERO);
        assert_eq!(nonce(&store, alice), U256::ZERO);

        // Initialize with metadata, decimals, and initial total supply.
        let initial_supply = U256::from_u64(1_000_000);
        initialize(
            &mut store,
            "Morpho USDC Vault",
            "mvUSDC",
            18,
            initial_supply,
        )
        .unwrap();

        assert_eq!(name(&store), b"Morpho USDC Vault".to_vec());
        assert_eq!(symbol(&store), b"mvUSDC".to_vec());
        assert_eq!(decimals(&store), 18);
        assert_eq!(total_supply(&store), initial_supply);
        assert_eq!(balance_of(&store, alice), U256::ZERO);
        assert_eq!(allowance(&store, alice, bob), U256::ZERO);
        assert_eq!(nonce(&store, alice), U256::ZERO);

        // Dynamic trait-object (`dyn VaultStorage`) compatibility.
        let dyn_store: &mut dyn VaultStorage = &mut store;
        assert_eq!(decimals(dyn_store), 18);
        assert_eq!(total_supply(dyn_store), initial_supply);
        set_name(dyn_store, "Morpho Vault V2").unwrap();
        assert_eq!(name(dyn_store), b"Morpho Vault V2".to_vec());
    }

    #[test]
    fn zero_address_rejections_across_all_entrypoints() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);
        create_shares(&mut store, alice, U256::from_u64(100)).unwrap();
        approve(&mut store, alice, bob, U256::from_u64(100)).unwrap();

        // transfer
        assert_eq!(
            transfer(&mut store, ZERO_ADDRESS, bob, U256::from_u64(10)),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            transfer(&mut store, ZERO_ADDRESS, bob, U256::ZERO),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            transfer(&mut store, alice, ZERO_ADDRESS, U256::from_u64(10)),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            transfer(&mut store, alice, ZERO_ADDRESS, U256::ZERO),
            Err(VaultError::ZeroAddress)
        );

        // transfer_from
        assert_eq!(
            transfer_from(&mut store, ZERO_ADDRESS, alice, bob, U256::from_u64(10)),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            transfer_from(&mut store, bob, ZERO_ADDRESS, alice, U256::ZERO),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            transfer_from(&mut store, bob, alice, ZERO_ADDRESS, U256::from_u64(10)),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            transfer_from(&mut store, bob, alice, ZERO_ADDRESS, U256::ZERO),
            Err(VaultError::ZeroAddress)
        );

        // approve / set_allowance
        assert_eq!(
            approve(&mut store, ZERO_ADDRESS, bob, U256::from_u64(10)),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            set_allowance(&mut store, ZERO_ADDRESS, bob, U256::ZERO),
            Err(VaultError::ZeroAddress)
        );

        // create_shares / delete_shares
        assert_eq!(
            create_shares(&mut store, ZERO_ADDRESS, U256::from_u64(1)),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            create_shares(&mut store, ZERO_ADDRESS, U256::ZERO),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            delete_shares(&mut store, ZERO_ADDRESS, U256::from_u64(1)),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            delete_shares(&mut store, ZERO_ADDRESS, U256::ZERO),
            Err(VaultError::ZeroAddress)
        );

        // next_nonce / consume_nonce
        assert_eq!(
            next_nonce(&mut store, ZERO_ADDRESS),
            Err(VaultError::ZeroAddress)
        );
        assert_eq!(
            consume_nonce(&mut store, ZERO_ADDRESS),
            Err(VaultError::ZeroAddress)
        );

        // State remained untouched by every rejected call.
        assert_eq!(balance_of(&store, alice), U256::from_u64(100));
        assert_eq!(balance_of(&store, bob), U256::ZERO);
        assert_eq!(total_supply(&store), U256::from_u64(100));
        assert_eq!(allowance(&store, alice, bob), U256::from_u64(100));
    }

    #[test]
    fn approve_set_allowance_and_transfer_including_self_transfer() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);
        let charlie = addr(3);

        create_shares(&mut store, alice, U256::from_u64(500)).unwrap();

        // Direct transfer updates both balances and preserves total supply.
        transfer(&mut store, alice, bob, U256::from_u64(120)).unwrap();
        assert_eq!(balance_of(&store, alice), U256::from_u64(380));
        assert_eq!(balance_of(&store, bob), U256::from_u64(120));
        assert_eq!(total_supply(&store), U256::from_u64(500));

        // Self-transfer within balance preserves balance (no double-credit).
        transfer(&mut store, alice, alice, U256::from_u64(380)).unwrap();
        assert_eq!(balance_of(&store, alice), U256::from_u64(380));
        assert_eq!(total_supply(&store), U256::from_u64(500));

        // Self-transfer above balance fails with InsufficientBalance.
        assert_eq!(
            transfer(&mut store, alice, alice, U256::from_u64(381)),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(balance_of(&store, alice), U256::from_u64(380));

        // approve and set_allowance overwrite allowances cleanly.
        approve(&mut store, alice, bob, U256::from_u64(200)).unwrap();
        assert_eq!(allowance(&store, alice, bob), U256::from_u64(200));
        assert_eq!(allowance(&store, alice, charlie), U256::ZERO);

        set_allowance(&mut store, alice, bob, U256::from_u64(150)).unwrap();
        assert_eq!(allowance(&store, alice, bob), U256::from_u64(150));

        // Matching VaultV2.approve / VaultV2.permit, zero spender is accepted.
        approve(&mut store, alice, ZERO_ADDRESS, U256::from_u64(42)).unwrap();
        assert_eq!(allowance(&store, alice, ZERO_ADDRESS), U256::from_u64(42));

        // transfer_from decrements finite allowance and moves shares.
        transfer_from(&mut store, bob, alice, charlie, U256::from_u64(100)).unwrap();
        assert_eq!(allowance(&store, alice, bob), U256::from_u64(50));
        assert_eq!(balance_of(&store, alice), U256::from_u64(280));
        assert_eq!(balance_of(&store, charlie), U256::from_u64(100));
        assert_eq!(total_supply(&store), U256::from_u64(500));
    }

    #[test]
    fn insufficient_balance_and_allowance_are_atomic() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);
        let charlie = addr(3);

        create_shares(&mut store, alice, U256::from_u64(100)).unwrap();
        approve(&mut store, alice, bob, U256::from_u64(60)).unwrap();

        // transfer: balance < shares
        assert_eq!(
            transfer(&mut store, alice, bob, U256::from_u64(101)),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(balance_of(&store, alice), U256::from_u64(100));
        assert_eq!(balance_of(&store, bob), U256::ZERO);

        // transfer_from: allowance < shares (even though balance is sufficient)
        assert_eq!(
            transfer_from(&mut store, bob, alice, charlie, U256::from_u64(61)),
            Err(VaultError::InsufficientAllowance)
        );
        assert_eq!(allowance(&store, alice, bob), U256::from_u64(60));
        assert_eq!(balance_of(&store, alice), U256::from_u64(100));
        assert_eq!(balance_of(&store, charlie), U256::ZERO);

        // transfer_from: allowance >= shares, but balance < shares.
        // Allowance must NOT be decremented when the balance check fails.
        approve(&mut store, alice, bob, U256::from_u64(200)).unwrap();
        assert_eq!(
            transfer_from(&mut store, bob, alice, charlie, U256::from_u64(101)),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(allowance(&store, alice, bob), U256::from_u64(200));
        assert_eq!(balance_of(&store, alice), U256::from_u64(100));
        assert_eq!(balance_of(&store, charlie), U256::ZERO);

        // transfer_from: recipient overflow must leave allowance and balances unchanged.
        let bob_bal_key = map_key(MODULE, FIELD_BALANCE_OF, &bob);
        write_u256(&mut store, &bob_bal_key, U256::MAX).unwrap();
        assert_eq!(
            transfer_from(&mut store, bob, alice, bob, U256::ONE),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(allowance(&store, alice, bob), U256::from_u64(200));
        assert_eq!(balance_of(&store, alice), U256::from_u64(100));
        assert_eq!(balance_of(&store, bob), U256::MAX);
    }

    #[test]
    fn infinite_allowance_is_never_decremented() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);
        let charlie = addr(3);

        create_shares(&mut store, alice, U256::from_u64(1_000)).unwrap();
        approve(&mut store, alice, bob, U256::MAX).unwrap();

        transfer_from(&mut store, bob, alice, charlie, U256::from_u64(400)).unwrap();
        assert_eq!(allowance(&store, alice, bob), U256::MAX);
        assert_eq!(balance_of(&store, alice), U256::from_u64(600));
        assert_eq!(balance_of(&store, charlie), U256::from_u64(400));

        transfer_from(&mut store, bob, alice, charlie, U256::from_u64(600)).unwrap();
        assert_eq!(allowance(&store, alice, bob), U256::MAX);
        assert_eq!(balance_of(&store, alice), U256::ZERO);
        assert_eq!(balance_of(&store, charlie), U256::from_u64(1_000));

        // Even with infinite allowance, insufficient balance still fails.
        assert_eq!(
            transfer_from(&mut store, bob, alice, charlie, U256::ONE),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(allowance(&store, alice, bob), U256::MAX);
    }

    #[test]
    fn transfer_from_self_allowance_bypass_matches_vault_v2() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);

        create_shares(&mut store, alice, U256::from_u64(300)).unwrap();

        // With zero self-allowance, caller == from succeeds.
        assert_eq!(allowance(&store, alice, alice), U256::ZERO);
        transfer_from(&mut store, alice, alice, bob, U256::from_u64(100)).unwrap();
        assert_eq!(allowance(&store, alice, alice), U256::ZERO);
        assert_eq!(balance_of(&store, alice), U256::from_u64(200));
        assert_eq!(balance_of(&store, bob), U256::from_u64(100));

        // With a finite self-allowance, caller == from does not decrement it
        // even when shares exceed the stored self-allowance.
        approve(&mut store, alice, alice, U256::from_u64(50)).unwrap();
        transfer_from(&mut store, alice, alice, bob, U256::from_u64(150)).unwrap();
        assert_eq!(allowance(&store, alice, alice), U256::from_u64(50));
        assert_eq!(balance_of(&store, alice), U256::from_u64(50));
        assert_eq!(balance_of(&store, bob), U256::from_u64(250));

        // Self-transfer via transfer_from (`caller == from == to`) still checks balance.
        transfer_from(&mut store, alice, alice, alice, U256::from_u64(50)).unwrap();
        assert_eq!(balance_of(&store, alice), U256::from_u64(50));
        assert_eq!(
            transfer_from(&mut store, alice, alice, alice, U256::from_u64(51)),
            Err(VaultError::InsufficientBalance)
        );
    }

    #[test]
    fn zero_shares_operations_are_valid_noops_for_nonzero_accounts() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);
        let charlie = addr(3);

        // Zero-share mint and burn on empty balances.
        create_shares(&mut store, alice, U256::ZERO).unwrap();
        delete_shares(&mut store, alice, U256::ZERO).unwrap();
        assert_eq!(balance_of(&store, alice), U256::ZERO);
        assert_eq!(total_supply(&store), U256::ZERO);

        // Zero-share transfer and transfer_from (with 0 allowance, finite allowance, infinite allowance).
        transfer(&mut store, alice, bob, U256::ZERO).unwrap();
        transfer_from(&mut store, charlie, alice, bob, U256::ZERO).unwrap();
        assert_eq!(allowance(&store, alice, charlie), U256::ZERO);

        approve(&mut store, alice, charlie, U256::from_u64(77)).unwrap();
        transfer_from(&mut store, charlie, alice, bob, U256::ZERO).unwrap();
        assert_eq!(allowance(&store, alice, charlie), U256::from_u64(77));

        approve(&mut store, alice, charlie, U256::MAX).unwrap();
        transfer_from(&mut store, charlie, alice, bob, U256::ZERO).unwrap();
        assert_eq!(allowance(&store, alice, charlie), U256::MAX);

        assert_eq!(balance_of(&store, alice), U256::ZERO);
        assert_eq!(balance_of(&store, bob), U256::ZERO);
        assert_eq!(total_supply(&store), U256::ZERO);
    }

    #[test]
    fn create_and_delete_shares_supply_invariants_and_overflow_underflow() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);

        create_shares(&mut store, alice, U256::from_u64(250)).unwrap();
        create_shares(&mut store, bob, U256::from_u64(750)).unwrap();
        assert_eq!(total_supply(&store), U256::from_u64(1_000));
        assert_eq!(balance_of(&store, alice), U256::from_u64(250));
        assert_eq!(balance_of(&store, bob), U256::from_u64(750));

        delete_shares(&mut store, alice, U256::from_u64(100)).unwrap();
        assert_eq!(total_supply(&store), U256::from_u64(900));
        assert_eq!(balance_of(&store, alice), U256::from_u64(150));

        // Burning more than balance fails with InsufficientBalance without changing supply.
        assert_eq!(
            delete_shares(&mut store, alice, U256::from_u64(151)),
            Err(VaultError::InsufficientBalance)
        );
        assert_eq!(total_supply(&store), U256::from_u64(900));
        assert_eq!(balance_of(&store, alice), U256::from_u64(150));

        // Mint overflow on total_supply while recipient balance would still fit:
        // neither balance nor total_supply may change.
        let mut supply_overflow_store = MemoryStorage::new();
        let near_max = U256::MAX.checked_sub(U256::from_u64(5)).unwrap();
        initialize(&mut supply_overflow_store, "Vault", "VLT", 18, near_max).unwrap();
        create_shares(&mut supply_overflow_store, alice, U256::from_u64(5)).unwrap();
        assert_eq!(total_supply(&supply_overflow_store), U256::MAX);
        assert_eq!(balance_of(&supply_overflow_store, alice), U256::from_u64(5));

        assert_eq!(
            create_shares(&mut supply_overflow_store, bob, U256::ONE),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(total_supply(&supply_overflow_store), U256::MAX);
        assert_eq!(balance_of(&supply_overflow_store, bob), U256::ZERO);

        // Mint overflow on recipient balance itself.
        let mut bal_overflow_store = MemoryStorage::new();
        create_shares(&mut bal_overflow_store, alice, U256::MAX).unwrap();
        assert_eq!(
            create_shares(&mut bal_overflow_store, alice, U256::ONE),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(balance_of(&bal_overflow_store, alice), U256::MAX);
        assert_eq!(total_supply(&bal_overflow_store), U256::MAX);

        // Burn supply underflow when balance >= shares but stored total_supply < shares:
        // returns ArithmeticOverflow and leaves balance untouched.
        let mut underflow_store = MemoryStorage::new();
        let bal_key = map_key(MODULE, FIELD_BALANCE_OF, &alice);
        let sup_key = scalar_key(MODULE, FIELD_TOTAL_SUPPLY);
        write_u256(&mut underflow_store, &bal_key, U256::from_u64(50)).unwrap();
        write_u256(&mut underflow_store, &sup_key, U256::from_u64(10)).unwrap();
        assert_eq!(
            delete_shares(&mut underflow_store, alice, U256::from_u64(20)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(balance_of(&underflow_store, alice), U256::from_u64(50));
        assert_eq!(total_supply(&underflow_store), U256::from_u64(10));
    }

    #[test]
    fn nonce_post_increment_isolation_and_overflow() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);

        assert_eq!(nonce(&store, alice), U256::ZERO);
        assert_eq!(nonce(&store, bob), U256::ZERO);

        // next_nonce returns current nonce and advances stored nonce by 1.
        assert_eq!(next_nonce(&mut store, alice), Ok(U256::ZERO));
        assert_eq!(nonce(&store, alice), U256::ONE);
        assert_eq!(nonce(&store, bob), U256::ZERO);

        // consume_nonce shares identical post-increment semantics.
        assert_eq!(consume_nonce(&mut store, alice), Ok(U256::ONE));
        assert_eq!(nonce(&store, alice), U256::from_u64(2));
        assert_eq!(next_nonce(&mut store, bob), Ok(U256::ZERO));
        assert_eq!(nonce(&store, bob), U256::ONE);

        // Checked increment at U256::MAX fails with ArithmeticOverflow and leaves nonce unchanged.
        let alice_nonce_key = map_key(MODULE, FIELD_NONCES, &alice);
        write_u256(&mut store, &alice_nonce_key, U256::MAX).unwrap();
        assert_eq!(nonce(&store, alice), U256::MAX);
        assert_eq!(
            next_nonce(&mut store, alice),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            consume_nonce(&mut store, alice),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(nonce(&store, alice), U256::MAX);
    }

    #[test]
    fn metadata_roundtrip_boundaries_and_invalid_input_rejection() {
        let mut store = MemoryStorage::new();

        // Empty name or symbol rejected by initialize without partial writes.
        assert_eq!(
            initialize(&mut store, "", "SYM", 18, U256::from_u64(10)),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            initialize(&mut store, "Valid Name", "", 18, U256::from_u64(10)),
            Err(VaultError::InvalidInput)
        );
        assert!(name(&store).is_empty());
        assert!(symbol(&store).is_empty());
        assert_eq!(decimals(&store), 0);
        assert_eq!(total_supply(&store), U256::ZERO);

        // Exact MAX_ACTION_BYTES boundary succeeds; MAX_ACTION_BYTES + 1 fails.
        let max_len = String::from_utf8(vec![b'A'; MAX_ACTION_BYTES]).unwrap();
        let over_len = String::from_utf8(vec![b'B'; MAX_ACTION_BYTES + 1]).unwrap();

        assert_eq!(
            initialize(&mut store, &over_len, "SYM", 18, U256::ZERO),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            initialize(&mut store, "Name", &over_len, 18, U256::ZERO),
            Err(VaultError::InvalidInput)
        );
        assert!(name(&store).is_empty());

        initialize(&mut store, &max_len, &max_len, 6, U256::ZERO).unwrap();
        assert_eq!(name(&store), max_len.as_bytes().to_vec());
        assert_eq!(symbol(&store), max_len.as_bytes().to_vec());
        assert_eq!(decimals(&store), 6);

        // set_name / set_symbol update and reject empty or oversize without clobbering existing values.
        set_name(&mut store, "Vault Shares V2").unwrap();
        set_symbol(&mut store, "vV2").unwrap();
        assert_eq!(name(&store), b"Vault Shares V2".to_vec());
        assert_eq!(symbol(&store), b"vV2".to_vec());

        assert_eq!(set_name(&mut store, ""), Err(VaultError::InvalidInput));
        assert_eq!(set_symbol(&mut store, ""), Err(VaultError::InvalidInput));
        assert_eq!(
            set_name(&mut store, &over_len),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            set_symbol(&mut store, &over_len),
            Err(VaultError::InvalidInput)
        );

        assert_eq!(name(&store), b"Vault Shares V2".to_vec());
        assert_eq!(symbol(&store), b"vV2".to_vec());
    }

    #[test]
    fn corrupt_storage_fails_mutators_and_never_panics_getters() {
        let mut store = MemoryStorage::new();
        let alice = addr(1);
        let bob = addr(2);

        // Corrupt decimals (not 1 byte) returns 0 without panicking.
        let dec_key = scalar_key(MODULE, FIELD_DECIMALS);
        store.put(&dec_key, &[18, 19]);
        assert_eq!(decimals(&store), 0);

        // Corrupt 31-byte balance, allowance, supply, and nonce.
        store.put(&map_key(MODULE, FIELD_BALANCE_OF, &alice), &[0u8; 31]);
        store.put(
            &pair_map_key(MODULE, FIELD_ALLOWANCE, &alice, &bob),
            &[0u8; 31],
        );
        store.put(&scalar_key(MODULE, FIELD_TOTAL_SUPPLY), &[0u8; 31]);
        store.put(&map_key(MODULE, FIELD_NONCES, &alice), &[0u8; 31]);

        assert_eq!(balance_of(&store, alice), U256::ZERO);
        assert_eq!(allowance(&store, alice, bob), U256::ZERO);
        assert_eq!(total_supply(&store), U256::ZERO);
        assert_eq!(nonce(&store, alice), U256::ZERO);

        assert_eq!(
            transfer(&mut store, alice, bob, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            transfer_from(&mut store, bob, alice, bob, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            create_shares(&mut store, alice, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            delete_shares(&mut store, alice, U256::ZERO),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            next_nonce(&mut store, alice),
            Err(VaultError::StorageFailure)
        );
    }
}
