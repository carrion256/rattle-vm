use super::{Order::*, *};
use crate::blue::PRICE_SCALE;

fn n(x: u64) -> U256 {
    x.into()
}

fn borrowed(first: Order) -> (Vault, U256) {
    let mut v = Vault::default();
    v.market.price = PRICE_SCALE;
    v.market.lltv = n(800_000_000_000_000_000);
    v.market.fee_wad = n(100_000_000_000_000_000);
    v.position.collateral = n(10_000);
    let rate = n(10_000_000_000_000_000);
    let issued = v.execute(0, first, 1, rate).unwrap();
    assert_eq!(issued.assets, n(10_000));
    assert_eq!(issued.shares, n(10_000));
    let loan = Amount::Assets(n(8000));
    v.market
        .apply(&mut v.position, Action::Borrow, loan, 1, rate)
        .unwrap();
    (v, rate)
}

#[test]
fn claim_excludes_fee_shares_and_prices_both_users_after_accrual() {
    let (mut v, rate) = borrowed(Deposit(n(10_000)));
    let before = v;
    // Alice owns enough shares, but the borrower holds the cash.
    assert!(v.execute(0, Withdraw(n(3000)), 11, rate).is_err());
    assert_eq!(v, before);
    let deposit = v.execute(1, Deposit(n(1000)), 11, rate).unwrap();
    assert_eq!(deposit.shares, n(929));
    assert_eq!(v.market.supply.assets, n(11_841));
    assert!(v.market.fee_shares > U256::ZERO);
    assert!(v.invested().unwrap() < v.market.supply.assets);
    let withdrawal = v.execute(0, Withdraw(n(100)), 11, rate).unwrap();
    let redemption = v.execute(1, Redeem(n(100)), 11, rate).unwrap();
    assert_eq!(withdrawal.shares, n(93));
    assert_eq!(redemption.assets, n(107));
    assert_eq!(v.balances, [n(9907), n(829)]);
    let before = v;
    for (user, order) in [
        (1, Redeem(n(830))),
        (0, Deposit(n(1))),
        (2, Withdraw(n(10))),
    ] {
        assert!(v.execute(user, order, 12, rate).is_err());
        assert_eq!(v, before);
    }
}

#[test]
fn mint_prices_exact_shares_and_rolls_back_failed_supply() {
    let (mut v, rate) = borrowed(Mint(n(10_000)));
    // The vault quote fits, but Blue cannot issue ~2^240 * 1,000,000 shares.
    let mut bytes = [0; 32];
    bytes[1] = 1;
    let before = v;
    for (shares, error) in [
        (U256::from_be_bytes(bytes), VaultError::ArithmeticOverflow),
        (n(0), VaultError::InvalidInput),
    ] {
        assert_eq!(v.execute(1, Mint(shares), 11, rate), Err(error));
        assert_eq!(v, before);
    }

    // After fees the virtual price equals 10,757 / 10,001.
    for (shares, assets) in [(1, 2), (100, 108), (10_001, 10_757)] {
        let mut next = v;
        let minted = next.execute(1, Mint(n(shares)), 11, rate).unwrap();
        assert_eq!(minted.assets, n(assets));
        assert_eq!(minted.shares, n(shares));
        assert_eq!(next.balances, [n(10_000), n(shares)]);
        assert_eq!(next.market.supply.assets, n(10_841 + assets));
        assert_eq!(next.market.fee_shares, n(78_089_235));
    }
}

#[test]
fn mint_rejects_zero_blue_shares() {
    let mut v = Vault::default();
    // An expensive supply book rounds one asset down to zero Blue shares.
    v.market.supply = Totals {
        assets: n(2_000_000),
        shares: n(1),
    };
    let before = v;
    let result = v.execute(0, Mint(n(1)), 1, n(0));
    assert_eq!(result, Err(VaultError::InvalidInput));
    assert_eq!(v, before);
}

#[test]
fn wide_deposit_and_overflow_rollback() {
    let mut v = Vault::default();
    let mut bytes = [0; 32];
    bytes[6] = 1;
    let wide = U256::from_be_bytes(bytes);
    v.execute(1, Deposit(wide), 0, U256::ZERO).unwrap();
    assert_eq!(v.invested(), Ok(wide));
    let before = v;
    assert!(v.execute(0, Deposit(U256::MAX), 1, U256::ZERO).is_err());
    assert_eq!(v, before);
    let redeemed = v.execute(1, Redeem(wide), 0, U256::ZERO).unwrap();
    assert_eq!(redeemed.assets, wide);
    assert_eq!(v, Vault::default());
}
