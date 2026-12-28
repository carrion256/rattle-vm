use super::*;
use Action::*;
use Amount::*;

const fn n(value: u64) -> U256 {
    U256::from_u64(value)
}

fn funded() -> (Market, Position) {
    let mut m = Market {
        fee_wad: n(100_000_000_000_000_000),
        ..Market::default()
    };
    let mut p = Position::default();
    m.apply(&mut p, Supply, Assets(n(10_000_000)), 10, n(0))
        .unwrap();
    m.apply(&mut p, Borrow, Assets(n(5_000_000)), 10, n(0))
        .unwrap();
    (m, p)
}

#[test]
fn wide_books_round_trip_without_narrowing() {
    let mut m = Market::default();
    let mut p = Position::default();
    let mut bytes = [0; 32];
    bytes[6] = 1; // 2^200 assets, so subsequent conversion products exceed 256 bits.
    let assets = U256::from_be_bytes(bytes);
    let shares = assets.checked_mul(n(1_000_000)).unwrap();
    for (action, amount) in [
        (Supply, Assets(assets)),
        (Borrow, Assets(assets)),
        (Repay, Shares(shares)),
        (Withdraw, Shares(shares)),
    ] {
        assert_eq!(
            m.apply(&mut p, action, amount, 0, n(0)),
            Ok(Totals { assets, shares })
        );
    }
    assert_eq!(p, Position::default());
    assert_eq!(m, Market::default());
}

#[test]
fn asset_and_share_quotes_favor_market_in_both_directions() {
    let supply = Totals {
        assets: n(20),
        shares: n(13_000_000),
    };
    let borrow = Totals {
        assets: n(8),
        shares: n(5_000_000),
    };
    // Both books have 2,000,000 virtualized shares per three assets.
    for (action, by_assets, by_shares) in [
        (Supply, 666_666, 2),
        (Repay, 666_666, 2),
        (Withdraw, 666_667, 1),
        (Borrow, 666_667, 1),
    ] {
        for (amount, a, s) in [
            (Assets(n(1)), 1, by_assets),
            (Shares(n(1_000_000)), by_shares, 1_000_000),
        ] {
            let mut m = Market {
                supply,
                borrow,
                ..Market::default()
            };
            let mut p = Position {
                supply_shares: supply.shares,
                borrow_shares: borrow.shares,
            };
            assert_eq!(
                m.apply(&mut p, action, amount, 0, n(0)),
                Ok(Totals {
                    assets: n(a),
                    shares: n(s)
                })
            );
        }
    }
}

#[test]
fn taylor_third_term_uses_the_truncated_second_term() {
    // Computing x^3 / (6 WAD^2) directly would add one extra unit.
    assert_eq!(
        compounded(n(100_000_009_629_629_542), 1),
        Ok(n(105_166_677_307_407_360))
    );
}

#[test]
fn accrual_credits_both_books_and_mints_fee_at_net_price() {
    let (mut m, p) = funded();
    assert_eq!(
        compounded(n(10_000_000_000_000_000), 10),
        Ok(n(105_166_666_666_666_666))
    );
    assert_eq!(
        m.accrue_interest(20, n(10_000_000_000_000_000)),
        Ok(n(525_833))
    );
    assert_eq!(m.last_update, 20);
    assert_eq!(m.supply.assets, n(10_525_833));
    assert_eq!(m.borrow.assets, n(5_525_833));
    assert_eq!(m.borrow.shares, p.borrow_shares);
    assert_eq!(m.fee_shares, n(50_206_956_042));
    assert_eq!(m.supply.shares, n(10_050_206_956_042));
    let snapshot = m;
    assert_eq!(m.accrue_interest(20, U256::MAX), Ok(U256::ZERO));
    assert_eq!(m, snapshot);
}

#[test]
fn supply_prices_after_accrual_and_keeps_positions_separate() {
    let (mut m, first) = funded();
    let mut second = Position::default();
    let delta = m
        .apply(
            &mut second,
            Supply,
            Assets(n(1_000_000)),
            20,
            n(10_000_000_000_000_000),
        )
        .unwrap();
    assert_eq!(delta.shares, n(954_813_457_635));
    assert_eq!(second.supply_shares, delta.shares);
    assert_eq!(first.supply_shares, n(10_000_000_000_000));
    assert_eq!(m.supply.assets, n(11_525_833));
}

#[test]
fn empty_zero_rate_and_dust_advance_time_without_minting() {
    let mut empty = Market::default();
    assert_eq!(empty.accrue_interest(1, U256::WAD), Ok(n(0)));
    assert_eq!(empty.last_update, 1);
    let (mut m, _) = funded();
    let before = m;
    assert_eq!(m.accrue_interest(12, n(0)), Ok(n(0)));
    assert_eq!(m.accrue_interest(13, n(1)), Ok(n(0)));
    assert_eq!(
        m,
        Market {
            last_update: 13,
            ..before
        }
    );
}

#[test]
fn rejected_operations_roll_back_accrual_and_position() {
    let (mut m, mut p) = funded();
    let snapshot = (m, p);
    for (action, amount, error) in [
        (
            Borrow,
            Assets(n(5_000_001)),
            VaultError::InsufficientBalance,
        ),
        (
            Withdraw,
            Assets(n(5_000_001)),
            VaultError::InsufficientBalance,
        ),
        (
            Repay,
            Shares(n(5_000_000_000_001)),
            VaultError::InsufficientBalance,
        ),
        (Supply, Shares(n(0)), VaultError::InvalidInput),
        (Supply, Assets(U256::MAX), VaultError::ArithmeticOverflow),
    ] {
        assert_eq!(m.apply(&mut p, action, amount, 11, U256::WAD), Err(error));
        assert_eq!((m, p), snapshot);
    }
}

#[test]
fn clock_fee_and_overflow_errors_leave_market_unchanged() {
    let (mut m, _) = funded();
    let before = m;
    assert_eq!(m.accrue_interest(9, n(0)), Err(VaultError::InvalidInput));
    assert_eq!(
        m.accrue_interest(12, U256::MAX),
        Err(VaultError::ArithmeticOverflow)
    );
    assert_eq!(m, before);
    m.fee_wad = MAX_FEE.checked_add(n(1)).unwrap();
    let bad_fee = m;
    assert_eq!(m.accrue_interest(11, n(1)), Err(VaultError::FeeTooHigh));
    assert_eq!(m, bad_fee);
    m.fee_wad = MAX_FEE;
    m.supply.assets = U256::MAX;
    let full = m;
    assert_eq!(
        m.accrue_interest(11, U256::WAD),
        Err(VaultError::ArithmeticOverflow)
    );
    assert_eq!(m, full);
}
