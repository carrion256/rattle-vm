use super::*;
use Action::*;
use Amount::*;

const fn n(value: u64) -> U256 {
    U256::from_u64(value)
}

fn priced() -> Market {
    Market {
        price: PRICE_SCALE,
        lltv: n(800_000_000_000_000_000),
        ..Market::default()
    }
}

fn with_debt(supply: u64, collateral: u64, debt: u64, now: u64) -> (Market, Position) {
    let mut m = priced();
    let mut p = Position {
        collateral: n(collateral),
        ..Position::default()
    };
    m.apply(&mut p, Supply, Assets(n(supply)), now, n(0))
        .unwrap();
    m.apply(&mut p, Borrow, Assets(n(debt)), now, n(0)).unwrap();
    (m, p)
}

fn funded() -> (Market, Position) {
    let (mut m, p) = with_debt(10_000_000, 20_000_000, 5_000_000, 10);
    m.fee_wad = n(100_000_000_000_000_000);
    (m, p)
}

#[test]
fn wide_books_round_trip_without_narrowing() {
    let mut m = priced();
    let mut bytes = [0; 32];
    bytes[6] = 1; // 2^200 assets, so subsequent conversion products exceed 256 bits.
    let assets = U256::from_be_bytes(bytes);
    let shares = assets.checked_mul(n(1_000_000)).unwrap();
    let mut p = Position {
        collateral: assets.checked_mul(n(2)).unwrap(),
        ..Position::default()
    };
    let before = (m, p);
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
    assert_eq!((m, p), before);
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
                ..priced()
            };
            let mut p = Position {
                supply_shares: supply.shares,
                borrow_shares: borrow.shares,
                collateral: n(20),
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

fn at_limit() -> (Market, Position) {
    with_debt(200, 100, 80, 0)
}

#[test]
fn equality_blocks_seizure_and_risk_increases_commit_nothing() {
    let (mut m, mut p) = at_limit();
    let before = (m, p);
    assert_eq!(m.healthy(&p), Ok(true));
    assert!(m
        .liquidate(&mut p, Liquidate::Seize(n(1)), 0, n(0))
        .is_err());
    assert!(m.apply(&mut p, Borrow, Shares(n(1)), 0, n(0)).is_err());
    assert!(m.withdraw_collateral(&mut p, n(1), 0, n(0)).is_err());
    assert_eq!((m, p), before);
    // Interest makes the position unsafe before withdrawal; don't commit the accrual.
    let rate = n(100_000_000_000_000_000);
    assert_eq!(
        m.withdraw_collateral(&mut p, n(1), 1, rate),
        Err(VaultError::InvalidInput)
    );
    assert_eq!((m, p), before);
    assert!(m.liquidate(&mut p, Liquidate::Seize(n(1)), 1, rate).is_ok());
    assert_eq!(m.last_update, 1);
}

#[test]
fn health_floors_oracle_before_lltv_and_rounds_position_debt_up() {
    let (mut m, mut p) = at_limit();
    m.price = PRICE_SCALE.checked_div(n(2)).unwrap();
    p.collateral = n(199);
    p.borrow_shares = n(79_000_001);
    assert_eq!(m.healthy(&p), Ok(false));
    p.borrow_shares = n(79_000_000);
    assert_eq!(m.healthy(&p), Ok(true));
    // floor(2.5) * 80% rounds to 1, not 2.
    p.collateral = n(5);
    p.borrow_shares = n(2_000_000);
    assert_eq!(m.healthy(&p), Ok(false));
}

#[test]
fn seizure_rounds_up_and_exhaustion_writes_off_only_residual_debt() {
    let (mut m, mut p) = at_limit();
    m.price = PRICE_SCALE.checked_div(n(2)).unwrap();
    assert_eq!(m.incentive(), Ok(n(1_063_829_787_234_042_553)));
    let before = (m, p);
    assert!(m
        .liquidate(&mut p, Liquidate::Seize(n(101)), 0, n(0))
        .is_err());
    assert!(m
        .liquidate(&mut p, Liquidate::RepayShares(n(80_000_001)), 0, n(0))
        .is_err());
    assert_eq!((m, p), before);
    let result = m
        .liquidate(&mut p, Liquidate::Seize(n(39)), 0, n(0))
        .unwrap();
    assert_eq!(
        result.repaid,
        Totals {
            assets: n(19),
            shares: n(19_000_000)
        }
    );
    assert_eq!(
        (p.collateral, m.borrow.assets, result.bad_debt),
        (n(61), n(61), n(0))
    );
    let result = m
        .liquidate(&mut p, Liquidate::Seize(n(61)), 0, n(0))
        .unwrap();
    assert_eq!((result.repaid.assets, result.bad_debt), (n(30), n(31)));
    assert_eq!(m.supply.assets, n(169));
    assert_eq!(m.supply.shares, n(200_000_000));
    assert_eq!(m.borrow, Totals::default());
    assert_eq!((p.borrow_shares, p.collateral), (n(0), n(0)));
}

#[test]
fn capped_bonus_floors_seizure_but_ceils_payment_and_protects_other_borrowers() {
    let (mut m, mut p) = at_limit();
    m.lltv = n(500_000_000_000_000_000);
    m.borrow.assets = n(81);
    assert_eq!(m.incentive(), Ok(n(1_150_000_000_000_000_000)));
    let result = m
        .liquidate(&mut p, Liquidate::RepayShares(n(20_000_000)), 0, n(0))
        .unwrap();
    assert_eq!((result.seized, result.repaid.assets), (n(23), n(21)));
    assert_eq!((p.borrow_shares, p.collateral), (n(60_000_000), n(77)));
    p.borrow_shares = n(50_000_000);
    m.price = PRICE_SCALE.checked_div(n(2)).unwrap();
    let result = m
        .liquidate(&mut p, Liquidate::Seize(n(77)), 0, n(0))
        .unwrap();
    assert_eq!(result.bad_debt, n(16));
    assert_eq!(
        m.borrow,
        Totals {
            assets: n(10),
            shares: n(10_000_000)
        }
    );
}

#[test]
fn overflowing_oracle_value_cannot_authorize_liquidation() {
    let (mut m, mut p) = at_limit();
    m.price = U256::MAX;
    p.collateral = PRICE_SCALE.checked_add(n(1)).unwrap();
    let before = (m, p);
    assert_eq!(
        m.liquidate(&mut p, Liquidate::Seize(n(1)), 1, n(0)),
        Err(VaultError::ArithmeticOverflow)
    );
    assert_eq!((m, p), before);
}

#[test]
fn invalid_oracle_or_lltv_cannot_authorize_liquidation() {
    let (mut m, mut p) = at_limit();
    for (price, lltv) in [
        (n(0), m.lltv),
        (PRICE_SCALE, U256::WAD),
        (PRICE_SCALE, U256::MAX),
    ] {
        m.price = price;
        m.lltv = lltv;
        let before = (m, p);
        assert!(m
            .liquidate(&mut p, Liquidate::Seize(n(1)), 0, n(0))
            .is_err());
        assert_eq!((m, p), before);
    }
}
