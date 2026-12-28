//! Trust the wide Rust model for expected Blue state, not the guest under test.
//! See docs/design/conformance.md §(c) and examples/morpho_blue/README.md.

use crate::generator::SplitMix64;
use rattle_morpho_v2::{
    blue::{Action, Amount, Liquidate, Market, Position, PRICE_SCALE},
    types::{VaultError, VaultResult},
    u256::U256,
};

const SEEDS: std::ops::Range<u64> = 0..8;
const LLTV: u64 = 800_000_000_000_000_000;
const FEE: u64 = 100_000_000_000_000_000;

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
enum Op {
    Accrue,
    Supply,
    Withdraw,
    Borrow,
    Repay,
    Pledge,
    Unpledge,
    Liquidate,
    Price,
}

#[derive(Clone, Copy, Debug)]
struct Step {
    op: Op,
    amount: U256,
    shares: bool,
    now: u64,
    rate: U256,
}

fn history(seed: u64) -> Vec<Step> {
    use Op::*;
    let mut rng = SplitMix64::new(seed);
    // Start solvent, cross LLTV, then let the generator choose the recovery path.
    let mut ops = vec![
        Supply, Pledge, Borrow, Accrue, Liquidate, Price, Unpledge, Liquidate, Repay, Price,
        Withdraw, Unpledge,
    ];
    let choices = [
        Accrue, Supply, Withdraw, Borrow, Repay, Pledge, Unpledge, Liquidate, Price,
    ];
    for _ in 0..6 {
        ops.push(choices[rng.pick(choices.len())]);
    }
    let mut now = 0;
    ops.into_iter()
        .enumerate()
        .map(|(i, op)| {
            let shares = match op {
                Liquidate => seed % 2 == 1,
                Supply | Withdraw | Borrow | Repay => rng.pick(2) == 1,
                _ => false,
            };
            let units = match i {
                0 => rng.range_u64(2000, 3000),
                1 => rng.range_u64(1000, 1100),
                2 => rng.range_u64(650, 750),
                5 => rng.range_u64(3, 6),
                9 => rng.range_u64(25, 35), // Recover even after a large seizure.
                _ => rng.range_u64(1, 120),
            };
            let amount = match op {
                Price => PRICE_SCALE
                    .checked_div(10u64.into())
                    .unwrap()
                    .checked_mul(units.into())
                    .unwrap(),
                Accrue => U256::ZERO,
                _ if shares => (units * 1_000_000 + rng.range_u64(0, 999_999)).into(),
                _ => units.into(),
            };
            if matches!(op, Accrue | Unpledge) {
                now += rng.range_u64(2, 5);
            }
            // Even 650 assets over two seconds must earn >=10 for a nonzero 10% fee.
            let min_rate = if i == 3 { 8 } else { 1 };
            let rate = (rng.range_u64(min_rate, 10) * 1_000_000_000_000_000).into();
            Step {
                op,
                amount,
                shares,
                now,
                rate,
            }
        })
        .collect()
}

fn transition(m: &mut Market, p: &mut Position, step: Step) -> VaultResult<()> {
    let Step {
        op,
        amount,
        shares,
        now,
        rate,
    } = step;
    match op {
        Op::Price => m.price = amount,
        Op::Accrue => {
            m.accrue_interest(now, rate)?;
        }
        Op::Pledge => {
            // The model exposes collateral directly. Stage accrual with the deposit.
            if amount.is_zero() {
                return Err(VaultError::InvalidInput);
            }
            let collateral = p.collateral.checked_add(amount)?;
            m.accrue_interest(now, rate)?;
            p.collateral = collateral;
        }
        Op::Unpledge => m.withdraw_collateral(p, amount, now, rate)?,
        Op::Liquidate => {
            let request = if shares {
                Liquidate::RepayShares(amount)
            } else {
                Liquidate::Seize(amount)
            };
            m.liquidate(p, request, now, rate)?;
        }
        _ => {
            let action = match op {
                Op::Supply => Action::Supply,
                Op::Withdraw => Action::Withdraw,
                Op::Borrow => Action::Borrow,
                Op::Repay => Action::Repay,
                _ => unreachable!(),
            };
            let quote = if shares {
                Amount::Shares(amount)
            } else {
                Amount::Assets(amount)
            };
            m.apply(p, action, quote, now, rate)?;
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Expected {
    step: Step,
    accepted: bool,
    market: Market,
    position: Position,
}

fn reference(seed: u64) -> Vec<Expected> {
    let mut market = Market {
        price: PRICE_SCALE,
        lltv: LLTV.into(),
        fee_wad: FEE.into(),
        ..Market::default()
    };
    let mut position = Position::default();
    history(seed)
        .into_iter()
        .enumerate()
        .map(|(i, step)| {
            let before = (market, position);
            let accepted = transition(&mut market, &mut position, step).is_ok();
            if !accepted {
                assert_eq!(
                    (market, position),
                    before,
                    "Rust rollback seed {seed} step {} {step:?}",
                    i + 1
                );
            }
            Expected {
                step,
                accepted,
                market,
                position,
            }
        })
        .collect()
}

#[test]
fn seeded_histories_exercise_both_sides_of_lltv() {
    for seed in SEEDS {
        let rows = reference(seed);
        assert!(rows[..4].iter().all(|r| r.accepted), "setup seed {seed}");
        assert!(rows[3].market.fee_shares > U256::ZERO, "seed {seed}");
        assert!(
            rows.iter().all(|r| r.market.lltv == LLTV.into()),
            "seed {seed}"
        );
        assert_eq!(rows[6].step.now, rows[7].market.last_update);
        assert!(rows[6].market.last_update < rows[6].step.now);
        assert!(rows[7].position.collateral < rows[6].position.collateral);
        assert!(rows[7].position.borrow_shares < rows[6].position.borrow_shares);
        assert!(!rows[4].accepted, "healthy liquidation seed {seed}");
        assert!(!rows[6].accepted, "unhealthy withdrawal seed {seed}");
        assert!(rows[7].accepted, "underwater liquidation seed {seed}");
        assert!(rows[8].accepted, "repayment seed {seed}");
        assert!(rows[11].accepted, "recovered withdrawal seed {seed}");
    }
}

#[cfg(feature = "blue-sweep")]
mod vault;

#[cfg(feature = "blue-sweep")]
mod replay {
    use super::*;
    use crate::differential::{
        rattle_bin_from_env, run_seed_sweep, FaultClass, SweepConfig, WorkDir,
    };
    use std::{fmt::Write, fs};

    pub(super) fn stage_modules(dir: &std::path::Path) {
        fs::create_dir_all(dir).unwrap();
        let blue =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/morpho_blue/src");
        for module in ["word.rt", "market.rt", "vault.rt"] {
            fs::copy(blue.join(module), dir.join(module)).unwrap();
        }
    }

    pub(super) fn word(n: U256) -> String {
        let bytes = n.to_le_bytes();
        let [a, b, c, d] = std::array::from_fn(|i| {
            u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap())
        });
        if b | c | d == 0 {
            format!("main_n({a})")
        } else {
            format!("Word {{ a: {a}, b: {b}, c: {c}, d: {d} }}")
        }
    }

    pub(super) fn checkpoint(m: Market, p: Position) -> String {
        format!(
            "Market {{
            supply: Book {{ assets: {}, shares: {}, balance: {} }},
            borrow: Book {{ assets: {}, shares: {}, balance: {} }},
            collateral: {}, price: {}, lltv: {LLTV},
            fee_wad: {}, fee_shares: {}, last_update: {}
        }}",
            word(m.supply.assets),
            word(m.supply.shares),
            word(p.supply_shares),
            word(m.borrow.assets),
            word(m.borrow.shares),
            word(p.borrow_shares),
            word(p.collateral),
            word(m.price),
            word(m.fee_wad),
            word(m.fee_shares),
            m.last_update
        )
    }

    // Replace only the example entry point. Never reload the guest from a checkpoint.
    fn source(rows: &[Expected]) -> String {
        let mut src = String::from("mod market; mod word; use market::*; use word::*;\n");
        let mut calls = String::new();
        for (i, row) in rows.iter().enumerate() {
            let Step {
                op,
                amount,
                shares,
                now,
                rate,
            } = row.step;
            let id = i + 1;
            let action = match op {
                Op::Price => "main_set(&mut m.price, &amount); let ok = true;".to_owned(),
                _ => format!(
                    "let ok = main_apply(m, {}, &amount, {shares}, {now}, &rate);",
                    op as u8
                ),
            };
            writeln!(
                src,
                "fn main_step_{id}(m: &mut Market) -> bool {{
                let amount = {};
                let rate = {};
                {action}
                let expected = {};
                let same = main_same(m, &expected);
                main_drop_market(expected);
                main_drop(amount);
                main_drop(rate);
                ok == {} && same
            }}",
                word(amount),
                word(rate),
                checkpoint(row.market, row.position),
                row.accepted
            )
            .unwrap();
            writeln!(
                calls,
                "if !main_step_{id}(&mut m) {{ main_drop_market(m); return {id}; }}"
            )
            .unwrap();
        }
        writeln!(
            src,
            "fn main() -> u8 {{
            let mut m = main_empty();
            m.fee_wad.a = {FEE};
            {calls}
            main_drop_market(m);
            0
        }}"
        )
        .unwrap();
        src
    }

    #[test]
    fn rust_vs_guest_histories() {
        let work = WorkDir::new().unwrap();
        let root = work.path.join("blue_history");
        stage_modules(&root.join("src"));
        let bin = rattle_bin_from_env().unwrap();
        let run = |seed, rows: &[Expected]| {
            fs::write(root.join("src/main.rt"), source(rows)).unwrap();
            let report = run_seed_sweep(&SweepConfig {
                rattle_bin: bin.clone(),
                source_crate: root.clone(),
                seed_start: seed,
                seed_count: 1,
                max_interpreted_steps: None,
                vm_gas_limit: 5_000_000,
            })
            .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            let result = &report.seeds[0];
            assert!(report.is_clean(), "seed {seed}: {result:?}");
            assert_eq!(
                result.oracle.fault_class,
                FaultClass::Completed,
                "seed {seed}"
            );
            assert_eq!(result.oracle.returned, result.vm.as_ref().unwrap().returned);
            result.oracle.returned.expect("completed guest return") as usize
        };
        for seed in SEEDS {
            let rows = reference(seed);
            let failed = run(seed, &rows);
            if failed != 0 {
                panic!("seed {seed} step {failed}: {:?}", rows[failed - 1]);
            }
            let rejected = rows.iter().filter(|r| !r.accepted).count();
            eprintln!(
                "seed {seed}: {} accepted, {rejected} rejected",
                rows.len() - rejected
            );
        }
        // Matching nonzero returns still signal a mismatch against Rust.
        let mut wrong = reference(0);
        wrong[6].market.last_update = wrong[6].step.now;
        assert_eq!(run(0, &wrong), 7, "missed leaked accrual on rejection");
    }
}
