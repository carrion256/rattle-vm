//! Compare two-user orders against Rust, then replay through a persistent VM key.
//! See docs/design/conformance.md §(c) and examples/morpho_blue/README.md.

use super::{
    replay::{checkpoint, word},
    *,
};
use crate::differential::{rattle_bin_from_env, run_seed_sweep, FaultClass, SweepConfig, WorkDir};
use rattle_morpho_v2::blue::vault::{Order, Vault};
use std::{fmt::Write, fs};

mod storage;

const GAS: u64 = 5_000_000;

#[derive(Clone, Copy, Debug)]
enum Call {
    User(usize, Order),
    Blue(Op, U256, bool),
}

struct Row {
    call: Call,
    now: u64,
    rate: U256,
    accepted: bool,
    after: Vault,
}

const RATE: u64 = 10_000_000_000_000_000;

fn history() -> Vec<Row> {
    use Call::User;
    use Order::*;
    let n = U256::from_u64;
    let blue = |op, amount| Call::Blue(op, n(amount), false);
    let mut v = initial_vault();
    [
        (1, User(0, Deposit(n(10_000))), true),
        (1, blue(Op::Pledge, 10_000), true),
        (1, blue(Op::Borrow, 8000), true),
        (1, blue(Op::Borrow, 1), false),
        (1, blue(Op::Unpledge, 1), false),
        (11, User(0, Withdraw(n(3000))), false),
        (11, User(1, Deposit(n(1000))), true),
        (11, User(0, Withdraw(n(100))), true),
        (11, User(1, Redeem(n(100))), true),
        (12, User(1, Redeem(n(830))), false),
        (12, User(0, Deposit(n(1))), false),
        (12, blue(Op::Repay, 2000), true),
        (12, blue(Op::Unpledge, 1), true),
        (12, User(1, Withdraw(n(101))), true),
        (12, User(0, Redeem(n(113))), true),
    ]
    .into_iter()
    .map(|(now, call, accepted)| {
        let row = apply(&mut v, call, now, RATE.into());
        assert_eq!(row.accepted, accepted, "{call:?}");
        row
    })
    .collect()
}

fn initial_vault() -> Vault {
    let mut v = Vault::default();
    v.market.price = PRICE_SCALE;
    v.market.fee_wad = FEE.into();
    v.market.lltv = LLTV.into();
    v
}

fn apply(v: &mut Vault, call: Call, now: u64, rate: U256) -> Row {
    let before = *v;
    let accepted = match call {
        Call::User(user, order) => v.execute(user, order, now, rate).map(|_| ()),
        Call::Blue(op, amount, shares) => transition(
            &mut v.market,
            &mut v.position,
            Step {
                op,
                amount,
                shares,
                now,
                rate,
            },
        ),
    }
    .is_ok();
    if !accepted {
        assert_eq!(*v, before, "Rust rollback {call:?}");
    }
    Row {
        call,
        now,
        rate,
        accepted,
        after: *v,
    }
}

// Route all supplier activity through the vault. Scale Blue share inputs
// by the initial 1,000,000:1 ratio to get vault-sized order amounts.
fn vault_call(step: Step, user: usize) -> Call {
    let Step {
        op, amount, shares, ..
    } = step;
    if !matches!(op, Op::Supply | Op::Withdraw) {
        return Call::Blue(op, amount, shares);
    }
    let n = if shares {
        amount.checked_div(1_000_000u64.into()).unwrap()
    } else {
        amount
    };
    let order = match op {
        Op::Supply if shares => Order::Mint(n),
        Op::Supply => Order::Deposit(n),
        _ if shares => Order::Redeem(n),
        _ => Order::Withdraw(n),
    };
    Call::User(user, order)
}

fn seeded_history(seed: u64) -> Vec<Row> {
    use Call::User;
    use Order::*;
    let mut rng = SplitMix64::new(!seed);
    let first = rng.pick(2);
    let second = 1 - first;
    let mut v = initial_vault();
    let mut rows = Vec::new();
    for (i, step) in super::history(seed).into_iter().enumerate() {
        let mut push = |call| rows.push(apply(&mut v, call, step.now, step.rate));
        let user = if i == 0 { first } else { rng.pick(2) };
        push(vault_call(step, user));
        match i {
            3 => push(User(second, Deposit(rng.range_u64(400, 800).into()))),
            // Reject after staging accrual, then let liquidation use the same time.
            6 => push(User(second, Redeem(rng.range_u64(900, 1200).into()))),
            9 => {
                push(User(first, Withdraw(rng.range_u64(1, 100).into())));
                push(User(second, Redeem(rng.range_u64(1, 100).into())));
            }
            _ => {}
        }
    }
    rows
}

fn guest_action(row: &Row) -> (String, U256) {
    match row.call {
        Call::Blue(Op::Price, price, _) => (
            "main_set(&mut v.market.price, &amount); let ok = true;".into(),
            price,
        ),
        Call::Blue(op, n, shares) => (
            format!(
                "let ok = main_apply(&mut v.market, {}, &amount, {shares}, {}, &rate);",
                op as u8, row.now
            ),
            n,
        ),
        Call::User(user, order) => {
            let (op, n) = match order {
                Order::Deposit(n) => (1, n),
                Order::Withdraw(n) => (2, n),
                Order::Redeem(n) => (3, n),
                Order::Mint(n) => (4, n),
            };
            (
                format!(
                    "let ok = main_order(v, {user}, {op}, &amount, {}, &rate);",
                    row.now
                ),
                n,
            )
        }
    }
}

// Both paths run the same dispatch. Only the in-memory oracle reads checkpoints.
fn source(rows: &[Row]) -> String {
    let guest = include_str!("../../../../../examples/morpho_blue/src/main.rt");
    let mut src = guest.split_once("fn main() -> u8 {").unwrap().0.to_owned();
    src.push_str(include_str!(
        "../../../../../examples/morpho_blue/src/vault.rt"
    ));
    src.push_str("\nfn main_dispatch(v: &mut Vault, id: u64) -> bool {\n");
    let mut checks = String::new();
    let mut calls = String::new();
    for (i, row) in rows.iter().enumerate() {
        let id = i + 1;
        let (action, amount) = guest_action(row);
        writeln!(
            src,
            "if id == {id} {{
            let amount = {};
            let rate = {};
            {action}
            main_drop(rate);
            main_drop(amount);
            return ok;
        }}",
            word(amount),
            word(row.rate)
        )
        .unwrap();
        let v = row.after;
        // Separate functions bound packed MIR nesting regardless of history length.
        writeln!(
            checks,
            "fn main_check_call_{id}(v: &mut Vault) -> bool {{
            let ok = main_dispatch(v, {id});
            let m = {};
            let a = {};
            let b = {};
            let same = main_same(&v.market, &m) && main_eq(&v.alice, &a) && main_eq(&v.bob, &b);
            main_drop_market(m);
            main_drop(a);
            main_drop(b);
            ok == {} && same
        }}",
            checkpoint(v.market, v.position),
            word(v.balances[0]),
            word(v.balances[1]),
            row.accepted
        )
        .unwrap();
        writeln!(
            calls,
            "if !main_check_call_{id}(&mut v) {{ main_drop_vault(v); return {id}; }}"
        )
        .unwrap();
    }
    let views = view_checks(rows.last().unwrap().after);
    writeln!(
        src,
        "false
    }}
    {checks}
{views}
    fn main() -> u8 {{
        let mut v = main_vault();
        {calls}
        let ok = main_check_views(&v);
        main_drop_vault(v);
        if !ok {{ return 255; }}
        0
    }}"
    )
    .unwrap();
    src
}

fn view_checks(last: Vault) -> String {
    format!(
        "    fn main_check_views(v: &Vault) -> bool {{
        let mut out = main_n(0);
        let alice = {};
        let bob = {};
        let assets = {};
        let ok = main_user_shares(v, 32, &mut out) && main_eq(&out, &alice)
            && main_user_shares(v, 33, &mut out) && main_eq(&out, &bob)
            && main_total_assets(v, 32, &mut out) && main_eq(&out, &assets);
        main_drop(out);
        main_drop(alice);
        main_drop(bob);
        main_drop(assets);
        ok
    }}",
        word(last.balances[0]),
        word(last.balances[1]),
        word(last.invested().unwrap())
    )
}

#[test]
fn combined_vault_history() {
    check_history(0, &history());
}

#[test]
fn mint_boundaries() {
    use Call::{Blue, User};
    use Order::Mint;
    let n = U256::from_u64;
    let mut wide = [0; 32];
    wide[1] = 1; // 2^240 fits the vault quote but overflows Blue supply shares.
    let mut v = initial_vault();
    let rows = [
        (1, User(0, Mint(n(10_000))), true),
        (2, User(1, Mint(U256::from_be_bytes(wide))), false),
        (1, Blue(Op::Pledge, n(10_000), false), true),
        (1, Blue(Op::Borrow, n(8000), false), true),
        (11, User(1, Mint(n(0))), false),
        (11, User(1, Mint(n(10_001))), true),
        (11, User(0, Mint(n(1))), true),
    ]
    .map(|(now, call, accepted)| {
        let row = apply(&mut v, call, now, RATE.into());
        assert_eq!(row.accepted, accepted, "{call:?}");
        row
    });
    // Exact virtual-price division, then a fractional cost rounded up.
    assert_eq!(rows[5].after.market.supply.assets, n(10_841 + 10_757));
    assert_eq!(v.market.supply.assets, n(10_841 + 10_757 + 2));
    assert_eq!(v.balances, [n(10_001), n(10_001)]);
    check_history(0, &rows);
}

#[test]
fn seeded_vault_histories() {
    for seed in SEEDS {
        let rows = seeded_history(seed);
        assert_eq!(rows.len(), 22);
        assert!(rows[4].accepted, "second depositor seed {seed}");
        assert!(rows[4].after.market.fee_shares > U256::ZERO);
        assert!(!rows[8].accepted, "excess redemption seed {seed}");
        assert!(rows[8].after.market.last_update < rows[8].now);
        assert!(rows[9].accepted, "liquidation seed {seed}");
        assert!(rows[12].accepted, "withdrawal seed {seed}");
        assert!(rows[13].accepted, "redemption seed {seed}");
        let rejected = rows.iter().filter(|r| !r.accepted).count();
        eprintln!(
            "vault seed {seed}: {} accepted, {rejected} rejected",
            rows.len() - rejected
        );
        check_history(seed, &rows);
    }
}

fn check_history(seed: u64, rows: &[Row]) {
    let work = WorkDir::new().unwrap();
    let root = work.path.join("blue_vault");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/main.rt"), source(rows)).unwrap();
    let cfg = SweepConfig {
        rattle_bin: rattle_bin_from_env().unwrap(),
        source_crate: root,
        seed_start: seed,
        seed_count: 1,
        max_interpreted_steps: None,
        vm_gas_limit: GAS,
    };
    let report = run_seed_sweep(&cfg).unwrap();
    let result = &report.seeds[0];
    assert!(report.is_clean(), "{result:?}");
    assert_eq!(result.oracle.fault_class, FaultClass::Completed);
    assert_eq!(
        result.oracle.returned,
        Some(0),
        "seed {seed}, one-based failing call (255 for final views)"
    );
    assert_eq!(result.vm.as_ref().unwrap().returned, Some(0));
    storage::replay(&cfg, &work, rows.iter().map(|r| (r.accepted, r.after)));
}
