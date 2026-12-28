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
    Blue(Op, u64),
}

struct Row {
    call: Call,
    now: u64,
    accepted: bool,
    after: Vault,
}

const RATE: u64 = 10_000_000_000_000_000;

fn history() -> Vec<Row> {
    use Call::*;
    use Order::*;
    let n = U256::from_u64;
    let mut v = Vault::default();
    v.market.price = PRICE_SCALE;
    v.market.fee_wad = FEE.into();
    v.market.lltv = LLTV.into();
    [
        (1, User(0, Deposit(n(10_000))), true),
        (1, Blue(Op::Pledge, 10_000), true),
        (1, Blue(Op::Borrow, 8000), true),
        (1, Blue(Op::Borrow, 1), false),
        (1, Blue(Op::Unpledge, 1), false),
        (11, User(0, Withdraw(n(3000))), false),
        (11, User(1, Deposit(n(1000))), true),
        (11, User(0, Withdraw(n(100))), true),
        (11, User(1, Redeem(n(100))), true),
        (12, User(1, Redeem(n(830))), false),
        (12, User(0, Deposit(n(1))), false),
        (12, Blue(Op::Repay, 2000), true),
        (12, Blue(Op::Unpledge, 1), true),
        (12, User(1, Withdraw(n(101))), true),
        (12, User(0, Redeem(n(113))), true),
    ]
    .into_iter()
    .map(|(now, call, accepted)| {
        let before = v;
        let rate = RATE.into();
        let result = match call {
            User(user, order) => v.execute(user, order, now, rate).map(|_| ()),
            Blue(op, amount) => transition(
                &mut v.market,
                &mut v.position,
                Step {
                    op,
                    amount: n(amount),
                    shares: false,
                    now,
                    rate,
                },
            ),
        };
        assert_eq!(result.is_ok(), accepted, "{call:?} {result:?}");
        if !accepted {
            assert_eq!(before, v, "Rust rollback {call:?}");
        }
        Row {
            call,
            now,
            accepted,
            after: v,
        }
    })
    .collect()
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
        let (action, amount) = match row.call {
            Call::Blue(op, n) => (
                format!("main_apply(&mut v.market, {}, &amount, false", op as u8),
                n.into(),
            ),
            Call::User(user, order) => {
                let (op, n) = match order {
                    Order::Deposit(n) => (1, n),
                    Order::Withdraw(n) => (2, n),
                    Order::Redeem(n) => (3, n),
                };
                (format!("main_order(v, {user}, {op}, &amount"), n)
            }
        };
        writeln!(
            src,
            "if id == {id} {{
            let amount = {};
            let rate = main_n({RATE});
            let ok = {action}, {}, &rate);
            main_drop(rate);
            main_drop(amount);
            return ok;
        }}",
            word(amount),
            row.now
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
    writeln!(
        src,
        "false
    }}
    {checks}
    fn main() -> u8 {{
        let mut v = main_vault();
        {calls}
        main_drop_vault(v);
        0
    }}"
    )
    .unwrap();
    src
}

#[test]
fn combined_vault_history() {
    let rows = history();
    let work = WorkDir::new().unwrap();
    let root = work.path.join("blue_vault");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/main.rt"), source(&rows)).unwrap();
    let cfg = SweepConfig {
        rattle_bin: rattle_bin_from_env().unwrap(),
        source_crate: root,
        seed_start: 0,
        seed_count: 1,
        max_interpreted_steps: None,
        vm_gas_limit: GAS,
    };
    let report = run_seed_sweep(&cfg).unwrap();
    let result = &report.seeds[0];
    assert!(report.is_clean(), "{result:?}");
    assert_eq!(result.oracle.fault_class, FaultClass::Completed);
    assert_eq!(result.oracle.returned, Some(0), "one-based failing call");
    assert_eq!(result.vm.as_ref().unwrap().returned, Some(0));
    storage::replay(&cfg, &work, rows.iter().map(|r| (r.accepted, r.after)));
}
