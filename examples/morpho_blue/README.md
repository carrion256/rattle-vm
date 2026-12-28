# Morpho Blue market

## U256 Rattle guest

[src/word.rt](src/word.rt) stores each amount in four little-endian u64
limbs. Multiply/divide keeps both halves of the 512-bit product, rejects
quotient overflow and rounds up only on a nonzero remainder. The guest
stages both books, active share balances, collateral, fee shares and
timestamp together. Only a successful operation commits the staged state.

`main` returns 0 on success or the first failing check number:

- **1:** accrue 525,833 assets on 5,000,000 borrowed over ten seconds
  at 1% per second. Mint 50,206,956,042 fee shares at a 10% fee.
- **2:** compare every field after insufficient liquidity following
  accrual, excess repayment, backwards time and overflow during accrual.
- **3–10:** supply, withdraw, borrow and repay by assets and by shares
  at a nonintegral exchange rate, checking totals and position balances.
- **11:** supply 2^200 assets and withdraw by shares, exercising a
  420-bit intermediate product.
- **12:** accept equality at 80% LLTV, reject liquidation there, and
  reject another borrow share or collateral withdrawal. Check rollback
  after accrual, reject a zero price and liquidate after interest accrues.
- **13:** at half price, seize 39 collateral for 19 assets. Seize the
  remaining 61 for 30 assets and charge suppliers 31 assets of bad debt.
- **14:** at the 1.15 incentive cap, burn 20,000,000 borrow shares.
  Round down to 20 assets for seizure (23 collateral), but collect 21.

The original packed example (`2d0667c`, 9,273 bytes of MIR) also modeled
collateral and liquidation with 16-bit lanes. Recover that version with
`git show 2d0667c:examples/morpho_blue/src/main.rt`. The wide guest follows
the accounting scope of the Rust reference instead.

## Reproduce the guest checks

From the repository root with OpenRattle
`163b03906d4975a2dda42ca4547afa9171dc39f6` on PATH:

```sh
export RATTLE_BIN="$(command -v rattle)"
"$RATTLE_BIN" bodies "$PWD/examples/morpho_blue/src/main.rt" --crate-name morpho_blue --output /tmp/blue.bodies
cargo run -q --locked -p vm-conformance --example differential_sweep -- examples/morpho_blue 0 2
```

The compiler produced 42,777 bytes of packed MIR. The same sweep as
[erc4626_like_vault](../erc4626_like_vault/README.md) gave:

```text
seed 0: divergences=0 oracle=Completed vm_returned=Some(0)
seed 1: divergences=0 oracle=Completed vm_returned=Some(0)
2 seeds: 2 clean, 0 divergent
```

Both seeds exercise the same built-in checks. For different market
histories, run the following test with the same pinned `RATTLE_BIN`:

```sh
cargo test --locked -p vm-conformance --lib --features blue-sweep blue_history -- --nocapture
```

[The harness](../../crates/vm-conformance/src/differential/blue_history.rs)
uses SplitMix64 seeds 0–7. Each history starts with 12 steps that vary
amounts, share quotes, rates, elapsed time and prices across a price
crash and recovery. Six more steps randomize the action order. Even
seeds liquidate by collateral and odd seeds by repaid shares.

Rust records each outcome and checks that rejections leave the market
and position unchanged. The harness generates an entry point that imports
the unchanged word and market modules, carries one position through all 18 steps, and
compares every field against Rust after each step. Price updates set
the oracle input directly. Each history gets 5,000,000 VM gas in total.

OpenRattle and the VM matched Rust on 120 accepted steps and 24
rejections. A deliberately incorrect rollback timestamp triggered the
expected mismatch at seed 0, step 7. A nonzero guest return identifies
the first failing step, even when both guest engines agree.

## Two-user vault over one Blue market

With the pinned `RATTLE_BIN` above, run:

```sh
cargo test --locked -p rattle-morpho-v2 --lib blue::
cargo test --locked -p vm-conformance --lib --features blue-sweep blue_history::vault -- --nocapture
```

The [Rust vault](../../crates/rattle-morpho-v2/src/blue/vault.rs) and
[guest](src/vault.rt) immediately invest proceeds from deposits and mints
and pull each payout from Blue. No idle cash remains between calls.
After accrual, round the value of the vault's Blue supply shares down.
Exclude the fee recipient's shares from the vault's claim. Use that claim plus one
asset and the two user balances plus one virtual share. Round deposits and
redemptions down, withdrawals and mints up. Reject zero outputs.

Operation 4 mints exactly the requested shares. Charge
`ceil(shares × (invested + 1) / (Alice shares + Bob shares + 1))` assets.
Commit the user's shares only if Blue accepts the assets and credits nonzero
supply shares. The mint history checks an exact 10,001-share quote for
10,757 assets after fees, then a one-share quote for two assets. Zero
requests and Blue supply overflow must leave the entire ledger unchanged.

The [15-call test](../../crates/vm-conformance/src/differential/blue_history/vault.rs)
imports the same word, market and vault modules from a temporary crate root.
Alice deposits 10,000. A borrower reaches exactly 80% LLTV. After ten seconds
of interest and fee minting, Bob's 1,000 assets buy 929 shares. Alice burns
93 shares to withdraw 100 assets; Bob redeems 100 shares for 107 assets.
Five rejections cover excess debt, collateral removal at LLTV, insufficient
liquidity, excess redemption and a dust deposit. Each must preserve both
balances, market totals, borrower state, fee shares and timestamp.

The seeded test reuses Blue histories 0–7. It maps asset and share supply
requests to deposits and mints respectively, varies user slots and amounts,
and inserts a second deposit, an excessive redemption, a withdrawal and
a redemption. Each 22-call history also exercises accrual, price changes
and liquidation.
Across 176 calls, Rust accepted 144 and rejected 32.

OpenRattle and the VM check each history against Rust in memory.
A second pass starts a fresh VM per call with fresh test-host budgets.
Only the 400-byte ledger persists. Each call reads it, and only successful
calls write it. The test compares both balances, both books, position,
collateral, price, LLTV, fees and timestamp against Rust after every call.
Rejections must also preserve the prior bytes exactly.

### Read-only fixture exports

After each fixed or seeded history, the sweep compares both user balances
and the vault's assets with Rust. The VM also reloads the same ledger in
a fresh invocation for each query. Both exports carry the v1 view flag.

| Selector | Export | Raw input length | Result |
|---|---|---|---|
| 1 | `total_assets` | 32 | Vault's Blue supply claim, rounded down |
| 2 | `user_shares` | 32 / 33 | Alice's / Bob's vault shares |

Each query returns a descriptor for 32 little-endian bytes at the input
buffer. Invalid lengths return an empty descriptor. The tests require
one storage read, no writes and byte-identical storage even for invalid
requests. Total assets use the stored timestamp and exclude fee-recipient
shares, matching Rust's `Vault::invested()` without accruing interest.

Raw input length selects a fixture command. The test pins the
compiler's layout, not a portable storage ABI. Trusted user slots and
simulated cash flows do not provide authentication or token custody.

## Wide reference kernel

[blue.rs](../../crates/rattle-morpho-v2/src/blue.rs) runs separately from
the guest. It uses the vault suite's checked U256 values and exact
512-bit multiply/divide intermediates. Unlike the Solidity storage layout,
it does not narrow market totals to 128 bits.

`Market::apply` accrues first, then updates the supply or borrow book and
one position together. An error commits neither the action nor its accrual.
Conversions add one virtual asset and 1,000,000 virtual shares to each book.

| Action | Shares for specified assets | Assets for specified shares |
|---|---|---|
| Supply, repay | floor | ceiling |
| Withdraw, borrow | ceiling | floor |

`Market::accrue_interest` takes a per-second WAD rate and a timestamp in
seconds. For elapsed time t, compute x = rate × t, y = floor(x² / (2 WAD)),
then z = floor(y × x / (3 WAD)). Add floor(borrow assets × (x+y+z) / WAD)
to both asset totals. Round the fee down, then mint fee shares rounded down
against post-interest supply assets minus the fee. The market tracks those
shares separately for the fee recipient; the fee cannot exceed 25%.

## Health and liquidation

After accrual, round the position's debt up from borrow shares. Compute
the debt limit in two steps: floor(collateral × price / 10^36), then
floor(value × LLTV / WAD). Borrowing and collateral withdrawal require
debt at or below the limit both before and after the action. Liquidation
requires debt strictly above the limit before settlement. Reject zero
prices, LLTV ≥ WAD and failed arithmetic in either health check.
Repayment and adding collateral do not require a healthy position.

Compute the WAD incentive as the smaller of 1.15 WAD and
floor(WAD² / (WAD − floor(3 × (WAD − LLTV) / 10))).

- Given collateral to seize, round up its loan value, divide by the
  incentive rounding up, then convert to borrow shares rounding up.
- Given shares to repay, round down at each step: convert to assets,
  apply the incentive, then divide by the oracle price.
- Always collect the asset cost of the repaid shares rounded up. On
  collateral exhaustion, burn the position's remaining shares and
  subtract their rounded-up value (capped at outstanding borrow assets)
  from both books' assets. Leave supply shares unchanged.

Rounding reference: [Morpho Blue v1.0.0](https://github.com/morpho-org/morpho-blue/tree/55d2d99304fb3fb930c688462ae2ccabb1d533ad/src),
`Morpho.sol`, `libraries/ConstantsLib.sol`, `libraries/MathLib.sol` and
`libraries/SharesMathLib.sol`. The caller supplies authenticated state,
market LLTV, current price and pre-action rate. This slice does not fetch
oracle prices, run an IRM, transfer tokens or persist state.

Run the focused market and vault reference tests:

```sh
cargo test --locked -p rattle-morpho-v2 --lib blue::
```
