# Morpho Blue market

## U256 Rattle guest

[src/main.rt](src/main.rt) stores each amount in four little-endian u64
limbs. Multiply/divide keeps both halves of the 512-bit product, rejects
quotient overflow and rounds up only on a nonzero remainder. The guest
stages both books, active position balances, fee shares and timestamp
together. Only a successful operation commits the staged state.

`main` returns 0 on success or the first failing check number:

- **1:** accrue 525,833 assets on 5,000,000 borrowed over ten seconds
  at 1% per second. Mint 50,206,956,042 fee shares at a 10% fee.
- **2:** compare every field after insufficient liquidity following
  accrual, excess repayment, backwards time and overflow during accrual.
- **3–10:** supply, withdraw, borrow and repay by assets and by shares
  at a nonintegral exchange rate, checking totals and position balances.
- **11:** supply 2^200 assets and withdraw by shares, exercising a
  420-bit intermediate product.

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

The compiler produced 27,051 bytes of packed MIR. The same sweep as
[erc4626_like_vault](../erc4626_like_vault/README.md) gave:

```text
seed 0: divergences=0 oracle=Completed vm_returned=Some(0)
seed 1: divergences=0 oracle=Completed vm_returned=Some(0)
2 seeds: 2 clean, 0 divergent
```

Both seeds exercise the same built-in checks. The sweep compares the
OpenRattle interpreter with the VM, not random histories against Rust.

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

Rounding reference: [Morpho Blue v1.0.0](https://github.com/morpho-org/morpho-blue/tree/55d2d99304fb3fb930c688462ae2ccabb1d533ad/src),
`Morpho.sol`, `libraries/MathLib.sol` and `libraries/SharesMathLib.sol`.
The caller supplies authenticated state and the pre-action rate and must
enforce collateral health. This slice does not implement an IRM, transfers,
liquidation or a storage-backed deployment.

All eight focused reference tests passed (zero failed or ignored):

```sh
cargo test --locked -p rattle-morpho-v2 --lib blue::
```
