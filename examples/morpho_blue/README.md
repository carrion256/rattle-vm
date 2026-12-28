# Morpho Blue market

## Packed Rattle baseline

At `2d0667c`, [src/main.rt](src/main.rt) models one supplier and borrower
with 16-bit supply, debt and collateral lanes in a u64. It checks rounding,
liquidity, collateral and liquidation examples, without interest.

From the repository root with OpenRattle
`163b03906d4975a2dda42ca4547afa9171dc39f6` on PATH:

```sh
export RATTLE_BIN="$(command -v rattle)"
"$RATTLE_BIN" bodies "$PWD/examples/morpho_blue/src/main.rt" --crate-name morpho_blue --output /tmp/blue.bodies
cargo run -q --locked -p vm-conformance --example differential_sweep -- examples/morpho_blue 0 2
```

The compiler produced 9,273 bytes of packed MIR. The same sweep as
[erc4626_like_vault](../erc4626_like_vault/README.md) completed without
compiler or lowering changes:

```text
seed 0: divergences=0 oracle=Completed vm_returned=Some(0)
seed 1: divergences=0 oracle=Completed vm_returned=Some(0)
2 seeds: 2 clean, 0 divergent
```

These seeds exercise the same built-in checks, not random market histories.

## Wide reference kernel

[blue.rs](../../crates/rattle-morpho-v2/src/blue.rs) runs separately from
the packed guest. It uses the vault suite's checked U256 values and exact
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
liquidation or a deployable wide guest.

Run the accounting and accrual tests with:

```sh
cargo test --locked -p rattle-morpho-v2 --lib blue::
```
