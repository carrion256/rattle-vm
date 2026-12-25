# ERC-4626-like vault arithmetic core (v1)

Standalone Rattle source grading the v1 integer math needed by a
protocol-favored vault. It is **not literal ERC-4626** (no EVM ABI, u256, or
ERC-20 cross-contract calls).

- `main_mul_div_floor` / `main_mul_div_ceil`: 64x64 -> 128-bit limb product and bounded
  128-bit long division using only u64/u32-width arithmetic.
- `main_deposit_shares` / `main_withdraw_shares` / `main_redeem_assets`:
  virtual-offset share accounting; deposits and redemptions round down,
  withdrawals up.
- Precondition: divisor is non-zero, below `2^63`, and the exact quotient
  fits in u64. Division by zero traps `DivisionByZero`.
- Helpers use the `main_` prefix so canonical function-name ordering keeps
  `main` at function index 0 (the zero-argument VM entry API).

## Real pipeline

```sh
RATTLE_BIN=/tmp/rattle-lowpower-result/bin/rattle \
  cargo run -q -p vm-conformance --example differential_sweep -- \
  examples/erc4626_like_vault 0 2
```

Observed result against the local stage-2 Rattle binary (OpenRattle 163b039):

```text
seed 0: divergences=0 oracle=Completed vm_returned=Some(0)
seed 1: divergences=0 oracle=Completed vm_returned=Some(0)
2 seeds: 2 clean, 0 divergent
```

The source avoids literal shift counts that Rattle's optimizer turns into
`Shr U64, Constant(I32, 32)`; `main_shr64`/`main_shl64` keep both shift
operands U64 for the v1 integer stack rules. The sweep lowered the program,
passed `vm-validate`, and matched oracle and VM return value `0` for every
check vector (including 128-bit-product and protocol-favored rounding cases).

## Remaining vault work

Storage-backed deposit/withdraw/redeem entrypoints, asset/share ledgers, event
logging, deployment manifest, and host replay tests build on this core.
