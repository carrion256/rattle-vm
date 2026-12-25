# ERC-4626-like vault arithmetic core and storage replay (v1)

Standalone Rattle source grading the v1 integer math needed by a
protocol-favored vault. It is **not literal ERC-4626** (no EVM ABI, u256, or
ERC-20 cross-contract calls).

- `main_mul_div_floor` / `main_mul_div_ceil`: 64x64 -> 128-bit limb product,
  a native u64 multiply/divide fast path when the product high limb is zero,
  and a 64-step bounded long-division fallback when the high limb fits below
  the divisor.
- `main_deposit_shares` / `main_withdraw_shares` / `main_redeem_assets`:
  virtual-offset share accounting; deposits and redemptions round down,
  withdrawals up.
- Bounded u64/u128 policy: divisor must be non-zero and below `2^63`; quotient
  overflow (including the ceil carry from `u64::MAX`) is rejected with a trap
  rather than wrapping.
- WAD (`1e18`) scaling and fee paths use `mul_div_floor`/`mul_div_ceil`.
  RAY (`1e27`) values exceed u64 and use explicit two-limb (lo/hi) conversion
  helpers with checked 128-bit division and floor/ceil rounding.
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

## Hardened math verification

`cargo test -p vm-conformance --test erc4626_math_reference -- --nocapture`
runs:
- 20,000 deterministic fuzz cases comparing the limb/bounded-division algorithm
  against a wide u128 reference, including overflow and rounding direction;
- systematic zero/one/dust/max rounding checks for deposit/withdraw/redeem,
  WAD fee paths, and RAY two-limb conversion;
- the lowered guest math fixture under a gas ceiling: all 38 vectors consume
  **169,813 gas** (asserted <= 180,000).

## Storage-backed vault replay

`crates/rattle-near/tests/lifecycle_replay.rs` builds on the compiled
arithmetic functions in `tests/fixtures/erc4626_math.bodies` and lowers a
six-entry vault fixture: `deposit`, `withdraw`, `redeem`, plus view entrypoints
for `total_assets`, `total_supply`, and `user_shares`.

The replay test in that module proves:
- storage-backed ledger updates and proportional share math,
- structured logs emitted only on successful returns,
- manifest validation and install/validate ordering,
- view-mode storage reads with packed return descriptors,
- `UserAbort` rollback leaving all ledger keys unchanged.

v1 root entry parameters are `(ptr, len)` U32 scalars, while `Place` loads
require a Ref slot and cross-type Ref casts are rejected by the subset gate.
For this demo vault, mutation entrypoints therefore carry the numeric amount in
the raw input length (bounded by the call-args cap) and view entrypoints write
their 8-byte result into the rattle input buffer. Full typed argument decoding
needs a future ABI/profile change.

The standalone `.rt` crate remains the verified integer-math core; persistent
multi-user vault entrypoints and real token custody still require a wider
typed-argument ABI and cross-contract call support.
