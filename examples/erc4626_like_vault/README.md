# ERC-4626-like vault arithmetic core and storage replay (v1)

This bounded u64 example exercises vault arithmetic, not the EVM ABI,
token custody or Vault V2 conformance.

- `mod word;` resolves [src/word.rt](src/word.rt), a relative symlink to
  [Blue's shared Word arithmetic](../morpho_blue/src/word.rt). Preserve
  symlinks when checking out the repository. `main_bounded_mul_div`
  calls `word::main_mul_div_u64`, the single-limb path of `word::main_mul_div`.
  The bounded caller traps instead of falling back to wider arithmetic.
- `main_deposit_shares` / `main_withdraw_shares` / `main_redeem_assets`:
  virtual-offset share accounting; deposits and redemptions round down,
  withdrawals up.
- Bounded u64/u128 policy: divisor must be non-zero and below `2^63`; quotient
  overflow (including the ceil carry from `u64::MAX`) is rejected with a trap
  rather than wrapping.
- WAD (`1e18`) scaling and fee paths use the same bounded adapter.
  RAY (`1e27`) values exceed u64 and use explicit two-limb (lo/hi) conversion
  helpers with checked 128-bit division and floor/ceil rounding.
- Helpers use the `main_` prefix so canonical function-name ordering keeps
  `main` at function index 0 (the zero-argument VM entry API).

## Real pipeline

```sh
# Set RATTLE_BIN to OpenRattle 163b039 first.
cargo run -q --locked -p vm-conformance --example differential_sweep -- \
  examples/erc4626_like_vault 0 2
```

OpenRattle 163b039 sweep:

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

```sh
cargo test --locked -p vm-conformance --features blue-sweep --test erc4626_math_reference -- --nocapture
```

- Native module regression: recompile the guest, compare decoded functions
  with the storage fixture, and run both rounding modes in the VM against
  u128 expectations, including invalid divisors and ceil overflow.
- 20,000 deterministic cases comparing a Rust model of the legacy algorithm
  against a wide u128 reference, including overflow and rounding direction;
- systematic zero/one/dust/max rounding checks for deposit/withdraw/redeem,
  WAD fee paths, and RAY two-limb conversion;
- the lowered guest math fixture under a gas ceiling: all 38 vectors consume
  **90,895 gas** (asserted <= 180,000).

## Storage-backed vault replay

`crates/rattle-near/tests/lifecycle_replay.rs` builds on the compiled
arithmetic functions in `tests/fixtures/erc4626_math.bodies` and lowers a
seven-entry fixture: `deposit`, `withdraw`, `redeem`, `mint`, plus view entrypoints
for `total_assets`, `total_supply`, and `user_shares`.

```sh
cargo test --locked -p rattle-near --test lifecycle_replay erc4626
```

The replays validate and install the fixture, then check:
- exact writes to all three ledgers and the last quote, plus one structured log;
- floor rounding for deposits and redemptions and ceiling rounding for
  withdrawals and mints, including products wider than 64 bits at a starting 3:2 ratio;
- read-only views with empty change sets and rejection of wrong-mode selectors;
- discard of a staged quote and log on `UserAbort`, then a successful redemption.

Shared Word division skips leading zero quotient bytes when appending any
byte would keep the remainder below the divisor. The replay checks each
successful mint against 360,000 VM gas, other successful mutations against
340,000 and each view against 60,000.

`mint(shares)` (call selector `0x4626_0007`) credits exactly the requested
shares to supply and the user. It adds
`ceil(shares * (total_assets + 1) / (total_supply + 1))` to total assets,
using `main_withdraw_shares` with reversed totals. The replay stages that
asset quote and one log before checking balance headroom. Zero shares cost
zero; positive dust costs at least one asset.

Mint limits the request and each resulting balance to `2^63 - 2` so both
virtual-offset divisors stay below `2^63`. A cap failure triggers
`UserAbort`; an unrepresentable quote traps in the shared bounded helper.
Neither failure commits writes or logs.

The vault keeps the [v1 raw ABI](../../docs/design/abi-and-lifecycle.md#5-entry-point-abi-raw-input-bytes-and-ptr-len-return-descriptor).
The [guest MIR helpers](../../crates/rattle-near/tests/support/typed_args.rs)
check the exact payload length before any storage access:

- `deposit` and `withdraw` take assets; `mint` and `redeem` take shares. Send exactly
  one little-endian `u64` (8 bytes, no prefix). Successful calls return no bytes.
- All three views take zero bytes and return one little-endian `u64` from
  the fresh heap base.
- Within the 64 KiB ABI limit, missing, short or trailing argument bytes
  trigger `UserAbort` before storage access. Larger inputs fail at the host
  with `BadRequest`. Eight zero bytes encode zero, not eight.

The standalone `.rt` crate checks integer arithmetic; persistent
multi-user vault entrypoints and real token custody still require a wider
typed-argument ABI and cross-contract call support.
