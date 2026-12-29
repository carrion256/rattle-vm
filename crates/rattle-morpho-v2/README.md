# Morpho guest kernels

[guest/](guest/) contains Rattle code. [src/](src/) supplies the Rust
reference for differential tests, not guest function bodies. The existing
NEAR host also uses Rust arithmetic and crypto primitives.

## Reproduce from the workspace root

Use the flake shell (`nix develop --no-pure-eval .#default`), which sets
`RATTLE_BIN` to OpenRattle `163b03906d4975a2dda42ca4547afa9171dc39f6`.

```sh
MORPHO_SOURCE_OUT="$PWD/target/morpho-source" \
  cargo test --locked -p vm-conformance --features blue-sweep --test morpho_source -- --nocapture
```

Choose a new directory or omit `MORPHO_SOURCE_OUT` for temporary output.
The [harness](../vm-conformance/tests/morpho_source.rs) stages the guest
files alongside [Blue's word, market and vault modules](../../examples/morpho_blue/src/).
OpenRattle resolves sibling modules from the guest `main.rt` via `mod` and
`use`. The harness checks the qualified names in `morpho.bodies` and selects
each named compiler function as the sole root for lowering.
It neither constructs MIR bodies nor executes the dummy CLI `main`.
Each root produces a separate `.rvm`; the test prints its entry index.
The isolated `guards.rt` and `counter.rt` modules provide shared validation and
monotonic counter transitions without importing any application kernel. Each
governance operation lives with its own entrypoint and state machine; the former
`governance.rt` composite is gone.

The Rust reference exposes the same reusable-core direction through
`src/kernels/{accrual,decimal,exchange,eip712}.rs`. These calculation kernels
accept responsibility-scoped inputs and avoid Morpho storage and orchestration
imports. Morpho modules supply storage, host ports, and domain policy around
those cores.

| Entry | Rattle source under guest/ | Scope |
|---|---|---|
| share_token | main.rt, token_entry.rt, share_token.rt, permit.rt, counter.rt | issue, burn, transfers, allowances, nonces, permit |
| metadata | metadata.rt | bounded name and symbol updates |
| authority, timelock | authority.rt, timelock.rt | roles and queued actions |
| gates, whitelist | gates.rt, whitelist_gates.rt | predicates, intermediaries, signed updates |
| eip712 | eip712.rt | permit and whitelist domain and message words |
| adapter, caps, allocation | adapter.rt, caps.rt, allocation.rt | membership, limits, individual allocation deltas and penalties |
| fees | fees.rt | rates, recipients, quotes and accrual |
| erc4626 | erc4626.rt | deposit, mint, withdraw, redeem and previews |
| router, token_router, admin_router | router.rt, admin_router.rt | typed selector dispatch for vault, token and selected administrative actions |
| blue | blue.rt and shared Blue sources | market transitions, two-user vault orders and views |

## Test boundary

Each entry takes its declared packet by value plus a u64 operation or selector.
The harness copies little-endian words into a fresh VM frame, then reads the
returned packet and u64 acceptance flag. Rejection must preserve every input
byte. Tests compare selected transitions with Rust and check fixed vectors,
not every operation or possible history.

Only a trusted harness may supply keyed slots, caller identity, timestamps,
gate and adapter results, and exact-calldata queue membership. For signature
tests the harness hashes the guest's ABI words and recovers the signer with
the software crypto port. Never accept these inputs from an untrusted caller.

These local images do not implement raw calldata decoding, complete 93-selector
routing, persistent storage, event emission or external asset transfers.
They do not replace the legacy NEAR install fixtures. The pinned compiler
restricts `#[system_call]` declarations to library crates
(`rattle: compiler/resolve/src/headers/function.rt`, `implementation`).
To reproduce the application restriction, put this declaration above
`fn main() -> u8 { 0 }` in `probe.rt`, then run
`"$RATTLE_BIN" bodies probe.rt --crate-name morpho --output probe.bodies`:

```rust
#[system_call = "rattle_storage_read"]
unsafe fn read(k: *const u64, l: u64, v: *mut u64, n: u64) -> isize;
```

Compiling the read probe with a balance function as crate `os` produced
516 bytes of packed bodies, not a working application storage binding.
The v1 lowerer accepts only recognized system calls.
Status: **unverified source, unverified runtime**.
