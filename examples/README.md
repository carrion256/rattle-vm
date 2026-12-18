# Use cases

The four target use cases for `rattle-vm`, one directory each. These are **design
notes, not runnable examples**: the VM does not execute real Rattle programs yet.
Each note describes what the program would look like, which VM surface it touches
(entry points, syscalls, state, manifest), what is proven and what is not, and
which open questions it forces.

| Directory | One line |
|---|---|
| [`high-assurance-value-logic/`](high-assurance-value-logic/README.md) | vaults, escrow, treasury/bridge accounting, distribution/settlement rules |
| [`safety-critical-policy-predicates/`](safety-critical-policy-predicates/README.md) | access rules, rate-limiters, governance math, auction/tick math, oracle sanity filters |
| [`proof-carrying-registry/`](proof-carrying-registry/README.md) | one interpreter contract, many `.rvm` programs keyed by hash, manifests + proof status |
| [`reduced-audit-surface/`](reduced-audit-surface/README.md) | machine-checked proof against a spec instead of line-by-line audit of a critical kernel |

## The common shape

Every case below relies on the same discipline:

1. The **contract/spec is small and readable** — the thing a human reviews.
2. **AnTT proofs discharge the obligations** against MIR, at build time, off-chain.
3. `rattle-mir-lower` gates the MIR to the v1 subset and emits `.rvm` + a manifest
   whose `proof_status` is an honest label (`Unproven` / `VerifiedSource` /
   `VerifiedRuntime`).
4. The **VM runs proven MIR**; it never checks proofs, never proves `requires` for
   callers, never proves anything about transaction sequences or other contracts.

v1 constraints that apply to every note: single-threaded, no cross-contract calls
or promises, no floats, no 128-bit integers, no vectors, no `dyn`/fn-pointers,
ints ≤ 64-bit, guest pointers are 32-bit `u32`, host boundary is the syscall v1
table (`gas_left`, `read_context`, `storage_read`, `storage_write`,
`storage_scan_range`, `emit_log`). See `docs/design/mir-subset-v1.md` and
`docs/design/bytecode-v1.md` when they land.

**The one thing none of these use cases claims:** that the VM is a verified
runtime *yet*. Until `IsRunByVm` (docs/design/trust-model.md) exists, the label is
"verified source, unverified runtime".
