# Use case: safety-critical policy predicates

**Who it is for:** access rules, rate-limiters, governance math (quorum/weight
thresholds), auction clearing and tick math, oracle sanity filters — pure or
read-only functions whose result gates something dangerous.

**Why this VM:** these are the *easy* verification targets: a small total function
over integers/enums with a strong spec, no state machine, no business ambiguity.
If a policy predicate returns a `bool` or a price and a bug in it is catastrophic,
proving "this function equals the mathematical definition on every input" is
exactly the right tool.

---

## What the program looks like

Stateless (or read-only) entry points that take serialized arguments, compute with
checked integer arithmetic, and return a value. The spec is written as a twin
function in AnTT — the pattern Rattle's own verified-compiler example uses
(`rattle: examples/exprc/README.md`: "Its specification is just an interpreter").

```rattle
#![targets("rattle-vm-v1")]

/// The whole function is total: for every input, no overflow and no trap.
#[total]
pub fn is_withdrawal_allowed(
    policy: Policy,          // thresholds, quorum, epoch window
    request: Request,        // requester, amount, approvals, epoch
) -> bool
    ensures { result ≡ twin.allowed(policy, request) }
{
    // checked math only; no unwrap, no unsafe, no allocation-heavy paths
}

/// Tick math: the price step for one tick, in fixed-point integer units.
#[total]
pub fn tick_price(tick: i32) -> FixedPoint
    ensures { result ≡ twin.tick_price tick }
{
    ...
}
```

`twin.allowed` / `twin.tick_price` are AnTT definitions; the contract says the
Rattle implementation and the mathematical definition agree. The twin does not
need to be trusted as an implementation — a disagreement would fail to prove the
contract (`rattle: examples/exprc/README.md`).

---

## The kinds of predicates worth proving

- **Access rules** — "this caller may move these units iff the policy says so";
  proofs rule out missing checks, off-by-one thresholds, wrong comparison
  direction, signed/unsigned confusion.
- **Rate-limiters** — "in any window, total ≤ cap" becomes an invariant over the
  integer arithmetic; overflow on `used + amount` is ruled out (a classic bug).
- **Governance math** — quorum/weight arithmetic: exact integer division semantics
  and rounding rule made explicit (`strict`/`wrapping`/`saturating` mode per
  operation; `rattle: logic/semantics/README.md`: "Arithmetic has a mode").
- **Auction / tick math** — fixed-point integer math with exact rounding modes;
  proofs state "for all ticks in range, price matches the closed form"; no float
  inaccuracy because the target has no floats.
- **Oracle sanity filters** — bounded deviation, staleness, median bracket checks.
  The on-chain part proves the predicate; the off-chain oracle data is an
  assumption (see below).

---

## VM surface it uses

| Piece | Usage |
|---|---|
| Target | single-threaded, `bits32`, no floats |
| Entry points | usually one per predicate; arguments passed via the call entry selector + arg bytes and decoded into locals (the manifest lists entry indices) |
| Syscalls | `read_context` only when the predicate depends on caller identity; `emit_log` optional; no storage writes for pure predicates |
| Types | `u64`/`i64`/`u32`, `bool`, enums, small structs — fits the v1 subset |
| Gas | `gas-v1` `assign`/`arith`/`compare`/`branch` categories; pure predicates have tiny gas profiles |
| Conformance | ideal differential-testing material: pure `input bytes → output bytes` with a seeded reference interpreter (`rattle interpret --seed N`) |

---

## What is proven vs. what is not

**Intended MIR proof obligations:** totality (termination and specified fault
freedom, not freedom from VM gas/resource traps or host failures), no integer
overflow, agreement with
the twin definition, correct rounding mode at every operation, correct enum
match exhaustiveness.

**Not proven:**

- **The policy itself** — "threshold 2/3 is the right rule for this governance" is
  a human/economics decision; the proof only shows the code implements the rule.
- **The inputs** — an oracle report is trusted data; the predicate proves "if the
  report is X then the filter accepts", not "the report is truthful". Staleness
  bounds and caller authentication are assumptions modeled as `requires` or inputs.
- **Cross-contract consumption** — v1 has no synchronous cross-contract calls, so
  a predicate contract is called directly by a transaction (or, later, by a
  callback-style async promise — `docs/open-questions.md` Q8). A caller that
  forgets to consult the predicate is not covered by any proof.
- **The VM runtime** until `IsRunByVm` lands.

---

## Why these are the "first contract" candidates

- No state layout to get right, no serialization of storage slots: the whole
  risk is arithmetic and logic, which is what Rattle proves best.
- Small MIR after the specializer — no generics, no witness tables, no allocation
  in the pure cases, so the subset gate passes cleanly and the bytecode is tiny.
- Perfect differential oracle: pure function over inputs → run `rattle interpret`
  with many seeds and compare to VM output; conformance vectors are cheap to build.
- Useful immediately even before `VerifiedRuntime`: a verified predicate published
  with `proof_status: VerifiedSource` and re-checkable off-chain is a public good.

---

## Open questions this use case forces

- **Q8** — how another contract consumes a predicate (async promise later; v1:
  direct calls only).
- **Q4** — gas accounting for `storage_read` in read-only predicates (warm/cold
  pricing) and the wasm-gas mapping.
- **Q2** — whether fixed-point needs 128-bit intermediate products; v1 forbids
  128-bit, so tick math must be arranged in `u64` limbs or deferred.
- **Q6** — pinning the Rattle commit that produced the twin-based proofs.
