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

### Decode raw entry bytes in verified MIR

The proof above is only about values the entry function receives. To pull
malformed-input handling into the same theorem, the `.rvm` entry ABI should hand
the Rattle entry point the **raw argument bytes** (a guest-visible `(ptr, len)`
buffer copied into linear memory by the interpreter) and let a total Rattle
decoder turn them into `Policy`/`Request`. Decoding in verified MIR — with
`ensures result ≡ twin.decode(bytes)` — rules out malformed enum discriminants,
trailing bytes, non-canonical encodings and aliasing; decoding in an unverified
host marshaler leaves those checks outside the proof. The current v1 draft
(`abi-and-lifecycle.md` §5.2–§5.3) decodes canonical values into locals in the
interpreter: that is trusted host-side marshalling and an open gap (Q12) until a
raw-bytes entry mode lands.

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
| Entry points | usually one per predicate; selector + raw arg bytes (guest-visible buffer) decoded by a total verified Rattle decoder in MIR — the draft host-side decode into locals is a known gap (Q12); manifest lists entry indices |
| Syscalls | `read_context` only when the predicate depends on caller identity; `emit_log` optional; no storage writes for pure predicates |
| Types | `u64`/`i64`/`u32`, `bool`, enums, small structs — fits the v1 subset; 128-bit intermediate products via the pure-Rattle `wide_mul_div_u64` limb helper (Q2), no 128-bit opcodes |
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
- **Cross-contract consumption** — v1 has no synchronous cross-contract calls.
  The recommended composition path (Q8) is **in-process embedding**: a NEAR Rust
  contract links `vm-interp` (zero-dependency `#![no_std]`), pins the verified
  `.rvm` policy by `bytecode_hash` in its own state or wasm data, and evaluates
  `vm_interp::run(...)` synchronously right before the guarded state change or
  promise. That avoids multi-receipt async latency, extra base TGas, and
  time-of-check-to-time-of-use state drift between verdict and action. A
  callback-style async promise is post-v1 and reintroduces all three costs. A
  caller that forgets to consult the predicate is not covered by any proof.
- **The VM runtime** until `IsRunByVm` lands.

---

## Why these are the "first contract" candidates

- No state layout to get right, no serialization of storage slots: the whole
  risk is arithmetic and logic, which is what Rattle proves best.
- Small MIR after the specializer — no generics, no witness tables, no allocation
  in the pure cases, so the subset gate passes cleanly and the bytecode is tiny.
  This assumes Rattle's specializer exhausts the closed generic call graph; the
  gate fails closed (rejects leftover witness/generic constructs), so an
  incomplete specializer blocks lowering rather than weakening soundness (Q6
  carries the completeness/check-timing verification item).
- Perfect differential oracle: pure function over inputs → run `rattle interpret`
  with many seeds and compare to VM output; conformance vectors are cheap to build.
- Useful immediately even before `VerifiedRuntime`: a verified predicate published
  with `proof_status: VerifiedSource` and re-checkable off-chain is a public good.
  Pin its axiom boundary (`allowed_axiom_profile: syscalls-v1-pure` or `empty`,
  plus `axiom_manifest_hash`) so the label cannot be bought with a helper
  `extern` axiom; a single false axiom voids every guarantee
  (`validation-and-manifest.md` §5).

---

## Open questions this use case forces

- **Q8** — how another contract consumes a predicate: in-process embedding of
  `vm-interp` (synchronous, no receipt race) is the recommended path; async
  promise callbacks are post-v1.
- **Q4** — gas accounting for `storage_read` in read-only predicates (warm/cold
  pricing) and the wasm-gas mapping.
- **Q2** — fixed-point `mul_div` intermediate products are resolved in guest
  software with a pure-Rattle ~60-line `wide_mul_div_u64` over `u64` limbs (or
  32-bit half-words), the same limb helpers as the `U128` vault prelude; no
  128-bit opcodes are needed and tick math is not deferred.
- **Q6** — pinning the Rattle commit, and verifying against it that the
  specializer is complete/exhaustive and that AnTT checks MIR contracts on the
  post-specialization MIR the verdict writes.
- **Q12** — moving entry-argument decoding from the host marshaler into verified
  Rattle MIR via a raw-bytes entry mode.
