# Use case: reduced audit surface

**Who it is for:** teams who would otherwise pay for a line-by-line audit of a
500-line critical kernel and still be left with "we tested it on the inputs we
thought of". Replace the sample with the universal quantifier: audit the **spec**
(a small mathematical statement), machine-check the **implementation against the
spec**, and audit the **VM trusted base once** instead of every program.

**Why this VM:** the proof is about MIR and the bytecode is generated from that
MIR. The audit object becomes: the contract text + the manifest + the pinned VM
TCB versions. An auditor reads hundreds of lines of spec and a manifest instead of
thousands of lines of code, and the residual risk is concentrated in one runtime
that every program shares.

---

## The argument in one paragraph

An audit of a program is a *sample* over inputs; a proof is over *all* inputs.
For code where the property is a simple universal statement ("never overflows",
"conserves the sum", "equals the twin definition"), the proof is stronger and
cheaper than exhaustive review if the specification is small and the tooling
actually discharges the obligations. Rattle's design is exactly this: contracts in
AnTT over MIR, proofs checked by a small trusted kernel, backend refinement
stated as a theorem (`rattle: docs/THREAT_MODEL.md`). The cost moves from
"per-program, per-audit" to "once for the spec + once for the TCB".

---

## What the auditor actually reviews

1. **The specification** (`specs/*.antt` and the `requires`/`ensures` clauses).
   This is the human part: does the spec say what the business wants? (The proof
   cannot answer this — the spec is the axiom of the activity.)
2. **The entry-point contracts** — especially that every externally callable
   function has `requires` it can actually meet from outside (`requires ≡ true`
   or a `Result`-style error in `ensures`).
3. **The manifest** — `proof_status`, `allowed_axiom_profile`,
   `axiom_manifest_hash`, `rattle_commit`, `mir_encoding`, `gas_schedule_id`,
   `translator_version`, `bytecode_hash`, `entry_points`. These commit to
   bytecode, declared profile metadata and the verdict's axiom boundary
   (`NAME.verdict.axioms`; one false axiom voids all guarantees), not proof
   identities or a deployed interpreter build. Require an external attestation/reproducibility
   dossier identifying source/MIR/proofs/verdict and the deployed interpreter
   commit and artifact hash for those conclusions.
4. **The VM TCB, once per version**:
   - `vm-types`, `vm-spec`, `vm-memory`, `vm-gas`, `vm-syscalls`,
     `vm-exec-core`, `vm-interp`, `vm-validate` at the pinned versions;
   - the gas schedule `gas-v1` (what is charged, what is free);
   - the host adapter (syscall IDs → NEAR host functions);
   - the platform assumptions: NEAR wasm validation/instrumentation, Wasmtime,
     the 4 MiB/128 MiB limits (`docs/research/near-constraints.md`);
5. **The trusted base of Rattle itself**, per its own threat model: AnTT kernel +
   elaborator, source→MIR frontend, MIR semantics definitions, stdlib contracts,
   driver/bootstrap/build (`rattle: docs/THREAT_MODEL.md`). Unchanged from
   upstream, but the auditor must know it is there.

What the auditor **does not** have to review line by line: the implementation in
`src/` — the proofs are checked mechanically, and proof terms cannot contain holes
or add axioms ("Proofs can't contain holes or add their own axioms" —
`rattle: docs/THREAT_MODEL.md`).

---

## The dossier to hand an auditor

A verification dossier per program, built by `rattle-mir-lower`/tooling:

```text
program:        treasury-escrow v0.3
source hash:    <blake3 over the .rt/.antt files>
rattle commit:  3237c149…             (pinned, per manifest)
mir encoding:   1                      (per manifest)
mir hash:       <hash of the MirFile the lowerer consumed (bodies fallback for non-generic)>
bytecode hash:  <blake3 of .rvm>      (per manifest)
profile:        rattle-vm-v1  abi=1  gas=gas-v1  translator=1
proof_status:   VerifiedSource
axiom profile:  syscalls-v1-pure  digest: <blake3 of sorted NAME.verdict.axioms>
theorems:       main.ensures, withdraw.ensures, total(transfer), …
assumptions:    (list: caller identity via read_context; storage keys unique;
                oracle data outside the trusted boundary; gas limits)
reproduce:      rattle build --verdict …  →   rattle verdict --mir  →  rattle-mir-lower
tc:             vm-commit <hash>; NEAR protocol 88 / nearcore 2.14.0;
                Wasmtime+Winch (NEAR-hosted)
residual:       IsRunByVm refinement not yet proved (VM runtime is TCB);
                interpreter overhead; wasm runtime assumptions
```

The dossier is exactly the manifest plus the reproducibility commands plus the
list of assumptions — a short document an auditor can check against the bytes.

---

## What this replaces — and what it does not

**Replaces:** a substantial part of the implementation audit for one class of
property (memory safety, overflow, invariant preservation, conformance to a
mathematical spec) — and the "we tested it, we think it's fine" failure mode
behind far too many mainnet exploits.

**Does not replace:**

- **Economic design review** — the spec is not an oracle for "is this incentive
  structure safe?".
- **Review of interactions** — the proof is per-call; sequences of transactions
  and cross-contract composition are outside it. v1 has no cross-contract calls,
  which shrinks this hole but does not remove it (async promises later, Q8).
- **The runtime TCB audit** — one bad interpreter, one bad gas schedule, or one
  bad host adapter breaks every program at once. That is why the TCB is small,
  pinned, and published.
- **Operational security** — keys, deploy flow, upgrade policy, the attestor model
  for `proof_status`. A proved program deployed by an attacker is the attacker's
  program.

---

## Cost model (honest)

- Proof effort is not free: contracts over MIR are work, especially for state
  machines (vault) and for loops/termination. Pure predicates (use case 2) are
  cheapest; accounting-heavy state (use case 1) needs inductive invariants.
- The TCB audit is a **one-time** cost per pinned VM version, amortised over every
  program.
- The interpreter overhead (50–200× native wasm gas) is a per-call cost, not an
  audit cost.
- The Phase-2 gap (`IsRunByVm` unproved) is the largest residual: *today* the
  auditor must add the interpreter/lowerer port to the TCB, which is the very
  reason Phase 2 exists (`docs/roadmap.md`).

---

## Open questions this use case forces

- **Q5** — attestation: who signs `VerifiedSource`, and is the registry a trusted
  party?
- **Q7** — which Phase-3 endgame makes the TCB smallest (explicit TCB vs AOT
  subset vs verified wasm backend).
- **Q6** — pinning Rattle and stdlib versions for reproducible verdicts; the repo
  is unmaintained and unaudited, so the pin is load-bearing.
- **Q4** — gas schedule determinism across NEAR's finite-wasm versions; any
  schedule change invalidates a prior audit.
