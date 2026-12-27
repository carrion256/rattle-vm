# Open questions — rattle-vm

> **Status:** living list, December 2026. Each question has *why it matters* and
> the *current default assumption* that the design docs and stubs follow until
> it is decided. When a question is resolved, record the answer in
> `CONVENTIONS.md` and link this entry to the change; do not let a default
> harden into an undocumented fact.

**Q1. Rattle as a frontend to ashen's RV64 VM, or a Rattle-specific MIR-subset
bytecode VM for NEAR?**
- *Why it matters:* It decides the entire product shape. Rattle→RV64 would
  reuse ashen's mature VM, gas, and conformance corpus, but running its RV64 guest in wasm32 needs a portability/resource assessment
  (64-bit guest addresses can be emulated, not used as host pointers); the
  alternative (this repo) is a new bytecode, lowerer, and theorem but fits
  NEAR's 32-bit address space and Rattle's target-parameterized semantics
  (`rattle: logic/semantics/language/src/Target.antt` has `bits32`).
- *Default:* The latter — a Rattle-specific MIR-subset bytecode VM for NEAR,
  borrowing only ashen's conventions (`docs/design/ashen-alignment.md`).

**Q2. Which MIR subset additions come later (Bulk, floats, pointers-to-int)?**
- *Why it matters:* Additions change the bytecode version, gas schedule, and
  proof obligations, and can never be removed without breaking deployed
  contracts. `Bulk` needs a settled memory/semantics story; floats bring NaN
  and rounding semantics and `MulAdd`/`RoundingCast`/`ChooseBits`; pointers-to-int
  (`addr`/`with_addr`/provenance) would undermine the plain-`u32` pointer model
  and leak the fixed allocator into semantics.
- *Default:* None in v1. When revisited: **Bulk** first once gas and block
  overlays are settled (Q4); **floats** late, only if a target-specific
  float-semantics definition is accepted; **pointers-to-int/provenance** default
  to *never* — Rattle proofs quantify over addresses, and a VM that exposes
  addresses would need a matching allocation model. Separately, the VM
  deliberately does not maintain a per-block header or provenance table at
  runtime: accesses are checked against region bounds, alignment and permissions
  only, so cross-block arithmetic inside one region is not trapped dynamically
  and relies on proved MIR lifetime discipline (`memory-model.md` §4.2/§5).
  Adding runtime block tracking would charge every access and make the fixed
  allocator part of guest-visible faults; it is not planned. Fixed-point
  intermediate products and native yoctoNEAR amounts are **not** a subset
  addition: solve them in guest software with two-limb `u64` helpers
  (`wide_mul_div_u64`, `U128 { lo, hi }`), keeping bytecode-v1 strictly 64-bit.

**Q3. Where does program bytecode live on NEAR — contract state or wasm data
section — and what is the interpreter size budget?**
- *Why it matters:* It affects deployment cost, per-call gas (storage reads vs
  memory loads), how many programs one contract can serve, and the size limit
  (NEAR: 4 MiB code, 16 MiB instrumented, 64 MiB initial / 128 MiB max memory;
  `docs/research/near-constraints.md`). It also affects how the manifest hash is
  checked.
- *Default:* Both modes are planned host-adapter integrations; `vm-interp` currently
  accepts a supplied byte slice and parses it at construction. Default mode for
  multi-program deployment is **state** (bytecode + manifest under a key; loaded
  with bounded `storage_read`/`storage_get_range`); **wasm data section** for
  small single-program contracts. Optimize host gas within the 4 MiB limit
  (`CONVENTIONS.md` §14, `OPTIMIZATION-NOTES.md`), one memory, one table. Phase 0
  measures both modes.

**Q4. How do `gas-v1` abstract cycles map to NEAR wasm gas, and must the
schedule be expressed in wasm-instruction units for determinism across NEAR's
finite-wasm versions?**
- *Why it matters:* NEAR meters with `finite-wasm` (since protocol 84),
  1 Tgas ≈ 1 ms, 1000 Tgas/chunk, 1 PGas/tx. The interpreter is estimated to burn 50–200×
  wasm gas per MIR op, and the wasm instrumentation can change between protocol
  versions. If `gas-v1` were in wasm-instruction units, the contract-visible
  gas cost would change with the NEAR protocol and replay would break; if it
  stays abstract cycles, we need a conservative conversion and re-validation on
  protocol upgrades so the outer budget never runs out before the inner budget
  says so.
- *Default:* `gas-v1` stays in **abstract cycles**, independent of wasm
  instruction units (`CONVENTIONS.md` §9). A conversion layer in the host
  adapter uses `vm_budget = floor((prepaid_gas - pinned overhead) / k)`,
  with `k > 0` outer-gas units per VM cycle and `outer(s) <= k * vm(s)` for
  successful charged steps/syscalls. Pinned overhead must also bound terminal
  failed-charge decode/validation/error-return work, including zero-inner-gas
  attempts; `outer(call) <= pinned overhead + k * vm_spent(call)`.
  Reject prepaid gas below overhead before subtraction. Overhead is
  deterministic/prepaid-based; observed `used_gas` is diagnostics only and
  excluded from budget derivation. Formula fixed by abi-and-lifecycle §7.4;
  Q4 remains open for Phase 0 worst-case charged-step and failed-charge terminal measurements and re-pinning the
  constants per interpreter build / NEAR protocol release. `gas-v1` charges
  per instruction (`gas-v1.md` §3.1, opcode + predecode per byte); charging at
  basic-block headers/back-edges would change observable charge points and is at
  most a `gas-v2` option if Phase 0 shows decode dominates, not a v1 schedule
  edit.

**Q5. Does deploy-time validation live in the interpreter contract or off-chain
in the deploy tool, and who attests the manifest?**
- *Why it matters:* On-chain validation makes the contract self-defending but
  costs deploy gas and put the validator into the deployed artifact (bigger
  wasm, bigger trust surface); off-chain validation trusts the deployer/tool,
  with mandatory on-chain structural and canonical-hash checks. `proof_status` must not be a claim
  anyone can type into a JSON field without accountability.
- *Default:* Off-chain `vm-validate` runs in the deploy tool and produces the
  manifest; on-chain install must re-check container structure and
  `blake3(vm_validate::canonical_hash_parts(bytecode)) == manifest.bytecode_hash`
  before storing bytes. Only full opcode validation remains optional on-chain. No
  trusted attestor exists in v1; `proof_status` defaults to `Unproven`, and
  `VerifiedSource` requires an attestation process (who runs `rattle` and
  records the verdict) that is not yet built. The attestation must also pin the
  verdict's axiom list (`allowed_axiom_profile` + `axiom_manifest_hash` over
  sorted `NAME.verdict.axioms`, since a false `extern` axiom voids all
  guarantees; `validation-and-manifest.md` §5). The attestation must bind the
  verdict to a digest of the MIR input and contract specification checked by a
  clean, uncached AnTT run, not to surface `.rt` source or a user-supplied proof
  cache. The manifest now carries `mir_hash` (schema_version 2); structural
  validation requires it all-zero for `Unproven` and non-zero for attested
  statuses, while whether it matches the real verdict remains the attestor's
  responsibility. Open until Phase 1's deploy flow is exercised (Q10).

**Q6. Which Rattle commit / MIR encoding do we pin, and how do we adopt
[OpenRattle](https://github.com/openrattleorg/rattle) updates?**
- *Why it matters:* The original release is a research preview, "not maintained and not
  accepting contributions", and not security audited (`rattle: README.md`). Its
  MIR pack format is internal (`compiler/mir/src/pack.rt`, `bodies.rt`), and it
  builds only on x86-64 Linux (4–6 h, 32 GiB to build the compiler). An
  unpinned frontend means a moving target for `mir_encoding`, bytecode hashes,
  and proofs.
- *Default:* Pin the inspected commit **`3237c149`** (initial public commit) in
  fixtures and manifests (`rattle_commit` field, 40-hex); define
  `mir_encoding = 1` for that pack format and bump it on any change. Keep the
  parser and fixtures in-tree and document the Linux build environment.
  The [development revision](design/CONVENTIONS.md) (`163b0390`) matches
  `3237c149` in `rattle/compiler/mir/`, `rattle/logic/semantics/` and
  `rattle/compiler/cli/src/mir_file.rt`, but interpreter memory handling changed.
  Before repinning, compare MIR pack fixtures and run interpreter differential
  tests against both builds. Document any
  encoding or semantic changes. Re-check the commit before relying on any
  detail noted in the research docs. In particular, still to verify against the
  checkout: whether `quick-specialize` exhaustively monomorphizes closed
  non-recursive generic call graphs or bails out heuristically above a size
  threshold, and whether AnTT checks MIR contract obligations on pre- or
  post-specialization MIR. If obligations are checked before an unproved
  specializer, that pass sits in the TCB; the subset gate rejects leftover
  witness/generic constructs regardless, so it fails closed.

**Q7. Which Phase 3 endgame is preferred: verified Rattle→WASM backend,
AOT-compiled subset with refinement, or explicit TCB?**
- *Why it matters:* It sets the ceiling on what "verified" can mean for a
  deployed contract and dominates Phase 2's statement design (what the theorem
  must say about the WASM runtime). Option 1 gives full-stack assurance but is
  research-scale; option 3 ships sooner but leaves Wasmtime/finite-wasm/NEAR in
  the TCB; option 2 improves both cost and assurance but requires a real WASM
  model and compiler proof.
- *Default:* Phase 2 proves `IsRunByVm` + `progress` against the AnTT VM
  semantics first, regardless. For Phase 3, the planning default is **option 3
  (explicit, published TCB: interpreter port + Wasmtime + NEAR finite-wasm)**
  as the honest shippable path, with **option 2 (AOT subset)** as the route if
  interpreter overhead proves unacceptable in Phase 0/1, and **option 1** as a
  research aspiration. See `docs/design/trust-model.md` §5 and
  `docs/roadmap.md` Phase 3.

**Q8. How are cross-contract calls added later — async promises/coroutines?**
- *Why it matters:* NEAR cross-contract calls are asynchronous promises
  (`docs/research/near-constraints.md`), not synchronous calls, and the v1
  single-threaded model has no `await`, no receipts, no scheduler. Retrofitting
  would touch the MIR subset (coroutine/async semantics are a deferred library,
  `rattle: logic/semantics/denotation/Coroutine`), the exec core (suspension
  state), the host boundary (promise lifecycle), the gas model (gas attribution
  across receipts), and the theorem (fairness across asynchronous steps).
- *Default:* Not in v1 and not scheduled as a VM surface (`CONVENTIONS.md`
  §3, §13). For **consuming** a safety-critical predicate, do not wait for
  promises: embed `vm-interp` as a `no_std` library in the co-hosted contract
  and evaluate the pinned `.rvm` synchronously before acting — no receipt race,
  no extra promise gas (see `examples/safety-critical-policy-predicates`).
  Internal **kernel composition** stays synchronous in the same receipt with
  buffered transactional effects (`docs/design/kernel-composition.md`); only
  calls that leave to another NEAR contract or transfer native value become
  asynchronous promises. If external cross-contract calls are added, model them
  explicitly with a host-promise trace and the TOCTOU/latency/gas/refund costs,
  not as a synchronous syscall; start from Rattle's coroutine denotation once it
  stabilizes.

**Q9. What are the recursion-depth limit and stack-abort semantics, given wasm's
8 KiB operand stack per function?**
- *Why it matters:* NEAR limits wasm operand stack to 8 KiB per function, and
  wasm recursion can trap the host before the VM notices a MIR `StackOverflow`.
  A host trap would be an un-mapped failure (unless covered by the theorem's
  escape list), while Rattle's MIR has explicit `AbortKind::StackOverflow` and
  the backend theorem notoriously allows stack overflow at any call. The VM
  needs its own frames to control this.
- *Default:* The interpreter is iterative — one wasm function with an explicit
  VM call-frame stack in linear memory (inside the `Stack` region); the `step`
  loop pushes/pops frames and never relies on wasm call recursion for guest
  calls. A configured max depth aborts with `ErrorCode` 2xx `StackOverflow`
  before overflow. The limit must be part of `ResourceLimits`; the Phase 0
  spike measures the host stack margin. Open until the exact depth limit and
  propagation of the host-trap case into the theorem's escape set are decided.

**Q10. How does the manifest/bytecode get on-chain — hash commitment in state,
registry contract, or something else?**
- *Why it matters:* The manifest hash is only useful if it is anchored to the
  bytes that actually execute. Options: (a) deploy tool stores bytes+manifest in
  the interpreter contract's state and records the hash; (b) a registry contract
  maps program ids to `(interpreter_hash, bytecode_hash, manifest)` and
  addresses/validates them; (c) bytecode in wasm data section so the contract's
  own code hash is the commitment. A registry raises questions about upgrades
  and who can publish; state storage raises questions about storage cost and
  mutation by the contract owner.
- *Default:* For v1, (a) plus (c): one interpreter contract per interpreter
  build; programs installed by writing `(bytecode, manifest)` to contract
  storage under a keyed prefix (or compiled into data section for single-program
  contracts), with the deploy tool computing
  `blake3(vm_validate::canonical_hash_parts(bytecode))` and the install
  call checking that digest and structure before storing. No separate registry contract, no upgrade
  authority, no on-chain attestation of `proof_status`. Revisit when Q5's
  attestation process exists and when multiple programs share a contract in
  production.

**Q11. How does value leave a contract — transfer/promise syscall or post-commit
outbox — and how are NEAR async-transfer refunds reconciled?**
- *Why it matters:* syscalls-v1 has no transfer or promise syscall; a vault can
  observe `attached_deposit` and debit balances in storage but cannot move
  native NEAR out. If an outer wrapper sends
  `Promise::new(to).transfer(amount)` after the call, the receipt is
  asynchronous: a failed transfer (e.g. nonexistent or deleted named account)
  refunds to the vault after `total` was decremented, breaking
  `contract_balance >= total` unless in-flight payouts are tracked and refunded
  through a callback.
- *Default:* v1 contracts are **accounting/settlement ledgers**; no value leaves
  the VM. A bounded post-commit effect outbox `(AccountId, U128)` consumed by
  the host wrapper (with refund callback/reconciliation) is post-v1; its
  invariants belong in the wrapper's trust model, not the MIR proof. Kernel
  royalty payouts use the same outbox/reconciliation model
  (`docs/design/kernel-composition.md` §5.3): funded fee budget, committed
  `payout_id` entries, transfer promises after VM commit, idempotent
  success/refund callbacks, and a persistent in-flight liability ledger. Guest
  code never sends value or observes promise IDs.

**Q12. Should entry arguments be decoded by the host marshaler into locals (CVE)
or handed to the entry function as raw bytes so decoding is verified MIR?**
- *Why it matters:* `abi-and-lifecycle.md` §5.2–§5.3 currently decodes
  canonical values into locals in `vm-interp`; that marshalling is trusted host
  code. For predicates whose input handling is part of the spec, a total Rattle
  decoder in verified MIR can rule out malformed discriminants, trailing bytes,
  non-canonical encodings and aliasing
  (`ensures result ≡ twin.decode(bytes)`).
- *Resolved in v1:* use the raw-bytes entry mode. The host copies
  `CallRequestV1.args` verbatim into a guest `Heap` slice at `Heap.base` and
  enters with scalar `(input_ptr, input_len)` locals; the entry function
  decodes bytes in Rattle MIR. The host performs no typed decode, so no
  untrusted bytes construct invalid aggregates before instruction 0 and the
  `repr.valid` assumption (`mir-subset-v1.md` §9.1) holds; variable-length
  output is the packed `(out_ptr, out_len)` depth-0 return descriptor
  (`abi-and-lifecycle.md` §5). CVE is retained for future ABI versions.
