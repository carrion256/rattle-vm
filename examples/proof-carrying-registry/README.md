# Use case: proof-carrying verification registry

**Who it is for:** one interpreter contract that hosts many `.rvm` programs keyed
by hash, each carrying its manifest and proof status — a public registry where
"verified source" is a badge a deployer cannot fake.

**Why this VM:** the interpreter is a single wasm contract; program bytecode and
manifests are data. That makes a registry natural: programs are content-addressed
blobs, executed by one audited runtime, with a per-program manifest that states
exactly what has and has not been checked. No per-program deployer-controlled wasm
code.

---

## The shape

```
VerificationRegistry (one NEAR contract)
├── wasm: vm-interp (the interpreter)          ← deployed once, audited once
│   exports: call(selector, args) · install/validate · info
├── state:  prog:<hash>       → .rvm bytecode
│           manifest:<hash>   → ContractDeployManifestV1
│           grants:<hash>:<entry> → policy / allow-list (optional)
└── execution: call(prog_hash, entry_idx, args)
                → interpreter runs .rvm under gas-v1
                → storage namespaced per program hash
```

- **Content addressing**: `bytecode_hash` is blake3 over the canonical `.rvm`
  bytes; the storage key for the program is that hash. The hash commits to
  canonical bytecode content only; manifest immutability/replacement policy is
  enforced separately at install (reject non-identical manifests for an existing
  program ID).
- **Registry records are program-agnostic**: `entry_points` come from the
  manifest; the host maps one wasm call entry (selector + arg bytes) to a manifest
  entry index (`docs/design/CONVENTIONS.md` §14, NEAR entry-point ABI).
- **Proof status is a field, not an inference**:
  `Unproven` → `VerifiedSource` → `VerifiedRuntime` (last one not reachable yet).
  The honest badge today: "this source was checked by Rattle; the VM runtime is
  not yet proved to match MIR."

---

## What makes the badge not fakeable (and what does not)

The registry can guarantee **bytecode integrity** cheaply, because the hash does it:

- bytecode bytes ↔ `bytecode_hash` in manifest;
- manifest fields ↔ `rattle_commit`, `mir_encoding`, `gas_schedule_id`,
  `translator_version`, `abi_version`, `profile_id`;
- the program ID commits to canonical bytecode bytes (recomputable off-chain),
  not to the metadata or the whole record; manifest/attestation integrity needs
  the external dossier/attestation and the duplicate-replacement policy.

It **cannot** guarantee the badge's *truth* on-chain: the VM does not check proofs
(Q1 of every Rattle-based design — proof checking is off-chain AnTT). So
`VerifiedSource` has to mean one of:

1. **Attested by governance** — the registry's owner or a policy contract writes
   the status after a review. Trust is in the attestor, not the hash.
2. **Re-checkable off-chain, challengeable on-chain** — the manifest pins the
   exact `rattle_commit` and MIR encoding; anyone can re-run the Rattle build and
   publish a challenge if the verdict disagrees. On-chain state records the
   attestation plus a challenge window.
3. **No attestation in v1** (current default, `docs/open-questions.md` Q5): the
   registry stores manifests verbatim with `proof_status` as metadata; "verified"
   is a claim that consumers verify off-chain, not a registry guarantee.

Anything stronger than (1)/(2) needs the missing piece: a cheap way to check
proofs on-chain. Today the answer is no — proof terms are huge and AnTT is not a
contract.

---

## Sketch: record layout and API

```text
install(bytecode: bytes, manifest: Manifest) -> Ok(hash)
    require: manifest.proof_status ∈ {Unproven, VerifiedSource}
    require: blake3(vm_validate::canonical_hash_bytes(bytecode)) == manifest.bytecode_hash
    require: existing manifest at this hash is absent or byte-identical
    // Hash addresses canonical bytecode, not the whole manifest-bearing record.
    require: manifest.profile_id == "rattle-vm-v1"
    require: manifest.abi_version == CONTRACT_ABI_VERSION_V1
    require: manifest.gas_schedule_id == "gas-v1"
    require: axiom pin is structurally valid (Unproven: none; VerifiedSource:
             allowed_axiom_profile + axiom_manifest_hash, Empty = pinned digest)
    store  prog:<hash> = bytecode
    store  manifest:<hash> = encode(manifest)

call(hash: Hash, entry: u16, args: bytes) -> Result<bytes>
    load prog:<hash>, manifest:<hash>
    verify profile/schedule against the running interpreter
    run vm-interp under vm-gas gas-v1, storage namespace = "state:<hash>:"
    return result (or trap, atomic revert)

info(hash: Hash) -> {manifest, installed_at, ...}
```

A candidate manifest example:

```json
{
  "schema_version": 1,
  "profile_id": "rattle-vm-v1",
  "rattle_commit": "3237c149…",
  "mir_encoding": 1,
  "abi_version": 1,
  "gas_schedule_id": "gas-v1",
  "translator_version": 1,
  "proof_status": "VerifiedSource",
  "allowed_axiom_profile": "syscalls-v1",
  "axiom_manifest_hash": "<blake3 of sorted NAME.verdict.axioms>",
  "bytecode_hash": "b3a1…",
  "entry_points": [0, 1]
}
```

The axiom pin matters in a registry: one false `extern` axiom voids every
guarantee, including memory safety, so registries should reject profiles outside
policy (e.g. only `empty`/`syscalls-v1-pure` for policy predicates) and record
the attested sorted axiom list for off-chain re-hashing.

---

## What is proven vs. what is not

**Proven on-chain by construction:** bytecode ↔ `manifest.bytecode_hash` binding,
install-time rejection of non-identical manifests for an existing program ID,
profile and schedule compatibility, canonical encoding of the manifest, program namespace
isolation in storage (key prefixing), one interpreter version for all programs.

**Not proven:**

- That `proof_status` is true — depends on the attestation model above.
- That the pinned axiom profile/hash matches the verdict's
  `NAME.verdict.axioms` — the registry checks the structural pin and any policy
  profile restriction, not the verdict itself (Q5).
- The compiler/lowerer that produced the `.rvm` from MIR (until `IsRunByVm` +
  verified lowering).
- Inter-program isolation beyond storage namespacing: programs share the same gas
  budget per call, the same warm/cold storage pricing and the same interpreter
  state (single-threaded, no cross-contract calls in v1 — so no reentrancy across
  programs; check Q8 when promises arrive).

---

## Design pressures worth noting

- **Storage cost**: bytecode in contract state costs NEAR storage rent per byte;
  the wasm data-section option only works for one small program per contract
  (`docs/open-questions.md` Q3). A registry will be state mode, with size caps and
  a storage-deposit model.
- **Interpreter upgrades**: one interpreter for all programs means one upgrade
  path; old programs' semantics depend on `gas_schedule_id`/`translator_version`
  — keep old interpreter versions or pin schedules.
- **Registry governance**: who may install, who may set `proof_status`, and how
  challenges work (see open questions).
- **Gas for `install`**: hashing, manifest decode and structural validation all
  cost gas; do full semantic validation off-chain (`vm-validate`) and keep the
  on-chain install check structural.

---

## Open questions this use case forces

- **Q5** — who attests the manifest, and does the attestor live on-chain.
- **Q10** — how bytecode/manifest actually gets on-chain (hash commitment in state,
  registry contract, upgrade policy).
- **Q3** — state mode vs. data-section mode and bytecode size caps.
- **Q6** — which Rattle commit / MIR encoding to pin and what happens when the
  repo is unmaintained.
- **Q4** — how `gas-v1` maps to NEAR wasm gas for `install` and `call`.
