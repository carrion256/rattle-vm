# Kernel composition — synchronous VM-internal cross-kernel calls

**Status:** implemented in `rattle-near::kernels` plus `SYSCALL KERNEL_CALL`
(ID 8). No NEAR receipt, promise, or external contract call enters this path.

## 1. Why same-receipt synchronous calls

A rattle program and every kernel it composes execute inside the **same NEAR
receipt and same VM call**. Kernel invocation never creates a NEAR promise,
never yields to another contract, and never exposes intermediate state. All
storage writes and logs stay in one buffered host change set until final
commit; a trap discards them. Internal DeFi composition therefore removes the
external-call CEI/reentrancy hazard: no other contract can run between a
kernel's check and its effects.

External NEAR cross-contract calls and native value transfers remain outside
this surface (Q8/Q11). Those promises settle after the current receipt and need
their own refund/callback accounting. They never enter the kernel-call path.

## 2. Call ABI: `SYSCALL KERNEL_CALL` (ID 8)

Arity 4: `(req_ptr, req_len, out_ptr, out_len)`. Request bytes are:

```
offset 0..32   kernel_hash (canonical blake3 commitment)
offset 32..36  selector u32 LE
offset 36..40  flags u32 LE  (bit 0: static call)
offset 40..44  input_len u32 LE
offset 44..    input bytes (input_len bytes; req_len == 44 + input_len)
```

The host validates pointers, declared input/output caps
(`MAX_CALL_ARGS_BYTES_V1` / `MAX_RETURN_BYTES_V1`), flags, and the exact
`input_len` before charging. Gas is
`dispatch_base + kernel_call.base + words32(req_len) * per_32b_input +
words32(out_len) * per_32b_output`, plus the child's own VM gas charged to the
parent. Result: actual child output length. If output fits `out_len`, the host
writes those bytes and marks the range dirty; if it exceeds `out_len`, no write
occurs and the caller sees the required length.

Child kernels use the existing raw-bytes entry ABI:
`interp::new_with_entry` receives `(input_ptr, input_len)` and returns a packed
`(out_ptr, out_len)` descriptor. Raw kernel pointers never cross the boundary.

## 3. Explicit frame stack (no recursion, no receipts)

`execute_kernel_v1` owns one shared `NearHost` (shared storage overlay and
buffered change set) and a Vec of suspended `Interpreter` frames. On
`KERNEL_CALL`, the host parses and queues a `PendingKernelCallV1`; the outer
driver suspends the parent frame (its syscall slot holds a placeholder), resolves
the child kernel and entry, pushes a child `Interpreter` with a reserved child
gas budget, and continues stepping the top frame. On child return the driver:

- charges child gas back to the parent (load `mem_init` + child opcodes/syscalls
  + grandchildren);
- copies child output into the parent's validated output buffer;
- overwrites the parent's syscall placeholder with the actual output length;
- restores the host kernel scope (storage namespace, capability mask, static
  flag) and continues the parent.

Depth caps at `MAX_KERNEL_CALL_DEPTH_V1 = 16` (`StackOverflow`). Child traps
propagate and discard all effects; no partial state reaches the backend.
Nested kernels charge their own manifest `call_fee` and settle royalties into
one aggregated `RoyaltyLedgerV1`.

## 4. Capabilities, static calls, and storage namespaces

Each active frame pushes a `NearHost` scope with:

- `program_id = kernel_hash` (so guest storage namespaces stay
  `0x01 || kernel_hash || guest_key`, preventing cross-kernel storage access);
- capability mask from the manifest: `STORAGE_READ`, `STORAGE_WRITE`,
  `STORAGE_REMOVE`, `READ_CONTEXT`, `EMIT_LOG`, `KERNEL_CALL`. Missing
  capability rejects with `UnsupportedHostOperation` (603) before charging.
- static flag: static frames reject `STORAGE_WRITE`, `STORAGE_REMOVE`, and
  `EMIT_LOG` with `ReadOnlyMode` (503) before charging; a static parent can
  only issue static child calls.

`HostSavepointV1` snapshots pending storage changes, provisional stake, and the
log high-water mark for transactional rollback; spent gas remains spent.

## 5. Manifests, per-use fees, and royalty payouts

### 5.1 Manifest and fee calculation (implemented accounting)

`KernelManifestV1` carries `code_hash`, capability mask, dependency pins
`(code_hash, royalty_bps)`, designer account id, and `call_fee`. Registry
install validates canonical hash, bytecode through
`validate_bytecode_manifest_free`, capability bits, dependency pins, and
dependency-before-dependent order (cycles impossible by construction).
`settle_royalties` splits every successful call fee across the root designer
and transitive dependencies; shares round down at each edge and dust stays with
the root. Failed calls produce no ledger.

Current accounting rules:

- Both `Call` and `Static` successful invocations accrue `call_fee`. Static
  invocations still pay designers; read-only mode restricts side effects, not
  royalty accounting.
- Each nested kernel invocation adds its own manifest `call_fee` to the
  same aggregated `RoyaltyLedgerV1`; the ledger coalesces shares by designer in
  first-occurrence order (deterministic, no `HashMap`).
- Dependency shares use basis points of the invoking kernel's fee
  (`sum(royalty_bps) <= 10_000`); a diamond dependency pays each dependency
  path and dust stays with the invoking root designer.
- A trapped or failed call yields no royalty ledger and no payout entries;
  gas already spent remains spent.
- `call_fee` currently uses abstract `u64` fee units in `KernelManifestV1`.
  Currency, price scale, and token denomination remain policy fields to pin in
  the next manifest/policy version (they are not implicitly yoctoNEAR).

### 5.2 Funding and fee charging (target spec; not implemented)

No fee transfer or escrow exists in the current host executor. The accounting
ledger only reports what a successful transaction owes. Future settlement
needs explicit funding so the contract never takes unbounded payout liability:

1. **Top-level funding:** a caller funds a `fee_budget` from attached deposit
   or a prepaid on-contract account ledger. The host computes the budget before
   execution; an unfunded call rejects before guest effects.
2. **Reservation:** each kernel call reserves its manifest `call_fee` from the
   remaining budget before entering the child. A nested call whose fee exceeds
   the remaining budget rejects with a documented syscall/host error before
   child execution; the reserved amount returns to the budget when the child
   traps.
3. **Commit:** only a successful top-level call commits reserved fees into the
   royalty outbox. The host debits the funded budget, records the aggregated
   ledger, and leaves `total(ledger) <= committed_fee_total`.
4. **Failure:** failed calls charge no kernel fee (gas remains charged), matches
   the current no-ledger rule. A later "charge on entry" policy would need a
   separate refund path and theorem update.
5. **Policy interaction:** kernel royalties stay separate from
   `InstallPolicyV2.protocol_fee_yocto` (install-time) and `ProgramQuotaV1`
   (call-count quota); a program may enforce both.

### 5.3 Post-commit payout outbox and async reconciliation (target spec; not implemented)

Native value never leaves through a VM syscall (syscalls-v1 §5; Q11). Payout
runs in the NEAR host wrapper **after** the synchronous VM call commits:

1. **Outbox entry:** the committed ledger becomes deterministic
   `KernelPayoutV1` entries: `{ payout_id, designer: AccountIdV1, amount:
   u128, kernel_hashes: [...], status: Pending }`. The wrapper aggregates by
   designer in ledger order and caps batch/count by host policy.
2. **Commit ordering:** commit guest storage changes/logs first, move funded
   amounts into a persistent in-flight payout ledger, then enqueue NEAR
   transfer promises (`promise_batch_create` + `promise_batch_action_transfer`
   per designer, or a batched host policy). The VM call returns no promise ID
   and performs no transfer itself.
3. **Accounting invariant:** contract available balance /
   `>= in_flight_payouts + unclaimed_fees`. A pending payout holds the reserved
   amount until its receipt settles; designers have no claim against funds
   still in flight.
4. **Success callback:** mark the payout `Paid` and remove its in-flight
   liability exactly once, keyed by `payout_id`; duplicate callbacks are
   idempotent no-ops.
5. **Failure/refund reconciliation:** a failed transfer returns funds to the
   contract asynchronously. A refund callback either re-credits the payer's
   funded budget or retries with a bounded policy; the contract records
   `Failed/Refunded` and never re-pays an already-`Paid` entry.
   `total` and storage accounting must stay conservative across receipt
   latency.
6. **Async boundary:** this payout promise is the only async surface described
   here. Kernel execution itself stays synchronous inside one receipt; payout
   latency/failure never re-enters guest code or changes VM state.

### 5.4 Attestation and pricing policy (target spec)

- Pay only kernels whose `code_hash` carries valid `VerifiedSource`
  attestation from the configured `AttesterRegistryV1` (and manifest/bytecode
  hash match); `VerifiedRuntime` remains rejected. The honest label stays
  "verified source, unverified runtime".
- Pin fee currency/scale, `call_fee`, dependency bps, and maximum transitive
  depth in the manifest/registry policy; changing any field changes the manifest
  hash or a versioned policy record. No silent price upgrades.
- Expose the computed ledger and payout status in host logs/state for audit;
  the caller sees the fee quote before invocation where the ABI permits.
- A composition's label remains "verified kernels, unverified composition and
  runtime" until the assume-guarantee composition theorem lands.

### 5.5 Current implementation boundary

Implemented: manifest hash/dependency validation, capability scopes, static
mode, synchronous `KERNEL_CALL` frames, nested `RoyaltyLedgerV1`
aggregation, and tests for successful/failed calls. Not implemented: fee
funding/escrow enforcement, currency scaling, persistent payout outbox,
promise transfers, callbacks/refund reconciliation, and on-chain attestation
gating of fee payment. Track those in the standalone Covey kernel-payout tasks.

## 6. Kernels vs precompiles

- **Kernels** are verified `.rvm` programs: roles, timelocks, governance logic.
  They carry MIR proofs, attested hashes, capabilities, version pins, and
  per-use royalties.
- **Precompiles** are native host functions outside the MIR proof boundary.
  They need a versioned ABI and gas schedule (Covey #3590-#3592) and should cover
  tiny universal operations such as wide `mul_div`, not business logic.

## 7. Proof and trust labels

Individual kernel proofs remain `VerifiedSource` at most (runtime stays
unverified until Phase 2). Composition adds assume-guarantee obligations for
each dependency's interface pre/postcontract; until a composition theorem
exists, label composite programs "verified kernels, unverified composition and
runtime". `proof_status` must not claim `VerifiedRuntime`.

## 8. Implementation map

| Item | Location |
|---|---|
| `KERNEL_CALL` ID 8 + request header/flag constants | `crates/vm-spec/src/syscalls.rs` |
| host syscall parsing/charging/queueing | `crates/rattle-near/src/near_host.rs` |
| capability/static/scope stack | `crates/rattle-near/src/near_host.rs` |
| explicit frame scheduler + child gas/effect/royalty aggregation | `crates/rattle-near/src/kernels.rs::execute_kernel_v1` |
| manifest/registry/hash/dependency checks | `crates/rattle-near/src/kernels.rs::KernelRegistryV1` |
| gas-v1 `kernel_call` entry | `docs/gas-schedules/gas-v1.json`, `crates/vm-gas/src/lib.rs` |
| source-level system-call allowlist | `crates/rattle-mir-lower/src/gate.rs::HOST_SYSCALL_ALLOWLIST` |
