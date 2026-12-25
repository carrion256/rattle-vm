# Kernel composition — synchronous same-receipt kernels

**Status:** host-side foundation implemented in `rattle-near::kernels`; the
guest-to-guest kernel-call syscall waits on the versioned ABI extension tracked
in Covey #3590-#3592. This document fixes the synchronous model so v2 can add
dispatch without changing the semantics below.

## 1. Why same-receipt synchronous calls

A rattle program and every kernel it composes execute inside the **same NEAR
receipt and same WASM call**. Kernel invocation never creates a NEAR promise,
never yields to another contract, and never exposes intermediate state. All
storage writes and logs stay in the host's buffered change set until final
commit; a trap discards them. That removes the classic DeFi CEI problem for
internal kernel composition: there is no reentrant external call between a
kernel's check and its effects.

External NEAR cross-contract calls and native value transfers remain a separate
asynchronous surface (Q8/Q11): NEAR settles promises after the current receipt,
so refunds and callbacks need their own accounting. Those promises do not enter
the VM kernel call path.

## 2. Frame and substate model

Each kernel invocation is one synchronous frame:

- `code_hash` (32-byte canonical blake3 commitment), `selector`,   `KernelCallModeV1::{Call, Static}`, input bytes, and a reserved gas budget.
- A capability mask derived from the manifest; host syscalls check the active
  frame before charging or touching memory. Missing capabilities fail with
  `UnsupportedHostOperation` (603); static calls reject storage writes,
  storage removes, and logs with `ReadOnlyMode` (503).
- A transactional savepoint (`HostSavepointV1`) over pending storage changes,
  provisional stake, and the log high-water mark. Success keeps buffered
  effects; failure restores the savepoint and returns gas already spent.
- Byte-buffer ABI boundary: inputs enter the child's `Heap` through
  `Interpreter::new_with_entry` and outputs copy out through the packed return
  descriptor. Kernels never exchange raw pointers.
- No wasm recursion: the host executor owns the call; the guest function-call
  stack remains the existing explicit `FrameRecord` stack. Nested kernel
  dispatch will use an explicit host frame stack when v2 adds the syscall.

Current v1 implementation boundary: `KernelRegistryV1` validates bytecode via
`validate_bytecode_manifest_free`, enforces canonical hash equality,
capability bits, dependency pins, and dependency-before-dependent install order
(which removes cycles by construction). `execute_kernel_v1` runs one kernel
synchronously and returns `KernelCallOutcomeV1` with returned bytes, buffered
`HostChangeSetV1`, gas used, and the royalty ledger. A failed execution
returns `KernelCallErrorV1` with trapped gas and no change set.

## 3. Manifests and royalties

`KernelManifestV1` carries `code_hash`, capability mask, dependency pins
`(code_hash, royalty_bps)`, designer account id, and `call_fee`. Dependencies
must already exist when installing and the basis-point total stays <= 10,000.
`settle_royalties` splits every successful call fee across the root designer
and transitive dependencies; shares round down at each edge and dust stays with
the root. A failed call produces no royalty ledger. Actual payout uses the
post-commit outbox/reconciliation path from Q11, not an in-call transfer.

## 4. Kernels vs precompiles

- **Kernels** are verified `.rvm` programs: roles, timelocks, governance
  logic. They receive MIR proofs, attested hashes, capabilities, version pins,
  and per-use royalties.
- **Precompiles** are native host functions outside the MIR proof boundary.
  They need a versioned v2 ABI and gas schedule (Covey #3590-#3592) and should
  cover tiny universal operations such as wide `mul_div`, not business logic.

## 5. Proof and trust labels

Individual kernel proofs remain `VerifiedSource` at most (runtime remains
unverified until Phase 2). Composition adds assume-guarantee obligations for
each dependency's interface pre/postcontract; until a composition theorem
exists, label composite programs "verified kernels, unverified composition and
runtime". `proof_status` must not claim `VerifiedRuntime`.

## 6. Implementation map

| Item | Location |
|---|---|
| capability mask + required-syscall mapping | `crates/rattle-near/src/kernels.rs` |
| host capability/static enforcement | `crates/rattle-near/src/near_host.rs::ecall` |
| transactional savepoints/rollback | `crates/rattle-near/src/near_host.rs::HostSavepointV1` |
| manifest/registry/hash/dependency checks | `crates/rattle-near/src/kernels.rs::KernelRegistryV1` |
| synchronous byte-buffer executor | `crates/rattle-near/src/kernels.rs::execute_kernel_v1` |
| royalty split ledger | `crates/rattle-near/src/kernels.rs::RoyaltyLedgerV1` |
| guest-callable dispatch + explicit nested host frame stack | pending v2 ABI extension |
