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

## 5. Manifests and royalties

`KernelManifestV1` carries `code_hash`, capability mask, dependency pins
`(code_hash, royalty_bps)`, designer account id, and `call_fee`. Registry
install validates canonical hash, bytecode through
`validate_bytecode_manifest_free`, capability bits, dependency pins, and
dependency-before-dependent order (cycles impossible by construction).
`settle_royalties` splits every successful call fee across the root designer
and transitive dependencies; shares round down at each edge and dust stays with
the root. Failed calls produce no ledger. Payout uses the post-commit outbox/
reconciliation path (Q11), never an in-call transfer.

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
