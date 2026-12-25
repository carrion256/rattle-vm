# Monetization, Signed Attestation Registry, and IP Boundary

Status: **Design specification (v1 addendum)**. The license split (§1) and
on-chain policy/registry/quota data structures (`OpenDepositWithFee`,
`AttesterRegistryV1`, `ProgramQuotaV1`) are implemented in `crates/rattle-near/`.

## 1. Source-Available / Copyleft License Split

Public NEAR `.wasm` contracts can always be downloaded and inspected, so IP
protection relies on **licensing, cryptographic attestation authority, and
off-chain prover infrastructure**, not security-by-obscurity.

| Layer | Crates | License | Rationale |
|---|---|---|---|
| **Auditable VM Core** | `vm-types`, `vm-spec`, `vm-memory`, `vm-gas`, `vm-syscalls`, `vm-exec-core`, `vm-interp`, `vm-validate`, `vm-conformance` | `LICENSE` (`MITNC-1.0`) | Users and auditors must be able to inspect, verify, and reproduce the VM specification, gas tables, and interpreter semantics freely. |
| **Commercial Host, Lowering & Deploy Tooling** | `rattle-near`, `rattle-mir-lower`, `rattle-deploy` | `LICENSE-BSL` (BSL 1.1, 4-year Change Date) | Source-available for security auditing, testing, and evaluation; commercial/hosted production deployments require a commercial license from the Licensor. |
| **Off-Chain Prover & Optimizer Service** | Hosted `openrattle` proving, proof caching, MIR optimization, differential fuzzing, attestation signing | Proprietary / Commercial API | Heavy compute and verification orchestration stays off-chain; the chain only verifies compact manifests and ed25519 signatures. |

## 2. On-Chain Protocol Fee & Treasury Routing (`InstallPolicyV2`)

`rattle-near` already enforces `InstallPolicyV1` (`OwnerOnly` | `OpenDeposit`)
at control key `0x00 || 0xFE || "install_policy"`. To monetize public program
installs without breaking existing storage-stake accounting:

### 2.1 Policy Extension
Add a versioned `InstallPolicyV2` variant (tag `0x02` for `OpenDepositWithFee`):
- `min_storage_bytes_per_yocto` / `storage_rent_per_byte_yocto: u128`
- `min_runtime_stake_bytes: u64`
- `protocol_fee_yocto: u128` (flat fee charged per accepted `__vm_install`)
- `treasury_account_id: AccountIdV1` (non-empty NEAR account receiving the fee)

### 2.2 Deposit Accounting Order
On `__vm_install` under `OpenDepositWithFee`:
1. Decode and validate `InstallRequestV1`, `ContractDeployManifestV1`, and
   `vm-validate` **before** any state mutation or transfer.
2. Compute `required_rent = rent_for(bytecode.len(), manifest.len(), metadata_overhead)`.
3. Compute `total_required = required_rent.checked_add(protocol_fee_yocto)` (overflow traps `HostCode::InstallRejected` 705).
4. Require `attached_deposit >= total_required`; otherwise reject with `HostCode::InstallRejected` (705) and zero durable writes.
5. `surplus_deposit = attached_deposit - total_required` funds the program's
   `ProgramStakeRecordV1` (`covered_bytes`), identical to `InstallPolicyV1::OpenDeposit`.
6. Persist program bytecode, manifest, and stake record, then enqueue a single
   NEAR native transfer promise (`promise_batch_action_transfer`) of
   `protocol_fee_yocto` to `treasury_account_id` (skipped if `protocol_fee_yocto == 0`).
   If any step fails, `panic_utf8` rolls back the entire transaction atomically.

## 3. Signed Attestation Registry (`AttesterRegistryV1`)

`ContractDeployManifestV1` already carries `proof_status` (`Unproven`,
`VerifiedSource`, `VerifiedRuntime`). Today, `rattle-near` rejects
`VerifiedRuntime` and cannot distinguish a self-claimed `VerifiedSource`
manifest from an attested one.

### 3.1 On-Chain Control State
- **Control key**: `0x00 || 0xFE || "attesters"` (strictly separated from guest
  `0x01 || program_id || ...` keys).
- **Value encoding**: canonical little-endian:
  - `version: u8` (`1`)
  - `count: u16` (capped at `MAX_ATTESTERS_V1 = 32`)
  - `pubkeys: [[u8; 32]; count]` (sorted strictly ascending, unique ed25519 public keys)
- **Mutation**: Owner-only entrypoint `__vm_set_attesters` (same owner check as
  `__vm_set_install_policy`). Empty set means no `VerifiedSource` installs are
  accepted on-chain.

### 3.2 Canonical Attestation Envelope & Preimage
An attested install supplies a 96-byte trailer or envelope field:
- `attester_pubkey: [u8; 32]`
- `signature: [u8; 64]`

Signed message preimage (domain-separated, canonical):
```text
"rattle-vm-attest-v1\0" || bytecode_hash (32 bytes) || manifest_bytes (canonical LE)
```

### 3.3 Verification Rules on `__vm_install`
1. `proof_status == Unproven`: no attestation required; allowed under
   `OwnerOnly` or `OpenDeposit*`.
2. `proof_status == VerifiedSource`:
   - `attester_pubkey` **must** be present in `AttesterRegistryV1`.
   - Signature **must** pass `env::ed25519_verify(sig, preimage, pubkey)` (in
     `WasmNearBackend`, backed by NEAR's native host precompile; in host tests,
     via a pluggable `NearHostBackend::ed25519_verify` method).
   - Missing attestation, unknown pubkey, or invalid signature rejects with
     `HostCode::InstallRejected` (705) before any durable write.
3. `proof_status == VerifiedRuntime`: continues to be rejected unconditionally
   in v1 until Phase 2 `IsRunByVm` + progress proofs exist (`trust-model.md` §6).

## 4. Per-Program Subscription / Call-Quota (`ProgramQuotaV1`)

- **Control key**: `0x00 || program_id || 0x04` (`quota_record_key`).
- **Value encoding**: canonical 16-byte little-endian:
  - `remaining_calls: u64`
  - `expires_at_ns: u64` (`0` = no expiry; otherwise block timestamp in ns)
- **Enforcement**: When a `ProgramQuotaV1` record is present for `program_id`:
  - If `expires_at_ns != 0 && now_ns >= expires_at_ns` or `remaining_calls == 0`,
    reject with `HostCode::InstallRejected` (705) before guest execution.
  - Otherwise decrement `remaining_calls` by 1 atomically with the call.

## 4.1 Kernel per-use royalties and payout outbox (design; accounting implemented)

Kernel composition adds per-use designer royalties on top of the install fee
and quota policy above. `KernelManifestV1.call_fee` and dependency
`royalty_bps` settle into a deterministic `RoyaltyLedgerV1` (and aggregate
across nested `KERNEL_CALL` frames). Current host code computes the ledger but
does not yet enforce fee funding or move value.

The payout path stays outside the VM and uses the Q11 post-commit outbox:
funded fee budget -> reserve per successful kernel call -> committed payout
entries `{payout_id, designer, amount, status}` -> NEAR transfer promises after
VM commit -> success/failure callbacks update an in-flight liability ledger and
refund or retry failed transfers keyed by `payout_id`. Guest code performs no
transfer, sees no promise ID, and never re-enters; a failed kernel call pays no
royalty. Fee currency/scale and attestation-gated eligibility (only attested
`VerifiedSource` code hashes; `VerifiedRuntime` rejected) remain policy fields
to pin. Full rules and invariants: `docs/design/kernel-composition.md` §5.

## 5. Off-Chain Prover & Optimizer Boundary

- **On-chain (`rattle-near`)**: thin, deterministic `.rvm` executor, structural
  validator, storage/stake/fee enforcer, and ed25519 signature verifier.
- **Off-chain (commercial service / `rattle-deploy` + prover backend)**:
  `openrattle` formal proof execution, proof artifact caching, MIR-to-`.rvm`
  optimization, differential verification, and HSM/KMS-backed ed25519
  attestation signing.

## 5. Negative-Control Requirements for Implementation

When implementing §2 and §3, every positive test must pair with negative
controls:
- Underfunded `attached_deposit` (`required_rent + protocol_fee - 1`) -> `705`, zero writes, zero transfer.
- Non-owner `__vm_set_attesters` -> `705`, registry unchanged.
- `VerifiedSource` install with missing signature, unknown pubkey, 1-bit flipped
  signature, or 1-bit flipped manifest -> `705`, zero durable writes.
- `VerifiedRuntime` install even with a valid attester signature -> `705`.
