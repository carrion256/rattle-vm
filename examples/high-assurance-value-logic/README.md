# Use case: high-assurance value logic

**Who it is for:** vaults, escrow, treasury/bridge accounting, distribution and
settlement rules — code where a single logic bug is a direct loss of funds and
where the interesting property is a *whole-input-space* invariant rather than a
feature.

**Why this VM:** the spec is small enough to write as a theorem ("never loses
funds", "never overflows", "conserves the sum") and every input must satisfy it.
A line-by-line audit is a sample of inputs; a machine-checked proof is all of
them (modulo the trusted base).

---

## What the program looks like

A small state machine over typed storage slots, with entry points that move value
and settle accounting. State is read/written through the syscall v1 table; there
are no cross-contract calls in v1, so "value" enters as `attached_deposit` from
`read_context` (and tokens/units as typed integers in storage).

Sketch (Rattle-like, illustrative — not compiled):

```rattle
#![targets("rattle-vm-v1")]

/// Two-limb native amount: `READ_CONTEXT.attached_deposit` is u128, while
/// bytecode-v1 is strictly 64-bit. The verified guest prelude supplies checked
/// limb add/sub/cmp over u64 (shared with the fixed-point mul_div helper).
pub struct U128 { pub lo: u64, pub hi: u64 }

pub struct Vault {
    total: U128,               // sum of all balances; invariant: total ≡ Σ balances
    balances: Map<AccountId, U128>,
    paused: bool,
}

/// Deposit: the caller's attached deposit becomes part of their balance.
/// An external entry takes any input, so `requires` is `true`; rejection and
/// overflow are `Err`, with no state change.
#[total]
pub fn deposit(&mut self, sender: AccountId, amount: U128) -> Result<(), VaultErr>
    requires { true }
    ensures {
        match result {
            Ok(()) => !self.paused.old
                && amount <= U128::MAX - self.total.old          // no limb overflow
                && self.total.now ≡ self.total.old + amount
                && self.balances.at(sender).now ≡ self.balances.at(sender).old + amount
                && self.paused.now ≡ self.paused.old,
            Err(_) => self.now ≡ self.old,                      // failed deposit changes nothing
        }
    }
{
    // READ_CONTEXT gives attached_deposit as 16 LE bytes; decode to U128 { lo, hi },
    // compare with `amount`, reject paused or overflow, then add to balances and total.
}

/// Guarded internal withdrawal; the entry point checks these bounds or returns Err.
fn withdraw(&mut self, to: AccountId, amount: U128)
    requires {
        !self.paused && self.balances.has(to)
        && amount <= self.balances.at(to) && amount <= self.total
    }
    ensures {
        self.balances.at(to).now ≡ self.balances.at(to).old - amount
        && self.total.now ≡ self.total.old - amount
    }
{
    // bounds check is discharged by the contract above; no wrap/overflow
}
```

The real signature is `requires`/`ensures` written in AnTT and checked against
**MIR** by the Rattle build (`rattle: compiler/backend/refinement/README.md`,
`rattle: docs/THREAT_MODEL.md`).

Note the Rattle-specific discipline: an externally called entry point cannot
assume a precondition the caller has not proven. Either its `requires` is `true`
for every possible input, or the contract returns a `Result`/error enum and the
assertion goes in `ensures`. "Invalid input" is represented in the type, not in a
panic. Here the overflow guard `amount <= U128::MAX - self.total.old` is what
discharges `self.total.old + amount` under `#[total]` strict arithmetic; in
MIR the prelude's `add_checked` returns `Result`, and the contract statements
write mathematical `U128` addition guarded by that condition.

### Native value: NEAR `u128` vs the 64-bit VM

`READ_CONTEXT` carries `attached_deposit` as a 16-byte little-endian `u128`
(yoctoNEAR, `syscalls-v1` §4.2), and NEAR's native unit is far larger than one
`u64`: `u64::MAX` is only ≈0.0000184 NEAR (even 1 milliNEAR = 10^21 yoctoNEAR
does not fit). Bytecode-v1 stays strictly 64-bit, so the default is a verified
**two-limb `U128 { lo: u64, hi: u64 }` guest prelude** (checked add/sub/cmp over
`u64` limbs, reusing the limb helpers needed for fixed-point `mul_div`). It is
ordinary guest MIR, not a bytecode change, and the prelude spec is proved with
the contract.

The alternative is to **quantize in the outer NEAR host wrapper** (e.g. divide
`attached_deposit` by 10^18 yoctoNEAR into microNEAR `u64`s and reject
non-exact dust before calling the VM). That keeps guest amounts in `u64`, but
the scaling and dust-rejection invariant then lives in the host wrapper's trust
model, not in the verified program; it is not the default.

### Payout: v1 is an accounting ledger (no transfer syscall)

Syscalls-v1 (IDs 1..=6) has no transfer/promise syscall. `deposit` can observe
`attached_deposit`, and `withdraw` can debit `balances`/`total` in storage,
but nothing in the VM moves native value out of the contract. In v1 this contract
is therefore an **accounting/settlement ledger**: an external host wrapper or
off-chain settlement step honors the recorded balances. A post-commit **effect
outbox** — the run returns a bounded list of `(AccountId, U128)` payouts that
the outer NEAR wrapper turns into `Promise::new(to).transfer(amount)` — is
post-v1.

Even with a host payout wrapper, NEAR transfers are asynchronous receipts: if
`to` is nonexistent/deleted or the transfer receipt fails, the refund lands back
in the vault *after* `total` was already decremented, breaking
`contract_balance >= total` unless the wrapper installs a refund callback and
reconciles in-flight payouts. That wrapper is in the TCB; the MIR proof does not
cover it (Q11).

### State model: in-memory snapshot vs lazy storage (ghost state)

Two shapes, with different proof obligations:

- **Eager snapshot.** Load the whole state at entry, maintain `total ≡ Σ balances`
  over pure in-memory Rattle data, write it back at exit. AnTT proves the
  invariant directly, but gas and memory scale linearly with the number of
  holders: if anyone can create dust accounts, `settle` can be griefed into
  `OutOfGas` or `HeapOverflow`. Cap the participant set, charge a
  storage-funded minimum, or shard by bucket.
- **Lazy per-account storage.** `storage_read`/`storage_write` per operation, so
  cost is per touched account and state may be large. This needs a formal
  **ghost-storage model** for syscalls-v1 (host KV state as a functional byte map
  `Bytes → Option<Bytes>`, byte-lexicographic scans, per-call warm set, atomic
  revert; `syscalls-v1` §6.1) plus a proof that the typed key encoding is
  **injective** (`balance_key(alice) ≠ balance_key(bob)`, and neither aliases
  the `total`/`paused` slots). Without injectivity the invariant can be broken
  without tripping any VM check; that lemma is a guest specification obligation,
  not a VM guarantee.

---

## The invariants worth proving

- **Arithmetic totality** — strict integer mode: no overflow, no division by zero
  (`rattle: logic/semantics/README.md`, "Arithmetic has a mode"). This alone kills
  a large class of DeFi bugs.
- **Conservation** — `total_now ≡ total_old ± amount` for every transition, and
  `total ≡ Σ balances` maintained inductively.
- **Monotonic guards** — `amount ≤ balance`; `total ≥ 0`; no path where a balance
  grows without a matching deposit.
- **Reachability of states** — `paused` can only be set by the admin entry point
  (proved by access-control invariant), or "the sum of withdrawn + remaining ≠
  initial deposited" is unreachable.
- **Termination of entry points** — `#[total]` where the loop structure allows it.

---

## VM surface it uses

| Piece | Usage |
|---|---|
| Target | `bits32`, little-endian, single-threaded, no mapping, no syscalls except `report` |
| Entry points | `deposit`, `withdraw`, `settle`, `balance_of`, … listed in `entry_points` of the manifest |
| Syscalls | `read_context` (sender, attached deposit as 16-byte u128 LE, block height), `storage_read`, `storage_write`, `emit_log`, `gas_left`; no transfer/promise syscall (Q11) |
| Types | `u64`/`u32` integers, `bool`, fixed-size account ids, structs/enums, no floats, no 128-bit MIR types; native `u128` amounts via the two-limb `U128` prelude |
| Gas | `gas-v1`: assign/load/store/branch/call/syscall categories; storage per-32B costs |
| Failure | `OutOfGas` / `StackOverflow` / `HeapOverflow` trap → NEAR reverts atomically; an allowed `Abort` is a defined trap, never used for bad input |

Manifest sketch (`proof_status` is the honest label):

```json
{
  "schema_version": 1,
  "profile_id": "rattle-vm-v1",
  "rattle_commit": "<40-hex commit of anthropics/rattle>",
  "mir_encoding": 1,
  "abi_version": 1,
  "gas_schedule_id": "gas-v1",
  "translator_version": 1,
  "proof_status": "VerifiedSource",
  "allowed_axiom_profile": "syscalls-v1",
  "axiom_manifest_hash": "<blake3 of sorted NAME.verdict.axioms>",
  "bytecode_hash": "<blake3 of .rvm>",
  "entry_points": [0, 1, 2, 3]
}
```

`VerifiedSource` means: the Rattle build checked the MIR contracts and proofs for
this source. It does **not** mean the VM execution has been proved to match MIR —
that is `VerifiedRuntime`, which this repo cannot yet produce.

The two axiom fields pin Rattle's `NAME.verdict.axioms`: every `extern`/foreign
declaration becomes an unchecked axiom and a single false axiom voids all
guarantees, so a `VerifiedSource` manifest must name the allowed profile
(`empty`, `syscalls-v1-pure`, or `syscalls-v1`) and the digest of the sorted
axiom list (`validation-and-manifest.md` §5). `Unproven` manifests carry no
axiom pin.

---

## What is proven vs. what is not

**Proven (once Rattle accepts the crate):** for every input satisfying the
contracts, the MIR has no undefined behaviour (no overflow, no invalid memory
access, no invalid enum/variant construction), terminates where marked total, and
satisfies every `ensures` clause of the entry point.

**Not proven by the proof:**

- The *economic* design — that the spec says what the business wants.
- Oracle/off-chain inputs and their freshness (if the program consumes them).
- Storage-key correctness outside the typed wrapper — that `balance_key(acct)`
  can't collide with another account's key or with the `total`/`paused` slots is
  a serialization-injectivity lemma; `storage_read`/`storage_write` treat keys
  as opaque bytes and do not enforce injectivity. Invariants over lazy storage
  rely on the ghost-storage model (`syscalls-v1` §6.1) and that lemma being
  proved alongside.
- The host payout wrapper, if one is added post-v1: asynchronous transfer
  receipts, failures and refunds are outside the MIR proof (Q11).
- Interaction between separate entry points across transactions (the proof is
  per-call; state invariants survive only by inductive proofs on the transitions
  and the initial state).
- The VM runtime itself until `IsRunByVm` lands (trusted base today: Rattle
  frontend, MIR semantics, subset gate/lowerer, interpreter port, NEAR wasm
  execution; see `docs/design/trust-model.md`).

---

## Why it fits the chain constraints

- **No reentrancy surface in v1**: no cross-contract calls/promises, single
  thread, so "withdraw reads then writes" has no interleaving attacker. This is a
  design win for vault/escrow classes.
- **Atomic revert**: a trapped/flushed call leaves no partial state.
- **Bytecode size** for logic like this is small (a few KB to tens of KB), well
  under the interpreter contract's 4 MiB wasm ceiling (bytecode goes in storage or
  the data section; `docs/open-questions.md` Q3).
- **Interpreter overhead** (50–200× native wasm gas) matters little for a handful
  of entry points; it is not a general-purpose app runtime.

---

## Open questions this use case forces

- Q3: bytecode in state vs. data section for a vault with several entry points.
- Q4: gas-v1 abstract cycles → NEAR wasm gas mapping; storage syscall pricing.
- Q5/Q10: who attests `proof_status: VerifiedSource` for a live vault.
- Q9: recursion/loop termination vs. interpreter call-frame depth (vault logic is
  mostly loop-free, so low risk here).
- Q2: 128-bit intermediate products and native yoctoNEAR — resolved in guest
  software with two-limb `u64` helpers, no 128-bit opcodes.
- Q11: payout outbox and async transfer-refund reconciliation for `total`.
