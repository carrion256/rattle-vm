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

pub struct Vault {
    total: u64,          // sum of all balances; invariant: total ≡ Σ balances
    balances: Map<AccountId, u64>,
    paused: bool,
}

/// Deposit: caller's attached deposit becomes part of their balance.
#[total]
pub fn deposit(&mut self, amount: u64)
    requires { !self.paused }
    ensures { self.total.now ≡ self.total.old + amount }
{
    // add `amount` to balances[sender], add to total
}

/// Guarded internal withdrawal; external entry checks these bounds or returns an error.
fn withdraw(&mut self, to: AccountId, amount: u64)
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
panic.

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
| Syscalls | `read_context` (sender, attached deposit, block height), `storage_read`, `storage_write`, `emit_log`, `gas_left` |
| Types | `u64`/`u32` integers, `bool`, fixed-size account ids, structs/enums, no floats, no 128-bit |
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
  "bytecode_hash": "<blake3 of .rvm>",
  "entry_points": [0, 1, 2, 3]
}
```

`VerifiedSource` means: the Rattle build checked the MIR contracts and proofs for
this source. It does **not** mean the VM execution has been proved to match MIR —
that is `VerifiedRuntime`, which this repo cannot yet produce.

---

## What is proven vs. what is not

**Proven (once Rattle accepts the crate):** for every input satisfying the
contracts, the MIR has no undefined behaviour (no overflow, no invalid memory
access, no invalid enum/variant construction), terminates where marked total, and
satisfies every `ensures` clause of the entry point.

**Not proven by the proof:**

- The *economic* design — that the spec says what the business wants.
- Oracle/off-chain inputs and their freshness (if the program consumes them).
- Storage-key correctness outside the typed wrapper — that `"balance:" + acct`
  can't collide is a serialization lemma, and serialization correctness is on you
  unless proven alongside.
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
