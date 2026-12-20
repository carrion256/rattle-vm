# NEAR constraints — snapshot (protocol 88 / nearcore 2.14.0)

Re-verify before relying on numbers. Primary sources: NEAR Nomicon "Contract
Preparation" (`https://nomicon.io/RuntimeSpec/Preparation`), NEAR gas docs
(`https://docs.near.org/protocol/transactions/gas`), nearone blog "Replacing NEAR's
Contract VM with Wasmtime" (2026-07-01).

## WASM validation limits (deploy-time)

- WASM core 1.0 with extensions: sign-extension ops, non-trapping float→int
  conversions, reference types, bulk memory (reference types + bulk memory from
  protocol 84). Rejected: multi-value returns, SIMD, threads, tail calls, multiple
  memories, memory64, exception handling.
- 1 memory, 1 table; table initial size ≤ 10,000 entries.
- Code size ≤ `4_194_304` bytes (4 MiB); after instrumentation ≤ `16_777_216` bytes
  (16 MiB).
- Types (signatures) ≤ 1,024; function imports + local functions ≤ 10,000; locals
  ≤ 50,000 per function and ≤ 1,000,000 total (and ≤ code bytes / 2); blocks
  (`block`/`loop`/`if`) ≤ 5,000 per function and ≤ 50,000 per contract; params
  ≤ 64 per function; operand stack ≤ 8,192 bytes per function.
- All imports must be function imports from module `env`.
- Memory is normalized: `initial_memory_pages = 1,024` (64 MiB) and
  `max_memory_pages = 2,048` (128 MiB), 64 KiB pages; any memory declaration in the
  module is replaced.

## Gas & metering

- `1 Tgas` ≈ 1 ms of compute; 1000 Tgas per chunk cap; 1 PGas (1,000 Tgas) per
  transaction total across receipts; `$NEAR` price floor `1 Tgas = 0.0001 NEAR`.
  From protocol 87 all gas burned is burned (no 30% reward to contracts).
- Gas metering: `finite-wasm` instrumentation (from protocol 84), i.e. explicit
  wasm instructions inserted at basic-block boundaries; consensus stack metering
  via `max_stack_height = 262_144` bytes (operand stack + frame charge; frame
  charge = 64 bytes + locals). If the finite-wasm outer budget would go negative: the call stops with a
  gas-exhaustion host error (`GasExceeded` / `GasLimitExceeded` across
  protocol/neartypes); `MemoryAccessViolation` is the consensus stack-height
  limit (`max_stack_height = 262_144` bytes), not gas exhaustion.
- Wasmtime with the Winch backend superseded NearVM as of protocol 84; median
  per-call ~500 µs p50, ~20 ms p99.

## Host functions, view calls, storage and receipt limits (protocol 88)

Verified against nearcore 2.14.0 / protocol 88 runtime behavior (re-check per
protocol bump):

- **View calls (`ProhibitedInView`).** `env::prepaid_gas`, `env::used_gas`,
  `env::predecessor_account_id` and `env::signer_account_id` panic the host in
  RPC view calls. A view entry point must derive its budget from a pinned ceiling
  (not `prepaid_gas`) and use field-selective `READ_CONTEXT` so it never touches
  predecessor/signer. Available view-safe fields include `current_account_id`,
  `block_height`, `block_timestamp`, `block_index`, `epoch_height`,
  `random_seed`, `storage_usage`, `account_balance`.
- **Context imports.** `env::block_index`, `block_timestamp`, `epoch_height` and
  `random_seed` exist; there is **no `block_hash`** import. `attached_deposit` is
  a call-mode field (`0`/host-derived in view).
- **Storage imports.** `storage_read(key)` returns the whole value; protocol 88
  exposes no `storage_get_range`. `storage_write(key, value)` copies the evicted
  prior value and charges `storage_write_evicted_byte * old_len` plus trie-node
  touches. `storage_remove(key)`/`storage_has_key(key)` exist. Every distinct trie
  key locks `10^19` yoctoNEAR per byte (~40 bytes overhead even for empty values);
  dropping below `storage_usage * storage_cost` aborts with
  `LackBalanceForState` after execution. `empty value` is not a delete.
- **Logs.** `env::log_utf8`/`log_utf16` exist; `log_binary` is unavailable and
  raw invalid UTF-8 in `log_utf8` panics `BadUtf8` (uncatchable host trap), so
  arbitrary bytes need deterministic UTF-8-safe framing. Logs emitted before a
  trap remain in `ExecutionOutcome.logs`; NEAR reverts storage writes but not
  logs, so adapters buffer logs and flush only before a successful return.
- **Receipt storage proof limit.** Independent of TGas, `nearcore 2.14.0` / protocol
  88 tracks cumulative trie nodes and full value bytes read or written per receipt
  against a `4,000,000`-byte limit (`RecordedStorageExceeded`); nearcore 2.15 /
  protocol 89 raises it to `4,500,000` bytes. Cumulative storage I/O must be capped
  below this via `ResourceLimits::max_storage_io_bytes_per_call` and
  `max_storage_value_bytes`.
- **Global contracts (NEP-591, nearcore 2.14.0+).** Code can be deployed once
  globally and referenced by code hash from many independent accounts, giving
  per-account balance/storage-stake isolation without re-deploying the ~300 KB
  interpreter wasm per vault.

## What this means for rattle-vm

- Interpreter wasm must be `no_std`-ish, lean (< ~300 KB wasm32), one memory, one
  table. NEAR's own wasm gas is the outer budget; `vm-gas` (`gas-v1`) is the
  deterministic contract-visible schedule. Pinned overhead is an affine bound in
  `code_len`/`input_len`/`memory_size`; `env::used_gas` never derives `vm_budget`.
- Guest address space is 32-bit and bounded to 128 MiB (logical page 0 reserved
  unmapped, max addressable byte `0x7FFF_FFFF`); guest pages (logical 4 KiB for
  gas) sit inside the single linear memory.
- Interpreter loop overhead is estimated 50–200× native WASM gas per MIR op;
  contract bytecode can live in wasm data section, contract storage under
  domain-separated prefixes, or a NEP-591 global contract with local `.rvm` state.
- NEAR has no synchronous cross-contract calls (promises are async) — v1 has no
  call/static_call syscalls; single-threaded assumption makes this simpler.
- View mode needs a separate wasm entry and masked `READ_CONTEXT`; failed calls
  keep previously emitted logs unless the adapter buffers and flushes on success;
  storage syscalls must be length/cumulative-I/O capped below the 4 MB receipt
  proof limit and include `STORAGE_REMOVE` for storage-stake hygiene.
