# Syscall ABI v1 — host boundary

**Status:** design, frozen for the v1 skeleton. Conforms to
`docs/design/CONVENTIONS.md` §7–§8 and `docs/design/bytecode-v1.md` §6.7.
Numeric IDs and arities are owned by `crates/vm-spec/src/syscalls.rs`; the
trait and helpers are in `crates/vm-syscalls/src/lib.rs`; this document owns the
**byte encodings, semantics, gas-charging order and host-adapter mapping**.

Evidence cited inline:
- `ashen: crates/vm-syscalls/src/lib.rs` (`SyscallHandler::ecall`,
  `gas_cost_name_v1`, the `STORAGE_READ` warm/cold note)
- `vm_spec::syscalls::v1` (IDs 1..=6, arities, `Sequence` of names)
- `vm_types::ReadContextV1` (Borsh layout), `docs/design/bytecode-v1.md` §6.7–§6.8.

---

## 1. The boundary

```rust
pub trait SyscallHandler {
    fn ecall(&mut self, id: SyscallId, args: &[u64], memory: &mut LinearMemory,
             gas: &mut GasMeter, schedule: &GasSchedule) -> Result<u64, ErrorCode>;
}
```

- **One door out of the VM.** `vm-exec-core::step` pops `arity(id)` slots from
  the guest value stack (argument 0 deepest, argument `arity-1` on top) and
  passes them as `args[0..arity]`; on `Ok(value)` the interpreter pushes **one**
  result slot holding `value` (64-bit, zero-extended by the handler per the
  canonical slot invariant, `vm_types::Value`). On `Err(code)` the call traps
  with `code` (must be `5xx`/`6xx`), and the host reverts the whole call
  atomically (`docs/design/architecture.md` §6).
- **Single-threaded, synchronous, no reentrancy.** `ecall` runs to completion
  before the next instruction; there is no `call`/`static_call`/`return`/
  `promise`/`async`/precompile surface (`CONVENTIONS.md` §7, §13;
  `docs/design/ashen-alignment.md` §4). No threads, no shared state but host
  storage, one call at a time.
- **No input syscall.** The host delivers call input before execution through
  the contract's single wasm entry (`selector + argument bytes`, `CONVENTIONS.md`
  §14, `docs/design/architecture.md` §5): the host adapter selects a manifest
  `entry_points` index, marshals arguments into guest memory/parameter locals,
  then calls `Interpreter::enter` / `run`. Programs read arguments from their
  parameter locals/guest memory; there is no `input` host call. Time, block
  metadata, deposit and account ids are only reachable via `READ_CONTEXT`.

### Error statuses

| Code | Name | When |
|---|---|---|
| 400 | `OutOfGas` | Gas meter exhausted while charging a syscall (or the opcode charge in `step`) |
| 401 | `GasScheduleMismatch` | No schedule entry for an ID (`schedule.syscall(id)` is `None`) |
| 402 | `GasOverflow` | Checked gas arithmetic overflowed (sane limits make this unreachable) |
| 500 | `IllegalSyscall` | ID 0, 7..=63 (unassigned), or >= 64 (reserved) |
| 501 | `BadSyscallArgument` | Pointer/length does not fit `u32`, out of region, out of bounds, wrong permission, output buffer too small, malformed topics blob, log over `max_log_bytes_per_call` |
| 502 | `HostError` | Host returned an error not attributable to the guest argument; status passed through in 5xx/6xx |
| 600 | `ContextFault` | Host context unavailable or failed to encode (`READ_CONTEXT`) |
| 601 | `StorageFault` | Host storage failure not attributable to the guest argument |
| 602 | `InternalError` | Interpreter invariant violation |
| 603 | `UnsupportedHostOperation` | Host adapter does not implement the requested syscall (e.g. prefix scan not configured) |

A `501` is decided **before** any guest-memory write or log/host mutation by
the handler: a failing syscall argument leaves no partial output (and NEAR
reverts on the trap anyway).

## 2. Common argument conventions

- Every argument is a 64-bit slot. Pointers and lengths are **`u32` values in
  the low 32 bits**; upper bits must be zero. A slot above `u32::MAX` is
  `BadSyscallArgument` (501) when used as a pointer/length.
- `(ptr, len)` pairs denote the guest byte range `[ptr, ptr + len)` and must be
  fully inside one readable region for inputs (`Executable`, `ReadOnly`, `Heap`,
  `Stack`) or a writable region for outputs (`Heap`, `Stack`); any memory fault
  (out-of-region, out-of-bounds, permission) maps to `501`. `len == 0` touches
  no memory and is always valid (an output buffer of length 0 can never hold
  bytes; see per-syscall rules).
- `(out_ptr, out_len)` output buffers are caller-supplied. If the result bytes
  do not fit `out_len`, the handler returns `501` and writes nothing. There is
  no size-query syscall in v1: callers budget output buffers themselves.
- Byte keys/values/topics/data are opaque bytes (no UTF-8 requirement).
- Results are non-negative `u64` counts or `0`; negative values never appear.

## 3. Gas charging

Every syscall charge is:

```
syscall_dispatch_base
  + entry.base
  + words32(input_bytes) * entry.per_32b_input
  + words32(output_bytes) * entry.per_32b_output
```

with `words32(n) = ceil(n / 32) = (n + 31) / 32` (`ashen: crates/vm-gas/src/lib.rs`
`words32`; zero-length input/output contributes zero per-32B cost). The
`vm_syscalls::charge_syscall` / `charge_syscall_cost` helpers implement this
with checked arithmetic (`GasOverflow` 402) and one `GasMeter::charge` call
(`OutOfGas` 400).

**Order:** `vm-exec-core::step` charges opcode + predecode together before
executing the instruction. The executor does not charge syscall costs.
Inside `ecall`, the handler follows this order (production storage/context/log
adapters remain unimplemented; `TestSyscallHandler` implements `READ_CONTEXT`):

1. validate the ID (`IllegalSyscall` 500) and arity (`501`);
2. validate arguments, pointer/length shape and the **full declared** readable/
   writable buffer ranges and required capacity (`501`), even for short results;
3. charge the schedule cost using **declared** input/output lengths (worst
   case), before host lookup or any effect; no refunds in v1 (CONVENTIONS §15,
   abi-and-lifecycle §14). Warm/cold classification is supplied by the host
   trace, not inferred by an uncharged value lookup;
4. perform the host lookup/write/emit/storage mutation; reject an oversized
   result before writing beyond the declared output buffer;
5. return the result count.

Handlers must not emit logs or mutate storage before step 3 succeeds.

| ID | Cost entry | `input_bytes` | `output_bytes` | Warm/cold |
|---|---|---|---|---|
| 1 `GAS_LEFT` | `gas_left` | 0 | 0 | — |
| 2 `READ_CONTEXT` | `read_context` | 0 | declared `out_len` (rate is zero) | — |
| 3 `STORAGE_READ` | `storage_read_warm` / `storage_read_cold` | declared `key_len` (rate is zero) | declared `out_len`, including absent/short values | host warm set |
| 4 `STORAGE_WRITE` | `storage_write` | `val_len` | 0 | — |
| 5 `STORAGE_SCAN_RANGE` | `storage_scan_range` | declared `prefix_len` | declared `out_len` | — |
| 6 `EMIT_LOG` | `emit_log` | declared topic bytes (mapping gap in §4.6) | declared `data_len` (output-rate column is a pricing label, not a guest write) | — |

`storage_read` is the only warm/cold-dependent entry; `gas_cost_name_v1(STORAGE_READ)`
returns `None` (ashen parity) and handlers pick the entry via
`vm_syscalls::storage_read_cost_name(warm)`.

**`STORAGE_WRITE` charging note (v1 default):** `CONVENTIONS.md` §7 says
"charged on written value length", so `input_bytes = val_len` and the key bytes
are covered only by the base entry. Whether key length should also contribute
to per-32B input is recorded as an open question (§8); changing it is a gas
schedule change.

### 3.4 J.12 argument and cumulative-log caps

Syscall adapters validate these caps before any host effect or host-side grow;
cap violations return `BadSyscallArgument` (501). Pointers/ranges are then
checked in the mapped guest regions as specified in §3. The constants are
compiled into `vm-spec::limits`:

| Input / event property | Cap |
| --- | ---: |
| `READ_STORAGE` / `STORAGE_EXISTS` key bytes | 1024 |
| `STORAGE_WRITE` value bytes | 64 KiB |
| `STORAGE_SCAN_RANGE` declared output bytes | 64 KiB |
| `EMIT_LOG` topics per event | 4 |
| `EMIT_LOG` bytes per topic | 32 |
| Encoded `EMIT_LOG` topics blob | 148 bytes = `4 + 4 × (4 + 32)` |
| `EMIT_LOG` opaque data bytes per event | 64 KiB |
| Cumulative topics-blob + data bytes across one call | 64 KiB |

The topics blob retains §4.6's exact-consumption encoding: `u32 count`, then
count entries of `u32 len + len opaque bytes`; count above 4, a topic length
above 32, a blob over 148 bytes, truncation or trailing bytes reject with 501.
`vm_syscalls::validate_log_topics_blob` checks that format without allocating.

The adapter owns a single `vm_syscalls::CumulativeLogBudget` starting at zero
per contract call. `account_log(topics_len, data_len)` checks the per-event caps
and checked running sum before any gas charge, guest write or host effect; a
failure does not change the budget. There are no log-budget refunds in v1.
These helpers establish bounds; they do not claim that concrete storage,
scanning or production NEAR logging adapters are already implemented.

## 4. Per-syscall specification

### 4.1 ID 1 — `GAS_LEFT` (arity 0, cost `gas_left`)

- Args: none.
- Result: remaining **VM** gas (`GasMeter::remaining()`) **after** charging this
  syscall. This is `gas-v1` abstract cycles, not NEAR wasm gas (the outer
  budget is NEAR's `finite-wasm` accounting; `docs/design/architecture.md` §5).
- Errors: `OutOfGas` if the charge itself fails.

### 4.2 ID 2 — `READ_CONTEXT` (arity 2, cost `read_context`)

- Args: `a0 = out_ptr`, `a1 = out_len`.
- Output: Borsh-compatible `ReadContextV1` bytes (`vm_types::ReadContextV1`,
  `docs/design/bytecode-v1.md` §6.8), little-endian:

  | Order | Field | Encoding | Bytes |
  |---|---|---|---|
  | 1 | `version` | `u8` = 1 | 1 |
  | 2 | `predecessor_account_id` | `u32` LE len + ASCII bytes (len <= 64) | 4 + pred |
  | 3 | `sender_account_id` | `u32` LE len + ASCII bytes (len <= 64) | 4 + sender |
  | 4 | `attached_deposit` | `u128` LE (yoctoNEAR) | 16 |
  | 5 | `block_height` | `u64` LE | 8 |
  | 6 | `block_timestamp` | `u64` LE (ns since Unix epoch) | 8 |

  Total `1 + 4+pred + 4+sender + 16 + 8 + 8 <= 169`
  (`vm_types::READ_CONTEXT_BORSH_MAX_LEN`); no trailing padding. Account ids
  follow NEAR rules (`vm_types::AccountIdV1`: length 2..=64, `a-z0-9._-`,
  first/last alphanumeric).
- Result: number of bytes written.
- Errors: `501` if `out_len < encoded_len` (nothing written); `600`
  `ContextFault` if the host cannot produce/encode the context.
- Gas: `output_bytes = out_len` (declared capacity; rate is zero).

### 4.3 ID 3 — `STORAGE_READ` (arity 4, cost `storage_read_warm`/`storage_read_cold`)

- Args: `a0 = key_ptr`, `a1 = key_len`, `a2 = out_ptr`, `a3 = out_len`.
- Key: `key_len` opaque bytes from guest memory.
- Semantics: look up `key` in host storage. Absent → **nothing written**,
  result `0` (no `501` even if `out_len == 0`). Present with value length `n`:
  if `n > out_len` → `501` (no truncation, nothing written); else copy the `n`
  value bytes to `out_ptr` and return `n`.
- Warm/cold: the handler decides with its deterministic warm set (§6). A key
  touched by `STORAGE_READ`, `STORAGE_WRITE` or `STORAGE_SCAN_RANGE` in this
  call becomes warm; the first touch is cold. The schedule entry selected is
  `storage_read_cold` for a cold key and `storage_read_warm` for a warm one.
- Errors: `501` bad pointer/length or undersized buffer; `601` host storage
  failure.
- Gas: `input_bytes = key_len`, `output_bytes = out_len` (declared lengths,
  even for absent/short values; no refunds).

### 4.4 ID 4 — `STORAGE_WRITE` (arity 4, cost `storage_write`)

- Args: `a0 = key_ptr`, `a1 = key_len`, `a2 = val_ptr`, `a3 = val_len`.
- Semantics: write `key -> value` (opaque byte strings). **`val_len == 0`
  writes an empty value, not deletion** (CONVENTIONS §15; abi-and-lifecycle
  §9). No `storage_remove` in v1. Writes are visible to later
  `STORAGE_READ`/`STORAGE_SCAN_RANGE` calls in the same run (host storage is
  the single mutable host state). On trap/out-of-gas NEAR reverts all writes
  atomically.
- Result: `0`.
- Errors: `501` bad pointer/length; `601` host storage failure.
- Gas: `input_bytes = val_len` (CONVENTIONS §7 "charged on written value
  length"), `output_bytes = 0`. The key becomes part of the warm set.

### 4.5 ID 5 — `STORAGE_SCAN_RANGE` (arity 4, cost `storage_scan_range`)

- Args: `a0 = prefix_ptr`, `a1 = prefix_len`, `a2 = out_ptr`, `a3 = out_len`.
- Semantics: return every storage entry whose key starts with the `prefix_len`
  bytes at `prefix_ptr`. Order is **strictly byte-lexicographic ascending on
  key** (the NEAR storage key order, `docs/design/architecture.md` §5).
  An empty prefix matches all entries.
- Output encoding (all little-endian):

  ```text
  u32 entry_count                   // number of matching entries
  repeated entry_count times:
    u32 key_len, u32 value_len, key[key_len] bytes, value[value_len] bytes
  ```

- **All-or-nothing:** if the total encoded length exceeds `out_len`, the
  handler returns `501` and writes nothing. (There is no cursor/resume argument
  in v1; callers size the buffer and re-scan to resume from a later key only
  by using a longer prefix or larger buffer — resumption is post-v1.)
- Result: total bytes written (= encoded length).
- Errors: `501` bad pointer/length/undersized buffer; `601` storage fault;
  `603` `UnsupportedHostOperation` if the adapter has no prefix-scan strategy
  configured.
- Gas: `input_bytes = prefix_len`, `output_bytes = out_len` (declared
  lengths); charge before scanning, no refunds for fewer results. Enumeration
  must stop once overflow of the declared capacity is known, not scan an
  unbounded result set first.

### 4.6 ID 6 — `EMIT_LOG` (arity 4, cost `emit_log`)

- Args: `a0 = topics_ptr`, `a1 = topics_len`, `a2 = data_ptr`, `a3 = data_len`.
- `topics` is a byte blob with this fixed layout (little-endian):

  ```text
  u32 topic_count
  repeated topic_count times: u32 len, topic[len] bytes
  ```

  A blob whose header/lengths do not exactly consume `topics_len` is malformed
  → `501`. `data` is opaque bytes.
- Semantics: append one ordered log event `(topics: Vec<Vec<u8>>, data: bytes)`
  to the host's observable log output for this call. Logs are observable
  output of the run (included in the conformance state hash, `ashen:
  crates/vm-conformance/src/corpus.rs` analogue); on trap/out-of-gas the host
  discards them (NEAR reverts).
- Result: `0`.
- Errors: `501` bad pointer/length, malformed topics blob, or
  `topics_len + data_len > ResourceLimits::max_log_bytes_per_call` (default
  64 KiB, `vm_spec::limits::MAX_LOG_BYTES_PER_CALL_V1`); `502`/`600` host log
  failure.
- Gas: the compiled schedule uses separate topic/data pricing columns:
  `per_32b_input = 20` for topic bytes and `per_32b_output = 4` for declared
  `data_len` (a pricing label, not an output buffer). The exact topic-byte
  mapping remains unresolved: the blob above is length-prefixed, whereas
  gas-v1 assumes 32-byte topics (`topics * 20`). Do not implement a handler
  until the canonical topic representation and charge mapping agree.

## 5. Deliberately absent from v1

- **No `call` / `static_call` / `return` / `promise`.** NEAR has no synchronous
  cross-contract calls; promises are asynchronous (`docs/research/near-constraints.md`),
  MIR v1 has no async/coroutines and no cross-contract surface
  (`docs/design/architecture.md` §4; Q8).
- **No precompiles** (`keccak256`, `sha2_256`, `blake3`, `verify_sig`, ...):
  ashen has them; v1 does not (`docs/design/ashen-alignment.md` §4). They
  enlarge the TCB/gas surface and are post-v1.
- **No input syscall** (see §1): arguments come from the single wasm entry
  selector + argument bytes marshalled before the run.
- **No randomness / clock / `block_hash` / `balance_of` / `gas_limit` /
  `create` / access-list / prefetch syscalls.** Metadata a contract needs is in
  `READ_CONTEXT`; anything nondeterministic (beacon, wall clock) is excluded
  from v1 rather than exposed as a syscall that could diverge between replayers
  (`docs/design/ashen-alignment.md` §4).
- **No `storage_remove` in v1**: `STORAGE_WRITE` with `val_len == 0`
  stores an empty value; it does not delete.
- **No async/continuations**: `ecall` is synchronous; the handler must not
  reenter the interpreter or call back into another contract.

## 6. Determinism notes

- **Warm/cold** is decided by the handler from **access history within the
  current interpreter call**: the warm set starts empty; any syscall that
  touches a key (read, write, or a matching entry in a prefix scan) warms it;
  the first touch is cold. The set is not derived from wall-clock, memory
  addresses, or any nondeterministic input. The VM itself does not store the
  warm set.
  - Open adapter question: NEAR's runtime meters its own storage operations and
    may keep storage caches across calls. The NEAR adapter must choose
    warm/cold from its own per-call trace (matching this definition) rather
    than from NEAR internal cache state if those differ, so that VM gas is a
    function of the call's own syscall trace only. Verify NEAR's exact storage
    gas model (cold/warm distinction and whether `storage_get_range` /
    repeated reads are metered differently) against nearcore / near-sdk docs
    for the pinned protocol version.
- **Byte ordering** is NEAR's lexicographic key order for scans.
- **No floats** anywhere in the ABI (no NaN/rounding questions); all counts and
  results are integers zero-extended to 64 bits.
- **Host trace**: the observable event sequence (ordered syscall requests +
  results, logs, storage writes, return bytes) is what the Phase 2 theorem
  quantifies over (`docs/design/trust-model.md` §4.1); syscall arguments and
  output bytes are the trace events.
- **No `u128` return values**: `attached_deposit` is carried as 16 Borsh bytes
  inside `READ_CONTEXT`, not as a slot.

## 7. NEAR host-adapter mapping

The ABI is host-agnostic; the NEAR adapter is a thin shim behind
`SyscallHandler`. Names below are near-sdk/nearcore host-function names — **to
be verified against the near-sdk docs/source for the pinned protocol**
(`docs/research/near-constraints.md`, 88 / nearcore 2.14.0).

| VM syscall | NEAR host surface (verify names) | Adapter notes |
|---|---|---|
| `GAS_LEFT` (1) | interpreter's `vm_gas::GasMeter::remaining()` | VM gas, not NEAR gas. Observed `env::used_gas()` / `gas_burnt` are diagnostics only, never inputs to VM budget derivation (§3; abi-and-lifecycle §7.4). |
| `READ_CONTEXT` (2) | `env::predecessor_account_id()`, `env::signer_account_id()`, `env::attached_deposit()`, `env::block_height()`, `env::block_timestamp()` | Encode with `ReadContextV1::encode_borsh`. `current_account_id`, `block_hash` are not in `ReadContextV1` v1. Account ids must pass `AccountIdV1` validation (else `600`). |
| `STORAGE_READ` (3) | `env::storage_read(key)` (returns `Option<Vec<u8>>`), optionally `env::storage_has_key(key)` | Absent → result 0. Adapter's warm set decides `storage_read_warm`/`storage_read_cold`. Near-sdk's `storage_read` returns the whole value; `storage_get_range` (if present in the pinned near-sdk) can bound reads to `out_len` — verify its existence, argument order and bounds. |
| `STORAGE_WRITE` (4) | `env::storage_write(key, value)` | Empty value remains a value; no `storage_remove` mapping in v1 (CONVENTIONS §15). |
| `STORAGE_SCAN_RANGE` (5) | **No native prefix-scan host function.** | Adapter strategy required; see below. If not configured → `603`. |
| `EMIT_LOG` (6) | `env::log_str(&str)` / `env::log_utf8` / `log_binary` (verify which exist on the pinned near-sdk) | Emit the canonical encoding of `(topics_blob, data)` as one byte string. NEAR's `log_utf8` requires valid UTF-8; define a deterministic fallback encoding (e.g. hex/base64 framing) in the adapter so arbitrary bytes log identically on every replay. Enforce `max_log_bytes_per_call`. |

### Prefix scan on NEAR — open adapter decision

NEAR's storage API is a key-value map with `storage_read`/`storage_write`/
`storage_remove`/`storage_has_key`; it exposes **no key iteration / prefix
scan** host function. Two adapter approaches are on the table and neither is
committed in v1:

1. **Prefix registry / ordered index in contract storage.** The adapter keeps
   a secondary index of keys (e.g. one append-only, sorted, length-prefixed key
   list or sharded buckets) maintained by `STORAGE_WRITE` under a
   reserved key namespace not visible to the guest. A scan reads the index
   (bounded chunks via `storage_get_range` if available, else whole-value
   `storage_read` with size caps) and filters by prefix, then reads matching
   values. Costs: extra writes on every `STORAGE_WRITE`, index read cost on
   every scan, and a reserved-namespace convention that must be documented and
   versioned.
2. **Bounded key iteration via range reads.** If the pinned near-sdk exposes
   `storage_get_range(key, start, len)` (a byte-range read of one value's
   contents — **verify this exists and its exact signature/limits**), a sorted
   key index stored as one value can be walked in bounded chunks without
   reading it whole. Without such a host function the index must be read
   whole, capped by the adapter's size/gas budget.

**Open questions / to verify against near-sdk docs:**
- Does the pinned NEAR/near-sdk version expose `storage_get_range` at all,
  and with what `start`/`len` bounds and gas metering?
- Which index encoding (sorted key list vs shard buckets) fits the 128 MiB
  memory / storage-size and gas budget; how is index maintenance charged —
  `STORAGE_WRITE`'s schedule entry must cover it or the VM gas undercharges.
- Default for an adapter without a scan strategy: return
  `UnsupportedHostOperation` (603), which is legal for a host that does not
  implement the syscall. Whether v1 production supports prefix scan at all is
  an adapter/product decision.

## 8. Open questions

- `STORAGE_WRITE` per-32B input: value length only (current, per
  `CONVENTIONS.md` §7) vs `key_len + val_len`.
- Prefix-scan adapter strategy and whether scan is supported in v1 production.
- Storage warmth is settled: the adapter set starts empty every call (§6),
  independent of NEAR caches; it must not persist between calls.
- Whether `EMIT_LOG`'s nested topic list is needed by any MIR `report` lowering
  or whether a single data blob would suffice (the blob encoding is already
  extensible via `topic_count`).
