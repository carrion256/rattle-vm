# Syscall ABI v1 — host boundary

**Status:** design, frozen for the v1 skeleton. Conforms to
`docs/design/CONVENTIONS.md` §7–§8 and `docs/design/bytecode-v1.md` §6.7.
Numeric IDs and arities are owned by `crates/vm-spec/src/syscalls.rs`; the
trait and helpers are in `crates/vm-syscalls/src/lib.rs`; this document owns the
**byte encodings, semantics, gas-charging order and host-adapter mapping**.

Evidence cited inline:
- `ashen: crates/vm-syscalls/src/lib.rs` (`SyscallHandler::ecall`,
  `gas_cost_name_v1`, the `STORAGE_READ` warm/cold note)
- `vm_spec::syscalls::v1` (IDs 1..=11, arities, `Sequence` of names)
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
  with `code`, which may be `4xx` (gas/schedule failures from the charging
  helpers: 400/401/402) or `5xx`/`6xx` (syscall/host faults), and the host
  reverts the whole call atomically (`docs/design/architecture.md` §6).
- **Single-threaded, synchronous, no reentrancy.** `ecall` runs to completion
  before the next instruction; there is no NEAR `call`/`static_call`/`return`/
  `promise`/`async` surface (`CONVENTIONS.md` §7, §13;
  `docs/design/ashen-alignment.md` §4). `KERNEL_CALL` (ID 8) stays inside the
  same VM call: it queues a child interpreter frame for the outer explicit
  frame scheduler and creates no NEAR receipt. `KECCAK256` (ID 9),
  `ECRECOVER` (ID 10), and `MULDIV256` (ID 11) are bounded read-only compute
  precompiles with no storage or log host effects. No threads, no shared state
  but host storage, one call at a time.
- **No input syscall: raw-bytes entry ABI.** The host delivers call input
  before execution through the contract's single wasm entry (`selector +
  argument bytes`, `CONVENTIONS.md` §14, `docs/design/architecture.md` §5):
  the adapter selects an `EXPORTS` entry, copies the raw `args` bytes into a
  guest **Heap** slice at `Heap.base`, and enters the entry point with the two
  scalar parameters `(input_ptr, input_len)` (zero-extended `u32` slots). The
  host **does not decode** argument bytes into typed Bool/Enum/Record locals
  (no CVE host marshaler), so no untrusted bytes can construct an invalid
  aggregate before instruction 0 and malformed-input handling stays in
  verified MIR. There is no `input` host call. Time, block metadata, deposit
  and account ids are only reachable via `READ_CONTEXT`. Variable-length
  output uses the entry return convention: the depth-0 `RETURN` slot is a
  packed `(out_ptr, out_len)` descriptor (`out_ptr` in bits 0..=31,
  `out_len` in bits 32..=63) pointing to readable guest bytes; the host copies
  exactly `out_len` bytes to NEAR `value_return` (see
  `docs/design/abi-and-lifecycle.md` §5 and `docs/design/bytecode-v1.md`
  §3.9).

### Error statuses

| Code | Name | When |
|---|---|---|
| 400 | `OutOfGas` | Gas meter exhausted while charging a syscall (or the opcode charge in `step`) |
| 401 | `GasScheduleMismatch` | No schedule entry for an ID (`schedule.syscall(id)` is `None`) |
| 402 | `GasOverflow` | Checked gas arithmetic overflowed (sane limits make this unreachable) |
| 500 | `IllegalSyscall` | ID 0, 12..=63 (unassigned), or >= 64 (reserved) |
| 501 | `BadSyscallArgument` | Pointer/length does not fit `u32`, out of region/out of bounds/null page, wrong permission, output buffer too small, malformed topics blob, unknown `READ_CONTEXT` mask bit, storage key/value/IO cap exceeded, log over `max_log_bytes_per_call`, `KECCAK256` input over `MAX_PRECOMPILE_INPUT_BYTES_V1`, `ECRECOVER` input length `!= 128`, `MULDIV256` input length `!= 96` or `round_up` not in `{0, 1}` |
| 502 | `HostError` | Host returned an error not attributable to the guest argument; status passed through in 5xx/6xx |
| 503 | `ReadOnlyMode` | Mutating syscall (`STORAGE_WRITE`, `STORAGE_REMOVE`) attempted from the `view` entry point |
| 600 | `ContextFault` | Host context unavailable or failed to encode (`READ_CONTEXT`, selected account id empty / call-only field in view mode) |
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
  fully inside one readable guest region for inputs (`ReadOnly`, `Heap`, or
  `StorageStack` for guest `WithStorage` blocks) and inside writable guest
  memory (`Heap` or `StorageStack`) for outputs. VM frame `Stack` is **never**
  guest-addressable through a syscall: inputs reject it and outputs reject it
  with `501`, so `Unproven` bytecode cannot read caller locals or corrupt them
  via `STORAGE_READ` or `READ_CONTEXT`. A zero-length `(ptr, 0)` argument is
  valid only when `ptr == 0` or `ptr` lies inside a mapped region of the
  appropriate class (readable for inputs, `Heap`/`StorageStack` for outputs);
  any other pointer — including an unmapped or wrong-region address — is `501`.
  Any nonzero memory fault (out-of-region, out-of-bounds, wrong
  region/permission) maps to `501`.
- `(out_ptr, out_len)` output buffers are caller-supplied. For handlers that
  trap on undersized output (`READ_CONTEXT`), if the result bytes do not fit
  `out_len` the handler returns `501` and writes nothing. `STORAGE_READ`
  returns a packed found/actual-length descriptor instead of trapping (§4.3),
  so a caller can size the buffer without a worst-case 64 KiB allocation.
  `STORAGE_SCAN_RANGE` is unsupported in v1 NEAR (§4.5).
- **Warm/dirty page overlay for syscalls.** Input buffers are read after the
  step-3 gas charge and mark only the pages actually read warm
  (`vm_syscalls::mark_guest_read_pages`). Output buffers are written after the
  charge and mark only `[out_ptr, out_ptr + actual_written)` (the bytes actually
  copied, e.g. `n` for a short read or `encoded_len` for `READ_CONTEXT`, never
  the full declared `out_len`) warm **and** dirty via
  `vm_syscalls::write_guest_bytes`. A failed charge or 501 flips no bits.
  Syscall buffer accesses do not add `LOAD`/`STORE` opcode or page-overlay
  charges on top of the declared-byte syscall price (`docs/design/gas-v1.md`
  §3.2).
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
adapters remain unimplemented; `TestSyscallHandler` deterministic mode serves
an in-memory KV store, encodes `READ_CONTEXT`, warms keys, and records log data
payloads):

1. validate the ID (`IllegalSyscall` 500) and arity (`501`);
2. **static validation only** (no host lookup): validate argument shape,
   pointer/length ranges, region/permission, zero-length pointer rule, empty-key
   rule, declared length caps, `READ_CONTEXT` mask bits, and the topics-blob
   format/count; check cumulative log/storage-I/O budget availability without
   mutating it (`check_log` / `check_io`). Static violations are 501 here;
3. charge the schedule cost using **declared** input/output lengths (worst
   case, including the storage value/eviction bounds) before any host lookup,
   budget commit, guest write or host effect; no refunds in v1 (CONVENTIONS §15,
   abi-and-lifecycle §14). Charge failures are 400/401/402 with budgets, memory
   and host state untouched. Warm/cold classification comes from the host's own
   trace/warm set, never from an uncharged value lookup;
4. **commit** cumulative budgets (`commit_log` / `commit_io`) after step 3
   succeeds, then perform the host lookup/encode/effect. A dynamic result that
   is too large for the declared output (e.g. `READ_CONTEXT` `encoded_len >
   out_len`) returns 501 with nothing written **after** the charge; therefore
   insufficient gas on such a call traps 400 before the 501. Write only actual
   result bytes and mark only `[out_ptr, out_ptr + actual_written)` warm/dirty;
   `STORAGE_READ` never traps on undersize — it returns its descriptor (§4.3);
5. return the result slot.

Handlers must not emit logs, write guest memory, commit budgets or mutate
storage before step 3 succeeds. Static 501s are decided before any guest-memory
write or log/host mutation.

| ID | Cost entry | `input_bytes` | `output_bytes` | Warm/cold |
|---|---|---|---|---|
| 1 `GAS_LEFT` | `gas_left` | 0 | 0 | — |
| 2 `READ_CONTEXT` | `read_context` | 0 | declared `out_len` (rate is zero; capped at 1024) | — |
| 3 `STORAGE_READ` | `storage_read_warm` / `storage_read_cold` | declared `key_len` (per-32B input rate) | declared `out_len` + worst-case full-value bound `limits.max_storage_value_bytes` (whole-key NEAR read) | host warm set |
| 4 `STORAGE_WRITE` | `storage_write` | declared `key_len + val_len` + worst-case evicted bound `limits.max_storage_value_bytes` | 0 | — |
| 7 `STORAGE_REMOVE` | `storage_remove` | declared `key_len` (per-32B input rate) | 0 | — |
| 5 `STORAGE_SCAN_RANGE` | — (unsupported in v1; 603) | — | — | — |
| 6 `EMIT_LOG` | `emit_log` | `topic_count * 32` (validated topic count, one 32-byte word per topic; empty/zero topics = 0) | declared `data_len` (output-rate column is a pricing label, not a guest write) | — |
| 8 `KERNEL_CALL` | `kernel_call` | declared `req_len` (44B header + input) | declared `out_len` | — |
| 9 `KECCAK256` | `keccak256` | declared `in_len` (capped at `MAX_PRECOMPILE_INPUT_BYTES_V1` = 16 KiB) | fixed 32 bytes (rate is zero) | — |
| 10 `ECRECOVER` | `ecrecover` | fixed 128 bytes (4 × 32B EVM input words) | fixed 32 bytes (rate is zero) | — |
| 11 `MULDIV256` | `muldiv256` | fixed 96 bytes (3 × 32B BE input words: `a\|\|y\|\|d`) | fixed 32 bytes (rate is zero; written on status `0` only) | — |

`storage_read` is the only warm/cold-dependent entry; `gas_cost_name_v1(STORAGE_READ)`
returns `None` (ashen parity) and handlers pick the entry via
`vm_syscalls::storage_read_cost_name(warm)`. `gas_cost_name_v1(STORAGE_SCAN_RANGE)`
also returns `None`: v1 has no schedule entry for it.

**`STORAGE_WRITE`/`STORAGE_READ` worst-case charging:** NEAR's `storage_write`
evicts and copies the prior value, charging `storage_write_evicted_byte *
old_len` plus trie-node touches, and protocol 88's whole-key `storage_read` pulls
the full value before returning it. Pricing only `val_len`/`out_len` would
violate `outer(s) <= k * vm(s)`. The handler therefore passes
`vm_syscalls::storage_write_charge_bytes(key_len, val_len, &limits)` (`key_len +
val_len + worst-case prior value`) and `vm_syscalls::storage_read_charge_bytes(out_len,
&limits)` (`out_len + worst-case value`) as the declared byte counts (with
`key_len` also passed as `input_bytes` for `STORAGE_READ`); this is
deterministic, guest-independent, and bounded by
`ResourceLimits::max_storage_value_bytes`. Key bytes are declared input, not
free.

### 3.4 J.12 argument and cumulative-log caps

Syscall adapters validate these caps before any host effect or host-side grow;
cap violations return `BadSyscallArgument` (501). Pointers/ranges are then
checked in the mapped guest regions as specified in §3. The constants are
compiled into `vm-spec::limits`:

| Input / event property | Cap |
| --- | ---: |
| `STORAGE_READ` / `STORAGE_WRITE` / `STORAGE_REMOVE` key bytes | 1..=1024 (empty key rejected) |
| `STORAGE_SCAN_RANGE` prefix bytes (if ever implemented; v1 returns 603) | 1024 |
| `STORAGE_READ` declared `out_len` | 64 KiB (`MAX_STORAGE_READ_OUT_BYTES_V1`) |
| `STORAGE_WRITE` value bytes | 64 KiB |
| `STORAGE_SCAN_RANGE` declared output bytes (if ever implemented) | 64 KiB |
| `READ_CONTEXT` declared `out_len` | 1024 bytes (`MAX_READ_CONTEXT_OUT_BYTES_V1`) |
| `EMIT_LOG` topics per event | 4 |
| `EMIT_LOG` bytes per topic | 32 |
| Encoded `EMIT_LOG` topics blob | 148 bytes = `4 + 4 × (4 + 32)`; 0 bytes = zero topics |
| `EMIT_LOG` opaque data bytes per event | 64 KiB |
| Cumulative topics-blob + data bytes across one call | 64 KiB (`MAX_LOG_BYTES_PER_CALL_V1`) |
| Cumulative storage I/O bytes across one call | 2 MiB (`MAX_STORAGE_IO_BYTES_PER_CALL_V1`, below NEAR's 4 MB receipt proof limit) |
| `KECCAK256` input bytes | 16 KiB (`MAX_PRECOMPILE_INPUT_BYTES_V1`) |
| `ECRECOVER` input bytes | exactly 128 bytes (`ECRECOVER_INPUT_BYTES_V1`) |
| `MULDIV256` input bytes | exactly 96 bytes (`MULDIV256_INPUT_BYTES_V1`) |

The topics blob retains §4.6's exact-consumption encoding for nonempty blobs:
`u32 count`, then count entries of `u32 len + len opaque bytes`; count above 4,
a topic length above 32, a blob over 148 bytes, truncation or trailing bytes
reject with 501. An empty blob (`topics_len == 0`) is valid zero topics, so
MIR `report(ptr, len)` lowers to `EMIT_LOG(0, 0, ptr, len)` without a dummy
static. `vm_syscalls::validate_log_topics_blob_count` checks the format and
returns the count without allocating.

The adapter owns a single `vm_syscalls::CumulativeLogBudget` starting at zero
per contract call. Its two-phase API enforces step ordering: `check_log(topics_len,
data_len)` checks the per-event caps and checked running sum (`topics_len +
data_len`, checked `u64` addition) in step 2 without mutating; `commit_log`
adds the running sum only after the step-3 gas charge succeeds. A failed check
or failed charge leaves the budget unchanged; there are no log-budget refunds
in v1.

It also owns a `vm_syscalls::CumulativeStorageIoBudget` (same two-phase
`check_io` / `commit_io` ordering) accounting declared upper-bound bytes
read/written per call — key bytes plus value/eviction/output bytes and any
(if ever implemented) scan output — and rejecting the next syscall with 501
once the cap would be crossed; this keeps the receipt below NEAR protocol 88's
non-gas 4,000,000-byte `RecordedStorageExceeded` limit (4.5 MB in nearcore
2.15 / protocol 89). The length caps above also bound worst-case evicted-value
gas and value-read work. These helpers establish bounds; concrete storage or
production NEAR logging adapters are still unimplemented, and
`STORAGE_SCAN_RANGE` is deferred on NEAR in v1.

## 4. Per-syscall specification

### 4.1 ID 1 — `GAS_LEFT` (arity 0, cost `gas_left`)

- Args: none.
- Result: remaining **VM** gas (`GasMeter::remaining()`) **after** charging this
  syscall. This is `gas-v1` abstract cycles, not NEAR wasm gas (the outer
  budget is NEAR's `finite-wasm` accounting; `docs/design/architecture.md` §5).
- Errors: `OutOfGas` if the charge itself fails.

### 4.2 ID 2 — `READ_CONTEXT` (arity 3, cost `read_context`)

- Args: `a0 = field_mask` (`u64`), `a1 = out_ptr`, `a2 = out_len`.
- Output: field-selective `ReadContextV1` bytes (`vm_types::ReadContextV1`,
  `docs/design/bytecode-v1.md` §6.8), little-endian:

  ```text
  u8  version = 1
  u32 field_mask                    // echoed request mask
  for each selected field bit, in ascending bit order:
    predecessor/signer/current_account_id: u32 len + bytes (len <= 64)
    attached_deposit / account_balance:    u128 LE, 16 bytes
    block_height / block_timestamp / block_index / epoch_height / storage_usage:
                                           u64 LE, 8 bytes
    random_seed:                           32 bytes
  ```

  Mask bits (`vm_types::READ_CONTEXT_FIELD_*`): predecessor (`env::predecessor_account_id`,
  immediate caller), signer (`env::signer_account_id`, original transaction
  signer — **not** the same as predecessor, and not an EVM-style `msg.sender`),
  attached_deposit, block_height, block_timestamp, block_index, epoch_height,
  random_seed, current_account, storage_usage, account_balance; unknown bits →
  `501`. Predecessor, signer and attached_deposit are marked call-only
  (`READ_CONTEXT_FIELDS_CALL_ONLY_V1`). Account ids are host-authenticated by
  NEAR: the live adapter enforces only the v1 length bound (`1..=64` bytes,
  `AccountIdV1::from_host_bytes`) and does not re-run the legacy charset regex,
  so a future NEAR account-syntax extension cannot brick callers; strict
  `AccountIdV1::from_bytes` regex validation remains for off-chain test
  harnesses. `attached_deposit`/`account_balance` are u128 yoctoNEAR: MIR v1
  has no 128-bit type or opcode, so guests decode the 16 little-endian bytes as
  two `u64` limbs (`U128 { lo, hi }`, checked-limb prelude; see
  `examples/high-assurance-value-logic`).
- Semantics: the adapter calls **only** NEAR host imports for selected fields.
  This avoids `ProhibitedInView` (predecessor/signer/attached_deposit panic or
  are call-only in view calls): in `view` mode
  `READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1` excludes predecessor, signer and
  attached_deposit; requesting a call-only bit in view mode returns
  `ContextFault` (600) rather than panicking the host. nearcore 2.14.0 has no
  `block_hash` import (so `current_account_id` is present but `block_hash` is
  not part of v1).
- Result: number of bytes written.
- Errors: static `501` before charge for unknown mask bit, `out_len >
  MAX_READ_CONTEXT_OUT_BYTES_V1`, or bad output pointer/capacity; after the
  charge, `501` if `out_len < encoded_len` (nothing written) and `600`
  `ContextFault` if the host cannot produce/encode the context or a selected
  account field is empty/call-only in view mode. Because encoding needs host
  context imports, `out_len < encoded_len` is decided in step 4 (after charge),
  so insufficient gas traps 400 before 501.
- Gas: `output_bytes = out_len` (declared capacity; rate is zero).

### 4.3 ID 3 — `STORAGE_READ` (arity 4, cost `storage_read_warm`/`storage_read_cold`)

- Args: `a0 = key_ptr`, `a1 = key_len`, `a2 = out_ptr`, `a3 = out_len`.
- Key: `key_len` opaque bytes from guest memory, `1..=1024`; an empty key is
  `501`.
- Result descriptor (all `STORAGE_READ` successes): `u64` with bit 63 =
  `found` and bits 0..=31 = actual value length `n` (bits 32..=62 zero).
  Absent → `0`. Present empty value → `1 << 63`. `vm_syscalls::storage_read_result`
  / `decode_storage_read_result` provide the encoding.
- Semantics: look up `key` in host storage. Absent → **nothing written**,
  result `0` (valid even with `out_len == 0`). Present with value length `n`:
  if `n > out_len`, write nothing and return the found/length descriptor — **no
  `501`, no truncation** — so a caller can probe the exact length without
  allocating a worst-case 64 KiB buffer and retry with an exact-size buffer;
  if `n <= out_len`, copy the `n` value bytes to `out_ptr` and return the
  descriptor.
- Warm/cold: the handler decides with its deterministic warm set (§6). A key
  with a present value touched by `STORAGE_READ` or `STORAGE_WRITE` becomes
  warm (a write creates/updates the value; `STORAGE_SCAN_RANGE` entries if
  implemented warm matching keys); the first touch is cold. **Absent reads do
  not insert into the warm set**: repeated reads of absent keys remain cold,
  preventing 1 KiB-key warm-set flooding in the WASM heap. `STORAGE_REMOVE`
  drops the key from the warm set. The schedule entry selected is
  `storage_read_cold` for a cold key and `storage_read_warm` for a warm one.
- Errors: `501` bad pointer/length, empty key, `out_len` above 64 KiB, or
  cumulative storage-I/O cap; `601` host storage failure.
- Gas: `input_bytes = key_len`, `output_bytes =
  vm_syscalls::storage_read_charge_bytes(out_len, &limits) = out_len +
  limits.max_storage_value_bytes` (declared lengths plus worst-case whole-key
  value read bound; no refunds for absent/short/undersized values).

### 4.4 ID 4 — `STORAGE_WRITE` (arity 4, cost `storage_write`)

- Args: `a0 = key_ptr`, `a1 = key_len`, `a2 = val_ptr`, `a3 = val_len`.
- Semantics: write `key -> value` (opaque byte strings). `key_len` is
  `1..=1024` (empty key rejected 501); `val_len` is `0..=64 KiB`. **`val_len
  == 0` writes an empty value, not deletion** (use `STORAGE_REMOVE` to free
  the key; CONVENTIONS §15; abi-and-lifecycle §9). Writes are visible to later
  `STORAGE_READ` calls in the same run (host storage is the single mutable
  host state). On trap/out-of-gas NEAR reverts all writes atomically.
  **Read-only mode:** in `view` calls the handler returns `ReadOnlyMode` (503)
  before any charge or effect.
- Result: `0`.
- Errors: `501` bad pointer/length, empty/oversized key, oversized value, or
  cumulative storage-I/O cap; `503` in view mode; `601` host storage failure.
- Gas: `input_bytes = vm_syscalls::storage_write_charge_bytes(key_len, val_len,
  &limits) = key_len + val_len + limits.max_storage_value_bytes` (declared key
  + written value plus worst-case eviction of the prior value, covering NEAR's
  `storage_write_evicted_byte * old_len` plus trie touches), `output_bytes =
  0`. The key becomes part of the warm set.

### 4.5 ID 5 — `STORAGE_SCAN_RANGE` (arity 4, unsupported in v1 NEAR)

- **Deferred in v1.** The ID remains assigned in the frozen ABI table (arity 4,
  `(prefix_ptr, prefix_len, out_ptr, out_len)`), but the v1 NEAR adapter
  returns `UnsupportedHostOperation` (603) before any charge or host effect and
  `gas-v1` has **no schedule entry** for it (`gas_cost_name_v1` returns
  `None`). No secondary key index is maintained or shipped in v1: an index
  would add writes on every `STORAGE_WRITE`, unbounded index read cost, and a
  flat per-call base price cannot cover multi-key NEAR reads (an earlier draft
  priced a 1,400-entry scan at ~12 cycles/key).
- Abstract semantics (kept for ABI documentation/future hosts, not exercised
  on NEAR): return matching entries in strictly byte-lexicographic key order
  as `u32 entry_count` followed by `u32 key_len, u32 value_len, key, value`
  records; all-or-nothing against `out_len` (501 and nothing written on
  overflow); prefix cap 1024 bytes, output cap 64 KiB; any host implementing it
  must also strip the mandatory 33-byte `0x01 || program_id ||` prefix
  (`abi-and-lifecycle.md` §9, §7 below). A future implementation requires a
  new priced schedule (`gas-v2`) and a bounded scan strategy.

### 4.6 ID 6 — `EMIT_LOG` (arity 4, cost `emit_log`)

- Args: `a0 = topics_ptr`, `a1 = topics_len`, `a2 = data_ptr`, `a3 = data_len`.
- `topics` is a byte blob with this fixed layout (little-endian), or empty:

  ```text
  u32 topic_count
  repeated topic_count times: u32 len, topic[len] bytes
  ```

  **`topics_len == 0` is valid and denotes zero topics** (so MIR
  `report(ptr, len)` lowers to `EMIT_LOG(0, 0, ptr, len)` with no synthetic
  static). A nonempty blob whose header/lengths do not exactly consume
  `topics_len` is malformed → `501`. `data` is opaque bytes; `data_len <=
  64 KiB` and the checked sum `topics_len + data_len` must fit
  `ResourceLimits::max_log_bytes_per_call` (64 KiB default) and the per-call
  cumulative log budget.
- Semantics: append one ordered log event `(topics, data)` to the host's
  observable log output for this call. Logs are observable output of the run
  (included in the conformance state hash). **Buffering/atomicity:** NEAR keeps
  `log_utf8` output emitted before a trap in `ExecutionOutcome.logs`, so the
  NEAR adapter buffers encoded events in wasm memory (subject to
  `CumulativeLogBudget`) and calls `log_utf8` only immediately before a
  successful `value_return`; on trap/abort/out-of-gas buffered events are
  discarded and no `log_utf8` call is made. NEAR has no `log_binary`; arbitrary
  bytes are encoded into a canonical UTF-8-safe framing (e.g. `0x` hex) before
  `log_utf8`, so invalid UTF-8 can never trigger an uncatchable host `BadUtf8`
  trap.
- Result: `0`.
- Errors: `501` bad pointer/length, malformed nonempty topics blob, or checked
  `topics_len + data_len` over the per-event/per-call cap (default 64 KiB,
  `MAX_LOG_BYTES_PER_CALL_V1`); `502`/`600` host log failure.
- Gas: after `validate_log_topics_blob_count` validates the blob in step 2 and
  yields `topic_count` (0..=4), the handler passes
  `input_bytes = vm_syscalls::emit_log_topic_input_bytes(topic_count) =
  topic_count * 32` and `output_bytes = data_len`. Because
  `words32(topic_count * 32) == topic_count`, the compiled schedule charges
  exactly `topic_count * per_32b_input` (800 per topic in gas-v1) independent
  of the header/topic-length encoding, with an empty/zero-topic blob cost 0
  input words; this reconciles the length-prefixed blob with `gas-v1`'s
  32-byte-topic pricing without changing the schedule schema. `per_32b_output`
  prices the declared `data_len` (a pricing label, not an output buffer). The
  budget is checked in step 2 and committed only after the step-3 charge
  succeeds.

### 4.7 ID 7 — `STORAGE_REMOVE` (arity 2, cost `storage_remove`)

- Args: `a0 = key_ptr`, `a1 = key_len`.
- Semantics: delete `key` from guest storage; absent key is a no-op. Result
  `0`. `key_len` is `1..=1024` (empty key rejected 501). Prevents unbounded
  key accumulation (each trie key locks storage stake; empty values still occupy
  ~40 bytes), avoiding post-execution `LackBalanceForState` lockups. A present
  key removal drops it from the warm set (absent removal is a no-op and does not
  add it). Writes and removals are visible to later calls in the same run and
  revert atomically on trap. **Read-only mode:** `ReadOnlyMode` (503) before
  any charge/effect.
- Errors: `501` bad pointer/length, empty/oversized key, or cumulative I/O cap;
  `503` in view mode; `601` host storage failure.
- Gas: `input_bytes = key_len` (per-32B input rate), `output_bytes = 0`;
  `storage_remove` base covers trie work and the key cap bounds host work.

### 4.8 ID 8 — `KERNEL_CALL` (arity 4, cost `kernel_call`)

- Args: `a0 = req_ptr`, `a1 = req_len`, `a2 = out_ptr`, `a3 = out_len`.
- Request bytes: `kernel_hash[32] || selector u32 LE || flags u32 LE ||
  input_len u32 LE || input[input_len]`; `req_len == 44 + input_len`
  (`input_len <= MAX_CALL_ARGS_BYTES_V1`). `flags` bit 0 selects static mode;
  unknown flags reject 501. The kernel hash is a pinned canonical blake3
  commitment of an installed kernel `.rvm`; selectors resolve in that kernel's
  `EXPORTS` table and entrypoints use the raw `(input_ptr, input_len) -> u64`
  descriptor ABI.
- Semantics: synchronously execute the child kernel inside the **same VM call
  and same NEAR receipt** via the host's explicit kernel-frame stack (no wasm
  recursion, no receipt/promise). The child runs in its own storage namespace
  and capability scope; its buffered storage/log effects join the parent's
  `HostChangeSetV1` and commit or trap atomically. Child VM gas (load +
  execution + nested calls) charges back to the parent. Result: actual child
  output length; if it fits `out_len`, output bytes are written to guest memory
  (marking the written range warm/dirty), else no write occurs. Insufficient
  capacity therefore never traps; callers may retry with a larger buffer.
- Gas: `input_bytes = req_len`, `output_bytes = out_len`, plus the child's own
  VM gas. `kernel_call` base 500 covers request validation and frame
  bookkeeping; per-32B input/output rates are 4/4.
- Only the synchronous frame scheduler enables this syscall. After arity
  validation, ordinary hosts reject it with 603 before request access, syscall
  charging or queueing, even under a kernel scope. The scheduler consumes each
  pending request once before the parent resumes.
- Errors: `501` bad request header/pointer/flags/size, unknown kernel/selector,
  or malformed entry ABI; `603` missing `KERNEL_CALL` capability; `503` static
  parent calling non-static, or static child attempting storage write/remove/
  log; `200` `StackOverflow` at max kernel depth; child traps propagate.

### 4.9 ID 9 — `KECCAK256` (arity 3, cost `keccak256`)

- Args: `a0 = in_ptr`, `a1 = in_len`, `a2 = out_ptr`.
- Input: `in_len` opaque bytes from readable guest memory (`ReadOnly`, `Heap`,
  or `StorageStack`), with `0 <= in_len <= MAX_PRECOMPILE_INPUT_BYTES_V1`
  (16 KiB). Zero-length input follows §2 (`in_ptr == 0` or mapped guest-readable
  region).
- Output: fixed 32-byte (`KECCAK256_OUTPUT_BYTES_V1`) Keccak-256 digest written
  to `[out_ptr, out_ptr + 32)` in writable guest memory (`Heap` or
  `StorageStack`). After the step-3 charge succeeds, input pages over
  `[in_ptr, in_ptr + in_len)` are marked warm and output pages over
  `[out_ptr, out_ptr + 32)` are marked warm + dirty.
- Semantics: pure, read-only compute syscall allowed in static/`view` mode; no
  storage or log host effects.
- Result: `0` on success.
- Errors: `501` before charge when `in_len > MAX_PRECOMPILE_INPUT_BYTES_V1`,
  `in_ptr`/`in_len`/`out_ptr` do not fit `u32`, input range is unreadable, or
  the 32-byte output range is unwritable; `400` `OutOfGas`; `603` when the host
  adapter does not implement precompiles.
- Gas: `input_bytes = in_len` (`per_32b_input = 6`), `output_bytes = 32`
  (`per_32b_output = 0`), base `2000` plus `dispatch_base` `30`.

### 4.10 ID 10 — `ECRECOVER` (arity 3, cost `ecrecover`)

- Args: `a0 = in_ptr`, `a1 = in_len`, `a2 = out_ptr`.
- Input: requires `in_len == 128` (`ECRECOVER_INPUT_BYTES_V1`), laid out as the
  EVM `ecrecover` precompile input:

  ```text
  digest[32] || v_word[32] || r[32] || s[32]
  ```

  `v_word` must have 31 leading zero bytes (`v_word[0..31] == 0`) and last byte
  `27` or `28`. Input is read from readable guest memory (`ReadOnly`, `Heap`, or
  `StorageStack`).
- Output: fixed 32 bytes (`ECRECOVER_OUTPUT_BYTES_V1`) written to
  `[out_ptr, out_ptr + 32)` in writable guest memory (`Heap` or `StorageStack`):
  `12 zero bytes || recovered_address[20]` when signature recovery succeeds, or
  32 zero bytes on an invalid signature (including invalid `v_word` or
  unrecoverable `(r, s)`). After the step-3 charge succeeds, input pages over
  `[in_ptr, in_ptr + 128)` are marked warm and output pages over
  `[out_ptr, out_ptr + 32)` are marked warm + dirty.
- Semantics: pure, read-only compute syscall allowed in static/`view` mode; no
  storage or log host effects.
- Result: `1` when a signer address was recovered; `0` otherwise (invalid
  signature writes 32 zero bytes and does not trap).
- Errors: `501` before charge when `in_len != 128`, pointers do not fit `u32`,
  the 128-byte input range is unreadable, or the 32-byte output range is
  unwritable; `400` `OutOfGas`; `603` when the host adapter does not implement
  precompiles.
- Gas: `input_bytes = 128` (`words32(128) = 4`, `per_32b_input = 4`),
  `output_bytes = 32` (`per_32b_output = 0`), base `3000` plus `dispatch_base`
  `30` (3046 total cycles).

### 4.11 ID 11 — `MULDIV256` (arity 4, cost `muldiv256`)

- Args: `a0 = in_ptr`, `a1 = in_len`, `a2 = out_ptr`, `a3 = round_up`.
- Input: requires `in_len == 96` (`MULDIV256_INPUT_BYTES_V1`) and `round_up`
  in `{0, 1}` (`0` = floor / `mul_div_down`, `1` = ceil / `mul_div_up`), laid
  out as three unsigned big-endian 256-bit integers:

  ```text
  a[32] || y[32] || d[32]
  ```

  Input is read from readable guest memory (`ReadOnly`, `Heap`, or
  `StorageStack`).
- Output: requires `[out_ptr, out_ptr + 32)` (`MULDIV256_OUTPUT_BYTES_V1`) to
  be writable guest memory (`Heap` or `StorageStack`). On status `0` (success),
  writes the 32-byte big-endian quotient `floor(a * y / d)` or
  `ceil(a * y / d)` (computed with an exact 512-bit intermediate product) to
  `[out_ptr, out_ptr + 32)` and marks those output pages warm + dirty. On
  status `1` (division by zero) or `2` (arithmetic overflow), writes nothing
  and leaves output pages untouched. After the step-3 charge succeeds, input
  pages over `[in_ptr, in_ptr + 96)` are always marked warm.
- Semantics: pure, read-only compute syscall allowed in static/`view` mode and
  requiring no kernel capability; no storage or log host effects.
- Result: `0` on success (quotient written), `1` on division by zero (`d == 0`,
  no output write), `2` on 256-bit quotient overflow (no output write).
- Errors: `501` before charge when `in_len != 96`, `round_up` is not `0` or
  `1`, pointers do not fit `u32`, the 96-byte input range is unreadable, or the
  32-byte output range is unwritable; `400` `OutOfGas`; `603` when the host
  adapter does not implement `MULDIV256`.
- Gas: `input_bytes = 96` (`words32(96) = 3`, `per_32b_input = 8`),
  `output_bytes = 32` (`per_32b_output = 0`), base `5000` plus `dispatch_base`
  `30` (5054 total cycles).

## 5. Deliberately absent from v1

- **No NEAR `call` / `static_call` / `return` / `promise`.** NEAR has no
  synchronous cross-contract calls; promises are asynchronous
  (`docs/research/near-constraints.md`), MIR v1 has no async/coroutines and no
  external cross-contract surface (`docs/design/architecture.md` §4; Q8).
  `KERNEL_CALL` (ID 8) is different: it dispatches another pinned `.rvm`
  kernel synchronously **inside the VM** and creates no NEAR receipt.
- **No additional precompiles beyond `KECCAK256` (ID 9), `ECRECOVER` (ID 10),
  and `MULDIV256` (ID 11)**
  (`sha2_256`, `blake3`, `ed25519`, `alt_bn128`, ...): v1 ships only bounded,
  read-only `KECCAK256`, `ECRECOVER`, and `MULDIV256`; additional cryptographic
  or arithmetic precompiles remain post-v1 and require their own
  schedule/semantics.
- **No input syscall** (see §1): arguments are raw bytes copied into a guest
  Heap slice; the entry point receives `(input_ptr, input_len)` and decodes
  them in verified MIR (no host-side typed marshaler). Variable-length output
  is returned via the packed `(out_ptr, out_len)` entry-return descriptor.
- **No `STORAGE_SCAN_RANGE` in v1 NEAR** (§4.5): ID 5 is unsupported and
  returns 603; no secondary key index is maintained or required.
- **No `block_hash` / wall-clock / `balance_of` / `gas_limit` / `create` /
  access-list / prefetch syscalls.** Metadata a contract needs is in the masked
  `READ_CONTEXT` (including `block_index`, `block_timestamp`, `epoch_height`,
  `random_seed`, `current_account_id`, `storage_usage`, `account_balance`).
  nearcore 2.14.0 has no `block_hash` import. Wall clock and other host state
  are excluded.
- **No value-transfer / payout syscall** (`transfer`, `promise`). Native value
  enters as `attached_deposit` via `READ_CONTEXT`, but value cannot leave
  through the VM: v1 programs are accounting/settlement ledgers. A bounded
  post-commit effect outbox consumed by the host wrapper is post-v1 (Q11), and
  NEAR's asynchronous transfer receipt/refund caveat applies there.
- **No async/continuations**: `ecall` is synchronous; the handler must not
  reenter the interpreter or call back into another contract. `KERNEL_CALL`
  queues a pending request; the outer interpreter frame scheduler performs the
  child transition explicitly.

## 6. Determinism notes

- **Warm/cold** is decided by the handler from **access history within the
  current interpreter call**: the warm set starts empty. Frames share this set
  by full storage key (`0x01 || program_id || guest_key`), so a child cannot
  warm or evict a different namespace’s key. A key with a present
  value touched by `STORAGE_READ` or `STORAGE_WRITE` becomes warm (if a future
  scan is implemented, its returned present entries also warm); the first touch
  is cold. **Absent reads never insert** into the warm set, so repeated absent
  reads stay cold and cannot flood the host warm set with 1 KiB keys;
  `STORAGE_REMOVE` drops the key. The set is bounded by the cumulative
  storage-I/O cap. It is not derived from wall-clock, memory addresses, or any
  nondeterministic input. The VM itself does not store the warm set.
  - Open adapter question: NEAR's runtime meters its own storage operations and
    may keep storage caches across calls. The NEAR adapter must choose
    warm/cold from its own per-call trace (matching this definition) rather
    than from NEAR internal cache state if those differ, so that VM gas is a
    function of the call's own syscall trace only. Protocol 88 has whole-key
    `storage_read` (no `storage_get_range`); re-check the pinned nearcore's
    exact per-operation gas model before Phase 0 pinning.
- **Byte ordering** is NEAR's lexicographic key order (relevant only if a
  future scan host is enabled).
- **No floats** anywhere in the ABI (no NaN/rounding questions); all counts and
  results are integers zero-extended to 64 bits. `STORAGE_READ` returns its
  packed found/actual-length descriptor (§4.3).
- **Host trace**: the observable event sequence `(id, args, host_reply)` —
  ordered syscall requests + results, guest-slice writes, logs, storage
  writes/removals, return bytes — is what Phase 2 `IsRunByVm` quantifies over
  (`docs/design/trust-model.md` §4.1); the same events appear on the MIR side so
  refinement is not vacuous. `GAS_LEFT` is a non-deterministic `u64` oracle in
  the MIR trace; VM runs are deterministic for a fixed budget but proofs must
  hold for any oracle value.
- **Read-only mode**: the `view` entry derives its budget from a pinned view
  ceiling (not `env::prepaid_gas()`, which panics `ProhibitedInView`), rejects
  `STORAGE_WRITE`/`STORAGE_REMOVE` with `ReadOnlyMode` (503), and restricts
  `READ_CONTEXT` to `READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1` (no predecessor,
  signer, or attached_deposit — all call-only).
- **Guest logical-page overlay**: syscall input/output helpers mark only actual
  read/written pages (inputs warm over declared in_len; outputs warm+dirty over
  `[out_ptr, out_ptr + actual_written)`; zero bytes written marks nothing)
  after the gas
  charge succeeds; parity with `gas-v1` §3.2.
- **Mandatory key namespace**: every NEAR `STORAGE_*` call addresses
  `0x01 || program_id || guest_key` (33-byte prefix); controls live under
  `0x00 || program_id || key`. Guest bytes can never name `.rvm` containers,
  manifests, config keys, or another program's namespace (`abi-and-lifecycle.md`
  §9).
- **No `u128` return values**: `attached_deposit`/`account_balance` are carried
  as 16 little-endian bytes inside `READ_CONTEXT`, not as slots.

### 6.1 Ghost-storage model (for AnTT proofs)

For proofs about contracts that use storage, model host storage during a call as
a ghost functional map `Store : Bytes → Option<Bytes>` (`None` = absent; an
empty value is `Some(empty)`, distinct from deletion; `STORAGE_REMOVE(k)` sets
`None`). The initial map is the program's namespaced `0x01 || program_id || key`
view (`abi-and-lifecycle.md` §9); the call trace (`verification-plan.md` T5)
records every request/reply in order. What the syscall layer guarantees:

- `STORAGE_WRITE(k, v)` sets `Store(k) = Some(v)`; `STORAGE_REMOVE(k)` sets
  `Store(k) = None`; a later `STORAGE_READ(k)` in the same call observes exactly
  the current value and returns its descriptor (absent → 0; present of length
  `n` → bit 63 set, low 32 bits `n`, writing `n` bytes only if `n <= out_len`).
- `STORAGE_SCAN_RANGE(prefix)` is not offered on NEAR in v1 (always 603); the
  abstract ghost guarantee (matching entries in byte-lexicographic order,
  all-or-nothing against `out_len`) is retained only for ABI/future hosts.
- `warm` is the ghost set of keys with a present value touched in this call
  (starts empty; writes and present reads warm, absent reads never insert, a
  removal drops the key); warmness feeds pricing only, never the value reply.
- A failed charge or a static `501` leaves `Store` unchanged and flips no page
  bits; `400` precedes dynamic `501` because dynamic result length is checked
  after the step-3 charge. On trap/out-of-gas NEAR reverts all writes atomically
  (an assumption about NEAR in the TCB, not proved by the VM).

Obligations the VM does **not** discharge, which the contract proof must supply:

- **Key-encoding injectivity.** Storage keys are opaque bytes; the VM never
  checks that `balance_key(alice) ≠ balance_key(bob)` or that no user key
  aliases a system/`total` slot. A typed wrapper's serialization lemma must
  prove injectivity and disjointness for every reachable key. Without it,
  invariants like `total ≡ Σ balances` can be broken without any VM fault.
- **Cross-call invariants.** The ghost map is per-call; `total ≡ Σ balances`
  across transactions is proved by induction over entry points and the initial
  state, not by the VM.
- **O(1) per-account vs full-state snapshot.** Lazy per-account storage uses the
  map directly; an eager "load all at entry, write all at exit" design relies on
  a bound over the participant set (gas/heap griefing from dust accounts is a
  liveness issue, not a soundness one).

The task-level proof quantifies over all initial maps satisfying the entry
point's inductive invariant (`total ≡ Σ balances`, etc.). Task-level
definitions live in `docs/design/verification-plan.md` T5; byte-level semantics
stay here.

## 7. NEAR host-adapter mapping

The ABI is host-agnostic; the NEAR adapter is a thin shim behind
`SyscallHandler`. Names below are near-sdk/nearcore host-function names — **to
be verified against the near-sdk docs/source for the pinned protocol**
(`docs/research/near-constraints.md`, 88 / nearcore 2.14.0).

| VM syscall | NEAR host surface (nearcore 2.14.0 / protocol 88) | Adapter notes |
|---|---|---|
| `GAS_LEFT` (1) | interpreter's `vm_gas::GasMeter::remaining()` | VM gas, not NEAR gas. Observed `env::used_gas()` / `gas_burnt` are diagnostics only, never inputs to VM budget derivation (§3; abi-and-lifecycle §7.4). In MIR refinement this is a non-deterministic oracle (§6). |
| `READ_CONTEXT` (2) | field-mask selected: `env::current_account_id()`, `env::predecessor_account_id()`, `env::signer_account_id()`, `env::attached_deposit()`, `env::block_height()`, `env::block_timestamp()`, `env::block_index()`, `env::epoch_height()`, `env::random_seed()`, `env::storage_usage()`, `env::account_balance()` | Encode only selected fields (`encode_selected(mask)`); call only selected imports. `predecessor_account_id`/`signer_account_id`/`attached_deposit` are call-only: in view mode reject those mask bits (600), never call them. `prepaid_gas`/`used_gas` are never queried (also ProhibitedInView). No `block_hash` import exists in nearcore 2.14.0. Account ids are host-authenticated: live adapter enforces length 1..=64 bytes (`AccountIdV1::from_host_bytes`), not the legacy regex. |
| `STORAGE_READ` (3) | `env::storage_read(0x01 || program_id || guest_key)` (whole value; protocol 88 has no `storage_get_range`) | Mandatory 33-byte guest prefix; absent → result descriptor 0; present descriptor (found,len) with no *501* on undersize. Adapter's warm set decides warm/cold; absent reads never insert warm. Charge `key_len` input + declared `out_len` + worst-case `max_storage_value_bytes` output; cap key/out/IO. |
| `STORAGE_WRITE` (4) | `env::storage_write(0x01 || program_id || guest_key, value)` | Mandatory prefix; empty value remains an empty value (not delete); empty key rejected. NEAR evicts/copies the prior value and charges `storage_write_evicted_byte * old_len` + trie touches; VM charge covers `key_len + val_len + worst-case evicted bound`. Reject in view mode (503). Cap key/value/IO. |
| `STORAGE_REMOVE` (7) | `env::storage_remove(0x01 || program_id || guest_key)` | Mandatory prefix; deletes key (absent no-op), drops warm-set entry. Prevents storage-stake key bloat and post-execution `LackBalanceForState`. Charge `key_len` input; reject in view mode (503). |
| `STORAGE_SCAN_RANGE` (5) | **Deferred in v1 NEAR.** | No native prefix scan and no production index shipped: adapter returns `UnsupportedHostOperation` (603) before charge with no `gas-v1` entry. A future host must strip the 33-byte `0x01 || program_id ||` prefix and be priced under `gas-v2`. |
| `EMIT_LOG` (6) | `env::log_utf8(&str)` (UTF-8 checked; `log_binary` unavailable) | Buffer canonical `(topics_blob, data)` events in wasm memory under `CumulativeLogBudget`, flush via `log_utf8` only immediately before a successful return (NEAR keeps pre-trap logs otherwise). Frame arbitrary bytes as canonical ASCII/hex so invalid UTF-8 never triggers an uncatchable `BadUtf8` host panic. Enforce `max_log_bytes_per_call`; empty topics valid. |
| `KERNEL_CALL` (8) | **No NEAR host import.** | VM-internal synchronous dispatch only: host adapter parses the request, validates capabilities/static mode, and queues a child interpreter frame for the explicit frame scheduler; no receipt, promise, or external call. Storage/log effects share the parent's buffered change set and rollback atomically. |
| `KECCAK256` (9) | `env::keccak256(input)` | Read-only compute syscall allowed in static/`view` mode. Cap `in_len <= MAX_PRECOMPILE_INPUT_BYTES_V1` (16 KiB); write fixed 32-byte digest to `[out_ptr, out_ptr + 32)`; return `0`. No storage/log effects. |
| `ECRECOVER` (10) | `env::ecrecover(digest, sig, v, malleability_flag)` + `env::keccak256(pubkey)[12..32]` | Read-only compute syscall allowed in static/`view` mode. Require `in_len == 128` (`digest[32] \|\| v_word[32] \|\| r[32] \|\| s[32]`); invalid `v_word` (high 31 bytes non-zero or last byte not 27/28) or failed recovery writes 32 zero bytes and returns `0`; recovered signer writes `12 zero bytes \|\| address[20]` and returns `1`. No storage/log effects. |
| `MULDIV256` (11) | **No NEAR host import** (host-side `U256::mul_div_down` / `U256::mul_div_up`). | Read-only compute syscall allowed in static/`view` mode and capability-free. Require `in_len == 96` (`a[32] \|\| y[32] \|\| d[32]` big-endian) and `round_up` in `{0, 1}`; status `0` writes 32-byte BE quotient, status `1` (division by zero) and status `2` (overflow) write no output. No storage/log effects. |

### Prefix scan on NEAR — deferred in v1

NEAR's storage API is a key-value map with `storage_read`/`storage_write`/
`storage_remove`/`storage_has_key`; it exposes **no key iteration / prefix
scan** host function and protocol 88 has no `storage_get_range`. Maintaining a
secondary ordered index would add writes on every `STORAGE_WRITE`, unbounded
index-read cost, and cannot be priced honestly under a flat per-call base
cost (a 1,400-key scan would otherwise bypass ~1,400 cold read charges). The
v1 production adapter therefore **does not implement `STORAGE_SCAN_RANGE`**:
it returns `UnsupportedHostOperation` (603) before any charge or host effect.
The ABI ID stays assigned so a future `gas-v2` schedule can price a bounded
scan without breaking deployed IDs.

## 8. Open questions

- `STORAGE_WRITE` per-32B input is settled: `key_len + val_len + worst-case
  evicted value bound`; `STORAGE_READ` input is `key_len` and output is
  `out_len + worst-case value bound` (NEAR evicted-value gas and whole-key
  reads; §3). No key-length pricing change remains open.
- Prefix-scan is settled for v1: deferred on NEAR, always 603, no index, no
  `gas-v1` entry (§4.5, §7).
- Storage warmth is settled: the adapter set starts empty every call (§6),
  independent of NEAR caches; absent reads never insert, and it must not persist
  between calls.
- `EMIT_LOG` topics are settled for v1: nested topic blob preserves the MIR
  `report` lowering channel; `topics_len == 0` means zero topics and gas uses
  `input_bytes = topic_count * 32` (one 32-byte word per topic) plus declared
  data bytes (§4.6).
- NEAR adapter view-mode ceiling numeric value and UTF-8-safe log framing bytes
  must be pinned in Phase 0 (not consensus-affecting until deployed).
- `READ_CONTEXT` field mask is settled (arity 3, `READ_CONTEXT_FIELD_*`);
  view-allowed mask excludes the call-only predecessor, signer and
  attached_deposit bits; `signer_account_id` names the transaction signer, not
  the immediate predecessor.
- The v1 MIR bridge is the closed host-ABI `Intrinsic::SystemCall` allowlist
  (`mir-subset-v1.md` §6.9): `report` and the `rattle_*` names lower to
  `SYSCALL` IDs 1..=11. Adding names beyond that allowlist is a
  subset/versioning question (`mir-subset-v1.md` §15); other target
  system-call intrinsics remain rejected.
