# Gas Schedule v1 — rattle-vm

- Schedule ID: `gas-v1` (`vm_spec::GAS_SCHEDULE_ID_V1`)
- Version: `1`
- Schema version: `1`
- Machine-readable source: `docs/gas-schedules/gas-v1.json`
- Compiled tables: `crates/vm-gas/src/lib.rs`
  (`OPCODE_COST_TABLE_V1`, `MEMORY_COST_TABLE_V1`, `SYSCALL_COST_TABLE_V1`)
- Rationale, charging points and provenance: `docs/design/gas-v1.md`

Gas is denominated in **abstract cycles** (ashen parity). Costs are per
**MIR-shaped bytecode operation** (`vm_spec::opcodes::Opcode`), not per RV64
instruction (`docs/design/CONVENTIONS.md` §9).

## Conventions

- `words32(bytes) = ceil(bytes / 32) = (bytes / 32) + (bytes % 32 != 0)`;
  0 bytes is 0 words (`ashen: crates/vm-gas/src/lib.rs` parity).
- For `per_32b_input` / `per_32b_output`, compute `words32 = ceil(bytes / 32)`
  and charge `words32 * per_32b_*` on input and output sizes independently.
- Opcode costs are charged once per bytecode instruction dispatch.
  `predecode_per_byte` is charged per byte of the instruction's encoding at
  dispatch (v1 has no decode cache). `SWITCH` uses a flattened fixed-width
  `(key: u64, target: u32)` entry table, so its encoded length is
  `10 + 12 * n_entries` and is known in O(1) before the charge.
- Memory/page costs are a **pricing overlay** charged per guest memory touch
  in addition to the instruction's opcode base. Logical pricing pages are
  4096 bytes (`vm_spec::LOGICAL_PAGE_BYTES_V1`) even though wasm pages are
  64 KiB. `page_fault_first_touch` is a gas event only — it is **never** a
  guest fault and never changes which accesses succeed
  (`docs/design/memory-model.md`).
- Bulk memory terms: `mem_copy_per_32b` prices aggregate copies and
  `mem_zero_per_32b` prices zero-fills (`ALLOC_STORAGE`, `CONSTRUCT` temp
  block, `CALL` frame zeroing, load-time entry-frame zeroing). Both are
  multiplied by `words32(size)`.
- `alloc_storage` (50) is the `WithStorage` allocation base; the block's
  bytes additionally pay `mem_zero_per_32b * words32(size)` and the normal
  per-page overlay (`page_fault_first_touch` + `dirty_page_first_write`).
  There is no warm-marking shortcut.
- `mem_init` (1) is a **per-byte load-time charge** for the canonical
  manifest-free container copy and the `STATICS` copy:
  `(canonical_container_len + sum(static bytes)) * mem_init`, plus entry-frame
  zeroing `words32(frame_bytes_for(entry)) * mem_zero_per_32b`, charged once
  at program load before guest-memory allocation/copy and before the first
  instruction. Optional `MANIFEST` bytes are excluded from the charge so
  embeddings with the same `bytecode_hash` consume identical gas. Failure to
  pay traps the load with `OutOfGas` (400) and leaves the meter unchanged.
- Syscalls charge a fixed **dispatch base** (30) plus the syscall-specific
  entry (`base` + per-32B input/output terms).

## Opcode costs

| Category (`name`) | Cost (abstract cycles) | Notes |
| --- | --- | --- |
| Assign/const (`assign`) | 1 | local/const moves (PUSH_CONST, PUSH_STATIC, GET_LOCAL, SET_LOCAL) |
| Stack exchange (`stack`) | 1 | operand-stack bookkeeping (POP, DUP, SWAP) |
| Arithmetic/logic (`arith`) | 1 | integer add/sub/neg/abs/min/max/bitwise (ashen alu analogue) |
| Shifts/bit-manip (`shift_bitmanip`) | 2 | shifts, rotates, bit count/deposit/extract, byte/bit reversal (ashen shift_bitmanip analogue) |
| Multiply (`mul`) | 5 | integer multiply and carryless multiply (ashen mul analogue) |
| Divide/remainder (`div_rem`) | 20 | integer divide and remainder (ashen div_rem analogue) |
| Compare (`compare`) | 1 | integer comparisons and three-way compare (result bool or i8) |
| Load (`load`) | 2 | LOAD instruction base; memory/page overlay and bulk copy charged separately |
| Store (`store`) | 2 | STORE instruction base; memory/page overlay and bulk copy charged separately |
| Address of (`address_of`) | 1 | ADDRESS_OF place computation; no memory access |
| Alloc storage (`alloc_storage`) | 50 | ALLOC_STORAGE allocation base; zero-fill and page overlay charged separately |
| Free storage (`free_storage`) | 2 | FREE_STORAGE arena mark restore (new category, no ashen counterpart) |
| Casts (`cast`) | 2 | CAST/TRUNCATING_CAST/SATURATING_CAST/BIT_CAST (includes range checks) |
| Aggregates (`aggregate`) | 4 | CONSTRUCT/EXTRACT/VARIANT_OF/VARIANT_AT aggregate access |
| Layout query (`layout_query`) | 1 | SIZE_OF/ALIGN_OF type-layout query |
| Branch/jump (`branch`) | 2 | JUMP/JUMP_IF_ZERO/EXIT (ashen branch_jump analogue; taken/not-taken normalized) |
| Switch overhead (`switch`) | 2 | SWITCH dispatch base; flattened entry bytes are covered by predecode_per_byte |
| Label (`label`) | 1 | LABEL no-op anchor (lowerer never emits it; branch targets are raw offsets) |
| Call (`call`) | 10 | direct CALL frame setup and marshalling base; frame zeroing/copies charged separately |
| Return (`return`) | 5 | RETURN frame teardown and copy-out base; aggregate copy charged separately |
| Abort (`abort`) | 1 | ABORT/UNREACHABLE terminal trap |
| Syscall opcode (`syscall`) | 1 | SYSCALL instruction base; dispatch_base 30 plus syscall entry charged separately |

Per-opcode mapping (which `Opcode` variant belongs to which category) lives in
`crates/vm-gas/src/lib.rs` `opcode_category` and is documented in
`docs/design/gas-v1.md`. Every `Opcode` variant is covered.

## Memory/page costs

| Category (`name`) | Cost (abstract cycles) | Notes |
| --- | --- | --- |
| Load warm stack/rodata (`load_warm_stack_rodata_aligned`) | 2 | aligned load from warm stack/rodata page |
| Load cold stack/rodata (`load_cold_stack_rodata`) | 6 | load from cold stack/rodata page |
| Load warm heap/data (`load_warm_heap_data`) | 4 | aligned load from warm heap/data page |
| Load cold heap/data (`load_cold_heap_data`) | 10 | load from cold heap/data page |
| Store warm stack (`store_warm_stack`) | 2 | store to warm stack page |
| Store warm heap/data (`store_warm_heap_data`) | 6 | store to warm heap/data page |
| Store cold heap/data (`store_cold_heap_data`) | 12 | store to cold heap/data page |
| Page boundary cross penalty (`page_boundary_cross_penalty`) | 4 | applied when a single access crosses a 4 KiB page boundary |
| Page fault (first touch) (`page_fault_first_touch`) | 50 | applied once per newly touched 4 KiB page (pricing overlay, never a guest fault) |
| Dirty page charge (first write) (`dirty_page_first_write`) | 10 | applied once per page on first write |
| Predecode per byte (`predecode_per_byte`) | 1 | charged per byte when decoding/predecoding an instruction (prevents free CPU work) |
| Load-time memory init (`mem_init`) | 1 | per byte copied at load: canonical manifest-free container copy + STATICS copy |
| Bulk copy per 32B word (`mem_copy_per_32b`) | 2 | per 32B word copied by aggregate LOAD/STORE/SET_LOCAL/CONSTRUCT/EXTRACT/CALL/RETURN |
| Bulk zero per 32B word (`mem_zero_per_32b`) | 1 | per 32B word zero-filled by ALLOC_STORAGE, CONSTRUCT temp zeroing, CALL frame zeroing, and load-time entry-frame zeroing |

"Stack/rodata" covers the VM-internal `Stack` and `ReadOnly` regions
(ashen's `is_stack_rodata` classification, `ashen: crates/vm-memory/src/lib.rs`);
"heap/data" covers the guest-addressable `Heap` and `StorageStack` regions.
See `docs/design/memory-model.md` §6 for the exact warm/cold/dirty charging
rules and the explicit cold-Stack-store base rule (`store_warm_stack` 2 plus
per-page first-touch/dirty; `ReadOnly` writes fault `304`, so there is no
rodata store rate).

## Syscall costs

- Dispatch base: `30` (`syscall_dispatch_base`; added to every syscall).
- `STORAGE_SCAN_RANGE` (ID 5) has **no gas-v1 entry**: v1 hosts return
  `UnsupportedHostOperation` (603) without a host effect or charge (the
  `SYSCALL` opcode base and predecode are still charged by `step`).

| ID | Syscall | Cost name | Cost form (abstract cycles) | Notes |
| --- | --- | --- | --- | --- |
| 1 | `GAS_LEFT` | `gas_left` | `30 + 5` | query remaining gas budget |
| 2 | `READ_CONTEXT` | `read_context` | `30 + 20` | field-selective (mask) predecessor/signer/value/block metadata; declared `out_len` capped at 1024, validated in O(1), only actual written bytes warm output pages |
| 3 | `STORAGE_READ` | `storage_read_warm` / `storage_read_cold` | `30 + 8000 + words32(key_len) * 4 + words32(out_len + max_storage_value_bytes) * 4` / `30 + 24000 + words32(key_len) * 8 + words32(out_len + max_storage_value_bytes) * 8` | warm/cold decided by host warm set; whole-key read bounded by worst-case value; key and declared output both priced; no refunds |
| 4 | `STORAGE_WRITE` | `storage_write` | `30 + 32000 + words32(key_len + val_len + max_storage_value_bytes) * 8` | charged on key + written value + worst-case evicted prior value; base above cold read base |
| 7 | `STORAGE_REMOVE` | `storage_remove` | `30 + 12000 + words32(key_len) * 4` | key delete; key bytes priced per 32B input word |
| 5 | `STORAGE_SCAN_RANGE` | — | — | unsupported in v1: 603 `UnsupportedHostOperation`, no charge entry |
| 6 | `EMIT_LOG` | `emit_log` | `30 + 6000 + words32(topic_count * 32) * 800 + words32(data_bytes) * 160` | validated topics blob yields `topic_count` (0..=4); `topics_len == 0` = zero topics; one 32B word per topic + declared data bytes; buffered, flushed on success |
| 8 | `KERNEL_CALL` | `kernel_call` | `30 + 500 + words32(req_len) * 4 + words32(out_len) * 4` | synchronous VM-internal kernel dispatch; child VM gas charged separately; no NEAR receipt |
| 9 | `KECCAK256` | `keccak256` | `30 + 2000 + words32(in_len) * 6` | Keccak-256 hash precompile; `in_len <= 16 KiB`, fixed 32B output; read-only |
| 10 | `ECRECOVER` | `ecrecover` | `30 + 3000 + words32(128) * 4` (`3046`) | secp256k1 ECDSA address recovery precompile; fixed 128B EVM input, fixed 32B output; read-only |
| 11 | `MULDIV256` | `muldiv256` | `30 + 5000 + words32(96) * 8` (`5054`) | checked 512-bit intermediate U256 `mulDiv` precompile; fixed 96B BE input (`a\|\|y\|\|d`), `round_up` in `{0, 1}`, fixed 32B BE output on success; read-only |

JSON/table encoding of the per-32B terms (fixed `SyscallCost` has one input
and one output rate):

| Entry | `base` | `per_32b_input` | `per_32b_output` |
| --- | --- | --- | --- |
| `dispatch_base` | 30 | 0 | 0 |
| `gas_left` | 5 | 0 | 0 |
| `read_context` | 20 | 0 | 0 |
| `storage_read_warm` | 8000 | 4 | 4 |
| `storage_read_cold` | 24000 | 8 | 8 |
| `storage_write` | 32000 | 8 | 0 |
| `storage_remove` | 12000 | 4 | 0 |
| `emit_log` | 6000 | 800 | 160 |
| `kernel_call` | 500 | 4 | 4 |
| `keccak256` | 2000 | 6 | 0 |
| `ecrecover` | 3000 | 4 | 0 |
| `muldiv256` | 5000 | 8 | 0 |

`storage_read` charges declared `key_len` as input and declared `out_len` plus
the worst-case full-value bound (`ResourceLimits::max_storage_value_bytes`,
64 KiB default) as output; `storage_write` charges declared `key_len +
val_len` plus the same worst-case evicted-prior-value bound (NEAR's
`storage_write_evicted_byte * old_len` and whole-key `storage_read`;
architecture §5 gas inequality). `emit_log` input is `topic_count * 32`
(one 32-byte word per validated topic; `topics_len == 0` is zero topics) and
output is declared `data_len`. All byte charges use declared sizes/bounds
before host effects, with no refunds for short or absent results
(CONVENTIONS §15). Sending bytes to `SYSCALL` also pays the `syscall`
opcode base (1) and `predecode_per_byte`.

## Provenance

- Numbers **carried unchanged** from `ashen: docs/gas-schedules/gas-v1.json`:
  `alu` 1 → `arith` 1; `shift_bitmanip` 2; `branch_jump` 2 → `branch` 2;
  `mul` 5; `div_rem` 20; the 11 ashen `memory_costs` (names and costs);
  `gas_left` base 5; `read_context` base 20; `dispatch_base` 30.
- **Re-anchored syscall host costs** (adversarial NEAR review, §1/§9.2): the
  ashen RV64 scalar numbers `storage_read_warm` 200 / `storage_read_cold`
  600 / `storage_write` 400 / `storage_remove` 300 / `emit_log` 150 are
  scaled 40–80× onto NEAR's host-to-interpreter ratio: warm 8000, cold 24000,
  write 32000 (above cold base), remove 12000, log 6000 with linear per-word
  topics/data rates 800/160. The old 1-byte-over-1 MiB amplification example is
  impossible under the v1 caps (`MAX_STORAGE_KEY_BYTES_V1 = 1024`,
  `MAX_STORAGE_VALUE_BYTES_V1 = 64 KiB`).
- **New/divergent** categories: `assign`, `stack`, `compare`, `load`,
  `store`, `address_of`, `alloc_storage` (base anchored at ashen's 50
  first-touch, now plus per-page overlay and `mem_zero_per_32b`),
  `free_storage`, `cast`, `aggregate`, `layout_query`, `switch`,
  `label`, `call`, `return`, `abort`, `syscall`; new memory costs
  `mem_init` 1, `mem_copy_per_32b` 2, `mem_zero_per_32b` 1; schema field
  mapping for syscalls (`per_32b_input`/`per_32b_output` instead of ashen's
  `per_32b`/`per_topic`); v1 syscall IDs 1..=11 with `STORAGE_SCAN_RANGE`
  unsupported (603, no cost entry), `STORAGE_REMOVE` (7) for key hygiene,
  `KERNEL_CALL` (8), and bounded read-only compute precompiles `KECCAK256` (9),
  `ECRECOVER` (10), and `MULDIV256` (11); no cross-contract call/static_call.
  Full discussion: `docs/design/gas-v1.md` §9.
