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
  dispatch (v1 has no decode cache).
- Memory/page costs are a **pricing overlay** charged per guest memory touch
  in addition to the instruction's opcode base. Logical pricing pages are
  4096 bytes (`vm_spec::LOGICAL_PAGE_BYTES_V1`) even though wasm pages are
  64 KiB. `page_fault_first_touch` is a gas event only — it is **never** a
  guest fault and never changes which accesses succeed
  (`docs/design/memory-model.md`).
- `alloc_storage` (50) is the `WithStorage` block first-touch analogue of
  ashen's `page_fault_first_touch` (50).
- `mem_init` (1) is a **per-byte load-time charge** for program initialization:
  `Executable` container copy + `STATICS` copy + entry-frame zeroing, checked
  as `bytecode_len + sum(static bytes) + frame_bytes_for(entry)` and charged
  once at program load before guest-memory allocation/copy and before the
  first instruction. Failure to pay traps the load with `OutOfGas` (400) and
  leaves the meter unchanged.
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
| Load (`load`) | 2 | LOAD instruction base; memory/page overlay charged separately |
| Store (`store`) | 2 | STORE instruction base; memory/page overlay charged separately |
| Address of (`address_of`) | 1 | ADDRESS_OF place computation; no memory access |
| Alloc storage (`alloc_storage`) | 50 | ALLOC_STORAGE block first-touch analogue of a WithStorage block (ashen page_fault_first_touch=50) |
| Free storage (`free_storage`) | 2 | FREE_STORAGE arena mark restore (new category, no ashen counterpart) |
| Casts (`cast`) | 2 | CAST/TRUNCATING_CAST/SATURATING_CAST/BIT_CAST (includes range checks) |
| Aggregates (`aggregate`) | 4 | CONSTRUCT/EXTRACT/VARIANT_OF/VARIANT_AT aggregate access |
| Layout query (`layout_query`) | 1 | SIZE_OF/ALIGN_OF type-layout query |
| Branch/jump (`branch`) | 2 | JUMP/JUMP_IF_ZERO/EXIT (ashen branch_jump analogue; taken/not-taken normalized) |
| Switch overhead (`switch`) | 2 | SWITCH dispatch base; key scans are covered by predecode_per_byte |
| Label (`label`) | 1 | LABEL no-op anchor |
| Call (`call`) | 10 | direct CALL frame setup and marshalling (new category, no ashen counterpart) |
| Return (`return`) | 5 | RETURN frame teardown and copy-out (new category, no ashen counterpart) |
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
| Load-time memory init (`mem_init`) | 1 | per byte initialized/copied at program load: Executable copy, STATICS copy and entry-frame zeroing |

"Stack/rodata" covers the `Stack`, `ReadOnly` and `Executable` regions (ashen's
`is_stack_rodata` classification, `ashen: crates/vm-memory/src/lib.rs`);
"heap/data" covers the `Heap` region. See `docs/design/memory-model.md` §5 for
the exact warm/cold/dirty charging rules.

## Syscall costs

- Dispatch base: `30` (`syscall_dispatch_base`; added to every syscall).

| ID | Syscall | Cost name | Cost form (abstract cycles) | Notes |
| --- | --- | --- | --- | --- |
| 1 | `GAS_LEFT` | `gas_left` | `30 + 5` | query remaining gas budget |
| 2 | `READ_CONTEXT` | `read_context` | `30 + 20` | read sender/value/block metadata |
| 3 | `STORAGE_READ` | `storage_read_warm` / `storage_read_cold` | `30 + 200 + words32(out_len) * 4` / `30 + 600 + words32(out_len) * 8` | warm/cold decided by host warm set; charged on declared output capacity, no refunds |
| 4 | `STORAGE_WRITE` | `storage_write` | `30 + 400 + words32(value_bytes) * 8` | charged on written value length |
| 5 | `STORAGE_SCAN_RANGE` | `storage_scan_range` | `30 + 800 + words32(input_bytes) * 4 + words32(output_bytes) * 8` | range scan; charged on declared prefix_len + out_len, no refunds |
| 6 | `EMIT_LOG` | `emit_log` | `30 + 150 + topics * 20 + words32(data_bytes) * 4` | topics (32 B each) + data bytes |

JSON/table encoding of the per-32B terms (fixed `SyscallCost` has one input
and one output rate):

| Entry | `base` | `per_32b_input` | `per_32b_output` |
| --- | --- | --- | --- |
| `dispatch_base` | 30 | 0 | 0 |
| `gas_left` | 5 | 0 | 0 |
| `read_context` | 20 | 0 | 0 |
| `storage_read_warm` | 200 | 0 | 4 |
| `storage_read_cold` | 600 | 0 | 8 |
| `storage_write` | 400 | 8 | 0 |
| `storage_scan_range` | 800 | 4 | 8 |
| `emit_log` | 150 | 20 | 4 |

`emit_log` equivalence: topics are 32-byte words, so `words32(topic_bytes) * 20`
equals `topics * 20` for the schedule's 32-byte-topic representation (the
length-prefixed syscall blob mapping is unresolved; syscalls-v1 §4.6).
`per_32b_output = 4` applies to data bytes via
`words32(data_bytes)`. `storage_read` charges declared `out_len` (output
capacity); `storage_write` charges declared `val_len` (input words). Scan
`input_bytes`/`output_bytes` mean declared `prefix_len`/`out_len`. All byte
charges use declared sizes before host effects, with no refunds for short or
absent results (CONVENTIONS §15); numeric costs and schema are unchanged.

`SYSCALL` opcode base (`syscall`, 1) and `predecode_per_byte` are charged in
addition to the dispatch base and syscall entry.

## Provenance

- Numbers **carried unchanged** from `ashen: docs/gas-schedules/gas-v1.json`:
  `alu` 1 → `arith` 1; `shift_bitmanip` 2; `branch_jump` 2 → `branch` 2;
  `mul` 5; `div_rem` 20; the 11 ashen `memory_costs` (names and costs); `gas_left`
  base 5; `read_context` base 20; `storage_read_warm` 200/4;
  `storage_read_cold` 600/8; `storage_write` 400/8; `storage_scan_range`
  800/4/8; `emit_log` 150/topics 20/data 4; `dispatch_base` 30.
- **New/divergent** categories: `assign`, `stack`, `compare`, `load`, `store`,
  `address_of`, `alloc_storage` (anchored at ashen's 50 first-touch),
  `free_storage`, `cast`, `aggregate`, `layout_query`, `switch`, `label`,
  `call`, `return`, `abort`, `syscall`; the new memory cost `mem_init` 1
  (load-time memory initialization, charged at program load); schema field mapping for syscalls
  (`per_32b_input`/`per_32b_output` instead of ashen's `per_32b`/`per_topic`);
  v1 syscall IDs 1..=6 and no precompiles/call/static_call. Full discussion:
  `docs/design/gas-v1.md` §9.
