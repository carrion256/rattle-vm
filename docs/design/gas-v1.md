# Gas schedule and metering — gas-v1

> **Status:** design, frozen for the v1 skeleton; authority
> `docs/design/CONVENTIONS.md` §9. Canonical artifacts:
> `docs/gas-schedules/gas-v1.json` (machine-readable),
> `docs/gas-schedules/gas-v1.md` (human tables), and
> `crates/vm-gas/src/lib.rs` (compiled-in `const` tables).
>
> Sources cited inline: `ashen: path` is the user's reference RV64 VM
> checkout (not vendored); `rattle: path` is the anthropics/rattle checkout
> (commit `3237c149`); external facts carry a URL/date.

---

## 1. What gas-v1 is

`gas-v1` is the deterministic, contract-visible meter for rattle-vm v1. Its
denomination is **abstract cycles**, copied from
`ashen: docs/gas-schedules/gas-v1.json` and
`ashen: crates/vm-gas/src/lib.rs` (`GasMeter`, `words32`). Its shape is
deliberately the same: a JSON schedule with `id`, `version`,
`schema_version`, `notes` and `tables { opcode_costs, memory_costs,
syscall_costs, opcode_category_map }`, a human `.md` beside it, and a `GasSchedule` type exposing
lookups and `syscall_dispatch_base()`.

The substantive difference from ashen is the **pricing unit**: ashen prices
RV64 opcodes and pages; rattle-vm prices **MIR-shaped bytecode operations**
(`vm_spec::opcodes::Opcode`: stack machine over MIR statements/rvalues,
`docs/design/bytecode-v1.md` §5) plus a 4 KiB logical-page pricing overlay on
Rattle blocks/arena memory. `vm-gas` has no JSON parser, no serde, no
profiling modules and no wall-clock dependence: the numbers are `const`
tables compiled into the `no_std` interpreter, and a `vm-conformance` test
diffs `gas-v1.json` against `OPCODE_COST_TABLE_V1`,
`MEMORY_COST_TABLE_V1` and `SYSCALL_COST_TABLE_V1` (names, numbers, notes).

Gas is charged by `vm-exec-core` (instruction and memory charges),
`vm-syscalls` (syscall charges) and the `vm-interp` program loader (load-time
`mem_init`) through `vm_gas::GasMeter`; `vm-gas` itself only holds the schedule
and the meter arithmetic. `words32(bytes) =
ceil(bytes / 32)` (0 → 0) matches `ashen: crates/vm-gas/src/lib.rs`.

---

## 2. Rationale: price lowered instruction sequences, not RV64 opcodes

- **The ISA is MIR-shaped, not RISC-V.** An MIR operation lowers to an
  instruction sequence (`CONVENTIONS.md` §6;
  `bytecode-v1.md` §5/§7), e.g. `LOAD` carries a full `PlaceEnc` (pointer
  operand plus projections) and `CONSTRUCT` copies a whole aggregate block.
  Pricing per RV64 opcode would have no correspondence to what the VM
  actually executes or to the MIR the proofs talk about.
- **The proof obligation mentions MIR operations.** `IsRunByVm` states that a
  VM run corresponds to a MIR run and that `gas-v1` is the schedule of both
  sides; `MirCompletesWithin` is defined under the same schedule lifted to
  MIR operations (`docs/design/trust-model.md` §4.1/§4.2). The lift must bound the
  whole lowered sequence, including opcode, predecode and applicable memory/
  syscall charges; it is not a one-opcode charge per MIR operation. It also
  includes the one-time per-call load charge (§3.4) computed from the canonical
  manifest-free container bytes, statics and entry frame.
- **The MIR lift is a safety upper bound, not an equality.** Rattle MIR memory
  consists of abstract blocks with nondeterministic placement and no 4 KiB
  pages, so MIR cannot know whether a target `Load`/block shares a logical
  page with an earlier block or straddles a page boundary. `MIRCharge` must
  therefore charge the worst-case page overlay for each MIR access
  (cold first-touch + dirty + boundary as applicable), giving
  `VMCost(vmRun) <= MIRCharge(mirRun)`; equality would require duplicating the
  lowerer, frame packer and arena layout inside MIR. For the same reason,
  `GAS_LEFT` in the MIR model is a non-deterministic value
  `>= Budget - MIRCharge` (the VM's remaining gas is at least that), never an
  exact copy of the VM meter, or a program branching on `GAS_LEFT` could
  diverge between MIR and `vm-interp` whenever `VMCost < MIRCharge`.
- **Worked scalar example:** `Assign(L, Binary(Add, a, b))` lowers to
  `GET_LOCAL a; GET_LOCAL b; BINARY_ADD; SET_LOCAL L`: 6 + 6 + 4 + 6 = 22
  bytes (`bytecode-v1.md` §8.5), costing 4 opcode + 22 predecode = **26 cycles**
  before any surrounding instructions. Frozen numeric costs are unchanged.
- **Abstract cycles, not nanoseconds.** Costs are deterministic constants; no
  wall-clock, no wasm-instruction dependence, no host-dependent timing. A
  cost change is a schedule change (new schedule id/version), never a
  deployment-time tweak.

Category names are the `name` keys in `gas-v1.json` and the
`GasCategory` enum in `vm-gas`; every `Opcode` maps exhaustively to a
category via `opcode_category` (a new opcode fails to compile until priced).
The full cost tables are in `docs/gas-schedules/gas-v1.md`; summarized:

| Group | Categories and costs (abstract cycles) |
| --- | --- |
| Opcode base | `assign` 1, `stack` 1, `arith` 1, `shift_bitmanip` 2, `mul` 5, `div_rem` 20, `compare` 1, `load` 2, `store` 2, `address_of` 1, `alloc_storage` 50, `free_storage` 2, `cast` 2, `aggregate` 4, `layout_query` 1, `branch` 2, `switch` 2, `label` 1, `call` 10, `return` 5, `abort` 1, `syscall` 1 |
| Memory/page overlay | `load_warm_stack_rodata_aligned` 2, `load_cold_stack_rodata` 6, `load_warm_heap_data` 4, `load_cold_heap_data` 10, `store_warm_stack` 2, `store_warm_heap_data` 6, `store_cold_heap_data` 12, `page_boundary_cross_penalty` 4, `page_fault_first_touch` 50, `dirty_page_first_write` 10, `predecode_per_byte` 1, `mem_init` 1, `mem_copy_per_32b` 2, `mem_zero_per_32b` 1 |
| Syscalls | dispatch base 30 + `gas_left` 5; `read_context` 20; `storage_read_warm` 8000 + 4/32B key in + 4/32B out; `storage_read_cold` 24000 + 8/32B key in + 8/32B out (out = `out_len + max_storage_value_bytes`); `storage_write` 32000 + 8/32B in (in = `key_len + val_len + max_storage_value_bytes`); `storage_remove` 12000 + 4/32B key in; `emit_log` 6000 + 800/32B topics blob in + 160/32B data out; `kernel_call` 500 + 4/32B request in + 4/32B declared output (child VM gas charged separately); `keccak256` 2000 + 6/32B input (capped at 16 KiB, fixed 32B output); `ecrecover` 3000 + 4/32B input (fixed 128B EVM input, fixed 32B output); `muldiv256` 5000 + 8/32B input (fixed 96B BE input, fixed 32B BE output on success); `storage_scan_range` has no schedule entry and returns 603 `UnsupportedHostOperation` |

---

## 3. Charging points

All charging happens at call sites in `vm-exec-core`, `vm-syscalls` and the
program loader in `vm-interp`; the reference order is deterministic and
charges **before** the guest-visible effect of the step so an out-of-gas step
never leaves partial state. Program load charges `mem_init` once before any
guest-memory allocation/copy and before the first instruction (§3.4).

### 3.1 Before an instruction

For each `step` (one `.rvm` instruction):

1. **Decode/fetch.** Charge `predecode_per_byte × encoded_instruction_len`
   (1 cycle per code byte, `bytecode-v1.md` §2/§5 encoding lengths) and the
   instruction's opcode base cost `schedule.opcode(op)` in one charge, after
   checked multiplication/addition (`GasOverflow` on overflow). v1 has no decode
   cache, so every dispatch pays these (a loop pays per iteration); this
   prevents free CPU work for long instructions / `SWITCH` entry tables.
   `SWITCH` is encoded as fixed 12-byte `(key: u64, target: u32)` entries, so
   `encoded_instruction_len = 10 + 12 * n_entries` is computed in O(1) before
   the charge; no arm/header scan of `CODE` happens before Step 1.
2. **Preconditions.** Resolve operands/place (32-bit address overflow →
   `BadAddress` 302; alignment/region/permission/type faults 3xx; arithmetic
   strict-mode faults 2xx). A trap ends the call; the host reverts atomically
   (§6), but successful charges remain visible in `gas_remaining` on traps.
3. **Memory overlay and bulk terms.** For every guest memory range the
   instruction actually reads/writes (`LOAD`/`STORE`, aggregate copies,
   `VARIANT_AT`, marshalling reads/writes of aggregate call arguments/returns,
   local aggregate stores, frame zeroing), validate all ranges first via O(1)
   region checks and bitmap scans, compute the overlay charges from the
   warm/dirty bookkeeping (§3.3), add the bulk `mem_copy_per_32b` /
   `mem_zero_per_32b` terms, and charge them before marking pages and mutating
   bytes.
4. **Effect.** Mark warm/dirty bits (`vm_memory`), perform the read/write or
   stack/frame update.

Charge grouping is observable and fixed: opcode + predecode is one charge;
a later combined memory/bulk charge is separate. Every multi-range instruction
(`STORE`, aggregate `LOAD`/`SET_LOCAL`, `CONSTRUCT`, `EXTRACT`, aggregate
`CALL`/`RETURN`) computes its source reads and destination writes together,
with shared pages warmed once and dirtied once, and charges once before
marking pages or copying; there is no per-range charge/commit order. A failed
charge leaves the meter unchanged; earlier successful charges are retained,
including on traps. For example, `PUSH_CONST` with budget 1 cannot pay 7 and
retains 1.

### 3.2 Syscalls: dispatch base + entry cost

For `SYSCALL id` the interpreter charges the `SYSCALL` opcode base (1) and
predecode bytes (as above). Inside `SyscallHandler::ecall`, after validating
arity, arguments and the full declared buffer capacities, the handler charges
one checked total before host lookup/effects (not in the executor):

```text
total = syscall_dispatch_base()                    // 30
      + schedule.syscall(id).base
      + schedule.syscall(id).per_32b_input  * words32(input_bytes)
      + schedule.syscall(id).per_32b_output * words32(output_bytes)
```

- `STORAGE_READ` (ID 3) has two entries: `storage_read_warm` (8000, input 4,
  output 4) and `storage_read_cold` (24000, input 8, output 8); the host warm
  set decides warm/cold deterministically within a call.
  `GasSchedule::syscall(3)` returns the warm entry; the cold entry is
  `syscall_by_name("storage_read_cold")` / `storage_read(false)`. The charged
  input byte count is declared `key_len`; the charged output byte count is
  `out_len + ResourceLimits::max_storage_value_bytes` (declared capacity plus
  worst-case whole-key value read bound because protocol 88 has no
  `storage_get_range`); no refunds in v1.
- `STORAGE_WRITE` (ID 4): 32000 + `words32(input_bytes) × 8` where
  `input_bytes = key_len + val_len + ResourceLimits::max_storage_value_bytes`
  (key plus written value plus worst-case evicted prior-value bound for NEAR's
  `storage_write_evicted_byte * old_len` and trie touches). The write base is
  above the cold-read base by construction.
- `STORAGE_REMOVE` (ID 7): 12000 + `words32(key_len) × 4` (key capped at 1024).
- `STORAGE_SCAN_RANGE` (ID 5): **no gas-v1 entry**. v1 hosts return
  `UnsupportedHostOperation` (603) before any host effect or charge; the
  `SYSCALL` opcode base and predecode still apply. NEAR has no native prefix
  scan, and an adapter-maintained index would violate `outer(s) <= k * vm(s)`.
- `EMIT_LOG` (ID 6): 6000 + `words32(topic_count * 32) × 800` +
  `words32(data_bytes) × 160`. Step 2 validates the length-prefixed topics
  blob (`topics_len == 0` = zero topics) and extracts `topic_count` (0..=4);
  the handler passes `input_bytes = topic_count * 32` so
  `words32(input_bytes) == topic_count` and topic gas is exactly
  `topic_count × 800` (the 32-byte-topic mapping reconciled with the
  length-prefixed blob without changing the schedule schema). `data_bytes` is
  declared `data_len`, priced by `per_32b_output = 160` as a label (not a
  guest output buffer).
- `GAS_LEFT` (ID 1): 5. `READ_CONTEXT` (ID 2): 20. Both after dispatch
  base 30 (`docs/design/CONVENTIONS.md` §7). `READ_CONTEXT` caps accepted
  `out_len` at `MAX_READ_CONTEXT_OUT_BYTES_V1` (1024 bytes, rejected 501 above
  that) and warms/dirties pages only over the actual bytes written
  (`<= encoded_len(mask)`), never the declared excess capacity; excess output
  capacity cannot warm/dirty pages cheaply.
- `KECCAK256` (ID 9): 2000 + `words32(in_len) × 6` + `0` output rate (after
  dispatch base 30). `in_len` is capped at `MAX_PRECOMPILE_INPUT_BYTES_V1`
  (16 KiB, rejected 501 above that); output is fixed 32 bytes at `out_ptr`.
  Read-only compute syscall allowed in static/`view` mode.
- `ECRECOVER` (ID 10): 3000 + `words32(128) × 4` (= 16) + `0` output rate
  (after dispatch base 30, 3046 cycles total). Requires exact 128-byte EVM
  input (`digest[32] || v_word[32] || r[32] || s[32]`, rejected 501 otherwise);
  output is fixed 32 bytes at `out_ptr` (`12 zero bytes || recovered address`,
  or 32 zero bytes on invalid signature). Read-only compute syscall allowed in
  static/`view` mode.
- `MULDIV256` (ID 11): 5000 + `words32(96) × 8` (= 24) + `0` output rate
  (after dispatch base 30, 5054 cycles total). Requires exact 96-byte big-endian
  input (`a[32] || y[32] || d[32]`) and `round_up` in `{0, 1}` (rejected 501
  otherwise); output is fixed 32-byte big-endian quotient written to `out_ptr`
  only on status `0` (division by zero returns `1` and arithmetic overflow
  returns `2` without writing output). Read-only compute syscall allowed in
  static/`view` mode.
- Syscall guest-memory buffer reads/writes are validated by `vm-syscalls`
  (bad pointers/lengths → `BadSyscallArgument` 501); they are priced by the
  per-32B input/output terms above and do **not** additionally pay `load`/
  `store` opcode costs or the page overlay. After a successful charge, handlers
  mark input pages warm over the declared input range and mark output pages
  warm + dirty strictly over `[out_ptr, out_ptr + actual_bytes_written)`
  (zero bytes written marks no pages; permission checks still cover the full
  declared capacity). `write_guest_bytes` marks those actual output pages
  warm+dirty and `mark_guest_read_pages` marks input pages warm after the
  charge; a failed charge or 501 flips no bits.
- Storage warm-set transitions (per call, starts empty): identify each key by
  its storage namespace and guest bytes, including across kernel frames. A successful
  `STORAGE_READ` of a **present** value warms its key (then first touch is
  cold and later touches warm); an absent read **never inserts** into the warm
  set so repeated absent-key reads stay cold and cannot flood the host warm
  set. `STORAGE_WRITE` warms its key; `STORAGE_REMOVE` drops its key; a future
  scan would warm returned present keys. A failed `501`/`601`/`OutOfGas` ends
  the call and commits no warm-set transition. `STORAGE_SCAN_RANGE` always
  returns 603 in v1 and warms nothing.
- If the charge fails, the host function is not called (`OutOfGas`). A
  non-zero host status traps with its `4xx`/`5xx`/`6xx` `ErrorCode`
  (`docs/design/bytecode-v1.md` §6.7).

### 3.3 Memory touch pricing (4 KiB logical-page overlay)

`vm-memory` tracks warm/dirty bits per logical page (`addr / 4096`,
`vm_spec::LOGICAL_PAGE_BYTES_V1`); accesses never fail because of pricing
(`docs/design/memory-model.md` §6). For a contiguous guest memory access
range `[addr, addr + len)` (len > 0) inside one region (bytecode-v1 §6.1
requires one region; crossing a region end is `OutOfBounds` 303):

1. `start_page = addr / 4096`, `end_page = (addr + len - 1) / 4096`.
2. Let `is_cold = any page in start_page..=end_page currently not warm`
   (check before marking). Region class: `Heap` and `StorageStack` =
   heap/data; `Stack` and `ReadOnly` = stack/rodata (ashen
   `is_stack_rodata` classification, `ashen: crates/vm-memory/src/lib.rs`).
   `Null` is unmapped and faults `OutOfRegion` (300).
3. **Base** (load): `Heap`/`StorageStack` warm 4 / cold 10; `Stack`/
   `ReadOnly` warm 2 / cold 6. (store): `Heap`/`StorageStack` warm 6 /
   cold 12 (`store_cold_heap_data`); any `Stack` store, warm or cold, has
   base `store_warm_stack` 2 (there is no cold-stack store entry; coldness is
   covered by first-touch below). `ReadOnly` writes are rejected earlier
   (`AccessViolation` 304), so no rodata store rate exists; guest writes to
   `Stack` are rejected too (`AccessViolation` 304), and only VM-internal
   frame copies touch it.
4. **Boundary**: if `start_page != end_page`, add
   `page_boundary_cross_penalty` 4 once per access range.
5. **First touch**: for each page in `start_page..=end_page` not yet warm,
   add `page_fault_first_touch` 50 once and mark it warm. (Name carried from
   ashen; it is a charge, never a trap.)
6. **Dirty**: if the access is a write, for each page in the range not yet
   dirty, add `dirty_page_first_write` 10 once and mark it dirty (dirty
   implies warm).

`ALLOC_STORAGE` (`WithStorage` block allocation) pays the `alloc_storage`
opcode cost 50 plus `mem_zero_per_32b * words32(size)` plus the normal
per-page overlay over `start_page..=end_page`: `page_fault_first_touch` 50
for each cold page and `dirty_page_first_write` 10 for each clean page, then
marks those pages warm and dirty. There is no flat-50 / `mark_range_warm`
shortcut; a 32 MiB allocation pays ~1.54M cycles, not 50. `CONSTRUCT` zeroes
its temp block with `mem_zero_per_32b * words32(temp_size)` and pays the
combined overlay for its destination temp block and aggregate field sources,
`mem_copy_per_32b * field_count` for the per-field loop (including scalar and
zero-size fields), plus `mem_copy_per_32b * words32(field_bytes)` for copied
aggregate fields. `CALL` zeroes callee frame bytes (the full logical
`frame_bytes_for(callee)`) with `mem_zero_per_32b * words32(frame_bytes)` and
charges/marks the Stack page overlay (first-touch + dirty) plus
`mem_copy_per_32b * param_count` for the per-parameter loop before copying
aggregate parameters with `mem_copy_per_32b * words32(param_bytes)`; `RETURN` aggregate copy-out pays `mem_copy_per_32b` plus
the combined source/destination overlay; scalar return has no memory copy. A
depth-0 aggregate return (no caller frame) charges the source read overlay plus
`mem_copy_per_32b * words32(size)` before halting.
Aggregate copies additionally pay `mem_copy_per_32b * words32(bytes_copied)`
at every copy site: aggregate `LOAD`, aggregate `STORE` source, aggregate
`SET_LOCAL`, `CONSTRUCT` fields, `EXTRACT`, `CALL` parameter copies, and
`RETURN` copy-out. Zero-fills pay `mem_zero_per_32b * words32(bytes_zeroed)`
at `ALLOC_STORAGE` (`TYPES[ty].size`), `CONSTRUCT` temp block, `CALL` callee
frame (`frame_bytes_for`), and load-time entry frame. Both bulk terms are
charged per 32-byte word (ceil), never as a flat fee, so the outer WASM work
(copy/fill) is covered by inner gas. `ALLOC_STORAGE` may not mark more than
one logical page warm for its flat `alloc_storage` base; every cold page pays
`page_fault_first_touch` 50 and every clean page pays
`dirty_page_first_write` 10.
All such multi-range instructions follow the single combined pre-effect charge
rule in §3.1: one overlay for the union of source reads and destination
writes, shared pages warmed once and dirtied once, bulk terms added to the
same charge, commit after success only.

All warm/dirty state derives only from the deterministic execution trace and
fixed layout; two runs with the same bytecode, input and host trace consume
identical gas.

### 3.4 Load-time memory initialization (`mem_init`)

Loading a program into the interpreter is charged before any guest-memory
allocation/copy and before the first instruction
(`Interpreter::new_with_entry`, `docs/design/abi-and-lifecycle.md` §6.2). The
charge is one checked total:

```text
canonical_bytes = canonical_manifest_free_len(container)
copy_bytes      = canonical_bytes + statics_bytes
load_cost       = copy_bytes * schedule.memory("mem_init")      // 1 cycle/byte
                + words32(entry_frame_bytes) * schedule.memory("mem_zero_per_32b")
```

- `canonical_bytes` is the canonical **manifest-free** container length
  (header + seven-entry directory + seven mandatory section payloads, 4-byte
  aligned, no trailing padding), computed in O(1) directory work without
  copying (`vm_spec::bytecode::canonical_manifest_free_len`). Optional
  `MANIFEST` bytes are excluded, so embedding or omitting a manifest with the
  same `bytecode_hash` cannot change `load_cost`, `GAS_LEFT`, or OutOfGas
  boundaries.
- `statics_bytes` is the sum of `STATICS` entry byte lengths copied into
  `ReadOnly` (canonical packing gaps are not copied and are not charged).
- `entry_frame_bytes` is `frame_bytes_for(entry function)`
  (`local_bytes + temp_bytes + max_stack * 8`, 8-aligned), zeroed at load and
  charged at `mem_zero_per_32b`. The same frame bytes are charged at the same
  `mem_zero_per_32b` rate by `CALL` for callee frames, so load-time entry
  zeroing and runtime frame zeroing are priced consistently. (The scalar local
  slots and operand-stack reservation are part of the guest Stack frame and are
  zeroed for determinism; their Rust `Vec` metadata is covered by the same
  `call` base, not charged twice.)
- Every addition and multiplication is checked (`u64`); overflow is
  `GasOverflow` (402). The load is charged from the call's `GasMeter` before any
  guest-memory allocation/copy and before any instruction, so the remaining
  meter is the execution budget. If the charge fails, the load returns
  `OutOfGas` (400) with the meter unchanged and no interpreter exists to
  execute. There are no refunds; optional call-time re-hash is not enabled in
  v1, so it adds no charge.

The MIR lift (`MIRCharge(schedule, mirRun)`,
`docs/design/verification-plan.md` G4/G7) includes this one-time per-call load
term using the same canonical container length, statics and entry-frame byte
counts, plus worst-case page overlay for each MIR access as explained in §2.
That gives `VMCost(vmRun) ≤ MIRCharge(mirRun)` (an upper bound, not equality);
`GAS_LEFT` in MIR is modeled as a non-deterministic value
`>= Budget - MIRCharge` so branching on gas does not diverge from the exact VM
meter when `VMCost < MIRCharge` (T6 G7).

---

## 4. Relation to NEAR gas (Tgas)

This mapping is **documentation/deployment policy, not part of `vm-gas`**.

- NEAR meters the *interpreter wasm* with `finite-wasm` instrumentation at
  basic-block boundaries (since protocol 84, Wasmtime/Winch; see nearone blog
  "Replacing NEAR's Contract VM with Wasmtime", 2026-07-01, and
  `docs/research/near-constraints.md`). NEAR gas units:
  **1 Tgas ≈ 1 ms of compute**, **1000 Tgas per chunk cap**, **1 PGas
  (1000 Tgas) per transaction** total
  (`https://docs.near.org/protocol/transactions/gas`; Nomicon
  `https://nomicon.io/RuntimeSpec/Preparation`, checked Dec 2026).
  If the finite-wasm outer budget would go negative the call stops with a
  gas-exhaustion host error (`GasExceeded` / `GasLimitExceeded` across
  protocol/neartypes); `MemoryAccessViolation` is the consensus stack-height
  limit (`max_stack_height = 262_144` bytes), not gas exhaustion.
- There are **two meters**: the outer wasm gas is the hard, host-enforced
  ceiling; the inner `vm-gas` (`gas-v1` abstract cycles) is the deterministic
  contract-visible budget (`docs/design/architecture.md` §5). The interpreter
  uses `vm_budget = floor((prepaid_gas - pinned overhead) / k)`, with
  `k > 0` outer-gas units per VM cycle and `outer(s) <= k * vm(s)` for
  successful charged steps/syscalls. A terminal attempt can consume zero inner
  gas: `PUSH_CONST` with 1 cycle left decodes, fails its charge and returns
  `OutOfGas` with the meter unchanged. Pinned overhead must additionally bound
  terminal decode/validation/error-return work, including failure at later
  memory/syscall charges (prior successful charges remain spent). Thus the
  call-level obligation is `outer(call) <= pinned overhead + k * vm_spent(call)`.
  Reserve for one terminal attempt per call under enforced input/resource caps;
  the wrapper must stop on the first trap, not retry under the same reservation.
  Do not divide a zero-charge terminal cost by zero.
  Pinned overhead is a deterministic affine startup bound
  `pinned_overhead = C_base + C_code * container_len + C_in * input_len`
  (plus any fixed `memory_size` term), covering State-mode `.rvm` storage reads,
  section parsing/walking and entry-frame setup before the first `step()`, and
  terminal failed-charge decode/validation/error-return work. `container_len` is
  the raw container length (so an optional `MANIFEST` and parsing it are covered
  by overhead), while contract-visible `mem_init` uses the canonical
  manifest-free length (§3.4). Reject prepaid below overhead before subtraction;
  overhead is deterministic/prepaid-based and excludes observed `used_gas`
  (diagnostics only). It must guarantee that an inner `OutOfGas` cannot be
  reached *after* the outer wasm budget is exhausted in a way that depends on
  wasm instrumentation (outer remains the ceiling; deployment policy pins the
  conversion).
- **Interpreter overhead estimate: 50–200×** native WASM gas per MIR op
  (`docs/research/feasibility-brief.md`; `docs/research/near-constraints.md`;
  CONVENTIONS §9). Abstract cycles are not wasm gas instructions; the
  conversion factor is a deployment parameter chosen with headroom so that
  `gas-v1` exhaustion occurs before the outer budget dies for the same run.
  Phase 0 must measure min/median/max outer gas per VM cycle by opcode,
  including cheap ops and syscalls, and absolute outer cost of failed-charge
  terminal attempts. Pin `k` from the worst case with headroom, not the average,
  and bound terminal work in overhead; re-pin per build/protocol.
  Benchmark topics must calibrate syscall host costs as well as cheap compute
  loops. Under the pre-review schedule, `STORAGE_WRITE` was priced below
  `STORAGE_READ_COLD` and unpriced key/evicted bytes could dominate `k` by
  ~100×, inflating the outer Tgas reservation of a 26-cycle scalar addition and
  starving compute-heavy policy predicates. The re-anchored schedule (§9.2)
  scales storage/log bases 40–80×, charges key bytes plus worst-case
  value/evicted-value bounds, and drops unsupported `STORAGE_SCAN_RANGE`; k is
  then pinned by worst-case cheap opcodes, not by an under-priced syscall.
  Benchmarks in a NEAR sandbox (Phase 0) are the place to calibrate it
  (`docs/roadmap.md`); the schedule itself carries no Tgas numbers.
- NEAR's outer wasm gas is *not* part of the deterministic contract-visible
  semantics; two runs with the same VM inputs and sufficient outer gas agree
  exactly on VM result and VM gas (`docs/design/architecture.md` §7).

---

Compact operands/LEB are bytecode-v2 candidates only: v1's fixed-width operands
and no-LEB rule simplify decoding/proofs. No full register ISA or JIT/AOT change
is planned for v1; AOT would still require deterministic metering. Storage-heavy
schedule costs dwarf cheap loop opcodes, so any encoding/ISA proposal needs
compute-loop measurements as well as storage-heavy benchmarks (roadmap Phase 0).

## 5. Versioning, determinism, and the manifest

- The schedule identifier is `vm_spec::GAS_SCHEDULE_ID_V1 = "gas-v1"`. The
  manifest's `gas_schedule_id` field records it (`CONVENTIONS.md` §10;
  `vm_spec::manifest::ContractDeployManifestV1`), and `IsRunByVm` requires
  `manifest.gas_schedule_id ≡ schedule.id` (`docs/design/trust-model.md`
  §4.2). A bytecode/profile pair is tied to a schedule id; loading a
  manifest with a different id is `GasScheduleMismatch` (401).
- Costs/notes live in exactly three synchronized places: `gas-v1.json`,
  `gas-v1.md`, and `crates/vm-gas/src/lib.rs` const tables. The conformance
  test diffs JSON vs compiled tables; numbers must match exactly. Any cost
  change, new cost name, or changed charging rule on the same schedule is a
  **new schedule version/id** (never an in-place edit once a contract that
  depends on it could be deployed).
- Determinism sources: no wall-clock, no wasm gas, no randomness; warm/cold/
  dirty derived from the access trace; layout deterministic
  (`docs/design/memory-model.md` §2); syscall warm/cold decided by host
  warm-set semantics and recorded in the host trace; arithmetic and encoding
  determinism inherited from bytecode-v1. The interpreter's wasm gas is an
  outer resource ceiling, not a VM semantic (`architecture.md` §7).

---

## 6. Out-of-gas semantics

- Exhaustion is `ErrorCode::OutOfGas` (400): `GasMeter::charge` returns
  `Err(OutOfGas)` without changing `remaining`; the interpreter traps with
  that code as the call's single terminal event. All gas is charged before
  the step's guest-visible effect, so no partially executed step is visible.
- **Atomic revert:** NEAR reverts a failed contract call atomically — storage
  writes and state changes are discarded and the call fails with the status
  (`docs/design/CONVENTIONS.md` §3/§8; architecture §6). NEAR does **not** roll
  back logs emitted before a failed call: `log_utf8` output emitted before a
  trap remains in `ExecutionOutcome.logs`. The NEAR adapter therefore buffers
  `EMIT_LOG` events in wasm memory (bounded by `CumulativeLogBudget`) and flushes
  them only immediately before a successful `value_return`; on trap/abort/out-of-gas
  buffered events are discarded and no `log_utf8` call is made (syscalls-v1 §4.6).
  The VM does not need transactional guest memory; it commits only through
  NEAR host calls, which revert together.
- **Refinement mapping:** Rattle's backend theorem allows the escape "every
  fair run … corresponds to a fair run of its MIR, **unless the process is
  killed**" (`rattle: compiler/backend/refinement/README.md`). `OutOfGas` maps
  onto that killed-run escape: a gas-limited VM run that dies with `OutOfGas`
  has no obligation to correspond to a completed MIR run. This is a proof
  subject, not an assumption: `AllowedVmEscape` in `IsRunByVm` names
  `VmEndsOutOfGas` as one of the allowed escapes, and a separate `progress`
  lemma must hold so a MIR run that completes within budget `G` is not
  excused by the escape (`docs/design/trust-model.md` §4.1–§4.3). The
  schedule is part of the theorem statement (`schedule.id ≡ "gas-v1"`).
- Traps other than `OutOfGas` (resource aborts mirroring MIR `AbortKind`,
  `UserAbort`, `Unreachable`, memory/syscall faults) are handled by the
  same escape list / MIR-abort mapping; see `docs/design/trust-model.md`
  §4.2 and architecture §6.

---

## 7. Not in v1

- **No additional precompiles beyond `keccak256`, `ecrecover`, and `muldiv256`**
  (e.g. ashen's `sha2_256`, `blake3`, `verify_sig`, `alt_bn128`, …): only bounded
  read-only `KECCAK256` (ID 9), `ECRECOVER` (ID 10), and `MULDIV256` (ID 11) are
  priced in `gas-v1`; further precompiles are post-v1 and need their own
  subset/semantics/gas story.
- **No cross-contract `call`/`static_call` syscalls** (ashen has them): NEAR
  cross-contract calls are asynchronous promises and Rattle MIR v1 has no
  promise/async surface; single-threaded target (CONVENTIONS §3/§7/§13;
  `docs/design/ashen-alignment.md` §4).
- No `access_list_add`, `prefetch_key`, `gas_limit`, `balance_of`,
  `self_balance`, `block_hash`, `block_header`, `create`, `random_beacon`
  (ashen extras; `read_context` covers v1 metadata).
- No runtime JSON parsing/serde, no profiling modules, no dynamic schedule
  loading, no AOT/JIT pricing tiers — `vm-gas` only has compiled tables and
  the meter.
- No on-chain conversion table from abstract cycles to NEAR Tgas (§4 is docs
  only; outer wasm gas is the ceiling).
- No pointer-provenance or mapping costs (rejected in subset, CONVENTIONS
  §5).

---

## 8. Opcode → category mapping (summary)

Full mapping is `opcode_category` in `crates/vm-gas/src/lib.rs`; the
exhaustive machine-readable copy lives in `gas-v1.json`
(`tables.opcode_category_map`) and is diffed against it by `vm-conformance`.
Each cost below applies per bytecode instruction, not once per MIR statement;
add predecode and any memory/syscall charges (§2):

| Category (cost) | Opcodes |
| --- | --- |
| `assign` (1) | `PUSH_CONST`, `PUSH_STATIC`, `GET_LOCAL`, `SET_LOCAL` |
| `stack` (1) | `POP`, `DUP`, `SWAP` |
| `arith` (1) | `UNARY_NEG`, `UNARY_NOT`, `UNARY_ABS`, `BINARY_ADD`, `BINARY_SUB`, `BINARY_MIN`, `BINARY_MAX`, `BINARY_BIT_AND`, `BINARY_BIT_OR`, `BINARY_BIT_XOR`, `BINARY_BIT_NAND` |
| `shift_bitmanip` (2) | `UNARY_LEADING_ZEROS`, `UNARY_TRAILING_ZEROS`, `UNARY_COUNT_ONES`, `UNARY_SWAP_BYTES`, `UNARY_REVERSE_BITS`, `BINARY_SHL`, `BINARY_SHR`, `BINARY_ROTATE_LEFT`, `BINARY_ROTATE_RIGHT`, `BINARY_BIT_DEPOSIT`, `BINARY_BIT_EXTRACT` |
| `mul` (5) | `BINARY_MUL`, `BINARY_CARRYLESS_MUL` |
| `div_rem` (20) | `BINARY_DIV`, `BINARY_REM` |
| `compare` (1) | `BINARY_EQ`, `BINARY_NE`, `BINARY_LT`, `BINARY_LE`, `BINARY_GT`, `BINARY_GE`, `BINARY_THREE_WAY` |
| `load` (2) | `LOAD` |
| `store` (2) | `STORE` |
| `address_of` (1) | `ADDRESS_OF` |
| `alloc_storage` (50) | `ALLOC_STORAGE` |
| `free_storage` (2) | `FREE_STORAGE` |
| `cast` (2) | `CAST`, `TRUNCATING_CAST`, `SATURATING_CAST`, `BIT_CAST` |
| `aggregate` (4) | `CONSTRUCT`, `EXTRACT`, `VARIANT_OF`, `VARIANT_AT` |
| `layout_query` (1) | `SIZE_OF`, `ALIGN_OF` |
| `branch` (2) | `JUMP`, `JUMP_IF_ZERO`, `EXIT` |
| `switch` (2) | `SWITCH` |
| `label` (1) | `LABEL` (legacy/hand-written only; lowerer strips labels and branches to raw offsets) |
| `call` (10) | `CALL` |
| `return` (5) | `RETURN` |
| `abort` (1) | `ABORT`, `UNREACHABLE` |
| `syscall` (1) | `SYSCALL` |

---

## 9. Carried from ashen vs. divergences

### 9.1 Numbers carried unchanged from ashen

From `ashen: docs/gas-schedules/gas-v1.json` and
`ashen: crates/vm-gas/src/lib.rs` (reference checkout, not vendored):

- **Opcode anchors:** `alu` 1 → our `arith` 1 (and the 1-cycle new
  categories `assign`, `stack`, `compare`, `label`, `abort`, `syscall` use
  the same anchor); `shift_bitmanip` 2 → our `shift_bitmanip` 2;
  `branch_jump` 2 → our `branch` 2; `mul` 5 → our `mul` 5; `div_rem` 20 →
  our `div_rem` 20.
- **Memory/page costs (the 11 ashen numbers, names and numbers; `mem_init` is
  new below):**
  `load_warm_stack_rodata_aligned` 2, `load_cold_stack_rodata` 6,
  `load_warm_heap_data` 4, `load_cold_heap_data` 10,
  `store_warm_stack` 2, `store_warm_heap_data` 6,
  `store_cold_heap_data` 12, `page_boundary_cross_penalty` 4,
  `page_fault_first_touch` 50, `dirty_page_first_write` 10,
  `predecode_per_byte` 1. Only note wording changed for
  `page_fault_first_touch`/`predecode_per_byte` to say "pricing overlay"/
  decode dispatch; numbers identical.
- **Syscall costs carried unchanged from ashen:** dispatch base 30; `gas_left`
  base 5; `read_context` base 20. The storage/log entries are re-anchored (§9.2);
  `storage_scan_range` is unsupported in v1 and has no schedule entry.
- `words32(bytes) = ceil(bytes / 32)`; abstract-cycle denomination; JSON
  `id/version/schema_version/notes/tables` schema with the same three tables.
  `GasMeter::refund` retains its clamped arithmetic only in `#[cfg(test)]`
  (test-only helper, not a runtime API).

### 9.2 Divergences / new choices

- **Lowered-instruction-sequence pricing** instead of per-RV64-opcode; the five ashen opcode
  categories are replaced by 22 MIR/bytecode categories (§8).
- **New opcode categories and chosen numbers** (no ashen counterpart unless
  noted): `cast` 2, `aggregate` 4, `layout_query` 1, `load` 2, `store` 2,
  `address_of` 1, `free_storage` 2, `switch` 2, `call` 10, `return` 5;
  `alloc_storage` 50 is anchored at ashen's `page_fault_first_touch` 50 as
  the `WithStorage` block first-touch analogue; `assign`/`stack`/`compare`/
  `label`/`abort`/`syscall` 1 are anchored at ashen's `alu` 1; `branch` 2
  and `shift_bitmanip` 2, `mul` 5, `div_rem` 20 carry ashen numbers
  directly.
- **Page semantics:** ashen's literal page faults/`Guard` region are not
  copied; `page_fault_first_touch`/`dirty_page_first_write`/boundary penalty
  are pricing overlay events only, never guest faults (`docs/design/
  memory-model.md` §7; `docs/design/ashen-alignment.md` §2). `alloc_storage`
  50 is the allocation base; `ALLOC_STORAGE` additionally pays
  `mem_zero_per_32b * words32(size)` and per-page `page_fault_first_touch` +
  `dirty_page_first_write` over its pages, marking them warm and dirty (no
  flat-50 warm shortcut).
- **Load-time memory init and bulk memory costs:** `mem_init` 1 charges
  `canonical_manifest_free_len + sum(static bytes)` per byte at program load
  (manifest-invariant, before guest-memory allocation/copy and before the first
  instruction); entry-frame zeroing is `words32(frame_bytes_for(entry)) *
  mem_zero_per_32b`. New `mem_copy_per_32b` 2 and `mem_zero_per_32b` 1 price
  aggregate copies and zero-fills, fixing multi-megabyte copy/zero
  amplification; the load term is included in the MIR lift's one-time term
  (§3.4). Optional `MANIFEST` bytes are excluded from `load_cost` so manifest
  embedding cannot change gas or OutOfGas boundaries.
- **Syscall schema and re-anchoring:** ashen's `per_32b` and `per_topic`
  fields become `per_32b_input` and `per_32b_output` in `gas-v1.json` and the
  fixed `SyscallCost { base, per_32b_input, per_32b_output }`. Storage/log base
  costs are scaled 40–80× onto NEAR's host-to-interpreter ratio:
  `storage_read_warm` 8000 (input 4 / output 4), `storage_read_cold` 24000
  (input 8 / output 8), `storage_write` 32000 (input 8; above cold read base),
  `storage_remove` 12000 (input 4), `emit_log` 6000 (input 800 / output 160),
  `kernel_call` 500 (input 4 / output 4; parity with the synchronous internal
  dispatch boundary and no receipt), `keccak256` 2000 (input 6 / output 0;
  capped at `MAX_PRECOMPILE_INPUT_BYTES_V1`, fixed 32B output), `ecrecover`
  3000 (input 4 / output 0; fixed 128B EVM input, fixed 32B output), and
  `muldiv256` 5000 (input 8 / output 0; fixed 96B BE input, fixed 32B BE output
  on success).
  `storage_read_*` input = declared `key_len`, output = declared `out_len` +
  worst-case full-value bound; `storage_write` input = declared `key_len +
  val_len` + worst-case evicted bound; `storage_remove` input = `key_len`;
  `emit_log` input is `topic_count * 32` (validated count 0..=4, so
  `words32(input) == topic_count`; `topics_len == 0` is zero topics) and
  output is declared `data_len` (`words32(data_len) * 160`), reconciling the
  length-prefixed blob with 32-byte-topic pricing without schema changes.
  `STORAGE_SCAN_RANGE` (ID 5) is removed from
  gas-v1 and returns `UnsupportedHostOperation` (603) without a charge entry,
  because NEAR has no native prefix scan and an adapter index cannot bound
  `outer(s) <= k * vm(s)`.
- **Syscall IDs renumbered** 1..=11 for rattle-vm (`vm_spec::syscalls::v1`,
  CONVENTIONS §7/§14) rather than ashen's IDs; ID 5 `STORAGE_SCAN_RANGE`
  remains assigned but unsupported (603, no gas entry); ID 7 `STORAGE_REMOVE`
  handles key hygiene; ID 8 `KERNEL_CALL` handles VM-internal synchronous
  dispatch; IDs 9–11 (`KECCAK256`, `ECRECOVER`, `MULDIV256`) provide bounded
  read-only compute precompiles; no NEAR cross-contract `call`/`static_call`
  or other ashen extras (§7).
- **`GasCategory` meaning:** our `GasCategory` enum names the JSON cost
  categories (opcode + memory entries) and powers `GasSchedule::category` /
  `ashen: crates/vm-gas/src/lib.rs`'s `GasCategory` is a profiling breakdown
  label (`Execution`, `Memory`, `StorageRead`, …) tied to its profiling
  modules, which are not in `vm-gas` runtime.
- **Compiled-in tables only** (no runtime JSON/serde); `gas-v1.json` is a
  conformance artifact, not read at runtime.
- **`GasMeter::refund`** caps `remaining` at `limit` (ashen's `saturating_add`
  can exceed `limit`, making `consumed() = limit - remaining` underflow); the
  clamped method is compiled only under `#[cfg(test)]` and is not part of the
  runtime API. V1 execution/charging never calls it and no execution path may
  add refunds (CONVENTIONS §15).
- **Charging point details fixed here:** predecode charged per instruction
  dispatch (no decode cache); `SWITCH` flattened to fixed 12-byte
  `(key, target)` entries so `encoded_instruction_len` is O(1) before the
  charge; `LABEL` never emitted by the lowerer (raw offsets), so optional
  markers cannot perturb MIRCharge; memory overlay rules (single boundary
  penalty, first-touch 50 per cold page, dirty 10 per first write, warm/cold
  base by region class, stack store always `store_warm_stack`); combined
  pre-effect charge for all multi-range instructions; bulk `mem_copy_per_32b`
  and `mem_zero_per_32b` terms; syscall output pages marked only over actual
  written bytes while permission validation covers declared capacity; syscall
  buffer transfer priced by per-32B terms without extra LOAD/STORE overlay
  charges; `ALLOC_STORAGE`/`CALL` zeroing pays `mem_zero_per_32b` plus page
  overlay; all gas charged before effect. These are v1 definitions and part of
  the conformance gas snapshot.
- **NEAR relation** documentation only: outer wasm gas vs inner `gas-v1`,
  1 Tgas ≈ 1 ms, 1000 Tgas/chunk, 1 PGas/tx, 50–200× interpreter overhead
  estimate (§4); no Tgas numbers in `vm-gas`.

References: `docs/gas-schedules/gas-v1.{json,md}`,
`crates/vm-gas/src/lib.rs`, `crates/vm-spec/src/opcodes.rs`,
`crates/vm-spec/src/syscalls.rs`, `crates/vm-spec/src/error.rs`,
`crates/vm-spec/src/manifest.rs`, `docs/design/trust-model.md`,
`docs/design/memory-model.md`, `docs/design/architecture.md`,
`ashen: crates/vm-gas/src/lib.rs`, `ashen: docs/gas-schedules/gas-v1.json`,
`ashen: crates/vm-memory/src/lib.rs`, `rattle:
compiler/backend/refinement/README.md`,
`https://docs.near.org/protocol/transactions/gas`,
`https://nomicon.io/RuntimeSpec/Preparation`.
