# vm-gas

Compiled-in `gas-v1` schedule, `GasMeter`, `words32` and cost lookups for
**rattle-vm v1** (`#![no_std]`, `#![forbid(unsafe_code)]`, deps: `vm-types`,
`vm-spec`). Design authority: `docs/design/gas-v1.md`;
human tables: `docs/gas-schedules/gas-v1.md`; canonical machine-readable
artifact: `docs/gas-schedules/gas-v1.json`; decisions:
`docs/design/CONVENTIONS.md` §9.

## What this crate guarantees

- All costs are **abstract cycles**, compiled into `const` tables — no runtime
  JSON parsing, no wall-clock, no wasm-gas input. The numbers in the compiled
  tables (`OPCODE_COST_TABLE_V1`, `MEMORY_COST_TABLE_V1`,
  `SYSCALL_COST_TABLE_V1`) match `gas-v1.json` exactly (names, numbers and
  notes); `vm-conformance` diffs them.
- Every `vm_spec::opcodes::Opcode` variant has a positive cost
  (`opcode_category` is an exhaustive match; a new opcode fails to compile
  until priced).
- `GasMeter::charge` returns `ErrorCode::OutOfGas` (400) and leaves the meter
  unchanged; `refund` is capped at `limit`.
- `words32(bytes) = ceil(bytes / 32)` (0 → 0), ashen parity.

## API (fixed surface)

```text
words32(bytes: u64) -> u64
GasMeter::new(limit) -> Self ; limit()/remaining()/consumed() -> Gas
GasMeter::charge(amount) -> Result<(), ErrorCode> ; refund(amount)
GasCategory (names match gas-v1.json `name` keys; as_str()/from_name())
GasSchedule::v1() -> &'static GasSchedule
  opcode(Opcode) -> Gas
  category(GasCategory) -> Gas
  memory(name: &str) -> Option<Gas>
  syscall(SyscallId) -> Option<&'static SyscallCost>
  syscall_dispatch_base() -> Gas
SyscallCost { base, per_32b_input, per_32b_output }
```

Notes on the fixed surface:

- `syscall(3)` (`STORAGE_READ`) returns the **warm** entry
  (`storage_read_warm`). Warm vs cold is a host decision; pick cold with
  `storage_read(false)` or `syscall_by_name("storage_read_cold")`.
- `syscall_dispatch_base()` is `30` and is charged in addition to every syscall
  entry's `base + per_32b_input*words32(in) + per_32b_output*words32(out)`.
- `emit_log` maps topics (32-byte words) to `per_32b_input` (20) and data bytes
  to `per_32b_output` (4), so the total is
  `30 + 150 + topics*20 + words32(data)*4` (see
  `docs/gas-schedules/gas-v1.md`).

Optional extras beyond the fixed API (convenience / conformance):

- `opcode_category(Opcode) -> GasCategory` (free const fn), `opcode_cost_by_name`,
  `syscall_by_name(name) -> Option<&'static SyscallCost>`, `storage_read(warm)`,
  `opcode_costs()/memory_costs()/syscall_costs()` returning the compiled entry
  tables (`OpcodeCostEntry`, `MemoryCostEntry`, `SyscallCostEntry`), and
  `SYSCALL_DISPATCH_BASE_V1 = 30`.

## Tests

`cargo test -p vm-gas` covers `words32` rounding, charge/refund/out-of-gas
semantics, per-category and per-opcode spot costs, exhaustive opcode pricing,
table-vs-lookup agreement, and syscall warm/cold/ID mappings.

References: `ashen: crates/vm-gas/src/lib.rs`,
`ashen: docs/gas-schedules/gas-v1.json` (reference checkout, not vendored).
