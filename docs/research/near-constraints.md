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
  charge = 64 bytes + locals). If the budget would go negative: contract stops with
  `MemoryAccessViolation`.
- Wasmtime with the Winch backend superseded NearVM as of protocol 84; median
  per-call ~500 µs p50, ~20 ms p99.

## What this means for rattle-vm

- Interpreter wasm must be `no_std`-ish, lean (< ~300 KB wasm32), one memory, one
  table. NEAR's own wasm gas is the outer budget; `vm-gas` (`gas-v1`) is the
  deterministic contract-visible schedule.
- Guest address space is 32-bit and bounded to 128 MiB; guest pages (logical
  4 KiB for gas) sit inside the single linear memory.
- Interpreter loop overhead is estimated 50–200× native WASM gas per MIR op;
  contract bytecode can live in the wasm data section or in contract storage.
- NEAR has no synchronous cross-contract calls (promises are async) — v1 has no
  call/static_call syscalls; single-threaded assumption makes this simpler.
