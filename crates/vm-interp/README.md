# vm-interp

Reference interpreter for rattle-vm v1 and the basis of the NEAR WASM contract
artifact (`docs/design/interpreter.md`); the separate `rattle-near` crate builds
the wasm32 cdylib wrapper. Running
`cargo build -p vm-interp --target wasm32-unknown-unknown --release` compiles
the `no_std` library to `libvm_interp.rlib`, not a `.wasm` contract.

- `abi::HostCode`: frozen host-ABI codes 700–708 with numeric/name conversion
  and `Display` (`docs/design/CONVENTIONS.md` §15; `abi-and-lifecycle.md` §10.2).
  `rattle-near` emits these codes through its `abi_wire`/lifecycle host
  framing; interpreter traps remain `ErrorCode`.
- `Interpreter { state: VmState, memory: LinearMemory, gas: GasMeter, schedule: &'static GasSchedule }`.
- `Interpreter::new(bytecode, memory_size, gas_limit)` loads a `.rvm` container, partitions
  guest memory into the fixed regions (`Null` unmapped, `ReadOnly`, `Heap`,
  `StorageStack`, `Stack`), copies statics before locking `ReadOnly` (leaving it cold
  for pricing), and sets up the entry frame for function 0. The bytecode container is
  not mapped. Unused capacity past `stack_limit` is unmapped. Logical frame accounting
  includes `max_stack * 8` even though operand slots physically live in Vecs; frame
  aggregate locals and temp blocks live in guest-addressable `Stack` pages that are
  materialized lazily and reject guest `Place`/syscall accesses.
- Program load is metered first: `load_mem_init_cost(bytecode_bytes, statics_bytes,
  frame_bytes)` (checked; `gas-v1` §3.4 `mem_init` 1 cycle/byte) charges
  `bytecode_len + sum(static bytes) + frame_bytes_for(entry)` from `gas_limit`
  before guest-memory allocation/copy and before any instruction. A budget below
  the load cost returns `OutOfGas` (400) and no interpreter; `gas_remaining()` is
  the post-load execution budget.
  `new_with_entry(bytecode, memory_size, gas_limit, entry_fn, raw_input_bytes)` selects another
  entry index and copies raw entry bytes to `Heap.base` with `(ptr, len)` in the first two locals.
- `step(&mut syscalls)` = one `vm_exec_core::step`; `run(&mut syscalls, max_steps)` loops until
  the entry function returns (`ExitReason::Return(value)`); `gas_remaining()` returns VM gas.
- What it minimally validates: header/directory (`vm_spec::bytecode::parse_container`),
  mandatory sections, `SUBSET` profile, section body structure and a few bounds checks
  (`vm_exec_core::Program::parse`). Full validation is `vm-validate`'s deploy-time obligation
  (typed-stack, WithStorage balance and branch-target checks are enforced there);
  dynamic traps (gas, stack/heap, memory, arithmetic, syscall statuses) are enforced at run time.
- What it does not do: verify proofs, check the manifest, convert NeAR wasm gas to `gas-v1`
  cycles, implement chain host functions (those live behind `vm_syscalls::SyscallHandler`).

`no_std`, `forbid(unsafe_code)`, `core`/`alloc` only (no external crates). wasm32 build notes
(4 MiB deployment limit, `opt-level=2`, `panic=abort`, allocator supplied by the contract
artifact; `crates/rattle-near` supplies a bounded free-list heap) are in
`docs/design/interpreter.md` §wasm32 build notes.
