# vm-interp

Reference interpreter for rattle-vm v1 and the basis of the NEAR WASM contract
artifact (`docs/design/interpreter.md`).

- `Interpreter { state: VmState, memory: LinearMemory, gas: GasMeter, schedule: &'static GasSchedule }`.
- `Interpreter::new(bytecode, memory_size, gas_limit)` loads a `.rvm` container, partitions
  guest memory into the fixed regions (`Executable`, `ReadOnly`, `Heap`, `Stack`), copies
  statics into `ReadOnly`, and sets up the entry frame for function 0.
  `new_with_entry(..., entry_fn)` selects another entry index; `enter(fn_index, args)` starts
  an arbitrary entry with scalar argument slots (conformance / host marshalling helper).
- `step(&mut syscalls)` = one `vm_exec_core::step`; `run(&mut syscalls, max_steps)` loops until
  the entry function returns (`ExitReason::Return(value)`); `gas_remaining()` returns VM gas.
- What it minimally validates: header/directory (`vm_spec::bytecode::parse_container`),
  mandatory sections, `SUBSET` profile, section body structure and a few bounds checks
  (`vm_exec_core::Program::parse`). Full validation is `vm-validate`'s job at deploy time;
  dynamic traps (gas, stack/heap, memory, arithmetic, syscall statuses) are enforced at run time.
- What it does not do: verify proofs, check the manifest, convert NeAR wasm gas to `gas-v1`
  cycles, implement chain host functions (those live behind `vm_syscalls::SyscallHandler`).

`no_std`, `forbid(unsafe_code)`, `core`/`alloc` only (no external crates). wasm32 build notes
(size budget < ~300 KB, `opt-level=z`, `panic=abort`, allocator supplied by the contract
artifact) are in `docs/design/interpreter.md` §wasm32 build notes.
