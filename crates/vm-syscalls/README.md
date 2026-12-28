# vm-syscalls

Stable **syscall ABI v1** host boundary for rattle-vm (`docs/design/CONVENTIONS.md` §7,
`docs/design/syscalls-v1.md`).

- `SyscallHandler::ecall(id, args, memory, gas, schedule) -> Result<u64, ErrorCode>` is the
  **only** door out of the VM. It mirrors `ashen: crates/vm-syscalls/src/lib.rs` (synchronous,
  continuation style) but passes the popped VM argument slots `a0..a{arity-1}` and returns the
  single result slot value.
- Numeric IDs and arities come from `vm_spec::syscalls::v1` (IDs 1..=11; ID 5 scan is deferred/603 in v1; ID 8 is VM-internal KERNEL_CALL; IDs 9..=11 are KECCAK256, ECRECOVER, MULDIV256 precompiles); IDs 0 and >= 64 are
  reserved. `v1` is re-exported here.
- Helpers: `arity(id)`, `gas_cost_name_v1(id)`, `storage_read_cost_name(warm)`,
  `charge_syscall` / `charge_syscall_cost` (dispatch base + entry base + per-32B input/output),
  `read_guest_bytes` / `write_guest_bytes` (pointer/length argument helpers).
- `NullSyscallHandler` (rejects everything) and `TestSyscallHandler` (shared test host;
  `TestSyscallMode::{Reference, RejectAll, DeterministicTestHost}`, records the last call and a
  call trace) are available for tests and conformance harnesses. Deterministic mode validates,
  charges, and serves a state-backed in-memory KV/context/log mock matching `syscalls-v1`
  §4.2–§4.6. For multi-call tests, `next_call` carries only the mode and KV ledger
  forward; each invocation starts with fresh budgets, cold keys and an empty trace.

What is trusted here: nothing executes and no concrete chain is implemented; the trait is the
boundary the interpreter calls and a host adapter implements. `no_std`, `forbid(unsafe_code)`,
no external dependencies; test handlers allocate trace/log/KV state, while core interpreter
step paths remain allocation-free.

Byte encodings of arguments/outputs and per-syscall semantics live in
`docs/design/syscalls-v1.md`.
