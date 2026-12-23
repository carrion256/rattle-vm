# vm-exec-core

Decode + execute one `.rvm` v1 instruction per call (`docs/design/interpreter.md`,
`docs/design/bytecode-v1.md` §5–§6).

- `decode_at(code, offset) -> Result<DecodedOp, VmError>` decodes one instruction from a
  function's `CODE` slice (`code` is the per-function slice; `offset` is the byte offset
  relative to its start, i.e. `VmState::pc`). Every `vm_spec::opcodes::Opcode` variant is
  decoded with its inline operands (`OperandRef`, `PlaceEnc`, projections, `SWITCH` arm
  tables, immediates); unassigned/reserved opcode numbers are `ErrorCode::BadOpcode`,
  truncated operands are `ErrorCode::BadCode`.
- `VmState` holds the current frame (pc, locals, operand stack of `Word`), an explicit
  call-frame stack `Vec<Frame>` (guest calls never use wasm recursion, Q9), guest
  frame/arena bookkeeping and the loaded `Program` metadata.
- `step(state, memory, syscalls, gas, schedule)` fetches/decodes at `state.pc`, charges
  opcode base + `predecode_per_byte × encoded_instruction_len` (gas-v1 §3.1)
  **before** executing, then dispatches. Returns `StepOutcome::Continue`
  or `StepOutcome::Halted(ExitReason::Return(value))`; traps and faults are `VmError`.
- `Program::parse(&container)` is the minimal `.rvm` loader used by `vm-interp`
  (header/directory via `vm_spec::bytecode`, `FUNCTIONS`/`TYPES`/`CONSTS`/`STATICS`/`CODE`/
  `SUBSET` sections). Full deploy validation is `vm-validate`'s job.

Real, tested semantics: `RETURN`, `JUMP`, `JUMP_IF_ZERO`, `EXIT` (alias of `JUMP`), `LABEL`,
`PUSH_CONST`, `PUSH_STATIC`, `POP`, `DUP`, `SWAP`, `GET_LOCAL`, `SET_LOCAL` (scalar and
aggregate), `SWITCH`, `LOAD`/`STORE`/`ADDRESS_OF`/`VARIANT_AT` (place projections,
alignment/region/permission faults, zero-size and address-0 rules, aggregate copy,
enum tags), all 0x04xx unary/binary integer ops, the four casts, `SIZE_OF`,
`ALIGN_OF`, `ABORT`/`UNREACHABLE` traps, and `SYSCALL` wiring.
`CALL`/aggregate `RETURN` (slab-backed frames, argument/return marshalling, mark
restoration, depth/frame-byte traps), `ALLOC_STORAGE`/`FREE_STORAGE`, and
`CONSTRUCT`/`EXTRACT`/`VARIANT_OF` are implemented and tested. All opcodes are
implemented with no stubs remaining in `vm-exec-core`; full deploy validation is
`vm-validate`'s job.

What is trusted here: the interpreter step is trusted to implement the VM semantics (the
AnTT refinement theorem is Phase 2's guarantee, not this crate's). Kani harnesses are
supplemental only. `no_std`, `forbid(unsafe_code)`, no external dependencies; only `core`
and `alloc` (for the loaded program/section metadata).
