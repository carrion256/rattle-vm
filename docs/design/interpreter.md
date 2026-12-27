# Reference interpreter — `vm-exec-core` + `vm-interp`

**Status:** design, frozen for the v1 skeleton. Conforms to
`docs/design/CONVENTIONS.md` §3–§4, §8–§9, §12, §14 and
`docs/design/bytecode-v1.md` §4–§6. The decoder, state and step relation live in
`crates/vm-exec-core`; the loadable interpreter and step loop live in
`crates/vm-interp`. Q9 in `docs/open-questions.md` (explicit call-frame stack,
no wasm recursion) is the design driver for `VmState::frames`.

Evidence cited inline:
- `rattle: compiler/mir/src/body.rt` (`AbortKind`: `UserAbort`, `StackOverflow`,
  `HeapOverflow`, `TypeOverflow`, `TableOverflow`)
- `rattle: compiler/interpreter/src/language/operators.rt` (integer operator
  semantics, `Fault::Overflow`, `ShiftOutOfRange`)
- `rattle: compiler/interpreter/src/language/bits.rt` (`deposited`, `extracted`,
  `carryless_product`)
- `ashen: crates/vm-exec-core/src/lib.rs`, `ashen: crates/vm-interpreter/src/lib.rs`
  (step/`VmState`/`Interpreter` shape)

---

## 1. What the interpreter is and is not

It is a **library**: a `no_std` Rust interpreter intended to execute one `.rvm`
program per call inside a NEAR WASM wrapper (Phase 0, not yet implemented), with all host effects behind
`vm_syscalls::SyscallHandler`. One instruction per `step`, all mutable state
passed in (no globals).

It does **not** do:
- **Proof checking** (Rattle/AnTT is trusted; proofs are about MIR, not bytecode).
- **Deploy validation** — `vm-validate` checks the full container, subset
  allowlist, reachable branch targets, stack depths and layouts off-chain.
  WithStorage balance and typed-stack consistency are enforced; unreachable
  target checking is enforced for decoded targets and acceptance is not yet
  the full `ValidBytecode` predicate.
  `vm-exec-core::Program::parse` performs only the structural parsing needed to
  execute (see §Load), and `decode_at` rejects unassigned opcodes /
  malformed inline operands at run time as defense in depth.
- **Manifest verification** (hash, `proof_status`, `entry_points` are host/deploy
  data; the interpreter never trusts a manifest at run time).
- **NEAR host functions or the `gas-v1` → NEAR wasm-gas conversion** (adapter
  and Q4).
- Threads/atomics/floats/vectors/precompiles/cross-contract calls/async
  (`CONVENTIONS.md` §3, §13); there is no scheduling nondeterminism and no JSON.

What is trusted here: the step relation is trusted to implement the VM
semantics until the Phase 2 refinement theorem (`IsRunByVm` + `progress`,
`docs/design/trust-model.md` §4) and the "twins"/extraction work exist. Kani is
supplemental only (§Kani scope).

## 2. Step model

```
fetch + decode at state.pc (current function's CODE slice)
  → charge opcode(op) + encoded_len * PredecodePerByte  # one checked charge
  → execute one instruction
  → StepOutcome::Continue | StepOutcome::Halted(ExitReason::Return(v))
      or Err(VmError)                  # trap / fault
```

- **Fetch/decode**: `VmState::pc` is a byte offset into the current function's
  `CODE` slice (`code_offset..code_offset+code_len`, bytecode-v1 §3.7);
  Execution and boundary scans use the same decoder as `decode_at(code, pc)`,
  writing into a caller-owned slot to avoid copying the largest operand on
  every instruction. The decoder reads the `u16` opcode and its fixed-width inline
  operands (no LEB128 in v1): `OperandRef` (5 B), `PlaceEnc` (11 B header +
  projections), `SWITCH` arm tables, immediates. Unassigned/reserved opcode
  numbers → `BadOpcode` (107); truncated instructions or an offset at/after the
  end → `BadCode` (116). `SYSCALL` IDs decode as any `u16` and are validated at
  execution (`IllegalSyscall` 500).
- **Gas before semantics**: compute opcode base + encoded length ×
  `PredecodePerByte` with checked arithmetic, then charge once before the
  instruction does anything. If the charge fails the step returns
  `OutOfGas` (400) and no semantic effect of that instruction occurs. The
  `SYSCALL` instruction pays the same combined charge here; the handler
  charges dispatch base + entry base + per-32B in/out inside `ecall`
  (`docs/design/syscalls-v1.md` §3).
- **Determinism**: no wall clock, randomness, threads, floats, or
  address-dependent behavior. Same bytecode + same memory/statics + same host
  trace + same gas budget ⇒ same steps, gas and result. Guest addresses are
  fixed by the deterministic region layout (§Load).
- **`step` result**:

```rust
pub enum StepOutcome { Continue, Halted(ExitReason) }
pub enum ExitReason  { Return(Word) }
pub enum VmError { Trap(ErrorCode), Memory(ErrorCode), Gas(ErrorCode),
                   Syscall(ErrorCode), Decode(ErrorCode) }
```

  `VmError::code()` returns the `ErrorCode`; `From<ErrorCode>` classifies by
  hundred-range (`1xx` Decode, `2xx` Trap, `3xx` Memory, `4xx` Gas, `5xx`/`6xx`
  Syscall) and `Display` prints `vm <label>: <Name> (<number>)`.
- **Halted is idempotent and free**: once `state.halted` is set, `step`
  returns the same `Halted(reason)` without decoding or charging gas.

## 3. Value stack and locals frame shape

- **Slots are 64-bit** (`vm_types::Word`), canonical invariant per
  `vm_types::Value`: `bool` is 0/1; an `iN`/`uN` is its raw two's-complement
  bit pattern in the low N bits, zero-extended to 64 (`i8(-1)` is `0x00FF`);
  pointers/`u32` are in the low 32 bits, upper bits zero; aggregates are a
  `u32` guest address of an aggregate block in memory.
- **Operand stack**: `VmState::stack: Vec<Word>` for the current frame;
  suspended caller stacks live in the flat `VmState::slab: Vec<Word>` indexed by
  `FrameRecord::stack_base_idx`. The current-frame buffer is preallocated to the
  largest `FUNCTIONS.max_stack` and reused across calls, so CALL/RETURN do not
  allocate per-frame `Vec`s. Depth is bounded by the function's
  `FUNCTIONS.max_stack`; pushing past it traps `StackOverflow` (200). Two-operand
  instructions pop right (top) then left; pushes for multi-argument pushes are
  in order, first deepest. A pop on an empty stack traps `InternalError` (602) —
  unreachable for validated bytecode.
  - *Implementation note (deviation from bytecode-v1 §4.1):* the reference
    implementation keeps scalar slot stacks in interpreter-owned `Vec<Word>`
    buffers rather than in the guest `Stack` region. The operand stack is not
    guest-addressable (pointer-observing intrinsics are rejected, CONVENTIONS §5,
    and no instruction observes the stack's address), so this is not observable
    by a program. Aggregate local storage and temp blocks **do** live in the
    guest `Stack` region (below). Both storage strategies must reserve
    `max_stack * 8` logical guest Stack bytes in every frame
    (`state::frame_bytes_for`); using Vecs cannot bypass `StackOverflow` or
    change resource accounting.
- **Locals**: one slot per local in `VmState::locals: Vec<Word>` for the
  current frame (suspended caller locals live in `VmState::slab` from
  `FrameRecord::locals_base` to `stack_base_idx`), zeroed on frame entry
  (bytecode-v1 §4.2). `GET_LOCAL i`:
  - scalar/Unit (`TypeKind::{Unit,Bool,Int,Ref}`): push `locals[i]`;
  - aggregate (`Record`, `Enum`, `Array`): push `frame_base + local.offset`
    (`u32` zero-extended) — the aggregate's storage in the Stack region.
  `SET_LOCAL i`: pops one slot; scalar validates the canonical slot range
  for the local type (`Unit` 0, `Bool` 0/1, `Int` in its low N bits, `Ref`
  zero-extended u32; out of range traps `InvalidOperand` 209) and writes
  `locals[i] = slot`; aggregate treats the popped slot as a source pointer
  (must fit `u32`,
  else `BadAddress` 302), validates both ranges, charges their combined
  read/write overlay, marks warmth/dirty state, then reads `TYPES[local.ty].size`
  bytes (must be in one readable region and in bounds, else `3xx`) through a temporary copy and
  copies them to `frame_base + local.offset` (overlap-safe: copying a local
  onto itself, or overlapping aggregates, is safe). Size-0 aggregates write
  nothing.
- **Frame layout in the `Stack` region** (bytecode-v1 §4.2):

```
frame_base (8-aligned, grows upward from stack_base)
  +0                       aggregate local storage, local_bytes bytes; local i at
                           frame_base + local.offset (8-aligned)
  +local_bytes             temp block, temp_bytes bytes (8-aligned start)
frame_bytes = align_up(local_bytes + temp_bytes + max_stack * 8, 8)
stack_top   = frame_base + frame_bytes   (<= stack_limit, else StackOverflow)
```

  `ResourceLimits::max_stack_bytes` caps the whole region; `vm-interp` sizes it
  from `memory_size` (§Load). Each frame also records `heap_mark` (arena bump
  pointer at entry) and `storage_marks` (`WithStorage` marks). `max_frames`
  comes from `ResourceLimits::max_frames` (default 1024).
- **Aggregate temporaries**: one temp block per frame at `frame_base +
  local_bytes` (bytecode-v1 §4.3). Because MIR rvalues do not nest, at most one
  aggregate temporary is live per statement; producers (`CONSTRUCT`, `EXTRACT`
  of an aggregate field, `LOAD` of an aggregate, `CALL` returning an aggregate)
  write it to the temp block and push its address. `temp_bytes` validates the
  maximum needed; producers that need more than `temp_bytes` should trap
  `InternalError` (602).

## 4. Explicit call-frame stack (Q9 — no wasm recursion)

Guest calls never recurse in wasm. The interpreter loop is a single wasm
function iterating `step`; nested MIR calls are modelled by an explicit stack:

```rust
pub struct VmState {
    pub program: Program, pub fn_index: u32, pub pc: u32,
    pub locals: Vec<Word>, pub stack: Vec<Word>,   // current frame (reused buffers)
    pub frames: Vec<FrameRecord>,              // suspended callers, bottom = outermost
    pub slab: Vec<Word>,                       // suspended locals + operand slots
    pub marks_slab: Vec<GuestAddr>,            // suspended WithStorage marks
    pub halted: Option<ExitReason>,
    pub frame_base: GuestAddr, pub heap_mark: GuestAddr,
    pub storage_marks: Vec<GuestAddr>,
    pub stack_top: GuestAddr, pub layout: MemoryLayout, pub max_frames: u32,
}

pub struct FrameRecord {                       // fixed-size, Copy; no per-frame Vecs
    pub fn_index: u32, pub resume_pc: u32,     // caller fn and resume offset (after CALL)
    pub frame_base: GuestAddr,
    pub entry_heap_mark: GuestAddr,
    pub locals_base: usize,                    // slab index of caller locals
    pub stack_base_idx: usize,                 // slab index of caller operand stack
    pub marks_base_idx: usize,                 // marks_slab index of caller marks
    pub entry_storage_mark: (GuestAddr, usize),
}
```

On `CALL fn_index` (0x0700):

1. Look up `param_count`, locals, and the callee frame size from
   `FUNCTIONS[fn_index]`.
2. Check `frames.len() < max_frames` and that the callee frame
   (`align_up(local_bytes + temp_bytes + max_stack * 8, 8)` bytes at `stack_top`) fits
   `stack_limit`; otherwise trap `StackOverflow` (200).
3. Pop `param_count` argument slots (top = last argument), then allocate the
   callee frame: charge and record the Stack page overlay plus
   `mem_zero_per_32b * words32(frame_bytes)` and the per-parameter loop
   overhead `mem_copy_per_32b * param_count`, zero the frame, set
   `frame_base = stack_top`, and advance `stack_top`.
4. Marshal each parameter local `i = 0 .. param_count-1` from the popped list:
   scalar/Unit → check the slot is canonical for its type and store the word;
   aggregate → the popped slot is a source pointer (canonical u32; readable
   region/bounds for `TYPES[ty].size` bytes), charge and copy those bytes into
   the local's Stack storage. Zero-size aggregates access no memory.
5. Snapshot the caller **before** switching state: append the caller's
   locals and remaining operand slots to the preallocated `VmState::slab`
   (args already popped) and its `WithStorage` marks to `VmState::marks_slab`,
   then record `FrameRecord { fn_index, resume_pc: next_pc, frame_base,
   entry_heap_mark, locals_base, stack_base_idx, marks_base_idx,
   entry_storage_mark }`. Reuse the preallocated current-frame `locals`,
   `stack`, and `storage_marks` buffers for the callee (zeroed locals, empty
   stack/marks). Then switch: `fn_index = fn_index`, `pc = 0`,
   `heap_mark = heap arena cursor at call entry`, `storage_mark = shadow-stack
   arena mark at call entry`. The caller snapshot keeps the caller's own
   entry marks; the callee marks are call-site marks, so restoring them on
   return preserves caller allocations made before `CALL`.

On `RETURN` (0x0000):

1. Read the current function's `return_ty` and pop one slot (the return value).
2. If `frames` is non-empty: for an aggregate `return_ty`, the popped slot is a
   pointer to the callee's block. For non-zero `size`, check readable
   region/bounds, charge read/write overlays plus bulk copy, and copy into the
   **caller's** temp block at `caller.frame_base + caller.local_bytes`. For size
   zero, perform no memory access; either way push the caller temp address as the
   result slot (bytecode-v1 §4.5). For scalar/Unit push the popped word. The
   aggregate copy runs before arena unwind, so callee Heap/`WithStorage` blocks
   remain readable during the copy and are freed only afterwards. Then
   pop the `FrameRecord`, truncate `slab`/`marks_slab` back to the
   recorded bases while copying the caller's locals, operand stack, and marks
   back into the reused current-frame buffers, restore `fn_index`,
   `resume_pc`, `frame_base`, derived caller `stack_top`, `entry_heap_mark`,
   and `entry_storage_mark`, restore the heap and shadow-stack arenas to the
   callee's frame marks (call entry, freeing the callee's heap/WithStorage
   blocks), and leave the result on the caller's operand stack.
3. If `frames` is empty: for a non-zero aggregate return, validate the source
   pointer's readable region/bounds without copying, then charge the read
   overlay (including cold-page first-touch) plus `mem_copy_per_32b *
   words32(size)` before halting; the host copies the returned block out. A
   failed charge traps `OutOfGas` with `halted` unchanged. For zero-size
   aggregate, keep the popped slot. Set `state.halted =
   Some(ExitReason::Return(value))`.

`CALL` and aggregate-return copying are implemented; the caller-frame snapshot,
argument order/marshalling, frame zeroing, aggregate temp-block result, and
heap/storage mark restoration are covered by unit tests.

## 5. `WithStorage`: `ALLOC_STORAGE` / `FREE_STORAGE` (arena blocks)

`ALLOC_STORAGE ty, local` (0x0304, **implemented**), from MIR
`WithStorage(Local, Ty, body)`:

1. Validate the destination `local` is a scalar `Ref` (else `InvalidOperand`
   209) and `size = TYPES[ty].size`, `align = TYPES[ty].align`.
2. If `storage_marks.len() >= function.max_storage_depth` trap
   `StackOverflow` (200). Compute `addr = align_up(storage_arena.cursor(),
   align)`; overflow over `u32::MAX` is `BadAddress` (302), past
   `storage_limit` is `HeapOverflow` (201).
3. Price and charge the combined write-page overlay (first-touch/dirty) plus
   `mem_zero_per_32b * words32(size)` before mutating memory.
4. Allocate the block in the strict-LIFO `ShadowStackArena` (`StorageStack`
   region), record/mark its pages, zero-fill `size` bytes, and push `addr`
   onto `storage_marks`.
5. Store `addr` into `local`. Stack: 0→0.

`FREE_STORAGE` (0x0305, **implemented**): pop the most recent
`storage_marks` entry and restore the arena cursor exactly (LIFO; the lowerer
must preserve balance — bytecode-v1 §8.4; validator balance checking is
enforced). An empty `storage_marks` traps `InternalError` (602). On
`RETURN` the frame's `storage_mark` restores the arena to its entry state;
on any trap `Interpreter::step`/`run` unwind both arenas to their base and
clear the current frame's marks, releasing every remaining block.

`WithStorage` blocks live in the dedicated `StorageStack` region
`[storage_base, storage_limit)` (separate from dynamic `Heap`); there is no
per-block header.

## 6. Memory ops: `LOAD` / `STORE` / `ADDRESS_OF` / `VARIANT_AT` and projections

All four take a `PlaceEnc` (decoded to `PlaceEnc { ptr: OperandRef, ty: u32,
projections: PlaceProjections }`). Semantics follow bytecode-v1 §6.1–§6.3 and
§6.6 (all four operations are implemented and tested):

1. **Place evaluation** (inline operands only): resolve `ptr` (local slot or
   const) to a `u64` value; `> u32::MAX` → `BadAddress` (302); `addr = value as
   u32`, `cur_ty = ty`. For each projection left-to-right:
   - `Field{variant, field}`: `TYPES[cur_ty]` is `Record` (`variant` must be 0)
     or `Enum` (`variant < variant_count`); `addr += field.offset` (checked
     `u32`, overflow `BadAddress`); `cur_ty = field.ty`.
   - `Element(index)`: `TYPES[cur_ty]` is `Array`; index from the operand ref
     (scalar slot) `< count` (else `OutOfBounds` 303), `delta = index *
     elem_stride` in `u64`, `addr + delta <= u32::MAX` (else `BadAddress`),
     `addr += delta`, `cur_ty = elem_ty`.
   - `Further(n)`: `n` is signed 32-bit `isize` (sign-extended) or unsigned
     32-bit `usize`; other values → `BadAddress` (302). `delta = |n| *
     TYPES[cur_ty].size` in `u64` (zero for a zero-sized type), checked as above; add or subtract `delta`
     with underflow/overflow → `BadAddress`, `cur_ty` unchanged.
   - `Unaligned`: set `unaligned = true` (suppresses the alignment check for the
     final access only).
2. **Access checks** (deterministic order): (1) if `!unaligned` and
   `addr % TYPES[cur_ty].align != 0` → `UnalignedAccess` (301); (2) the accessed
   range must be inside one region: outside every region → `OutOfRegion` (300),
   crossing a region end → `OutOfBounds` (303), `addr + len > u32::MAX` →
   `BadAddress` (302) — all size arithmetic checked in `u64`; (3) permission and
   region: guest `LOAD` needs readable `ReadOnly`/`Heap`/`StorageStack`;
   guest `STORE` (and `VARIANT_AT`) needs writable `Heap`/`StorageStack`.
   `Stack` (VM-internal frames) is rejected by guest `LOAD`/`STORE`/`VARIANT_AT`
   with `AccessViolation` (304) and by syscall buffers with `BadSyscallArgument`
   (501); only VM-internal aggregate copies, including a `STORE` aggregate
   source read, use the internal accessors that may touch `Stack`.
   Writing `ReadOnly` → `AccessViolation` (304); `Null` is `OutOfRegion` (300).
3. `ADDRESS_OF` does step 1 and the 32-bit overflow check only — no
   alignment/region/permission check (no access happens).
4. `LOAD` (0→1): scalar/Unit final type reads `size` bytes little-endian and
   pushes a canonical slot (`Unit` pushes 0 without access; `Bool` 1 byte;
   `Int` `size` bytes zero-extended; `Ref` 4 bytes zero-extended). Aggregate
   final type copies `size` bytes into the frame temp block and pushes its
   address.
5. `STORE` (1→0): pops value first. Scalar/Unit writes the low `size` bytes of
   the slot (`Unit` writes nothing). Aggregate: popped slot is a source
   pointer; check the source block readable/bounds (no alignment requirement on
   the source; internal aggregate-copy paths may read `Stack`), check the
   destination alignment/guest region/writable, copy `size` bytes
   overlap-safely.
6. `VARIANT_AT` (0→1): final place type must be `Enum`; reads `tag_size` bytes
   LE at `addr + tag_offset` with alignment/region checks (the tag access is
   the accessed range for check 2) and pushes the discriminant zero-extended.
7. `CONSTRUCT` / `EXTRACT` / `VARIANT_OF` (bytecode-v1 §6.6) validate
   `TYPES`/variant/field indices and field `offset + size <= TYPES[ty].size`
   (`BadLayout` 109), enforce stack depth (`InternalError` 602) and
   `temp_bytes` for nonzero aggregate producers.
   - `CONSTRUCT`: one pre-effect charge combines the destination temp write
     overlay (processed first) and aggregate-field source read overlays (field
     order, shared cold/dirty pages counted once), `mem_zero_per_32b *
     words32(size)`, `mem_copy_per_32b * field_count` for the per-field loop,
     and `mem_copy_per_32b * words32(field_bytes)` per aggregate field. Then copy aggregate fields overlap-safely first (so a
     source pointer aliasing the temp block is not clobbered by zero-fill),
     write scalar low bytes, zero only non-field padding, write the Enum tag
     discriminant, and push the temp address.
   - `EXTRACT`: aggregate pointer > `u32::MAX` → `BadAddress` (302);
     unaligned pointer → `UnalignedAccess` (301); whole aggregate block must
     be internally readable/in bounds. Scalar field reads its bytes with one
     read overlay and decodes canonically (`Bool` noncanonical →
     `InvalidOperand`); aggregate field copies to the temp block with
     read/write overlay plus bulk copy and pushes the temp address.
   - `VARIANT_OF`: `TYPES[ty]` must be Enum with a valid tag layout;
     `tag_size == 0` requires tag_offset 0, at most one variant with
     discriminant 0, and pushes 0 with no access. Otherwise the pointer is
     aligned/readable for the tag bytes, read with a read overlay, and pushed
     zero-extended.
   `SIZE_OF` / `ALIGN_OF` push `TYPES[ty].size` / `.align`.
   Zero-size rule (A.14/J.9): if the final `TYPES` size is 0, place evaluation
   still runs (pointer slot > `u32::MAX`/projection overflow → `BadAddress`;
   invalid projections → `OutOfBounds`), but access checks, overlay charge and
   memory effects are skipped; `Unit` `LOAD` pushes 0, a zero-size aggregate
   pushes the frame temp address, `STORE` pops/discards. `ADDRESS_OF` performs
   place evaluation only and returns the computed `u32` even if unaligned or
   unmapped. The first wasm page `[0, 0x10000)` is `Null` (unmapped), so a
   nonzero access at address 0 or a small null field offset traps
   `OutOfRegion` (300); there is no guest `Executable` region.

## 7. Traps vs faults

- **MIR faults are ruled out for proved programs** (`HasNoMirFault`, trust-model
  §4.1): a fault (3xx memory, 207 overflow, 208 shift, 206 division by zero,
  `InvalidOperand`, `MissingReturn`) is only reachable by unproved code or is
  the theorem's "unless killed/fault" escape; the VM does not attempt to
  recover.
- **Aborts mirror MIR `AbortKind`** (`rattle: compiler/mir/src/body.rt`):
  `ABORT kind` traps `kind.trap_code()` — `UserAbort` 204, `StackOverflow` 200,
  `HeapOverflow` 201, `TypeOverflow` 202, `TableOverflow` 203 (`vm_spec::opcodes::
  AbortKind::trap_code`). `UNREACHABLE` traps 205.
- **Out-of-gas** (400) is the refinement escape ("killed"); charged before
  semantics, so the run stops at the first instruction/syscall it cannot afford.
  `OutOfGas` is not a MIR abort and is the only non-MIR escape the theorem
  leaves uncovered besides host failures and faults unreachable for proved-safe
  MIR; `progress` (trust-model §4.1) must rule it out for runs that fit the
  budget.
- **Syscall statuses** (`4xx`/`5xx`/`6xx`) trap with the returned code; the host
  reverts atomically.
- **Single terminal event**: one trap/abort ends the call; no partially visible
  state (NEAR reverts storage, logs and state atomically — CONVENTIONS §3).
  The interpreter keeps mutating its own linear memory freely and commits only
  through host calls.
- **Stack/heap aborts are VM-controlled**: operand-stack overflow, frame
  depth/stack region exhaustion and arena exhaustion trap the MIR abort codes
  before wasm can trap its 8 KiB operand stack (Q9).

## 8. Load, halt and exit conditions

`Interpreter::new(bytecode, memory_size, gas_limit)`:

1. `Program::parse(bytecode)` — container header/directory via
   `vm_spec::bytecode::parse_container`, six mandatory sections present,
   `SUBSET` profile via `SubsetInfoV1::parse_valid`, section bodies parsed
   (`FUNCTIONS`, `TYPES`, `CONSTS`, `STATICS`, `CODE`), counts checked against
   `ResourceLimits` defaults, code slices inside `CODE`, local/return type
   indices valid, statics within `ReadOnly`. `Program::parse` precomputes each
   function's instruction-boundary bitset in O(code_len) and rejects
   unassigned/truncated instructions and `JUMP`/`JUMP_IF_ZERO`/`EXIT`/
   `SWITCH` targets that are out of slice or land mid-instruction with
   `BadOpcode`/`BadCode`/`BadBranchTarget`. Errors map to `1xx`
   `VmError::Decode`.
2. `compute_layout` builds the deterministic page-aligned layout
   (`memory-model.md` §2.1; `compute_layout` in `vm-interp`). `caller_memory_size`
   is rounded down to a `LOGICAL_PAGE_BYTES_V1` multiple first; the first 64 KiB
   is `Null`, `ReadOnly` is `align64k(statics_bytes)` at `0x1_0000`, then
   `Heap`, `StorageStack`, and `Stack` are each rounded down to a logical page
   and reserved in that order (Stack first, then StorageStack, then Heap); a
   caller total smaller than the fixed/null/ReadOnly minimum →
   `MalformedContainer` (100). The layout is independent of container size and
   embedded `MANIFEST` bytes. `max_memory_bytes` defaults to 64 MiB
   (`NEAR_INITIAL_MEMORY_BYTES_V1`); `LinearMemory` allocates 4 KiB backing
   chunks lazily, so startup work/gas is bounded by the container/statics copy
   and entry frame, not the mapped ceiling. The unused tail beyond
   `stack_limit` is unmapped; the bytecode container is not mapped into guest
   memory.
   Static bytes are copied to `readonly_base + STATICS[i].offset` while those
   pages are still writable/Heap-class, then `ReadOnly` is assigned with
   `LinearMemory::set_region`; warm/dirty bits then start all-zero at
   instruction 0 (loader `copy_into` does not mark pages). The regions are
   `Null`, `ReadOnly`, `Heap`, `StorageStack`, `Stack`.
3. `VmState::new(program, entry_fn, layout)` allocates the entry frame at
   `stack_base` (zeroed locals); `StackOverflow` if it does not fit.
4. `GasMeter::new(gas_limit)`, `schedule = GasSchedule::v1()`; load cost
   (`mem_init` over the canonical manifest-free container + statics, plus
   entry-frame `mem_zero_per_32b`) is charged before memory allocation and
   instruction 0.

`Interpreter::new_with_entry(bytecode, memory_size, gas_limit, entry_fn,
raw_input_bytes)` picks another entry index and implements the v1 raw-bytes
entry: the input is zeroed and copied to `Heap.base` and the first two scalar
parameter locals are set to `(ptr, len)` (`Heap.base`, input length). An
unknown `entry_fn` is rejected with `BadFunctionTable`; entry functions
without exactly two scalar parameters, canonical-range violations, and inputs
over `MAX_CALL_ARGS_BYTES_V1` are rejected with `InvalidOperand`; input buffers
that do not fit `Heap` are rejected with `HeapOverflow`. There is no separate
`enter` restart API and no mutable overlay is carried between interpreters.

Halt conditions (`Interpreter::run`):

- **Normal return**: entry `RETURN` with `frames` empty →
  `Ok(ExitReason::Return(value))`. The host adapter writes return bytes back to
  NEAR (aggregate return = guest address of the block).
- **Traps/faults**: the interpreter records the first trap and unwinds once.
  Later `step` and `run` calls return the original `VmError` (wrapped in
  `RunError::Trap` for `run`), even with a zero step budget. Neither executes
  another instruction, charges gas, nor invokes the host.
- **Out-of-gas**: `Err(RunError::Trap(VmError::Gas(OutOfGas)))`.
- **Host step bound**: `run(syscalls, max_steps)` returns
  `Err(RunError::StepLimit)` if `max_steps` instructions executed without a
  halt. This is a host safety bound distinct from `ErrorCode::InternalError`
  (602), not VM gas; production hosts use `u64::MAX` (gas bounds real work),
  while conformance tests use finite bounds and map `StepLimit` to
  `ExpectedExit::StepLimit`. Unlike a trap, this stop permits resumption at
  the next instruction with the remaining gas.

## 9. Parameters, `Program` metadata and syscalls

- `Program` holds parsed `functions` (`code_offset`, `code_len`, `param_count`,
  `local_count`, `local_bytes`, `temp_bytes`, `max_stack`, `max_storage_depth`,
  `return_ty`, `locals`), `types` (`TypeInfo` with kind/flags/size/align/fields/
  enum tag/variants/array info), `consts` (slot values), `statics` and `code`.
  Zero runtime parsing of JSON. Additional allocations include guest backing
  memory/page metadata, frame/slot Vecs, and aggregate `SET_LOCAL`'s temporary
  `size`-byte copy. Decode allocates nothing: place projections live in an
  inline fixed array bounded by `MAX_PROJECTIONS_PER_PLACE_V1`, and `SWITCH`
  entries are read by index from the instruction's CODE slice.
  Peak wasm memory must account for these, not only the guest region sum.
- `SYSCALL` (0x0800, **implemented**): `id = syscall_id as u32`; arity from
  `vm_spec::syscalls::v1::arity(id)` (unassigned/reserved → `IllegalSyscall` 500);
  pop `arity` slots into `args` (a0 deepest … a{arity-1} top); call
  `syscalls.ecall(id, &args[..arity], memory, gas, schedule)`; on `Ok(v)` push
  `v` as one slot; on `Err(code)` propagate as a trap. `max arity = 4`
  (`vm_syscalls::MAX_SYSCALL_ARGS_V1`). All encodings/semantics:
  `docs/design/syscalls-v1.md`.

## 10. Implemented opcode coverage

| Opcode group | Status |
|---|---|
| `RETURN`, `JUMP`, `JUMP_IF_ZERO`, `EXIT` (= `JUMP`), `LABEL`, `ABORT`, `UNREACHABLE` | implemented, tested |
| `PUSH_CONST`, `PUSH_STATIC`, `POP`, `DUP`, `SWAP` | implemented, tested |
| `GET_LOCAL`, `SET_LOCAL` (scalar + aggregate) | implemented, tested |
| `0x04xx` unary/binary integer ops | implemented, tested (including `BIT_DEPOSIT`, `BIT_EXTRACT`, `CARRYLESS_MUL`) |
| `SIZE_OF`, `ALIGN_OF` | implemented, tested |
| `SYSCALL` wiring | implemented, tested (`TestSyscallHandler` / `NullSyscallHandler`) |
| `LOAD`, `STORE`, `ADDRESS_OF`, `VARIANT_AT` | implemented, tested (place projections/errors, alignment → region/bounds → permission order, zero-size and address-0 rules, scalar/aggregate copy, enum tags) |
| `ALLOC_STORAGE`, `FREE_STORAGE` | implemented, tested (strict-LIFO StorageStack arena, zeroing/overlay gas, underflow trap) |
| `CALL`, aggregate `RETURN` | implemented, tested (argument order/canonical checks, aggregate argument copy, caller-frame snapshot, call-entry heap/storage marks, zeroed/charged callee frames, aggregate return to caller temp block, depth/stack traps) |
| `CONSTRUCT`, `EXTRACT`, `VARIANT_OF` | implemented, tested (layout/field bounds checks, temp zero/copy and combined overlay charging, enum tags, scalar extraction, pointer alignment/bounds, zero-size rules) |

Assumptions recorded for the implemented arithmetic (bytecode-v1 §6.4):
`UNARY_NEG` on unsigned types is strict mathematical negation (only `0` fits;
nonzero traps `Overflow`). `Saturating` on `Shl`/`Shr` is rejected at the
gate, validator and runtime decoder (`OperatorModeNotAllowed` /
`BadOpcode` 107); operators without a MIR `Mode` require mode byte 0
(`Strict`) at all three layers.

## 11. Kani scope

`crates/vm-exec-core/src/kani.rs` (`#[cfg(kani)] mod kani;`) holds
**supplemental** harnesses: decode on arbitrary bytes never panics; error
classification preserves the code; slot-width masking is total. They borrow
the style of
`ashen: crates/vm-exec-core/src/kani.rs`; CI integration and demonstrated Kani
runs remain pending (the decoder harness uses a 32-byte arbitrary buffer).
They
are **not** the
refinement guarantee: `IsRunByVm` is an AnTT theorem about a whole run against
MIR; Kani cannot prove the lowering, the MIR correspondence, or the compiled
wasm artifact. Any Kani prose in this repo must say "supplemental".

## 12. wasm32 build notes

`cargo build -p vm-interp --target wasm32-unknown-unknown --release` currently
produces `libvm_interp.rlib`: a `no_std` library compilation for wasm32, not a
`.wasm`/cdylib contract. The deployable NEAR wrapper crate remains Phase 0 work.

- `#![no_std]`, `#![forbid(unsafe_code)]`, deny `clippy::panic`/`unwrap_used`/
  `expect_used` outside tests, `#[cfg(test)] extern crate std;` in every crate.
- **Dependencies**: `core` + `alloc` only — no external crates in the
  interpreter path (`vm-spec`, `vm-memory`, `vm-gas`, `vm-syscalls`,
  `vm-exec-core`, `vm-interp`). `alloc::vec::Vec` is used for the loaded program
  metadata, globals/statics table and frame stacks.
- **Allocator**: `no_std + alloc` on `wasm32-unknown-unknown` needs a
  `#[global_allocator]`; none is defined inside the library crates (no external
  crates allowed). The contract artifact (the NEAR wrapper crate, Phase 0)
  supplies one: `crates/rattle-near` uses a sorted free-list allocator over a
  bounded 4 MiB static heap (reused/coalesced blocks, not a leaking bump
  pointer). Stack size is pinned to 128 KiB by `.cargo/config.toml`.
- **Leaf memory budget:** NEAR's 128 MiB linear-memory ceiling is shared by
  guest-mapped regions, `.rvm` host input/Program copies, `VmState` (including
  the preallocated frame slab, whose slots are bounded by the Stack region),
  and the 128 KiB wasm shadow stack. `ResourceLimits::layout_fits_for` caps
  guest regions at the 64 MiB initial normalization and checks
  `region_sum + max_stack_bytes + 4 * max_bytecode_bytes +
  NEAR_LEAF_FIXED_OVERHEAD_BYTES_V1 <= 128 MiB`; custom limits near 128 MiB
  that leave no headroom are rejected with `MalformedContainer` (100). Default
  limits use about 42 MiB of the 128 MiB leaf budget.
- **Step allocation:** decode and execution paths avoid heap allocation per
  instruction: zero-copy `PlaceView`/`SwitchView`, preallocated slab,
  marks, arena, and current-frame buffers, `copy_within` aggregate copies,
  and fixed-buffer scalar/tag reads (`LinearMemory::read_into` /
  `internal_read_into`). Syscall host handlers own any allocation they do.
- **Profile**: `opt-level = 2`, `lto = true`, `codegen-units = 1`,
  `panic = "abort"`, `strip = true` (workspace `Cargo.toml`). Optimize host gas
  within 4 MiB of Wasm (`CONVENTIONS.md` §14, `docs/open-questions.md` Q3);
  one memory, one table, no SIMD/threads/memory64 (NEAR restrictions,
  `docs/research/near-constraints.md`).
- **No floats** (no f32/f64 instructions generated), no `unsafe`, no wasm
  recursion for guest calls (Q9); interpreter-host calls are bounded wasm
  frames (the step loop is iterative).
- `Program::parse` runs at every `Interpreter::new`/`new_with_entry`
  construction, even for an embedded byte slice. State/data-section host
  wrappers and any build-time prepared-program optimization are unimplemented.

### Optimization boundaries (candidates, not implemented)

- Keep T1 at the decoded-instruction/step level. No runtime quickening, inline
  caches, deoptimization or self-modifying bytecode; static specialization
  belongs in the lowerer. No full register ISA, JIT/AOT tier or partial
  evaluation in v1. AOT would still need explicit deterministic gas/overlay
  accounting; eliminating dispatch does not solve gas determinism.
- Phase 1 candidates: per-frame cached function metadata, preserving
  decode/step semantics and all dynamic checks. Decode is already
  allocation-free (`vm-exec-core/src/decode.rs`); stack helpers re-fetch
  function metadata (`vm-exec-core/src/lib.rs`). Do not remove bounds/stack
  checks or arbitrary-input robustness for speed.
- Consider a predecode cache only if Phase 0 shows decode dominates; any cache
  would additionally need deterministic load-time accounting and a T4
  refinement lemma to decode+step. Load-time work is already charged as
  `mem_init` before guest-memory copy in `vm-interp::Interpreter::new_with_entry`
  (`gas-v1` §3.4); no decode cache is implemented in v1.
- Phase 0 measures dispatch lowering, decode allocations and actual wrapper
  wasm size (roadmap). Storage-heavy schedule costs dwarf cheap loop opcodes;
  measure both workloads and gate ISA/encoding proposals on compute-loop data,
  not presumed syscall speedups. No performance improvement is yet measured.

## 13. API summary

`vm-exec-core`:

```rust
// decode.rs
pub fn decode_at(code: &[u8], offset: u32) -> Result<DecodedOp, VmError>;
// op.rs
pub enum OperandRef { Local(u32), Const(u32) }
pub enum Projection { Field{variant:u32, field:u32}, Element(OperandRef), Further(OperandRef), Unaligned }
pub struct PlaceEnc { pub ptr: OperandRef, pub ty: u32, pub projections: PlaceProjections }
pub struct SwitchTable { pub entries_offset: u32, pub n_entries: u16, pub otherwise_target: u32 }
pub enum Operand { None, Target(u32), Label(u32), Abort(AbortKind), ConstIndex(u32),
                   StaticIndex(u32), Local(u32), Place(PlaceEnc), AllocStorage{ty:u32, local:u32},
                   UnaryArith{ty:ArithType}, UnaryAbs{ty:ArithType, mode:ArithMode},
                   BinaryArith{ty:ArithType, mode:ArithMode}, Cast{from_ty:u32, to_ty:u32},
                   Construct{ty:u32, variant:u32}, Extract{ty:u32, variant:u32, field:u32},
                   TypeIndex(u32), Call(u32), Syscall(u16), Switch(SwitchTable) }
pub struct DecodedOp { pub opcode: Opcode, pub len: u32, pub operand: Operand }
// program.rs
pub struct Program { pub functions: Vec<FunctionInfo>, pub types: Vec<TypeInfo>,
                     pub consts: Vec<Word>, pub statics: Vec<StaticInfo>, pub code: Vec<u8> }
impl Program { pub fn parse(container: &[u8]) -> Result<Self, ErrorCode>; pub fn function(&self, i: u32) -> Option<&FunctionInfo>;
               pub fn type_info(&self, i: u32) -> Option<&TypeInfo>; pub fn statics_data_bytes(&self) -> u64; }
// state.rs
pub struct MemoryLayout { pub readonly_base, heap_base, heap_limit, stack_base, stack_limit: GuestAddr }
pub struct FrameRecord { pub fn_index: u32, pub resume_pc: u32, pub frame_base: GuestAddr,
                          pub entry_heap_mark: GuestAddr, pub locals_base: usize,
                          pub stack_base_idx: usize, pub marks_base_idx: usize,
                          pub entry_storage_mark: (GuestAddr, usize) }
pub struct VmState { pub slab: Vec<Word>, pub marks_slab: Vec<GuestAddr>, /* current-frame fields above */ }
pub enum ExitReason { Return(Word) }
pub enum StepOutcome { Continue, Halted(ExitReason) }
pub enum VmError { Trap(ErrorCode), Memory(ErrorCode), Gas(ErrorCode), Syscall(ErrorCode), Decode(ErrorCode) }
impl VmError { pub const fn from_code(ErrorCode) -> Self; pub const fn code(&self) -> ErrorCode; pub const fn is_trap(&self) -> bool }
impl VmState { pub fn new(program: Program, entry_fn: u32, layout: MemoryLayout) -> Result<Self, VmError>;
               pub fn is_halted(&self) -> bool; pub fn current_function(&self) -> Option<&FunctionInfo> }
pub fn frame_bytes_for(function: &FunctionInfo) -> u32;
// lib.rs
pub fn step<H: SyscallHandler>(state: &mut VmState, memory: &mut LinearMemory, syscalls: &mut H,
                               gas: &mut GasMeter, schedule: &GasSchedule) -> Result<StepOutcome, VmError>;
```

`vm-interp`:

```rust
pub const DEFAULT_MEMORY_SIZE_BYTES_V1: GuestAddr;   // 64 MiB (NEAR_INITIAL_MEMORY_BYTES_V1)
pub struct Interpreter { pub state: VmState, pub memory: LinearMemory,
                         pub gas: GasMeter, pub schedule: &'static GasSchedule }
impl Interpreter {
    pub fn new(bytecode: &[u8], memory_size: GuestAddr, gas_limit: Gas) -> Result<Self, VmError>;
    pub fn new_with_entry(bytecode: &[u8], memory_size: GuestAddr, gas_limit: Gas, entry_fn: u32, input: &[u8]) -> Result<Self, VmError>;
    pub fn step<H: SyscallHandler>(&mut self, syscalls: &mut H) -> Result<(), VmError>;
    pub fn run<H: SyscallHandler>(&mut self, syscalls: &mut H, max_steps: u64) -> Result<ExitReason, RunError>;
    pub fn gas_remaining(&self) -> Gas;
}
```

`vm-syscalls`:

```rust
pub trait SyscallHandler { fn ecall(&mut self, id: SyscallId, args: &[u64], memory: &mut LinearMemory,
                                    gas: &mut GasMeter, schedule: &GasSchedule) -> Result<u64, ErrorCode>; }
pub fn arity(id: SyscallId) -> Option<u8>;
pub fn syscall_name_v1(id: SyscallId) -> Option<&'static str>;
pub fn gas_cost_name_v1(id: SyscallId) -> Option<&'static str>;
pub const fn storage_read_cost_name(warm: bool) -> &'static str;
pub fn charge_syscall(gas: &mut GasMeter, schedule: &GasSchedule, id: SyscallId, input_bytes: u64, output_bytes: u64) -> Result<(), ErrorCode>;
pub fn charge_syscall_cost(gas: &mut GasMeter, schedule: &GasSchedule, entry: &SyscallCost, input_bytes: u64, output_bytes: u64) -> Result<(), ErrorCode>;
pub fn read_guest_bytes<'a>(memory: &'a LinearMemory, ptr: u64, len: u64) -> Result<&'a [u8], ErrorCode>;
pub fn write_guest_bytes(memory: &mut LinearMemory, ptr: u64, len: u64, bytes: &[u8]) -> Result<(), ErrorCode>;
pub struct NullSyscallHandler; pub struct TestSyscallHandler { pub calls: u32, pub last_id: Option<SyscallId>,
    pub last_args: [u64; 4], pub last_arg_count: usize, pub context: ReadContextV1 };
pub mod v1 { /* re-export of vm_spec::syscalls::v1 */ }
```
