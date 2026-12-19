# Bytecode v1 — container format and instruction set

**Status:** frozen for the v1 skeleton, consistent with
`docs/design/CONVENTIONS.md`. Single source of truth for the numeric opcode
table is `crates/vm-spec/src/opcodes.rs` (`Opcode`); this document and that enum
must agree exactly. Unassigned opcode numbers are invalid. Numbers are never
reused.

Scope: the **rattle-vm-v1** profile — a stack machine with a locals frame,
executing a subset of Rattle MIR (`docs/design/mir-subset-v1.md`) lowered by
`rattle-mir-lower` into a `.rvm` container, interpreted in `no_std` Rust
compiled to wasm32 (NEAR-first).

Evidence cited inline:
- `rattle: compiler/mir/src/body.rt` (statements, `AbortKind`)
- `rattle: compiler/mir/src/rvalue.rt` (`Operand`, `Place`, `Projection`, `Rvalue`)
- `rattle: compiler/mir/src/operator.rt` (`UnaryOp`, `BinaryOp`, `Mode`)
- `rattle: compiler/mir/src/ty.rt` (`IntTy`, `Ty`)
- `rattle: compiler/interpreter/src/language/operators.rt` (operator semantics)
- `rattle: compiler/interpreter/src/denotation/frame.rt` (Block/Loop/Exit/WithStorage semantics)
- `ashen: crates/vm-spec/src/lib.rs` (style/limit parity; reference checkout, not vendored)

---

## 0. Authority and trust boundary

`vm-spec` owns the numbers: identity constants (`PROFILE_ID_V1`,
`BYTECODE_VERSION_V1`, `CONTRACT_ABI_VERSION_V1`, `TRANSLATOR_VERSION_V1`,
`GAS_SCHEDULE_ID_V1`, `MANIFEST_SCHEMA_VERSION_V1`), the container layout,
`Opcode`, syscall IDs, `ErrorCode`, `ResourceLimits`, and
`ContractDeployManifestV1`.

The **lowerer is trusted to emit only well-formed bytecode**; `vm-validate`
re-checks it at deploy time (defense in depth, CONVENTIONS §5). The interpreter
may assume validated bytecode for static properties (types, indices, operand
tags, branch targets) but must still enforce all dynamic traps (gas, memory,
stack/heap, arithmetic, syscalls).

---

## 1. Values, slots and the canonical slot invariant

A **value slot** is 64 bits (`vm_types::Value = u64`). Locals and the operand
stack hold slots; pointers are 32-bit guest addresses (`GuestAddr = u32`)
stored zero-extended in the low 32 bits.

Canonical slot representation (every instruction must preserve it):

| MIR value | Slot contents |
|---|---|
| `Unit` | `0` |
| `bool` | `0` (false) / `1` (true) |
| `iN` / `uN` (N ∈ {8,16,32,64}) | raw two's-complement bit pattern in the low N bits, **zero-extended** to 64. `i8(-1)` is slot `0x00FF` (255), not `0xFFFF_FFFF_FFFF_FFFF`. Width/signedness come from the instruction's `ArithType` byte or the `TYPES` entry. |
| pointer / reference / `u32` | low 32 bits, upper 32 bits zero |
| aggregate (record/enum/array) | a `u32` guest address (zero-extended) of an aggregate memory block laid out per `TYPES`; see §3.2 / §4.4 |

`usize`/`isize` are 32-bit in this target (`pointer_size = bits32`,
CONVENTIONS §3): they map to `Int` size 4 unsigned/signed in `TYPES`.
`u128`/`i128` and floats are rejected by the subset gate (no `WideConstant`,
no float operator encodings exist).

**Aggregates are values by copy, represented by address.** Because slots are 64
bits, an aggregate value is materialized in memory and the slot holds its
address. Value semantics are preserved by copying at every boundary:

- a local of aggregate type owns its storage inside the frame;
- `SET_LOCAL`, `STORE`, `CALL`/`RETURN`, `EXTRACT` (aggregate field) and `LOAD`
  (aggregate) **copy** bytes into their destination;
- every aggregate-producing rvalue writes into the current function's single
  **temp block** (frame layout §4.2).

MIR rvalues never nest (their operands are `Operand` = `Copy(Local)` or
`Constant`), so at most **one** aggregate temporary is live per statement; see
§4.4.

---

## 2. Encoding rules

- Everything is **little-endian**.
- An instruction is a `u16` opcode followed by inline operands. Operand widths
  are fixed per opcode (documented in §5); **no LEB128 is used in v1** (future
  versions may use canonical unsigned LEB128 — overlong encodings would be
  invalid). Fixed-width operands deliberately simplify decoding and proofs;
  compact operands/LEB are a **bytecode-v2 candidate**, gated on measured
  compute-loop costs and encoded size, not a v1 change. Instructions are variable-length overall because operands vary.
- Value slots are 64-bit (`u64` LE when in data sections); `TYPES`/`FUNCTIONS`/
  `CONSTS` indices are `u32`.
- **Branch targets are `u32` byte offsets relative to the start of the
  function's `CODE` slice** (never file offsets). A target is valid iff it lies
  in `[0, code_len)` and equals the start offset of a decoded instruction in
  that function. The validator checks this; the interpreter trusts it.
- Function references are `u32` indices into the `FUNCTIONS` table.
- Every stack instruction's effects are given as `pops -> pushes` counts of
  64-bit slots (see §5). Operands pushed "in order" mean the first operand is
  deepest and the last is on top.
- `OperandRef` (inline MIR `Operand` reference, 5 bytes):

  | Byte 0 (`OperandTag`) | Bytes 1..5 | Meaning |
  |---|---|---|
  | `0x00` `Local` | `u32 local` | `Copy(Local)`: read local; scalar → value slot, aggregate → local storage address |
  | `0x01` `Const` | `u32 const_index` | `Constant(Ty,u64)`: constant-pool slot value |

  Any other tag is invalid (`BadOpcode`/`BadCode`). `WideConstant` (u128) has
  no encoding and is rejected by the Lowerer/subset gate.

- `PlaceEnc` (inline MIR `Place`, variable length):

  ```text
  ptr      : OperandRef   (5 bytes)
  ty       : u32          (4 bytes; TYPES index the pointer points to)
  nprj     : u16          (2 bytes; number of projections)
  prj[0..nprj]:
    tag: u8
      0x00 Field     : variant u32, field u32        (8 payload bytes)
      0x01 Element   : index OperandRef              (5 payload bytes)
      0x02 Further   : count OperandRef              (5 payload bytes)
      0x03 Unaligned : (no payload)
  ```
  Fixed header is 11 bytes (`PLACE_HEADER_BYTES`). Unknown projection tags are
  invalid.

- Byte counts used in the table: `u8`=1, `u16`=2, `u32`=4, `u64`=8,
  `OperandRef`=5, `PlaceEnc`=11 + projections.

---

## 3. Container format (`.rvm`)

File extension `.rvm`. Magic `RVM\x01` = `[0x52, 0x56, 0x4D, 0x01]`
(`vm_spec::BYTECODE_MAGIC`). Fixed section order:

```text
header (28 bytes)
section directory (u32 count + 10 * count bytes)
FUNCTIONS  TYPES  CONSTS  STATICS  CODE  SUBSET  [MANIFEST optional]
```

### 3.1 Header (28 bytes, offset 0)

| Offset | Size | Field | Value / rule |
|---|---|---|---|
| 0 | 4 | `magic` | `[0x52, 0x56, 0x4D, 0x01]` (`BadMagic`) |
| 4 | 2 | `bytecode_version` (`u16`) | `BYTECODE_VERSION_V1` = 1 (`UnsupportedBytecodeVersion`) |
| 6 | 2 | `abi_version` (`u16`) | `CONTRACT_ABI_VERSION_V1` = 1 (`UnsupportedAbi`) |
| 8 | 16 | `profile_id` | ASCII `"rattle-vm-v1"` (11 bytes) + 5 zero bytes (`BadProfile`) |
| 24 | 4 | `flags` (`u32`) | reserved, must be 0 (`MalformedContainer`) |

`vm_spec::bytecode::parse_header` implements exactly these checks in this order
(after truncation → `MalformedContainer`).

### 3.2 Section directory

At offset 28: `section_count: u32` (1..=7 in v1 for valid containers; the
parser rejects `> 7`), then `section_count` entries at offset 32, each 10 bytes:

| Offset in entry | Size | Field |
|---|---|---|
| 0 | 2 | `tag` (`u16`, `SectionTag`) |
| 2 | 4 | `offset` (`u32`, absolute from file start) |
| 6 | 4 | `len` (`u32`) |

Section tags:

| Tag | Name | Mandatory | Contents |
|---|---|---|---|
| `0x0001` | `FUNCTIONS` | yes | function metadata, frame shapes, locals, code offsets |
| `0x0002` | `TYPES` | yes | type/layout table |
| `0x0003` | `CONSTS` | yes | constant pool |
| `0x0004` | `STATICS` | yes | static initializers (copied to ReadOnly) |
| `0x0005` | `CODE` | yes | concatenated per-function instruction streams |
| `0x0006` | `SUBSET` | yes | declared profile flags (16 bytes) |
| `0x0007` | `MANIFEST` | no | embedded `ContractDeployManifestV1` bytes |

**Canonical packing (enforced by `vm_spec::bytecode::parse_directory`):**

- entries are in strictly increasing tag order (so tag order equals the list
  above, with `MANIFEST` last if present);
- directory occupies offsets `28 .. 32 + 10*count`;
- the first section offset is `align_up_4(directory_end)`;
- each subsequent section offset is `align_up_4(previous_offset + previous_len)`;
- offset is 4-byte aligned; padding bytes between items are zero;
- `offset + len <= file_len`, and after the last section the file ends exactly
  (no trailing bytes).

Every mandatory section must be present exactly once (else `MissingSection` /
`DuplicateSection`; unknown tags are rejected by the directory parser).

### 3.3 `FUNCTIONS` section (tag 1)

```text
u32 function_count
for i in 0..function_count:
  FunctionHeader (36 bytes, 9 * u32 LE):
    u32 code_offset          // byte offset into CODE section
    u32 code_len             // bytes (> 0)
    u32 param_count          // <= local_count; locals 0..param_count-1 are params
    u32 local_count
    u32 local_bytes          // total bytes of local storage area (multiple of 8)
    u32 temp_bytes           // scratch block size (multiple of 8)
    u32 max_stack            // max operand-stack depth in slots
    u32 max_storage_depth    // max simultaneously active WithStorage blocks
    u32 return_ty            // TYPES index of the return type
  local_count * LocalEntry (12 bytes, 3 * u32 LE):
    u32 offset               // offset from frame base (multiple of 8)
    u32 size                 // storage span: 8 for scalar/Unit; align_up(layout.size, 8) for aggregate
    u32 ty                   // TYPES index
```

Canonical/validation invariants (vm-validate):

- `function_count <= limits.max_functions`; `local_count <=
  limits.max_locals_per_function`; `param_count <= local_count`;
  `max_stack <= limits.max_stack_slots_per_frame`; `max_storage_depth <=
  limits.max_storage_depth_per_frame`.
- `code_offset` of function 0 is 0; each `code_offset` equals the sum of
  previous `code_len`; sum of all `code_len` equals the CODE section length.
- Locals are packed canonically: running offset starts at 0; for each local in
  index order, `local.offset == running_offset`, `local.size` matches the type
  (8 for scalar/Unit, `align_up(TYPES[ty].size, 8)` for aggregate), then
  `running_offset += local.size`; finally `local_bytes == running_offset`.
- `temp_bytes` is the least multiple of 8 ≥ the largest aggregate block size
  produced in this function by `CONSTRUCT` (`TYPES[ty].size`), `EXTRACT` of an
  aggregate field, `LOAD` of an aggregate, or `CALL` whose `return_ty` is
  aggregate. `temp_bytes == 0` when none.
- `return_ty` is a valid TYPES index.
- Every function's code slice ends with a terminator (`RETURN`, `JUMP`, `EXIT`,
  `SWITCH`, `ABORT`, `UNREACHABLE`); falling off the end is `MissingReturn`
  (210) defensively at runtime.

### 3.4 `TYPES` section (tag 2)

```text
u32 type_count
repeat type_count:
  u8  kind          // TypeKind: 0 Unit, 1 Bool, 2 Int, 3 Ref, 4 Record, 5 Enum, 6 Array
  u8  flags         // bit0 = signed (Int only); other bits must be 0
  u32 size          // bytes
  u32 align         // bytes; power of two in {1,2,4,8}
  kind-specific payload:
    Unit (0), Bool (1), Ref (3): none
    Int (2): none. size in {1,2,4,8} = width/8; flags bit0 = signed.
    Record (4):
      u32 field_count
      field_count * { u32 offset, u32 ty }      // 8 bytes each; offsets from record start
    Enum (5):
      u32 tag_offset
      u8  tag_size                              // in {1,2,4}; written LE at tag_offset
      u32 variant_count
      variant_count * {
        u32 discriminant                        // fits in tag_size bytes
        u32 field_count
        field_count * { u32 offset, u32 ty }
      }
    Array (6):
      u32 elem_ty
      u32 count                                 // fixed arrays only in v1; fit in u32
      u32 elem_stride                           // bytes per element
```

Notes and invariants:

- `Unit`: size 0, align 1. `Bool`: size 1, align 1. `Ref` (pointer/reference):
  size 4, align 4.
- Layouts are computed by the lowerer from Rattle's layout semantics and emitted
  concretely; the VM never re-derives Rattle's layout algorithm. The `TYPES`
  table is authoritative at runtime for `LOAD`/`STORE`/`CONSTRUCT`/`EXTRACT`/
  `VARIANT_OF`/`VARIANT_AT`/`SIZE_OF`/`ALIGN_OF` and aggregate local copies.
- Field offsets are within `[0, size)`, aligned to the field type's align,
  non-overlapping; `size` is a multiple of `align` (except `Unit`); aggregate
  alignment is ≤ 8 so the frame temp block (8-aligned) satisfies every
  aggregate's alignment. Variants' fields live at offsets from the enum start;
  `tag_offset + tag_size <= size`; variant discriminants are unique and fit
  `tag_size`.
- `Array`: `size == count * elem_stride` (checked without overflow);
  `elem_stride == align_up(TYPES[elem_ty].size, TYPES[elem_ty].align)` (or an
  explicit Rattle stride, must be ≥ elem size and multiple of elem align).
  Elements are `Element`-indexed with a bounds check; dynamic/unsized arrays
  are rejected in v1.
- Rattle type mapping used by the lowerer: `Unit→Unit`, `Bool→Bool`,
  `Ty::Int(IntTy::{U8..U64,I8..I64})→Int`, `Ty::Usize→Int(4,unsigned)`,
  `Ty::Isize→Int(4,signed)`, `RawPointer`/`NonNull`→`Ref`, `Ty::Term`→the
  resolved concrete type, fixed-size arrays/tuples/structs/enums→`Array`/
  `Record`/`Enum`. `Float`, `MaybeNan`, `U128/I128`, SIMD are rejected.
  Padding bytes inside aggregates are written as zero by `CONSTRUCT`; `LOAD`/
  `STORE` of aggregates copy all `size` bytes including padding.

### 3.5 `CONSTS` section (tag 3)

```text
u32 const_count
const_count * ConstEntry (12 bytes):
  u32 ty       // TYPES index; must be scalar kind Unit/Bool/Int/Ref
  u64 value    // canonical 64-bit slot bits, LE
```

Validation: `const_count <= limits.max_constants`; `ty` is scalar; `value` is
canonical for `ty`: `Unit` → 0; `Bool` → 0 or 1; `Int` of N bits → value <
2^N (zero-extended bit pattern); `Ref` → value ≤ `u32::MAX`. Aggregate
constants are invalid (`BadConstPool`). `PUSH_CONST k` pushes `value`.

### 3.6 `STATICS` section (tag 4)

```text
u32 static_count
repeat static_count:
  u32 align        // power of two in {1,2,4,8}
  u32 offset       // offset relative to ReadOnly region data base, aligned to align
  u32 size         // byte length
  u8  bytes[size]  // initializer bytes
```

Canonical packing: running offset starts at 0; `offset == align_up(prev_end,
align)`; validator checks no overflow and `static_count <= limits.max_statics`;
the value-total must fit the ReadOnly region. At load time the VM copies each
static's bytes to `ReadOnly.base + offset`; `PUSH_STATIC i` pushes that address.
Statics are read-only in v1 (writes → `AccessViolation` 304); they live in the
`ReadOnly` region per CONVENTIONS §4.

### 3.7 `CODE` section (tag 5)

A flat concatenation of instruction streams in function-index order; the
`FUNCTIONS` entries slice it (`code_offset`, `code_len`). There are no
relocations and no per-function headers inside `CODE`. Validation decodes every
slice completely: opcodes assigned, operands in bounds, operand tags valid,
indices/type indices valid, final instruction a terminator, no trailing bytes.
Current target-boundary checks cover reachable instructions only; checking
unreachable branch targets remains pending (`vm-validate/src/code.rs`).

### 3.8 `SUBSET` section (tag 6)

Fixed 16 bytes (`SUBSET_SECTION_LEN`):

| Offset | Size | Field | v1 required value |
|---|---|---|---|
| 0 | 4 | `flags` (`u32`) | `0` |
| 4 | 4 | `pointer_bits` | `32` |
| 8 | 4 | `page_size` | `65536` (wasm page) |
| 12 | 4 | `reserved` | `0` |

`flags` bits (all must be 0 in v1; any set → `SubsetViolation`): bit0 threads,
bit1 atomics, bit2 floats, bit3 vectors, bit4 int128, bit5 bulk, bit6 mapping,
bit7 MIR system-call intrinsics, bit8 coroutines
(`vm_spec::bytecode::SUBSET_FLAG_*`). `vm_spec::bytecode::SubsetInfoV1`
parses/validates this section. The logical pricing page (4096) is fixed by
`vm_spec::limits::LOGICAL_PAGE_BYTES_V1`, not the SUBSET section.

### 3.9 `MANIFEST` section (tag 7, optional)

Contains the bytes produced by `vm_spec::manifest::ContractDeployManifestV1::encode`:
fixed LE header (`schema_version`, `abi_version`, `mir_encoding`,
`translator_version`, `proof_status: u8`, 3 reserved zero bytes), then
length-prefixed `u16` strings `profile_id`, `gas_schedule_id`, `rattle_commit`,
then `bytecode_hash: [u8;32]`, then `entry_points: u32 count + count*u32`. See
`manifest.rs` for the exact table. `bytecode_hash` is
`blake3(vm_validate::canonical_hash_bytes(bytecode))`: the reconstructed
canonical container **without MANIFEST**, with a six-entry directory, avoiding
self-reference (not a raw-file hash or simple truncation). The deploy pipeline
may attach the manifest externally instead. `validate()` checks embedded
manifest structure only; deploy tooling must supply the canonical digest to
`validate_manifest_for_program` to check equality.

---

## 4. Execution model: frames, locals, temp block, stack, storage

### 4.1 Slot stack (operand stack)

Each function frame has an operand stack of 64-bit slots and reserves
`max_stack * 8` guest Stack bytes at frame offset `local_bytes + temp_bytes`.
The current interpreter stores slots in owned Vecs, not guest-addressable
memory; this must not change the logical frame-size/resource rule.
`max_stack` from `FUNCTIONS` bounds the validated reachable depth; pushing
when `depth == max_stack` traps `StackOverflow` (200). A frame starts with depth
0. `pops` remove the top `N` slots; instructions with two operands pop right
(top) then left.

### 4.2 Frame layout

```
Stack region (size <= limits.max_stack_bytes, frames allocated upward from base):
  frame_base (8-aligned)
  +0                  local storage, `local_bytes` bytes
                      local i lives at frame_base + local.offset (8-aligned)
  +local_bytes        temp block, `temp_bytes` bytes (8-aligned start)
  +local_bytes+temp_bytes  logical operand-stack reservation, `max_stack * 8` bytes
frame_bytes = local_bytes + temp_bytes + max_stack * 8   (all multiples of 8)
```

- `CALL` allocates the callee frame at the current stack top; if
  `stack_top + frame_bytes > stack_base + limits.max_stack_bytes` or the call
  depth would exceed `limits.max_frames`, trap `StackOverflow` (200). Frames are
  popped on `RETURN`. Each frame also records `heap_mark`: the heap arena bump
  pointer at call entry, restored on frame exit (freeing every `WithStorage`
  block in the frame).
- **Scalar/Unit locals** have 8-byte storage holding the slot word. **Aggregate
  locals** have `align_up(TYPES[ty].size, 8)` bytes of storage; `GET_LOCAL` of
  an aggregate pushes `frame_base + local.offset` as its value; `SET_LOCAL`
  copies `TYPES[ty].size` bytes into `frame_base + local.offset` from the
  pointer in the popped slot (overlap-safe; copying a local onto itself is a
  no-op).
- All locals are initialized to zero on frame entry (deterministic). Parameter
  locals `0..param_count-1` are then filled by `CALL` marshalling.

### 4.3 Aggregate temporaries (the temp block)

Instructions that produce an aggregate (`CONSTRUCT`, `EXTRACT` of an aggregate
field, `LOAD` of an aggregate, and `CALL` returning an aggregate in the caller)
write their result block at `frame_base + local_bytes` (size
`TYPES[ty].size <= temp_bytes`) and push its address. Because MIR rvalues do not
nest, at most one aggregate temporary is live during a statement; `SET_LOCAL`
copies it into the destination local before the next producer overwrites the
temp block. Validation checks `temp_bytes` covers the largest producer in the
function. If a producer's size exceeded `temp_bytes`, the interpreter traps
`InternalError` (602). Pointers to the temp block are valid until the next
aggregate-producing instruction; lowered programs never retain them in locals
across statements.

### 4.4 `WithStorage` storage stack

`ALLOC_STORAGE ty, local` allocates `TYPES[ty].size` bytes from the heap arena
(aligned to `TYPES[ty].align`, zero-filled), pushes the previous arena mark onto
the frame's storage mark stack (capacity `max_storage_depth`; overflow
`StackOverflow` 200), and stores the block address as a slot into `local`
(which is a scalar pointer/`u32` local). Allocation past
`limits.max_heap_bytes` traps `HeapOverflow` (201). `FREE_STORAGE` pops the most
recent mark and restores the arena bump pointer. Validation **must** check LIFO
balance, but this check is unimplemented (including merges/underflow). The
planned lowerer emits matching frees on every path leaving `WithStorage` (§8.4). On function return/trap, the frame's
`heap_mark` restores the arena to its state at call entry.

### 4.5 Call/return marshalling

Required protocol; `CALL` and aggregate-return copying, arena restoration and
frame reclamation remain unfinished (`interpreter.md` §4).

- `CALL fn_index`: pop `param_count` argument slots (top = last argument).
  Allocate callee frame (locals zeroed). For each parameter local
  `i = param_count-1..0` (popping order): if scalar/Unit, store the slot word in
  local `i`; if aggregate, the popped slot is a source pointer (check readable
  region/bounds for `TYPES[ty].size` bytes), copy those bytes into local `i`'s
  storage. Arguments were pushed arg0 first … arg(N-1) last.
- Callee executes until `RETURN`, which pops one slot (the return value).
  `CALL` then: for scalar/Unit return type, the slot word is pushed on the
  caller's stack; for aggregate return type, the slot is a pointer to the
  callee's block (check region/bounds for `size` bytes), copy `size` bytes into
  the caller's temp block, push the caller temp address. Finally pop the callee
  frame and restore `heap_mark`. The result is pushed on the caller's operand
  stack (stack effect of `CALL`: pops `param_count`, pushes 1).

---

## 5. Instruction set

Encoding is `u16 opcode` + operands listed. "MIR" names the lowered construct.
Stack column is `pops -> pushes`.

### 5.1 `0x00xx` — control

| Opcode | Name | Operands after opcode | Stack | MIR / semantics |
|---|---|---|---|---|
| `0x0000` | `RETURN` | — | 1 -> 0 (terminates) | `Return(Operand)` (operand pushed first). Pops return slot and returns to `CALL`. |
| `0x0001` | `JUMP` | `target: u32` | 0 -> 0 | unconditional branch to byte offset `target` |
| `0x0002` | `JUMP_IF_ZERO` | `target: u32` | 1 -> 0 | pops test; jumps if slot == 0 (false); used for `Cond` |
| `0x0003` | `SWITCH` | `n_arms: u16`, then per arm `n_keys: u16, keys[n_keys]: u64, target: u32`, then `otherwise_target: u32` | 1 -> 0 | `Switch(Operand, arms, otherwise)`. Pop test; first arm (in order) whose keys contain a value equal to test (raw 64-bit slot equality) jumps to its target; else `otherwise_target`. |
| `0x0004` | `EXIT` | `target: u32` | 0 -> 0 | `Exit(depth)` after resolution; runtime identical to `JUMP` |
| `0x0005` | `LABEL` | `id: u32` | 0 -> 0 | no-op anchor/marker (optional); `id` informational |
| `0x0006` | `ABORT` | `kind: u8` | 0 -> 0 | `Abort(AbortKind)` 0=UserAbort, 1=StackOverflow, 2=HeapOverflow, 3=TypeOverflow, 4=TableOverflow → trap 204/200/201/202/203 |
| `0x0007` | `UNREACHABLE` | — | 0 -> 0 | `Unreachable` → trap 205 |

`SWITCH` test values are canonical slots; accepted keys are preserved by
`u64::try_from`, never narrowed to the test width. Out-of-width keys cannot
match a canonical narrower slot. Keys with high 128-bit parts are rejected.

### 5.2 `0x01xx` — stack / const / exchange

| Opcode | Name | Operands | Stack | MIR / semantics |
|---|---|---|---|---|
| `0x0100` | `PUSH_CONST` | `const_index: u32` | 0 -> 1 | `Constant(Ty,u64)` / lowered `ConstValue` |
| `0x0101` | `PUSH_STATIC` | `static_index: u32` | 0 -> 1 | `StaticPointer(ItemId)`; pushes `ReadOnly.base + STATICS[i].offset` (u32 zero-extended) |
| `0x0102` | `POP` | — | 1 -> 0 | discard top (utility) |
| `0x0103` | `DUP` | — | depth≥1, +1 | duplicate top (utility) |
| `0x0104` | `SWAP` | — | depth≥2, 0 | swap top two (utility) |

### 5.3 `0x02xx` — locals

| Opcode | Name | Operands | Stack | MIR / semantics |
|---|---|---|---|---|
| `0x0200` | `GET_LOCAL` | `local: u32` | 0 -> 1 | `Operand::Copy` / `Assign` RHS start; scalar → slot word, aggregate → storage address |
| `0x0201` | `SET_LOCAL` | `local: u32` | 1 -> 0 | `Assign(Local, rvalue)` store; scalar → slot word, aggregate → copy `TYPES[local.ty].size` bytes from popped pointer |

### 5.4 `0x03xx` — memory

| Opcode | Name | Operands | Stack | MIR / semantics |
|---|---|---|---|---|
| `0x0300` | `LOAD` | `PlaceEnc` | 0 -> 1 | `Load(Place)`: read scalar or copy aggregate into temp block |
| `0x0301` | `STORE` | `PlaceEnc` | 1 -> 0 | `Store(Place, Operand)`: pop value; write scalar bytes or copy aggregate bytes from popped pointer |
| `0x0302` | `ADDRESS_OF` | `PlaceEnc` | 0 -> 1 | `AddressOf(Place)`: push computed address (projections + 32-bit overflow check only; no alignment/region/bounds/permission check) |
| `0x0303` | `VARIANT_AT` | `PlaceEnc` | 0 -> 1 | `VariantAt(Place)`: read enum discriminant at place (final type must be Enum) |
| `0x0304` | `ALLOC_STORAGE` | `ty: u32, local: u32` | 0 -> 0 | `WithStorage(Local, Ty, body)` begin |
| `0x0305` | `FREE_STORAGE` | — | 0 -> 0 | `WithStorage` end (or before `Exit` leaving body) |

### 5.5 `0x04xx` — integer arithmetic / logic

All pop their operands and push one canonical slot. `ty: u8` is `ArithType`:
`0=u8, 1=u16, 2=u32, 3=u64, 4=i8, 5=i16, 6=i32, 7=i64`. `mode: u8` is
`ArithMode`: `0=Strict, 1=Wrapping, 2=Saturating` (3 `AnyNan` rejected). For
opcodes whose MIR operator has no `Mode` the byte must be `0` (Strict) and is
ignored (validator rejects non-zero).

| Opcode | Name | Operands | Stack | MIR operator |
|---|---|---|---|---|
| `0x0400` | `UNARY_NEG` | `ty: u8` | 1 -> 1 | `UnaryOp::Neg` (strict; overflow traps 207) |
| `0x0401` | `UNARY_NOT` | `ty: u8` | 1 -> 1 | `UnaryOp::Not` (wrapping, within width) |
| `0x0402` | `UNARY_ABS` | `ty: u8, mode: u8` | 1 -> 1 | `UnaryOp::Abs(Mode)` (signed only) |
| `0x0403` | `UNARY_LEADING_ZEROS` | `ty: u8` | 1 -> 1 | `UnaryOp::LeadingZeros` |
| `0x0404` | `UNARY_TRAILING_ZEROS` | `ty: u8` | 1 -> 1 | `UnaryOp::TrailingZeros` |
| `0x0405` | `UNARY_COUNT_ONES` | `ty: u8` | 1 -> 1 | `UnaryOp::CountOnes` |
| `0x0406` | `UNARY_SWAP_BYTES` | `ty: u8` | 1 -> 1 | `UnaryOp::SwapBytes` |
| `0x0407` | `UNARY_REVERSE_BITS` | `ty: u8` | 1 -> 1 | `UnaryOp::ReverseBits` |
| `0x0410` | `BINARY_ADD` | `ty: u8, mode: u8` | 2 -> 1 | `BinaryOp::Add(Mode)` |
| `0x0411` | `BINARY_SUB` | `ty: u8, mode: u8` | 2 -> 1 | `BinaryOp::Sub(Mode)` |
| `0x0412` | `BINARY_MUL` | `ty: u8, mode: u8` | 2 -> 1 | `BinaryOp::Mul(Mode)` |
| `0x0413` | `BINARY_DIV` | `ty: u8, mode: u8` | 2 -> 1 | `BinaryOp::Div(Mode)` |
| `0x0414` | `BINARY_REM` | `ty: u8, mode: u8` | 2 -> 1 | `BinaryOp::Rem(Mode)` |
| `0x0415` | `BINARY_MIN` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::Min(Strict)` |
| `0x0416` | `BINARY_MAX` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::Max(Strict)` |
| `0x0417` | `BINARY_BIT_AND` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::BitAnd` |
| `0x0418` | `BINARY_BIT_OR` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::BitOr` |
| `0x0419` | `BINARY_BIT_XOR` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::BitXor` |
| `0x041A` | `BINARY_BIT_NAND` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::BitNand` |
| `0x041B` | `BINARY_SHL` | `ty: u8, mode: u8` | 2 -> 1 | `BinaryOp::Shl(Mode)` |
| `0x041C` | `BINARY_SHR` | `ty: u8, mode: u8` | 2 -> 1 | `BinaryOp::Shr(Mode)` |
| `0x041D` | `BINARY_ROTATE_LEFT` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::RotateLeft` |
| `0x041E` | `BINARY_ROTATE_RIGHT` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::RotateRight` |
| `0x041F` | `BINARY_BIT_DEPOSIT` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::BitDeposit` |
| `0x0420` | `BINARY_BIT_EXTRACT` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::BitExtract` |
| `0x0421` | `BINARY_CARRYLESS_MUL` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::CarrylessMul` |
| `0x0422` | `BINARY_EQ` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::Eq` → bool slot |
| `0x0423` | `BINARY_NE` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::Ne` → bool slot |
| `0x0424` | `BINARY_LT` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::Lt` → bool slot |
| `0x0425` | `BINARY_LE` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::Le` → bool slot |
| `0x0426` | `BINARY_GT` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::Gt` → bool slot |
| `0x0427` | `BINARY_GE` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::Ge` → bool slot |
| `0x0428` | `BINARY_THREE_WAY` | `ty: u8, mode: u8` (0) | 2 -> 1 | `BinaryOp::ThreeWay` → `i8` slot: 0xFF (-1), 0x00 (0), 0x01 (+1) |

### 5.6 `0x05xx` — casts

Both type operands are `TYPES` indices; validator requires both are `Int`
kinds.

| Opcode | Name | Operands | Stack | MIR |
|---|---|---|---|---|
| `0x0500` | `CAST` | `from_ty: u32, to_ty: u32` | 1 -> 1 | `Cast(Ty, Ty)` (strict: result must fit `to_ty`, else 207) |
| `0x0501` | `TRUNCATING_CAST` | `from_ty: u32, to_ty: u32` | 1 -> 1 | `TruncatingCast` (wrapping) |
| `0x0502` | `SATURATING_CAST` | `from_ty: u32, to_ty: u32` | 1 -> 1 | `SaturatingCast` (clamp) |
| `0x0503` | `BIT_CAST` | `from_ty: u32, to_ty: u32` | 1 -> 1 | `BitCast` (same size; reinterpret) |

### 5.7 `0x06xx` — aggregates and layout queries

| Opcode | Name | Operands | Stack | MIR / semantics |
|---|---|---|---|---|
| `0x0600` | `CONSTRUCT` | `ty: u32, variant: u32` | `nfields` -> 1 | `Construct(Ty, variant, fields)`; pop `nfields` values (fields pushed in order, last on top), zero-fill temp block of `TYPES[ty].size`, write fields, write variant discriminant for `Enum`; push temp address. Record requires `variant == 0`; Enum requires `variant < variant_count`. Empty variants pop 0. |
| `0x0601` | `EXTRACT` | `ty: u32, variant: u32, field: u32` | 1 -> 1 | `Extract(Operand, variant, field)`; pop aggregate pointer of type `ty`; scalar field → slot; aggregate field → copy into temp, push address |
| `0x0602` | `VARIANT_OF` | `ty: u32` | 1 -> 1 | `VariantOf(Operand)`; pop aggregate pointer of Enum type `ty`; read discriminant at `tag_offset` (`tag_size` LE bytes); push zero-extended |
| `0x0603` | `SIZE_OF` | `ty: u32` | 0 -> 1 | `SizeOf(Ty)`; push `TYPES[ty].size` |
| `0x0604` | `ALIGN_OF` | `ty: u32` | 0 -> 1 | `AlignOf(Ty)`; push `TYPES[ty].align` |

### 5.8 `0x07xx` — calls

| Opcode | Name | Operands | Stack | MIR / semantics |
|---|---|---|---|---|
| `0x0700` | `CALL` | `fn_index: u32` | `param_count` -> 1 | `Call(Local, FunctionRef::Function, args)` (args pushed first; result pushed; `Assign`'s `SET_LOCAL` stores it). Direct functions only. |

### 5.9 `0x08xx` — host / syscall

| Opcode | Name | Operands | Stack | MIR / semantics |
|---|---|---|---|---|
| `0x0800` | `SYSCALL` | `syscall_id: u16` (1..=6) | `arity(id)` -> 1 | Host boundary (`docs/design/syscalls-v1.md`); args popped as `a0..a{arity-1}`; one result slot pushed on `STATUS_OK`; non-zero status traps (5xx/6xx). Arity table in `vm_spec::syscalls::v1`: `GAS_LEFT` 0, `READ_CONTEXT` 2, `STORAGE_READ` 4, `STORAGE_WRITE` 4, `STORAGE_SCAN_RANGE` 4, `EMIT_LOG` 4. |

### 5.10 `0x09xx` — reserved; all other numbers invalid

`0x0900..=0x09FF` are reserved for `Bulk`, `Vector` and coroutine instructions
(post-v1). In v1 every number in this range and every unassigned number in any
prefix is invalid (`BadOpcode`). Numbers are never reused.

---

## 6. Detailed semantics

### 6.1 Place evaluation (used by `LOAD`, `STORE`, `ADDRESS_OF`, `VARIANT_AT`)

1. Read `ptr` operand (`OperandRef`): `Local` → slot word (aggregate local
   invalid; validator checks pointer/`u32`-compatible operand); `Const` → const
   slot word. If value > `u32::MAX` → `BadAddress` (302). `addr = value as u32`.
   `Executable.base = 0`, so guest address 0 is a mapped `Executable` address
   (the first bytecode byte), not a null pointer: an aligned `LOAD` at 0 reads
   bytecode bytes, while a `STORE` at 0 runs the normal checks and traps
   `AccessViolation` (304) because `Executable` is read-only.
2. `cur_ty = ty`; `TYPES[cur_ty]` must exist (else `BadLayout` 109). For each
   projection:
   - **Field(variant, field)**: `TYPES[cur_ty]` must be `Record` (requires
     `variant == 0`) or `Enum` (`variant < variant_count`). Let `f` be the
     selected field. `addr = checked_add_u32(addr, f.offset)` (overflow →
     `BadAddress`); `cur_ty = f.ty`.
   - **Element(index)**: read `index` operand as slot → `u64` value. Require
     `TYPES[cur_ty]` is `Array`, `index <= u32::MAX`, `index < count` (else
     `OutOfBounds` 303). `delta = index * elem_stride` computed in `u64`; if
     `addr + delta > u32::MAX` → `BadAddress`. `addr += delta`; `cur_ty =
     elem_ty`.
   - **Further(n)**: read `n` operand as slot. Require `TYPES[cur_ty]` any
     sized type (`size > 0`, else `OutOfBounds` 303). `delta = n *
     TYPES[cur_ty].size` in `u64`; if `addr + delta > u32::MAX` → `BadAddress`;
     `addr += delta`; `cur_ty` unchanged.
   - **Unaligned**: set `unaligned = true`.
   A projection that does not match `TYPES[cur_ty]`, or whose variant/field/
   element is out of range, traps `OutOfBounds` (303) (e.g. `Record` with
   `variant != 0`, or `field` past the selected field list).
3. Result is `(addr, cur_ty, unaligned)`.

Zero-size rule: for `LOAD`/`STORE` whose final `TYPES[cur_ty].size == 0`
(`Unit`, empty `Record`, etc.), the access-check steps below are skipped: the
instruction performs no memory access and no alignment, region, bounds, or
permission check, no page-overlay charge (`gas-v1` §3.3), and no warm/dirty
change. Place evaluation above still runs, so a pointer slot above `u32::MAX` or
projection address overflow still traps `BadAddress` (302) and invalid
projections still trap `OutOfBounds` (303).

Access checks for nonzero `LOAD`/`STORE`/`VARIANT_AT` (order is deterministic):

1. If `!unaligned` and `addr % TYPES[cur_ty].align != 0` → `UnalignedAccess`
   (301).
2. The accessed range `[addr, addr + len)` (len = `TYPES[cur_ty].size` for
   `LOAD`/`STORE`; `tag_size` at `addr + tag_offset` for `VARIANT_AT`) must be
   fully inside one guest region. Address outside every region → `OutOfRegion`
   (300); crossing a region end → `OutOfBounds` (303). All size additions use
   checked 64-bit arithmetic; > `u32::MAX` → `BadAddress`.
3. Permission: `LOAD` requires a readable region (`Executable`, `ReadOnly`,
   `Heap`, `Stack`); `STORE` requires writable (`Heap`, `Stack`; writing
   `ReadOnly`/`Executable` → `AccessViolation` 304).

`ADDRESS_OF` performs place evaluation only (step 1–2 projections and the
32-bit overflow checks; projection errors rejected as above); it does not
check alignment, region, bounds, or permission on the resulting address and
returns the computed `u32` address even if it is unaligned or unmapped
(including 0).

### 6.2 `LOAD`

- Zero-size final type (`size == 0`): no memory access or access check; `Unit`
  pushes 0, and an aggregate (`Record`/`Enum`/`Array`) pushes the frame
  temp-block address (`frame_base + local_bytes`, u32 zero-extended) after a
  0-byte copy.
- Nonzero scalar/`Unit`: read `size` bytes LE from `addr`; push canonical slot:
  `Bool` reads 1 byte (0/1), `Int` reads `size` bytes with upper bits
  zero-extended, `Ref` reads 4 bytes zero-extended.
- Nonzero aggregate: check region/bounds/alignment for `size` bytes, copy them
  into the frame temp block, push temp address (u32 zero-extended).

### 6.3 `STORE`

For a zero-size final type (`Unit` or a zero-size aggregate), `STORE` writes
nothing, performs no memory access or alignment/region/permission check, and
simply pops/discards the value slot (a zero-size aggregate source pointer is
not dereferenced). For nonzero types, pops the value slot first. Scalar/`Unit`:
`Unit` writes nothing; `Bool` writes 1 byte (`slot & 1`? validated values are
0/1; write the low byte), `Int` writes the low `size` bytes of the slot, `Ref`
writes low 4 bytes. Aggregate: the popped slot is a source pointer; check the
source block `[src, src+size)` is in a readable region (bounds/faults as above;
no alignment requirement on the source pointer), check destination
alignment/region/read-write, then copy `size` bytes (overlap-safe if source and
destination overlap).

### 6.4 Integer arithmetic and comparisons

Operate on the low `N = ArithType::width_bits()` bits of the operands,
interpreting as signed iff `is_signed()`. Result is the low `N` bits
zero-extended. Evidence/semantics mirror
`rattle: compiler/interpreter/src/language/operators.rt`:

- `Strict`: mathematical result (or cast) must fit the target type; otherwise
  trap `Overflow` (207) (`Fault::Overflow`). `Wrapping`: result mod 2^N.
  `Saturating`: clamp to min/max of the type (`int_result` in `operators.rt`).
- `Div`/`Rem`: zero divisor → `DivisionByZero` (206). Signed `MIN / -1`:
  Strict → `Overflow`; Wrapping → `MIN`; Saturating → `MAX`. `MIN % -1`:
  Strict → `Overflow`; Wrapping/Saturating → 0. Remainder sign follows dividend
  (truncating division).
- `Min`/`Max`: only Strict allowed (validator requires mode 0); compare signed
  or unsigned per `ty`.
- `Shl`/`Shr`: shift amount `b`; `reduced = (b as u8) & (N - 1)` (the low byte
  of `b` interpreted as unsigned, modulo 256, then mask N-1 — matches
  `shift_amount` in `operators.rt`). Strict: if `b != reduced` (as a natural
  integer) trap `ShiftOutOfRange` (208); Wrapping: use `reduced`. `Shr` is
  arithmetic for signed, logical for unsigned. `Shl` masks to width.
- `RotateLeft`/`RotateRight`: rotate by `(b as u8) & (N - 1)`.
- `BitAnd`/`BitOr`/`BitXor`/`BitNand`: bitwise on N-bit patterns; `BitNand =
  !(a & b)` masked to N bits.
- `BitDeposit`/`BitExtract`: `deposited(bits, mask)` / `extracted(bits, mask)`
  as in `rattle: compiler/interpreter/src/language/bits.rt` (for 128-bit
  reference, restricted to N bits; low bits spread to mask positions / mask
  positions packed to low bits).
- `CarrylessMul`: carryless product (XOR of shifted copies) truncated to N
  bits (`bits::carryless_product` low part).
- Comparisons (`Eq`,`Ne`,`Lt`,`Le`,`Gt`,`Ge`): push `bool` 0/1.
- `ThreeWay`: push `i8` canonical slot: left<right → `0x00FF` (-1),
  equal → `0`, left>right → `1` (evidence `three_way` in `operators.rt`,
  which constructs `Integer::new(order.is_lt(), order.is_ne() as u128)` on
  `i8`).
- Unary `Neg`: strict exact negation; `MIN` traps `Overflow`. `Not`: `!bits`
  masked. `Abs(mode)`: signed only; Strict `MIN` traps, Wrapping `MIN`,
  Saturating `MAX`. `LeadingZeros`/`TrailingZeros`/`CountOnes` count over N
  bits and return value masked to N bits (so e.g. `u8` counts fit in 8 bits).
  `SwapBytes`/`ReverseBits` operate within N bits (`at_the_top` trick in
  `operators.rt`).

### 6.5 Casts

Both type indices refer to `Int` `TYPES` entries. Interpret the source slot as
signed/unsigned per `from_ty`; produce the target:
- `CAST`: strict; if the mathematical source value is outside the target range,
  trap `Overflow` (207).
- `TRUNCATING_CAST`: take the low target-width bits of the source bit pattern.
- `SATURATING_CAST`: clamp to target min/max.
- `BIT_CAST`: require `from_ty.size == to_ty.size`; result bits are the source
  bits (signedness reinterpreted).

### 6.6 Aggregates

- `CONSTRUCT ty, variant`: let layout = `TYPES[ty]`. For `Record`, variant must
  be 0 and fields = layout.fields; for `Enum`, variant selects
  `layout.variants[variant]`; fields = that variant's fields. Pop `nfields`
  slots (field 0 was pushed first, field `nfields-1` is top). Zero-fill the temp
  block `layout.size` bytes; for each field `i`: if field type scalar, write low
  `field_size` bytes of slot `i` at `temp + offset_i`; if aggregate, slot `i` is
  a source pointer (readable region/bounds for `field_size` bytes), copy bytes
  to `temp + offset_i`. For `Enum`, write `discriminant` LE in `tag_size` bytes
  at `temp + tag_offset`. Push `temp` address (u32).
- `EXTRACT ty, variant, field`: pop aggregate pointer `p` (check readable
  region/bounds for `TYPES[ty].size` bytes, and alignment? aggregate value
  blocks are local storage/temp, 8-aligned; require `p % align != 0` →
  `UnalignedAccess` unless... **no** Unaligned projection here: require
  `p % TYPES[ty].align == 0`; faults as §6.1). Look up field offset and field
  type from `TYPES[ty]` (Record variant 0, or Enum variant). Scalar: read
  `field_size` bytes at `p + offset`, push canonical slot. Aggregate: copy
  `field_size` bytes into temp block, push temp address.
- `VARIANT_OF ty`: pop aggregate pointer `p`; `TYPES[ty]` must be Enum; read
  `tag_size` bytes LE at `p + tag_offset`; push zero-extended discriminant.
- `VARIANT_AT place`: same as `VARIANT_OF` but on the computed place address
  (with place alignment/region checks; final place type must be Enum).
- `SIZE_OF`/`ALIGN_OF`: push `TYPES[ty].size` / `.align` as u64.

### 6.7 Syscall

Pop `arity(id)` slots: `arg0` deepest, `arg{arity-1}` top. Call the host
handler with registers `a0.. = args` (continuation style per CONVENTIONS §7,
`SyscallHandler::ecall(id, args, memory, gas, schedule)`). Charge gas per
`gas-v1` (dispatch base + syscall entry + per-32B bytes, owned by `vm-gas`).

- Success (`status == 0`): push one result slot (64-bit zero-extended value;
  for `GAS_LEFT` the remaining gas; for `READ_CONTEXT` bytes written; for
  `STORAGE_READ` bytes read (0 if absent); for `STORAGE_WRITE`/`EMIT_LOG` 0;
  `STORAGE_SCAN_RANGE` bytes written).
- Non-zero status must be a `5xx`/`6xx` `ErrorCode`; the interpreter traps with
  that code (whole call fails, host reverts). Invalid pointer arguments map to
  `BadSyscallArgument` (501); output buffer smaller than required → 501;
  illegal/unassigned ID → `IllegalSyscall` (500) (also rejected by validation).

Exact argument/output encodings (storage key/value bytes, scan result format,
topic/data layout for `EMIT_LOG`) are owned by `docs/design/syscalls-v1.md`
(vm-syscalls); the VM-level contract fixed here is ID, arity, argument order,
one result slot and status→trap mapping.

### 6.8 `READ_CONTEXT` payload (`vm_types::ReadContextV1`)

Syscall `READ_CONTEXT` (ID 2) takes `(out_ptr: u32, out_len: u32)` and writes
the host context into guest memory in this fixed Borsh-compatible layout (all
integers little-endian, strings are `u32` LE byte-length + UTF-8/ASCII bytes):

| Order | Field | Encoding |
|---|---|---|
| 1 | `version` | `u8` = 1 |
| 2 | `predecessor_account_id` | `u32` len + bytes (`len <= 64`) |
| 3 | `sender_account_id` | `u32` len + bytes (`len <= 64`) |
| 4 | `attached_deposit` | `u128` LE, 16 bytes (yoctoNEAR) |
| 5 | `block_height` | `u64` LE, 8 bytes |
| 6 | `block_timestamp` | `u64` LE, 8 bytes (ns since Unix epoch) |

Encoded length is `1 + 4+pred_len + 4+sender_len + 16 + 8 + 8`, at most 169
bytes (`vm_types::READ_CONTEXT_BORSH_MAX_LEN`); no trailing padding. The host
adapter encodes via `ReadContextV1::encode_borsh`, requires `out_len >= encoded
len` (else `BadSyscallArgument` 501), writes the bytes and returns the byte
count as the single result slot. Account ids are validated per NEAR rules
(length 2..=64, `a-z0-9._-`, first/last alphanumeric).

---

## 7. MIR → bytecode mapping (kept subset, CONVENTIONS §5)

Kept statements (`rattle: compiler/mir/src/body.rt`):

| MIR statement | Bytecode lowering |
|---|---|
| `Assign(L, rvalue)` | `<rvalue instruction(s) producing 1 slot>` ; `SET_LOCAL L` |
| `Store(Place, Operand)` | push Operand (`GET_LOCAL`/`PUSH_CONST`) ; `STORE place_enc` |
| `Cond(test, then, else)` | push test ; `JUMP_IF_ZERO L_else` ; then ; `JUMP L_end` ; `LABEL L_else` ; else ; `LABEL L_end` |
| `Switch(test, arms, otherwise)` | push test ; `SWITCH` with arm targets and `otherwise_target` ; arm bodies each followed by `JUMP L_end` ; otherwise body ; `L_end` (see §8.2) |
| `Block(body)` | body inline; `Exit` targeting it jumps to offset just after body |
| `Loop(body)` | `L_loop:` body ; `JUMP L_loop` (normal fallthrough repeats, per `frame.rt` `finish_body`) |
| `Exit(depth)` | resolve target scope among enclosing `Block`/`Loop` (innermost = 0, skipping `WithStorage` scopes per `frame.rt` `exit_target`); emit `FREE_STORAGE` for each `WithStorage` body left; then `EXIT target` where target is end-of-block or loop header |
| `Return(Operand)` | push Operand ; `RETURN` |
| `Label(id)` | `LABEL id` (no-op marker; optional) |
| `Abort(kind)` | `ABORT kind_u8` |
| `WithStorage(Local, Ty, body)` | `ALLOC_STORAGE ty_idx, local` ; body ; `FREE_STORAGE` (plus frees before any `Exit` leaving the body; §8.4) |
| `Call(Local dst, Function(fn, args), operands)` | push each argument operand in order ; `CALL fn_index` ; `SET_LOCAL dst` |
| `Unreachable` | `UNREACHABLE` |

Kept rvalues (`rattle: compiler/mir/src/rvalue.rt`):

| MIR rvalue | Bytecode lowering |
|---|---|
| `Operand(Copy(L))` | `GET_LOCAL L` |
| `Operand(Constant(ty, bits))` | `PUSH_CONST k` (pool entry with `ty` + canonical `bits`) |
| `Operand(WideConstant(..))` | rejected (128-bit ints not in v1) |
| `Unary(op, ty, a)` | push `a` ; `UNARY_*` with `ty` as `ArithType` (+ `mode` for `Abs`) |
| `Binary(op, ty, a, b)` | push `a` ; push `b` ; `BINARY_*` with `ty` as `ArithType`, `mode` (0 if op has none) |
| `MulAdd` | rejected (float-only) |
| `Cast(from, to, a)` | push `a` ; `CAST from_ty_index, to_ty_index` |
| `TruncatingCast(from, to, a)` | push `a` ; `TRUNCATING_CAST` |
| `SaturatingCast(from, to, a)` | push `a` ; `SATURATING_CAST` |
| `BitCast(from, to, a)` | push `a` ; `BIT_CAST` |
| `RoundingCast` / `ChooseBits` | rejected (float-only) |
| `Construct(ty, variant, fields)` | push each field operand in order (aggregate operand → `GET_LOCAL` pushes its address) ; `CONSTRUCT ty_index, variant` |
| `Extract(operand, variant, field)` | push `operand` ; `EXTRACT operand_ty_index, variant, field` (lowerer supplies aggregate type statically) |
| `VariantOf(operand)` | push `operand` ; `VARIANT_OF operand_ty_index` |
| `Load(place)` | `LOAD place_enc` |
| `AddressOf(place)` | `ADDRESS_OF place_enc` |
| `VariantAt(place)` | `VARIANT_AT place_enc` |
| `SizeOf(ty)` | `SIZE_OF ty_index` |
| `AlignOf(ty)` | `ALIGN_OF ty_index` |
| `SizeFrom` / `AlignFrom` | rejected (generic terms; specialization must remove them) |
| `ConstValue(TermIndex)` | resolved concrete term value → `PUSH_CONST k` (pool entry) |
| `IsSame` | rejected |
| `FunctionPointer` / `CFunctionPointer` / `TablePointer` / `ThreadLocalPointer` | rejected |
| `StaticPointer(ItemId)` | `PUSH_STATIC static_index` (lowerer maps ItemId → STATICS entry) |
| `Intrinsic(..)` | all rejected except `report` note: lowerer-owned; `SYSCALL EMIT_LOG` is the only host observation channel (see `mir-subset-v1.md`) |

Rejected statements: `Vector`, `Bulk`, `ReadConstant`, `WithWitness`; rejected
callee refs: `Method`, `Indirect`, `IndirectC`; rejected generic args:
`GenericArg::{FromTable, TablePart}`; rejected types: floats, 128-bit ints,
vectors, pointers/`usize` casts (casts are `Int`-only; `Cast` on bool/pointer
rejected in v1). Bool bitwise/comparison forms (`bool_binary` in
`operators.rt`) are rejected because 0x04xx is integer-only per CONVENTIONS §5
(judgment call recorded here).

`place_enc` is built directly from `Place { pointer, ty, projections }`:
`pointer` → `OperandRef`; `ty` → TYPES index; each `Projection::Field(v,f)` →
tag `0` + `v,f`; `Element(operand)` → tag `1` + `OperandRef(operand)`;
`Further(operand)` → tag `2` + `OperandRef`; `Unaligned` → tag `3`. Note the
lowerer does **not** pre-fold field offsets: the interpreter resolves them from
`TYPES` (single source of truth for layout).

---

## 8. Lowering patterns

### 8.1 `Cond`

```text
  <push test>            # GET_LOCAL / PUSH_CONST
  JUMP_IF_ZERO L_else
  <then body>
  JUMP L_end
L_else:
  <else body>
L_end:
```

### 8.2 `Switch`

MIR: `Switch(test, [Arm{keys, body}...], otherwise)` — first arm whose key list
contains the integer's bits, else `otherwise`. Lowering:

```text
  <push test>
  SWITCH
    n_arms = A
    arm[0]: keys = arm0.keys (each u64 canonical), target = L_arm0
    arm[1]: keys = arm1.keys, target = L_arm1
    ...
    otherwise_target = L_otherwise
L_arm0: <arm0 body> ; JUMP L_end
L_arm1: <arm1 body> ; JUMP L_end
...
L_otherwise: <otherwise body> ; (falls through to L_end)
L_end:
```

To compute targets, the lowerer emits the `SWITCH` instruction first with
placeholder targets, lowers arm/otherwise bodies as instruction streams, then
fills in each `target` with `current_instruction_start_offset` at the start of
the corresponding body, `L_end` with the offset after the last body, and
`otherwise_target` with the start of the otherwise body. `SWITCH` encoding
length is `2 + 2 + sum(n_keys_i * 8 + 6) + 4` bytes; bodies follow immediately.
Because arms are checked in table order, overlapping key sets keep MIR's "first
arm" semantics. Example with 2 arms of 1 key each: `SWITCH` operands = 2 (arms)
+ (2+8+4)×2 + 4 (otherwise) = 34 bytes; if `SWITCH` starts at function offset
`S`, arm0 body starts at `S + 2 + 34 = S + 36`.

### 8.3 `Block`, `Loop`, `Exit`, `Label`

Per `rattle: compiler/interpreter/src/denotation/frame.rt`:

- `Block` executes its body once; normal fallthrough continues after the block.
  Lowering: body inline; the "end of block" target is the offset after the
  body (optionally anchored with `LABEL`).
- `Loop` re-enters its body whenever the body finishes normally
  (`finish_body`: innermost `ScopeKind::Loop` pops and begins the loop again),
  so lowering is `L_loop: <body> ; JUMP L_loop`; the loop is exited only by
  `Exit`/`Return`/trap.
- `Exit(depth)` picks the `depth`-th enclosing scope that is a `Block` or
  `Loop`, counting `0` = innermost, skipping `WithStorage`/witness scopes
  (`exit_target`). Target:
  - `Block`: offset after that block's body (continue after the block);
  - `Loop`: that loop's header offset (re-begin the loop body).
  Any `WithStorage` bodies left between the exit point and the target have their
  storage freed first (see §8.4), then `EXIT target`.
- `Label(id)`: no-op `LABEL` instruction at the label point (optional; branch
  targets are raw offsets and need not be `LABEL`s).

### 8.4 `WithStorage`

`WithStorage(Local, Ty, body)` allocates fresh "stack" memory for the body and
binds the local to its pointer; the block's lifetime is the body, freed however
the body is left (`frame.rt`: "Its storage is freed however it is left").

```text
  ALLOC_STORAGE ty_index, local   # local becomes pointer to fresh zeroed block
  <body>
  FREE_STORAGE
```

Leaving the body other than by fallthrough:

- `Exit(depth)` whose path crosses this body: lowerer emits `FREE_STORAGE`
  (once per crossed `WithStorage` body, innermost first) immediately before the
  `EXIT target` instruction. Because targets are byte offsets, the extra free
  instructions are emitted before the branch and do not change already-computed
  targets except as recomputed by the fixpoint/patch pass.
- `Return`/`Abort`/trap/out-of-gas: the frame is torn down; the interpreter
  restores the heap arena to the frame's `heap_mark`, freeing all remaining
  blocks of the frame. No explicit free needed.
- Normal fallthrough of the body executes `FREE_STORAGE`.

Nested `WithStorage` bodies nest `ALLOC_STORAGE`/`FREE_STORAGE` LIFO;
`max_storage_depth` in `FUNCTIONS` is an upper bound on simultaneous blocks on
any path.

### 8.5 `Assign`, `Store`, `Call`, `Return`

- `Assign(L, Binary(Add, U64, Copy(a), Copy(b)))` →
  `GET_LOCAL a; GET_LOCAL b; BINARY_ADD 3,0; SET_LOCAL L`.
  Stack peak = 2; `max_stack` computed by reachable control-flow depth propagation.
- `Store(place, Operand)` → push operand, then `STORE place_enc` (stack peak 1
  during the store; place evaluation uses inline operands only).
- `Call(dst, fn, [a, b])` → `GET_LOCAL a; GET_LOCAL b; CALL fn_idx; SET_LOCAL
  dst` (stack effect of `CALL` pops callee's `param_count`, pushes 1).
- `Return(operand)` → push operand; `RETURN`.

---

## 9. Worked example

MIR (conceptual): `fn add(a: u64, b: u64) -> u64 { return a + b; }`, lowered
from `Assign(tmp, Binary(Add, U64, Copy(a), Copy(b)))` + `Return(Copy(tmp))` or
directly `Return(Binary)` inlined as:

```text
GET_LOCAL 0            ; 6 bytes: 00 02 00 00 00 00
GET_LOCAL 1            ; 6 bytes: 00 02 01 00 00 00
BINARY_ADD ty=U64(3), mode=Strict(0) ; 4 bytes: 10 04 03 00
RETURN                 ; 2 bytes: 00 00
```

Total `code_len = 18` bytes. `FUNCTIONS` entry: `param_count = 2`,
`local_count = 2`, locals `(offset 0, size 8, ty=U64)`, `(offset 8, size 8,
ty=U64)`, `local_bytes = 16`, `temp_bytes = 0`, `max_stack = 2`,
`max_storage_depth = 0`, `return_ty = 0`. `TYPES`: entry 0 = `Int`, flags
`signed=0`, size 8, align 8. `CONSTS`: empty. `STATICS`: empty. `SUBSET`: flags
0, pointer_bits 32, page_size 65536, reserved 0. `CODE`: the 18 bytes above.

---

## 10. Reserved / future

- `0x0900..0x09FF`: `Bulk` (copy/fill/compare bytes), `Vector` (SIMD), and
  coroutine instructions; unassigned/invalid in v1. `SUBSET` flags for
  bulk/vectors/coroutines/threads/atomics/floats/int128/mapping/system-call
  intrinsics are all defined (bits) but must be 0 in v1.
- No `Method`/`Indirect`/`IndirectC` calls, no function pointers, no witness
  tables/generics at runtime, no precompiles, no cross-contract calls, no
  promises/async in v1.
- LEB128 is not used in v1; if introduced later, unsigned LEB128 must be
  canonical (minimal length, at most 5 bytes for `u32`, value fits).

---

## 11. Error codes used (see `vm-spec/src/error.rs`)

- Validation (`1xx`): `BadMagic` 101, `UnsupportedBytecodeVersion` 102,
  `BadProfile` 103, `BadSectionDirectory` 104, `MissingSection` 105,
  `DuplicateSection` 106, `BadOpcode` 107, `SubsetViolation` 108, `BadLayout`
  109, `BadFunctionTable` 110, `BadConstPool` 111, `BadBranchTarget` 112,
  `BadManifest` 113, `UnsupportedAbi` 114, `BadStaticTable` 115, `BadCode` 116,
  `MalformedContainer` 100.
- Traps (`2xx`): `StackOverflow` 200, `HeapOverflow` 201, `TypeOverflow` 202,
  `TableOverflow` 203, `UserAbort` 204, `Unreachable` 205, `DivisionByZero`
  206, `Overflow` 207, `ShiftOutOfRange` 208, `InvalidOperand` 209,
  `MissingReturn` 210.
- Memory (`3xx`): `OutOfRegion` 300, `UnalignedAccess` 301, `BadAddress` 302,
  `OutOfBounds` 303, `AccessViolation` 304.
- Gas (`4xx`): `OutOfGas` 400, `GasScheduleMismatch` 401, `GasOverflow` 402.
- Syscall (`5xx`): `IllegalSyscall` 500, `BadSyscallArgument` 501,
  `HostError` 502.
- Host/runtime (`6xx`): `ContextFault` 600, `StorageFault` 601,
  `InternalError` 602, `UnsupportedHostOperation` 603.

One trap terminates the contract call and the host reverts state atomically
(CONVENTIONS §3); out-of-gas is `OutOfGas` 400.

---

## 12. Deploy validation checklist (`vm-validate`)
1. `header.len` ≥ 28, magic/version/abi/profile/flags (`parse_header`).
2. Directory canonical (`parse_directory`); mandatory tags 1..=6 present once;
   `MANIFEST` at most once and last; unknown tags rejected.
3. Section sizes within `ResourceLimits` (`max_bytecode_bytes`, `max_types`,
   `max_functions`, `max_constants`, `max_statics`, `max_locals_per_function`,
   `max_stack_slots_per_frame`, `max_storage_depth_per_frame`).
4. `SUBSET` exactly the v1 profile (`SubsetInfoV1::validate`).
5. `TYPES`: valid kinds/flags/sizes/alignments/offsets/fields/tags/discriminants
   (`BadLayout`), no overflow in `size * count`.
6. `CONSTS`: scalar types, canonical values (`BadConstPool`).
7. `STATICS`: canonical alignment/packing, bounds (`BadStaticTable`).
8. `FUNCTIONS`: header/local invariants, code slices contiguous, `return_ty`
   valid, `temp_bytes` covers aggregate producers, `max_stack` bounds reachable
   control-flow depth propagation (`BadFunctionTable`).
9. `CODE`: full decode of every slice; assigned opcodes; operand tags/indices
   valid; TYPES references valid; reachable stack **depths** and joins checked;
   reachable branch/switch/exit targets are instruction boundaries within the
   slice; every function ends with a terminator (`BadOpcode`/`BadCode`/
   `BadBranchTarget`). **Pending:** typed-stack consistency at returns, local
   stores, calls and joins; WithStorage LIFO/balance; unreachable target checks.
   Acceptance does not establish canonical typed slots for arbitrary bytecode.
10. `MANIFEST` (if present): `ContractDeployManifestV1::decode_valid`;
    `entry_points` strictly increasing, unique and < `function_count`.
    Deploy tooling must separately compute
    `blake3(vm_validate::canonical_hash_bytes(bytecode))` and check equality
    with `bytecode_hash` via `validate_manifest_for_program`; `validate()`
    does not hash.
11. Record the result and `proof_status` honestly (`Unproven` default; v1 can
    at most claim `VerifiedSource` with attestation).

Beyond the static checks the interpreter still enforces dynamic checks: gas
(`OutOfGas`), stack/heap limits, memory region/permission/alignment, arithmetic
strict-mode faults, syscall statuses.
