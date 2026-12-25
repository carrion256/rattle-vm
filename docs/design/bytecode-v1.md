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
FUNCTIONS  TYPES  CONSTS  STATICS  CODE  SUBSET  EXPORTS  [MANIFEST optional]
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

At offset 28: `section_count: u32` (7..=8 in v1 for valid containers; the
parser rejects `> 8`), then `section_count` entries at offset 32, each 10 bytes:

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
| `0x0007` | `EXPORTS` | yes | host-callable entry-point table `(selector_id, func_idx, flags)` |
| `0x0008` | `MANIFEST` | no | embedded `ContractDeployManifestV1` bytes |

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
  `SWITCH`, `ABORT`, `UNREACHABLE`). A missing terminator is rejected by the
  validator as `BadCode` 116; runtime fetch past the slice is also `BadCode`
  116, and `MissingReturn` 210 remains the frozen defensive code for the MIR
  `Fault::MissingReturn` mapping.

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
      u8  tag_size                              // in {0,1,2,4,8}; written LE at tag_offset
      u32 variant_count
      variant_count * {
        u64 discriminant                        // fits in tag_size bytes (0 if tagless)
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
- Field offsets satisfy `offset + field.size <= size` (zero-sized fields may
  sit at `offset == size`), are aligned to the field type's align (packed/
  unaligned layouts are not representable in v1), and are non-overlapping;
  `size` is a multiple of `align` (except `Unit`); aggregate
  alignment is ≤ 8 so the frame temp block (8-aligned) satisfies every
  aggregate's alignment. Variants' fields live at offsets from the enum start;
  `tag_offset + tag_size <= size`; variant discriminants are unique and fit
  `tag_size` bytes (low `tag_size` bytes of the `u64`). `tag_size` is in
  `{0,1,2,4,8}`; `tag_size == 0` requires `tag_offset == 0`, at most one
  variant, and discriminant `0` (tagless enum / empty uninhabited type).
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
Target-boundary checks cover every decoded instruction (reachable or not).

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

### 3.9 `EXPORTS` section (tag 7, mandatory)

The runtime source of truth for host-callable entry points (the manifest is
never consulted at runtime):

```text
u32 count                              // 1..=MAX_EXPORTS_V1 (256)
repeated count times:
  u32 selector_id                      // strictly increasing, unique
  u32 func_idx                         // < FUNCTIONS.function_count
  u32 flags                            // bit0 = is_view, bit1 = allow_deposit
```

Total length is `4 + 12 * count` bytes, consumed exactly; framing errors map to
`MalformedContainer` and semantic errors (empty table, duplicate/non-increasing
selector, out-of-range `func_idx`, unknown flag bits, or `is_view` combined
with `allow_deposit`) to `BadFunctionTable` (110). `vm_spec::bytecode` owns the
flags/entry layout and `parse_exports`; `vm-validate` owns the semantic checks.
Callers select only `selector_id`; `func_idx` and flags are enforced before the
VM starts. `selector_id` is never a raw function index.

**Entry-point calling convention (v1).** Exported entry functions use the
raw-bytes ABI: the host copies `CallRequestV1.args` (bounded by
`MAX_CALL_ARGS_BYTES_V1`) verbatim into a zeroed guest `Heap` slice at
`Heap.base` and enters the function with two scalar parameters
`(input_ptr: u32, input_len: u32)` (locals 0 and 1). The entry function decodes
the bytes in MIR; the host never constructs typed aggregate locals from
untrusted bytes (`docs/design/abi-and-lifecycle.md` §5,
`docs/design/syscalls-v1.md` §1). Variable-length output is not an encoded
MIR type: the depth-0 `RETURN` slot is a packed `(out_ptr, out_len)` descriptor
(`out_ptr` in bits 0..=31, `out_len` in bits 32..=63) pointing to readable
guest bytes; the host validates the range and `MAX_RETURN_BYTES_V1` and copies
exactly `out_len` bytes to NEAR `value_return`.

### 3.10 `MANIFEST` section (tag 8, optional)

Contains the bytes produced by `vm_spec::manifest::ContractDeployManifestV1::encode`:
fixed LE header (`schema_version`, `abi_version`, `mir_encoding`,
`translator_version`, `proof_status: u8`, `allowed_axiom_profile: u8`, 2
reserved zero bytes), then length-prefixed `u16` strings `profile_id`,
`gas_schedule_id`, `rattle_commit`, then `bytecode_hash: [u8;32]`,
`axiom_manifest_hash: [u8;32]`, then `entry_points: u32 count + count*u32`. See
`manifest.rs` for the exact table and axiom-pinning rules. `bytecode_hash` is
`blake3(vm_validate::canonical_hash_parts(bytecode))`: the reconstructed
canonical container **without MANIFEST**, with a seven-entry directory
(`FUNCTIONS..EXPORTS`), avoiding self-reference (not a raw-file hash or simple
truncation). `entry_points` is an off-chain/registry **mirror** of `EXPORTS`'
`func_idx` list; `vm-validate` rejects any mismatch. The deploy pipeline may
attach the manifest externally instead. `validate()` checks embedded manifest
structure only; deploy tooling must supply the canonical digest to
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
  popped on `RETURN`. Each frame records `heap_mark` (dynamic heap bump pointer)
  and its `ShadowStackArena` depth at call entry, restoring both on frame exit
  (freeing every dynamic block and `WithStorage` block in the frame).
- **Frame zeroing:** every frame's guest Stack bytes (locals, temp block,
  operand reservation) are re-zeroed on entry via `LinearMemory::zero_range`,
  so bytes left by a prior frame/block are never observable. Entry-frame
  zeroing is charged at `mem_zero_per_32b * words32(frame_bytes)` as part of
  load; `CALL` charges `mem_zero_per_32b * words32(callee_frame_bytes)` plus
  the Stack page overlay (first-touch + dirty) and marks those pages warm/dirty.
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

`ALLOC_STORAGE ty, local` allocates `TYPES[ty].size` bytes from the strict
LIFO **`ShadowStackArena` in the dedicated `StorageStack` region** (separate
from `Stack` and `Heap`; aligned to `TYPES[ty].align`, **re-zeroed** via
`LinearMemory::zero_range`), pushes on the frame's shadow stack (capacity
`max_storage_depth`; overflow `StackOverflow` 200), and stores the block
address as a slot into `local` (a scalar pointer/`u32` local). The shadow
stack is separate from the dynamic `Heap` bump arena:
a lexically scoped `WithStorage` in a bounded loop must not leak dynamic heap.
Allocation past the arena limit traps `HeapOverflow` (201). `FREE_STORAGE` pops
the most recent entry and restores the exact previous cursor (including any
alignment padding). Validation checks LIFO balance on all reachable paths
(`FREE_STORAGE` underflow or mismatched joins `BadCode` 116; observed depth
above `max_storage_depth` `BadFunctionTable` 110). The lowerer emits matching
frees on every path leaving `WithStorage` (§8.4). On function return/trap, the
frame's shadow-stack depth and dynamic `heap_mark` are restored to their values
at call entry.

### 4.5 Call/return marshalling

Required protocol; implemented in `vm-exec-core` and covered by unit tests
(`interpreter.md` §4). `RETURN` restores the caller's frame, dynamic heap mark,
and `StorageStack` mark/cursor; the callee's call-entry marks are restored into
the arenas first, preserving caller allocations made before `CALL`.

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
  the caller's temp block, push the caller temp address (no memory access is
  performed for `size == 0`, but the temp address is still pushed). Finally pop
  the callee frame and restore the caller's stack_top, heap/storage marks, and the
  callee call-entry arena marks. The result is pushed on the caller's operand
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
| `0x0003` | `SWITCH` | `n_entries: u16`, then `n_entries` fixed 12-byte entries `{ key: u64, target: u32 }`, then `otherwise_target: u32` | 1 -> 0 | `Switch(Operand, arms, otherwise)`. Entries are flattened from MIR arms in first-arm/key order and sorted strictly ascending; pop test; first entry whose key equals test (raw 64-bit slot equality) jumps to its target; else `otherwise_target`. Encoded length is `10 + 12 * n_entries` (O(1) predecode). |
| `0x0004` | `EXIT` | `target: u32` | 0 -> 0 | `Exit(depth)` after resolution; runtime identical to `JUMP` |
| `0x0005` | `LABEL` | `id: u32` | 0 -> 0 | legacy/hand-written no-op anchor/marker; `id` informational. The lowerer never emits `LABEL` (branch targets are raw offsets) so optional markers cannot perturb gas. |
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
`0=u8, 1=u16, 2=u32, 3=u64, 4=i8, 5=i16, 6=i32, 7=i64, 8=Bool` (`Bool` is
accepted only by `UNARY_NOT` and the boolean `BINARY_*` forms). `mode: u8` is
`ArithMode`: `0=Strict, 1=Wrapping, 2=Saturating` (3 `AnyNan` rejected). Every
`0x04xx` instruction carries `(ty: u8, mode: u8)`; for operators whose MIR
operator has no `Mode` (`Neg`, `Not`, bit-count/byte/bit queries) lowering emits
`0` (`Strict`). The validator requires mode 0 for `Not` and the bit queries;
`Neg` accepts the uniform mode operand but its semantics are strict (`MIN`/nonzero
unsigned traps `Overflow` 207).

| Opcode | Name | Operands | Stack | MIR operator |
|---|---|---|---|---|
| `0x0400` | `UNARY_NEG` | `ty: u8, mode: u8` | 1 -> 1 | `UnaryOp::Neg` (strict; `MIN` or unsigned `x > 0` traps 207) |
| `0x0401` | `UNARY_NOT` | `ty: u8, mode: u8` | 1 -> 1 | `UnaryOp::Not` (wrapping, within width; `Bool` returns `1 - b`) |
| `0x0402` | `UNARY_ABS` | `ty: u8, mode: u8` | 1 -> 1 | `UnaryOp::Abs(Mode)` (signed only) |
| `0x0403` | `UNARY_LEADING_ZEROS` | `ty: u8, mode: u8` | 1 -> 1 | `UnaryOp::LeadingZeros` |
| `0x0404` | `UNARY_TRAILING_ZEROS` | `ty: u8, mode: u8` | 1 -> 1 | `UnaryOp::TrailingZeros` |
| `0x0405` | `UNARY_COUNT_ONES` | `ty: u8, mode: u8` | 1 -> 1 | `UnaryOp::CountOnes` |
| `0x0406` | `UNARY_SWAP_BYTES` | `ty: u8, mode: u8` | 1 -> 1 | `UnaryOp::SwapBytes` |
| `0x0407` | `UNARY_REVERSE_BITS` | `ty: u8, mode: u8` | 1 -> 1 | `UnaryOp::ReverseBits` |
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
| `0x0429` | `PTR_EQ` | — | 2 -> 1 | `BinaryOp::Eq` on `RawPointer`/`NonNull` (raw `u32` slot equality) → bool slot |
| `0x042A` | `PTR_NE` | — | 2 -> 1 | `BinaryOp::Ne` on `RawPointer`/`NonNull` → bool slot |

### 5.6 `0x05xx` — casts

Both type operands are `TYPES` indices. `CAST`/`TRUNCATING_CAST`/
`SATURATING_CAST` require `Int`→`Int` or `Bool`→`Int`; `BIT_CAST` requires
`Int`→`Int` of equal size or `Ref`→`Ref` (a no-op on the `u32` address).
Pointer↔integer casts are invalid.

| Opcode | Name | Operands | Stack | MIR |
|---|---|---|---|---|
| `0x0500` | `CAST` | `from_ty: u32, to_ty: u32` | 1 -> 1 | `Cast(Ty, Ty)` (strict: result must fit `to_ty`, else 207; Bool→Int widening) |
| `0x0501` | `TRUNCATING_CAST` | `from_ty: u32, to_ty: u32` | 1 -> 1 | `TruncatingCast` (wrapping) |
| `0x0502` | `SATURATING_CAST` | `from_ty: u32, to_ty: u32` | 1 -> 1 | `SaturatingCast` (clamp) |
| `0x0503` | `BIT_CAST` | `from_ty: u32, to_ty: u32` | 1 -> 1 | `BitCast` (same size; int reinterpret or `Ref`↔`Ref` no-op) |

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
| `0x0800` | `SYSCALL` | `syscall_id: u16` (1..=11) | `arity(id)` -> 1 | Host boundary (`docs/design/syscalls-v1.md`); args popped as `a0..a{arity-1}`; one result slot pushed on `STATUS_OK`; non-zero status traps (4xx/5xx/6xx). Arity table in `vm_spec::syscalls::v1`: `GAS_LEFT` 0, `READ_CONTEXT` 3, `STORAGE_READ` 4, `STORAGE_WRITE` 4, `STORAGE_SCAN_RANGE` 4 (603 unsupported in v1 NEAR), `EMIT_LOG` 4, `STORAGE_REMOVE` 2, `KERNEL_CALL` 4 (VM-internal synchronous kernel dispatch, no NEAR receipt), `KECCAK256` 3, `ECRECOVER` 3, `MULDIV256` 4 (precompiles). |

### 5.10 `0x09xx` — reserved; all other numbers invalid

`0x0900..=0x09FF` are reserved for `Bulk`, `Vector` and coroutine instructions
(post-v1). In v1 every number in this range and every unassigned number in any
prefix is invalid (`BadOpcode`). Numbers are never reused.

---

## 6. Detailed semantics

### 6.1 Place evaluation (used by `LOAD`, `STORE`, `ADDRESS_OF`, `VARIANT_AT`)

1. Read `ptr` operand (`OperandRef`): `Local` → slot word (aggregate local
   invalid; validator requires a `Ref`-typed pointer operand); `Const` → const
   slot word. If value > `u32::MAX` → `BadAddress` (302). `addr = value as u32`.
   The first wasm page `[0, 0x10000)` is reserved `Null` (unmapped);
   `ReadOnly.base = NULL_PAGE_BYTES_V1 = 0x1_0000`. The bytecode container is
   not mapped into guest memory (no `Executable` region), so a nonzero access
   at address 0 (or anywhere in the null page) traps `OutOfRegion` (300), not
   a null-pointer read of bytecode. The address ceiling is
   `MAX_GUEST_ADDR_V1 = 0x7FFF_FFFF` (`i32::MAX`); an access range crossing
   `0x8000_0000` traps `BadAddress` (302) in the memory layer (see
   `docs/design/memory-model.md` §2). `ADDRESS_OF` computes projections
   without an access check; the fault happens on the next nonzero access.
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
   - **Further(n)**: read `n` operand as slot. `TYPES[cur_ty]` may be any
     type; a zero-sized type keeps `addr` unchanged after validating `n`. `n` is a signed 32-bit
     `isize` (sign-extended, `n >= 2^64 - 2^31`) or unsigned 32-bit `usize`
     (`n <= u32::MAX`); any other value → `BadAddress` 302. `delta =
     |n| * TYPES[cur_ty].size` in `u64` (overflow → `BadAddress`); add or
     subtract `delta` from `addr` in `u64` (overflow/underflow or result
     `> u32::MAX` → `BadAddress`); `cur_ty` unchanged.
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
   fully inside one guest region. The null page `[0, 0x10000)` (and any
   unmapped address) → `OutOfRegion` (300); crossing a region end →
   `OutOfBounds` (303). All size additions use checked 64-bit arithmetic; >
   `u32::MAX` → `BadAddress`.
3. Permission: guest `LOAD` requires a guest-readable region (`ReadOnly`,
   `Heap`, `StorageStack`); guest `STORE` destination requires a guest-writable
   region (`Heap`, `StorageStack`). `Stack` holds VM frames and is never
   guest-addressable: touching it through a Place or syscall buffer traps
   `AccessViolation` (304), as does writing `ReadOnly`. Only VM-internal
   aggregate-value copy paths (`GET_LOCAL`/`SET_LOCAL`, `CONSTRUCT`,
   `EXTRACT`, `VARIANT_OF`, `CALL`/`RETURN`, and the aggregate `STORE`
   source read) may touch `Stack`.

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
  `Bool` reads 1 byte and must be `0` or `1`; a byte `> 1` traps
  `InvalidOperand` (209) so an untyped raw buffer cannot inject a
  non-canonical bool slot. `Int` reads `size` bytes with upper bits
  zero-extended, `Ref` reads 4 bytes zero-extended.
- Nonzero aggregate: check region/bounds/alignment for `size` bytes, copy them
  into the frame temp block, push temp address (u32 zero-extended).

### 6.3 `STORE`

For a zero-size final type (`Unit` or a zero-size aggregate), `STORE` writes
nothing, performs no memory access or alignment/region/permission check, and
simply pops/discards the value slot (a zero-size aggregate source pointer is
not dereferenced). For nonzero types, pops the value slot first. Scalar/`Unit`:
`Unit` writes nothing; `Bool` requires the popped slot to be `0` or `1` (a
value `> 1` traps `InvalidOperand` 209 before the overlay charge) and writes
that one byte; `Int` writes the low `size` bytes of the slot, `Ref` writes low 4
bytes. Aggregate: the popped slot is a source pointer; check the
source block `[src, src+size)` is in a readable region (VM-internal copy, so
`ReadOnly`, `Heap`, `StorageStack`, and `Stack` are allowed; bounds/faults as
above; no alignment requirement on the source pointer), check destination
alignment and guest-writable region (`Heap`/`StorageStack`; `Stack`/null/`ReadOnly`
fault as above), then copy `size` bytes with the `mem_copy_per_32b` term
(overlap-safe if source and destination overlap).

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
  `shift_amount` in `operators.rt`). `Strict` and `Wrapping` are the only valid
  shift modes; `Saturating` (mode 2) is invalid (`BadOpcode` at validation and
  rejected by the MIR gate) because no saturating-shift semantics is defined.
  Strict: if `b != reduced` (as a natural integer) trap `ShiftOutOfRange` (208);
  Wrapping: use `reduced`. `Shr` is arithmetic for signed, logical for unsigned.
  `Shl` masks to width.
- `RotateLeft`/`RotateRight`: rotate by `(b as u8) & (N - 1)`.
- `BitAnd`/`BitOr`/`BitXor`/`BitNand`: bitwise on N-bit patterns; `BitNand =
  !(a & b)` masked to N bits.
- `BitDeposit`/`BitExtract`: `deposited(bits, mask)` / `extracted(bits, mask)`
  as in `rattle: compiler/interpreter/src/language/bits.rt` (for 128-bit
  reference, restricted to N bits; low bits spread to mask positions / mask
  positions packed to low bits).
- `CarrylessMul`: carryless product (XOR of shifted copies) truncated to N
  bits (`bits::carryless_product` low part).
- `Bool` operands: `Not` returns `1 - b`; `BitAnd`/`BitOr`/`BitXor`/
  `BitNand` and `Eq`/`Ne` operate on canonical `{0,1}` slots and return a
  canonical bool slot; all other `0x04xx` forms reject `ty = Bool` at
  validation. `RawPointer`/`NonNull` operands are accepted only by
  `PTR_EQ`/`PTR_NE` (raw zero-extended `u32` slot equality, no provenance).
- Comparisons (`Eq`,`Ne`,`Lt`,`Le`,`Gt`,`Ge`) on integer types: push `bool`
  0/1.
- `ThreeWay`: push `i8` canonical slot: left<right → `0x00FF` (-1),
  equal → `0`, left>right → `1` (evidence `three_way` in `operators.rt`,
  which constructs `Integer::new(order.is_lt(), order.is_ne() as u128)` on
  `i8`).
- Unary `Neg`: strict exact negation. Unsigned types are accepted: `-0 == 0` and
  any `x > 0` traps `Overflow` (207); signed `MIN` traps `Overflow`. `Not`:
  `!bits` masked. `Abs(mode)`: signed only; Strict `MIN` traps, Wrapping `MIN`,
  Saturating `MAX`. `LeadingZeros`/`TrailingZeros`/`CountOnes` count over N
  bits and return value masked to N bits (so e.g. `u8` counts fit in 8 bits).
  `SwapBytes`/`ReverseBits` operate within N bits (`at_the_top` trick in
  `operators.rt`).

### 6.5 Casts

Both type indices refer to `TYPES` entries; `CAST`/`TRUNCATING_CAST`/
`SATURATING_CAST` are `Int`→`Int` (interpret signed/unsigned per `from_ty`) or
`Bool`→`Int` (widening 0/1 to the target width); `BIT_CAST` is `Int`→`Int` of
equal size or `Ref`→`Ref` (no-op, address masked to 32 bits). Produce:
- `CAST`: strict; if the mathematical source value is outside the target range,
  trap `Overflow` (207).
- `TRUNCATING_CAST`: take the low target-width bits of the source bit pattern.
- `SATURATING_CAST`: clamp to target min/max.
- `BIT_CAST`: require equal sizes; result bits are the source bits
  (signedness reinterpreted for ints; `Ref`→`Ref` is the identity).

### 6.6 Aggregates

- `CONSTRUCT ty, variant`: let layout = `TYPES[ty]`. For `Record`, variant must
  be 0 and fields = layout.fields; for `Enum`, variant selects
  `layout.variants[variant]`; fields = that variant's fields. Pop `nfields`
  slots (field 0 was pushed first, field `nfields-1` is top). For each aggregate
  field `i`: slot `i` is a source pointer (readable region/bounds for
  `field_size` bytes); copy its bytes overlap-safely to `temp + offset_i` first,
  so sources aliasing the temp block are not clobbered. Then write scalar low
  `field_size` bytes of slot `i` at `temp + offset_i`, zero all temp bytes not
  covered by fields, and for `Enum` write `discriminant` LE in `tag_size` bytes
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
  `GAS_LEFT` remaining gas; `READ_CONTEXT` bytes written; `STORAGE_READ` the
  packed found/actual-length descriptor (§4.3 of syscalls-v1: bit 63 found,
  bits 0..=31 length, 0 absent); `STORAGE_WRITE`/`STORAGE_REMOVE`/`EMIT_LOG` 0;
  `STORAGE_SCAN_RANGE` bytes written if a host implements it).
- Non-zero status must be a `4xx`/`5xx`/`6xx` `ErrorCode` (`4xx` gas/schedule
  failures from charging helpers; `5xx`/`6xx` syscall/host faults); the
  interpreter traps with that code (whole call fails, host reverts). Invalid
  pointer arguments map to `BadSyscallArgument` (501); an output buffer too
  small for a trapping handler is 501 (`STORAGE_READ` returns its descriptor
  instead); `STORAGE_SCAN_RANGE` in v1 NEAR is `UnsupportedHostOperation`
  (603) without charge/effect; illegal/unassigned ID → `IllegalSyscall` (500).

Exact argument/output encodings (storage key/value bytes, `STORAGE_READ`
descriptor, scan result format, topic/data layout and gas mapping for
`EMIT_LOG`) are owned by `docs/design/syscalls-v1.md` (vm-syscalls); the
VM-level contract fixed here is ID, arity, argument order, one result slot and
status→trap mapping.

### 6.8 `READ_CONTEXT` payload (`vm_types::ReadContextV1`)

Syscall `READ_CONTEXT` (ID 2) is **field-selective**: arity 3, arguments
`(field_mask: u64, out_ptr: u32, out_len: u32)`. The mask bits are
`READ_CONTEXT_FIELD_*` in `vm-types` (predecessor, signer, attached_deposit,
block_height, block_timestamp, block_index, epoch_height, random_seed,
current_account, storage_usage, account_balance); unknown bits are
`BadSyscallArgument` (501); declared `out_len` is capped at 1024
(`MAX_READ_CONTEXT_OUT_BYTES_V1`). `predecessor` is
`env::predecessor_account_id` (immediate caller) and `signer` is
`env::signer_account_id` (original transaction signer — not msg.sender).
Predecessor, signer and attached_deposit are **call-only**
(`READ_CONTEXT_FIELDS_CALL_ONLY_V1`): in view mode
`READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1` excludes them and requesting one returns
`ContextFault` (600) without touching the host import. The adapter queries
**only** the selected NEAR host imports, so view calls can read e.g.
`block_height` or `current_account_id` without touching
`predecessor_account_id`/`signer_account_id`/`attached_deposit`.
Host-supplied account ids are authenticated by NEAR: the live adapter enforces
only length 1..=64 (`AccountIdV1::from_host_bytes`), not the legacy charset
regex (`from_bytes` is for off-chain harnesses). No `block_hash` import
exists in nearcore 2.14.0. Fixed little-endian encoding:

```text
u8  version = 1
u32 field_mask                          // echoed request mask
for each selected field bit, in ascending bit order:
  predecessor/signer/current_account_id: u32 len + bytes (len <= 64)
  attached_deposit / account_balance:    u128 LE, 16 bytes
  block_height / block_timestamp / block_index / epoch_height / storage_usage:
                                         u64 LE, 8 bytes
  random_seed:                           32 bytes
```

Encoded length is `encoded_len(mask)`; at most 313 bytes
(`vm_types::READ_CONTEXT_BORSH_MAX_LEN`), no trailing padding. A selected
account field with an empty account id is `ContextFault` (600); undersized
output is 501 (checked after the gas charge, so insufficient gas traps 400
first); all-or-nothing: a failed encode writes nothing. Only actual encoded
bytes (`encoded_len`) warm/dirty output pages. See
`docs/design/syscalls-v1.md` §4.2.

---

## 7. MIR → bytecode mapping (kept subset, CONVENTIONS §5)

Kept statements (`rattle: compiler/mir/src/body.rt`):

| MIR statement | Bytecode lowering |
|---|---|
| `Assign(L, rvalue)` | `<rvalue instruction(s) producing 1 slot>` ; `SET_LOCAL L` |
| `Store(Place, Operand)` | push Operand (`GET_LOCAL`/`PUSH_CONST`) ; `STORE place_enc` |
| `Cond(test, then, else)` | push test ; `JUMP_IF_ZERO L_else` ; then ; `JUMP L_end` only if then can fall through ; `L_else:` else ; `L_end:` only if some path can fall through (raw offsets, no `LABEL` emission; diverging arms omit the jump) |
| `Switch(test, arms, otherwise)` | push test ; `SWITCH` with arm targets and `otherwise_target` ; each arm body followed by `JUMP L_end` only if it can fall through ; otherwise body ; `L_end:` only if some path can fall through (all-diverging arms/otherwise omit `L_end`; see §8.2) |
| `Block(body)` | body inline; `Exit` targeting it jumps to offset just after body |
| `Loop(body)` | header = first body instruction (empty body: the trailing `JUMP` itself) ; body ; `JUMP header`; no `LABEL` emitted (normal fallthrough repeats, per `frame.rt` `finish_body`; empty loop is one 6-byte `JUMP` targeting its own offset) |
| `Exit(depth)` | resolve target scope among enclosing `Block`/`Loop` (innermost = 0, skipping `WithStorage` scopes per `frame.rt` `exit_target`); emit `FREE_STORAGE` for each `WithStorage` body left; then `EXIT target` where target is end-of-block or loop header |
| `Return(Operand)` | push Operand ; `FREE_STORAGE` for every active enclosing `WithStorage` (innermost first) ; `RETURN` |
| `Label(id)` | no instruction emitted: `Label(id)` only records a label point; branch targets resolve to raw byte offsets to avoid 7-cycle `LABEL` no-ops |
| `Abort(kind)` | `ABORT kind_u8` |
| `WithStorage(Local, Ty, body)` | `ALLOC_STORAGE ty_idx, local` ; body ; `FREE_STORAGE` (plus frees before any `Exit`/`Return` leaving the body; §8.4) |
| `Call(Local dst, Function(fn, args), operands)` | push each argument operand in order ; `CALL fn_index` ; `SET_LOCAL dst` |
| `Unreachable` | `UNREACHABLE` |

Kept rvalues (`rattle: compiler/mir/src/rvalue.rt`):

| MIR rvalue | Bytecode lowering |
|---|---|
| `Operand(Copy(L))` | `GET_LOCAL L` |
| `Operand(Constant(ty, bits))` | `PUSH_CONST k` (pool entry with `ty` + canonical `bits`) |
| `Operand(WideConstant(..))` | rejected (128-bit ints not in v1) |
| `Unary(op, ty, a)` | push `a` ; `UNARY_*` with `ty` as `ArithType` and the uniform `mode` byte (0 for `Neg`/`Not`/bit queries; `m.arith_mode()` for `Abs`) |
| `Binary(op, ty, a, b)` | push `a` ; push `b` ; `BINARY_*` with `ty` as `ArithType` / `PTR_EQ`/`PTR_NE`, `mode` (0 if op has none) |
| `MulAdd` | rejected (float-only) |
| `Cast(from, to, a)` | push `a` ; `CAST from_ty_index, to_ty_index` |
| `TruncatingCast(from, to, a)` | push `a` ; `TRUNCATING_CAST` |
| `SaturatingCast(from, to, a)` | push `a` ; `SATURATING_CAST` |
| `BitCast(from, to, a)` | push `a` ; `BIT_CAST` |
| `RoundingCast` / `ChooseBits` | rejected (float-only) |
| `Construct(ty, variant, fields)` | push each field operand in order (aggregate operand → `GET_LOCAL` pushes its address) ; `CONSTRUCT ty_index, variant` |
| `Extract(operand, variant, field)` | push `operand` ; `EXTRACT operand_ty_index, variant, field` (lowerer supplies aggregate type statically) |
| `VariantOf(operand)` | push `operand` ; `VARIANT_OF operand_ty_index` (single-variant Record: push constant 0) |
| `VariantAt(place)` | Enum: `VARIANT_AT place_enc`; single-variant Record: `ADDRESS_OF place_enc` ; `POP` ; `PUSH_CONST 0` (preserves place bounds checks) |
| `Load(place)` | `LOAD place_enc` |
| `AddressOf(place)` | `ADDRESS_OF place_enc` |

[Showing lines 1-907 of 1149 (50.0KB limit). Use offset=908 to continue.]