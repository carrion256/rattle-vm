# MIR subset v1 — keep/reject table

**Status:** frozen with `docs/design/CONVENTIONS.md` §5 for the v1 profile
`rattle-vm-v1`. This document is the normative per-variant table; the same
allowlist lives as data in `crates/rattle-mir-lower/src/gate.rs` (`SUBSET_V1`,
`MirKind::accepts`) and the two must agree.

**Evidence** is the Rattle checkout at
`~/.hermes/profiles/mnemosyne/cache/scratch/rattle` (shallow clone, initial
public commit `3237c149`; unmaintained, unaudited research preview):

- 17 statements and `AbortKind`: `rattle: compiler/mir/src/body.rt`
- 28 rvalues, `Operand`, `Place`, `Projection`, `GenericArg`, `FunctionRef`,
  `Mask`, `VectorOp`: `rattle: compiler/mir/src/rvalue.rt`
- `Mode`, `Rounding`, `UnaryOp`, `BinaryOp`, `WideOp`, `BulkOp`, `Ordering`,
  `Intrinsic`, `SystemCall`: `rattle: compiler/mir/src/operator.rt`
- `IntTy`, `Format`, `Ty`, `Term`: `rattle: compiler/mir/src/ty.rt`
- `Generics`, `Entry`, `Repr`, `TypeDefinition`, `Impl`, `ThreadLocal`,
  `Static`, `Declaration`: `rattle: compiler/mir/src/item.rt`
- `Constant`, `Repeated`: `rattle: compiler/mir/src/constant.rt`
- `Target`, `is_report`, `has_intrinsic`: `rattle: logic/semantics/language/src/Target.antt`
- layout rules: `rattle: logic/semantics/language/src/Layout.antt`, `Layout/Scalars.antt`,
  `Layout/Shapes.antt`, `Layout/Rules.antt`
- proved specializer: `rattle: compiler/backend/passes/quick-specialize/README.md`
- ashen style reference (not vendored): `ashen: crates/vm-spec/src/lib.rs`

Counts were read directly from the enum bodies above and are re-asserted in
`crates/rattle-mir-lower/src/gate.rs` tests (`source_counts_match_rattle`).
Every kept construct in the tables below is also exercised end-to-end by the
golden lowering matrix in
`crates/rattle-mir-lower/tests/golden_lowering_matrix.rs` (with a programmatic
`SUBSET_V1` + `HOST_SYSCALL_ALLOWLIST` coverage assertion) and validated/executed
in `crates/vm-conformance/tests/golden_lowering_matrix.rs`.

---

## 1. Gate invariant and double enforcement

**When unsure, reject.** The subset can grow with proofs; it cannot shrink
without breaking deployed contracts (`CONVENTIONS.md` §5). A construct that is
not on the allowlist below — or that is on it but has a condition that cannot
be checked statically — is rejected at lowering time.

The **same allowlist is enforced twice** (defense in depth, `CONVENTIONS.md` §5):

1. **At lowering** (`rattle-mir-lower`): every statement, rvalue, operand,
   place, projection, operator, intrinsic, type, term, constant, generic
   argument, callee reference and declaration is classified (`MirKind::accepts`),
   with the per-context checks of `crates/rattle-mir-lower/src/check.rs`.
2. **At deploy** (`vm-validate`): the emitted `.rvm` container's declared
   metadata and sections are re-checked against the same closed set: `SUBSET`
   flags all zero, `TYPES` kinds only the seven `TypeKind`s with allowed
   sizes/alignments (including `Enum` tags `0/1/2/4/8` with `u64`
   discriminants), only assigned opcodes (`0x00xx`–`0x08xx`; `0x09xx`
   invalid), direct `CALL` only, `SYSCALL` only IDs 1..=11, scalar-only constants,
   local/type/function/constant/static counts within `ResourceLimits`. The
   validator cannot see Rattle provenance; it only sees the container.

The rejection categories below are the variants of
`rattle_mir_lower::RejectionReason` (30). Each row gives the reason variant.

---

## 2. Implied MIR `Target` profile

The VM executes the MIR semantics at the target below. It is expressible in
today's `Target` record (`rattle: logic/semantics/language/src/Target.antt`):
`x86_64` sets all the fields; the following record differs only in values.

| Target field | v1 value | Why / evidence |
|---|---|---|
| `pointer_size` | `bits32` | guest addresses are `u32` (CONVENTIONS §3/§4); `word_bytes = 4` |
| `pointer_align` | `2^2 = 4` | `Ref` is size 4, align 4 (bytecode-v1 §3.4) |
| `int_max_align` | `2^3 = 8` | largest `TYPES` alignment is 8; `Int` align = min(size, 8) |
| `are_powers` | `(2, 3, refl, refl)` | witness of `pointer_align = 2^2`, `int_max_align = 2^3` |
| `endianness` | `little_endian` | `.rvm` and all slots are LE (CONVENTIONS §2) |
| `max_atomic_size` | `4` | field is present; atomics are rejected by the gate anyway |
| `has_fetch` | `λ _ _. false` | same as `x86_64` in `Target.antt`; `fetch` rejected |
| `page_size` | `65536` | wasm page, `SUBSET_PAGE_SIZE_V1`; pricing page 4096 is separate (CONVENTIONS §4) |
| `has_system_calls` | `true` | the closed host-ABI allowlist of §6.9 lowers selected `Intrinsic::SystemCall` names to `SYSCALL` 1..=11; the gate rejects every other name |
| `has_mapping` | `false` | `map_pages`/`unmap_pages`/`remap_pages` rejected |
| `has_threads` | `false` | single-threaded (CONVENTIONS §3) |
| `has_thread_locals` | `false` | thread-locals rejected |

`has_intrinsic` from `Target.antt`: `has_intrinsic (system_call name) =
target.has_system_calls || is_report name`; `is_report name` is
`compare "report" name == eq`. With `has_system_calls = true`, any
`Intrinsic::SystemCall(name)` is syntactically expressible in Rattle MIR; the
v1 gate does **not** admit arbitrary names: `check.rs::gate_intrinsic` enforces
the fixed host-ABI allowlist in §6.9 (and `report` remains recognized by
`is_report` on every target). `SUBSET` flag bit7
(`SUBSET_FLAG_SYSTEM_CALL_INTRINSICS`) stays 0: it flags non-ABI target
system-call intrinsics; v1's host-ABI `SystemCall` names lower to allowed
`SYSCALL` opcodes and are re-checked by `vm-validate` as IDs 1..=11. The other
`has_intrinsic` rows (wide, funnel
shifts, select, repeat, black_box, transmute, prefetch, spin_loop, offset,
distance, addr, with_addr, expose_provenance, with_exposed_provenance, atomics,
fence) are target-independent in the semantics; the v1 subset still rejects
them (§6) because the bytecode ISA has no encodings for them.

Consequences of `pointer_size = bits32` (`rattle: Target.antt` module `_`):
`unsigned_word = u32`, `signed_word = i32`, `word_bytes = 4`; `Ty::Usize` and
`Ty::Isize` are 32-bit (`usize` is 32-bit unless a crate is
`#![targets("x86_64-linux")]`, `rattle: docs/GUIDE.md`).

---

## 3. Statements — 17 variants (`body.rt`)

| # | Statement | v1 | Reason |
|---|---|---|---|
| 1 | `Assign(Local, Rvalue)` | KEEP | `SET_LOCAL` after the rvalue's instruction(s). |
| 2 | `Store(Place, Operand)` | KEEP | push operand; `STORE place_enc`. |
| 3 | `Vector(Local, VectorOp)` | REJECT | `Vectors` — NEAR wasm has no SIMD; no `TYPES` Vector kind. |
| 4 | `Bulk(Local, BulkOp, List<Operand>)` | REJECT | `Bulk` — post-v1 reserved `0x09xx`, gas not settled. |
| 5 | `Call(Local, FunctionRef, List<Operand>)` | KEEP | direct `FunctionRef::Function` only (`CALL fn_index`); `Method`/`Indirect`/`IndirectC` rejected at the `FunctionRef` table. Host syscalls enter through the `Intrinsic::SystemCall` allowlist (§6.9), not bodyless imports. |
| 6 | `ReadConstant(Local, GenericArg, ItemId, u32)` | REJECT | `WitnessConstant` — trait-constant read through a witness; no table. |
| 7 | `WithStorage(Local, Ty, Body)` | KEEP | `ALLOC_STORAGE ty, local`; body; `FREE_STORAGE` (frees also before any `Exit` leaving the body). |
| 8 | `WithWitness(Operand, ItemId, List<Term>, List<Ty>, Body)` | REJECT | `Witness` — witness table opening; specializer must remove it. |
| 9 | `Cond(Operand, Body, Body)` | KEEP | push test; `JUMP_IF_ZERO L_else`; then; `JUMP L_end`; else. |
| 10 | `Switch(Operand, List<Arm>, Body)` | KEEP | `SWITCH` with canonical `u64` keys narrowed to the scrutinee type's width; signed keys accept zero- or sign-extended Rattle encodings, invalid high parts rejected (`switch_key_bits`). |
| 11 | `Block(Body)` | KEEP | body inline; `Exit` targets offset just after it. |
| 12 | `Loop(Body)` | KEEP | header = first body instruction (or the trailing `JUMP` for an empty body); body ; `JUMP header`; no `LABEL` emitted (fallthrough repeats, `frame.rt finish_body`). |
| 13 | `Exit(u32)` | KEEP | resolve depth-th enclosing `Block`/`Loop`; free crossed `WithStorage`s; `EXIT target`. `depth` must be < enclosing block/loop scope count (`frame.rt exit_target`). |
| 14 | `Return(Operand)` | KEEP | push operand; `RETURN`. |
| 15 | `Label(u32)` | KEEP | label point only; lowerer resolves to raw offsets and emits no `LABEL` instruction. |
| 16 | `Abort(AbortKind)` | KEEP | `ABORT kind` byte; all five `AbortKind`s kept (§11). |
| 17 | `Unreachable` | KEEP | `UNREACHABLE` → trap 205. |

`Arm { keys: List<u128>, body: Body }` (`body.rt`): kept as part of `Switch`.
The gate resolves the scrutinee type from the test operand (a local's declared
`Ty`, or a scalar constant's `Ty`) and canonicalises each key to one 64-bit slot:
for an unsigned type of width `N`, accept `key < 2^N`; for a signed type of
width `N`, accept the low-`N`-bit value zero-extended, sign-extended to 64 bits
(Rattle's `u64::MAX` encoding), or sign-extended to 128 bits (`u128::MAX` for
`-1`), and emit its canonical zero-extended `u64` slot (e.g. `-1i32` becomes
`0x0000_0000_FFFF_FFFF`). Any other value (for example `1u128 << 64`, or a
narrow key with garbage high bits) is rejected
(`LowerError::LimitExceeded { what: "switch_key_bits", found: 128, max: 64 }`,
matching `bytecode-v1.md` §5.1); raw 64-bit `SWITCH` equality then matches the
canonical scrutinee slot.

---

## 4. Rvalues — 28 variants (`rvalue.rt`)

| # | Rvalue | v1 | Reason |
|---|---|---|---|
| 1 | `Operand(Operand)` | KEEP | `GET_LOCAL` or `PUSH_CONST` (§5). |
| 2 | `Unary(UnaryOp, Ty, Operand)` | KEEP | integer unary plus `Not` on `Bool` (§6.3); float `UnaryOp`s rejected. |
| 3 | `Binary(BinaryOp, Ty, Operand, Operand)` | KEEP | integer binary, boolean bitwise/Eq/Ne and reference Eq/Ne (§6.4); non-mode ops require `Mode::Strict`. |
| 4 | `MulAdd(Mode, Ty, Operand, Operand, Operand)` | REJECT | `Floats` — float-only fused multiply-add; no encoding. |
| 5 | `Cast(Ty, Ty, Operand)` | KEEP | `CAST from_ty, to_ty`; int-like→int-like or `Bool`→int-like; ref-like↔ref-like is a no-op lowered to `BIT_CAST`; else `NonIntCast`. |
| 6 | `TruncatingCast(Ty, Ty, Operand)` | KEEP | `TRUNCATING_CAST`; int-like→int-like or `Bool`→int-like; ref-like↔ref-like no-op `BIT_CAST`. |
| 7 | `SaturatingCast(Ty, Ty, Operand)` | KEEP | `SATURATING_CAST`; int-like→int-like or `Bool`→int-like; ref-like↔ref-like no-op `BIT_CAST`. |
| 8 | `BitCast(Ty, Ty, Operand)` | KEEP | `BIT_CAST`; int-like with equal size or ref-like↔ref-like no-op (`RawPointer`/`NonNull` both `Ref`, 4 bytes); else `NonIntCast`. |
| 9 | `RoundingCast(Mode, Ty, Ty, Operand)` | REJECT | `Floats` — float rounding cast. |
| 10 | `ChooseBits(Format, Operand)` | REJECT | `Floats` — `Format` is `Binary32`/`Binary64`. |
| 11 | `Construct(Ty, u32 variant, List<Operand> fields)` | KEEP | push fields in order; `CONSTRUCT ty, variant`. |
| 12 | `Extract(Operand, u32 variant, u32 field)` | KEEP | operand must be `Copy(local)` (no aggregate constants in v1); `EXTRACT ty, variant, field` with `ty` inferred from the local's declared type. |
| 13 | `VariantOf(Operand)` | KEEP | operand must be `Copy(local)`; `VARIANT_OF ty` with `ty` inferred. |
| 14 | `Load(Place)` | KEEP | `LOAD place_enc`. |
| 15 | `AddressOf(Place)` | KEEP | `ADDRESS_OF place_enc` (no access check). |
| 16 | `VariantAt(Place)` | KEEP | For `Enum`: `VARIANT_AT place_enc`. For an untagged single-variant `Record`: `ADDRESS_OF place_enc`, `POP`, `PUSH_CONST 0` (preserves place bounds/overflow checks; never `VARIANT_AT` on a Record). |
| 17 | `SizeOf(Ty)` | KEEP | `SIZE_OF ty`. |
| 18 | `AlignOf(Ty)` | KEEP | `ALIGN_OF ty`. |
| 19 | `SizeFrom(GenericArg)` | REJECT | `GenericNotEliminated` — generic term query; specializer must fold it. |
| 20 | `AlignFrom(GenericArg)` | REJECT | `GenericNotEliminated` — as above. |
| 21 | `ConstValue(TermIndex)` | KEEP | resolve via `Generics::constant_of` (`generics.rt`) to `Term::Const(n)`; must resolve, else `GenericNotEliminated`. Type comes from the destination local (`Assign`), see `lowering.md` §7. |
| 22 | `IsSame(GenericArg, GenericArg)` | REJECT | `GenericNotEliminated` — type-identity test; folded by the specializer; no encoding. |
| 23 | `FunctionPointer(FunctionRef)` | REJECT | `FunctionPointer` — no indirect call. |
| 24 | `CFunctionPointer(ItemId)` | REJECT | `FunctionPointer` — foreign code pointers. |
| 25 | `TablePointer(TermIndex)` | REJECT | `TablePointer` — witness table pointer. |
| 26 | `StaticPointer(ItemId)` | KEEP | `PUSH_STATIC static_index` (ItemId → `STATICS` entry). |
| 27 | `ThreadLocalPointer(ItemId)` | REJECT | `ThreadLocal` — `has_thread_locals = false`. |
| 28 | `Intrinsic(Intrinsic, List<Operand>)` | KEEP | only `Intrinsic::SystemCall(name)` for a name in the §6.9 allowlist (with the documented operand arity); every other intrinsic rejects. |

Kept rvalues: **18**. Rejected: **10** (4, 9, 10, 19, 20, 22, 23, 24, 25, 27).

---

## 5. Operand, Place, Projection, GenericArg, FunctionRef

### 5.1 `Operand` — 3 variants (`rvalue.rt`)

| Variant | v1 | Reason |
|---|---|---|
| `Copy(Local)` | KEEP | `OperandRef` tag 0, `u32` local; index < `local_count` (else `Malformed`). |
| `Constant(Ty, u64)` | KEEP | `OperandRef` tag 1 → scalar `CONSTS` entry `(TYPES index, value)`; type must be scalar (`Unit`/`Bool`/`Int`/`Ref`) with canonical bits (§8). A quick-specialized non-scalar constant (small aggregate/enum literal) is first spilled by the lowerer into an anonymous `STATICS` entry or synthetic local because `OperandRef` has no aggregate-constant encoding; an unnormalised non-scalar `Constant` rejects `InvalidConstant`. |
| `WideConstant(Ty, u128)` | REJECT | `Int128` — no encoding (`bytecode-v1.md` §2). |

### 5.2 `Place` (`rvalue.rt`) — one form

`Place { pointer: Operand, ty: Ty, projections: List<Projection> }` — KEEP;
encoded as `PlaceEnc`: `ptr: OperandRef`, `ty: TYPES index`, `nprj: u16`, then
each projection. The lowerer does **not** pre-fold offsets; the interpreter
resolves `Field`/`Element`/`Further` from `TYPES` (`bytecode-v1.md` §6.1).

### 5.3 `Projection` — 4 variants

| Variant | v1 | Reason |
|---|---|---|
| `Field(u32 variant, u32 field)` | KEEP | tag 0; payload `variant, field` (`u32` each). Record uses variant 0; Enum uses the variant index. |
| `Element(Operand)` | KEEP | tag 1; payload `OperandRef`; bounds-checked against `TYPES` Array count. |
| `Further(Operand)` | KEEP | tag 2; payload `OperandRef`; steps `n * size(cur_ty)`. |
| `Unaligned` | KEEP | tag 3; no payload; sets the unaligned flag (`LOAD`/`STORE` skip the alignment check). |

### 5.4 `GenericArg` — 3 variants

| Variant | v1 | Reason |
|---|---|---|
| `Known(TermIndex)` | KEEP | the only allowed form; the gate resolves it contextually through the enclosing `Generics` to a concrete non-witness v1 term; an unresolved/parameter/out-of-range index rejects `GenericNotEliminated` (§10). |
| `FromTable(Operand)` | REJECT | `TableGenericArg` — witness-table derived. |
| `TablePart(Operand, u32)` | REJECT | `TableGenericArg` — as above. |

### 5.5 `FunctionRef` — 4 variants

| Variant | v1 | Reason |
|---|---|---|
| `Function(ItemId, List<GenericArg>)` | KEEP | direct `CALL fn_index`; every generic argument must be `Known`. |
| `Method(GenericArg, ItemId, u32, List<GenericArg>)` | REJECT | `MethodCall` — dynamic dispatch through a witness. |
| `Indirect(Operand)` | REJECT | `IndirectCall` — no function pointers. |
| `IndirectC(Operand)` | REJECT | `IndirectCall` — foreign indirect call. |

---

## 6. Operators — `operator.rt`

### 6.1 `Mode` — 4 variants

| Variant | v1 | Reason | Bytecode `ArithMode` |
|---|---|---|---|
| `Strict` | KEEP | traps must match MIR `Fault::Overflow`/`ShiftOutOfRange`. | 0 |
| `Wrapping` | KEEP | | 1 |
| `Saturating` | KEEP | | 2 |
| `AnyNan` | REJECT | `Floats` — float NaN mode. | — |

### 6.2 `Rounding` — 5 variants (float-only)

`TowardZero`, `TowardNegative`, `TowardPositive`, `TiesAway`, `TiesEven` — all
REJECT `Floats` (appear only in `UnaryOp::ToWhole`, which is rejected).

### 6.3 `UnaryOp` — 12 variants

| Variant | v1 | Reason / bytecode |
|---|---|---|
| `Neg` | KEEP | `UNARY_NEG ty`; strict. **Unsigned is accepted**: `-0 == 0`, any `x > 0` traps `Overflow` 207. Signed `MIN` traps 207. `Neg` carries no MIR `Mode`; lowering emits mode byte 0 (`Strict`). |
| `Not` | KEEP | `UNARY_NOT ty`; `!(bits)` masked to width; on `Bool`, `1 - b`. |
| `Abs(Mode)` | KEEP | `UNARY_ABS ty, mode`; **signed** types only (unsigned → `OperatorOnUnsupportedTy`); mode 0..=2. |
| `LeadingZeros` | KEEP | `UNARY_LEADING_ZEROS ty`. |
| `TrailingZeros` | KEEP | `UNARY_TRAILING_ZEROS ty`. |
| `CountOnes` | KEEP | `UNARY_COUNT_ONES ty`. |
| `SwapBytes` | KEEP | `UNARY_SWAP_BYTES ty`. |
| `ReverseBits` | KEEP | `UNARY_REVERSE_BITS ty`. |
| `IsNan` | REJECT | `Floats`. |
| `Canonical` | REJECT | `Floats` — NaN canonicalisation. |
| `Sqrt(Mode)` | REJECT | `Floats`. |
| `ToWhole(Mode, Rounding)` | REJECT | `Floats` — float truncation/rounding. |

Kept: **8**; rejected: **4**.

### 6.4 `BinaryOp` — 28 variants

| Variant | v1 | Reason / bytecode |
|---|---|---|
| `Add(Mode)` | KEEP | `BINARY_ADD ty, mode`. |
| `Sub(Mode)` | KEEP | `BINARY_SUB`. |
| `Mul(Mode)` | KEEP | `BINARY_MUL`. |
| `Div(Mode)` | KEEP | `BINARY_DIV`; zero → 206; signed `MIN / -1` per mode. |
| `Rem(Mode)` | KEEP | `BINARY_REM`; zero → 206. |
| `Min(Mode)` | KEEP | `BINARY_MIN`; **mode byte must be `Strict`** (`Opcode::BinaryMin` doc), else `OperatorModeNotAllowed`. |
| `Max(Mode)` | KEEP | `BINARY_MAX`; mode must be `Strict`. |
| `Minimum(Mode)` | REJECT | `Floats` — NaN-propagating float min. |
| `Maximum(Mode)` | REJECT | `Floats` — NaN-propagating float max. |
| `CopySign` | REJECT | `Floats` — float sign copy. |
| `BitAnd` | KEEP | `BINARY_BIT_AND`; mode byte 0. |
| `BitOr` | KEEP | `BINARY_BIT_OR`; mode byte 0. |
| `BitXor` | KEEP | `BINARY_BIT_XOR`; mode byte 0. |
| `BitNand` | KEEP | `BINARY_BIT_NAND`; `!(a & b)` masked; mode byte 0. |
| `Shl(Mode)` | KEEP | `BINARY_SHL`; `Strict`/`Wrapping` only (**`Saturating` rejects `OperatorModeNotAllowed`**); strict out-of-range → 208. |
| `Shr(Mode)` | KEEP | `BINARY_SHR`; `Strict`/`Wrapping` only (**`Saturating` rejects `OperatorModeNotAllowed`**); arithmetic if signed, logical if unsigned. |
| `RotateLeft` | KEEP | `BINARY_ROTATE_LEFT`; amount `(b & (N-1))`; mode byte 0. |
| `RotateRight` | KEEP | `BINARY_ROTATE_RIGHT`; mode byte 0. |
| `BitDeposit` | KEEP | `BINARY_BIT_DEPOSIT`; `deposited` (`bits.rt`); mode byte 0. |
| `BitExtract` | KEEP | `BINARY_BIT_EXTRACT`; `extracted`; mode byte 0. |
| `CarrylessMul` | KEEP | `BINARY_CARRYLESS_MUL`; low N bits; mode byte 0. |
| `Eq` | KEEP | `BINARY_EQ` → bool slot. |
| `Ne` | KEEP | `BINARY_NE` → bool. |
| `Lt` | KEEP | `BINARY_LT` → bool. |
| `Le` | KEEP | `BINARY_LE` → bool. |
| `Gt` | KEEP | `BINARY_GT` → bool. |
| `Ge` | KEEP | `BINARY_GE` → bool. |
| `ThreeWay` | KEEP | `BINARY_THREE_WAY` → `i8` slot 0xFF/0x00/0x01 (`operators.rt three_way`). |

Kept: **25**; rejected: **3**. All arithmetic, bitwise, shift, rotate,
bit-deposit/extract, carryless and `ThreeWay` operators require an integer-like
operand type (`Ty::Int` ≤ 64, `Ty::Usize`, `Ty::Isize`), after contextual
resolution of a `Ty::Term`. `Bool` operands are accepted only for `BitAnd`,
`BitOr`, `BitXor`, `BitNand`, `Eq`, `Ne` (mode `Strict`, results canonical
`bool`), covering the eager `bool_binary` forms of `operators.rt`; other
`Bool` operators reject `OperatorOnUnsupportedTy`. `RawPointer`/`NonNull`
operands are accepted only for `Eq`/`Ne` (lowered to `PTR_EQ`/`PTR_NE`, raw
`u32` pointer-slot equality without provenance); other reference operators
reject `OperatorOnUnsupportedTy`. `Shl`/`Shr` reject `Mode::Saturating` with
`OperatorModeNotAllowed`; bytecode-v1 defines only `Strict` and `Wrapping`
shift semantics.

### 6.5 `WideOp` — 5 variants

`OverflowingAdd`, `OverflowingSub`, `OverflowingMul`, `WideningMul`,
`WideningCarrylessMul` — all REJECT `WideArithmetic` (two-result arithmetic; no
`0x04xx` encoding; only reachable through `Intrinsic::Wide`, which is also
rejected).

### 6.6 `BulkOp` — 4 variants

`CopyBytes`, `CopyNonoverlapping`, `FillBytes`, `CompareBytes` — all REJECT
`Bulk` (reserved `0x09xx`; `SUBSET_FLAG_BULK`).

### 6.7 `Ordering` — 2 variants

`AcquireRelease`, `SeqCst` — atomic memory orderings. They occur only inside
rejected atomic intrinsics; the `Ordering` type itself is not gated, and no
atomic intrinsic is on the allowlist.

### 6.8 `Intrinsic` — 28 variants

| Variant | v1 | Reason |
|---|---|---|
| `Wide(WideOp, Ty)` | REJECT | `WideArithmetic` — no encoding. |
| `FunnelShl` | REJECT | `UnlistedIntrinsic` — no bytecode op. |
| `FunnelShr` | REJECT | `UnlistedIntrinsic`. |
| `Select(Ty)` | REJECT | `UnlistedIntrinsic` — could be lowered to a branch later, not v1. |
| `Repeat(Ty)` | REJECT | `UnlistedIntrinsic`. |
| `BlackBox(Ty)` | REJECT | `UnlistedIntrinsic` — CONVENTIONS §5: "default reject unless listed". |
| `Transmute(Ty, Ty)` | REJECT | `UnlistedIntrinsic` — arbitrary reinterpretation; no op. |
| `Prefetch` | REJECT | `UnlistedIntrinsic` — hint, no semantics in v1. |
| `SpinLoop` | REJECT | `UnlistedIntrinsic` — hint. |
| `Offset` | REJECT | `PointerProvenance`. |
| `Distance` | REJECT | `PointerProvenance`. |
| `Addr` | REJECT | `PointerProvenance`. |
| `WithAddr` | REJECT | `PointerProvenance`. |
| `ExposeProvenance` | REJECT | `PointerProvenance`. |
| `WithExposedProvenance` | REJECT | `PointerProvenance`. |
| `MapPages` | REJECT | `MemoryMapping` — `has_mapping = false`. |
| `UnmapPages` | REJECT | `MemoryMapping`. |
| `AtomicLoad(Ordering, Ty)` | REJECT | `Atomics`. |
| `AtomicStore(Ordering, Ty)` | REJECT | `Atomics`. |
| `Swap(Ordering, Ty)` | REJECT | `Atomics`. |
| `CompareExchange(Ordering, Ty)` | REJECT | `Atomics`. |
| `Fetch(BinaryOp, Ordering, Ty)` | REJECT | `Atomics`. |
| `Fence` | REJECT | `Atomics`. |
| `Spawn` | REJECT | `Threads`. |
| `Wait` | REJECT | `Threads`. |
| `Wake` | REJECT | `Threads`. |
| `SystemCall(SystemCall)` | KEEP iff `name` is in the §6.9 host-ABI allowlist | `SystemCallIntrinsic` for any other name; see §6.9. |
| `RemapPages` | REJECT | `MemoryMapping`. |

### 6.9 `SystemCall` — the closed host-ABI allowlist

`SystemCall` carries an ASCII name (`rattle: operator.rt SystemCall::name`;
`SystemCall::write` writes it as counted bytes). `Target.antt` supplies
`has_intrinsic (system_call name) = target.has_system_calls || is_report name`;
the v1 target sets `has_system_calls = true` (§2) and the gate applies a fixed
allowlist instead of accepting arbitrary target names. The allowlist has exactly
12 entries (`report` plus the 11 `rattle_*` names covering `vm_spec::syscalls::v1`
IDs 1..=11):

| Name | MIR operands | Lowering | Syscall (arity) |
|---|---|---|---|
| `report` | `(text_ptr, size)` | `EMIT_LOG` with `topics_ptr = 0, topics_len = 0` (valid zero topics, no synthetic static) and `(text_ptr, size)` as the data pair | `EMIT_LOG` (6), arity 4 |
| `rattle_gas_left` | `()` | `SYSCALL GAS_LEFT` | `GAS_LEFT` (1), arity 0 |
| `rattle_read_context` | `(field_mask, out_ptr, out_len)` | `SYSCALL READ_CONTEXT` | `READ_CONTEXT` (2), arity 3 |
| `rattle_storage_read` | `(key_ptr, key_len, out_ptr, out_len)` | `SYSCALL STORAGE_READ` | `STORAGE_READ` (3), arity 4 |
| `rattle_storage_write` | `(key_ptr, key_len, val_ptr, val_len)` | `SYSCALL STORAGE_WRITE` | `STORAGE_WRITE` (4), arity 4 |
| `rattle_storage_scan_range` | `(prefix_ptr, prefix_len, out_ptr, out_len)` | `SYSCALL STORAGE_SCAN_RANGE` | `STORAGE_SCAN_RANGE` (5), arity 4 |
| `rattle_emit_log` | `(topics_ptr, topics_len, data_ptr, data_len)` | `SYSCALL EMIT_LOG` | `EMIT_LOG` (6), arity 4 |
| `rattle_storage_remove` | `(key_ptr, key_len)` | `SYSCALL STORAGE_REMOVE` | `STORAGE_REMOVE` (7), arity 2 |
| `rattle_kernel_call` | `(req_ptr, req_len, out_ptr, out_len)` | `SYSCALL KERNEL_CALL` | `KERNEL_CALL` (8), arity 4 (VM-internal synchronous kernel dispatch, no receipt) |
| `rattle_keccak256` | `(in_ptr, in_len, out_ptr)` | `SYSCALL KECCAK256` | `KECCAK256` (9), arity 3 (read-only 32B Keccak-256 digest; input capped at `MAX_PRECOMPILE_INPUT_BYTES_V1`) |
| `rattle_ecrecover` | `(in_ptr, in_len, out_ptr)` | `SYSCALL ECRECOVER` | `ECRECOVER` (10), arity 3 (read-only secp256k1 recovery; fixed 128B input, fixed 32B output) |
| `rattle_muldiv256` | `(in_ptr, in_len, out_ptr, round_up)` | `SYSCALL MULDIV256` | `MULDIV256` (11), arity 4 (read-only 512-bit intermediate `a * y / d`; fixed 96B BE input, fixed 32B BE output, `round_up ∈ {0, 1}`) |

`report` is the legacy Rattle two-operand log call (`is_report` on every
target); `rattle_emit_log` is the v1 form that makes `EMIT_LOG`'s priced topic
channel reachable from MIR. `report` passes `(0, 0)` for topics — valid zero
topics in `syscalls-v1` §4.6 — so no dummy `topic_count` static is needed.
`rattle_storage_scan_range` lowers to ID 5 but the v1 NEAR adapter returns
`UnsupportedHostOperation` (603) without charging or side effects. `rattle_gas_left` is a pure read of `GasMeter`;
`READ_CONTEXT` and `STORAGE_READ`/`STORAGE_SCAN_RANGE` fill their declared
output buffers; `STORAGE_WRITE`/`STORAGE_REMOVE` read their input buffers;
`rattle_keccak256`/`rattle_ecrecover`/`rattle_muldiv256` lower directly to the
bounded read-only compute precompiles (IDs 9..=11, valid in static/view mode)
and write their fixed 32-byte outputs to `out_ptr`. The
operand list must have exactly the arity in the table (wrong arity is rejected
`Malformed`); every operand must pass the ordinary `Operand` gate, and lowering
emits the corresponding `SYSCALL` with the VM stack arity from
`vm_spec::syscalls::v1`.

**Raw-pointer outputs and provenance.** This choice relies on Rattle's
operational semantics for `Intrinsic::SystemCall`: the system-call exchange
fills the guest buffers named by its pointer operands as part of the host-call
transition. The VM does the same through `vm-syscalls` after validating every
buffer's region/permission/bounds. The pointers are passed to the host syscall
only — never cast to integers or re-derived — so the v1 ban on
`ExposeProvenance`/`Addr`/`WithAddr` (§6.8) is preserved. Confirming this against
the pinned Rattle checkout is a Q6 obligation (§10) before enabling lowering.

**Host-limit traps.** Rattle MIR's `report` on a valid readable slice does not
itself fault for a length above `max_log_bytes_per_call` (64 KiB) and makes no
UTF-8 promise on the bytes. The VM adapter frames arbitrary bytes as canonical
UTF-8-safe text and returns `BadSyscallArgument` (501) when the log cap is
exceeded, while host failures return 4xx/5xx/6xx (4xx gas, 5xx/6xx syscall/host). Those host-limit statuses are
explicit `AllowedVmEscape` entries (`trust-model.md` §4.1,
`verification-plan.md` T5), not MIR faults.

### 6.10 Vector-only enums (rejected wholesale)

`Mask` — 4 variants: `TrueLanes`, `TopBits`, `SetBits`, `FirstLanes` — all
REJECT `Vectors`.
`VectorOp` — 21 variants: `EachLane`, `AllOnesIf`, `LaneIndices`, `Select`,
`Fold`, `GetLane`, `SetLane`, `Shuffle`, `ShuffleBy`, `Swizzle`, `ToBools`,
`ToBitmask`, `FromArray`, `ToArray`, `Reinterpret`, `MaskedLoad`, `Gather`,
`MaskedStore`, `Scatter`, `Sha256Rounds`, `Sha256Schedule` — all REJECT
`Vectors`.

---

## 7. Types — `ty.rt`

### 7.1 `IntTy` — 10 variants

| Variant | v1 | Reason | `TYPES` mapping |
|---|---|---|---|
| `U8` | KEEP | | `Int`, flags 0, size 1, align 1 |
| `U16` | KEEP | | `Int`, flags 0, size 2, align 2 |
| `U32` | KEEP | | `Int`, flags 0, size 4, align 4 |
| `U64` | KEEP | | `Int`, flags 0, size 8, align 8 |
| `U128` | REJECT | `Int128` | — |
| `I8` | KEEP | | `Int`, flags bit0, size 1, align 1 |
| `I16` | KEEP | | `Int`, flags bit0, size 2, align 2 |
| `I32` | KEEP | | `Int`, flags bit0, size 4, align 4 |
| `I64` | KEEP | | `Int`, flags bit0, size 8, align 8 |
| `I128` | REJECT | `Int128` | — |

Kept: **8**; rejected: **2**. `MAX_INT_WIDTH_BITS_V1 = 64`. `ArithType` in
`vm-spec` covers exactly the 8 kept widths.

### 7.2 `Format` — 2 variants (float)

`Binary32`, `Binary64` — reject `Floats` wherever they appear
(`Ty::Float`, `Ty::MaybeNan`, `ChooseBits`, `UnaryOp::ToWhole`).

### 7.3 `Ty` — 10 variants

| Variant | v1 | Reason | `TYPES` mapping |
|---|---|---|---|
| `Unit` | KEEP | | `Unit`, size 0, align 1 (local storage still 8 bytes) |
| `Bool` | KEEP | | `Bool`, size 1, align 1 |
| `Usize` | KEEP | | `Int`, unsigned, size 4, align 4 (`pointer_size = bits32`) |
| `Isize` | KEEP | | `Int`, signed, size 4, align 4 |
| `RawPointer` | KEEP | | `Ref`, size 4, align 4 |
| `NonNull` | KEEP | | `Ref`, size 4, align 4. Scalar constants are rejected: zero is `InvalidConstant`, non-zero is `RelocatableStatic`. Validity (non-null) is a MIR typing/proof obligation at runtime (`Ref` cannot distinguish `NonNull`). |
| `Int(IntTy)` | KEEP iff `IntTy` kept | `Int128` for `U128`/`I128`; rest kept | `Int` |
| `Float(Format)` | REJECT | `Floats` | — |
| `MaybeNan(Format)` | REJECT | `Floats` | — |
| `Term(TermIndex)` | KEEP iff it resolves contextually | `GenericNotEliminated` if unresolved/parameter/out-of-range/witness | resolved through the enclosing `Generics` to a concrete term before `gate_ty` (§10) |

Kept: **7** of 10 variants, and 8 of 10 `IntTy` values.

**Ref position rule:** `RawPointer`/`NonNull` map to `TypeKind::Ref` and are
kept only as internal scalar values and place pointers. The gate rejects a root
(external entry) function's parameters or result if they contain `Ref` directly
or through an aggregate, and rejects any aggregate-typed function parameter
whose type transitively contains `Ref` (`UnsupportedType`). `vm-validate`
enforces the same `Ref`-free exported signature and aggregate-parameter rule
(`BadFunctionTable` 110).

### 7.4 `Term` — 11 variants (generic terms)

| Variant | v1 | Reason |
|---|---|---|
| `Type(Ty)` | KEEP | concrete type; gate the inner `Ty`. |
| `FixedArray(Ty, u64)` | KEEP | concrete array type; gate the element `Ty`. |
| `FixedSimd(Ty, u32)` | REJECT | `Vectors`. |
| `MaybeUninit(Ty)` | REJECT | `UnsupportedType` — `TYPES` has no MaybeUninit kind; layout is the inner layout but validity/any-bytes semantics are not modelled in v1. |
| `Named(ItemId, List<TermIndex>)` | KEEP | concrete nominal type; its `TypeDefinition` provides the layout; each argument resolves contextually to a concrete v1 term. |
| `Const(u64)` | KEEP | used by `ConstValue` and `FixedArray`/`Array` lengths. |
| `Array(TermIndex, TermIndex)` | KEEP | array type with term element/length; the element index resolves to a concrete type term and the length index to `Term::Const`; otherwise `GenericNotEliminated`. |
| `Simd(TermIndex, TermIndex)` | REJECT | `Vectors`. |
| `Impl(ItemId, List<TermIndex>)` | REJECT | `Witness` — trait witness as a type. |
| `Part(TermIndex, u32)` | REJECT | `Witness` — associated type of a witness. |
| `Apply(TermIndex, List<TermIndex>)` | REJECT | `Witness` — witness application. |

Kept: **5**; rejected: **6**.

### 7.5 Layout-representability gate (Rattle layout → `TYPES`)

`TYPES` (bytecode-v1 §3.4, `vm-spec::bytecode::TypeKind`) can express:
`Unit`, `Bool`, `Int` (1/2/4/8 bytes), `Ref`, `Record`, `Enum` (`tag_offset`,
`tag_size ∈ {0,1,2,4,8}`, per-variant `u64 discriminant` + fields) and fixed
`Array`. Rattle's layout rules
(`rattle: logic/semantics/language/src/Layout/Rules.antt`) additionally produce:

- enum tags up to 8 bytes — the default `tag_size` widens a narrow tag to the
  first field's alignment up to 8 (`tag_size = max(narrowest, min(room, 8))`,
  `Rules.antt`), and `repr.tag` can force `width ty / 8` up to 8. **Supported:**
  `tag_size = 8` with a 64-bit discriminant (e.g. `Option<u64>`,
  `Result<u64, E>` under default rules);
- zero-byte tags — a single-inhabited enum (`present(cases).len() <= 1`,
  `with_no_tag`) has no tag bytes. The lowerer encodes a one-variant no-tag
  enum as a `Record` (variant 0), and a zero-variant uninhabited type as an
  `Enum` with `tag_size = 0`, `variant_count = 0`, `size = 0`, `align = 1`.
  `TYPES` `Enum` also permits `tag_size = 0` with one variant and discriminant
  `0` as the canonical tagless representation;
- **niche-tagged enums** — `with_tag_in_niche` leaves the host variant
  **untagged** (`untagged = some host.index`, `tag_of host = none`); `TYPES`
  `Enum` has no untagged flag or niche range, so multi-variant niche plans
  (e.g. `Option<&T>`, `Option<NonNull<T>>`, `Option<bool>`) remain rejected
  `LayoutNotRepresentable` until a future version adds niche encoding; and
- alignments other than 1/2/4/8 (`repr.align` is arbitrary in `is_supported`).

The lowerer therefore rejects (`RejectionReason::LayoutNotRepresentable`, see
`lowering.md` §5.5) any enum whose chosen plan is `with_tag_in_niche`
(`untagged != none`), any variant with `tags[i] == None`, any packed
representation (field offsets not aligned to the field type's alignment), any
enum whose `tag_size ∉ {0,1,2,4,8}`, or whose `align ∉ {1,2,4,8}`. Signed
enum discriminants are masked modulo `2^(8*tag_size)` to an unsigned `u64`
(`-1i8` → `0xFF`); discriminants that do not fit the tag width reject
`LayoutNotRepresentable`. A multi-variant type where `present(cases)` leaves
at most one variant is rejected unless it has exactly one declared variant
(then it is a `Record`). Sizes and alignments are still taken from Rattle's
layout, so `SizeOf`/`AlignOf` remain faithful; all layout/static arithmetic is
checked `u32`/`u64` bounded by `limits.max_heap_bytes`/
`limits.max_bytecode_bytes` (overflow rejects `LimitExceeded`, never wraps).
The `TYPES` encoder/validator implement `tag_size = 0/8` and `u64`
discriminants; the Rattle plan resolver is stage S4 of `lowering.md`, implemented
in `rattle-mir-lower/src/lowerer.rs`.

---

## 8. Constants and static initializers — `constant.rt`

`Constant` has **6** variants; it appears as the initializer of a static and
(repeatedly) inside `Constant::Aggregate` fields.

| Variant | v1 | Reason |
|---|---|---|
| `Scalar(Ty, u128)` | KEEP iff Ty is scalar and bits are canonical | `Unit`→0, `Bool`→0/1, `Int`/`Usize`/`Isize` width `N` → `bits < 2^N`; `RawPointer`→0 only; non-zero pointer → `RelocatableStatic`; zero `NonNull` or any non-scalar `Ty` or non-canonical upper bits → `InvalidConstant`; `Float`/`MaybeNan` → `Floats`; wider than 64 bits → `Int128`. |
| `Aggregate(Ty, u32 variant, Constants fields)` | KEEP | encode recursively into the static's bytes using the layout (`CONSTRUCT`-like placement, tag written for enums); recursive encoded size ≤ `max_bytecode_bytes`. |
| `Function(ItemId, List<TermIndex>)` | REJECT | `FunctionPointer`. |
| `Table(TermIndex)` | REJECT | `TablePointer`. |
| `Static(ItemId, u64 offset)` | REJECT | `RelocatableStatic` — a pointer into another static needs a relocation; `STATICS` has none in v1. |
| `Repeat(Ty, u64 count, Repeated element)` | KEEP iff size fits | repeat the element's encoded bytes `count` times; `elem_bytes.checked_mul(count) ≤ max_bytecode_bytes` recursively (nested `Repeat`/`Aggregate` included), else `LimitExceeded`. |

`writable: bool` on `Static`: `true` → REJECT `WritableStatic` (v1 statics are
read-only; `STATICS` is copied into `ReadOnly`, writes trap `AccessViolation`
304, `bytecode-v1.md` §3.6). `Static.terms` must be concrete terms (gate as
`Term`).

`Constant::Scalar` enforces canonical bit bounds of the scalar's width rather
than only `bits <= u64::MAX`; non-canonical upper bits, `Bool > 1`, `Unit != 0`
and zero `NonNull` reject `InvalidConstant`. `ConstValue` resolves a
`Term::Const(n)` and canonicalises it for the destination local's `Ty`: a
narrow signed const carrying sign-extension bits is narrowed to its width
before entering `CONSTS` (so `vm-validate` does not see `BadConstPool` 111 for
valid specialized MIR); an impossible value rejects `InvalidConstant`.
`Constant::Repeat`/`Aggregate` check their encoded byte size recursively with
checked arithmetic against `max_bytecode_bytes` before materialisation so a
malicious `.rtb` cannot OOM the lowering host.

---

## 9. Declarations, functions, aborts (`item.rt`, `body.rt`)

### 9.1 `Declaration` — 4 variants

| Variant | v1 | Reason |
|---|---|---|
| `Type(TypeDefinition)` | KEEP | layout source; gate variant `Ty`s, `generics.terms`, representability (§7.5). `repr.valid` is tolerated and ignored by the VM encoding: it is a proof-side invariant for attested `VerifiedSource` MIR, not a runtime check. For `Unproven` bytecode the VM provides memory-region isolation only; host syscalls (`STORAGE_READ`/`READ_CONTEXT`/`STORAGE_SCAN_RANGE`) can write arbitrary bytes into guest buffers, so a raw-pointer read interpreted as `Bool`/`NonNull`/a `repr.valid`-restricted type is not validated by the VM. The gate rejects invalid scalar constants (`Bool > 1`, zero `NonNull`) and `LOAD` of `Bool` traps `InvalidOperand` (209) on a byte `> 1`; other high-level validity invariants remain MIR proof obligations. |
| `Impl(Impl)` | IGNORED | witness tables have no runtime data in v1; the declaration itself is not lowered, and any *use* of a witness (`WithWitness`, `Method`, `ReadConstant`, `TablePointer`, `GenericArg::FromTable/TablePart`, `Term::{Impl,Part,Apply}`) is rejected where it occurs. |
| `ThreadLocal(ThreadLocal)` | REJECT | `ThreadLocal` — `has_thread_locals = false`. |
| `Static(Static)` | KEEP iff read-only and initializer allowed | see §8. |

`ImplConstant` (3 variants: `InStatic`, `Forwarded`, `ConstParameter`) appears
only inside `Impl`; never lowered, not gated.

### 9.2 `Entry` — 2 variants (`item.rt`)

| Variant | v1 | Reason |
|---|---|---|
| `Start` | KEEP | function begins at statement 0. |
| `Resume(Place, Local, u32)` | REJECT | `Coroutines` — coroutine entry; `SUBSET_FLAG_COROUTINES`. |

### 9.3 `AbortKind` — 5 variants (`body.rt`)

All **KEEP**: `UserAbort` (byte 0 → 204), `StackOverflow` (1 → 200),
`HeapOverflow` (2 → 201), `TypeOverflow` (3 → 202), `TableOverflow` (4 → 203);
`vm_spec::opcodes::AbortKind::trap_code` is the single mapping. Keeping
`TableOverflow` costs nothing (the opcode exists) even though the gate rejects
everything that *creates* tables.

### 9.4 Function shape (`item.rt`)

`Function { generics, parameters, result, variables, entry, body }`: every
lowered `Function` has a body and `Entry::Start`; v1 has no bodyless extern
host imports because host syscalls enter through the `Intrinsic::SystemCall`
allowlist (§6.9). Parameters, result and variables are gated `Ty` after
contextual generic resolution. Root (external entry) `parameters`/`result` and
aggregate-typed `parameters` of any function must be transitively `Ref`-free
(§7.3). `local_count = parameters.len() +
variables.len()` must be ≤ `MAX_LOCALS_V1` (4096,
`ResourceLimits::max_locals_per_function`). Generics must be concrete: every
`generics.terms` entry is gated/resolved (§7.4, §10), every
`GenericArg::Known(index)` resolves through the enclosing `Generics` to a
concrete non-witness v1 term, and `Ty::Term(index)` resolves to a concrete term
before `gate_ty` (an index below `parameter_count`, an out-of-range index, or a
witness/`Impl`/`Part`/`Apply` term rejects `GenericNotEliminated`).
`ConstValue(index)` resolves through `Generics::constant_of` to `Term::Const(n)`
and is canonicalised for the destination local's `Ty` (§8).

---

## 10. Specialization requirement (generics)

v1 relies on running the **proved specializer** first: "A proved program is
compiled whole, by its verdict, and has the backend's theorem … The
specializer's README says how that is proved"
(`rattle: compiler/backend/README.md`). The specializer "makes copies of
[generic code] for the arguments that it is called with, and inlines small
callees" (`rattle: compiler/backend/passes/quick-specialize/README.md`), and it
is proved to preserve MIR semantics; therefore making generics disappear
before lowering costs no soundness.

The gate requires:

- every `GenericArg` is `Known(TermIndex)` (`FromTable`/`TablePart` rejected
  `TableGenericArg`), and the index resolves contextually through the enclosing
  `Generics` to a concrete non-witness v1 term; a parameter index, out-of-range
  index or unresolved reference rejects `GenericNotEliminated`;
- no `WithWitness`, `ReadConstant`, `Method`, `Indirect`, `IndirectC`,
  `TablePointer`, `FunctionPointer`, `CFunctionPointer`, `ThreadLocalPointer`,
  `SizeFrom`, `AlignFrom`, `IsSame`;
- every `Ty::Term(i)` is resolved contextually through the function's
  `Generics` before `gate_ty`: `Term::Type(ty)` yields that concrete scalar type
  (recursively), `Term::Named`/`FixedArray`/`Array` must resolve to concrete v1
  terms, and a parameter index, out-of-range reference, cycle or witness term
  rejects `GenericNotEliminated`. Resolution is bounded (`MAX_TERM_DEPTH`) and
  checked in `check.rs::gate_function` / `gate_term_at`;
- every `ConstValue(i)` resolves through `Generics::constant_of`
  (`rattle: compiler/mir/src/generics.rt`) to `Term::Const(n)` — otherwise
  reject `GenericNotEliminated` — and `n` is canonicalised for the destination
  local's type (§8);
- a generic function that the specializer left shared (the README names
  "a function with [an unaligned load naming a part] stays shared", `dyn`/
  function-pointer code, and fuel-exhausted functions) still has its concrete
  terms in its own `Generics` if specialized; unresolved `Known`/`Ty::Term`
  entries are rejected by the contextual resolution above. A post-v1
  runtime-generic interpreter is out of scope.

**Driver wiring.** `quick-specialize` lives in
`rattle: compiler/backend/passes/quick-specialize/`, not in the frontend
`rattle bodies` dump path. The primary lowering driver runs `rattle verdict
--mir` under `BuildTarget::RattleVmV1` (32-bit layout) and passes the
specialized `MirFile` to `rattle-mir-lower`; `rattle bodies` is only a fallback
for non-generic programs. Fuel-exhausted generic functions may remain shared and
are rejected by the gate above rather than silently lowered.

**To verify against the pinned Rattle commit (Q6).** The "proved specializer"
claim is Rattle's README statement, not independently checked here. Confirm that
`quick-specialize` exhaustively monomorphizes closed non-recursive generic call
graphs (rather than bailing out heuristically), and whether AnTT checks MIR
contract obligations on pre- or post-specialization MIR. The gate itself fails
closed: leftover `WithWitness`/`ReadConstant`/`Method`/`TablePointer` and
unresolved terms are rejected, so an incomplete specializer blocks lowering
instead of lowering unverified generic MIR.

Functions with zero generic arguments and zero generic terms trivially pass.

---

## 11. Numeric limits and trivial validations

| Check | Value | Where |
|---|---|---|
| max integer width | 64 bits (`MAX_INT_WIDTH_BITS_V1`) | gate: `Operand::WideConstant`, `IntTy::{U128,I128}`, static scalar bits > `u64::MAX` → `Int128` |
| `SWITCH` keys | canonicalised to scrutinee width; signed keys accept zero/sign-extended Rattle encodings; invalid high parts rejected | gate: `LowerError::LimitExceeded { what: "switch_key_bits", found: 128, max: 64 }` |
| `Constant::Scalar` | canonical: `Unit` 0, `Bool` 0/1, `Int`/`Usize`/`Isize` `< 2^width`; zero `NonNull`/non-scalar rejected | gate (`InvalidConstant`); non-zero pointer `RelocatableStatic` |
| `Constant::Repeat`/`Aggregate` | recursive encoded bytes ≤ `max_bytecode_bytes` (checked) | gate (`LimitExceeded`, `what: "static_bytes"`) |
| locals per function | ≤ 4096 (`MAX_LOCALS_V1` = `ResourceLimits::max_locals_per_function`) | `validate_limits` |
| functions | ≤ 4096 (`max_functions`) | `validate_limits` |
| types (declared) | ≤ 65536 (`max_types`) | `validate_limits` |
| statics | ≤ 4096 (`max_statics`) | `validate_limits` |
| constants | ≤ 65536 (`max_constants`) | enforced when the pool is built |
| local index | `< local_count` | gate walk (`LowerError::Malformed`) |
| `Exit(depth)` | `depth <` number of enclosing `Block`/`Loop` scopes | gate walk (`LowerError::Malformed`); `frame.rt exit_target` |
| `Abs` | signed types only | gate walk (`OperatorOnUnsupportedTy`) |
| `Neg` | integer-like, including unsigned (strict: only 0 negates) | gate walk; `Overflow` 207 otherwise |
| shifts | `Shl`/`Shr` allow `Strict`/`Wrapping` only; `Saturating` rejected | gate walk & validator (`OperatorModeNotAllowed` / `BadOpcode`) |
| non-mode operators | `Mode::Strict` only (mode byte 0) | gate walk (`OperatorModeNotAllowed`) |
| casts | int-like→int-like or `Bool`→int-like; ref-like↔ref-like no-op `BIT_CAST`; `BitCast` same size | gate walk (`NonIntCast`) |
| binary/unary operand types | int-like for arithmetic; `Bool` bitwise/Eq/Ne; `RawPointer`/`NonNull` Eq/Ne only | gate walk (`OperatorOnUnsupportedTy`) |

---

## 12. What `vm-validate` re-checks at deploy

The validator sees only the container. Its current checks (bytecode-v1 §12)
do not establish every lowerer promise:

- `SUBSET` is exactly flags 0, pointer_bits 32, page_size 65536, reserved 0
  (`SubsetInfoV1::validate`) — all nine extension flags zero.
- `TYPES` entries use only the seven `TypeKind`s (no float/vector/128-bit kinds
  exist in the format); `Int` size ∈ {1,2,4,8} (so ≤ 64-bit);
  `Record`/`Enum`/`Array` layouts well-formed; `Enum` `tag_size` ∈ {0,1,2,4,8}
  with `u64` discriminants (tagless single-variant/zero-variant rules enforced).
- Every opcode is assigned (`0x00xx`–`0x08xx`; `0x09xx` and unassigned numbers
  invalid) — no vector/bulk/coroutine instruction can appear.
- `CALL` takes a `u32` function index only: there is no encoding for
  `Method`/`Indirect`/`IndirectC`, no function-pointer or table-pointer operand.
- `SYSCALL` IDs only 1..=11 (unassigned IDs reject `BadOpcode` 107 at
  validation; `IllegalSyscall` 500 belongs to the runtime boundary).
- `CONSTS` scalar-only and canonical (`Unit`→0, `Bool`→0/1, `Int` < 2^N,
  `Ref` ≤ `u32::MAX`).
- `FUNCTIONS`: counts against `ResourceLimits`, `local_count ≤
  max_locals_per_function`, canonical local packing, `max_stack` bounds
  reachable control-flow depth propagation, `temp_bytes` covers aggregate producers, each code slice
  ends in a terminator.
- Every decoded branch/switch/exit target (reachable or not) is an instruction
  boundary inside the slice; WithStorage LIFO/balance and typed-stack
  consistency (Unit/Bool/Int/Ref/Agg types, joins, scalar-Ref-as-AggPtr
  blocking) are enforced.
- If a `MANIFEST` is embedded: structure/fields validate; `entry_points`
  are strictly increasing, unique and < `function_count`. `validate()` does
  not check hash equality: deploy tooling must compute
  `blake3(vm_validate::canonical_hash_parts(bytecode))` and separately call
  `validate_manifest_for_program` with that digest.
- `proof_status` is only as honest as its attestation: v1 claims at most
  `VerifiedSource`, and only when the Rattle verdict said the program is proved.

The validator **cannot** re-check that the lowering preserved MIR semantics
(that is the refinement theorem, post-v1) nor that the manifest's
`rattle_commit` matches the actual MIR input — deploy tooling records that.

---

## 13. Counts (from the enum bodies; kind-enum counts asserted in `gate.rs`)

`Constant` is checked by `check.rs::gate_constant`; its 6-variant count (and
`Declaration`/`Entry` counts) are asserted by
`gate.rs::source_counts_match_rattle`. Exhaustive lowering coverage across every
kept row in this table is enforced by
`crates/rattle-mir-lower/tests/golden_lowering_matrix.rs`
(`golden_matrix_exhaustively_covers_every_kept_subset_v1_construct`) and
validated/executed against `vm-validate`/`vm-interp` in
`crates/vm-conformance/tests/golden_lowering_matrix.rs`.

| Enum | Variants | Kept in v1 |
|---|---|---|
| `Statement` | 17 | 13 |
| `Rvalue` | 28 | 18 |
| `UnaryOp` | 12 | 8 |
| `BinaryOp` | 28 | 25 |
| `WideOp` | 5 | 0 |
| `BulkOp` | 4 | 0 |
| `Mode` | 4 | 3 |
| `Rounding` | 5 | 0 |
| `Ordering` | 2 | (type only; no atomic intrinsic kept) |
| `Intrinsic` | 28 | 1 form (`SystemCall`), 12-entry §6.9 host-ABI name allowlist (IDs 1..=11) |
| `IntTy` | 10 | 8 |
| `Format` | 2 | 0 |
| `Ty` | 10 | 7 (and 8/10 `IntTy`) |
| `Term` | 11 | 5 |
| `VectorOp` | 21 | 0 |
| `Mask` | 4 | 0 |
| `Projection` | 4 | 4 |
| `Operand` | 3 | 2 |
| `FunctionRef` | 4 | 1 |
| `GenericArg` | 3 | 1 |
| `AbortKind` | 5 | 5 |
| `Constant` | 6 | 3 (`Scalar`, `Aggregate`, `Repeat`) |
| `Declaration` | 4 | 2 (+`Impl` ignored) |
| `Entry` | 2 | 1 (`Start`) |

---

## 14. Mismatches and decisions vs `CONVENTIONS.md` §5

1. **Host syscalls are `Intrinsic::SystemCall(name)`.** There is no dedicated
   `Intrinsic::Report` in `operator.rt`. The v1 target sets
   `has_system_calls = true`; the gate admits the closed §6.9 host-ABI
   allowlist (`report` plus the host syscall intrinsics) and rejects every
   other name with `SystemCallIntrinsic`.
2. **`Intrinsic` is missing from the §5 keep list but the allowlist is kept.**
   Of `Rvalue::Intrinsic`, only `IntrinsicKind::SystemCall` is kept; its payload
   must be one of the §6.9 names and its operand count must match. `BlackBox` is
   rejected, per §5's "default reject unless listed".
3. **`WideOp` / `Intrinsic::Wide` / `Int128`.** §5 rejects 128-bit ints but does
   not name `WideOp`; all five `WideOp` variants and `Intrinsic::Wide` are
   rejected (`WideArithmetic`) because the bytecode has no two-result op and
   only 64-bit slots.
4. **Casts.** §5 keeps `Cast, TruncatingCast, SaturatingCast, BitCast`; v1
   permits int-like↔int-like, `Bool`→int-like widening, and ref-like↔ref-like
   no-op `BIT_CAST` (`RawPointer`/`NonNull`), rejecting any pointer↔int cast
   `NonIntCast`. `Usize`/`Isize` count as 32-bit `Int`; `BitCast` requires equal
   sizes.
5. **Bool and reference operators.** §5 keeps `bool` and references; v1 keeps
   `Not` on `Bool`, `BitAnd`/`BitOr`/`BitXor`/`BitNand`/`Eq`/`Ne` on `Bool`, and
   `Eq`/`Ne` on `RawPointer`/`NonNull` (`PTR_EQ`/`PTR_NE`). Other operators on
   `Bool`/references reject `OperatorOnUnsupportedTy`; comparisons producing
   `bool` from ints remain kept.
6. **Additionally rejected, not named in §5:** `OperatorModeNotAllowed` (a
   non-`Strict` `Mode` on `Min`/`Max`/`BitAnd`/`Or`/`Xor`/`Nand`/`Rotate*`/
   `BitDeposit`/`BitExtract`/`CarrylessMul`/comparisons/`ThreeWay`, and
   `Mode::Saturating` on `Shl`/`Shr`), `OperatorOnUnsupportedTy`,
   `UnsupportedType` (`Term::MaybeUninit`, aggregate `Extract`/`VariantOf`
   operand that is not a local), `InvalidConstant` (non-canonical scalar,
   zero `NonNull`, unspilled non-scalar `Operand::Constant`),
   `LayoutNotRepresentable`, `WritableStatic`, `RelocatableStatic`. All are
   "when unsure, reject" outcomes.
7. **Types not spelled out in §5:** `Unit`, `Usize`, `Isize`, `RawPointer`,
   `NonNull` are kept and mapped as in §7.3; `Ty::Term` is resolved
   contextually through the enclosing `Generics` before `gate_ty` (§10) and
   unresolved/witness/parameter terms reject `GenericNotEliminated`.
8. **`GenericArg::Known` is resolved contextually.** `Known(term)` must resolve
   through the enclosing `Generics` to a concrete v1 term; unresolved terms
   reject `GenericNotEliminated` (`check.rs::gate_generic_arg_in`).
9. **`Label` kept** per §5 as a label point; the lowerer resolves it to a raw byte offset and emits no 7-cycle `LABEL` marker.

---

## 15. What could be added later, and the work each addition needs

The subset can grow with proofs; numbers are never reused
(`CONVENTIONS.md` §5, bytecode-v1 §10). Each addition needs, at minimum, an
encoding, a `vm-validate` rule, interpreter support, a gas cost, a `SUBSET`
flag bit, and a refinement argument.

| Addition | Work needed |
|---|---|
| **Bulk memory** (`Bulk`, `BulkOp`) | `0x09xx` opcodes (copy/fill/compare), gas per 32B, `SUBSET_FLAG_BULK`, interpreter host-memory copy with overlap rules, validator, proof. Gas is the blocker named in §5. |
| **Vectors** (`Vector`, `VectorOp`, `Mask`, SIMD `Term`s) | Blocked by NEAR: wasm SIMD is off (contract cannot use it), so a vector interpreter would be slow scalar loops; needs `TYPES` vector kind, many opcodes, `SUBSET_FLAG_VECTORS`. Not planned. |
| **Floats** (`Format`, `Float`, `MaybeNan`, float `UnaryOp`/`BinaryOp`, `MulAdd`, `RoundingCast`, `ChooseBits`, `Mode::AnyNan`, `Rounding`) | `TYPES` Float kind, IEEE-754 semantics model in AnTT (Rattle has `RattleIeee`), ~15 opcodes, `SUBSET_FLAG_FLOATS`, gas, proofs. |
| **128-bit ints** (`U128`/`I128`, `WideConstant`, `WideOp`, funnel shifts) | `TYPES` Int size 16 (or pair of 64-bit), `WideConstant` in const pool (two-slot or 16-byte entries), two-result ops or a 128-bit struct convention, `SUBSET_FLAG_INT128`. |
| **Threads / atomics / fences / `SpinLoop`** | Structurally blocked: a NEAR contract runs one wasm thread (CONVENTIONS §3); `SUBSET_FLAG_THREADS`/`ATOMICS`; would need a cooperative scheduler in the interpreter. |
| **Coroutines** (`Entry::Resume`, async intrinsics) | `SUBSET_FLAG_COROUTINES`; lowering tables for resume labels; semantic model of coroutine denotation (`rattle: logic/semantics/denotation/Coroutine`). |
| **Mapping** (`MapPages`/`UnmapPages`/`RemapPages`) | Host allocator interface, `SUBSET_FLAG_MAPPING`; Rattle's heap allocator is built on `map_pages` (`rattle: library/heap/src/alloc.rt`), so a bump/arena `with_storage`-based runtime is the v1 alternative. |
| **More host-ABI syscall intrinsics** (beyond the §6.9 allowlist) | Add the name and operand signature to the closed allowlist, map it to an existing or new `SYSCALL` ID, document its gas/buffer contract and fail-closed proof obligations; `has_system_calls` is already `true`. Non-ABI target system calls still need `SUBSET_FLAG_SYSTEM_CALL_INTRINSICS` and a new ISA encoding. |
| **Witness tables / runtime generics** (`WithWitness`, `ReadConstant`, `TablePointer`, `GenericArg::{FromTable,TablePart}`, `Term::{Impl,Part,Apply}`, `SizeFrom`/`AlignFrom`/`IsSame`, `Method`) | Huge: `TYPES` table descriptors, witness/table memory region (the old `tables` ABI), `TABLE` ops, `ReadConstant` from tables, interpreter type metadata, `Method` dispatch. The proved specializer removes most of this; only a runtime-generic interpreter would need it. |
| **Function pointers / indirect calls** (`FunctionPointer`, `CFunctionPointer`, `Indirect`, `IndirectC`, `Constant::Function`) | Descriptor layout in `ReadOnly`, `INDIRECT_CALL` opcode, signature checking (or proof of well-typedness), `TYPES` descriptor entries, gas. |

[Showing lines 1-809 of 816 (50.0KB limit). Use offset=810 to continue.]