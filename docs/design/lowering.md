# Lowering — MIR → `.rvm` v1

**Status:** design for `rattle-mir-lower` v1, implementing the MIR subset of
`docs/design/mir-subset-v1.md` into the container/ISA of
`docs/design/bytecode-v1.md`. The real, tested pieces are the allowlists
(`crates/rattle-mir-lower/src/gate.rs`), the target-profile check and gate walk
with limit checks (`src/check.rs`, `MirProgram::target`), the layout/meta
encoders (`src/layout.rs`), the little-endian writers (`src/encode.rs`), the
manifest helpers (`src/deploy.rs`), the `add` example (`src/example.rs`) and
the lowering pipeline (`src/lowerer.rs`: concrete type resolution, Rattle
layout/representability, code/metadata emission, exports), the packed
Rattle MIR file decoders (`src/decode.rs`: `MirFile`/`bodies` outer container
and inner `mir::Pack`, exposed as `lower_file`), and the exhaustive
kept-construct golden lowering matrix
(`crates/rattle-mir-lower/tests/golden_lowering_matrix.rs` for canonical
section bytes, determinism, input-order invariance and `SUBSET_V1` coverage;
`crates/vm-conformance/tests/golden_lowering_matrix.rs` for `vm-validate`
acceptance and `vm-interp` execution).

Evidence: `rattle` commit `3237c149` at
`~/.hermes/profiles/mnemosyne/cache/scratch/rattle`, `ashen` reference checkout
(not vendored). Every claim about Rattle cites the file it was read from.

---

## 1. What the lowerer is and what is trusted

The lowerer is a **trusted** tool at lowering time: it is trusted to emit only
well-formed `.rvm` bytecode. `vm-validate` re-checks the container at deploy
(allowlist, layouts, stack discipline — `mir-subset-v1.md` §12). What is *not*
trusted (post-v1 work) is that the lowering preserves MIR semantics: that is
the refinement theorem (`IsRunByVm`, `docs/design/trust-model.md`). The gate
makes the set of lowered programs small and explicit so that theorem has a
finite target.

`rattle-mir-lower` is a **std** crate; it reads files / in-memory bytes and
never calls Rattle (CONVENTIONS §13: "the lowerer reads a Rattle `verdict
--mir` MirFile (primary) or a `bodies` export (fallback for non-generic
programs) as an input file and can shell out only in tools/tests").

---

## 2. Input: Rattle `verdict --mir` (primary) and `bodies` (fallback)

**Decision (Q6).** The pipeline's primary input is the MIR file written by
`rattle verdict --mir` (`MirFile`): the whole-program, already-specialized MIR
that the verdict verified (format below). `rattle bodies` is a fallback **only**
for programs with no generic/witness constructs (e.g. the Phase-0 spike); it is
not the general pipeline input.

`rattle bodies ROOT --crate-name NAME --output FILE` writes **one crate's
checked MIR** as a *bodies export file* (`rattle:
compiler/cli/rattle/src/bodies.rt` `bodies()`, `compiler/cli/src/exports.rt`
`write`, `compiler/cli/src/disk.rt` `read_with_limits`):

```text
[ header: file_header::Header { compiler: SOURCE_HASH, kind: "bodies" } + Versions ]
[ limits: encoding::to_bytes(&CompilationConfig) ]
[ bodies: encoding bytes of mir_library::Bodies ]
[ directory + footer: mir_library::to_parts(&bodies, has_directory) ]
```

- **Outer encoding** is Rattle's `encoding` crate (`rattle:
  compiler/encoding/src/encoder.rt`, `compact.rt`): lists are
  `compact u32 count` + elements; byte strings are short (<255: `u8` len) or
  long (`255` + `u32` len) + bytes; `u32`/`u64` are fixed LE; strings are
  length-prefixed UTF-8; there are checksums and a footer for random access
  (`encoding::from_shared_bytes` reads from a byte start). **This is not the
  same encoding as the MIR bytes inside it.**
- **`Bodies`** (`rattle: compiler/backend/bodies/src/bodies.rt:352` `impl Encode
  for Bodies`) is, in order: `functions: Vec<Defined>`, `declarations:
  Vec<Declared>`, `roots: Vec<ItemId>`, `foreign: Vec<Name>`, `linked:
  Vec<Defined>`.
  - `Defined { id: ItemId, name: Name, header: Option<PackedFunction>, source:
    Option<Source> }`; in the file (`stored.rt`) `source` is
    `StoredSource { function: StoredFunction, hint, size: Option<u32>,
    loop_depth, references: StoredFunction }`. `PackedFunction::get()` is
    `Function::read(Reader::new(bytes))` (`rattle: compiler/mir/src/packed.rt:85`).
    `header` is the same `PackedFunction` without a body-bearing use.
  - `Declared { id, name, declaration: PackedDeclaration }`, `get()` =
    `Declaration::read`.
  - `ItemId` is a `u64` (`rattle: compiler/mir/src/pack.rt`: `impl Parse for
    ItemId { parsers.u64 }`); `Name` is a string.
- **Inner MIR bytes** (`rattle: compiler/mir/src/derive.rt`, `pack.rt`,
  `bytes.rt`, `list.rt`, `raw.rt`, `constant.rt`): derived `Pack` wire format.
  - struct = its fields in order;
  - enum = `u8` variant number (0-based in declaration order) + variant fields;
  - `u32`/`u64`/`u128`/`i64` = fixed little-endian (`bytes.rt` `write_counted`
    is `u32` LE length + bytes; `pack.rt` uses `to_le_bytes`);
  - `List<T>` = `u32` LE count + elements (`list.rt`);
  - `Body`/`Constants`/`Repeated` are `RawList` (`raw.rt:120` `read`): first a
    `u32`; `0` = empty; otherwise `count = first - 1` elements follow inside a
    counted (`u32` len + bytes) blob. A `Constants` list whose count is 0 is
    raw bytes, one `u8` per byte (`constant.rt` `from_bytes`/`as_bytes`).
  - `Function` (`rattle: compiler/mir/src/item.rt:30`) = `Generics { parameter_count:
    u32, terms: List<Term> }`, `parameters: List<Ty>`, `result: Ty`,
    `variables: List<Ty>`, `entry: Entry`, `body: Body`. `Entry::Start` = tag 0;
    `Entry::Resume(Place, Local, u32)` = tag 1.
  - `Declaration` (`item.rt:99`) = `Type(TypeDefinition)` tag 0, `Impl` tag 1,
    `ThreadLocal` tag 2, `Static(Static { id, terms, ty, initial: Constant,
    writable: bool })` tag 3.
  - `Constant` (`constant.rt:37`): `Scalar(Ty, u128)` 0, `Aggregate(Ty, u32,
    Constants)` 1, `Function(ItemId, List<TermIndex>)` 2, `Table(TermIndex)` 3,
    `Static(ItemId, u64)` 4, `Repeat(Ty, u64, Repeated)` 5.
  - All the MIR enums in `mir-subset-v1.md` have their exact tag numbers from
    their declaration order in `body.rt`/`rvalue.rt`/`operator.rt`/`ty.rt`.
- The **directory/footer** at the end is for a build to read a dependency's
  bodies piecemeal; reading the whole file truncates at
  `mir_library::without_directory(&file)` and decodes `Bodies` starting after
  the header, versions and limits (`disk::read_with_limits`). The lowerer reads
  the whole file, using the same checks: header kind `"bodies"`, same
  `CompilationConfig` limits, `Bodies` decode.
- **Stage-1 decoding is slice-bounded.** Every outer-encoding and inner
  `mir::Pack` decoder checks list counts/lengths against remaining bytes before
  allocating or looping; truncation, hostile counts, oversized strings/lists,
  or invalid discriminants reject `LowerError::Malformed` or
  `LowerError::LimitExceeded` (never wrap, panic, or allocate from untrusted
  counts).

### 2.1 The honest limitation: `bodies` is not specialized

`bodies()` calls `session.bodies_and_interfaces(pool)` (`bodies.rt:35`), i.e.
the **checked but unspecialized** MIR of one crate. Generic functions, witness
uses (`WithWitness`, `Method`, `ReadConstant`) and `TablePointer` are still
there. Running the gate on a bare `bodies` file will reject it whenever it
contains those (the whole point of the subset gate).

**Driver wiring.** `quick-specialize` lives under
`rattle: compiler/backend/passes/quick-specialize/`, not in the frontend
`rattle bodies` dump. The primary driver path is `rattle verdict --mir` under
`BuildTarget::RattleVmV1` (32-bit layout), which writes the specialized MIR it
verified. The `bodies` fallback must not be used for generic/witness code;
fuel-exhausted or otherwise shared generic functions are rejected by the gate
rather than lowered.

**Caveat to verify against the pinned Rattle checkout (Q6).** The claim that the
specializer is *proved* and exhaustive comes from Rattle's backend README, not
from an independent check in this repo. Before treating specialization as a
guaranteed preprocessing step, confirm (a) whether `quick-specialize`
monomorphizes every closed non-recursive generic call graph or bails out
heuristically above a size threshold, and (b) whether AnTT checks MIR contract
obligations on pre- or post-specialization MIR. If contracts are checked before
an unproved specializer, that pass is in the TCB; if the specializer is
incomplete, the gate rejects the leftover witness/generic constructs, so
soundness fails closed while liveness of generic code depends on it.

The primary interface is that a **verdict can write the MIR it verified**,
which is the program after the proved specializer ran
(`rattle: compiler/backend/README.md`: "A proved program is compiled whole, by
its verdict"; `compiler/cli/rattle/src/proved.rt:87` `write_mir` called when
`--mir` is passed to `verdict`, `compiler/cli/src/arguments.rt:66`
`--mir      make a verdict write the MIR that it verified, in place of an
executable`). That file (`rattle: compiler/cli/src/mir_file.rt`):

```text
MirFile = ((CompilationConfig, ItemId /*main*/), (IdVec<(), codegen::Unit>, Rope /*hints*/))
encoding::to_bytes(&file)
```

where each `codegen::Unit` (`rattle: compiler/backend/codegen/src/unit.rt:97`)
is `functions: Vec<Named<PackedFunction>>`, `declarations:
Vec<Named<PackedDeclaration>>` — the same `PackedFunction`/`PackedDeclaration`
bytes as above, just at the whole-program, already-specialized MIR that the
backend theorem covers. `write_mir` refuses a verdict with an `asm fn`
(assembly not representable as MIR).

**The lowerer takes the `--mir` verdict file (`MirFile`) as its primary input;
a `bodies` file is accepted only as a fallback for programs with no
generic/witness constructs** (e.g. the Phase-0 spike). Both use the same inner
MIR packing; the outer container differs (`bodies`: `Bodies` + directory;
`mir`: `MirFile` pair-of-tuples). The lowerer must implement the outer
`encoding` decoder for both shapes (work item) and the inner `mir::Pack` decoder
for `Function`/`Declaration`.

**MirFile root and multi-entry contracts.** `MirFile` names a single outer
root `ItemId /*main*/` and a list of `codegen::Unit` specialization instances;
each `Named<PackedFunction>` in a unit carries a name but no stable item id.
The requested manifest `entry_points` are the only lowering roots (§3 item 2),
and every function is identified by `(name, ItemId, unit/specialization id)`,
never bare `(name, ItemId)` (§9). When a multi-entry contract requests entry
points that are not reachable from the MirFile's sole `/*main*/` root, the
lowerer synthesizes one deterministic dispatcher function (canonical name
`/*dispatch*/`, canonical sorted position) that dispatches on the entry selector
to the requested entry functions; the dispatcher is not itself in `EXPORTS`,
`EXPORTS` still maps each host `selector_id` directly to its requested
`func_idx`, and the lowerer never adds `main` or all public functions as
extra roots. If every requested entry is directly reachable, no dispatcher is
emitted.

### 2.2 In-process route

There is **no Rust library API** to call: Rattle is an AnTT/Rattle-language
compiler built by its own bootstrapped executable (with Bazel/Rust build
scaffolding). The stable interface is the `rattle` command and its files.
"In-process" would mean (a) linking Rattle's compiled crates into a tool — not
available as Rust libraries, or (b) calling the `rattle` binary as a
subprocess from `tools/` (allowed by CONVENTIONS §13) or from the deploy
pipeline to produce the `--mir` file, then calling `lower` on the file bytes in
memory. The lowerer itself should expose `lower_file(bytes: &[u8])`-style
entry points once the decoders exist; it must not fork/exec.

---

## 3. Input requirements (stage 1–2)

After decoding into `MirProgram` (`crates/rattle-mir-lower/src/mir.rs`, the
hand-written mirror):

1. **Check the file header kind, profile, and limits.** Wrong kind or different
   `CompilationConfig` → error (`LowerError::Malformed`); different compiler
   `SOURCE_HASH` → "file written by another compiler". Verify the MIR was
   produced under the 32-bit `rattle-vm-v1` target profile (`pointer_size =
   bits32`): reject x86-64/`BuildTarget::X64Linux` layouts and 64-bit
   `usize`/`isize`/`SizeFrom`/`AlignFrom` evidence before layout resolution
   (never reinterpret x64 layouts). **Status:** the decoded profile is carried
   on `MirProgram::target` and checked by `validate_target_profile` in
   `src/check.rs` (wrong pointer width/alignment/page size/endianness/flags
   reject `LowerError::Malformed`); `SizeFrom`/`AlignFrom` remain rejected by
   the gate. For the `bodies` fallback, `Bodies.foreign`
   must be empty and every `Defined` must have `source: Some(_)`; a nonempty
   foreign list or missing source rejects at decode with an explicit named
   error (`LowerError::Malformed` context `foreign` / `missing source`), never
   silently dropped. Record the Rattle commit separately (from the checkout
   `git rev-parse HEAD`, passed as an option) for the manifest's
   `rattle_commit`.
2. **Prune to reachable items** from the requested manifest `entry_points`
   only: do not add `main` or all public functions as roots. Follow `Call`
   targets, `StaticPointer` targets, and types named by reachable code from
   those entry points. Determinism: prune on the decoded graph, never on
   hash-map order (use `BTreeSet`/sorted vectors). Declarations of `Impl` are
   ignored (not lowered); unreachable types/statics/functions are dropped.
3. **Require the specializer's output** (`mir-subset-v1.md` §10): every
   `GenericArg` must be `Known` and resolve contextually; every `Ty::Term(i)`,
   `Term::{Named,Array}` and `ConstValue(i)` must resolve through the function's
   `Generics` to a concrete term (`Generics::constant_of` is
   `rattle: compiler/mir/src/generics.rt`; the term list is the function's
   `Generics { parameter_count, terms }`, with parameters
   0..`parameter_count` and terms after that). Unresolvable/parameter/cycle/
   witness → `RejectionReason::GenericNotEliminated`. Every function and
   declaration `Generics` must also have `parameter_count == 0` after
   specialization; any remaining parameter count or generic key rejects
   `GenericNotEliminated`. A `Call(Function(id, args))` must uniquely identify
   one specialized callee by `(id, args)` before its generic arguments may be
   dropped (§7.1); ambiguous or unresolved callees reject
   `GenericNotEliminated`. Only `Entry::Start`; every lowered function has a
   body. **Status:** contextual resolution and `parameter_count == 0` are
   enforced by `check.rs::gate_function`/`gate_term_at` (bounded depth) before
   `gate_ty`; the Rattle plan/layout resolver remains stage S4.
4. **Run the subset gate** (`gate_program` in `src/check.rs`): everything in
   the tables of `mir-subset-v1.md` §3–§9; returns
   `LowerError::Gate { reason, context }`. `validate_limits` checks counts and
   locals (`MAX_LOCALS_V1` = 4096).
5. Anything not below is rejected by construction.

---

## 4. Pipeline stages

| Stage | Input → Output | Real today? |
|---|---|---|
| S0 acquire | `rattle verdict --mir …` (`MirFile`, primary) or `rattle bodies` (non-generic fallback) → file bytes | tooling |
| S1 decode | outer `encoding` container → `MirFile`/`Bodies`; inner `mir::Pack` `Function`/`Declaration` → `MirProgram` | spec §2; `mir.rs` types exist |
| S2 prune & monomorphic check | `MirProgram` reachable, terms resolved | spec §3; prune tooling; contextual term checks in S3 |
| S3 gate + limits | `validate_limits`, `gate_program` (incl. contextual generics resolution) | **real** (`src/check.rs`) |
| S4 layout resolution | types → `TypeLayout` table, dependency order | spec §5; encoders real |
| S5 type/constant/static tables | `TYPES`, `CONSTS`, `STATICS` | spec §5–§6 |
| S6 function framing | locals, `local_bytes`, `temp_bytes`, `max_stack`, `max_storage_depth`, `code_offset/len` | spec §6 |
| S7 code emission | statements/rvalues → instruction bytes with label resolution | spec §7 |
| S8 assemble | sections → `ProgramImage::encode()` (header, directory, canonical padding) | **real** (`src/layout.rs`, `encode.rs`) |
| S9 manifest | `build_manifest` (incl. axiom pin) + `bytecode_hash` by deploy tooling | helpers **real** (`src/deploy.rs`) |

---

## 5. Layout resolution (stage 4)

The VM never re-derives layout; `TYPES` is authoritative at runtime
(`bytecode-v1.md` §3.4). The lowerer computes each type's layout from Rattle's
rules and encodes it.

Evidence: the executable specification of Rattle's layout is
`rattle: compiler/backend/abi/layout/src/{layout,table,types,repr,tags,variant,
gaps,third_party,shape}.rt`; the mathematical rules are
`rattle: logic/semantics/language/src/Layout.antt` (`layout_of`,
`layout_within`, `shape_of`, `composite_layout`, `arrange`),
`Layout/Scalars.antt`, `Layout/Shapes.antt` and `Layout/Rules.antt`. The
lowerer re-implements these rules in Rust (≈400 lines) with `int_max_align = 8`,
`pointer_align = 4` from the Target profile (`mir-subset-v1.md` §2).

### 5.1 Scalars (`Layout/Scalars.antt`)

| MIR type | size | align | `TYPES` |
|---|---|---|---|
| `Unit` | 0 | 1 | `Unit` |
| `Bool` | 1 | 1 | `Bool` |
| `Int(t)` | `t.width()/8` | `int_align(size) = min(size, 8)` → size | `Int`, flags bit0 = signed |
| `Usize` → `u32`, `Isize` → `i32` | 4 | 4 | `Int` (unsigned/signed) |
| `RawPointer`, `NonNull` | `word_bytes = 4` | `pointer_align = 4` | `Ref` |
| `Float`/`MaybeNan`, `Int::{U128,I128}` | — | — | rejected (§7 of subset doc); `Ty::Term` resolves contextually through `Generics` (§7.4) |

Pointer layouts have a niche (addresses below `lowest`: 0 for `RawPointer`, 1
for `NonNull`), `bool` has the niche 2..=254; these niches are used by Rattle's
enum layout (§5.4) and are the source of `LayoutNotRepresentable`.

### 5.2 Fields and records (`Layout/Rules.antt` `place_fields`, `case_of`, `with_no_tag`)

- `round_up n align = n + (align - n % align) % align`.
- Fields are laid in field-number order (unless `repr.orders[variant]` gives a
  permutation; then `place_in_order`/`offset_in` place them in that order and
  report offsets **by field number**). Offsets: `offset[0] = round_up(0,
  align[0])`; `offset[i+1] = round_up(offset[i] + size[i], align[i+1])`.
- Variant-as-struct (`case_of`): `align = max(max(1, repr.align), max field
  align)`, `size = round_up(fields_end, align)`; a record is an enum with one
  variant (`item.rt:49`), so a one-variant `TypeDefinition` uses `with_no_tag`:
  `size = round_up(max case.size, cases_align)`, `align = cases_align`,
  no tag. Encode as `TYPES` **Record** (variant 0 = only variant; offsets by
  field number). Packed representations (fields placed at offsets not aligned
  to the field type's alignment, or a `repr` forcing packed placement) are
  rejected `LayoutNotRepresentable`; v1 emits only naturally aligned field
  offsets.
- `present` drops variants that have no values and take no room
  (`has_no_values && all takes_no_room`: a field of uninhabited type e.g. an
  enum with no variants, all fields Unit). `with_no_tag` applies when at most
  one variant is present: a one-variant no-tag type lowers to `TYPES` **Record**
  (variant 0); a zero-variant uninhabited type lowers to `TYPES` `Enum` with
  `tag_size = 0`, `variant_count = 0`, `size = 0`, `align = 1`; a multi-variant
  type that collapses to one present variant is **rejected**
  (`LayoutNotRepresentable`) because it cannot be encoded as an `Enum` without
  a tag nor as a `Record` with `VariantOf` uses.

### 5.3 Arrays (`Layout/Shapes.antt` `elements`, `array_shape`)

`size = count * element.size`, `align = element.align`, `elem_stride =
element.size` (offsets `start + i * element.size`, **no** per-element
padding). `TYPES` Array: `elem_ty`, `count`, `elem_stride = element.size`
(accepted by bytecode-v1 §3.4 as an explicit stride: ≥ element size and a
multiple of element align — `element.size` is a multiple of `element.align`
for every layout Rattle produces). `FixedArray(Ty, count)` (and `Array` terms
resolved to concrete element/count) use this.

### 5.4 Enums (`Layout/Rules.antt`: `arrangement_of`, `best_plan`)

For each variant `i`: `case_of repr i field_extents` gives
`discriminant = repr.discriminants[i]` or `i` (default), order, offsets,
`size`, `align`, `niche = best_niche(size, [moved_niche(offset, field.niche)])`.
Then:

1. If a variant has a declared `repr.tag = Some(IntTy)`: tag in front with size
   `width ty / 8` (`with_tag_in_front`).
2. Else if `present(cases).len() <= 1`: `with_no_tag` (see §5.2).
3. Else compute `tag_size`:
   - `narrowest` = smallest of {1,2,4} with `fits_in size discriminants`
     (signed/unsigned fit over the present variants' discriminants); if none
     fits, 8.
   - `room` = smallest, over cases, of the first non-unit field's alignment
     (`takes_no_room` = size 0 && align 1; default 32 if none).
   - `tag_size = max(narrowest, min(room, 8))` when `room <= 16 &&
     int_align(room) == room`, else `narrowest`.
   - `with_tag_in_front(tag_size)`: tag bytes at offset 0, fields start at
     `tag_size` (placed per `place_in_order case.order tag_size extents`),
     `align = max(int_align(tag_size), cases_align)`,
     `size = round_up(max(tag_size, last_field_end), align)`,
     `tag = [0, tag_size)`, `tag_of case = if !has_no_values { discriminant
     mod 256^size } else none`.
   - `with_tag_in_niche`: host = variant with the largest `size`
     (`last_best`), guests' tags live in the host's niche bytes
     (`gap = host.niche`), the host is `untagged`. Allowed only if the number
     of guests fits `gap.numbers.size` and every variant's fields fit.
   - Take the smaller plan; on a tie, the one with the larger remaining niche.
4. The resulting `Arrangement` gives `extent` (size, align, inhabited, niche),
   `offsets` (per variant, per field number), `tag` (byte range),
   `tags` (per variant `Option<u64>`), `untagged: Option<variant index>`.

### 5.5 Representability gate (`RejectionReason::LayoutNotRepresentable`)

`TYPES` Enum: `tag_offset`, `tag_size ∈ {0,1,2,4,8}`, per-variant `u64`
`discriminant` and field offsets; no `untagged`/niche encoding. Therefore
reject an enum type when:

- the chosen plan is `with_tag_in_niche` (`untagged != none`) — the host
  variant's tag is derived from its own bytes and `VARIANT_OF` cannot know it
  (e.g. `Option<&T>`, `Option<NonNull<T>>`, `Option<bool>`);
- `tag_size ∉ {0,1,2,4,8}` (the layout rules produce at most 8; a declared
  `repr.tag` wider than 64 bits is rejected earlier as `Int128`);
- `align ∉ {1,2,4,8}` (only `repr.align` can force this; the target's
  `int_max_align` is 8).

If any variant has `tags[i] == None` (untagged in a niche plan or
unassigned), reject `LayoutNotRepresentable`; never emit a `TYPES` Enum variant
without a discriminant. Otherwise emit `TYPES` Enum for a tagged/inhabited
plan: `tag_offset = tag.start`, `tag_size = tag.size` (0/1/2/4/8), variants
in declaration order with `discriminant` equal to the signed discriminant
masked modulo `2^(8*tag_size)` into a `u64` (`-1i8` → `0xFF`) and each field's
`offset = offsets[i][field]`; `size`/`align` from `extent`. A one-variant
no-tag type is a `Record` with `fields = [(offsets[0][f], ty_f)]`; a zero-variant
uninhabited type is an empty `Enum` (`tag_size = 0`, `variant_count = 0`,
`size = 0`, `align = 1`). With `tag_size = 0`, the only valid discriminant is
0. All layout/static arithmetic (offsets, `round_up`, array `count *
elem_size`, static spans) uses checked `u32`/`u64`; overflow or a result above
`ResourceLimits::{max_bytecode_bytes,max_heap_bytes}` or the frame limits
rejects `LowerError::LimitExceeded` and never wraps.

Sizes and alignments always come from Rattle's layout so `SizeOf`/`AlignOf`
(observable MIR values) agree. `repr.valid` (restricted scalar bytes) is
**not** enforced by the VM encoding: it is a proof-side invariant for attested
`VerifiedSource` MIR. For `Unproven` bytecode the VM gives memory-region
isolation only; host syscalls can write arbitrary bytes into guest buffers, so
raw-pointer loads of `Bool`/`NonNull`/`repr.valid`-restricted types rely on
runtime traps (`LOAD` of `Bool` traps `InvalidOperand` 209 on byte > 1) and
MIR proofs, not on `repr.valid` metadata.

### 5.6 `TYPES` table construction

Walk the reachable functions/types in canonical order (§9); assign each
concrete type (in the resolved-tree sense: one entry per `Ty`, per nominal
definition instance, per fixed array shape, per `(elem, count)`) its `TYPES`
index in **first-use order**: function signatures (parameters, result,
variables) in function order, then body types, then static types. Recursively
emit callee types before their uses (post-order). Index 0..N-1; count ≤
`max_types`; `vm-validate` checks every index.

---

## 6. Frame metadata, locals, constants, statics, functions

### 6.1 Locals (`bytecode-v1.md` §3.3, §4.2)

- MIR locals are parameters first, then `variables` (`rvalue.rt:12`); the
  lowerer keeps this numbering: local `i` is the `i`-th entry, 0..`param_count-1`
  are parameters. Unknown locals cannot appear (gate checks index <
  `local_count`).
- Each local's `TYPES` index comes from its declared `Ty` after contextual
  generic resolution (`Ty::Term` resolves through `Generics`; unresolved terms
  reject `GenericNotEliminated` at gate, §7.4).
- Storage span: **8 bytes** for scalar/Unit/Ref locals (the 8-byte slot word),
  `align_up(TYPES[ty].size, 8)` for aggregate locals (Record/Enum/Array).
- Locals are packed in index order from offset 0: `offset[i] = running`,
  `running += span[i]`; `local_bytes = running`. `local_count = parameters +
  variables`.
- `temp_bytes`: least multiple of 8 ≥ the largest aggregate size produced by an
  aggregate-producing instruction in the function: `CONSTRUCT` (result type
  size), `EXTRACT` of an aggregate field, `LOAD` of an aggregate, `CALL` whose
  callee's `return_ty` is aggregate. `0` if none. Zero-size aggregates leave
  `temp_bytes` unchanged (`0` when no nonzero producer exists); a producer traps
  `InternalError` (602) only when its size exceeds `temp_bytes`, never when
  `size == 0`. (Code emission computes it
  while scanning; it must be computed before writing the header — do a
  two-pass emission: encode markers, scan, then patch `FunctionMeta`.)
- `max_stack`: maximum operand-stack depth in slots over the function's
  instruction stream, from the per-opcode stack effects (bytecode-v1 §5):
  `PUSH_CONST/PUSH_STATIC/GET_LOCAL/SIZE_OF/ALIGN_OF` +1; `LOAD/ADDRESS_OF/
  VARIANT_AT` +1 (0→1); `EXTRACT` 0 (1→1); `UNARY_*` 0 (1→1); `BINARY_*` −1;
  `CAST` family 0; `CONSTRUCT` `1 - nfields`; `VARIANT_OF` 0;
  `SET_LOCAL/STORE/POP/RETURN/JUMP_IF_ZERO/SWITCH` −1;
  `ABORT/UNREACHABLE` 0; `CALL` `1 - callee.param_count`;
  `SYSCALL` `1 - arity(id)`; `DUP` +1; `SWAP` 0.
  Propagate depths with a control-flow worklist from entry over reachable
  branches; require equal depths at joins and take the maximum. Targets must
  be instruction starts (validator currently checks only reachable targets).
  `max_stack` ≥ 0 and ≤
  `max_stack_slots_per_frame`.
- `max_storage_depth`: exact maximum number of simultaneously-live
  `WithStorage` blocks on any reachable path; equals the lexical
  `WithStorage` nesting depth (count while emitting). `vm-validate` dataflow
  must prove every path's `ALLOC_STORAGE`/`FREE_STORAGE` balance (no
  `FREE_STORAGE` underflow, path joins agree, observed depth ≤ emitted
  `max_storage_depth`). ≤ `max_storage_depth_per_frame` (64).
- `return_ty`: `TYPES` index of the function's `result` (resolved).

### 6.2 Constant pool (`CONSTS`)

Scalar only. An `Operand::Constant(Ty, bits)` or a resolved `ConstValue` →
`(ty_index, value)` where `ty_index` is the resolved type's `TYPES` index
(Unit/Bool/Int/Ref only). `value` is the **canonical slot bits**: `Unit` → 0;
`Bool` 0/1; `Int`/`Usize`/`Isize` of N bits → `value < 2^N` (no upper bits),
zero-extended to 64 (two's-complement pattern for signed); `Ref` → low 32 bits
(`RawPointer` only 0; zero `NonNull` rejects). Non-canonical scalars reject
`InvalidConstant`. A quick-specialized non-scalar `Operand::Constant` (small
aggregate/enum literal) must be spilled before the const pool (anonymous
`STATICS` entry or synthetic local); treating it as a scalar is rejected.
`ConstValue` resolves `Term::Const(n)` and canonicalises for the destination
local's `Ty`: a narrow signed const carrying sign-extension bits is narrowed to
its width (so `CONSTS` never gets `BadConstPool`), a non-representable value
rejects `InvalidConstant`.
Intern deterministically: first-use order during canonical code emission; equal
`(ty, value)` reuse the same index. `PUSH_CONST k` pushes `value`.

### 6.3 Statics (`STATICS`)

From reachable `Declaration::Static` declarations (`item.rt:90`): `id`, `terms`
(concrete), `ty`, `initial: Constant`, `writable` (rejected if true). Each
static gets a `STATICS` entry and a `PUSH_STATIC` index (index of the static in
the `STATICS` table, built in canonical order by `(name, ItemId)` sorted).
Encode the initializer to bytes of length `TYPES[ty].size`:

- `Scalar(ty, bits)`: LE bytes of the canonical slot pattern, truncated to the
  type size (1/2/4/8; `Unit` = 0 bytes; `Ref` = 4 bytes LE); `Bool` = 1 byte
  0/1; bits > `u64::MAX` rejected (`Int128`).
- `Aggregate(ty, variant, fields)`: start with `size` zero bytes; recursively
  encode each field constant using the layout's field offset for `(variant,
  field)` and its type; for an `Enum`, write the variant's tag
  (`Arrangement.tags[variant]`) at `tag.start` in `tag.size` bytes LE. (This is
  the same placement as `CONSTRUCT`.)
- `Repeat(ty, count, element)`: encode `element` once (its bytes), repeat
  `count` times (Rattle arrays are contiguous `count * element.size`). Before
  materialising, check `max(elem_type_size, element_bytes).checked_mul(count)
  <= ResourceLimits::max_bytecode_bytes` recursively (nested `Repeat`/`Aggregate`
  included); overflow/over-cap rejects `LimitExceeded { what: "static_bytes" }`.
- `Static`, `Function`, `Table` → rejected (`RelocatableStatic`,
  `FunctionPointer`, `TablePointer`).

`STATICS` packing: entries in table order; `offset` = `align_up(prev_end,
align)`, starting at 0; `align` = `TYPES[ty].align` (power of two 1/2/4/8);
`size` = `TYPES[ty].size`. The VM copies the bytes to `ReadOnly.base + offset`
at load; `PUSH_STATIC i` pushes that guest address.

### 6.4 `FUNCTIONS` table and entry points

- Functions are emitted in **canonical order**: reachable function items sorted
  ascending by `(name bytes, ItemId)`. `FUNCTIONS` index = position in this
  list; `CALL fn_index` uses it.
- Each entry is a 36-byte `FunctionHeader` (9 `u32`s: `code_offset`, `code_len`,
  `param_count`, `local_count`, `local_bytes`, `temp_bytes`, `max_stack`,
  `max_storage_depth`, `return_ty`) followed by `local_count` × 12-byte
  `LocalEntry` (`offset`, `size`, `ty`). `code_offset` of function 0 is 0;
  each is the sum of previous `code_len`; `code_len` total equals `CODE` length.
- **Entry points**: chosen by the deploy tooling as item ids/names; the lowerer
  maps each to its `FUNCTIONS` index, sorts ascending, dedupes, checks
  `index < function_count` and that each is in the gate (a host entry's
  parameters are filled by the host adapter from the selector/argument bytes;
  the VM's `FUNCTIONS` metadata carries `param_count`, local types, and
  `return_ty` for that marshalling). `entry_points` go into the manifest as
  `Vec<u32>`. No wasm export per entry (CONVENTIONS §14).

---

## 7. Lowering each construct (stage 7)

Code emission is a two-pass walk per function:

- **Pass 1** (emit with symbolic labels): produce instructions into a buffer,
  recording a label for every block end / loop header / `Cond` arm / `Switch`
  arm start; produce `FUNCTIONS` metadata (locals, `temp_bytes`,
  `max_stack`, `max_storage_depth`) and intern constants.
- **Pass 2** (resolve): replace each branch operand with the byte offset (from
  the start of this function's `CODE` slice) of the target label; `Switch`
  targets point at arm-body instruction starts and `otherwise_target` at the
  otherwise body; verify every target is an instruction start; emit
  `code_len`, `code_offset`.

Helper: `push_operand(op)` = `GET_LOCAL i` for `Copy(i)`; `PUSH_CONST k` for
`Constant` (interned). `push_operand_and_align` not needed. All instructions are
written with the helpers in `src/encode.rs` (checked against
`vm_spec::opcodes::Opcode`). Instruction encodings are exactly
`bytecode-v1.md` §5 (little-endian, fixed width, no LEB128; see §8 below).

### 7.1 Statements

| MIR | Emission |
|---|---|
| `Assign(L, rvalue)` | `<emit rvalue>` (leaves one slot; aggregate result = temp block address) ; `SET_LOCAL L`. |
| `Store(place, operand)` | `push_operand(operand)` ; `STORE place_enc`. Aggregate values: the pushed slot is the source pointer; `STORE` copies `TYPES[ty].size` bytes. |
| `Call(dst, Function(id, args), args_operands)` | `push_operand` for each argument in order (arg 0 first) ; `CALL fn_index` (pops `callee.param_count`, pushes 1) ; `SET_LOCAL dst`. All `args` generic arguments are `Known` and dropped (the callee index already names the specialized function). |
| `WithStorage(L, ty, body)` | `ALLOC_STORAGE ty_index, L` ; body ; `FREE_STORAGE`. For any `Exit(d)` in the body whose target lies outside this body, emit `FREE_STORAGE` (one per crossed `WithStorage`, innermost first) immediately before that `EXIT`. |
| `Cond(test, then, else)` | `push_operand(test)` ; `JUMP_IF_ZERO L_else` ; then ; emit `JUMP L_end` only if the then arm can fall through ; `L_else:` else ; `L_end:` only if some path can fall through to it. `JUMP_IF_ZERO` pops the test (bool 0=false). Diverging arms (ending in `RETURN`/`ABORT`/`UNREACHABLE`/`EXIT` leaving the arm) emit no trailing jump. |
| `Switch(test, arms, otherwise)` | `push_operand(test)` ; `SWITCH` with flattened fixed 12-byte `(key, target)` entries (stable sort by key, dedup keeping first arm's target; `otherwise_target = L_otherwise`; encoded length `10 + 12*n_entries`, O(1) predecode) ; arm bodies in order, each followed by `JUMP L_end` only when that arm can fall through ; otherwise body ; `L_end:` only when some path can fall through to it. All-diverging arms/otherwise omit `L_end`. The gate canonicalises each MIR `u128` key to zero-extended u64 (`canonical_switch_key_for`, high parts reject `switch_key_bits`); raw 64-bit equality matches MIR first-arm-wins semantics. Empty arms never match. |
| `Block(body)` | body inline; the block-end label is the offset just after the body. |
| `Loop(body)` | Header = offset of the first body instruction (or for an empty body the trailing `JUMP` itself); body ; `JUMP header`. No `LABEL` is emitted. An empty loop emits one 6-byte `JUMP` targeting its own offset (charged once as `JUMP` per iteration). Fallthrough repeats (`frame.rt finish_body` pops a `Loop` scope and re-enters it). |
| `Exit(d)` | Resolve the d-th enclosing `Block`/`Loop` scope (0 = innermost; `Cond` branches, `WithStorage` and `WithWitness` scopes do not count — `frame.rt ScopeKind`/`exit_target`; in our lexical walk, only `Block`/`Loop` increment the depth). Target: `Block` → its end label (offset after its body); `Loop` → its header label. Emit `FREE_STORAGE` for every `WithStorage` body between the `Exit` and the target (innermost first), then `EXIT target` (identical runtime to `JUMP`). `Exit` depth must be `<` enclosing block/loop count (gate). |
| `Return(operand)` | `push_operand(operand)` ; emit `FREE_STORAGE` for every active enclosing `WithStorage` (innermost first) ; `RETURN`. Aggregate result → pointer slot; the caller copies. |
| `Label(id)` | No instruction emitted; `Label(id)` only records a label point resolved to a raw byte offset. Never emit the 7-cycle `LABEL` no-op, so optional markers cannot perturb `MIRCharge`. |
| `Abort(kind)` | `ABORT kind.as_byte()` (`0 UserAbort → 204`, `1 StackOverflow → 200`, `2 HeapOverflow → 201`, `3 TypeOverflow → 202`, `4 TableOverflow → 203`; `vm_spec::opcodes::AbortKind::trap_code`). |
| `Unreachable` | `UNREACHABLE` → trap 205. |
| `Vector`, `Bulk`, `ReadConstant`, `WithWitness` | rejected by the gate. |

Control-flow invariants (bytecode-v1 §3.7/§5, validator rules): every emitted
branch/switch/exit target must lie in `[0, code_len)` and point at the start of
an emitted instruction. A body/arm that diverges (its last emitted instruction
is `RETURN`, `ABORT`, `UNREACHABLE`, or an `EXIT` leaving that body) emits no
trailing `JUMP` to a fallthrough label; if every arm diverges, no `L_end` is
emitted and no label resolves to `code_len`. A top-level body that can fall
through must end in a real terminator: for a `Unit` result emit the canonical
`PUSH_CONST 0; RETURN` (Rattle `frame.rt finish_body` Unit fallthrough), and
non-Unit fallthrough is rejected/never emitted. All-diverging and mixed
`Cond`/`Switch` arms are covered by lowering tests.

### 7.2 Rvalues

Each rvalue is emitted as the instruction(s) that leave exactly one slot on the
stack; `Assign` then `SET_LOCAL`s it.

| MIR rvalue | Emission |
|---|---|
| `Operand(op)` | `push_operand(op)` (`GET_LOCAL` / `PUSH_CONST`). `WideConstant` rejected. |
| `Unary(op, ty, a)` | `push_operand(a)` ; `UNARY_NEG ty, mode` / `UNARY_NOT ty, mode` / `UNARY_ABS ty, mode` / `UNARY_LEADING_ZEROS ty, mode` / `UNARY_TRAILING_ZEROS ty, mode` / `UNARY_COUNT_ONES ty, mode` / `UNARY_SWAP_BYTES ty, mode` / `UNARY_REVERSE_BITS ty, mode`. `ty: ArithType` (byte: 0 u8, 1 u16, 2 u32, 3 u64, 4 i8, 5 i16, 6 i32, 7 i64, 8 Bool where permitted). All `0x04xx` encodings carry a mode byte; `Abs` uses `m.arith_mode()` (0/1/2), and operators without a MIR `Mode` (`Neg`, `Not`, etc.) emit `0` (`Strict`). `Not` on `Bool` emits `ty = Bool` and returns `1 - b`. |
| `Binary(op, ty, a, b)` | `push_operand(a)` ; `push_operand(b)` (left pushed first, right is top) ; `BINARY_* ty, mode`. `BinaryOp::Add(m)` → `BINARY_ADD`, …, `ThreeWay` → `BINARY_THREE_WAY`; `Eq/Ne` on ref-like types → `PTR_EQ`/`PTR_NE`. Mode byte: `m.arith_mode()` (0/1/2) for `Add/Sub/Mul/Div/Rem`; `0` for `Shl`/`Shr`/`Min`/`Max`/`BitAnd`/`BitOr`/`BitXor`/`BitNand`/`RotateLeft`/`RotateRight`/`BitDeposit`/`BitExtract`/`CarrylessMul`/`Eq`/`Ne`/`Lt`/`Le`/`Gt`/`Ge`/`ThreeWay` (gate rejects non-`Strict` there and `Saturating` on shifts). `Bool` is permitted only for `BitAnd`/`BitOr`/`BitXor`/`BitNand`/`Eq`/`Ne`; comparisons produce canonical bool slots. |
| `Cast(from, to, x)` | `push_operand(x)` ; `CAST from_ty, to_ty` (`u32` `TYPES` indices; int-like→int-like or `Bool`→int-like; a ref-like↔ref-like cast is emitted as `BIT_CAST`, a no-op on the `u32` address; pointer↔int and other pairs reject `NonIntCast`). |
| `TruncatingCast` | `TRUNCATING_CAST from_ty, to_ty` (same permitted pairs; ref-like no-op via `BIT_CAST`). |
| `SaturatingCast` | `SATURATING_CAST from_ty, to_ty` (same permitted pairs; ref-like no-op via `BIT_CAST`). |
| `BitCast` | `BIT_CAST from_ty, to_ty` (equal sizes: int-like or ref-like↔ref-like `RawPointer`/`NonNull` no-op; gate). |
| `Construct(ty, variant, fields)` | `push_operand` for each field in order (field 0 first, last on top) ; `CONSTRUCT ty_index, variant`. The interpreter pops `field_count` (from `TYPES[ty]` for `variant`), zero-fills a temp block, writes fields, writes the enum tag, pushes the temp address. Record ⇒ `variant = 0`. |
| `Extract(operand, variant, field)` | The operand must be `Copy(local)` (gate). Let `T = local_ty`. `push_operand(operand)` ; `EXTRACT T_index, variant, field`. `T_index` is the aggregate's `TYPES` index (for a Record, `variant = 0`; for an Enum the variant index). |
| `VariantOf(operand)` | Operand is `Copy(local)`; `T = local_ty`. For Enum: `push_operand(operand)` ; `VARIANT_OF T_index`. For an untagged single-variant Record: emit the constant variant index 0 (u32 slot), not `VARIANT_OF`, which requires Enum. |
| `Load(place)` | `LOAD place_enc`. |
| `AddressOf(place)` | `ADDRESS_OF place_enc`. |
| `VariantAt(place)` | For an `Enum`: `VARIANT_AT place_enc`. For an untagged single-variant `Record`: evaluate the place exactly as `ADDRESS_OF place_enc` (preserves `frame.rt` bounds/overflow/projection checks), `POP` the address, then `PUSH_CONST 0` as the canonical u32 variant index — never emit `VARIANT_AT` on a Record. |
| `SizeOf(ty)` | `SIZE_OF ty_index` (0→1). |
| `AlignOf(ty)` | `ALIGN_OF ty_index`. |
| `ConstValue(term)` | Resolve `Generics::constant_of(term)` → `n: u64` (gate ensures it resolves). In v1 `ConstValue` is accepted only as the whole RHS of `Assign(local, ConstValue(t))`: the destination local's declared type gives the `TYPES` index and canonicalisation rule (a narrow signed const carrying sign-extension bits is narrowed to its width); intern `(ty_index, canonical n)` in `CONSTS` and emit `PUSH_CONST k`. Non-canonical/impossible values reject `InvalidConstant`. Any other use is rejected. |
| `StaticPointer(id)` | `PUSH_STATIC static_index` (id → `STATICS` entry index). |
| `Intrinsic(SystemCall(name), operands)` | Gate admits only the §6.9 host-ABI allowlist and checks operand arity. `report(text_ptr, size)` returns `Unit`; it pushes `PUSH_CONST 0` (`topics_ptr = 0`), `PUSH_CONST 0` (`topics_len = 0`, valid zero topics per syscalls-v1 §4.6), `text_ptr`, `size`, then `SYSCALL 6` — no synthetic `topic_count` static is needed. `SYSCALL 6` leaves its single status-0 result slot; the enclosing `Assign` emits the one `SET_LOCAL` (the intrinsic emits no duplicate `SET_LOCAL`). Each host-ABI name lowers directly: `rattle_gas_left()` → `SYSCALL 1`; `rattle_read_context(field_mask, out_ptr, out_len)` → `SYSCALL 2`; `rattle_storage_read(key_ptr, key_len, out_ptr, out_len)` → `SYSCALL 3`; `rattle_storage_write(key_ptr, key_len, val_ptr, val_len)` → `SYSCALL 4`; `rattle_storage_scan_range(prefix_ptr, prefix_len, out_ptr, out_len)` → `SYSCALL 5` (v1 NEAR returns 603); `rattle_emit_log(topics_ptr, topics_len, data_ptr, data_len)` → `SYSCALL 6`; `rattle_storage_remove(key_ptr, key_len)` → `SYSCALL 7`. Push operands in order, emit `SYSCALL id`, one result slot on status 0 (`src/lowerer.rs`). |
| all rejected rvalues | rejected by the gate before emission. |

### 7.3 `PlaceEnc` from `Place` (`bytecode-v1.md` §2, §6.1)

`Place { pointer, ty, projections }` → `PlaceEnc { ptr: operand_ref(pointer), ty:
TYPES index of place.ty, nprj: projections.len(), projections }`:

- `pointer` `Copy(i)` → `OperandRef::local(i)`; `Constant` → `OperandRef::constant(k)`
  (the pool entry must be scalar; `Ref` value = `u32` LE; a pointer constant
  other than 0 is rejected for both MIR operands and static scalar initializers
  by `check.rs::gate_constant`. This is a MIR gate restriction, not pointer
  unforgeability for arbitrary bytecode: `CONSTS` accepts any canonical u32 Ref).
- `Projection::Field(v, f)` → `PlaceProjection::Field { variant: v, field: f }`
  (tag `0x00`, payload `v: u32, f: u32`).
- `Projection::Element(op)` → tag `0x01`, payload `OperandRef(op)`.
- `Projection::Further(op)` → tag `0x02`, payload `OperandRef(op)`.
- `Projection::Unaligned` → tag `0x03`, no payload.

The lowerer does **not** fold field offsets into the address: `TYPES` is the
single source of truth and the interpreter resolves `Field`/`Element`/`Further`
(bytecode-v1 §6.1). The `ty` field is the place's declared type *before*
projections, as `TYPES` expects (`cur_ty` starts at `ty`).

### 7.4 Operator/type checks done at lowering

- Binary/unary operand type: int-like (`Ty::Int` ≤ 64, `Ty::Usize`, `Ty::Isize`)
  for arithmetic/bitwise ops; `Bool` for `Not`, `BitAnd`/`BitOr`/`BitXor`/
  `BitNand`/`Eq`/`Ne`; `RawPointer`/`NonNull` for `Eq`/`Ne` only; gate rejects
  otherwise (`OperatorOnUnsupportedTy`). `ArithType` byte derived from the
  `IntTy` (Usize→U32=2 unsigned, Isize→I32=6; Bool→8).
- `UnaryOp::Abs` on unsigned → rejected; `UnaryOp::Neg` accepts unsigned but is
  strict (only 0 negates; other inputs trap `Overflow` 207).
- Mode byte rules per §7.2; `Shl`/`Shr` reject `Mode::Saturating`.
- Casts: int-like→int-like or `Bool`→int-like; `BitCast` equal sizes; ref-like
  ↔ref-like no-op; no pointer↔int casts.
- `Abort` byte per §7.1.
- `Switch` keys canonicalised to the scrutinee type's width (signed keys accept
  zero/sign-extended Rattle encodings; invalid high parts reject).
- `Constant::Scalar` canonical width bits; zero `NonNull` and non-canonical
  bits reject `InvalidConstant`; `ConstValue` canonicalised for destination
  `Ty`; `Constant::Repeat`/`Aggregate` checked against `max_bytecode_bytes`.
- Contextual generic resolution: `GenericArg::Known`, `Ty::Term`, `Term::Array`,
  `Term::Named` resolve through `Generics` before the gates; unresolved/witness
  reject `GenericNotEliminated`.
- `Exit` depth < enclosing block/loop count; local indices < `local_count`.
- `CONSTS` scalar only, canonical values.

---

## 8. Encoding rules (`bytecode.rs`, `opcodes.rs`)

- Everything **little-endian, fixed-width, no LEB128** in v1 (bytecode-v1 §2).
  `u16`/`u32`/`u64` LE; opcode is `u16` LE; `OperandRef` is `tag u8` + `index
  u32` (5 bytes); `PlaceEnc` is `OperandRef` + `ty u32` + `nprj u16` + projections
  (header 11 bytes; `Field` payload 8, `Element`/`Further` payload 5,
  `Unaligned` tag only).
- Branch targets are `u32` **byte offsets from the start of the function's
  `CODE` slice**, never file offsets, and must be instruction starts.
- Function references are `u32` indices into `FUNCTIONS`.
- **Header** (28 bytes, offset 0): magic `RVM\x01` (`[0x52,0x56,0x4D,0x01]`),
  `bytecode_version` = 1 (`u16`), `abi_version` = 1 (`u16`), `profile_id` =
  `"rattle-vm-v1"` + 5 zeros (`[u8;16]`), `flags` = 0 (`u32`).
  `encode_header` in `src/encode.rs` writes exactly this and the test pins it
  against `vm_spec::bytecode::parse_header`.
- **Section directory** at offset 28: `section_count: u32`, then per section
  `tag: u16, offset: u32, len: u32` (10 bytes). Entries strictly increasing by
  tag; offset = absolute file offset, 4-aligned; first section at
  `align_up_4(28 + 4 + 10 * count)`; each next at `align_up_4(prev_end)`;
  padding bytes are zero; no trailing bytes after the last section. Sections:
  `FUNCTIONS` (1), `TYPES` (2), `CONSTS` (3), `STATICS` (4), `CODE` (5),
  `SUBSET` (6), `EXPORTS` (7), optional `MANIFEST` (8). `plan_sections`/`encode_directory` in
  `src/encode.rs` implement the offset arithmetic; the test pins the offsets for
  the worked example.
- **Section payloads** (bytecode-v1 §3.3–§3.8; encoders in `src/layout.rs`):
  - `FUNCTIONS`: `u32 count`, then per function 9 `u32` header fields + locals
    `{offset, size, ty}`.
  - `TYPES`: `u32 count`, then per type `kind u8, flags u8, size u32, align u32`
    + kind payload (Record: `u32 field_count`, `{offset, ty}`; Enum:
    `tag_offset u32, tag_size u8, variant_count u32`, per variant
    `{discriminant u32, field_count u32, {offset, ty}*}`; Array: `{elem_ty,
    count, elem_stride} u32`×3).
  - `CONSTS`: `u32 count`, `{ty u32, value u64}` (12 bytes each).
  - `STATICS`: `u32 count`, `{align u32, offset u32, size u32, bytes[size]}`.
  - `CODE`: concatenation of function streams in `FUNCTIONS` order.
  - `SUBSET`: 16 bytes `{flags 0, pointer_bits 32, page_size 65536, reserved 0}`
    (`subset_v1()`).
  - `EXPORTS`: `u32 count`, then per entry `selector_id u32, func_idx u32, flags
    u32` (12 bytes each); mandatory, at least one entry.
- `ProgramImage::encode()` writes header + directory + the seven mandatory
  sections (`FUNCTIONS..EXPORTS`) with canonical padding (`src/layout.rs`).

---

## 9. Determinism

Byte-for-byte reproducible builds: the same input bytes, options and
`TRANSLATOR_VERSION_V1` produce the same `.rvm` bytes. Rules:

- **No hash-map iteration order.** Use sorted vectors / `BTreeMap` keyed by
  `(name bytes, ItemId)` whenever a set of Rattle items is ordered.
- **Canonical function order:** name then `ItemId`, ascending; `FUNCTIONS`
  index = position; `CALL` operands use these indices. `entry_points` sorted
  ascending and deduplicated.
- **Canonical types order:** first-use order (§5.6) during canonical emission;
  `TYPES` index = position.
- **Canonical constants order:** first-use order during canonical emission.
- **Canonical statics order:** name then `ItemId`, ascending; `offset` packed
  canonically (`align_up(prev_end, align)`).
- **Sections** fixed tag order and canonical packing (offsets determined by
  `plan_sections`, no choice). Padding zero. No trailing bytes.
- **Local order** is MIR's numbering (parameters then variables).
- **Switch arms** in MIR list order; keys in MIR list order (the interpreter
  checks arms in table order; sorting keys within an arm would be harmless, but
  preserving order is simpler and deterministic).
- **Label IDs** from MIR; generated labels are internal only (offsets).
- No timestamps, paths, environment strings, host memory addresses or
  randomness in the output or the manifest.
- Bump `TRANSLATOR_VERSION_V1` (manifest) on any determinism-affecting change
  (CONVENTIONS §2, §10); bump `MIR_ENCODING_V1` when the MIR pack format the
  lowerer accepts changes.

`vm-spec`'s `parse_directory` enforces the canonical packing, so a
non-canonical lowerer output fails validation immediately. Repeated-lowering
byte equality and input-order invariance (permuting functions, declarations,
and roots) across every kept construct are pinned in
`crates/rattle-mir-lower/tests/golden_lowering_matrix.rs` and validated/executed
in `crates/vm-conformance/tests/golden_lowering_matrix.rs`.

---

## 10. Manifest (`CONVENTIONS.md` §10, bytecode-v1 §3.9, `src/deploy.rs`)

`ContractDeployManifestV1` fields and how the lowerer/deploy tooling fills
them:

| Field | Value |
|---|---|
| `schema_version` | `MANIFEST_SCHEMA_VERSION_V1` = 2 |
| `profile_id` | `"rattle-vm-v1"` |
| `rattle_commit` | 40-hex Rattle compiler commit the MIR came from (from the checkout; `build_manifest` validates the format) |
| `mir_encoding` | `MIR_ENCODING_V1` = 1 (bump when the MIR pack grammar changes) |
| `abi_version` | `CONTRACT_ABI_VERSION_V1` = 1 |
| `gas_schedule_id` | `"gas-v1"` |
| `translator_version` | `TRANSLATOR_VERSION_V1` = 1 |
| `proof_status` | `Unproven` by default; `VerifiedSource` **only if** the Rattle verdict is proved and an attestation is verified (`deploy::proof_status_for_verdict(true, true)`); never `VerifiedRuntime` in v1 (`build_manifest` rejects it) |
| `allowed_axiom_profile` | `Unspecified` for `Unproven`; for `VerifiedSource`, the allowed `NAME.verdict.axioms` profile (`Empty`, `SyscallsV1Pure`, `SyscallsV1`) from the attestation; validated structurally |
| `axiom_manifest_hash` | 32-byte blake3 of the canonical sorted `NAME.verdict.axioms` list (all-zero for `Unproven`; `Empty` must equal the pinned empty-list digest); supplied by the deploy tooling, `vm-spec` has no hash dependency |
| `mir_hash` | 32-byte blake3 digest of the attested canonical MIR pack/spec (all-zero for `Unproven`; non-zero for `VerifiedSource`); supplied by attestation/deploy tooling |
| `bytecode_hash` | 32-byte blake3 over `vm_validate::canonical_hash_parts(bytecode)` (the reconstructed canonical `.rvm` container **without** `MANIFEST`; equivalent to manifest-less `ProgramImage::encode()`), computed by the deploy tooling and set with `deploy::set_bytecode_hash` (this crate has no hash dependency; `vm-spec` has none) |
| `entry_points` | `Vec<u32>` of `FUNCTIONS` indices callable from the host (sorted, unique, each `< function_count`) |

Options for the embed: the pipeline may attach the manifest externally or
embed it as section tag 8 (`ProgramImage::encode_with_manifest(&manifest)`,
which validates and encodes via `ContractDeployManifestV1::encode`). The hash
never covers the `MANIFEST` section (avoids self-reference), and embedding
shifts the section directory and offsets by one 10-byte entry, so the hash
input is always the **manifest-less** `image.encode()` bytes. `vm-validate`
re-checks embedded manifest fields/entry indices but does not hash. Deploy
tooling must separately compute `blake3(vm_validate::canonical_hash_parts(bytes))`
and supply it to `validate_manifest_for_program` to check digest equality. `ProofStatus` labels:
`Unproven` = nothing checked; `VerifiedSource` = Rattle checked MIR
contracts/proofs for this source, the VM refinement theorem does **not** cover
execution; `VerifiedRuntime` = both (not achievable in v1). A non-`Unproven`
manifest must also carry the axiom pin (`allowed_axiom_profile` +
`axiom_manifest_hash`) so a single helper `extern` axiom cannot void the
verdict's guarantees (`validation-and-manifest.md` §5).

---

## 11. Worked example — `fn add(a: u32, b: u32) -> u32 { a + b }`

MIR as the lowerer receives it (after specialization; no generics, no witness):

```text
fn add(id=1): generics {parameter_count=0, terms=[]}
  parameters = [u32, u32]          result = u32          variables = [u32]
  entry = Start
  body:
    statement 0: Assign(2, Binary(Add(Strict), u32, Copy(0), Copy(1)))
    statement 1: Return(Copy(2))
```

Locals: `0 = a`, `1 = b`, `2 = tmp` (all `u32`). `TYPES`: `[0] = Int u32`
(kind 2, flags 0, size 4, align 4). `CONSTS`/`STATICS`: empty.

### 11.1 Instruction by instruction

| Offset | Bytes | Length | Instruction | Stack after | Effect |
|---|---|---|---|---|---|
| 0 | `00 02 00 00 00 00` | 6 | `GET_LOCAL 0` (`0x0200`) | 1 | push `a` |
| 6 | `00 02 01 00 00 00` | 6 | `GET_LOCAL 1` (`0x0200`) | 2 | push `b` |
| 12 | `10 04 02 00` | 4 | `BINARY_ADD ty=U32(2), mode=Strict(0)` (`0x0410`) | 1 | pop b (top), pop a; push `a + b` (strict: overflow traps 207) |
| 16 | `01 02 02 00 00 00` | 6 | `SET_LOCAL 2` (`0x0201`) | 0 | store slot in `tmp` |
| 22 | `00 02 02 00 00 00` | 6 | `GET_LOCAL 2` (`0x0200`) | 1 | push `tmp` |
| 28 | `00 00` | 2 | `RETURN` (`0x0000`) | 0 | pop result, return |

`code_len = 30`. `max_stack = 2` (peak after `GET_LOCAL 1`). No branches, no
aggregates: `temp_bytes = 0`, `max_storage_depth = 0`.

### 11.2 `FUNCTIONS` section (76 bytes)

`count = 1`; `FunctionMeta` 36 bytes: `code_offset 0`, `code_len 30`,
`param_count 2`, `local_count 3`, `local_bytes 24`, `temp_bytes 0`,
`max_stack 2`, `max_storage_depth 0`, `return_ty 0`; locals (12 bytes each):
`(0, 8, 0)`, `(8, 8, 0)`, `(16, 8, 0)`.

### 11.3 Section sizes and offsets

| Section | Tag | Payload | Len | Offset | End |
|---|---|---|---|---|---|
| `FUNCTIONS` | 1 | count + header + 3 locals | 4+36+36 = 76 | 104 | 180 |
| `TYPES` | 2 | count + `Int u32` entry | 4+10 = 14 | 180 | 194 |
| `CONSTS` | 3 | count 0 | 4 | 196 (194→196 pad 2) | 200 |
| `STATICS` | 4 | count 0 | 4 | 200 | 204 |
| `CODE` | 5 | bytes of §11.1 | 30 | 204 | 234 |
| `SUBSET` | 6 | flags 0, pointer_bits 32, page_size 65536, reserved 0 | 16 | 236 (234→236 pad 2) | 252 |
| `EXPORTS` | 7 | count 1 + `{selector 0, func 0, flags 0}` | 4+12 = 16 | 252 | 268 |

Header 28 bytes; directory `4 + 7*10 = 74` bytes (28..102, padded to 104). File
length **268** bytes. `TYPES` entry bytes: `02 00 04 00 00 00 04 00 00 00`
(kind 2, flags 0, size 4, align 4). `SUBSET` bytes: `00000000 20000000
00000100 00000000` (LE `0, 32, 65536, 0`). `EXPORTS` bytes: `01 00 00 00`
(count 1) followed by three zero `u32` fields.

These exact numbers are pinned in `crates/rattle-mir-lower/src/example.rs`
(`example_container_layout`) and `src/layout.rs` tests, which also parse the
container with `vm_spec::bytecode::parse_container` and assert
`SubsetInfoV1::parse_valid`. (`docs/design/bytecode-v1.md` §9 has a related
`u64` example without the `tmp` local; this example is the `u32` one this
crate emits.)

The full kept-construct golden lowering matrix extending this worked example
lives in `crates/rattle-mir-lower/tests/golden_lowering_matrix.rs` (pinning
exact `ProgramImage`, canonical 7-section container bytes, repeated-lowering
determinism, input-order invariance, and exhaustive coverage of all 13 kept
statements, 18 kept rvalues, 8 unary ops, 25 binary ops, 3 modes, 8 allowlisted
host syscalls, 5 abort kinds, scalar/reference/resolved-term types, all 4
projections, all 7 `TypeKind`s including enum tag widths 0/1/2/4/8, and all 3
kept static constant forms) and
`crates/vm-conformance/tests/golden_lowering_matrix.rs` (running
`vm_interp::validate_bytecode`, `vm_interp::validate_bytecode_manifest_free`,
and `vm-interp` execution including traps and `TestSyscallHost` traces/logs).

---

## 12. Errors, diagnostics and open items

- `LowerError::Gate(GateFailure { reason, context })` — first rejection from
  the allowlist walk; `context` names the function, statement index/kind and
  rvalue/operand path. `LowerError::LimitExceeded(LimitViolation { what, found,
  max })` — counts, locals, `switch_key_bits`, `fixed_array_len`,
  `constant_depth`, `static_bytes`. `LowerError::Malformed(String)`
  — bad local index, bad `Exit` depth, header/limits mismatch, manifest field
  error. These are compile-time errors; `vm-validate` `ErrorCode`s on a
  produced container are lowerer bugs.
- CLI exit behaviour: tools surface `Display` of `LowerError` and exit non-zero
  (no partial `.rvm` written; write to a temp then rename).
- Open items:
  1. ~~Outer `encoding` decoder for `MirFile` (primary) / `Bodies` (fallback) and
     inner `mir::Pack` `Function`/`Declaration` decoder (spec §2)~~ — done in
     `src/decode.rs` (`decode_file_bytes`/`lower_file`);
  2. ~~layout re-implementation (§5) and the representability gate~~ — done in
     `src/lowerer.rs`;
  3. ~~host-ABI `SystemCall` emission (§7.2/§6.9)~~ — done in `src/lowerer.rs`
     (`report` uses (0, 0) zero topics; `rattle_*` names map 1:1 to `SYSCALL`
     1..=11);
  4. ~~`ConstValue` type inference restricted to `Assign` RHS (§7.2)~~ — done in
     `src/lowerer.rs`;
  5. pipeline input is **decided**: `rattle verdict --mir` (`MirFile`) primary;
     `rattle bodies` fallback only for non-generic programs. Record the source
     commit and encoding in the manifest's `rattle_commit`/`mir_encoding`.
