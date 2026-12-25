# Validation and the deploy manifest — rattle-vm v1

**Status:** design, matches `crates/vm-validate` and
`docs/design/CONVENTIONS.md` (frozen for v1). Authority for the container and
opcodes: `docs/design/bytecode-v1.md` + `crates/vm-spec/src/{bytecode,opcodes,limits,manifest,error}.rs`.
Authority for trust: `docs/design/trust-model.md`. Style parity:
`ashen: crates/vm-elf-validate/src/{lib,manifest}.rs` (reference checkout, not
vendored).

This document describes the two-layer validation model, exactly what deploy-time
validation checks and does not check, the manifest and its `proof_status`, where
the manifest is verified relative to on-chain install, canonical encoding, the
`1xx` error codes, and upgrade rules.

---

## 1. Two-layer validation model

```
Rattle source + AnTT proofs        (trusted frontend, unproven; proofs are about MIR)
        │  rattle verdict --mir (primary; rattle bodies fallback)
        ▼
MIR  ──► Layer 1: MIR subset gate (rattle-mir-lower, docs/design/mir-subset-v1.md)
        │            reject anything outside CONVENTIONS §5 with a named error
        ▼
.rvm bytecode  ──► Layer 2: deploy-time structural validation (vm-validate)
        │            re-check container/sections/opcodes/subsets/layouts/manifest
        ▼
manifest + bytecode ──► deploy tooling hashes canonical bytes (blake3), validates manifest
        │
        ▼
on-chain install (mandatory canonical hash/structure re-check) ──► interpreter executes
```

Layer 1 and layer 2 enforce the **same allowlist twice** (defense in depth,
`CONVENTIONS.md` §5: "Reject at deploy, never trust at runtime"):

- **Layer 1 — MIR subset gate** (`rattle-mir-lower`): walks lowered MIR and
  rejects every construct outside the v1 subset with a reason that names the
  construct. Full keep/reject table: `docs/design/mir-subset-v1.md`. This is
  the layer that can see MIR types, statements, rvalues, intrinsics and
  `FunctionRef` forms.
- **Layer 2 — structural validation of `.rvm` + manifest** (`vm-validate`):
  re-checks what is declared in the bytecode's sections and opcode stream so a
  buggy or hostile lowerer cannot smuggle an out-of-profile container past the
  interpreter. It sees only bytes: header, directory, `SUBSET` flags, `TYPES`
  layouts, `CONSTS` values, `STATICS` packing, `FUNCTIONS` frames, `CODE`
  instructions and the optional `MANIFEST` section.

`vm-validate` is `no_std` + `alloc` (`#![forbid(unsafe_code)]`), depends only on
`vm-spec` and `vm-types`, and is not compiled into the interpreter by default
(`CONVENTIONS.md` §11/§12).

---

## 2. Exactly what layer 2 checks

`vm_validate::validate(bytes) -> Result<ValidatedProgram<'_>, ErrorCode>` runs
these checks in this order, returning the first `1xx` code that fails:

| # | Check | Failure code |
|---|---|---|
| 1 | Container length `<= limits.max_bytecode_bytes` (default 1 MiB) | `MalformedContainer` (100) |
| 2 | Header (`vm_spec::bytecode::parse_header`): truncation, magic `RVM\x01`, `bytecode_version == 1`, `abi_version == 1`, `profile_id == "rattle-vm-v1"`, reserved `flags == 0` | 100 / `BadMagic` 101 / `UnsupportedBytecodeVersion` 102 / `UnsupportedAbi` 114 / `BadProfile` 103 |
| 3 | Section directory canonically packed (`parse_directory`): `count <= 8`, tags strictly increasing and known, offsets 4-aligned and equal to `align_up_4(end of previous)`, zero padding, sections in bounds, no trailing bytes. A duplicate known tag is pre-scanned (tags 1..=8) and reported as `DuplicateSection` before order checks collapse it into `BadSectionDirectory` | `DuplicateSection` 106 / `BadSectionDirectory` 104 / `MalformedContainer` 100 |
| 4 | Mandatory sections `FUNCTIONS(1) TYPES(2) CONSTS(3) STATICS(4) CODE(5) SUBSET(6) EXPORTS(7)` present; `MANIFEST(8)` optional and last | `MissingSection` 105 |
| 5 | `SUBSET` is exactly 16 bytes with `flags == 0`, `pointer_bits == 32`, `page_size == 65536`, `reserved == 0` (`SubsetInfoV1::parse_valid`; all subset flags — threads, atomics, floats, vectors, int128, bulk, mapping, system-call intrinsics, coroutines — are zero) | `SubsetViolation` 108 / `MalformedContainer` 100 |
| 6 | `TYPES` (`crates/vm-validate/src/types.rs`): kind byte known, flags valid (`Int` bit0 signed only; others zero), sizes/alignments per kind (`Unit` 0/1, `Bool` 1/1, `Ref` 4/4, `Int` size ∈ {1,2,4,8} and align == size), records: field `offset + field_size <= size` (trailing zero-sized field at `offset == size` valid), aligned to field align and non-overlapping (packed/unaligned records are rejected), no self-reference and children earlier in the table; enums: `tag_size ∈ {0,1,2,4,8}`, `tag_offset + tag_size <= size`, tagless enums require `tag_offset == 0`, at most one variant and discriminant 0, unique `u64` discriminants fitting `tag_size`, variant fields in bounds/non-overlapping/clear of the tag; arrays: `size == count * elem_stride` (u64, no overflow), stride `>=` element size and multiple of element align; `size % align == 0` for aggregates; `type_count <= limits.max_types`; no trailing bytes | `BadLayout` 109 |
| 7 | `CONSTS` (`tables.rs`): `const_count <= limits.max_constants`, type index valid and scalar (`Unit`/`Bool`/`Int`/`Ref`), value canonical (`Unit` 0, `Bool` 0/1, `Int` N bits `< 2^N`, `Ref <= u32::MAX`), no trailing bytes | `BadConstPool` 111 |
| 8 | `STATICS` (`tables.rs`): `static_count <= limits.max_statics`, align ∈ {1,2,4,8}, offset aligned to `align` and equal to `align_up(prev_end, align)` (canonical packing), `offset + size` no overflow and total area `<= limits.max_memory_bytes` (coarse ReadOnly budget; exact region placement is `vm-memory`'s), no trailing bytes | `BadStaticTable` 115 |
| 8a | Full layout capacity (`lib.rs`): `layout_fits_for(max(static.offset + static.size))`, static extent 0 when empty; checked reserved 64 KiB null wasm page + wasm-page-aligned ReadOnly + heap cap + storage-stack cap + stack cap ≤ `min(max_memory_bytes, 0x8000_0000)`; zero page size or overflow rejects, before layout-based allocation. The container is not mapped into guest memory, so its length is not part of the guest layout | `MalformedContainer` 100 |
| 9 | `FUNCTIONS` (`tables.rs`): `1 <= function_count <= limits.max_functions`, 36-byte headers, `code_len > 0`, contiguous code slices starting at 0 summing to `CODE` length, `param_count <= local_count`, `local_count <= limits.max_locals_per_function`, `max_stack <= limits.max_stack_slots_per_frame`, `max_storage_depth <= limits.max_storage_depth_per_frame`, `local_bytes`/`temp_bytes` multiples of 8, locales canonically packed (offset == running offset, size 8 for scalar/Unit or `align_up(TYPES[ty].size,8)` for aggregates, sum == `local_bytes`), `return_ty` valid, frame bytes `local_bytes + temp_bytes + 8*max_stack <= limits.max_stack_bytes`, aggregate-typed parameter locals transitively `Ref`-free, no trailing bytes | `BadFunctionTable` 110 |
| 10 | `CODE` (`crates/vm-validate/src/code.rs`), each function slice fully decoded: every opcode assigned by `Opcode::from_u16`; every inline operand decoded (operand tags, local/const/static/type/function/syscall IDs in range, `ABORT` kind 0..=4, arithmetic `ty`/`mode` valid, modes for ops without MIR `Mode` must be `Strict`, `UNARY_ABS` signed, casts both `Int`, `BIT_CAST` equal size, `CONSTRUCT`/`EXTRACT`/`VARIANT_OF`/`VARIANT_AT` layout-valid, `ALLOC_STORAGE` local `Ref`, place pointer operand `Ref`); reachable branch/switch/exit targets lie in `[0, code_len)` and at instruction starts; final instruction is a terminator (`RETURN`, `JUMP`, `EXIT`, `SWITCH`, `ABORT`, `UNREACHABLE`); typed-stack dataflow holds (no underflow; joins agree in depth and abstract slot types Unit/Bool/Int(width,signed)/Ref/Agg(type); scalar `Ref` cannot be used as an aggregate pointer; canonical Bool/Int constants and local stores are type-checked) and observed depth `<= max_stack`; `temp_bytes` covers the largest aggregate producer (`CONSTRUCT`, aggregate `EXTRACT`/`LOAD`, aggregate-returning `CALL`) | `BadOpcode` 107 / `BadCode` 116 / `BadBranchTarget` 112 / `BadFunctionTable` 110 |
| 10a | Mandatory `EXPORTS`: `parse_exports` framing exact (`u32 count` + `count * 12` bytes, `1 <= count <= max_exports`); selector ids strictly increasing and unique; `func_idx < function_count`; only `is_view`/`allow_deposit` flag bits, never both on one entry; every exported function's parameter locals and `return_ty` transitively `Ref`-free | `MalformedContainer` 100 (framing) / `BadFunctionTable` 110 (semantics) |
| 11 | Optional embedded `MANIFEST`: `ContractDeployManifestV1::decode_valid` (canonical LE layout, no trailing bytes), then manifest field rules (§5 below); its `entry_points` must equal the `EXPORTS` `func_idx` list (off-chain/registry mirror) | `BadManifest` 113 |

Notes:

- **Shape caps (§9):** before allocation/count-driven loops, reject record or
  enum-variant fields >1024 (`BadLayout` 109), parameters >1024
  (`BadFunctionTable` 110), a SWITCH over `MAX_SWITCH_ENTRIES_V1` 4096
  flattened entries or a function whose SWITCHes total more than
  `MAX_SWITCH_TOTAL_KEYS_V1` 1024 entries, and PlaceEnc projections >16
  (`BadCode` 116).

- **Typed-stack enforcement:** `vm-validate/src/code.rs` now propagates abstract
  slot types (Unit/Bool/Int(width,signed)/Ref/Agg(type)) over reachable code,
  checks returns/locals/calls/aggregate ops/arith/casts/SWITCH, requires joins
  to agree in depth and types, and rejects scalar-`Ref` flows into aggregate
  pointer positions (including after `BIT_CAST`). Constants are canonicalized
  at `CONSTS` parse and `SET_LOCAL` enforces the local's exact scalar/aggregate
  slot type. WithStorage LIFO/balance and branch targets for all decoded
  instructions (reachable or not) are also enforced; unreachable-target
  completeness beyond that remains the remaining validator gap.
- **Canonicality vs coverage.** The validator enforces `max_stack` and
  `temp_bytes` *cover* what the reachable code needs (`observed <= declared`).
  The bytecode doc describes them as the *least* sufficient value; the
  validator does not reject over-allocation, so a lowerer that computes the
  exact value passes either way. This is documented in the crate README and
  module docs.
- **Manifest hash is not checked here.** `validate()` has no blake3
  dependency; `validate_manifest` / `validate_manifest_for_program` take the
  digest from the deploy tooling (§6, §7).
- `canonical_hash_parts(bytes)` rejects inputs over the default
  `max_bytecode_bytes` (1 MiB) with `MalformedContainer` before parsing; it
  returns `(prefix, payload)` and blake3 is fed prefix then payload (written
  `blake3(canonical_hash_parts(X))` below). It reconstructs the seven-section
  canonical container from either the
  manifest-free seven-section or embedded eight-section shape (removing the
  optional embedded `MANIFEST` and its directory entry) and
  the embedded-manifest round-trip test asserts the canonical bytes equal the
  manifest-free base.
- `validate_with_limits(bytes, &limits)` runs the same checks against
  caller-supplied `ResourceLimits` (defaults in
  `crates/vm-spec/src/limits.rs`).

What the interpreter may then assume: indices, layouts, branch targets,
operand tags, stack discipline and `max_stack`/`temp_bytes` are valid
(`docs/design/bytecode-v1.md` §0). Dynamic checks (gas, memory
regions/permissions/alignment, arithmetic strict-mode traps, call depth, heap
exhaustion, syscall status) remain the interpreter's job.

---

## 3. What layer 2 does NOT check, and where attestation fits

| Question | Can layer 2 answer it? | Where it belongs |
|---|---|---|
| Did this bytecode come from MIR? | **No.** Any structurally valid `.rvm` passes, however it was produced. | The lowerer is trusted; the Phase 2 **lowering simulation** theorem (`docs/design/trust-model.md` §4.1) is the check. The manifest's `translator_version`/`rattle_commit`/`mir_encoding` record provenance but do not prove it. |
| Are the AnTT proofs real / is `proof_status` true? | **No.** `proof_status` is a self-declared label; the validator only rejects structurally impossible claims (`VerifiedRuntime` on v1) and malformed fields. | Attestation, outside the bytecode: someone runs Rattle at the named commit and records the verdict. No attestor exists in v1 (`docs/open-questions.md` Q5/Q10; `CONVENTIONS.md` §14). |
| Does the interpreter implement the bytecode semantics? | **No.** Validation says the container is well-formed, not that `vm-exec-core`/`vm-interp`/`vm-memory`/`vm-gas` execute it correctly, nor that the compiled wasm matches the Rust source. | The `IsRunByVm` refinement theorem + `progress` lemma and the explicit TCB (`docs/design/trust-model.md` §4/§5). |
| Do `gas-v1` numbers match the proved schedule? | **No.** Validation only checks ids; the JSON-vs-compiled-table equality is a conformance test (`docs/design/conformance.md` §(e)). | `vm-conformance` gas snapshot test. |
| Does the deployed NEAR contract execute the same way? | **No.** | NEAR protocol/Wasmtime/`finite-wasm` are in the residual TCB (`trust-model.md` §5). |

So the honest picture: layer 1 keeps out-of-subset MIR out of the pipeline;
layer 2 keeps malformed/out-of-profile containers out of the interpreter from
any producer; **neither** establishes that the running contract refines the
proved MIR. That bridge is owed (`IsRunByVm`, Phase 2) and, until then, the
honest label is **verified source, unverified runtime** only for attested
`VerifiedSource`; default `Unproven` is **unverified source, unverified runtime**
(`docs/design/trust-model.md` §6). Attestation is the human/process
step that turns "someone claims `VerifiedSource`" into "Rattle was run at
commit X on this source and accepted the proofs"; it sits *outside* both
validation layers and is not built in v1.

---

## 4. `vm-validate` API and `ValidatedProgram`

```rust
// crates/vm-validate/src/lib.rs
pub fn validate(bytes: &[u8]) -> Result<ValidatedProgram<'_>, ErrorCode>;
pub fn validate_with_limits(bytes: &[u8], limits: &ResourceLimits)
    -> Result<ValidatedProgram<'_>, ErrorCode>;

pub fn validate_manifest(manifest: &ContractDeployManifestV1,
                         bytecode_hash: &[u8; 32]) -> Result<(), ErrorCode>;
pub fn validate_manifest_for_program(manifest: &ContractDeployManifestV1,
                                     bytecode_hash: &[u8; 32],
                                     function_count: u32) -> Result<(), ErrorCode>;
pub fn validate_manifest_fields(manifest: &ContractDeployManifestV1) -> Result<(), ErrorCode>;

pub const CANONICAL_HASH_PREFIX_LEN: usize;
pub fn canonical_hash_parts(bytes: &[u8])
    -> Result<([u8; CANONICAL_HASH_PREFIX_LEN], &[u8]), ErrorCode>;
```

`ValidatedProgram<'a>` (lifetime tied to the input bytes; bytecode slices are
borrowed, tables decoded into owned `alloc` vectors):

| Field | Type | Meaning |
|---|---|---|
| `header` | `BytecodeHeader` | Parsed/validated 28-byte header |
| `section_entries` | `Vec<SectionEntry>` | Canonical directory |
| `functions_bytes`, `types_bytes`, `consts_bytes`, `statics_bytes`, `code_bytes`, `exports_bytes` | `&'a [u8]` | Raw section payloads |
| `exports` | `Vec<ExportEntry>` | Validated mandatory `EXPORTS` table `(selector_id, func_idx, flags)` |
| `subset` | `SubsetInfoV1` | Validated `SUBSET` (flags 0, ptr 32, page 65536) |
| `manifest_bytes` / `manifest` | `Option<&'a [u8]>` / `Option<ContractDeployManifestV1>` | Embedded manifest (structure/labels/entry-point ranges checked; hash by caller) |
| `type_count`, `const_count`, `static_count`, `function_count` | `u32` | Table sizes |
| `types` | `Vec<TypeMeta>` | Decoded `TYPES` (kind, flags, size, align, `TypeLayout::{Scalar,Record,Enum,Array}`) |
| `functions` | `Vec<FunctionMeta>` | Decoded function headers + `locals: Vec<LocalMeta>` |
| `constants` | `Vec<ConstMeta>` | `(ty, value)` |
| `statics` | `Vec<StaticMeta>` | `(align, offset, size, data_offset)` |

Helpers: `function(i)`, `function_code(i)`, `type_of(i)`, `constant(i)`,
`static_of(i)`, `exports()`, `exported_function_indices()`, `entry_points()`
(validated manifest mirror), `check_manifest(manifest, hash)`.

---

## 5. Manifest v1: fields, little-endian encoding, `proof_status`

`ContractDeployManifestV1` lives in `crates/vm-spec/src/manifest.rs`
(`CONVENTIONS.md` §10). Mirrors `ashen: crates/vm-elf-validate/src/manifest.rs`
but with the fields below and **little-endian** encoding (ashen's `NSDM` is
big-endian; intentionally not mirrored, `CONVENTIONS.md` §14).

| # | Field | Type | Rule (v1) |
|---|---|---|---|
| 1 | `schema_version` | `u16` | `MANIFEST_SCHEMA_VERSION_V1` = 2 |
| 2 | `abi_version` | `u16` | `CONTRACT_ABI_VERSION_V1` = 1 |
| 3 | `mir_encoding` | `u16` | Rattle MIR pack encoding version; `vm-validate` requires non-zero (0 is the unset default; Q6 pins the value per Rattle commit) |
| 4 | `translator_version` | `u16` | `1..=TRANSLATOR_VERSION_V1` (currently 1); equality reserved for future runtime-verification claims |
| 5 | `proof_status` | `u8` | 0=`Unproven`, 1=`VerifiedSource`, 2=`VerifiedRuntime` |
| 6 | `allowed_axiom_profile` | `u8` | 0=`Unspecified`, 1=`Empty`, 2=`SyscallsV1Pure`, 3=`SyscallsV1` (axiom pin, below) |
| 7 | reserved | 2 bytes | must be zero |
| 8 | `profile_id` | `u16` len + UTF-8 | must be `"rattle-vm-v1"`; max 64 bytes |
| 9 | `gas_schedule_id` | `u16` len + UTF-8 | must be `"gas-v1"`; max 32 bytes |
| 10 | `rattle_commit` | `u16` len + UTF-8 | exactly 40 ASCII hex chars (Rattle compiler commit that produced the MIR) |
| 11 | `bytecode_hash` | 32 bytes | blake3 digest of canonical container without `MANIFEST` (§7) |
| 12 | `axiom_manifest_hash` | 32 bytes | blake3 of canonical sorted `NAME.verdict.axioms`; all-zero for `Unproven`; `Empty` must equal the pinned empty-list digest |
| 13 | `mir_hash` | 32 bytes | blake3 digest of the attested canonical MIR pack/spec; all-zero for `Unproven`, non-zero for `VerifiedSource`/`VerifiedRuntime` |
| 14 | `entry_points` | `u32` count + `count * u32` | off-chain/registry **mirror** of `.rvm` `EXPORTS` function indices; count `<= 4096`; strictly increasing and unique; each `< function_count`; must equal the `EXPORTS` `func_idx` list or validation fails `BadManifest` |

Encoding (all little-endian, no trailing bytes; `encode` validates fields
first; `decode` checks structure/lengths/UTF-8 and `decode_valid` also checks
v1 constants — all failures `BadManifest` 113):

```
u16 schema_version | u16 abi_version | u16 mir_encoding | u16 translator_version
u8 proof_status | u8 allowed_axiom_profile | 2 zero bytes
u16 profile_len + profile_id | u16 gas_len + gas_schedule_id | u16 commit_len + rattle_commit
bytecode_hash[32] | axiom_manifest_hash[32] | mir_hash[32]
u32 entry_count | entry_count * u32 entry_point
```

### `proof_status` semantics (`trust-model.md` §6, `CONVENTIONS.md` §10)

- **`Unproven` (0)** — nothing checked. **Deployment-policy default without attestation.** Helpers can explicitly
  encode `VerifiedSource`; those helpers do not attest a verdict.
- **`VerifiedSource` (1)** — Rattle's frontend/AnTT checked MIR contracts and
  proofs for this source. It says nothing about the VM run: the refinement
  theorem is not proved, so execution remains unverified. It is
  only as good as the attestation that proofs were actually checked and the
  `rattle_commit` is real. `vm-validate` accepts it structurally.
- **`VerifiedRuntime` (2)** — `VerifiedSource` **and** the VM refinement
  theorem (`IsRunByVm` including `progress`) covers this bytecode/profile/gas
  version, with a published TCB. **Not achievable in v1**: `vm-validate`
  rejects it (`BadManifest`) so no v1 artifact can claim it. No Phase 1/2
  artifact may claim it.

### Axiom pinning (`allowed_axiom_profile`, `axiom_manifest_hash`)

Rattle's threat model makes every `extern`/foreign declaration an unchecked
axiom recorded in `NAME.verdict.axioms`; a single false axiom voids all
guarantees, including memory safety. Because a helper axiom can discharge any
obligation, `proof_status: VerifiedSource` alone is gameable; the manifest pins
the axiom boundary:

| Profile | Value | Allowed axiom list |
|---|---|---|
| `Unspecified` | 0 | none — only valid with `Unproven` |
| `Empty` | 1 | empty list (no `extern`/foreign axioms); digest must equal `vm_spec::manifest::AXIOM_MANIFEST_EMPTY_HASH_V1` |
| `SyscallsV1Pure` | 2 | only the v1 read-only syscall axioms (`gas_left`, `read_context`, `storage_read`, `storage_scan_range`, `emit_log`); `report` is an intrinsic, not an axiom |
| `SyscallsV1` | 3 | any subset of the eight v1 syscall axioms |

Canonical axiom manifest bytes: each axiom's canonical UTF-8 declaration
followed by `\n`, sorted bytewise ascending; the digest is blake3 over those
bytes (deploy tooling computes it; `vm-spec` has no hash dependency). The empty
list encodes to zero bytes, digest
`af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262`.

Rules enforced by `vm-spec::manifest::validate` (and therefore `vm-validate`):

- `Unproven`: `allowed_axiom_profile == Unspecified`, `axiom_manifest_hash`
  and `mir_hash` all-zero.
- `VerifiedSource`/`VerifiedRuntime`: profile != `Unspecified`, both
  `axiom_manifest_hash` and `mir_hash` non-zero, and if profile is `Empty` the
  axiom digest must equal the pinned empty-list digest (`vm-validate` still
  rejects `VerifiedRuntime`).

What the data does **not** prove: whether the attested digest/profile match the
real Rattle verdict. That is the attestation process's job (Q5/Q10): the attestor
runs `rattle` at `rattle_commit` and records the sorted axiom list so anyone
can recompute the hash and re-check the profile off-chain. A `syscalls-v1-pure`
or `empty` profile is the right policy for safety-critical predicates.

For attested `VerifiedSource` only: **verified source, unverified runtime**;
for default `Unproven`: **unverified source, unverified runtime**
(`docs/design/trust-model.md` §6).

---

## 6. Where the manifest is verified relative to on-chain install

Default (Q5/Q10, `CONVENTIONS.md` §14):

1. **Off-chain deploy tooling** runs the pipeline: `rattle-mir-lower` → `.rvm`
   → `vm-validate::validate(&rvm)` → compute
   `hash = blake3(prefix || payload of canonical_hash_parts(&rvm))` → build manifest →
   `vm-validate::validate_manifest_for_program(&manifest, &hash, fn_count)`.
   `crates/rattle-deploy` provides this pipeline
   (`canonical_bytecode_hash`, `generate_manifest`, `verify_artifact`) plus
   deterministic `render_attestation_dossier`, and builds the `rattle-deploy`
   CLI (`hash`, `manifest`, `verify`, `dossier`, explicit flags without JSON);
   the validator remains a library in the deploy tool.
2. **On-chain install** (`__vm_install` / `__vm_validate`) runs the **same
   canonical validator** on a manifest-free seven-section `.rvm`:
   `vm-interp` depends on `vm-validate` and re-exports
   `validate_bytecode_manifest_free` (`validate_manifest_free`, which rejects
   an embedded `MANIFEST` before hashing/storage; plain `validate` is for
   off-chain/embedded inspection). Install performs the full container/opcode/
   EXPORTS validation once before storing `(bytecode, manifest)` under the
   domain-separated control prefix (`0x00 || program_id || key`) and checking
   `blake3(vm_validate::canonical_hash_parts(bytecode)) == manifest.bytecode_hash`.
   Rejecting embedded manifests prevents the embedded/external split-brain and
   manifest front-running: the mandatory hashed `EXPORTS` table, not the
   manifest, defines selectors at runtime.
   Zero per-step cost in `step()`; the interpreter need not trust an off-chain
   validator for State/Global modes (data-section mode validates at build time).
   Mid-instruction branch/operand-stack gadgets in unvalidated bytes are
   therefore unreachable for installed programs; the interpreter is still
   hardened against arbitrary input bytes.
3. **No attestor in v1.** `proof_status` defaults to `Unproven`;
   `VerifiedSource` needs an attestation process that is not built. The
   on-chain check cannot validate `proof_status` truth — only its encoding and
   the structural rules above.

Open until the Phase 1 deploy flow is exercised: who attests `VerifiedSource`
(Q5/Q10) and the exact on-chain gas/bytecode-size cost of compiling the full
validator into `__vm_install` (it is `#![no_std]` + `alloc`, so it links into the
same artifact; size budget measured in Phase 0).

---

## 7. Canonical encoding rules and `bytecode_hash`

Container canonicality (enforced by `vm-spec::bytecode::parse_directory`,
re-checked by `vm-validate`):

- header 28 bytes; directory at 28: `u32 count`, then `count * 10` bytes
  `(tag u16, offset u32, len u32)` at offset 32;
- sections in strictly increasing tag order (the canonical order of
  `SectionTag`); `MANIFEST` last if present;
- first section offset `align_up_4(32 + 10*count)`; each next offset
  `align_up_4(previous_offset + previous_len)`; offsets 4-byte aligned; padding
  bytes zero; `offset + len <= file_len`; no trailing bytes after the last
  section;
- within sections: `FUNCTIONS` locals packed contiguously, `STATICS` offsets
  `align_up(prev_end, align)`, `TYPES`/`CONSTS` counts exact with no trailing
  bytes; manifest encoding canonical LE with no trailing bytes.

**`bytecode_hash`** is the 32-byte blake3 digest of the canonical `.rvm`
container **without its optional `MANIFEST` section** (`crates/vm-spec/src/manifest.rs`):
header + a 7-entry directory for tags 1..=7 (`FUNCTIONS..EXPORTS`) + their
payloads, canonically packed and truncated at the end of `EXPORTS`. This avoids
a self-referential hash when the manifest is embedded. Because a container with
an embedded `MANIFEST` has an 8-entry directory and therefore different section
offsets, the hashable bytes are *reconstructed*, not simply truncated:
`vm_validate::canonical_hash_parts(bytes)` returns exactly those bytes as
`(prefix, payload)` for
either an embedded or external manifest container. `vm-validate` has no blake3
dependency: the deploy tooling hashes the returned bytes and passes the digest
to `validate_manifest` (where equality with `manifest.bytecode_hash` is
checked). The manifest content is otherwise canonical: fixed field order,
little-endian integers, `u16`-length-prefixed UTF-8 strings, zero reserved
bytes, no trailing bytes.

---

## 8. `1xx` error codes (validation) and exit/abort codes

`crates/vm-spec/src/error.rs` (frozen once assigned; new codes take the next
free number; `CONVENTIONS.md` §8):

| Code | Name | Used for (layer 2) |
|---|---|---|
| 100 | `MalformedContainer` | truncated container, header reserved flags, bytecode size over limit, generic structural failure |
| 101 | `BadMagic` | header magic != `RVM\x01` |
| 102 | `UnsupportedBytecodeVersion` | `bytecode_version != 1` |
| 103 | `BadProfile` | header `profile_id != "rattle-vm-v1"` |
| 104 | `BadSectionDirectory` | directory not canonical / unknown tag / bounds |
| 105 | `MissingSection` | mandatory section absent |
| 106 | `DuplicateSection` | a section tag appears twice |
| 107 | `BadOpcode` | unassigned opcode or invalid inline operand/index |
| 108 | `SubsetViolation` | `SUBSET` flags/pointer bits/page size/reserved not v1 |
| 109 | `BadLayout` | `TYPES` malformed/inconsistent or over `max_types` |
| 110 | `BadFunctionTable` | `FUNCTIONS` malformed, frame/stack/temp limits fail |
| 111 | `BadConstPool` | `CONSTS` malformed/non-canonical |
| 112 | `BadBranchTarget` | branch/switch/exit target out of range or not an instruction start |
| 113 | `BadManifest` | embedded/external manifest malformed or v1 rules fail |
| 114 | `UnsupportedAbi` | header `abi_version != 1` |
| 115 | `BadStaticTable` | `STATICS` malformed / non-canonical packing / bounds |
| 116 | `BadCode` | code decode failure (truncated instruction, bad operand tag, non-terminator, stack underflow/join mismatch) |

Exit/abort codes, for completeness (full list in `vm-spec/src/error.rs`; this is
the same table as `docs/design/bytecode-v1.md` §11):

- `0` `STATUS_OK` / `ErrorCode::Ok` — success (host sees return bytes).
- `2xx` traps/aborts — `StackOverflow` 200, `HeapOverflow` 201, `TypeOverflow`
  202, `TableOverflow` 203, `UserAbort` 204, `Unreachable` 205,
  `DivisionByZero` 206, `Overflow` 207, `ShiftOutOfRange` 208,
  `InvalidOperand` 209, `MissingReturn` 210. MIR `AbortKind` maps to
  204/200/201/202/203 (`crates/vm-spec/src/opcodes.rs` `AbortKind::trap_code`).
- `3xx` memory faults — `OutOfRegion` 300, `UnalignedAccess` 301,
  `BadAddress` 302, `OutOfBounds` 303, `AccessViolation` 304.
- `4xx` gas — `OutOfGas` 400, `GasScheduleMismatch` 401, `GasOverflow` 402.
- `5xx` syscall faults — `IllegalSyscall` 500, `BadSyscallArgument` 501,
  `HostError` 502.
- `6xx` host/runtime — `ContextFault` 600, `StorageFault` 601,
  `InternalError` 602, `UnsupportedHostOperation` 603.

A trap/abort terminates the contract call; the NEAR host reverts atomically
(`CONVENTIONS.md` §3). `OutOfGas` is the refinement theorem's killed-run
escape; a separate `progress` lemma is owed (`trust-model.md` §4.3).

---

## 9. Limits

Every validated container passes `ResourceLimits::layout_fits_for` after
bounded static parsing (§2): reserved null wasm page (64 KiB) + aligned
ReadOnly + maximum Heap + maximum StorageStack + maximum Stack must fit
`min(max_memory_bytes, MAX_GUEST_ADDRESSABLE_BYTES_V1 = 0x8000_0000)`, else
`MalformedContainer` (100). The first 64 KiB is unmapped; the maximum addressable
guest byte is `0x7FFF_FFFF`. The separate `max_bytecode_bytes` check remains in
force.

Fixed shape caps in `crates/vm-spec/src/limits.rs` (security-review J.5)
are enforced by both validator and runtime decoders **before the associated
allocation or count-driven loop**, including before remaining-byte checks:

| Constant | Value | Rejection |
|---|---|---|
| `MAX_SWITCH_ENTRIES_V1` | 4096 flattened `(key, target)` entries per `SWITCH` | `BadCode` 116 |
| `MAX_SWITCH_TOTAL_KEYS_V1` | 1024 flattened `(key, target)` entries across all `SWITCH`es in one function | `BadCode` 116 |
| `MAX_TYPE_DEPTH_V1` | 64 nested by-value `TYPES` children (records/enums/arrays) | `BadLayout` 109 |
| `MAX_PROJECTIONS_PER_PLACE_V1` | 16 | `BadCode` 116 |
| `MAX_FIELDS_PER_TYPE_V1` | 1024 per record or enum-variant field list | `BadLayout` 109 |
| `MAX_PARAMS_PER_FUNCTION_V1` | 1024 | `BadFunctionTable` 110 |

These are fixed v1 caps, independent of caller-supplied `ResourceLimits`.
Exact-cap valid containers and cap+1 rejections are covered by
`vm-validate/src/tests.rs::shape_caps_*`; runtime checks have corresponding
tests in `vm-exec-core/src/{decode,program}.rs`.

`crates/vm-spec/src/limits.rs::ResourceLimits::default_limits()` (NEAR 4 MiB
wasm code, 64 MiB initial / 128 MiB max memory ceiling; defaults tuned with
headroom): `max_memory_bytes` 64 MiB, `max_bytecode_bytes` 1 MiB,
`max_stack_bytes` 1 MiB, `max_heap_bytes` 32 MiB, `max_storage_bytes` 1 MiB,
`max_frames` 1024, `max_types` 65536, `max_functions` 4096, `max_constants`
65536, `max_statics` 4096, `max_locals_per_function` 4096,
`max_stack_slots_per_frame` 16384, `max_storage_depth_per_frame` 64, logical
page 4096, wasm page 65536, `max_log_bytes_per_call` 64 KiB,
`max_storage_key_bytes` 1024, `max_storage_value_bytes` 64 KiB,
`max_storage_io_bytes_per_call` 2 MiB (below NEAR protocol 88's 4 MB receipt
proof limit), `max_exports` 256. Changing a default is consensus-affecting once
contracts are deployed (`limits.rs`). The validator
takes limits as a parameter so a host adapter can tighten them; the default
`validate()` uses the v1 defaults.

---

## 10. Upgrade and version-pinning rules

- **Profile / bytecode / ABI / manifest schema** are frozen ids:
  `PROFILE_ID_V1 = "rattle-vm-v1"`, `BYTECODE_VERSION_V1 = 1`,
  `CONTRACT_ABI_VERSION_V1 = 1`, `MANIFEST_SCHEMA_VERSION_V1 = 2` (mir_hash field added). A change to
  header/container/opcode shape bumps `BYTECODE_VERSION_V1` (and profile when
  semantics change); opcode numbers are never reused (`CONVENTIONS.md` §6).
- **`gas_schedule_id`** is pinned in the manifest and checked by validation;
  `gas-v1` numbers are the ones the theorem refers to. Never edit a deployed
  schedule: a new schedule gets a new id (`gas-v2`, …) and a new compiled table
  in `vm-gas`; the conformance gas snapshot test pins JSON == compiled tables.
- **`translator_version`** is bumped on any determinism-affecting change to
  `rattle-mir-lower` (new opcode emission, different ordering, different
  constant canonicalization). Existing deployed manifests keep their version;
  a new lowerer build emits the new value.
- **`mir_encoding`** pins the Rattle MIR pack format (Q6: `mir_encoding = 1` for
  commit `3237c149`, bump on any change); `rattle_commit` records the 40-hex
  Rattle commit the MIR came from. A different Rattle commit or pack format
  means a new manifest field value, not a silent re-interpretation.
- **Old interpreter versions must keep old schedules.** The interpreter binary
  is versioned by profile/abi/gas schedule; an old interpreter that deploys
  `gas-v1` programs must continue to carry the `gas-v1` tables (compiled-in
  `const` tables per schedule id). A contract's stored `(bytecode, manifest)`
  is bound to the interpreter build's profile id and schedule id; installing
  bytecode whose manifest ids do not match the running interpreter must be
  rejected by the deploy/install check (`BadProfile`/`BadManifest`/
  `GasScheduleMismatch` on execution if mismatched). Q4 (mapping abstract
  cycles to NEAR wasm gas) is open: the conversion layer may change with NEAR
  protocol releases, while the contract-visible `gas-v1` schedule and its
  executable results must not.
- **Bytecode hash commitments** make the installed bytes identifiable.
  State-mode control keys are **write-once content-addressed** under
  `0x00 || bytecode_hash || ...`: installing a program never overwrites an
  existing record; re-installing identical bytes+manifest is an idempotent
  no-op, and any differing bytes/manifest for an existing `bytecode_hash` is
  rejected (`705 InstallRejected`). A new program is a new hash/prefix, not an
  in-place upgrade. On a single-program contract, install requires
  `predecessor_account_id == current_account_id` (multi-tenant registries
  must apply their own owner/deposit policy in §2.3). No upgrade authority or
  registry in v1.

---

## 11. Known gaps / follow-ups

- Entry ordering/uniqueness is enforced by `manifest::validate`, including
  `decode_valid` and both embedded/external validation paths; program-specific
  bounds are checked separately. Duplicate/unsorted negative tests cover these
  paths (`vm-spec/src/manifest.rs`, `vm-validate/src/tests.rs`).
- Hash equality for an embedded manifest is checked only through
  `validate_manifest` (caller supplies the blake3 digest); `validate()`
  deliberately has no hash dependency.
- `max_stack` / `temp_bytes` canonical minimality is not enforced (coverage
  only; see §2 notes).
- After the coarse `STATICS` bound, the complete aligned four-region capacity
  check is enforced by `layout_fits_for` (§2, §9; security-review J.4).
- Fuzzing the validator against mutated valid bytecode (no panics, no
  acceptance of out-of-subset bytecode) is planned in `vm-conformance`/
  tooling per `docs/roadmap.md` Phase 1; the unit tests here cover hand-built
  valid and malformed cases.

---

## Evidence map

- Container/header/directory: `crates/vm-spec/src/bytecode.rs`,
  `docs/design/bytecode-v1.md` §3.
- Opcodes/encodings: `crates/vm-spec/src/opcodes.rs`,
  `docs/design/bytecode-v1.md` §5.
- Error codes: `crates/vm-spec/src/error.rs`, `CONVENTIONS.md` §8.
- Limits: `crates/vm-spec/src/limits.rs`.
- Manifest: `crates/vm-spec/src/manifest.rs`, `CONVENTIONS.md` §10,
  `ashen: crates/vm-elf-validate/src/manifest.rs` (shape parity, big-endian
  noted).
- Trust/refinement: `docs/design/trust-model.md` §4–§6,
  `rattle: compiler/backend/refinement/README.md`,
  `rattle: compiler/interpreter/README.md`.
- Q5/Q10/Q3/Q6: `docs/open-questions.md`, `CONVENTIONS.md` §14.
- Implementation: `crates/vm-validate/src/{lib,types,tables,code,manifest_check,view}.rs`.
