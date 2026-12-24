# rattle-mir-lower

The MIR → `.rvm` lowerer for **rattle-vm v1**: the subset gate, the layout and
metadata structures, and the little-endian container/instruction encoders.
A **std** crate (CONVENTIONS §12), `#![forbid(unsafe_code)]`, dependencies only
`vm-spec` + `vm-types`.

Authority: `docs/design/mir-subset-v1.md` (keep/reject table),
`docs/design/lowering.md` (pipeline and per-statement lowering),
`docs/design/CONVENTIONS.md` §5/§6/§10, `docs/design/bytecode-v1.md`
(container + instruction encodings).

## What is real today

| Module | Contents | Status |
|---|---|---|
| `gate` | `GateDecision`, `RejectionReason` (30 categories), `SubsetProfile` + `SUBSET_V1` allowlists, descriptor `MirKind::accepts` / `accepts_v1`, closed host-ABI `HOST_SYSCALL_ALLOWLIST` | real, exhaustive tests |
| `mir` | hand-written mirror of Rattle MIR (`Statement` 17, `Rvalue` 28, `UnaryOp` 12, `BinaryOp` 28, `WideOp` 5, `BulkOp` 4, `Mode` 4, `Intrinsic` 28, `Ty` 10, `IntTy` 10, `Term` 11, `Constant` 6, `Declaration` 4, `Entry` 2, `AbortKind` 5, …), `MirProgram` | real, no Rattle dependency |
| `check` | `gate_program` walk over a `MirProgram` (contextual generic-term resolution, canonical scalar/signed keys, recursive constant/Repeat bounds), `validate_limits` (locals ≤ 4096, counts) | real, tested |
| `layout` | `TypeLayout`/`TypeDetail`, `FunctionMeta`, `LocalLayout`, `ConstEntry`, `StaticEntry`, `ProgramImage` + section encoders | real, tested against `vm_spec::bytecode::parse_container` |
| `encode` | LE writers for header (28 bytes), directory, `OperandRef` (5), `PlaceEnc` (11 + projections), instructions (all `0x00xx`–`0x08xx` encodings) | real, tested |
| `deploy` | manifest helpers (`CONVENTIONS` §10): `build_manifest` (incl. axiom pin args), `proof_status_for_verdict`, `set_bytecode_hash` | real, tested |
| `example` | `fn add(a: u32, b: u32) -> u32 { a + b }`: `MirProgram`, `ProgramImage`, canonical 268-byte container | real, tested |
| `lowerer` | `lower(program)`: monomorphic type resolution, Rattle layout resolution + representability gate, `TYPES`/`CONSTS`/`STATICS`/`CODE`/`EXPORTS` emission, entry points | real, tested (exhaustive kept-construct golden lowering matrix in `tests/golden_lowering_matrix.rs`; validated and executed in `crates/vm-conformance/tests/golden_lowering_matrix.rs` and `crates/rattle-deploy/tests/lowering_validation.rs`) |
| `decode` | Packed Rattle `MirFile`/`bodies` outer encoding + inner `mir::Pack` decoder (`decode_file_bytes`, `decode_mir_bytes`, `decode_bodies_bytes`) | real, tested on the Phase-0 `bodies` fixture and a synthetic `MirFile` |

`lower(program)` runs `validate_target_profile`, `validate_limits` and
`gate_program`, then resolves layouts and emits the whole container plus manifest
metadata. `lower_file(bytes)` decodes packed `MirFile`/`bodies` bytes and runs
the same lowering pipeline; the real Oracle sweep still needs an x86-64-built
`rattle` binary.

## Trust boundary

The lowerer is trusted to emit only well-formed bytecode. `vm-validate`
re-checks the same allowlist and every layout invariant at deploy time on the
`.rvm` container (defense in depth, CONVENTIONS §5). `vm-spec` owns every number
used here; `fn lower` itself is not trusted until the lowering refinement
theorem exists.

## Evidence (checkouts are not vendored)

- `rattle: compiler/mir/src/{body,rvalue,operator,ty,item,constant}.rt` — the
  MIR variant sets and counts.
- `rattle: logic/semantics/language/src/Target.antt` — `is_report`,
  `has_intrinsic` (the v1 target sets `has_system_calls = true` and the gate
  applies the closed §6.9 host-ABI name allowlist);
  `Layout.antt`, `Layout/{Scalars,Shapes,Rules}.antt` — layout rules.
- `rattle: compiler/backend/passes/quick-specialize/README.md`,
  `compiler/cli/rattle/src/proved.rt`, `compiler/cli/rattle/src/bodies.rt`,
  `compiler/cli/src/exports.rt` — what `rattle verdict --mir` (`MirFile`,
  primary) and the non-generic `rattle bodies` fallback write, and what the
  specializer leaves.
- `ashen: crates/vm-spec/src/lib.rs` — naming/style parity.
