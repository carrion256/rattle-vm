# vm-spec

Canonical, dependency-light specification for **rattle-vm v1** (the single
contract profile `rattle-vm-v1`). This crate is intentionally "dumb": constants,
enums and pure parsing/validation helpers consumed by `vm-validate`,
`vm-exec-core`, `vm-interp`, `vm-gas`, `vm-syscalls`, `vm-memory` and
`rattle-mir-lower`.

Modules:

| Module | Contents |
|---|---|
| `error` | `STATUS_OK`, `ErrorCode` (0 / 1xx..6xx), `as_u32`/`from_u32`/`Display` |
| `syscalls::v1` | Syscall IDs 1..=7 (`GAS_LEFT` .. `STORAGE_REMOVE`), names, arities |
| `opcodes` | `Opcode` (`u16`, prefixes 0x00xx..0x09xx), operand tag enums, `ArithType`, `ArithMode`, `AbortKind` |
| `limits` | `ResourceLimits` defaults tuned to NEAR (128 MiB max memory, 4 MiB wasm code, 1 MiB bytecode, 1 MiB stack, 32 MiB heap, 1024 frames, 4 KiB logical page, 64 KiB wasm page) |
| `manifest` | `ContractDeployManifestV1`, `ProofStatus`, `AxiomProfile` (+ pinned empty-axiom digest), canonical LE encode/decode |
| `bytecode` | Header (28 bytes), section directory, `SectionTag`, `SubsetInfoV1`, `TypeKind`, LE read helpers |

Authority: `docs/design/CONVENTIONS.md` and `docs/design/bytecode-v1.md` (the
instruction table and opcode enum must agree exactly). `#![no_std]`,
`#![forbid(unsafe_code)]`, no external dependencies.

References: `rattle: compiler/mir/src/{body,rvalue,operator,ty}.rt` for the MIR
surface; `ashen: crates/vm-spec/src/lib.rs` for naming/style parity (ashen is a
reference checkout, not vendored).
