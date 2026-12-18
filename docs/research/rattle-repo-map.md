# Rattle repo map — where the authority lives

Repo: `https://github.com/anthropics/rattle` · inspected commit: initial public
commit `3237c149` · shallow clone kept at
`~/.hermes/profiles/mnemosyne/cache/scratch/rattle` (local only).

**Status warnings, verbatim from `README.md`:** "Research preview. Not maintained
and not accepting contributions." and "Rattle is not security audited, so it should
not be used for deployment or verification of untrusted or malicious code."

| Question | File |
|---|---|
| Status, goals, threat model summary | `README.md`, `rattle/docs/THREAT_MODEL.md` |
| MIR semantics (fully defined; target-parameterised) | `rattle/logic/semantics/README.md`, `rattle/logic/semantics/denotation/src/*.antt` |
| Target fields: pointer size (`bits32`/`bits64`), alignment, endianness, `max_atomic_size`, `page_size`, `has_system_calls`, `has_mapping`, `has_threads`, `has_thread_locals` | `rattle/logic/semantics/language/src/Target.antt` |
| MIR statement list (17 variants) | `rattle/compiler/mir/src/body.rt` (`enum Statement`) |
| MIR rvalue forms (~28) | `rattle/compiler/mir/src/rvalue.rt` (`enum Rvalue`, `Projection`, `Operand`, `FunctionRef`, `GenericArg`) |
| Operators / modes / intrinsics | `rattle/compiler/mir/src/operator.rt` (`Mode`, `UnaryOp`, `BinaryOp`, `Intrinsic`) |
| Type forms (`Ty`) | `rattle/compiler/mir/src/ty.rt` |
| Backend theorem to mirror | `rattle/compiler/backend/refinement/README.md` — "every fair run of the executable corresponds to a fair run of its MIR, unless the process is killed" (`IsCompiledFrom`, `linux/specs/Executable.antt`) |
| Backend pipeline and proved specializer | `rattle/compiler/backend/README.md`; `compiler/backend/passes/quick-specialize/` |
| Reference MIR interpreter (`rattle interpret --seed`) — ~9.5k lines Rattle | `rattle/compiler/interpreter/` (README: proved safe, **not proved to agree with the semantics**; its `src/` folders mirror the semantics' libraries) |
| CLI commands (`bodies` writes MIR, `export`, `object`, `link`, `interpret`, `build`, `expand`) and interpret limits (`--seed`, `--max-interpreted-steps`, …) | `rattle/compiler/cli/src/arguments.rt` |
| Frontend target hard-coding — only `BuildTarget::X64Linux` | `rattle/compiler/resolve/src/collect/options.rt` |
| `usize` is 32-bit unless `#![targets("x86_64-linux")]` | `rattle/docs/GUIDE.md` |
| Heap allocator built on `map_pages` (mmap) | `rattle/library/heap/src/alloc.rt`; bump/arena alternatives in `rattle/library/bump`, `rattle/library/arena` |
| Verified-compiler example (spec = interpreter; "twin" pattern) | `rattle/examples/exprc/README.md` |
| Build requirements: x86-64 Linux (AVX2), 16 GiB RAM, ~10 GB disk, 4–6 h build; 32 GiB RAM to build the compiler itself | `README.md` |

## The one-line summary of the trust boundary

`rattle/docs/THREAT_MODEL.md` — "What is trusted": AnTT kernel/elaborator/cache,
the frontend (source→MIR), the definitions (MIR semantics, program logic, theorem
statements, stdlib contracts), the x86/Linux model, the driver, the `rattle`
executable's bootstrap, and the build. A verified build guarantees (for a verified
x86 executable) no undefined behavior, `main`'s contract, and termination if
`main` is total. Everything a new backend must re-prove is listed in
`compiler/backend/refinement/README.md`.
