# Phase 0 MIR fixture

- `return42.bodies`: `rattle bodies` export for the tiny `return42` program,
  using the OpenRattle development revision header noted in
  `OPTIMIZATION-NOTES.md`. Outer container and inner MIR pack format notes and
  `mir_encoding = 1` are specified in `docs/design/lowering.md` §2.
- The hand-lowered bytecode fixture for the same function is
  `crates/rattle-near/tests/fixtures/return42.rvm`.
