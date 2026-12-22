# Phase 0 MIR fixture

- `return42.bodies`: `rattle bodies` export for the tiny `return42` program,
  header `rattle a557fe8609490d52 bodies` (OpenRattle development build).
  Its provenance differs from the `3237c149` baseline and remains an open Q6
  item; see `docs/research/phase0-results.md`. Outer container and inner MIR
  pack format notes and `mir_encoding = 1` are specified in
  `docs/design/lowering.md` §2.
- The hand-lowered bytecode fixture for the same function is
  `crates/rattle-near/tests/fixtures/return42.rvm`.
- Hashes: bodies `sha256:6597b454d510d330802f37862f535ee69a143b1089676f7926aeabed79cd18f6`;
  rvm `sha256:d063886d9eb9340385999f687f090748b4f3c943a9232836492e5a8bc7ae7e7f`.
