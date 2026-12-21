# vm-validate

Deploy-time structural validator for **rattle-vm v1**: `.rvm` containers and
`ContractDeployManifestV1` manifests. `no_std` + `alloc`, no `unsafe`, no
external dependencies (only `vm-spec` and `vm-types`). Not compiled into the
interpreter by default; runs in host deploy tooling (and may be compiled into a
wasm contract for a cheap on-chain structural re-check).

Design: `docs/design/validation-and-manifest.md`. Bytecode layout and opcodes:
`docs/design/bytecode-v1.md`, `crates/vm-spec/src/{bytecode,opcodes}.rs`.

## API

```rust
pub fn validate(bytes: &[u8]) -> Result<ValidatedProgram<'_>, ErrorCode>;
pub fn validate_with_limits(bytes: &[u8], limits: &ResourceLimits)
    -> Result<ValidatedProgram<'_>, ErrorCode>;

pub fn validate_manifest(manifest: &ContractDeployManifestV1,
                         bytecode_hash: &[u8; 32]) -> Result<(), ErrorCode>;
pub fn validate_manifest_for_program(manifest: &ContractDeployManifestV1,
                                     bytecode_hash: &[u8; 32],
                                     function_count: u32) -> Result<(), ErrorCode>;
pub fn validate_manifest_fields(manifest: &ContractDeployManifestV1)
    -> Result<(), ErrorCode>;

/// Canonical bytes a manifest's `bytecode_hash` commits to:
/// Prefix: header + 7-section directory (tags 1..=7), no MANIFEST section.
/// Payload: borrowed FUNCTIONS..SUBSET bytes from the input.
pub fn canonical_hash_parts(bytes: &[u8]) -> Result<([u8; CANONICAL_HASH_PREFIX_LEN], &[u8]), ErrorCode>;
```

The deploy tool hashes the prefix then the payload from
`canonical_hash_parts(&container)` with blake3 (this
crate has no hash dependency) and passes the digest to `validate_manifest`.
For an embedded `MANIFEST` section, `validate()` checks its structure, v1
fields (including the axiom-pinning coupling: `Unproven` carries no axiom pin,
`VerifiedSource` must name an `allowed_axiom_profile` and `axiom_manifest_hash`)
and that `entry_points` are valid `FUNCTIONS` indices; hash equality is the
caller's `validate_manifest` call.

`ValidatedProgram` carries the parsed view (header, section slices, `SUBSET`,
decoded `types`, `functions`, `constants`, `statics`, optional manifest).

## What it checks

See `docs/design/validation-and-manifest.md` §2 for the ordered list: container
size limit, header identity fields, canonical section directory (bounds,
alignment, zero padding, no trailing bytes, duplicate/missing sections),
`SUBSET` flags/pointer bits/page size, `TYPES` layout invariants, `CONSTS`
canonical values, `STATICS` canonical packing, `FUNCTIONS` frame invariants and
limits, full `CODE` decode (assigned opcodes, operand tags/indices, place
projections, syscall IDs, branch targets at instruction boundaries, terminator,
operand-stack dataflow, `max_stack`/`temp_bytes` coverage), embedded manifest.

It does **not** prove the bytecode came from MIR, verify proofs, or prove the
interpreter implements the semantics — see the design doc §3.

## Tests

Unit tests in `src/tests.rs` build tiny canonical containers by hand (`RETURN
CONST`, `add`, `ABORT`) and assert malformed cases produce the documented
`1xx` `ErrorCode`. Run with `cargo test -p vm-validate` once the workspace has
a toolchain.
