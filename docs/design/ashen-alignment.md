# ashen alignment — what we borrowed, what we deliberately did not

> **Status:** design. `ashen` is the user's own RV64 contract VM, a reference
> checkout (not vendored in this repo); cite it as `ashen: crates/...`.
> `rattle-vm` is a **different target** (Rattle MIR subset → wasm32 bytecode)
> that borrows ashen's *architecture and conventions*, not its ISA, binaries, or
> runtime tiers. Sources: `ashen: crates/vm-spec/src/lib.rs`,
> `ashen: crates/vm-gas/src/lib.rs`, `ashen: crates/vm-syscalls/src/lib.rs`,
> `ashen: crates/vm-exec-core/src/lib.rs`, `ashen: crates/vm-interpreter/src/lib.rs`,
> `ashen: crates/vm-elf-validate/src/manifest.rs`, `ashen: crates/vm-memory/src/lib.rs`,
> `ashen: crates/vm-conformance/src/corpus.rs`, `ashen: crates/contract-rt/src/lib.rs`,
> `ashen: docs/gas-schedules/gas-v1.json`; our side: `CONVENTIONS.md` §1–§13.

## 1. Component-by-component mapping

| ashen | rattle-vm counterpart | Role | What changed |
|---|---|---|---|
| `ashen: crates/vm-spec` | `vm-spec` | Canonical constants, error codes, syscall IDs, limits | Same shape (ids, `ErrorCode` ranges, `ResourceLimits`), new values: `PROFILE_ID_V1`, `BYTECODE_VERSION_V1`, `MANIFEST_SCHEMA_VERSION_V1`, new opcode/bytecode model, new syscall ID table (see §4) |
| `ashen: crates/vm-types` | `vm-types` | `Gas`, `GuestAddr`, `Registers`, status carriers | `GuestAddr` becomes `u32` (wasm32), gas stays abstract cycles; registers are generic slots for the syscall ABI, not RV64 registers |
| `ashen: crates/vm-memory` | `vm-memory` | Linear memory, page-region table, warm/cold accounting | Same 4 KiB logical-page pricing overlay, but our `PageRegion` is `Null`/`ReadOnly`/`Heap`/`StorageStack`/`Stack` (no guest `Executable` region), 32-bit address space, lazy 4 KiB backing chunks; snapshot API not carried |
| `ashen: crates/vm-gas` | `vm-gas` | `gas-v1` schedule, `GasMeter`, `words32`, charge/refund | Same JSON schema and abstract-cycle denomination, but priced per **MIR operation** and per block/page overlay, compiled into `no_std` const tables (no runtime serde); profiling modules not in the runtime crate |
| `ashen: crates/vm-syscalls` | `vm-syscalls` | Stable syscall ABI, `SyscallHandler::ecall` | Same continuation-style trait and ID→cost-name mapping; v1 set is smaller (no call/static_call/precompiles), different numeric IDs |
| `ashen: crates/vm-exec-core` | `vm-exec-core` | Decode + execute one instruction (`step`), `VmError`, state | Same `step(&mut state, &mut memory, &mut syscalls, &mut gas, &schedule)` shape and Kani-in-CI pattern, but a stack machine interpreting `.rvm`, not RV64 decode/basic blocks |
| `ashen: crates/vm-interpreter` | `vm-interp` | Reference interpreter library + future WASM wrapper | Same `Interpreter::new(program, memory_size, gas_limit)`/`step`/`gas_remaining` surface, `no_std`; ours compiles as a wasm32 `no_std` library; the deployable NEAR wrapper/cdylib is unimplemented Phase 0 work |
| `ashen: crates/vm-elf-validate` | `vm-validate` | Deploy-time binary check + deployment manifest | Replaces ELF64 RV64 validation with `.rvm` container/subset validation; manifest same idea (`abi_version`, `gas_schedule_id`, `translator_version`) but adds `proof_status`, axiom pinning (`allowed_axiom_profile`, `axiom_manifest_hash`), `rattle_commit`, `mir_encoding`, `bytecode_hash`, `entry_points`; little-endian fields instead of ashen's big-endian `NSDM` encoding |
| `ashen: crates/vm-conformance` | `vm-conformance` | Deterministic corpora, differential tests, gas snapshots | Same corpus/snapshot/gas-equality idea and dev-dep on JSON; differential oracle is `rattle interpret --seed N` instead of ashen's interpreter/JIT/AOT tiers |
| `ashen: crates/contract-rt` | *no crate; Rattle-side runtime* | Guest-side runtime shim (panic trap) | Not carried as a crate: the guest program is Rattle code linked by Rattle's frontend; v1 gives guest code only lexical `WithStorage` blocks in `StorageStack` (no dynamic heap allocation opcode), plus a `report`/abort hook, not ashen's `ecall6` ABI |
| `ashen: crates/vm-runtime`, `vm-tooling`, `vm-test-harness` | deploy tooling (not yet a crate) + `vm-conformance` | Orchestration, tooling, harness | Deferred; Phase 0 is a script, Phase 1 is `vm-validate` + `vm-conformance` |
| `ashen: crates/vm-aot`, `vm-jit`, `vm-cranelift`, `vm-codecache` | — | Execution tiers | **Not carried** (§2) |
| `ashen: crates/vm-precompiles` | — | Built-in hashes/signature verification | **Not carried in v1** (§4) |
| `ashen: crates/contract-sdk`, `idl-*`, `dap-adapter`, `keystore`, `light-client-verifier` | — | Contract SDK, IDL, debug adapter, chain services | Out of scope for this VM |

## 2. What we deliberately did not carry over

**RV64IMC + Zba/Zbb ISA, ELF64 binaries, 64-bit addresses.**
ashen's target is `ashen: crates/vm-elf-validate/src/lib.rs` — ELF64 little-endian
RISC-V, `.text` restricted to RV64IMC + M + Zba + Zbb, rejecting CSR/atomic/
FP/vector encodings, and `ashen: crates/vm-exec-core` decodes 16/32-bit RV64
instructions and predecodes basic blocks. Its `GuestAddr` is 64-bit. None of that
fits NEAR: wasm32 has 32-bit pointers, a 64 MiB initial / 128 MiB max linear memory with a 64 MiB default guest cap, and no way
to run an RV64 binary. Rattle MIR already fixes pointer width by `Target`
(`rattle: logic/semantics/language/src/Target.antt`: `bits32`/`bits64`), so the
VM target is `bits32` and the bytecode ISA is MIR-shaped, not a general-purpose
ISA. We borrow the *shape* of the interpreter/DAG/validator, not the ISA.

**AOT/JIT tiers (`vm-aot`, `vm-jit`, `vm-cranelift`).**
ashen runs the same contract across interpreter, baseline JIT, and AOT tiers and
differentially tests them. rattle-vm v1 has exactly one tier: the `no_std`
interpreter inside the NEAR contract. NEAR already compiles the *interpreter* to
native code (Wasmtime/Winch); adding a tier inside would mean compiling guest
bytecode to WASM at runtime or deploy time — that is Phase 3 option 2
(`docs/roadmap.md`), a research question about proving refinement, not a v1
engineering convenience. Two tiers also double the semantics surface and the
proof obligations.

**Synchronous `call`/`static_call` with transactional substates.**
ashen has syscall IDs `CALL` and `STATIC_CALL` (`ashen: crates/vm-spec/src/lib.rs`
lines 86–87) with synchronous calls and transactional substates. NEAR has **no
synchronous cross-contract calls**: promises are asynchronous and settled after
the current call returns (receipts; `docs/research/near-constraints.md`).
Moreover Rattle's MIR v1 subset has no cross-contract surface and our target is
single-threaded with no promises/await. Carrying ashen's call model would
introduce a synchronous abstraction the host cannot implement. Cross-contract
calls are deferred (Q8), and would need an asynchronous model — likely MIR
coroutines/promises, not ashen's transactional call.

**Literal 4 KiB page faults.**
ashen's `LinearMemory` has a page-region table with `4 KiB` `PAGE_SIZE_BYTES`
(`ashen: crates/vm-spec/src/lib.rs:72`) and the gas model prices warm/cold page
faults. Rattle MIR's memory semantics has **blocks, not pages** (allocations are
contiguous regions; `rattle: logic/semantics` uses `map_pages` only because its
x86 target has it). In rattle-vm the memory is a single wasm linear memory with
fixed regions, and page accounting is a **pricing overlay** — we still track
warm/cold on 4 KiB logical pages for gas parity, but we *never* introduce a
fault that Rattle MIR does not have. A block's first touch is priced as the
analogue of a page fault; a store to a clean page is priced as dirty-first-write.

**Kani as the guarantee.**
ashen's `ashen: crates/vm-exec-core/src/kani.rs` uses Kani harnesses (e.g.
`decode32_never_panics`, `decode16_never_panics`) to prove bounded properties of
the Rust implementation. We define supplemental Kani harnesses; CI integration
and demonstrated runs are pending, and
the actual guarantee for rattle-vm is an **AnTT refinement theorem** in the shape
of Rattle's `IsCompiledFrom` (`docs/design/trust-model.md` §4): Kani proves the
decoder doesn't panic; it cannot prove that a whole execution corresponds to the
MIR program the proof was about. We state the theorem in Phase 2 and treat Kani
as complementary evidence (also honestly scoped: it proves the Rust function, not
the compiled wasm artifact nor NEAR's runtime).

## 3. What carried over, concretely

- **Spec-first crate and identifier discipline.** Everything versioned and
  defined once: `ashen: crates/vm-spec/src/lib.rs` defines
  `GAS_SCHEDULE_ID_V1`, `CONTRACT_ABI_VERSION_V1`, `TRANSLATOR_VERSION_V1`,
  `PAGE_SIZE_BYTES`, syscall `v1` module and `ErrorCode`/`ResourceLimits`. Our
  `vm-spec` mirrors this and adds profile/bytecode/manifest constants
  (`CONVENTIONS.md` §2). `ResourceLimits` style and the 1 MiB `max_code_size_bytes`
  default are the model; our defaults are tuned to NEAR's 4 MiB code and
  64 MiB initial / 128 MiB max memory caps (64 MiB guest-memory default).
- **Validate + manifest at deploy.** `ashen: crates/vm-elf-validate/src/lib.rs`
  validates the container at deploy time (no relocations, no dynamic metadata,
  allowed instruction set) and `manifest.rs` carries a versioned
  `ContractDeployManifestV1` committing to toolchain/ABI/gas schedule/translator.
  We keep the pattern: `vm-validate` re-checks the subset and ids, the manifest
  commits to `rattle_commit`, `mir_encoding`, `abi_version`, `gas_schedule_id`,
  `translator_version`, `proof_status`, `allowed_axiom_profile`,
  `axiom_manifest_hash`, `bytecode_hash`, `entry_points`
  (`CONVENTIONS.md` §10). Deliberate difference: our manifest is little-endian
  (CONVENTIONS §2) whereas ashen's `NSDM` encodes fields big-endian in
  `encode_contract_deploy_manifest_v1`.
- **`gas-v1` schema, abstract cycles, `words32`, warm/cold pricing.**
  `ashen: docs/gas-schedules/gas-v1.json` has tables `{opcode_costs,
  memory_costs, syscall_costs}`; `ashen: crates/vm-gas/src/lib.rs` has
  `words32(bytes) = ceil(bytes/32)`, `GasMeter` with `charge`/`refund` and
  `GasCharger` trait, `GasSchedule::v1()`. Ours keeps the same schema keys and
  denominations, compiles the schedule into `no_std` const tables, and prices per
  MIR op plus block/page overlay (see `CONVENTIONS.md` §9). Human-readable
  `.md` beside the JSON is the same convention.
- **`SyscallHandler::ecall` and a stable ID table.**
  `ashen: crates/vm-syscalls/src/lib.rs` defines
  `fn ecall(&mut self, id, regs, memory, gas, schedule) -> Result<(), ErrorCode>`
  and `gas_cost_name_v1(id)`. Ours borrows the synchronous pattern, but its signature is
  `ecall(&mut self, id: SyscallId, args: &[u64], memory: &mut LinearMemory,
  gas: &mut GasMeter, schedule: &GasSchedule) -> Result<u64, ErrorCode>`.
  It uses argument slots and one result, not registers in/out, with a stable ID
  table in `vm_spec::syscalls::v1`, and a separate concrete host adapter (NEAR
  in production, a test host in conformance). IDs 0 and ≥ 64 are reserved.
- **Step-based exec core.** `ashen: crates/vm-exec-core/src/lib.rs` exports
  `step`, state, decoded-instruction types and a `#[cfg(kani)]` module. Ours
  exports `step(state, memory, syscalls, gas, schedule)` with no global state,
  the same ownership style, and supplemental Kani harnesses for eight-byte
  decoding, error classification and
  width masking (not arithmetic-table or gas proofs).
- **Conformance corpus + gas snapshots + JSON-vs-table test.**
  `ashen: crates/vm-conformance/src/corpus.rs` generates a deterministic
  (ChaCha20-seeded) corpus and compares tiers on gas and host-visible state hash;
  `tests/` has proptest differential, edge cases and gas tests. Our
  `vm-conformance` keeps a frozen deterministic corpus, gas snapshot tests and
  the `gas-v1.json` == compiled-table test (with `serde_json` dev-dep); the
  differential oracle is `rattle interpret --seed N`, and the "host-visible
  state hash" becomes return bytes + ordered host trace + logs.
- **`no_std`, `forbid(unsafe_code)`, deny panic/unwrap in non-test code.**
  Every `vm-*` crate copies ashen's header pattern (`ashen: crates/vm-exec-core/src/lib.rs`,
  `crates/vm-gas/src/lib.rs`, etc.): `#![forbid(unsafe_code)]`,
  `#![cfg_attr(not(test), deny(clippy::panic, clippy::unwrap_used, clippy::expect_used))]`,
  `#[cfg(test)] extern crate std;`. Our `rattle-mir-lower` and `vm-conformance`
  are std crates (CONVENTIONS §12).

## 4. Syscall v1 set difference

ashen's `v1` IDs (`ashen: crates/vm-spec/src/lib.rs:81–161`):
`STORAGE_READ=1`, `STORAGE_WRITE=2`, `ACCESS_LIST_ADD=3`, `PREFETCH_KEY=4`,
`CALL=5`, `STATIC_CALL=6`, `EMIT_LOG=7`, `KECCAK256=8`, `SHA2_256=9`,
`BLAKE3=10`, `VERIFY_ED25519=12`, `READ_CONTEXT=13`, `RANDOM_BEACON=14`,
`GAS_LEFT=15`, `VERIFY_SECP256K1=16`, `GAS_LIMIT=17`, `BALANCE_OF=18`,
`SELF_BALANCE=19`, `BLOCK_HASH=20`, `CREATE=21`, `STORAGE_SCAN_RANGE=22`,
`VERIFY_VRF_ED25519=23`, `ECRECOVER=24`, `BLOCK_HEADER=25`.

rattle-vm v1 (`CONVENTIONS.md` §7) keeps a **subset with freshly assigned IDs**
(the numbers are not ashen's; a new profile gets a clean, frozen ABI):

| Kept (ours) | Our ID | ashen analogue | Note |
|---|---|---|---|
| `GAS_LEFT` | 1 | `GAS_LEFT` (15) | returns VM gas remaining |
| `READ_CONTEXT` | 2 | `READ_CONTEXT` (13) | sender/value/block metadata, borsh bytes |
| `STORAGE_READ` | 3 | `STORAGE_READ` (1) | warm/cold priced through host warm set |
| `STORAGE_WRITE` | 4 | `STORAGE_WRITE` (2) | charged on value length |
| `STORAGE_SCAN_RANGE` | 5 | `STORAGE_SCAN_RANGE` (22) | prefix scan, charged in+out bytes |
| `EMIT_LOG` | 6 | `EMIT_LOG` (7) | charged per 32 bytes |

Dropped for v1, with reasons:

- `CALL`, `STATIC_CALL` — no synchronous cross-contract calls on NEAR; MIR
  v1 has no async/promises (Q8).
- Precompiles `KECCAK256`, `SHA2_256`, `BLAKE3`, `VERIFY_ED25519`,
  `VERIFY_SECP256K1`, `VERIFY_VRF_ED25519`, `ECRECOVER` — post-v1; they enlarge
  the subset/TBC and need their own gas and semantics story.
- `ACCESS_LIST_ADD`, `PREFETCH_KEY` — ashen-specific storage-warming/prefetch
  optimizations; not in the contract model yet.
- `GAS_LIMIT`, `BALANCE_OF`, `SELF_BALANCE`, `BLOCK_HASH`, `BLOCK_HEADER`,
  `CREATE` — ashen/chain-surface extras; `READ_CONTEXT` covers the metadata
  needed for a v1 contract, `CREATE` is a cross-contract/contract-creation
  feature (deferred).
- `RANDOM_BEACON` — nondeterministic input; if ever needed it belongs in
  `READ_CONTEXT` as a trace input, not a syscall that can diverge between
  replayers.

IDs 0 and ≥ 64 remain reserved; each syscall charges `syscall_dispatch_base`
plus its schedule entry, and syscall errors live in the 4xx/5xx/6xx ranges
(`CONVENTIONS.md` §7, §8). The NEAR adapter maps only these six onto NEAR host
functions (`docs/design/architecture.md` §5); ashen's wider host surface is not
a compatibility commitment.

## 5. Summary of the relationship

ashen proves the *conventions*: spec-first constants, deploy-time container
validation and manifest, versioned gas JSON with abstract cycles and 32-byte
word rounding, a synchronous `ecall` host boundary, a `step`-driven deterministic
core checked with Kani, a conformance corpus, and a `no_std`/`forbid(unsafe)`
house style. rattle-vm reuses all of that and changes the *substance*: the ISA
is a MIR-shaped stack bytecode, the address space is 32-bit wasm32, the memory
model is Rattle blocks with a pricing overlay, the host boundary is a smaller
synchronous syscall set, the deploy validator checks MIR-subset metadata instead
of RV64 ELF, and the guarantee is an AnTT refinement theorem about Rattle MIR
rather than a RISC-V instruction subset plus Kani. Where ashen's features would
import an assumption the target does not have (64-bit addresses, synchronous
calls, executable pages, tiered compilation), they are left out rather than
simulated.
