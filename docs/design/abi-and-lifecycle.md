# ABI and lifecycle — rattle-vm v1

**Status:** lifecycle design; host wrappers remain unimplemented. Normative
where it restates `docs/design/CONVENTIONS.md` (cited as "CONVENTIONS §n") and
`docs/design/bytecode-v1.md` (cited as "bytecode-v1 §n"). Host-facing encodings
(§3–§9) must stay in sync with `docs/design/syscalls-v1.md`,
`docs/design/interpreter.md` and `docs/design/validation-and-manifest.md`.
CONVENTIONS §15 accepts the lifecycle decisions summarized in §14; acceptance
does not imply implementation of the wrappers or proposed limits/pricing.
The frozen host codes (§10.2) are defined in `vm-interp::abi::HostCode`;
VM-level numbers live in `vm-spec`.

Evidence: `rattle: path` is the anthropics/rattle checkout at commit `3237c149`;
`ashen: path` is the reference RV64 VM checkout (not vendored). Specs checked
December 2026 (`docs/research/near-constraints.md`).

**What this document is for.** One place that says, end to end: what a builder
produces, what the chain stores, what a call contains, what the VM does between
"instruction received" and "bytes returned", what happens on failure, and which
decisions are pinned so that two replayers agree. The proof obligations that
relate this lifecycle to Rattle's MIR semantics are in
`docs/design/verification-plan.md`; the threat model is in
`docs/design/security-review.md`.

---

## 1. **The lifecycle at a glance**

```text
  OFF-CHAIN (a Linux build host; trusted tools, unproven)

  Rattle source + AnTT proofs
      │  rattle build / verify       [trusted frontend, rattle: docs/THREAT_MODEL.md]
      │  verdict: proved | unproved  (rattle_commit = 3237c149)
      ▼
  MIR file  (rattle verdict --mir MirFile primary; rattle bodies fallback; packed MIR, mir_encoding = 1)
      │  rattle-mir-lower            [subset gate, then lowering; CONVENTIONS §5]
      ▼
  program.rvm + manifest.json      [bytecode-v1 container; CONVENTIONS §10]
      │  vm-validate                 [full container/opcode/subset check; bytecode-v1 §12]
      │  -> Valid(bytecode, manifest) or ErrorCode 1xx
      ▼
  deployment package { .rvm bytes, manifest bytes, vm-validate report }
      │
      ▼
  ON-CHAIN (NEAR)

  install tx  ──► interpreter contract   __vm_install(InstallRequestV1)
                     ├─ cheap structural re-check + hash bind
                     ├─ store  p/<hash> = .rvm bytes
                     │         m/<hash> = manifest bytes
                     └─ fail (RVM-HOST-ERR 705) => NEAR reverts, nothing stored

  call tx     ──► interpreter contract   call(CallRequestV1)
                     ├─ select program   (state: p/<hash>, m/<hash>; data-section: embedded)
                     ├─ init VM           (regions Null|ReadOnly|Heap|StorageStack|Stack, gas-v1 budget)
                     ├─ step loop         vm-exec-core::step (one instruction per iteration)
                     │     ├─ charge gas-v1 BEFORE the instruction's effects
                     │     ├─ on SYSCALL: SyscallHandler::ecall -> NEAR host adapter
                     │     ├─ on trap/abort: terminal status -> fail the NEAR call
                     │     └─ on return from depth-0 frame: terminal success
                     ├─ encode return bytes (or fail: RVM-ERR <code>)
                     └─ NEAR: success commits storage + return bytes; failure reverts atomically
```

Three modes for holding the program (Q3, CONVENTIONS §14):

| Mode | Program bytes live in | Install | Writes to contract state on install | Serves |
|---|---|---|---|---|
| **state** (default for multi-program contracts) | NEAR contract storage under `0x00 || program_id || key` (control) / `0x01 || program_id || guest_key` | `__vm_install` call (permissioned) | yes (bytecode + manifest) | many programs per interpreter contract |
| **data-section** (small single-program contracts) | interpreter wasm data section (Rust `static [u8]`) | none: deployed with the wasm | no | one program per contract |
| **global-contract (NEP-591, nearcore 2.14.0+)** | vm-interp deployed once globally by code hash; each vault account stores only its `.rvm` in account-local state | `__vm_install` on the account (local state) | yes (only `.rvm` + manifest) | per-account isolation without per-vault interpreter code stake |

The interpreter binary is identical in all three modes except for the loader it
is built with; `call`/`view` request format is the same (§4). Guest addresses
never depend on where the bytecode came from: in every mode the loader copies
the bytecode stays in ordinary host memory / host storage and is decoded from
host bytes, not mapped into guest memory; the guest layout starts at
`NULL_PAGE_BYTES_V1 = 0x10000` (`ReadOnly.base`), independent of the container
length or an optional embedded `MANIFEST` (§6; bytecode-v1 §3.9 hash invariance).

---

## 2. **Deployment: from a Rattle verdict to bytes in state**

### 2.1 Stage table

| # | Stage | Producer | Input | Output | Failure is reported as |
|---|---|---|---|---|---|
| 1 | Rattle verify | pinned `rattle build` / AnTT with target-table patch `BuildTarget::RattleVmV1` (`rattle: docs/THREAT_MODEL.md`; architecture §3 Step 1) | Rattle source + proofs | 32-bit-layout MIR verdict; `rattle_commit` + target patch digest | not this project's error; recorded in the manifest as `proof_status` (at most `VerifiedSource`); stock `X64Linux` MIR rejected by lowerer |
| 2 | MIR extraction | `rattle verdict --mir` (primary, specialized `MirFile`; `rattle bodies ROOT` only as non-generic fallback; `rattle: compiler/cli/rattle/src/proved.rt`, `compiler/cli/src/arguments.rt`) | verified crate | packed MIR (`MirFile` primary; `bodies` fallback) | parse error in `rattle-mir-lower` |
| 3 | Subset gate + lower | `rattle-mir-lower` | packed MIR (`MirFile` primary; `bodies` fallback) | `program.rvm` (with mandatory `EXPORTS`), manifest (CONVENTIONS §10) | gate rejects a construct by name (`docs/design/mir-subset-v1.md`) |
| 4 | Validation | `vm-validate` | `.rvm`, manifest | `Valid` or the first `ErrorCode` 1xx (bytecode-v1 §12) | `1xx` codes, e.g. `107 BadOpcode`, `108 SubsetViolation`, `110 BadFunctionTable` (EXPORTS), `112 BadBranchTarget` |
| 5 | Install (state/global mode) | `__vm_install` on the interpreter contract | `InstallRequestV1` (§3.2) | control keys `0x00 || hash32 || ...` in contract/account state | `RVM-HOST-ERR 705` or the canonical validator's `1xx` |
| 5' | Install (data-section mode) | build tooling | `.rvm` + manifest | interpreter wasm with the bytes embedded | build failure |

**Validation is defense in depth** (CONVENTIONS §5): the same allowlist is checked
at step 3 on MIR and at step 4 on the bytecode's declared metadata and opcode
stream. Step 4 (and whatever of it is compiled into step 5) is the barrier that
lets the interpreter assume static properties (types, indices, operand tags,
branch targets) while still enforcing every dynamic trap (bytecode-v1 §0).

### 2.2 Artifacts and hash commitments

- **`program.rvm`** — canonical container, byte-for-byte deterministic from the
  input MIR and `TRANSLATOR_VERSION_V1` (little-endian, fixed section order, zero
  padding, no relocations, no trailing bytes; bytecode-v1 §3). The file extension
  is `.rvm`, magic `RVM\x01`.
- **`manifest`** — `ContractDeployManifestV1` (CONVENTIONS §10; bytecode-v1 §3.10;
  canonical LE encoding in `vm-spec::manifest`). Fields: `schema_version` = 2,
  `profile_id` = `rattle-vm-v1`, `rattle_commit` (40 hex), `mir_encoding` = 1,
  `abi_version` = 1, `gas_schedule_id` = `gas-v1`, `translator_version` = 1,
  `proof_status` ∈ {`Unproven`, `VerifiedSource`, `VerifiedRuntime`},
  `allowed_axiom_profile` + `axiom_manifest_hash` (axiom pin; §5 of
  `validation-and-manifest.md`), `bytecode_hash` (32 bytes), `mir_hash` (32 bytes),
  `entry_points`
  (off-chain/registry **mirror** of the `.rvm` `EXPORTS` function indices).
- **`bytecode_hash`** = `blake3(vm_validate::canonical_hash_parts(bytecode))`:
  the reconstructed canonical container **without** optional `MANIFEST`, with
  a seven-entry directory and tags 1..=7 (`FUNCTIONS..EXPORTS`; not simple
  truncation), avoiding self-reference (bytecode-v1 §3.10). The hash is also
  the **program id** used in `call`/`view` requests and state prefixes (§4, §9).
- **What the hash does and does not commit to.** It binds the exact bytes that
  will execute to the manifest that names the profile/ABI/gas/translator versions
  and the `proof_status` label. It does **not** make `proof_status` true; the
  label is metadata, not an on-chain proof (trust-model §6, Q5). It also does not
  name the interpreter build; that is the NEAR contract's code hash, recorded in
  the verification dossier off-chain (examples/reduced-audit-surface/README.md)
  and, optionally, in a state key `b/build` (§9).

### 2.3 Install rules (state mode, `__vm_install`)

`InstallRequestV1` (all LE; Borsh `Vec<u8>` style length prefixes):

```text
u16 abi_version                      -- must equal CONTRACT_ABI_VERSION_V1 (1)
u32 bytecode_len ; u8 bytecode[bytecode_len]
u32 manifest_len ; u8 manifest[manifest_len]
```

Required policy (host install wrappers are unimplemented): check in this order,
and store nothing unless all pass. For an existing program ID, reject any
non-identical manifest (`705 InstallRejected`); matching bytecode hashes alone
do not authenticate metadata or preserve selector meaning.

1. Request decodes exactly (no trailing bytes), `abi_version == 1`, and both
   lengths are within caps (`MAX_BYTECODE_BYTES_V1` = 1 MiB for the bytecode;
   a manifest cap of a few KiB) — else `RVM-HOST-ERR 700 BadRequest`.
2. Install is permitted by the contract's install policy (`c/install_policy`):
   owner-only by default; an open registry must at least require the attached
   deposit to cover storage rent (§13, security-review §J) — else `705`.
3. `ContractDeployManifestV1::decode_valid(manifest)` (`BadManifest` 113,
   `UnsupportedAbi` 114, or the profile/gas/translator constants in
   `vm-spec::manifest::validate`, including the axiom-pinning coupling).
   `proof_status == VerifiedRuntime` is **rejected** in v1 (nothing can claim
   it: trust-model §6); `Unproven` is the deployment-policy default without
   attestation; helpers can explicitly encode `VerifiedSource` metadata (with an
   `allowed_axiom_profile` + `axiom_manifest_hash`) but do not attest it.
4. **Manifest-free bytes:** reject any container carrying the optional
   embedded `MANIFEST` section (`vm_validate::validate_manifest_free`,
   `BadManifest` 113 / `705`). Install requires the seven-section
   `FUNCTIONS..EXPORTS` `.rvm`, so
   `blake3(vm_validate::canonical_hash_parts(bytecode))` hashes the exact
   stored bytes and cannot disagree with an external manifest.
   Then `blake3(... ) == manifest.bytecode_hash` — else `705 InstallRejected`.
   A zero `bytecode_hash` is rejected (it is the reserved "embedded" program id,
   §4).
5. **Full canonical validation:** `vm_interp::validate_bytecode_manifest_free(bytecode)`
   (which first rejects embedded `MANIFEST` like step 4, then runs
   `vm_validate::validate`; compiled into the contract because `vm-interp`
   depends on `vm-validate`) runs the complete container/opcode/EXPORTS check
   once — including `SUBSET`, layouts, branch targets at instruction boundaries
   with consistent stack depth, and mandatory `EXPORTS` (strictly increasing
   selectors, in-range `func_idx`, known flags, no view+deposit). Failures
   surface as the corresponding `1xx` code or `705`. This is one-time cost, not
   per-step; the interpreter remains hard against arbitrary bytes.
6. `manifest.entry_points` equals the `EXPORTS` `func_idx` list (mirror check);
   the `.rvm` `EXPORTS` table is the runtime source of truth.
7. Store under domain-separated control prefixes:
   - `0x00 || program_id || 0x01 || ..` → `.rvm` bytes
   - `0x00 || program_id || 0x02 || ..` → manifest bytes
   (guest storage is `0x01 || program_id || guest_key`; guest keys can never
   collide with control/bytecode/manifest records) and emit an install log
   event. If any host write fails, fail the call (`RVM-HOST-ERR 705`); NEAR
   reverts the partial writes.

`__vm_validate` is the same check without the store and without the install
policy gate (a dry run that returns the same codes). `__vm_program_info`
(§3.3) is read-only and never calls the VM.

Data-section mode has no install step: the bytes are validated at build time by
the same `vm-validate` and embedded; the contract's code hash commits to them.

---

## 3. **The on-chain surface (contract ABI v1)**

NEAR dispatches a transaction to a wasm export by its **method name**. The
interpreter exports the method names in the table below (the two optional
diagnostic exports may be omitted); the required set is fixed by
`CONTRACT_ABI_VERSION_V1`. Every request is hand-decoded (no serde/JSON in the
runtime, CONVENTIONS §13); every integer is little-endian; every variable-length
byte string is `u32` length + bytes (Borsh-compatible).

| NEAR method (wasm export) | Required | Input | Output on success | Used in |
|---|---|---|---|---|
| `call` | yes | `CallRequestV1` (§4) | the entry point's return bytes (§5.4) | all modes |
| `view` | yes | `CallRequestV1` (§4) | return bytes, read-only | all modes |
| `__vm_install` | state/global mode | `InstallRequestV1` (§2.3) | empty | state, global |
| `__vm_validate` | optional | `InstallRequestV1` | empty | either |
| `__vm_program_info` | optional | `ProgramInfoRequestV1` (§3.3) | manifest bytes | state |
| `__vm_set_install_policy` | optional (owner-only) | `InstallPolicyV1` (`0x00` owner / `0x01` open-deposit / `0x02` open-deposit-with-fee) | empty | state |
| `__vm_uninstall` | optional (owner-only) | `ProgramInfoRequestV1` (§3.3) | empty | state |
| `__vm_set_attesters` | optional (owner-only) | `AttesterRegistryV1` | empty | state |
| `__vm_set_program_quota` | optional (owner-only) | `program_id[32] || remaining_calls:u64 || expires_at_ns:u64` | empty | state |

There is **no wasm export per MIR function**; the entry point is data in the
mandatory `.rvm` `EXPORTS` table `(selector_id, func_idx, is_view,
allow_deposit)`. `view` resolves selectors from `EXPORTS` entries with
`is_view` set, derives its budget from a pinned view ceiling (never
`env::prepaid_gas()`, which panics `ProhibitedInView`), rejects
`STORAGE_WRITE`/`STORAGE_REMOVE` with `ReadOnlyMode` (503), and allows only
view-safe `READ_CONTEXT` mask bits (no predecessor/signer). `call` entries with
`allow_deposit` unset reject nonzero attached deposit (`705`/`700`). A new
program does not change the interpreter's exports.

### 3.1 Common response rule

- **Success**: flush buffered `EMIT_LOG` events via `log_utf8`, then return the
  success bytes. NEAR commits the call's storage changes.
- **Failure**: discard buffered logs (never call `log_utf8`), then fail the NEAR
  call (panic with a fixed, short ASCII message; no attacker-controlled bytes
  in it) so NEAR reverts storage atomically. Returning a success value that
  carries an error code would commit state and is forbidden (CONVENTIONS §3;
  trust-model §4.3).
  Message format, deterministic and parseable:
  - `RVM-ERR <decimal ErrorCode>` for a `vm-spec::ErrorCode` (1xx..6xx),
  - `RVM-HOST-ERR <decimal host code>` for a host-ABI code 7xx (§10.2),
  - `RVM-FAIL` only for a host-level failure that has no VM code (e.g. outer
    wasm gas exhaustion by NEAR; §10.3).

### 3.2 Request envelope canonicality

Every request decoder (and `vm-validate` for the manifest) treats the bytes as
canonical: exact length (no trailing bytes), `abi_version == 1`, bounded lengths,
and no alternative encodings. Non-canonical or oversized requests are `700
BadRequest` and cost the caller gas but touch nothing.

### 3.3 `__vm_program_info`

```text
ProgramInfoRequestV1:  u16 abi_version, u8 program_id[32]     (34 bytes)
```

Returns the stored manifest bytes for `program_id` (state mode only); unknown
id → `RVM-HOST-ERR 701 UnknownProgram`. Read-only; it does not run the VM and
must not write state.

---

## 4. **Invocation: `CallRequestV1` and the selector**

```text
CallRequestV1 (header 42 bytes, then args):
  u16       abi_version        -- == CONTRACT_ABI_VERSION_V1 (1)
  u8[32]    program_id         -- blake3 bytecode_hash of an installed program;
                                -- all-zero = "the embedded program" (data-section mode)
  u32       entry_selector     -- selector_id in the .rvm EXPORTS table (0-based index)
  u32       args_len
  u8[args_len] args            -- §5.2 raw entry-argument bytes (copied to guest Heap, never host-decoded)
```

Rules:

- **Selector resolves in `EXPORTS`, not `FUNCTIONS` and not the manifest.**
  `entry_selector` is a `selector_id` in the `.rvm` `EXPORTS` table; only
  exported entry points are reachable from the host, so internal MIR helpers
  (whose `requires` were proved for internal call sites) can never be invoked
  directly even without a manifest. Missing selector → `RVM-HOST-ERR 702
  BadSelector`. `EXPORTS` selector ids are strictly increasing and unique; the
  entry's `is_view` must match the wasm entry (`call` vs `view`) and
  `allow_deposit` gates nonzero attached deposit. The manifest's `entry_points`
  is only a validated mirror.
- **Program selection.** All-zero `program_id` is reserved and never a valid
  blake3 digest (install rejects a zero hash):
  - data-section mode: selects the embedded program;
  - state mode: `RVM-HOST-ERR 701 UnknownProgram` (a state-mode contract has no
    default program in v1).
  A non-zero id in data-section mode must equal the embedded manifest's
  `bytecode_hash`, else `704 ProgramMismatch`.
- **`args_len`** is bounded by `MAX_CALL_ARGS_BYTES_V1` (64 KiB,
  `vm_spec::limits`); exceeding it or a mismatched entry signature → `RVM-HOST-ERR
  703 BadEntryArgs`, checked **before** the VM starts. The bytes are passed to
  the entry function verbatim (raw-bytes ABI, §5.2): the host never decodes
  them into typed locals, so malformed `Bool`/`Enum`/`Record`
  representations cannot be constructed before instruction 0.
- The table above is re-checked at call time against the manifest:
  - stored bytecode's header `profile_id`/`abi_version`/`bytecode_version` must
    equal the interpreter's constants (`103`/`114`/`102` if not),
  - manifest `gas_schedule_id` must equal the compiled-in schedule id (`401
    GasScheduleMismatch`), `profile_id`/`abi_version` must match the interpreter's
    constants; `translator_version` must be in `1..=current` (`704 ProgramMismatch`).
    Equality is reserved for future runtime-verification claims (§14.3),
  - manifest `bytecode_hash` must equal
    `blake3(vm_validate::canonical_hash_parts(bytecode))` for the stored control
    key bytes (`0x00 || program_id || ..`; reconstructing the canonical
    manifest-less container over tags 1..=7). v1 policy: the hash is verified at
    install only; call time performs a cheap header/directory/`EXPORTS`/`SUBSET`
    re-parse and **no full re-hash** (`c/verify_hash_on_call` is dropped from
    v1; it would add an O(len) inner-gas path and is unnecessary because only
    the install path can write control keys — security-review §A.11). Inner
    `GAS_LEFT` stays deterministic and corresponds to the compiled gas-v1 budget.

---

## 5. **Entry-point ABI: raw input bytes and `(ptr, len)` return descriptor**

### 5.1 Selector resolution

```text
selector_id s  -->  EXPORTS[entry with selector_id == s]       (mandatory table)
                -->  fn_index = entry.func_idx                 (bound: fn_index < function_count)
                -->  F = FUNCTIONS[fn_index]
```

`F` supplies `param_count`, the per-local `(offset, size, ty)` entries
(bytecode-v1 §3.3), and `return_ty`. For v1 exported entry points the host
requires the raw-bytes signature `(input_ptr: u32, input_len: u32) -> u64`:
`param_count == 2`, both parameter locals scalar (32-bit-compatible slot),
and `return_ty` a scalar integer slot. A mismatched entry signature is
`RVM-HOST-ERR 703 BadEntryArgs` before the VM starts (the container validator
enforces structural invariants; the host adapter enforces this calling
convention). Structurally, `vm-validate` requires every exported entry's
parameter locals and `return_ty` to be transitively `Ref`-free (no
`NonNull`/`&mut`/`RawPointer`-derived `Ref`, directly or through an aggregate;
`BadFunctionTable` 110); aggregate-typed parameter locals of any function are
also transitively `Ref`-free. The top-level frame is built exactly like a `CALL` target
(bytecode-v1 §4.5) with those two scalar slots; no caller frame exists, and the
depth-0 return slot is interpreted by the host as the packed return descriptor
(§5.4).

### 5.2 Raw input bytes (no host-side value decoding)

The v1 calling convention is **raw-bytes** (Q12 resolved). `args` from
`CallRequestV1` are opaque bytes. The host validates only the envelope (§4 and
`MAX_CALL_ARGS_BYTES_V1`), then after the VM layout/load charge and before
instruction 0 copies the raw bytes verbatim into a zeroed guest `Heap` slice
at `Heap.base` (`[ptr, ptr + args_len)`), sets the entry locals to
`(input_ptr = ptr, input_len = args_len)` (zero-extended 32-bit slots), and
advances the entry frame's `heap_mark` to `align8(ptr + args_len)` so later
allocations do not overwrite the input. `Interpreter::new_with_entry(bytecode,
memory_size, gas_limit, fn_index, input)` implements this host-side entry step
and returns the interpreter with `(ptr, len)` installed. The host allocates no guest memory and
performs no typed decoding: `Bool`, `Enum`, `Record`, `Array`, or pointer
fields are decoded by the entry function itself in Rattle MIR (with a verified
total decoder where the proof needs one). Therefore no untrusted bytes can
construct an invalid aggregate representation before instruction 0, preserving
the `mir-subset-v1` §9.1 `repr.valid` assumption, and malformed-input handling
stays inside MIR rather than trusted host code. The O(args_len) host copy is
covered by the deterministic startup overhead bound (`architecture.md` §5,
`gas-v1.md` §4); no host-side validation or decoding burns unbounded uncharged
outer gas.

The earlier host-side canonical value encoding (CVE) decode into typed locals is
retired from v1; CVE remains an off-chain/serialization vocabulary for future
ABI versions.

### 5.3 Entry frame setup

The interpreter creates the entry frame at the bottom of the `Stack` region
(§6.2), with `frame_base = Stack.base`. Deterministic order:

1. Zero the frame: `local_bytes` + `temp_bytes` bytes, and the operand stack
   area (bytecode-v1 §4.2). All locals start at 0.
2. Copy the raw `CallRequestV1.args` bytes (`args_len <=
   MAX_CALL_ARGS_BYTES_V1`) into a zeroed `Heap` slice starting at
   `Heap.base` (`ptr = Heap.base`), then set the entry frame's parameter
   locals: `local 0 = ptr` (zero-extended `u32`) and `local 1 = args_len`
   (zero-extended `u32`). No aggregate or typed value is decoded by the host.
3. Set the entry frame's `heap_mark` to `align8(ptr + args_len)` (bounded by
   the `Heap` region; capacity failure is `RVM-HOST-ERR 703 BadEntryArgs`),
   the operand stack empty (depth 0), and `pc` = the entry function's
   `code_offset`. A function whose scalar signature does not match §5.1 fails
   `703` before execution.
4. The `ReadOnly` region is untouched; a run that traps at instruction 0 still
   has well-defined raw input bytes in `Heap`.

### 5.4 Return descriptor and NEAR `value_return`

The VM run ends successfully when the **depth-0 frame** executes `RETURN` and
pops its result slot (a `RETURN` from a deeper frame is the `CALL` return path,
bytecode-v1 §4.5, and does not end the run):

1. Read the 64-bit slot as a packed descriptor: `out_ptr = word & 0xFFFF_FFFF`,
   `out_len = (word >> 32) & 0xFFFF_FFFF` (little-endian halves).
2. If `out_len > MAX_RETURN_BYTES_V1` (64 KiB, `vm_spec::limits`) →
   `RVM-HOST-ERR 708 ReturnTooLarge`, checked before copying.
3. If `out_len == 0`, the success value is the empty byte string
   (`value_return` with zero bytes); no memory is read.
4. If `out_len > 0`, validate that `[out_ptr, out_ptr + out_len)` lies in one
   readable guest region (else `RVM-ERR 300`/`303` for out-of-region/
   out-of-bounds, or `302` for address arithmetic overflow) and copy exactly
   `out_len` bytes from guest memory to the NEAR success value. The host
   performs no type decoding, padding removal, or re-encoding: the guest MIR
   owns the bytes.
5. `value_return` the copied bytes, then tear the frame down and restore the
   heap arena (no host state was written except through syscalls).

When the depth-0 entry `return_ty` itself is an aggregate, `vm-exec-core`
validates the returned block and charges its source read overlay plus
`mem_copy_per_32b * words32(size)` before halting; the host copies the block
out. An empty return (`(0, 0)`) is the empty byte string and is a valid NEAR success
value. `vm_interp::abi::encode_return_descriptor` / `decode_return_descriptor`
pack and unpack the descriptor word. Logs buffered by the adapter are flushed via
`log_utf8` immediately before this successful return, never on a trap.

### 5.5 Faults *during* decode or return

| Situation | Code |
|---|---|
| envelope malformed, wrong ABI, trailing bytes, oversize | host `700` |
| unknown program / embedded mismatch | host `701` / `704` |
| selector out of range | host `702` |
| args_len over cap, input slice exceeds Heap, or entry signature mismatch | host `703` |
| entry function missing / not terminated / bad layout discovered at load | `1xx` (e.g. `110`, `116`, `109`) |
| return descriptor pointer out of region/bounds or bad address | `3xx` (`300`/`302`/`303`) |
| return descriptor length larger than the cap | host `708` |
| `RETURN` on an empty operand stack | `InternalError` 602 (validator rejects stack underflow statically; only reachable by malformed bytes) |
| missing terminator / falling off end | `BadCode` 116 at validation and runtime fetch; `MissingReturn` 210 stays frozen for the MIR `Fault::MissingReturn` mapping |
| `OUT_OF_GAS` before completing | `400` |

Precedence before exit: `708 ReturnTooLarge` is checked on `out_len` before
any guest range validation or copy, so an oversized descriptor with an
invalid/out-of-region pointer reports `708` rather than `3xx`; the descriptor
is never copied or `value_return`ed when any check fails. All of these are
terminal for the call; none can leave state behind (§11).

---

## 6. **Interpreter initialisation**

### 6.1 Memory layout (fixed, deterministic, independent of the host)

Layout follows `vm-interp::compute_layout` (memory-model §2.1):

```text
NULL_PAGE_BYTES_V1 = 65536
align64k(x) = ceil(x / 65536) * 65536
Null [0, 65536)                            // unmapped
ReadOnly.base   = 65536
ReadOnly.size   = align64k(statics_total_bytes)
Heap.base       = ReadOnly.base + ReadOnly.size
usable          = round_down(caller_memory_size, 4096)
remaining       = usable - Heap.base        // reject if negative
Stack.size      = round_down(min(max_stack_bytes, remaining), 4096)
StorageStack.size = round_down(min(max_storage_bytes, remaining - Stack.size), 4096)
Heap.size       = round_down(min(max_heap_bytes,
                                 remaining - Stack.size - StorageStack.size), 4096)
StorageStack.base = Heap.base + Heap.size
Stack.base      = StorageStack.base + StorageStack.size
stack_limit     = Stack.base + Stack.size
```

Virtual memory ends at `stack_limit`; unused caller capacity is unmapped.
Every region is 4 KiB-page aligned and twice-disjoint (the container length
and embedded `MANIFEST` never shift any base). The first wasm page
`[0, 0x10000)` is `Null` (unmapped); the bytecode container is not mapped
into guest memory and has no `Executable` region. Backing chunks are
allocated lazily on first write; the default region sum is 64 MiB, leaving
headroom in NEAR's 128 MiB ceiling for interpreter Vecs, the `.rvm` buffer,
and the WASM shadow stack (interpreter §9).

- **Logical page 0 `[0, 0x10000)` is `Null` (unmapped); `ReadOnly.base =
  0x1_0000`.** A nonzero access at address 0 (or anywhere in the null page)
  traps `OutOfRegion` (300), so null pointers are caught with a `3xx` fault and
  `Option<&T>` niche invariants hold. The maximum addressable guest byte is
  `0x7FFF_FFFF` (`i32::MAX`; exclusive end `0x8000_0000`), avoiding signed
  `isize` pointer-offset wraparound; accesses beyond fault `BadAddress` (302).
- Rights: `Null` unmapped; `ReadOnly` read-only (`STORE` → `304
  AccessViolation`); `Heap` and `StorageStack` read-write and guest-accessible;
  `Stack` is VM-internal only (guest `LOAD`/`STORE`/syscall access traps
  `304`/syscall `501`). Guest `LOAD` reads `ReadOnly`/`Heap`/`StorageStack`
  and guest `STORE` writes `Heap`/`StorageStack`; only VM-internal aggregate
  copies touch `Stack` (bytecode-v1 §6.1/§6.3). `UNALIGNED` projections bypass
  the alignment check only.
- Loading: the canonical container is decoded from host bytes (embedded static
  or storage) and never copied into guest memory, so guest addresses do not
  depend on where wasm put the static or on container/manifest length; copy
  each `STATICS` entry to `ReadOnly.base + offset` **before** installing
  ReadOnly permissions (bytecode-v1 §3.6). `Heap`, `StorageStack` and
  `Stack` are lazily zero; **every frame/`WithStorage` block is re-zeroed on
  entry** (`LinearMemory::zero_range`), so reused pages never expose stale bytes.
- The page table (warm/dirty bits per logical page) starts **all cold/clean**;
  the interpreter's own pre-guest copies do not warm pages (pricing overlay
  only; CONVENTIONS §4 "must not change observable program behavior").
- Storage-key warm/cold (adapter-owned per-call empty warm set, CONVENTIONS §7) is a *different*
  notion from memory-page warm/cold: it is an input to storage syscalls, carried
  in the host trace (§12 item 8), not a memory page state.

### 6.2 Initialisation sequence

1. Decode request, select and load program bytes (§4), resolve the entry from
   `.rvm` `EXPORTS`/flags and check header/`EXPORTS`/`SUBSET` (§4), compute the
   region layout (above); if any layout size would exceed
   `limits.max_memory_bytes` or the `0x8000_0000` address ceiling →
   `MalformedContainer` (100). Implemented via `layout_fits_for`: checked null
   page (64 KiB) + aligned ReadOnly + heap/storage/stack caps, before virtual
   memory creation (zero page size or overflow also rejects).
2. Derive `vm_budget` only from the call's deterministic inputs: in `call` mode
   `prepaid_gas` minus the deterministic affine overhead
   `O(code_len, input_len, memory_size)` and scaled by a pinned conversion (§7.4;
   Q4); in `view` mode from a pinned view ceiling (never `env::prepaid_gas()`, a
   `ProhibitedInView` host panic). `env::used_gas()` may be logged for
   diagnostics but must not enter any branch that changes the outcome. Create `GasMeter::new(vm_budget)` and charge
   the checked load-time charge for canonical manifest-free container length +
   sum(static bytes) at `mem_init` plus `words32(entry_frame_bytes) *
   mem_zero_per_32b` (`gas-v1` §3.4) **before** guest-memory allocation/copy;
   charge failure is `OutOfGas` (400) with the meter unchanged and no interpreter.
3. Copy statics to `ReadOnly` (only after the load charge succeeds); the
   bytecode remains in host memory and is decoded from there.
4. Build the entry frame (§5.3): zero locals/temp/stack area, copy raw
   argument bytes into a zeroed Heap slice at `Heap.base`, and set parameter
   locals `(input_ptr, input_len)`.
5. `pc` = entry function's `code_offset`, frame depth 1, `heap_mark =
   align8(Heap.base + args_len)`.

---

## 7. **The step loop and the host boundary**

### 7.1 One iteration = one instruction

`vm-exec-core::step(&mut state, &mut memory, &mut syscalls, &mut gas, &schedule)`
executes exactly one decoded instruction (architecture §8;
`ashen: crates/vm-exec-core/src/lib.rs` shape). The loop in `vm-interp`:

```text
loop:
  if state.outcome is set: return it
  match step(...):
    Ok(())   -> continue                       (pc already advanced / frame changed)
    Err(code)-> terminal outcome = Trap(code)  (state is discarded; §11)
  // within a step:
  //   decode at pc from host bytecode buffer (instruction boundary guaranteed for
  //   validated bytecode; dynamic re-checks map failures to 1xx)
  //   charge = schedule.cost(instr, memory touches, syscall args)   [vm-gas]
  //   if gas < charge: terminal OutOfGas (400), BEFORE any effect
  //   gas -= charge
  //   perform the instruction (stack, locals, memory access, host call)
```

**Charge before effect.** Every step decides `OutOfGas` before it writes guest
memory, mutates a frame, or calls the host. This is what makes the "killed at
any point" escape exact (trust-model §4.3) and keeps the step relation's
`OutOfGas` transition pure (verification-plan T1/T6).

**No zero-cost instruction.** Every opcode has a cost ≥ 1 abstract cycle
(proposed invariant, §14), so the number of steps in a run is ≤ the initial
budget and no instruction stream can livelock outside the meter. `GAS_LEFT`
returns what the meter says; `OutOfGas` is `400`.

### 7.2 Syscall path

`SYSCALL id` (opcode `0x0800`, bytecode-v1 §5.9; §6.7):

1. The executor charges opcode + predecode together, then checks the ID/arity
   (`500 IllegalSyscall` for unknown ID), pops argument slots in ABI order,
   and calls `SyscallHandler::ecall(id, &args, memory, gas, schedule)`.
   Static validation enforces typed-stack consistency for syscall stack effects (arity pops, canonical 64-bit result slot) as well as depths.
2. Inside `ecall`, the handler validates arity/arguments and the full declared
   readable/writable buffer ranges and capacity (`501 BadSyscallArgument`).
   These checks precede syscall charging; malformed arguments can therefore
   yield `501` even with insufficient remaining syscall gas.
3. The handler uses `vm_syscalls::charge_syscall` / `charge_syscall_cost`
   with `vm-gas` schedule/meter helpers to charge dispatch + entry +
   per-32 B costs on **declared** lengths in one checked charge.
   Overflow → `402 GasOverflow`; an unaffordable charge leaves the meter
   unchanged (`400 OutOfGas`). Earlier opcode/predecode charges remain.
   There is no executor-side syscall charge and no refund.
4. Only after charging does the handler perform host lookup/effects, checking
   actual result size before any output write. The NEAR adapter remains
   unimplemented; the conformance host is a deterministic mock, not storage.
5. Success returns one `u64` slot, which the executor pushes. `GAS_LEFT`
   observes the meter **after its own syscall charge**; handler errors propagate
   as VM `ErrorCode` traps.

Mapping to NEAR (information, not normative — adapter owns it; architecture §5):

| VM syscall (ID, arity) | NEAR host surface (protocol 88) | Guest-observable result |
|---|---|---|
| `GAS_LEFT` (1, 0) | `GasMeter::remaining()` | remaining `gas-v1` cycles (oracle in MIR refinement) |
| `READ_CONTEXT` (2, 3) | field-mask selected: current/predecessor/signer account, deposit, block_height/timestamp/index, epoch_height, random_seed, storage_usage, account_balance | bytes written (field-selective `ReadContextV1`) |
| `STORAGE_READ` (3, 4) | `storage_read` of `0x01 || program_id || key` (whole value) | bytes read (0 if absent) |
| `STORAGE_WRITE` (4, 4) | `storage_write` of `0x01 || program_id || key` | 0 |
| `STORAGE_REMOVE` (7, 2) | `storage_remove` of `0x01 || program_id || key` | 0 (absent no-op) |
| `STORAGE_SCAN_RANGE` (5, 4) | bounded prefix scan inside `0x01 || program_id ||` | bytes written |
| `EMIT_LOG` (6, 4) | buffered `log_utf8` (UTF-8-safe framed), flushed on success | 0; log entry order = call order |

No `call`, `static_call`, `return`, promise, precompile, or cross-contract
operation exists in v1 (CONVENTIONS §7, §13). NEAR's cross-contract mechanism is
asynchronous receipts; the VM has no representation for it. Storage adapter
prefixes are mandatory: control/bytecode/manifest live under
`0x00 || program_id || ..`, guest storage under `0x01 || program_id || ..`.

### 7.3 Outcome

A run ends in exactly one terminal outcome, which is also the terminal class
used by the proof (`docs/design/trust-model.md` §4.1 clause 2 and
`AllowedVmEscape`):

| Terminal class | How it is reached | Code |
|---|---|---|
| `Returned(bytes)` | depth-0 `RETURN`, encoded per §5.4 | success (no code) |
| `UserAbort` | `ABORT 0` / MIR `Abort(UserAbort)` | `204` |
| `Aborted(kind)` | `ABORT 1..4` or resource limits (`StackOverflow`, `HeapOverflow`, `TypeOverflow`, `TableOverflow`) | `200`, `201`, `202`, `203` |
| `Unreachable` | `UNREACHABLE` / past end of code | `205` |
| `ArithmeticTrap` | strict-mode overflow / div-by-zero / shift out of range | `207` / `206` / `208` |
| `MemoryFault` | region, alignment, bounds, access violation | `300`–`304` |
| `SyscallFault` | illegal ID, bad argument, host error, read-only mutation | `500`–`503` |
| `HostFault` | context, storage, internal, unsupported host op | `600`–`603` |
| `OutOfGas` | a step's charge exceeds the remainder | `400` |

### 7.4 Two meters (outer wasm gas vs inner `gas-v1`)

- **Inner**: `vm-gas` abstract cycles, deterministic, contract-visible, pinned
  by `GAS_SCHEDULE_ID_V1` and the manifest. This is the semantic budget; every
  opcode, memory touch, load-time `mem_init` and syscall is charged at its call
  site (load `mem_init` before guest-memory copy and before the first step).
- **Outer**: NEAR's wasm gas (`finite-wasm` instrumentation since protocol 84,
  `1 Tgas ≈ 1 ms`, `1000 Tgas/chunk`, `1 PGas/tx`; Wasmtime/Winch;
  `docs/research/near-constraints.md`). It is a resource ceiling, not part of
  the VM semantics (architecture §7).
- **Budget derivation**: the contract computes `vm_budget` only from the call's
  deterministic consensus inputs:
  `vm_budget = floor((prepaid_gas - O(code_len, input_len, memory_size)) / k)`,
  where `k > 0` has units **outer-gas units per VM cycle** and the pinned
  overhead is a deterministic **affine bound** covering pre-step startup work
  (State-mode `.rvm` read bytes/trie nodes, `env::input()` copy, section-table
  parse, memory zeroing) and terminal decode/error-return work. Reject prepaid
  below `O(...)` before subtraction; cap `code_len`/`input_len`/`memory_size`
  first. Overhead is deterministic/prepaid-based, never observed `used_gas`.
  `view` mode uses a pinned view ceiling instead of `prepaid_gas`; the Phase 0
  smoke wrapper exposes a dedicated `smoke_view` export using
  `rattle_near::VIEW_VM_BUDGET_V1` and has no `prepaid_gas` import. The host-side
  formula is implemented as `rattle_near::gas_budget::AdapterGasContract`
  (`pinned_overhead` and `derive_vm_budget`, checked arithmetic, `706` on bad
  inputs). Both constants depend on (interpreter build, NEAR protocol release)
  and are re-measured per release (Q4). The current local sandbox calibration
  (1000 Tgas/chunk) pins `k_outer_gas_per_vm_cycle = 400_000_000` and
  `base_overhead = 2_000_000_000_000`; the measured ratios and headroom table
  live in `docs/research/phase0-results.md`.
- **The invariant to hold**: for successful charged steps/syscalls, the outer wasm
  + host gas that NEAR charges must be **no more than** `k` × the inner charge
  for the same work. Pinned overhead additionally bounds terminal decode,
  validation and error return, including failed-charge attempts that spend zero
  inner gas or fail after earlier successful charges. The call-level bound is
  `outer(call) <= O(code_len, input_len, memory_size) + k * vm_spent(call)`.
  Because inner charges use declared buffer sizes plus worst-case storage
  value/eviction bounds (not actual returned bytes) and every opcode has a
  positive cost, the schedule can be chosen as an upper bound on measured outer
  cost per inner cycle. If this invariant fails, a run the inner meter would let
  finish can be killed by the outer meter — a result that depends on the
  NEAR/Wasmtime version, i.e. a determinism break, not just a fairness issue.
  Additionally, NEAR protocol 88 aborts a receipt with `RecordedStorageExceeded`
  at 4,000,000 cumulative storage-proof bytes (4.5 MB in nearcore 2.15/89)
  independent of TGas; `ResourceLimits::max_storage_io_bytes_per_call` (2 MiB) and
  `max_storage_value_bytes` keep every receipt below that non-gas ceiling.
  Phase 0 measures worst-case charged-step ratios and absolute terminal
  failed-charge costs; Phase 3 option (c) has to justify the constants
  (verification-plan T8).
- `env::used_gas()` may be observed for diagnostics; it must never influence a
  branch that decides success vs failure.

### 7.5 Logs

`EMIT_LOG` → adapter buffers canonical `(topics, data)` events in wasm memory
under `CumulativeLogBudget` (per-call total capped at
`MAX_LOG_BYTES_PER_CALL_V1` = 64 KiB; exceeding is `501`). They are observable
output (part of `Observable` in T3). Because NEAR keeps `log_utf8` output
emitted before a trap in `ExecutionOutcome.logs`, the adapter calls `log_utf8`
with a canonical UTF-8-safe framing **only immediately before a successful
return**; on any failure (§11) the buffer is discarded and no log is emitted.
NEAR has no `log_binary`; raw invalid UTF-8 in `log_utf8` would be an
uncatchable `BadUtf8` panic, so framing must always be valid UTF-8.

---

## 8. **The single-threaded invariant**

**Invariant S (one execution context).** *During a VM run there is exactly one
instruction stream: one `pc`, one frame stack, one linear memory, one gas
counter, one host trace. No VM operation yields control to another VM
operation, and no host operation suspends the run and resumes it later: the only
suspension points are syscalls, each of which is a synchronous
request/response (reply delivered before the next instruction).*

`CONVENTIONS §3` fixes this at the MIR level: the VM implements exactly one MIR
thread. The target fields it reports, all existing in today's semantics
(`rattle: logic/semantics/language/src/Target.antt` lines 28–42), are:

```text
pointer_size = bits32        pointer_align = 4      int_max_align = 8
endianness   = little_endian page_size = 65536
max_atomic_size = 4           has_fetch = λ _ _. false
has_system_calls = true      has_mapping = false
has_threads = false          has_thread_locals = false
No atomic surface is accepted by the subset gate (CONVENTIONS §5).
This mirrors the normative target table in mir-subset-v1 §2; external
Target.antt field types still require verification against the pinned checkout.
```

**What the invariant excludes (and where it is enforced):**

| Excluded | Enforced by | Evidence it is out of the target |
|---|---|---|
| threads (`spawn`, `wait`, `wake`, `join`), thread locals | subset gate + `SUBSET` flag bit0, `ThreadLocalPointer` rejected | `Target.antt` `has_threads`/`has_thread_locals`; `has_intrinsic` filters them; "A target without threads is one core with interrupts off, so a proof there says nothing of races" (`rattle: logic/semantics/README.md`) |
| atomics, fences, `compare_exchange`/`fetch`/`swap`, `atomic_load`/`store` | gate + `SUBSET` flag bit1 | `Target.antt` `max_atomic_size`, `has_fetch`; CONVENTIONS §3 |
| coroutines / async / `await` | gate + `SUBSET` flag bit8; MIR `denotation/Coroutine` library deferred | CONVENTIONS §3, Q8 |
| promises, receipts, async callbacks | no syscall, no instruction, no state | CONVENTIONS §7, §13; NEAR calls are asynchronous promises (`docs/research/near-constraints.md`) |
| cross-contract calls and reentrancy | syscall IDs 1..=11 only (`KERNEL_CALL` ID 8 stays VM-internal with no receipt; IDs 9..=11 are compute precompiles; no NEAR `CALL`/`STATIC_CALL`) | CONVENTIONS §7, §13; NEAR cross-contract call syscalls deliberately absent |
| cross-shard receipts | same: the VM never creates a receipt, so a VM run is confined to the single contract invocation that started it | `docs/research/near-constraints.md`; Q8 |
| mapping (`map_pages`/`unmap_pages`) | `SUBSET` flag bit6, gate; guest allocator is bump/arena | CONVENTIONS §4; `rattle: library/heap/src/alloc.rt` uses `map_pages` so it must be replaced |
| target system-call intrinsics outside the closed §6.9 host-ABI allowlist | `SUBSET` flag bit7; gate name allowlist | `rattle: logic/semantics/README.md`: "a panic's `report`, a system call that every target has". The target has `has_system_calls = true`, and the gate lowers only the allowlisted host-ABI `SystemCall` names to `SYSCALL` IDs 1..=11; those calls are axiomatized foreign-call trace transitions in Phase 2 (`architecture.md` §4) |

**What the invariant does *not* exclude** — so no reader over-claims:

- **Sequential invocations.** Two calls to the same program are two separate
  runs; state continuity is only through storage syscalls (`0x01 || program_id || …`).
  Frames and `WithStorage` blocks are re-zeroed on entry, so reused Stack bytes
  are never observable across calls.
- **External actors' interleaving across transactions.** A transaction ordering
  can change what a storage read returns; that is modelled as a different host
  trace `H` (a different input to the run), not as concurrency inside a run.
- **One host call at a time** is a NEAR guarantee (a contract call executes
  synchronously); our runs rely on it (the adapter cannot be re-entered).
- **Memory aliasing** inside the one linear memory (two pointers to one block)
  is allowed and is ordinary sequential aliasing, not a race.

---

## 9. **State namespacing (state mode and registry)**

All persistent state on NEAR is byte-keyed in the contract's storage. The
interpreter owns a small set of **system keys** and maps all guest storage
accesses into a per-program **guest namespace**:

```text
  0x00 || program_id || subkey              (control/bytecode/manifest/stake records)
    subkey 0x01 || ..                      = canonical .rvm bytes (program record)
    subkey 0x02 || ..                      = manifest bytes (content-addressed)
    subkey 0x03 || ..                      = ProgramStakeRecordV1 (16-byte covered/used runtime stake)
  0x01 || program_id || guest_key           (guest-visible storage namespace)
  0x00 || 0xFE || name                      (contract config: install policy, hash-check, mode)
  0x00 || 0xFF || name                      (build info: interpreter version strings)

  [] = raw bytes; program_id is the 32-byte blake3 bytecode_hash (raw, not hex)
```

Rules:

1. **Hard-coded domain-separated prefixes.** The host adapter constructs the
   first byte (`0x00` control vs `0x01` guest) and the 32-byte program id;
   guest code supplies only `guest_key`. A guest key can therefore never name a
   program record, another program's namespace, config/build keys, or another
   program's `.rvm`/manifest regardless of bytes (NUL, slash, `..` included).
   The prefixing is mandatory in the NEAR SyscallHandler adapter and is not
   negotiable by state mode.
2. **`STORAGE_READ`/`STORAGE_WRITE`/`STORAGE_REMOVE`** operate on
   `0x01 || program_id || guest_key`. `STORAGE_WRITE` with zero-length value
   writes the empty value (NEAR `storage_write` accepts empty values);
   `STORAGE_REMOVE` deletes the key (absent no-op) to avoid storage-stake key
   bloat and post-execution `LackBalanceForState`.
3. **`STORAGE_SCAN_RANGE` is unsupported in v1.** NEAR protocol 88 has no
   native lexicographic prefix scan, and emulating one over whole-key reads
   would be unbounded and leak other programs' trie population into outer cost.
   Syscall ID 5 therefore returns `UnsupportedHostOperation` (603) before any
   charge or host effect, has no gas-v1 schedule entry, and is never advertised
   as an emulated scan. `STORAGE_READ`/`STORAGE_WRITE`/`STORAGE_REMOVE` remain
   confined to `0x01 || program_id || guest_key`.
4. **Content addressing.** A program is
   `(0x00 || hash || 0x01.., 0x00 || hash || 0x02..)`; `<hash>` =
   `manifest.bytecode_hash` = `blake3(vm_validate::canonical_hash_parts(bytecode))`. Swapping
   bytecode for another program's bytecode is detected by the hash check
   (install and, if enabled, call time). The hash excludes MANIFEST: identical
   bytecode with a different valid manifest (e.g. `entry_points`) is not
   distinguished. Required install policy: reject non-identical manifests for
   an existing program ID. Host wrappers and this policy are not implemented.
5. **Registry shape** (examples/proof-carrying-registry): one interpreter
   contract, many programs, `call`/`view` with `(program_id, selector, args)`;
   per-program state lives under its guest prefix. Program code cannot read or
   write another program's namespace; the only shared resource is the gas
   budget of a call (single-threaded, no reentrancy).
6. **Storage limits and rent.** Bytecode + manifest are paid for in NEAR
   storage rent by whoever funds the contract account; the install policy must
   make the installer pay (attached deposit ≥ measured storage cost for
   bytecode + manifest) or restrict install to the owner (Q10; security-review
   §J.3). On multi-tenant registries, **runtime storage-stake accounting is
   per program and per call**: the adapter tracks the program's covered stake
   (`attached_deposit` held at install) and the `storage_usage` delta of
   `STORAGE_WRITE`/`STORAGE_REMOVE`; a `STORAGE_WRITE` that would grow usage
   past the covered stake fails before the host effect (`601 StorageFault` /
   `705`), so a guest cannot grief the contract into
   `LackBalanceForState` after execution. `STORAGE_REMOVE` releases the
   covered stake; `storage_usage`/`account_balance` context fields let guests
   budget. There is no on-chain attestation of `proof_status` in v1.
7. **Data-section mode** has no control keys for the embedded program; the
   guest namespace still exists (`0x01 || embedded_hash || …`) if the contract
   is built with state enabled, or guest storage is disabled for a purely
   stateless contract (build-time flag, `RVM-HOST-ERR 707` for storage syscalls
   if disabled). The embedded program's id is its bytecode hash; `call` accepts
   either all-zero or that hash.
8. **Global-contract mode (NEP-591)** uses the same control/guest prefix layout
   inside the account's own local state; the global code hash isolates the
   interpreter code while each vault account isolates balance/storage stake.

---

## 10. **Error / status mapping**

### 10.1 `vm-spec::ErrorCode` → host result

`ErrorCode` (`crates/vm-spec/src/error.rs`) is `0` or `1xx..6xx`. It is frozen
once assigned. The host-facing mapping is:

| `ErrorCode` range | Meanings in v1 (exact codes) | NEAR-facing result |
|---|---|---|
| `0` `Ok` | success | NEAR success value: return bytes (§5.4); state committed |
| `100`–`116` (1xx) | container/header/section/opcode/layout/subset/branch/manifest faults | fail NEAR call: `RVM-ERR <code>`; atomic revert. At call time this means the stored bytes are not the validated bytes (or validation was skipped) — see security-review §J |
| `200`–`210` (2xx) | `StackOverflow` 200, `HeapOverflow` 201, `TypeOverflow` 202, `TableOverflow` 203, `UserAbort` 204, `Unreachable` 205, `DivisionByZero` 206, `Overflow` 207, `ShiftOutOfRange` 208, `InvalidOperand` 209, `MissingReturn` 210 | fail NEAR call: `RVM-ERR <code>`; revert. `200`–`204` mirror MIR `AbortKind` (`rattle: compiler/mir/src/body.rt`) |
| `300`–`304` (3xx) | `OutOfRegion` 300, `UnalignedAccess` 301, `BadAddress` 302, `OutOfBounds` 303, `AccessViolation` 304 | fail: `RVM-ERR <code>`; revert. Unreachable for proved-safe MIR (escape clause) |
| `400`–`402` (4xx) | `OutOfGas` 400, `GasScheduleMismatch` 401, `GasOverflow` 402 | fail: `RVM-ERR <code>`; revert. `400` = the gas-kill escape; `401`/`402` are configuration/internal faults |
| `500`–`503` (5xx) | `IllegalSyscall` 500, `BadSyscallArgument` 501, `HostError` 502, `ReadOnlyMode` 503 (mutation in view mode) | fail: `RVM-ERR <code>`; revert |
| `600`–`603` (6xx) | `ContextFault` 600, `StorageFault` 601, `InternalError` 602, `UnsupportedHostOperation` 603 | fail: `RVM-ERR <code>`; revert |
| `700`–`708` (7xx) | host-ABI / pre-VM errors (§10.2) — **not** `ErrorCode` variants | fail: `RVM-HOST-ERR <code>`; revert |
| — (no code) | NEAR-level failure: outer wasm gas exhausted, wasm trap/abort (allocator OOM), contract `panic` from our own message | NEAR execution failure (`GasExceeded`, `HostError`, ...); revert. Not a VM outcome; §10.3 |

The **contract's rule** is uniform: `0` → success bytes; anything else → fail
the NEAR call with the canonical message. Some hosts return a generic execution
failure whose message contains the panic string; that is how the code reaches
off-chain callers. Off-chain replay/attestation reads the code from a
`vm-conformance` replay (which returns the full outcome record) or from the
receipt error message.

### 10.2 Host-ABI codes (7xx, frozen)

These are implemented as `vm-interp::abi::HostCode` (CONVENTIONS §15), separate
from `vm-spec::ErrorCode`. Numeric/name conversion and `Display` are available;
host wrappers that emit these codes are not yet implemented. The table defines
the intended host failure semantics, not existing call sites:

| Code | Name | Raised when |
|---|---|---|
| 700 | `BadRequest` | request envelope malformed, wrong `abi_version`, trailing bytes, oversize, bad `program_id` length |
| 701 | `UnknownProgram` | state mode: no `p/<hash>`; all-zero `program_id` in state mode |
| 702 | `BadSelector` | `entry_selector >= manifest.entry_points.len()` |
| 703 | `BadEntryArgs` | args_len over `MAX_CALL_ARGS_BYTES_V1`, input slice exceeds Heap, or entry signature mismatch |
| 704 | `ProgramMismatch` | stored bytecode manifest/hash mismatch; manifest ids ≠ interpreter constants; embedded hash ≠ requested id |
| 705 | `InstallRejected` | install policy refusal; hash ≠ manifest; manifest invalid/`VerifiedRuntime`; structural check failed |
| 706 | `BudgetUnavailable` | prepaid gas too small to derive a VM budget (`vm_budget == 0` or below a pinned floor) |
| 707 | `UnsupportedOperation` | operation not compiled into this build (installation in data-section mode; storage syscalls in a no-storage build) |
| 708 | `ReturnTooLarge` | encoded return exceeds `MAX_RETURN_BYTES_V1` |

### 10.3 Host-level failures (not VM codes)

A NEAR outer-gas exhaustion, a wasm trap, or an allocator OOM in the interpreter
is a NEAR execution failure with no VM status. Theorems treat these as the
"host failure" escape / infrastructure failure (trust-model §4.1 clause 2;
T3 `VmEndsHostFailure`). They must not occur for a run that completes within its
inner budget once the §7.4 invariant holds (T6/T8).

---

## 11. **Atomic revert and failure semantics**

- NEAR reverts a failed contract call atomically: storage writes made earlier in
  the call are discarded, state is not committed, and the receipt reports the

[Showing lines 1-824 of 1016 (50.0KB limit). Use offset=825 to continue.]