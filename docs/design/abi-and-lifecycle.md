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
  MIR bodies  (rattle bodies; packed MIR, mir_encoding = 1)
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
                     ├─ init VM           (regions Executable|ReadOnly|Heap|Stack, gas-v1 budget)
                     ├─ step loop         vm-exec-core::step (one instruction per iteration)
                     │     ├─ charge gas-v1 BEFORE the instruction's effects
                     │     ├─ on SYSCALL: SyscallHandler::ecall -> NEAR host adapter
                     │     ├─ on trap/abort: terminal status -> fail the NEAR call
                     │     └─ on return from depth-0 frame: terminal success
                     ├─ encode return bytes (or fail: RVM-ERR <code>)
                     └─ NEAR: success commits storage + return bytes; failure reverts atomically
```

Two modes for holding the program (Q3, CONVENTIONS §14):

| Mode | Program bytes live in | Install | Writes to contract state on install | Serves |
|---|---|---|---|---|
| **state** (default for multi-program contracts) | NEAR contract storage, `p/<hash>`, `m/<hash>` | `__vm_install` call (permissioned) | yes (bytecode + manifest) | many programs per interpreter contract (registry) |
| **data-section** (small single-program contracts) | interpreter wasm data section (Rust `static [u8]`) | none: deployed with the wasm | no | one program per contract |

The interpreter binary is identical in both modes except for the loader it is
built with; `call`'s request format is the same (§4). Guest addresses never
depend on where the wasm data section landed: in both modes the loader copies
the canonical container into the fixed `Executable` region at address 0 (§6).

---

## 2. **Deployment: from a Rattle verdict to bytes in state**

### 2.1 Stage table

| # | Stage | Producer | Input | Output | Failure is reported as |
|---|---|---|---|---|---|
| 1 | Rattle verify | `rattle build` / AnTT (`rattle: docs/THREAT_MODEL.md`) | Rattle source + proofs | verdict; `rattle_commit` | not this project's error; recorded in the manifest as `proof_status` (at most `VerifiedSource`) |
| 2 | MIR extraction | `rattle bodies ROOT` (`rattle: compiler/cli/src/arguments.rt`) | verified crate | packed MIR bodies | parse error in `rattle-mir-lower` |
| 3 | Subset gate + lower | `rattle-mir-lower` | MIR bodies | `program.rvm`, manifest (CONVENTIONS §10) | gate rejects a construct by name (`docs/design/mir-subset-v1.md`) |
| 4 | Validation | `vm-validate` | `.rvm`, manifest | `Valid` or the first `ErrorCode` 1xx (bytecode-v1 §12) | `1xx` codes, e.g. `107 BadOpcode`, `108 SubsetViolation`, `112 BadBranchTarget` |
| 5 | Install (state mode) | `__vm_install` on the interpreter contract | `InstallRequestV1` (§3.2) | `p/<hash>`, `m/<hash>` in contract state | `RVM-HOST-ERR 705` (or a validator `1xx` if full validation is compiled in) |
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
- **`manifest`** — `ContractDeployManifestV1` (CONVENTIONS §10; bytecode-v1 §3.9;
  canonical LE encoding in `vm-spec::manifest`). Fields: `schema_version` = 1,
  `profile_id` = `rattle-vm-v1`, `rattle_commit` (40 hex), `mir_encoding` = 1,
  `abi_version` = 1, `gas_schedule_id` = `gas-v1`, `translator_version` = 1,
  `proof_status` ∈ {`Unproven`, `VerifiedSource`, `VerifiedRuntime`},
  `bytecode_hash` (32 bytes), `entry_points` (list of `FUNCTIONS` indices).
- **`bytecode_hash`** = `blake3(vm_validate::canonical_hash_bytes(bytecode))`:
  the reconstructed canonical container **without** optional `MANIFEST`, with
  a six-entry directory and tags 1..=6 (not simple truncation), avoiding self-reference
  (bytecode-v1 §3.9). The hash is also the **program id** used as the state key
  suffix and in `call` requests (§4, §9).
- **What the hash does and does not commit to.** It binds the exact bytes that
  will execute to the manifest that names the profile/AIB/gas/translator versions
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
   `vm-spec::manifest::validate`). `proof_status == VerifiedRuntime` is
   **rejected** in v1 (nothing can claim it: trust-model §6); `Unproven` is the
   deployment-policy default without attestation; helpers can explicitly encode
   `VerifiedSource` metadata but do not attest it.
4. `blake3(vm_validate::canonical_hash_bytes(bytecode)) == manifest.bytecode_hash` — else `705 InstallRejected`.
   A zero `bytecode_hash` is rejected (it is the reserved "embedded" program id,
   §4).
5. Header/directory/`SUBSET` structural re-check (magic, version, ABI, profile,
   section order and bounds, canonical packing, `SUBSET` all-zero flags and
   `pointer_bits = 32`, `page_size = 65536`) — a cheap subset of
   `vm-validate` (bytecode-v1 §12 items 1–4); failures surface as the
   corresponding `1xx` code or `705`. Whether the **full** opcode-stream
   validation of `vm-validate` runs here is the on-chain/off-chain gap discussed
   in security-review §J; v1 default (Q5) is that full validation is off-chain
   and the interpreter is hardened against arbitrary bytes.
6. `entry_points` is strictly increasing, duplicate-free, and every index is
   `< function_count` (needs the `FUNCTIONS` header only, cheap).
7. Store:
   - `p/` ‖ hash32 → `.rvm` bytes
   - `m/` ‖ hash32 → manifest bytes
   and emit an install log event. If any host write fails, fail the call
   (`RVM-HOST-ERR 705`); NEAR reverts the partial writes.

`__vm_validate` is the same check without the store and without the install
policy gate (a dry run that returns the same codes). `__vm_program_info`
(§3.3) is read-only and never calls the VM.

Data-section mode has no install step: the bytes are validated at build time by
the same `vm-validate` and embedded; the contract's code hash commits to them.

---

## 3. **The on-chain surface (contract ABI v1)**

NEAR dispatches a transaction to a wasm export by its **method name**. The
interpreter exports at most three names; the set is fixed by
`CONTRACT_ABI_VERSION_V1`. Every request is hand-decoded (no serde/JSON in the
runtime, CONVENTIONS §13); every integer is little-endian; every variable-length
byte string is `u32` length + bytes (Borsh-compatible).

| NEAR method (wasm export) | Required | Input | Output on success | Used in |
|---|---|---|---|---|
| `call` | yes | `CallRequestV1` (§4) | the entry point's return bytes (§5.3) | both modes |
| `__vm_install` | state mode only | `InstallRequestV1` (§2.3) | empty | state |
| `__vm_validate` | optional | `InstallRequestV1` | empty | either |
| `__vm_program_info` | optional | `ProgramInfoRequestV1` (§3.3) | manifest bytes | state |

There is **no wasm export per MIR function**; the entry point is data in the
manifest (CONVENTIONS §14). A new program does not change the interpreter's
exports.

### 3.1 Common response rule

- **Success**: return the success bytes. NEAR commits the call's storage changes.
- **Failure**: the contract must **fail the NEAR call** (panic with a fixed,
  short ASCII message; no attacker-controlled bytes in it) so NEAR reverts
  storage and logs atomically. Returning a success value that carries an error
  code would commit state and is forbidden (CONVENTIONS §3; trust-model §4.3).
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
  u32       entry_selector     -- index into manifest.entry_points (0-based)
  u32       args_len
  u8[args_len] args            -- §5.2 canonical entry-argument bytes
```

Rules:

- **Selector = index, not function index.** `entry_selector` selects
  `manifest.entry_points[entry_selector]`, which is a `FUNCTIONS` index. The
  caller can never name a raw function index; only manifest-declared entry
  points are reachable from the host. `entry_selector >= entry_points.len()` →
  `RVM-HOST-ERR 702 BadSelector`. `entry_points` is strictly increasing and
  duplicate-free so the mapping is canonical (and validated at install, §2.3).
- **Program selection.** All-zero `program_id` is reserved and never a valid
  blake3 digest (install rejects a zero hash):
  - data-section mode: selects the embedded program;
  - state mode: `RVM-HOST-ERR 701 UnknownProgram` (a state-mode contract has no
    default program in v1).
  A non-zero id in data-section mode must equal the embedded manifest's
  `bytecode_hash`, else `704 ProgramMismatch`.
- **`args_len`** must equal the sum of the entry function's parameter storage
  sizes as encoded in §5.2 (and both are bounded: `MAX_CALL_ARGS_BYTES_V1` =
  1 MiB proposed, §14) — mismatch or non-canonical args → `RVM-HOST-ERR 703
  BadEntryArgs`, checked **before** the VM starts.
- The table above is re-checked at call time against the manifest:
  - stored bytecode's header `profile_id`/`abi_version`/`bytecode_version` must
    equal the interpreter's constants (`103`/`114`/`102` if not),
  - manifest `gas_schedule_id` must equal the compiled-in schedule id (`401
    GasScheduleMismatch`), `profile_id`/`abi_version` must match the interpreter's
    constants; `translator_version` must be in `1..=current` (`704 ProgramMismatch`).
    Equality is reserved for future runtime-verification claims (§14.3),
  - manifest `bytecode_hash` must equal
    `blake3(vm_validate::canonical_hash_bytes(bytecode))` for the stored `p/<hash>`
    bytes (reconstructing the canonical manifest-less container). v1 policy: hash is verified at install; at call time a cheap header
    /directory/`SUBSET` re-parse is mandatory and a full re-hash is performed
    only if the deployer enabled `c/verify_hash_on_call` (it costs O(len) inner
    gas; see security-review §A.11).

---

## 5. **Entry-point ABI: selector → locals → return**

### 5.1 Selector resolution

```text
selector s  -->  fn_index = manifest.entry_points[s]          (bound: s < len)
            -->  F = FUNCTIONS[fn_index]                      (bound: fn_index < function_count)
```

`F` supplies `param_count`, the per-local `(offset, size, ty)` entries
(bytecode-v1 §3.3), and `return_ty`. By construction, locals `0..param_count-1`
are the parameters. The top-level frame is built exactly like a `CALL` target
(bytecode-v1 §4.5), except no caller frame exists and the call result is the
encoded return value.

### 5.2 Argument encoding ("canonical value encoding", CVE)

The argument bytes are a concatenation, **in parameter order**, of each
parameter's canonical value encoding. The encoding is the same one used for
returns; it is layout-exact, and for padding-free records with `u8` enum tags it
coincides with Borsh.

| Parameter type (`TYPES` kind) | Bytes | Canonicality rules (decode rejects `703`) |
|---|---|---|
| `Unit` (0) | 0 | — (Unit parameters are allowed and consume no bytes) |
| `Bool` (1) | 1 | byte ∈ {0, 1} |
| `Int` (2) | `size` (1/2/4/8) | unsigned/signed value; the slot is the LE bit pattern zero-extended to 64 bits (bytecode-v1 §1); a signed value's high bytes must be a valid two's-complement pattern of that width (all bit patterns are valid for the width) |
| `Ref` (3) | 4 | a `u32` guest address, LE; **not dereferenced or validated at decode time** — any 32-bit value is accepted as a pointer value; using it later is the program's business (`3xx` faults if invalid) |
| `Record` (4) | `TYPES[ty].size` | bytes of the canonical layout; padding bytes must be zero; each field's bytes canonical per its type recursively (scalars and nested aggregates) |
| `Enum` (5) | `TYPES[ty].size` | tag bytes at `tag_offset` (LE, `tag_size`) must equal one of the declared variant discriminants; that variant's fields' bytes canonical; bytes outside the selected variant's fields and tag must be zero (inactive fields may overlap active fields) |
| `Array` (6) | `TYPES[ty].size` | `count` elements of `elem_stride` bytes, each canonical; padding inside an element (stride > elem size) must be zero |

- **No pointers are relocated.** References are `u32` guest addresses chosen by
  the guest, not by the host; a host-supplied `Ref` is just a number. (A host
  that wants to pass bytes passes them in guest memory; with no constructor
  syscall in v1, callers pass serialized values and the program reads storage or
  the context. This is deliberate: v1 has no host-allocated memory.)
- The host **must not** read past `args_len` or below 0; the sum of parameter
  sizes is computed with checked arithmetic from `TYPES`/`FUNCTIONS` (validator
  checked it fits `local_bytes`); if the sum ≠ `args_len` → `703`.

### 5.3 Decoding into the entry function's locals

The interpreter creates the entry frame at the bottom of the `Stack` region
(§6.2), with `frame_base = Stack.base`. Deterministic order:

1. Zero the frame: `local_bytes` + `temp_bytes` bytes, and the operand stack
   area (bytecode-v1 §4.2). All locals start at 0.
2. For each parameter `i` in `0..param_count-1`:
   - scalar or `Unit`: write the 64-bit canonical slot word at
     `frame_base + local.offset` (8 bytes; `Unit` = 0, `Bool` = 0/1, `Int` =
     zero-extended bit pattern, `Ref` = low 32 bits, upper zero).
   - aggregate (`Record`/`Enum`/`Array`): copy the `TYPES[ty].size` bytes of the
     CVE from the argument buffer into `frame_base + local.offset` (local
     storage is `align_up(size, 8)` bytes per bytecode-v1 §3.3, so it fits).
3. `args_len` must be exactly consumed; remaining bytes → `703` (checked before
   the copy in practice: sum-of-sizes == `args_len` is verified first).
4. The entry frame's `heap_mark` is the heap base (arena bump pointer at
   `Heap.base`); its operand stack is empty (depth 0); `pc` = the entry
   function's `code_offset`.

No other memory is written before the first instruction. In particular the
`Executable` and `ReadOnly` regions and the heap are untouched; a run that traps
at instruction 0 has still produced a well-defined state.

### 5.4 Return encoding

The VM run ends successfully when the **depth-0 frame** executes `RETURN` and
pops its result slot (a `RETURN` from a deeper frame is the `CALL` return path,
bytecode-v1 §4.5, and does not end the run):

1. Let `ty = F.return_ty`.
2. Scalar/`Unit`: encode the slot in `TYPES[ty].size` bytes LE (`Bool` 1 byte,
   `Int` low `size` bytes of the canonical zero-extended pattern, `Ref` 4 bytes,
   `Unit` 0 bytes). Canonical slot invariant (bytecode-v1 §1) makes this exact.
3. Aggregate: the popped slot is an address of a block of `TYPES[ty].size` bytes.
   Check `[addr, addr+size)` lies in a readable region (else `3xx` — an invalid
   return pointer is a trap, not a truncation), check `size <=
   MAX_RETURN_BYTES_V1`, copy the bytes out, and remove trailing zero padding
   **only if** the manifest/ABI says so — v1 returns the full layout bytes
   (padding included, zero), so the result is a pure function of the layout.
4. `size > MAX_RETURN_BYTES_V1` → `RVM-HOST-ERR 708 ReturnTooLarge` (checked
   before copying; proposed cap 1 MiB, §14).
5. Return the bytes as the NEAR success value. Then tear the frame down and
   restore the heap arena (irrelevant to the output; no host state was written
   except through syscalls).

An empty return (`Unit`, or an empty aggregate) is the empty byte string and is a
valid NEAR success value.

### 5.5 Faults *during* decode or return

| Situation | Code |
|---|---|
| envelope malformed, wrong ABI, trailing bytes, oversize | host `700` |
| unknown program / embedded mismatch | host `701` / `704` |
| selector out of range | host `702` |
| args not canonical or wrong length; unknown enum discriminant; nonzero padding | host `703` |
| entry function missing / not terminated / bad layout discovered at load | `1xx` (e.g. `110`, `116`, `109`) |
| aggregate return pointer out of region | `3xx` (`300`/`303`) |
| return larger than the cap | host `708` |
| `RETURN` on an empty operand stack / `MissingReturn` | `209 InvalidOperand` / `210 MissingReturn` |
| `OUT_OF_GAS` before completing | `400` |

All of these are terminal for the call; none can leave state behind (§11).

---

## 6. **Interpreter initialisation**

### 6.1 Memory layout (fixed, deterministic, independent of the host)

Layout follows `vm-interp::compute_layout` (memory-model §2.1):

```text
Executable: base 0; size = round_up(container_bytes, 64 KiB)
ReadOnly:   base = end Executable; size = round_up(statics_total, 64 KiB)
remaining = caller_memory_size - end ReadOnly  // reject if negative
Stack.size = min(max_stack_bytes, remaining)   // reserve first
Heap.size  = min(max_heap_bytes, remaining - Stack.size)
Heap.base  = end ReadOnly
Stack.base = end Heap
stack_limit = Stack.base + Stack.size
```

Backing memory ends at `stack_limit`; unused caller capacity is unmapped.
Executable/ReadOnly are 64 KiB-rounded. Heap/Stack use the exact remaining
capacity without another rounding pass. Default totals give aligned bases;
arbitrary caller totals can give a non-page-aligned Stack base, whose
page-granular isolation remains an integration obligation (memory-model §2.1).
The 4 KiB pricing overlay is distinct from this layout. The default region
sum fits NEAR's 64 MiB initial / 128 MiB maximum, but metadata and scratch
allocations also consume wasm memory (interpreter §9).

- `Executable.base = 0`. Address 0 is therefore a readable address (bytecode
  bytes). It is not a valid *pointer value* in the MIR sense (Rattle pointers
  reach only their own block, `rattle: logic/semantics/README.md`), and no MIR
  operation produces 0 as a valid reference; this is recorded as a
  defense-in-depth note in security-review §A.13.
- Rights: `Executable` read-only, `ReadOnly` read-only (`STORE` →
  `304 AccessViolation`), `Heap` and `Stack` read-write (`STORE` into
  `Executable`/`ReadOnly` → `304`). `LOAD` may read any of the four
  (bytecode-v1 §6.1). `UNALIGNED` projections bypass the alignment check only
  (bytecode-v1 §6.1).
- Loading: copy the `.rvm` bytes into `Executable` at base 0 (in data-section
  mode from the embedded static — *copy*, not slice: guest addresses must not
  depend on where wasm put the static); copy each `STATICS` entry to
  `ReadOnly.base + offset` **before** installing ReadOnly permissions
  (bytecode-v1 §3.6). `Heap` and `Stack` are zero
  (fresh wasm instance, and the interpreter never writes them before §5.3).
- The page table (warm/dirty bits per logical page) starts **all cold/clean**;
  the interpreter's own pre-guest copies do not warm pages (pricing overlay
  only; CONVENTIONS §4 "must not change observable program behavior").
- Storage-key warm/cold (adapter-owned per-call empty warm set, CONVENTIONS §7) is a *different*
  notion from memory-page warm/cold: it is an input to storage syscalls, carried
  in the host trace (§12 item 8), not a memory page state.

### 6.2 Initialisation sequence

1. Decode request, select and load program bytes (§4), decode manifest, check
   header/`SUBSET` (§4), compute the region layout (above); if any layout size
   would exceed `limits.max_memory_bytes` → `MalformedContainer` (100).
   Implemented in validation and interpreter load via `layout_fits_for`:
   checked aligned Executable + aligned ReadOnly + heap cap + stack cap,
   before guest memory allocation (zero page size or overflow also rejects).
2. Derive `vm_budget` only from the call's deterministic inputs: `prepaid_gas`
   minus a pinned overhead, scaled by a pinned conversion (§7.4; Q4).
   `env::used_gas()` may be logged for diagnostics but must not enter any
   branch that changes the outcome. Create `GasMeter::new(vm_budget)` and charge
   the checked load-time `mem_init` for `bytecode_len + sum(static bytes) +
   entry_frame_bytes` (`gas-v1` §3.4) **before** guest-memory allocation/copy;
   charge failure is `OutOfGas` (400) with the meter unchanged and no interpreter.
3. Copy bytecode to `Executable`, statics to `ReadOnly` (only after the load
   charge succeeds).
4. Build the entry frame (§5.3): zero locals/temp/stack area, decode and place
   arguments.
5. `pc` = entry function's `code_offset`, frame depth 1, heap bump = `Heap.base`.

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
  //   decode at pc (Executable region, instruction boundary guaranteed for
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
   Static validation currently checks depths, not typed-stack consistency.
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

| VM syscall (ID, arity) | NEAR host surface | Guest-observable result |
|---|---|---|
| `GAS_LEFT` (1, 0) | `GasMeter::remaining()` | remaining `gas-v1` cycles |
| `READ_CONTEXT` (2, 2) | predecessor/signer/deposit/height/timestamp | bytes written (Borsh `ReadContextV1`) |
| `STORAGE_READ` (3, 4) | storage read of `g/<hash>/` ‖ key | bytes read (0 if absent) |
| `STORAGE_WRITE` (4, 4) | storage write of `g/<hash>/` ‖ key | 0 |
| `STORAGE_SCAN_RANGE` (5, 4) | bounded prefix scan inside `g/<hash>/` | bytes written |
| `EMIT_LOG` (6, 4) | host log | 0; log entry order = call order |

No `call`, `static_call`, `return`, promise, precompile, or cross-contract
operation exists in v1 (CONVENTIONS §7, §13). NEAR's cross-contract mechanism is
asynchronous receipts; the VM has no representation for it.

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
| `SyscallFault` | illegal ID, bad argument, host error | `500`–`502` |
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
  `vm_budget = floor((prepaid_gas - pinned overhead) / k)`, where `k > 0`
  has units **outer-gas units per VM cycle**. Reject insufficient prepaid gas
  before subtraction. Overhead must be deterministic/prepaid-based, never
  observed `used_gas`. Both constants depend on (interpreter build,
  NEAR protocol release) and are re-measured per release (Q4).
- **The invariant to hold**: for successful charged steps/syscalls, the outer wasm
  + host gas that NEAR charges must be **no more than** `k` × the inner charge
  for the same work. Pinned overhead additionally bounds terminal decode,
  validation and error return, including failed-charge attempts that spend zero
  inner gas or fail after earlier successful charges. The call-level bound is
  `outer(call) <= pinned overhead + k * vm_spent(call)`. Because inner charges use declared buffer sizes (not actual
  bytes) and every opcode has a positive cost, the schedule can be chosen as an
  upper bound on measured outer cost per inner cycle. If this invariant
  fails, a run the inner meter would let finish can be killed by the outer
  meter — a result that depends on the NEAR/Wasmtime version, i.e. a
  determinism break, not just a fairness issue. Phase 0 measures worst-case
  charged-step ratios and absolute terminal failed-charge costs;
  Phase 3 option (c) has to justify the constants (verification-plan T8).
- `env::used_gas()` may be observed for diagnostics; it must never influence a
  branch that decides success vs failure.

### 7.5 Logs

`EMIT_LOG` → adapter → host log; logs are appended to the host trace in call
order. They are observable output (part of `Observable` in T3). Per-call total
log bytes are capped (`MAX_LOG_BYTES_PER_CALL_V1` = 64 KiB; vm-spec::limits);
exceeding the cap is a syscall-argument fault (`501`) — or `603` if the host
refuses; the rule must be pinned in `syscalls-v1.md`. On any failure (§11) the
call reverts and logs are not part of the successful outcome.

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
has_system_calls = false     has_mapping = false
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
| cross-contract calls and reentrancy | syscall IDs 1..=6 only (no `CALL`/`STATIC_CALL`); no receipt creation | CONVENTIONS §7, §13; `ashen: crates/vm-spec/src/lib.rs` call syscalls deliberately absent |
| cross-shard receipts | same: the VM never creates a receipt, so a VM run is confined to the single contract invocation that started it | `docs/research/near-constraints.md`; Q8 |
| mapping (`map_pages`/`unmap_pages`) | `SUBSET` flag bit6, gate; guest allocator is bump/arena | CONVENTIONS §4; `rattle: library/heap/src/alloc.rt` uses `map_pages` so it must be replaced |
| MIR system-call intrinsics other than `report` | `SUBSET` flag bit7; `has_system_calls = false` | `rattle: logic/semantics/README.md`: "a panic's `report`, a system call that every target has" |

**What the invariant does *not* exclude** — so no reader over-claims:

- **Sequential invocations.** Two calls to the same program are two separate
  runs; state continuity is only through storage syscalls (`g/<hash>/…`).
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
  p/  [32]  = canonical .rvm bytes           (program record)
  m/  [32]  = manifest bytes                 (program metadata; content-addressed)
  g/  [32]  /  [guest key]                   (guest-visible state of program <hash>)
  c/  [name]                                (contract config: install policy, hash-check flag, mode)
  b/  [name]                                (build info: interpreter version strings; informational)

  [] = raw bytes; the 32 is the blake3 bytecode_hash (raw, not hex)
```

Rules:

1. **Disjoint, fixed-length prefixes.** System keys begin with `p/`, `m/`, `c/`,
   `b/`; guest keys always start with the 35-byte prefix `g/`‖hash‖`/`. Guest
   code supplies only the suffix; the host constructs the full key. A guest
   key can therefore never name a program record, another program's namespace,
   or config: any bytes the guest passes (including `/`, NUL, or `..`) sit
   inside the suffix.
2. **`STORAGE_READ`/`STORAGE_WRITE`** operate on `g/<hash>/`‖guest_key.
   `STORAGE_WRITE` with zero-length value: v1 semantics = write the empty value
   (NEAR `storage_write` accepts empty values); a delete operation is **not** in
   the v1 syscall set (no `storage_remove`), so a program that wants absence
   semantics must encode its own marker. (Proposed rule for `syscalls-v1.md`.)
3. **`STORAGE_SCAN_RANGE`** is confined to `g/<hash>/`: the host scans the host
   range `[g/<hash>/‖prefix, …)` with a bound derived from the fixed prefix
   (never by incrementing the guest prefix, which can overflow/unboundedly
   spill), stops when the result would exceed `out_len` or the per-call scan
   budget, and **strips exactly 35 bytes** from each returned key. Returned keys
   are in NEAR's lexicographic byte order, which equals the order on the
   stripped suffix within the namespace. A guest prefix that is empty scans its
   whole namespace.
4. **Content addressing.** A program is `(p/<hash>, m/<hash>)`; `<hash>` =
   `manifest.bytecode_hash` = `blake3(vm_validate::canonical_hash_bytes(bytecode))`. Swapping
   bytecode for another program's bytecode is detected by the hash check
   (install and, if enabled, call time). The hash excludes MANIFEST: identical
   bytecode with a different valid manifest (e.g. `entry_points`) is not
   distinguished. Required install policy: reject non-identical manifests for
   an existing program ID. Host wrappers and this policy are not implemented.
5. **Registry shape** (examples/proof-carrying-registry): one interpreter
   contract, many programs, `call(program_id, selector, args)`; `all_worker_
   state` per program lives under its prefix. Program code cannot read or write
   another program's namespace; the only shared resource is the gas budget of a
   call (single-threaded, no reentrancy).
6. **Storage limits and rent.** Bytecode + manifest are paid for in NEAR
   storage rent by whoever funds the contract account; the install policy must
   make the installer pay (attached deposit ≥ storage cost) or restrict install
   to the owner (Q10; security-review §J.3). There is no on-chain attestation
   of `proof_status` in v1.
7. **Data-section mode** has no `p/`/`m/` keys for the embedded program; the
   guest namespace still exists (`g/<embedded hash>/…`) if the contract is
   built with state enabled, or guest storage is disabled for a purely
   stateless contract (build-time flag, `RVM-HOST-ERR 707` for storage
   syscalls if disabled). The embedded program's id is its bytecode hash; `call`
   accepts either all-zero or that hash.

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
| `500`–`502` (5xx) | `IllegalSyscall` 500, `BadSyscallArgument` 501, `HostError` 502 | fail: `RVM-ERR <code>`; revert |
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
| 703 | `BadEntryArgs` | args length ≠ sum of parameter sizes; non-canonical scalar/enum/padding |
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
  failure (example: `RVM-ERR 400`). The VM therefore does not need transactional
  memory: it mutates its linear memory freely and commits only through host
  calls, which revert together on failure (architecture §6). This is an
  assumption about NEAR until the host abstraction is proved (verification-plan
  T5); it is also what maps `OutOfGas` onto the "unless the process is killed"
  escape of `rattle: compiler/backend/refinement/README.md` (trust-model §4.3).
- **A failed call must be a NEAR call failure.** A success value carrying an
  error code would commit the call's writes — wrong. So the contract panics on
  every non-zero status, with the canonical message (§3.1).
- **No partial observability inside a failed call.** Logs emitted before the
  failure and guest memory are not part of the outcome; a syscall that
  succeeded before a later trap has no visible effect once NEAR reverts. A
  failed call's only visible result is (failure, code).
- **What is *not* reverted**: nothing in the contract's storage survives, but
  the caller paid gas; the interpreter contract's own account balance changes
  are chain-level and out of scope.
- **Traps never catch.** There is no guest-level exception handler: every
  `ErrorCode` terminates the call (MIR: "A fault is undefined behavior, which a
  proof has to rule out. An abort is defined, and says why it happened",
  `rattle: logic/semantics/README.md`).

---

## 12. **Replay and determinism checklist**

A run is determined by: bytecode `B`, manifest `M`, call input `I` (the entry
selector and arg bytes), host trace `H` (context, storage replies, warm/cold
classification, log acknowledgements), and VM budget `G`. Two replayers that
agree on these must agree on the outcome bit-for-bit. The checklist — each item
is "how it is pinned / how it is checked":

| # | Source of nondeterminism | Pinned by | Checked by |
|---|---|---|---|
| 1 | Target width | `pointer_size = bits32`, little-endian, wasm page 64 KiB; `SUBSET.pointer_bits = 32`, `page_size = 65536`; `usize`/`isize` 32-bit | `vm-validate` (`SubsetInfoV1::validate`); native unit tests; wasm32 build (not execution tests); `docs/design/bytecode-v1.md` §1 |
| 2 | Floating point | none in v1: `SUBSET` flag bit2 must be 0; gate rejects `f32`/`f64`, `MulAdd`, `RoundingCast`, `ChooseBits`, `any_nan` | gate (CONVENTIONS §5), validator, T7 |
| 3 | Threads/atomics/scheduling | excluded (§8); `SUBSET` flags bits 0,1,6,7,8 = 0; single instruction stream | gate, validator |
| 4 | Guest addresses | deterministic bump/arena over the fixed layout; `heap_mark` restored on frame exit; no RNG, no ASLR-like behaviour | `vm-memory` tests; T1 (the machine is deterministic); *any* placement is sound because proofs quantify over every placement ("the machine picks addresses, so a proof has to cover every placement", `rattle: logic/semantics/README.md`) so the VM need not match the reference interpreter's random addresses (`rattle: compiler/interpreter/README.md`: "A new block goes at a random address…") |
| 5 | Uninitialized bytes | fresh wasm instance (memory zeroed); frame locals/temp/operand stack zeroed on entry; `ALLOC_STORAGE` zero-fills; `CONSTRUCT` zero-fills and zero-pads; statics copied from `STATICS`; no read of uninitialized memory is possible | interpreter tests; review (security-review §G.1) |
| 6 | Clocks / randomness | none: no `std::time`, no RNG syscall (`RANDOM_BEACON` dropped, `docs/design/ashen-alignment.md` §4); `block_timestamp` reaches the guest only through `READ_CONTEXT`, as an input in `H` | gate/syscall table; T5 |
| 7 | Gas | `gas-v1` schedule id in the manifest; compiled-in tables == `docs/gas-schedules/gas-v1.json` (conformance test); who pays what at each call site fixed (including load-time `mem_init`); no wall-clock; charge-before-effect; all arithmetic checked | `vm-conformance` JSON-vs-table test, gas snapshots; `vm-interp` load-charge/boundary tests; T6 |
| 8 | Memory-page warm/cold | derived only from the deterministic access trace and fixed layout; pricing overlay never changes faults or values (CONVENTIONS §4) | memory-model tests; T6 G5 |
| 9 | Storage warm/cold | **input** `H`: per-access classification from the adapter's per-call warm set, which starts empty at call entry and is derived only from this call's own access trace, independent of NEAR caches/state; not computed by the VM; must not change storage *replies*, only gas | T5/T6; `docs/design/syscalls-v1.md` §6; Q4 |
| 10 | Host replies (context, storage values, scan results, log ack) | input `H`; a replayer must replay `H` (or re-execute the same transaction in the same state), not recompute from a different snapshot | T5 planned; current harness records IDs/args only, not replies or warm sets; full `H` capture pending |
| 11 | Encoding | every container/manifest/request encoding is canonical LE: fixed section order, zero padding, no trailing bytes, no alternative forms (no LEB128 overlong forms in v1) | `vm-validate`, `vm-spec` unit tests; bytecode-v1 §2–§3; T7 |
| 12 | Hashing | `bytecode_hash` = `blake3(vm_validate::canonical_hash_bytes(bytecode))`; pin the deploy tool's hash library in the dossier; v1 hash is 32 bytes | canonical embedded/external byte equality unit test in `vm-validate`; known blake3 digest vector remains pending (validator does not hash) |
| 13 | Iteration order | no `HashMap`/`HashSet` anywhere in `vm-*` (no std; no hash maps); all iteration over slices/arrays in declared order; scan results in lexicographic order | review/CI lint (security-review §G.2) |
| 14 | Fault precedence | decode/fetch → opcode/predecode charge → operand/stack → place/address → alignment → region/bounds/permission → arithmetic/overflow → syscall status (bytecode-v1 §6.1); tests pin the code for multi-fault inputs | decode-before-charge regression required (unknown opcode with zero gas → `BadOpcode`); T1 "first applicable rule" |
| 15 | Integer semantics | width/signedness from the instruction (`ArithType`) or `TYPES`; wrapping/strict/saturating per bytecode-v1 §6.4; shifts masked per `operators.rt`; `usize`/`isize` are 32-bit; no host-width `usize` inside guest-visible arithmetic | operator table unit tests; differential execution vs `rattle interpret --seed N` pending (runner stub) |
| 16 | Syscall argument validation order | fixed order in `vm-syscalls` (ID → arity → region/permission → lengths/overflow → out-buffer budget → charge → host) | unit tests; T5 |
| 17 | `usize` / native-vs-wasm differences | guest-visible quantities are fixed-width (`u32`/`u64`); `usize` only for Rust slice lengths; native unit tests and wasm32 release build are separate checks; wasm execution tests pending | no CI configuration yet; target-execution evidence pending |
| 18 | Manifest pinning at call time | profile/abi/bytecode-version/gas id checked against the interpreter's constants; `proof_status` is never read by the interpreter | §4 table; tests |
| 19 | Outer wasm gas | **not** part of the semantic state: excluded from `Observable`; must never bind before the inner budget (§7.4) | Phase 0 measurements; T8(c) budget derivation; Q4 |
| 20 | Interpreter build & NEAR protocol | not a per-run input; recorded in the verification dossier and (optionally) `b/build`; re-pinning after any protocol release | §13; roadmap risk table |

If any item is not pinned, a manifest may not claim a deterministic execution for
that input; the honest label stays `Unproven`/`VerifiedSource` (trust-model §6).

---

## 13. **Upgrade policy notes**

Versioning knobs (CONVENTIONS §2) and what each one governs:

| Knob | Constant | Governs | Bump when | Compatibility rule |
|---|---|---|---|---|
| `profile_id` | `PROFILE_ID_V1` = `rattle-vm-v1` | the whole contract (ISA + target + memory model) | target/ISA/semantics change (e.g. 64-bit pointers, floats, threads) | a new profile is a new interpreter; old bytecode is rejected with `103 BadProfile` — never reinterpreted |
| `bytecode_version` | `BYTECODE_VERSION_V1` = 1 | container + instruction encoding | new opcode numbers, changed operand widths, changed section layout | a new interpreter **must keep accepting v1** bytecode (frozen deployed contracts); v1 interpreters reject newer versions with `102 UnsupportedBytecodeVersion`; new opcodes are never allocated inside a version that already has bytecode deployed (CONVENTIONS §6 "never reuse numbers"; §5 "the subset can grow… it cannot shrink") |
| `abi_version` | `CONTRACT_ABI_VERSION_V1` = 1 | host call request envelope, entry ABI, syscall IDs/arities/encodings | any change to §3–§7 encodings or the syscall table | header and manifest both carry it; mismatch → `114`/`704`; old ABI supported by the new interpreter, or old interpreter refuses explicitly |
| `gas_schedule_id` | `GAS_SCHEDULE_ID_V1` = `gas-v1` | the number and placement of every charge | **any** change to a charge point, category, or price (re-pricing, new syscall, new `load` category, warm/cold rule) | never re-price under the same id; manifests pin it; the interpreter compiles in the schedules it supports and rejects unknown ids with `401 GasScheduleMismatch` (install: `705`); keeping old programs runnable means keeping the old schedule compiled in or keeping the old interpreter deployed |
| `translator_version` | `TRANSLATOR_VERSION_V1` = 1 | lowering decisions that can change emitted bytecode layout/cost | any determinism-affecting lowering change (frame layout, placement of temps, operand order, place folding) | informational for execution (bytecode_version is what the loader checks), **load-bearing** for `VerifiedRuntime` claims and the dossier; a manifest with an older translator version is still runnable — see §14 item 3 for the accepted validation rule |
| `manifest schema_version` | `MANIFEST_SCHEMA_VERSION_V1` = 1 | manifest byte layout | any change to the manifest fields/encoding | `decode` rejects unknown; `BadManifest` 113 |
| `mir_encoding` | manifest field, 1 | Rattle MIR pack format | pack format change | recorded for reproducibility only; not used at runtime |
| `rattle_commit` | manifest field | which Rattle produced the MIR | always (pin `3237c149` for v1; Q6) | 40 ASCII hex, validated; needed for a `VerifiedSource` claim |

Operational notes:

1. **Old bytecode vs new interpreter.** A new interpreter build that claims
   `rattle-vm-v1` must run every previously deployed `.rvm` with the same
   observable behavior and the same `gas-v1` charges for the run that completes.
   The only allowed differences are in the outer wasm gas (not semantic) and in
   error *messages*, never codes. This is the reason the subset cannot shrink
   and the schedule cannot be re-priced under the same id.
2. **New bytecode vs old interpreter.** A newly emitted `.rvm` may use only a
   version the deploying interpreter accepts; an interpreter that meets an
   unknown or unassigned opcode/version rejects at install (`1xx`) or call
   (`RVM-ERR 102/107`), never guesses.
3. **Interpreter contract upgrades are not semantics-neutral.** NEAR lets the
   contract's owning account replace its wasm. There is **no upgrade authority in
   v1** and no on-chain immutability (Q10): the contract code hash is the real
   commitment and consumers must pin it off-chain. Recommended deployments:
   either (a) a frozen interpreter build, or (b) an upgrade announced as a new
   interpreter identity recorded in `b/build` and in the dossier, with the old
   interpreter's programs still supported by the new build. A contract state
   naming a profile/schedule the new interpreter lacks must fail with `1xx`/`401`
   — an explicit refusal, never a silent reinterpretation.
4. **Data-section mode** binds interpreter + program into a single wasm code
   hash; upgrading the interpreter means re-embedding and re-validating the
   bytecode (re-run `vm-validate`), and redeploying.
5. **`proof_status` is a label, not a version claim.** v1 tooling emits
   `Unproven` only; `VerifiedSource` requires the attestation process that does
   not exist yet (Q5); `VerifiedRuntime` requires `IsRunByVm` + progress + the
   Phase 3 path and is not achievable in v1 (trust-model §6). Any upgrade
   invalidates prior `VerifiedRuntime` claims for this bytecode/profile/gas
   combination; the manifest tuple `(profile_id, abi_version, gas_schedule_id,
   translator_version, bytecode_hash)` plus the interpreter code hash and the
   NEAR protocol version must be pinned together in the dossier.
6. **NEAR protocol releases.** `finite-wasm` instrumentation/Wasmtime change
   between protocol versions; the outer-cost margin (§7.4) must be re-measured
   and re-pinned, and a deployment document should say which protocol version
   was measured (Q4, roadmap risk table).

---

## 14. Lifecycle decisions and implementation status

Most decisions introduced here were accepted in CONVENTIONS §15 (with earlier
rules in §4/§14). Acceptance is not implementation: the host wrappers and proposed
host-boundary limit values below still require implementation.
Items 1, 3, the shape caps in 4 and the load-time `mem_init` pricing in 5 have landed;
remaining proposals must not be read as existing APIs.

1. **Host-ABI codes 7xx** (§10.2): a separate `RVM-HOST-ERR` space for pre-VM and
   wrapper errors; not part of `vm-spec::ErrorCode`. Accepted in CONVENTIONS §15
   and implemented as `vm-interp::abi::HostCode`; emitting host wrappers remain
   unimplemented.
2. **`CallRequestV1`** (§4): `abi_version` + `program_id[32]` + `entry_selector`
   + `args_len` + args; selector is an index into `manifest.entry_points`, never
   a function index; all-zero `program_id` = embedded program in data-section
   mode, error in state mode. `__vm_validate` (dry-run) vs `__vm_install`
   (stores) as separate names (§2.3).
3. **`translator_version` in `manifest::validate`** accepts
   `translator_version ∈ [1, TRANSLATOR_VERSION_V1]`, preserving older manifests
   (`crates/vm-spec/src/manifest.rs`). CONVENTIONS §15 requires equality only
   for `VerifiedRuntime` claims; such claims remain unavailable for v1.
4. **Constants to add** (vm-spec/limits or syscalls-v1), proposed values:
   `MAX_CALL_ARGS_BYTES_V1 = 1 MiB`, `MAX_RETURN_BYTES_V1 = 1 MiB`,
   `MAX_CALL_REQUEST_BYTES_V1 = 1 MiB + 42`, `MAX_MANIFEST_BYTES_V1 = 4 KiB`,
   `MAX_GUEST_KEY_BYTES_V1 = 256`, `MAX_GUEST_VALUE_BYTES_V1 = 64 KiB`,
   `MAX_SCAN_OUT_BYTES_V1 = 64 KiB`.
   **Implemented shape caps** in `vm-spec/src/limits.rs`:
   `MAX_PROJECTIONS_PER_PLACE_V1 = 16`, `MAX_SWITCH_ARMS_V1 = 1024`,
   `MAX_SWITCH_KEYS_PER_ARM_V1 = 1024`, `MAX_FIELDS_PER_TYPE_V1 = 1024`
   (per record or enum-variant field list), `MAX_PARAMS_PER_FUNCTION_V1 = 1024`.
   Validator and runtime parsers check these before allocation/iteration;
   errors are `BadCode` (116), `BadLayout` (109) for fields, and
   `BadFunctionTable` (110) for parameters (validation-and-manifest §9).
   These resolve the missing shape caps in security-review J.5, not the
   remaining outer-gas measurement (J.10) or hash-cost measurement (J.13).
5. **Load-time `mem_init` gas category** (implemented; security-review J.6):
   `memory_costs.mem_init = 1` cycle per byte in `gas-v1`, charged once at
   program load for `bytecode_len + sum(static bytes) + entry_frame_bytes`
   (checked; `GasOverflow` on overflow) in `Interpreter::new_with_entry` before
   guest-memory allocation/copy and before the first instruction; failure is
   `OutOfGas` with the meter unchanged and no interpreter returned. The same
   one-time term is included in the MIR lift (`gas-v1` §3.4, verification-plan
   G4/G7). Copy to `Executable`, copy `STATICS`, entry-frame zeroing are covered;
   optional hash-if-enabled is not enabled in v1 and adds no charge.
6. **Every opcode costs ≥ 1** abstract cycle (gas-v1 invariant), so steps ≤ budget;
   and **no refunds** in v1 (declared-size worst-case charging only).
7. **Storage key layout** (§9): `p/`, `m/`, `g/<hash>/`, `c/`, `b/` prefixes;
   guest namespace confined to `g/<hash>/`; scan strips exactly 35 bytes; no
   `storage_remove` in v1 (empty value ≠ delete).
8. **`entry_points` canonical order**: strictly increasing, duplicate-free,
   each index `< function_count` (validated at install).
9. **Warm-set-at-entry is part of the host trace `H`** (§12 item 9), and
   memory-page warm/cold is a pricing overlay only.
10. **Zero-length accesses and `ADDRESS_OF`** (resolved; security-review J.9):
    `len == 0` / size-0 `LOAD`/`STORE` performs no memory access and no
    alignment/region/bounds/permission fault (place pointer/overflow checks
    still trap `BadAddress`); `ADDRESS_OF` returns the computed `u32` even if
    unaligned/unmapped. Pinned in bytecode-v1 §6.1–§6.3, memory-model §3, and
    security-review §A.14/§D.2.
11. **Doc-location note:** the open-questions file is `docs/open-questions.md`
    (not `docs/design/open-questions.md`); references in this repo should use
    that path.
