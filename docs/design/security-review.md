# Security review — the VM itself (pre-implementation)

**Status:** pre-implementation review checklist, December 2026. Scope: **the
runtime and its deploy surface**, not the guest programs' logic. It is written
against `docs/design/abi-and-lifecycle.md` (lifecycle + encodings), the frozen
facts in `docs/design/CONVENTIONS.md` §2–§14, the container/ISA in
`docs/design/bytecode-v1.md`, the limits in `crates/vm-spec/src/limits.rs` and
the error codes in `crates/vm-spec/src/error.rs`. Proof obligations referenced as
T1–T8 are in `docs/design/verification-plan.md`; the trust boundary as a whole
is `docs/design/trust-model.md`.

**How to use this document.** Each row is an attack surface an adversary can
reach, the check that must exist, and its status. `Status` values:

| Tag | Meaning |
|---|---|
| `design` | a rule already written down in a design doc / `vm-spec` (cite given) |
| `proposed` | a rule recommended here but not yet in `CONVENTIONS.md`/code or a companion doc |
| `test` | must be pinned by a conformance / negative-corpus test in `vm-conformance` (Phase 1) |
| `kani` | must have a Kani harness in CI (ashen style, `ashen: crates/vm-exec-core/src/kani.rs`) |
| `proof` | discharged by a T1–T8 obligation (Phase 2), not by tests |

**`Land`** is the earliest phase in which the mitigation must exist:
`P0` = Phase 0 spike measurement, `P1` = Phase 1 (before *any* on-chain
deployment), `P2` = Phase 2 proof.

**Attacker model.** No network, one call at a time (single-threaded, no
cross-contract calls in v1). The adversary controls: the bytecode bytes and
manifest bytes of any program they install (a public registry has no gatekeeper
besides the checks below); the call request (program id, selector, args); all
syscall arguments the guest program passes; the content of the guest storage
namespace (values written by earlier transactions); account ids, deposit and
timing of a call (hence some `READ_CONTEXT` fields); the gas they attach; and
their own program's code. The contract owner is trusted; a compromised owner key
is out of scope (but see §H.5). NEAR, Wasmtime and `finite-wasm` are trusted per
the TCB (trust-model §5), not reviewed here.

---

## 1. **Trust boundary per crate**

| Crate | Attacker-controlled input it consumes | Trusted to | If it is wrong | Route to confidence |
|---|---|---|---|---|
| `vm-types` | none at runtime | the value vocabulary (`Gas`, `Word`, `GuestAddr = u32`, `AccountIdV1`, `ReadContextV1`); `AccountIdV1::from_bytes` validation | wrong context encoding/validation | unit tests; review (small, no execution) |
| `vm-spec` | none at runtime | identity constants, `Opcode` numbers, `ErrorCode`, `ResourceLimits`, manifest/container layouts, `SUBSET` | every crate agrees on the wrong number/limit; a mis-priced limit can exceed NEAR ceilings | code review + table↔bytecode-v1 tests; `fits_near_v1` (see §J.4) |
| `vm-memory` | validated container bytes; guest addresses; sizes/indices derived from guest slots | region table, bounds/permission/alignment checks, page table, arena bookkeeping | memory safety, pricing overlay leaks into behaviour, out-of-bounds read/write | tests; Kani; T1 (memory-safety lemma); T6 G5 |
| `vm-gas` | limits, sizes, gas budget | every charge path, `words32`, checked arithmetic, schedule tables | undercharge → gas bypass; overflow → wrap | tests (JSON == const tables), Kani on arithmetic, T6 G1–G8 |
| `vm-syscalls` | guest pointer/length arguments; host replies | ID dispatch, arity, argument validation, out-buffer budgets, charge-before-host, status mapping | guest reads/writes outside its buffers; amplification; status confusion | negative tests per syscall; fuzz; T5 (footprint) |
| `vm-exec-core` | validated instruction stream; guest slots | decode + execute one instruction exactly as T1; every dynamic trap | wrong semantics, missing charge, stack/locals corruption | differential vs `rattle interpret --seed N`; Kani; T1/T2/T4 |
| `vm-interp` | `.rvm` bytes (state/data), `CallRequestV1`/`InstallRequestV1` bytes, manifest bytes, NEAR env | load bounded; select entry; init memory/args; step loop; error/status mapping; host adapter | wrong program selected, memory not zeroed, error code leak, adapter injection | tests; Phase 0; T4/T8(c) |
| `vm-validate` | untrusted `.rvm` + manifest bytes | rejects every malformed/out-of-subset input (T7 predicate), never panics, never allocates unbounded | accepting bad bytecode (static premises of the interpreter fail) | negative corpus + fuzz; T7; runs off-chain (and possibly on-chain, §J.1) |
| `rattle-mir-lower` | MIR from a pinned Rattle build (source is untrusted but the frontend is Rattle's TCB) | gate + deterministic lowering; no out-of-subset construct passes | wrong program, wrong layout | differential corpus; T2/T7 |
| `vm-conformance` | test-only | not deployed, not linked into `vm-interp` | none (never runtime) | build check |
| NEAR host (Wasmtime/`finite-wasm`/host fns) | — | executes wasm32 correctly, meters outer gas, reverts failed calls | everything | TCB (trust-model §5), re-pinned per protocol |

Rules that hold everywhere (`CONVENTIONS.md` §12): `#![forbid(unsafe_code)]`,
`#![no_std]`, `deny(clippy::panic, unwrap_used, expect_used)` outside tests, no
runtime JSON parsing, no external runtime dependencies. `vm-validate` is pure
Rust and deterministic; the interpreter never trusts the manifest at runtime
beyond the checks of abi-and-lifecycle §4.

---

## 2. **A — Malformed `.rvm` and bytecode tampering**

Defense in depth: the validator rejects statically, and the interpreter must
still trap rather than write out of bounds if a static premise is missed
(bytecode-v1 §0: "The interpreter may assume validated bytecode for static
properties … but must still enforce all dynamic traps"). Codes are `vm-spec::
ErrorCode` 1xx unless noted.

| # | Attack / surface | Mitigation / check | Status | Land |
|---|---|---|---|---|
| A.1 | Header: bad magic, version, ABI, profile, nonzero flags, truncation | `vm_spec::bytecode::parse_header` in this exact order → `100`/`101`/`102`/`114`/`103`/`100` (bytecode-v1 §3.1); the loader re-runs it | design + test | P1 |
| A.2 | Section directory: `count > 7`, non-increasing tags, unaligned/overlapping/gapped sections, `offset+len` past EOF, trailing bytes, missing mandatory, duplicate section | `parse_directory` canonical packing rules (bytecode-v1 §3.2): strictly increasing tags, first offset = `align_up_4(dir_end)`, each next = `align_up_4(prev_end)`, zero padding, file ends exactly → `104`/`105`/`106` | design + test | P1 |
| A.3 | Section-body counts causing arithmetic overflow or huge allocation (`function_count * 36`, `type_count`, `field_count`, `count * elem_stride`, `entry_points` count, switch arms/keys, `nprj` u16) | counts compared to `ResourceLimits` **before** allocation; all products in `u64`/checked; validator rejects (`109`/`110`/`111`/`115`). **Caps proposed** (abi-and-lifecycle §14): `MAX_SWITCH_ARMS_V1 = 1024`, `MAX_SWITCH_KEYS_PER_ARM_V1 = 1024`, `MAX_PROJECTIONS_PER_PLACE_V1 = 16` | design partly + proposed + test | P1 |
| A.4 | `TYPES` layout faults: field offset ≥ size, mis-aligned fields, overlapping fields, `size` not a multiple of `align`, `align` ∉ {1,2,4,8}, tag beyond size, duplicate/oversized discriminants, `size != count * elem_stride`, `size * count` overflow | `BadLayout` 109; every rule of bytecode-v1 §3.4 checked with checked arithmetic | design + test | P1 |
| A.5 | `FUNCTIONS` faults: non-canonical locals packing, `local_bytes != running`, `param_count > local_count`, code slices not contiguous, `return_ty` invalid, `max_stack` < real peak, `temp_bytes` < aggregate producer, function not ending in a terminator, no `RETURN` | `BadFunctionTable` 110 / `BadCode` 116 / `MissingReturn` 210; validator's reachable control-flow `max_stack` and temp-size pass (bytecode-v1 §3.3, §12 item 8). Runtime: a producer bigger than `temp_bytes` traps `InternalError` 602, does **not** write (bytecode-v1 §4.3) | design + test | P1 |
| A.6 | `CONSTS` non-canonical value (e.g. `Bool` = 2, int with high bits set, aggregate type); `STATICS` bad alignment/packing/bounds; `SUBSET` flags nonzero or wrong pointer_bits/page_size | `BadConstPool` 111; `BadStaticTable` 115; `SubsetInfoV1::validate` → `108`; `SUBSET` must be exactly v1 (bytecode-v1 §3.5, §3.6, §3.8) | design + test | P1 |
| A.7 | `CODE` faults: unassigned opcode, truncated operand, bad `OperandTag`/projection tag, invalid `ArithType`/`ArithMode`, non-zero mode where unused, invalid type/const/static/local/function index, jump/switch/exit target not on an instruction boundary or out of slice, stack underflow OR depth > `max_stack`, trailing bytes in the slice | full decode + reachable depth/target pass (typed-stack, WithStorage balance and unreachable-target checks pending), `BadOpcode` 107 / `BadCode` 116 / `BadBranchTarget` 112 (bytecode-v1 §12 items 9, §5); validator computes stack effects from the table | design + test | P1 |
| A.8 | A static premise missed by the validator, then hit at runtime (e.g. bad local offset, oversized operand, stack overrun) | **Runtime re-checks, not writes**: pc inside slice; instruction operand reads via `get` (→ 107/116); stack depth checked against `max_stack` and region bounds (→ 200); local index < `local_count` and `offset + size ≤ local_bytes` (→ 303/302); temp producer check (→ 602); frame bytes summed in `u64` before allocation (→ 200) | proposed + test | P1 |
| A.9 | Container/limit bypass: bytecode > `max_bytecode_bytes`; counts > limits; layout whose regions sum past `max_memory_bytes` | validator and loader enforce `layout_fits_for` before layout-based allocation: checked aligned Executable + aligned ReadOnly + heap cap + stack cap ≤ `max_memory_bytes`, else `MalformedContainer` 100; `fits_near_v1` checks the conservative worst case via `layout_fits` (§J.4) | implemented + tests | P0/P1 |
| A.10 | Stored program in state: unbounded storage read, program larger than the cap, partial read | bounded chunked `storage_get_range` with the cap (`MAX_BYTECODE_BYTES_V1`); size known from the record/key before reading; oversize → refuse (705/701), never allocate by the key's claim | proposed + test | P1 |
| A.11 | Bytecode or manifest tampered in contract state between install and call | only the install path writes `p/`/`m/`; guest writes are confined by prefix (abi-and-lifecycle §9; §E.1 below); call-time mandatory re-parse of header/directory/`SUBSET` and manifest-vs-header id checks; full `blake3(vm_validate::canonical_hash_bytes(bytecode))` re-check optional via `c/verify_hash_on_call` (costs O(len) gas) — v1 default hash check at install only; if the guest cannot write those keys the only tamper path is a contract bug | design + proposed | P1 |
| A.12 | Reach an undeclared function as an entry point | selector is an **index** into `manifest.entry_points` (never a raw function index, abi-and-lifecycle §4); validator requires strictly increasing, duplicate-free, `< function_count`; call checks `selector < len` → host 702 | design + proposed + test | P1 |
| A.13 | `Executable.base = 0`: a bogus NULL pointer reads bytecode bytes instead of faulting at the region check | Not a soundness break for proved MIR (a pointer reaches only its own block, `rattle: logic/semantics/README.md`; no MIR operation produces 0 as a valid reference) and bytecode is public on-chain; pinned v1 rule: `Executable.base = 0` makes address 0 a mapped readable address (aligned `LOAD` reads bytecode; `STORE` at 0 → `AccessViolation` 304 by normal region permission, not null/`OutOfRegion`); defense-in-depth guard region / moving `Executable` off 0 would change the CONVENTIONS §4 layout and is deferred | design note + tests | P1 |
| A.14 | Zero-size accesses and `ADDRESS_OF`: a size-0 access at the end of a region; `ADDRESS_OF` of an unmapped place; alignment of `ADDRESS_OF` | bytecode-v1 §6.1–§6.3 pins: size-0 `LOAD`/`STORE` performs no memory access and no alignment/region/bounds/permission fault (`Unit` pushes 0; zero-size aggregate pushes the frame temp address; pointer slot > `u32::MAX` and projection arithmetic in `u64` still trap `BadAddress` 302; invalid projections → `OutOfBounds` 303); `ADDRESS_OF` performs place evaluation only and returns the computed `u32` address even if unaligned or unmapped; tests cover address 0, region end, unmapped/out-of-range, zero-size elements, and unaligned/unmapped `STORE` after `ADDRESS_OF` | pinned + tests | P1 |
| A.15 | Arithmetic edge cases in the ISA: `MIN / -1`, `MIN % -1`, shift counts, `ThreeWay` slot, strict/wrapping/saturating, cast strictness, bool values | bytecode-v1 §6.4–§6.5 mirror `rattle: compiler/interpreter/src/language/operators.rt`; differential tests and operator-table tests; a bug is a T2 case failure | design + test | P1/P2 |

---

## 3. **B — Gas metering bypass**

`gas-v1` charges at the `vm-exec-core`/`vm-syscalls` call sites; an undercharge
is a bypass, an arithmetic wrap is a bypass, and a "free" path can livelock
outside the meter. The proof obligations are T6 G1–G8 (verification-plan §8).

| # | Attack / surface | Mitigation / check | Status | Land |
|---|---|---|---|---|
| B.1 | An opcode/path that is not charged (free instruction, free memory touch, free syscall dispatch) | completion test: every `Opcode` variant has an entry in the compiled table and the JSON; every syscall ID 1..=6 has a cost; every memory op goes through `charge_memory`; default-deny (unknown opcode is invalid before execution); audit checklist of charging sites (roadmap Phase 1 exit criterion "no free path") | design + test + proof (T6 G1) | P1/P2 |
| B.2 | Every opcode costs 0 → infinite loop without hitting `OutOfGas` | **proposed invariant: every opcode cost ≥ 1 abstract cycle**; steps ≤ budget; validate the compiled tables at test time; T6 G1 | proposed + proof | P1/P2 |
| B.3 | Mispriced memory: confusing the 4 KiB *logical pricing page* with the 64 KiB *wasm page*; wrong page index; charging per access instead of per page state | page index computed from `LOGICAL_PAGE_BYTES_V1` (4096) = `addr >> 12` (abi-and-lifecycle §6.1); warm/cold/dirty bits per page; first-touch and dirty-first-write as `gas-v1.md` defines; page table size bounded by `max_logical_pages()` = 32768 (4 KiB bitmap) | design + test + proof (T6 G5) | P1/P2 |
| B.4 | Warm/cold toggling via aliasing or ordering to get a cheaper path | page state is keyed by **address page**, so two pointers to the same bytes share warm/dirty state (deterministic, unavoidable); access order is fixed by the instruction's semantics (operand evaluation order, place evaluation before data access); a faulting access's price is pin-defined (see B.10) and charge-before-fault; no guest-chosen evaluation order | design + test | P1 |
| B.5 | Gas-counter integer overflow / wrap (undercharge via wrapping add/sub) | `u64` with checked arithmetic; on insufficient budget the step ends `OutOfGas` *before* any effect; `402 GasOverflow` is a trap for the otherwise-impossible case; T1 uses `Nat`, T6 G2 proves monotonicity and no wrap for budgets/steps bounded by the limit constants; `words32` implemented as `bytes/32 + (bytes%32 != 0)` (no `bytes + 31` overflow) | design + kani + proof (T6 G2) | P1/P2 |
| B.6 | Refund abuse (refund larger than charge; refund raises gas above the initial budget; refund from a failed syscall) | **no refunds in v1**: syscall byte charges use the declared `in_len`/`out_len` (worst case), a 501 is decided before the host call; if a refund is ever added its rule is: refund ≤ the byte charge, computed from actual ≤ declared, gas never exceeds the budget (T6 G8) | proposed (design rule) | P1 |
| B.7 | `STORAGE_SCAN_RANGE` amplification: tiny prefix, huge result; or scan cost per key not charged | charge = dispatch base + entry + per-32B of declared `out_len` (+ per-key overhead); scan stops when the next entry would exceed `out_len`, so bytes written ≤ `out_len`; each entry emits ≥ 1 key byte so iterations ≤ `out_len` (strictly increasing keys); `out_len == 0` → no host scan at all; per-call caps (§D.8); scan confined to `g/<hash>/` (§E.1) | proposed + test | P1 |
| B.8 | `EMIT_LOG` size: huge topics/data, many logs, cumulative log explosion | charge per 32B of declared topics + data; **cumulative per-call log bytes tracked** against `MAX_LOG_BYTES_PER_CALL_V1` (64 KiB, `vm-spec::limits`) → 501 (or 603 if the host refuses); topic count/size caps (proposed: ≤ 4 topics of 32 B, format owned by `syscalls-v1.md`); the cap is the same for a replayer regardless of NEAR's own log limits | design partly + proposed + test | P1 |
| B.9 | Decode/execution cost linear in encoded instruction length, but one opcode charge: a `SWITCH` with up to 65 535 arms, a `PlaceEnc` with up to 65 535 projections, `CONSTRUCT`/`CALL` work ∝ `field_count`/`param_count` | either cap the shapes (`MAX_SWITCH_ARMS_V1`, `MAX_SWITCH_KEYS_PER_ARM_V1`, `MAX_PROJECTIONS_PER_PLACE_V1`, abi-and-lifecycle §14) **or** charge per arm/key/projection/field in the opcode cost (must be ≥ 1 per unit); validator rejects over-cap; T6 G4 includes the charging of these units | proposed + test | P1 |
| B.10 | Faulting access / trapped step pricing ambiguity → different nodes charge differently | one documented order (abi-and-lifecycle §12 item 14): decode/fetch → opcode/predecode charge → operand/stack → place/address → alignment → region/bounds/permission → arithmetic → syscall status. Charge is decided from the pre-state before effects; the outcome status does not depend on the remaining budget once the step's charge was payable. Tests pin multi-fault inputs (e.g. out-of-region AND unaligned) to one code | proposed + test | P1 |
| B.11 | Two-meter discrepancy: outer wasm gas (finite-wasm, includes host-function gas) exhausts before the inner `gas-v1` budget would, so a call the VM says is affordable fails — or succeeds on one NEAR version and fails on another | inner charge must dominate outer cost: `outer(s) ≤ k · vm(s)` for successful charged steps/syscalls; pinned overhead additionally bounds terminal decode/validation/error-return work, including zero-inner-gas failed-charge attempts and failures after earlier charges, so `outer(call) ≤ pinned overhead + k · vm_spent(call)`; declared-size charging (B.6) makes the charge a worst-case function of the request; every opcode costs ≥ 1; `vm_budget = floor((prepaid_gas - pinned overhead) / k)` with `k > 0` outer-gas units per VM cycle; reject prepaid below overhead before subtraction; overhead is deterministic/prepaid-based, excluding observed `env::used_gas()` (diagnostics only); constants pinned per (interpreter build, NEAR protocol release) and re-measured using worst-case charged-step ratios and terminal failed-charge costs, not averages (Q4; T8(c)) | proposed + P0 measurement | P0/P1/P2 |
| B.12 | `GAS_LEFT` returning more than the budget, or being free; inconsistent validation/charge ordering for invalid `SYSCALL` arguments | `GAS_LEFT` returns `GasMeter::remaining()`, arity 0, pays dispatch base + entry; executor charges opcode + predecode first; handler validates arity/arguments/full declared buffers before charging dispatch + entry + bytes once, before effects; unknown ID yields `500` after opcode/predecode but before handler charge | design + proposed + test | P1 |
| B.13 | Load-time work (copy to `Executable`, `STATICS` copy, frame zeroing, optional re-hash) is paid only in outer gas | `mem_init` 1 per byte in `gas-v1` `memory_costs`; checked `bytecode_len + sum(static bytes) + frame_bytes_for(entry)` charged before guest-memory allocation/copy and before execution; included in the MIR lift (T6 G7); hash only if enabled (`vm-interp::load_mem_init_cost`) | implemented + tests (abi-and-lifecycle §14 item 5) | P1 |

---

## 4. **C — Memory safety in Rust**

The `vm-*` crates are `no_std`, `forbid(unsafe_code)`, `deny(panic/unwrap/expect)`
(CONVENTIONS §12). The remaining risk is a *logic* error that compiles: a slice
index that panics, an arithmetic overflow/truncation, a length treated as
`usize`, a copy that writes past a check.

| # | Attack / surface | Mitigation / check | Status | Land |
|---|---|---|---|---|
| C.1 | `unsafe`, panic, `unwrap`, unchecked indexing | forbidden by crate headers; every decode read is `slice.get(...)` returning `Option` mapped to an `ErrorCode`; no `copy_from_slice` with unchecked lengths (length equality checked first or use guarded helper); no `as` truncation of a length (u32→usize is widening on 32-bit wasm; usize→u32 needs `try_from`/checked); raw pointers never used | design + CI lint | P1 |
| C.2 | `usize` width: 32-bit on `wasm32`, 64-bit on the native test build — guest-visible arithmetic that depends on width differs | guest-visible quantities are fixed-width (`u16`/`u32`/`u64`/`GuestAddr`); `usize` only for Rust slice lengths/indices; no `usize` in gas or address arithmetic; tests run on native **and** `wasm32-unknown-unknown` | proposed + test | P1 |
| C.3 | `size_of`/`align_of` edge cases: zero-size types (`Unit`, empty `Record`, `Array` with count 0), alignment of zero-size accesses, stride 0 | `TYPES` sizes/aligns are checked at validation (`align ∈ {1,2,4,8}`, `size % align == 0` except `Unit`); size-0 access rule pinned in §A.14; `Element` on a zero-size element has delta 0 and is still index-bound-checked; no division by a stride/size that could be 0 (only multiplications) | proposed + test + kani | P1 |
| C.4 | Huge allocations: `ALLOC_STORAGE ty` with `TYPES[ty].size` up to `u32::MAX`; frame sizes overflowing 32 bits | compute `size` in `u64`; check against remaining `max_heap_bytes` before bumping → `201 HeapOverflow`; frame bytes = `local_bytes + temp_bytes + max_stack * 8` in `u64` checked against `max_stack_bytes` and `u32` before any write → `200 StackOverflow`; never grow wasm memory | design + test + kani | P1 |
| C.5 | Deep recursion: wasm's 8 KiB operand stack per function and NEAR's `max_stack_height = 262144` trap before the VM's own limit | interpreter is iterative: one wasm function with an explicit frame stack in `Stack` region; guest calls never recurse in wasm; `limits.max_frames = 1024` → `200 StackOverflow` before overflow; interpreter's own recursion bounded (prefer none) and measured in Phase 0 (Q9) | design + P0 measurement + test | P0/P1 |
| C.6 | Copies: overlapping source/destination (STORE aggregate, SET_LOCAL self-copy, CALL return into temp), destination larger than checked, source out of region | use overlap-safe copies (`copy_within` semantics); destination temp block size checked (`602`); source `[src, src+size)` checked readable/bounds first; aggregate return pointer checked readable; `SET_LOCAL` self-copy is a no-op; tests with overlap cases | design + test | P1 |
| C.7 | Allocation pressure in `no_std`: `Vec`s built during load from attacker counts → allocator OOM → wasm abort (NEAR failure, atomic revert — availability, not corruption) | validate counts against `ResourceLimits` *before* allocating; prefer bounded/static tables for section directories; document that OOM is a host failure (T3 escape) and cannot corrupt state; no `Vec::with_capacity` from an unvalidated count | proposed + test | P1 |
| C.8 | Kani vs release wasm: Kani proves Rust MIR with different overflow semantics than `--release` wasm (`opt-level = "z"`, `panic = "abort"`) | **use explicit checked arithmetic everywhere** (`checked_add`, `checked_mul`, `saturating_*`) so no behaviour depends on overflow checks or `debug_assert`; never rely on debug-only checks; if affordable, consider `overflow-checks = true` (costs gas; measure in Phase 0) | proposed + kani | P1 |
| C.9 | Native/wasm behaviour differences beyond `usize`: `HashMap` iteration (not used, C.2), endianness (all LE, explicit), panics from slicing, `#[cfg(target_arch)]` code | no architecture-conditional code in `vm-*`; run the whole test suite on both targets in CI; wasm32 memory is 32-bit so `u32` address checks are natural | proposed + test | P1 |
| C.10 | Decode of the instruction stream trusting a length/offset | every read bounds-checked; pc kept in `u32` and compared with `code_len`; operand indices `u32` compared to table lengths before use; place evaluation in `u64` with `checked_add`; `code_offset + code_len` checked at load | design + test | P1 |

Kani harnesses to write (ashen style): `decode_never_panics` (all opcodes/operand
shapes), `arith_matches_table` (per `ArithType`/`ArithMode` on boundary inputs),
`gas_charge_no_overflow`, `address_arith_no_wrap`, `frames_no_overflow`,
`word_rounding` (`words32`). Complementary evidence, not the guarantee
(`docs/design/ashen-alignment.md` §2).

---

## 5. **D — Syscall argument validation**

Syscalls are the only door out of the VM (`SyscallHandler::ecall`, CONVENTIONS
§7). Every pointer/length is guest-chosen. Validation happens in `vm-syscalls`
before the host is called; the Platform footprint obligation is T5.

| # | Attack / surface | Mitigation / check | Status | Land |
|---|---|---|---|---|
| D.1 | Pointer/length pairs pointing out of region, into the wrong region (writing `Executable`/`ReadOnly`, reading beyond `Heap`), crossing a region boundary, misaligned where alignment is required | `vm-syscalls` helpers: `ptr` and `ptr + len` in a single region with the required right (inputs readable, outputs writable), `checked_add` in `u64`; byte buffers have no alignment requirement; any failure → `501 BadSyscallArgument`; the validator/compiler knows the buffer shape from the Platform row | design (bytecode-v1 §6.7) + test | P1 |
| D.2 | `len == 0`: a NULL/garbage pointer with zero length; or a zero-size write at the end of a region | **pinned**: `len == 0` means no access — the buffer pointer is not validated against memory/regions (no region/bounds/permission fault, no output write or host touch; a noncanonical pointer slot > `u32::MAX` is still `501` as an argument); consistent with A.14/T5; tests cover `ptr = 0`, region end, and arbitrary/out-of-range pointers with `len = 0` | pinned + tests | P1 |
| D.3 | Output buffer too small / partial writes / budget overrun | compute the required size first where possible (`READ_CONTEXT` ≤ 169 B, `STORAGE_SCAN_RANGE` requires `out_len` as the cap); if the result cannot fit → `501` **before** invoking the host or after the host's size is known but before writing into guest memory; never write more than `out_len`; writes happen only to the validated buffer | design + test | P1 |
| D.4 | `ptr + len` integer overflow (u32 wrap → in-region check passes) | never add in `u32`/`usize` unchecked; compute in `u64` (`u32 as u64 + u32 as u64`) or `checked_add`; overflow → `501` (argument) — not `302`, since it is a syscall argument check | design + kani + test | P1 |
| D.5 | Scan amplification (§B.7), log size (§B.8) | see B.7/B.8 | proposed + test | P1 |
| D.6 | Syscall ID: 0, 7..=63, ≥ 64; arity mismatch; validator lets it through | validator rejects a `SYSCALL` with an unassigned ID (`BadOpcode` 107) and stack depth ≠ arity; runtime re-checks: `id ∈ 1..=6` else `500`, stack depth ≥ arity else `209 InvalidOperand`/`200` | design + test | P1 |
| D.7 | Guest key/value/prefix sizes beyond what the host tolerates (host-specific limits, unpredictable errors) | **proposed caps** (vm-spec/syscalls-v1): `MAX_GUEST_KEY_BYTES_V1 = 256`, `MAX_GUEST_VALUE_BYTES_V1 = 64 KiB`, `MAX_SCAN_OUT_BYTES_V1 = 64 KiB`; oversize → `501` before the host call; caps are in the manifest/profile so a replayer knows them | proposed + test | P1 |
| D.8 | Host error codes leaking through or being inconsistent (NEAR host error → arbitrary u32) | adapter maps each NEAR host error to `501`/`502`/`601` per a fixed table; `vm-syscalls` passes only `5xx`/`6xx` to the interpreter; anything else is normalized to `502 HostError`; a failed host call is always a trap (never "ignore and continue") | proposed + test | P1 |
| D.9 | `READ_CONTEXT` buffer/encoding: `out_len` smaller than the encoded context; invalid context from the host; writing beyond `out_len`; Borsh layout drift | `ReadContextV1::encode_borsh` rejects wrong version and empty predecessor/sender accounts (`AccountIdEmpty`) before writing, mapped to `600 ContextFault` by the syscall handler; undersized `out_len` and full output-buffer validation fail with `501 BadSyscallArgument` before charge/write; fixed layout (bytecode-v1 §6.8); never write more than `out_len` | design + test | P1 |
| D.10 | A syscall's real footprint exceeds the validated buffers (host reads/writes more than `vm-syscalls` checked) | T5 obligation: the Platform row's `Footprint` (sent + filled buffers) is a subset of the buffers validated; test per syscall with an adversarial ptr/len matrix; adapter copies input bytes out of guest memory before writing any output (avoid aliasing between a borrowed guest slice and a write target) | proposed + test + proof (T5) | P1/P2 |
| D.11 | Free or mispriced syscall (§B) | see B.1/B.6/B.12 | proof | P1/P2 |

---

## 6. **E — Host adapter injection and storage namespacing**

The adapter is the only code that knows NEAR. It runs in the same wasm module,
behind `SyscallHandler`. It must not trust anything the guest passes except
after validation, and must not let the guest name host keys outside its
namespace.

| # | Attack / surface | Mitigation / check | Status | Land |
|---|---|---|---|---|
| E.1 | Key namespacing collision: guest key `p/<hash>` or another program's namespace; look-alike prefixes; keys containing `/`, `\0`, 33-byte prefixes | host key = fixed 35-byte prefix `g/`‖hash32‖`/` followed by the guest's raw bytes; guest controls only the suffix; system prefixes `p/`, `m/`, `c/`, `b/` are disjoint; no canonicalisation (raw bytes); test adversarial keys (empty, `p/…`, `g/<otherhash>/…`, prefix-length ±1, NUL) prove injectivity and disjointness (§T5 namespacing lemma) | design (abi-and-lifecycle §9) + test | P1 |
| E.2 | Scan escaping the namespace (prefix increment overflow; a key that merely starts with the prefix bytes; unlocked scan across programs) | never compute the upper bound by incrementing the guest prefix; scan the host range starting at `g/<hash>/`‖prefix and stop at the first key that does not start with the 35-byte namespace prefix; strip exactly 35 bytes; NEAR lexicographic order; last key returned must still start with the prefix | proposed + test | P1 |
| E.3 | Malformed context injected via `READ_CONTEXT`: invalid account ids, empty ids, wrong lengths, host accepting a context the guest can't decode | adapter validates: accounts `AccountIdV1::from_bytes` (len 2..64, `a-z0-9._-`, first/last alnum, no uppercase); empty/unset → `600 ContextFault` rather than encoding zero-length strings; version field fixed 1; encoded length ≤ 169; test with weird account ids (uppercase, dots at edges, 1-char, 65-char) | proposed + test | P1 |
| E.4 | Storage key/value bytes misinterpreted (UTF-8 decoding, hex, trimming, treating `""` as delete) | keys/values are opaque bytes end-to-end; empty value is a value (not delete); no `storage_remove` in v1; no trailing-slash semantics; no JSON; test binary keys including NUL and 0xFF | design + test | P1 |
| E.5 | Host error swallowed or mapped to success (e.g. storage limit hit, read failure) | every host error → nonzero `ErrorCode` → interpreter trap → NEAR revert (abi-and-lifecycle §10–§11); mapping table fixed; a test host can inject each error to check the code | design + test | P1 |
| E.6 | Context fields taken as truth by the adapter: predecessor/sender/deposit/time are attacker-chosen at call time | the adapter passes them verbatim (validated for syntax only); they are *inputs*, documented as untrusted; no sanitising/normalising that changes bytes; e.g. `attached_deposit` is a u128 carried as 16 LE bytes (guest handles as two u64s — no 128-bit MIR arithmetic) | design + note | P1 |
| E.7 | `CallRequestV1`/`InstallRequestV1` decode: trailing bytes, wrong ABI, oversized fields, integer overflow in length prefixes | exact-length component decoders; caps before allocation; `program_id` length fixed 32; `args_len` checked against the entry signature and cap; `abi_version` checked; non-canonical → host 700/703 | design (abi-and-lifecycle §4, §2.3) + test | P1 |
| E.8 | Guest reads or writes the contract's config/build keys (`c/`, `b/`) | impossible by prefix (§E.1); config is only read by the host; test with keys that spell `c/install_policy` and `b/build` | design + test | P1 |

---

## 7. **F — Interpreter DoS**

Threat: a guest (or a caller) makes the interpreter burn resources outside the
deterministic meter, or blocks progress of a call. NEAR charges the caller outer
gas for the call, so the DoS that matters is (a) work not bounded by the inner
meter, and (b) the two-meter mismatch that turns a paid run into a failure.

| # | Attack / surface | Mitigation / check | Status | Land |
|---|---|---|---|---|
| F.1 | Infinite loop under gas (loop with no charged instruction) | steps ≤ budget from every opcode ≥ 1 cost (B.2); a `Loop` lowers to body + `JUMP` (cost ≥ 1); an empty loop body still pays the `JUMP`; test with empty/infinite loops, budget-exact termination | design + proof (T6 G1) + test | P1/P2 |
| F.2 | Unbounded recursion: guest recursion; interpreter's own recursion | `limits.max_frames` + stack region → `200 StackOverflow`; interpreter's guest-call path is a loop over an explicit frame stack, no wasm recursion (C.5, Q9) | design + test | P1 |
| F.3 | Decode work linear in a single instruction's encoded length (B.9) | caps or per-unit charges | proposed + test | P1 |
| F.4 | Program load work (1 MiB copy, statics copy, frame zeroing, re-hash) uncharged | `mem_init` per-byte load charge (B.13) and cap (`max_bytecode_bytes`); hash only if enabled; one load per call; budget-exact load boundary tested (`load_mem_init_boundary_is_exact`) | implemented + tests | P1 |
| F.5 | Memory zeroing cost: zeroing 32 MiB per call, or stale arena bytes read after reuse | fresh wasm instance per call is assumed to start zeroed (**verify in Phase 0** — P0 measurement); do not zero whole regions up front; `ALLOC_STORAGE` zero-fills blocks (bytecode-v1 §4.4), `CONSTRUCT` zero-fills temp, frame entry zeroes locals/temp/stack area (bytecode-v1 §4.2); re-used arena bytes are zeroed on allocation, never observable | design + P0 verification + test | P0/P1 |
| F.6 | Host work unbounded by a syscall: scan over many keys, huge log | B.7, B.8 caps; scan iterations bounded by `out_len`; log total capped; `READ_CONTEXT` ≤ 169 B | design + test | P1 |
| F.7 | Interpreter panic/abort (allocator OOM, slice panic, integer overflow panic, unreachable) | C.1–C.8; `panic = "abort"` turns any panic into a wasm trap → NEAR failure (atomic revert). A trap from guest-controlled sizes must be unreachable: validate sizes before allocating (`C.4`, `C.7`); Kani/fuzz the decode and arithmetic paths | kani + test | P1 |
| F.8 | Outer-gas DoS is the caller's cost (NEAR charges them); the security issue is the *mismatch* (B.11), not a free drain | B.11 measurement and pinning | proposed | P0/P1/P2 |

---

## 8. **G — Determinism attacks**

A determinism bug between nodes is a consensus split; between a replayer and the
chain it invalidates every claim. Checklist to match abi-and-lifecycle §12.

| # | Attack / surface | Mitigation / check | Status | Land |
|---|---|---|---|---|
| G.1 | Reading uninitialized memory: stale heap after `FREE_STORAGE`, stale frame memory, temp block bytes from a previous statement, padding bytes | fresh wasm instance memory is zero (verify P0); frames zero locals/temp/stack on entry; `ALLOC_STORAGE` zero-fills; `CONSTRUCT` zero-fills and zero-pads; `SET_LOCAL`/`STORE` copy exactly `TYPES[ty].size` bytes including zero padding; temp block is zeroed by its producer before fields are written; no path reads a local before the frame-zero step | design + test | P1 |
| G.2 | `HashMap`/`HashSet` iteration order, or any random-iteration collection | no std; no hash maps in `vm-*` (use slices/arrays/`Vec` in declared order); CI grep for `HashMap|HashSet|BTreeMap` in `vm-*`; scan results in lexicographic order | design + CI | P1 |
| G.3 | Address reuse / allocator nondeterminism: bump pointer, `heap_mark` restore, `FREE_STORAGE` reuse | addresses are a deterministic function of the bytecode, args and trace: bump arena upward, `heap_mark` restored on frame exit, freed blocks reused at the same addresses on the next `ALLOC_STORAGE` and zeroed; `ADDRESS_OF` values therefore fixed; no seed/randomisation | design + test | P1 |
| G.4 | Seed / randomness policy | no RNG syscall (`RANDOM_BEACON` dropped, ashen-alignment §4); no `std::time`, no OS entropy, no address randomisation; `READ_CONTEXT` values are inputs in `H` | design | P1 |
| G.5 | Timing / wall-clock | no clocks; `block_timestamp` is a context input; gas counts are deterministic, not time-based; ordering of logs = syscall order | design | P1 |
| G.6 | Evaluation/charge order: operand order, place evaluation vs data access, fault precedence, charge-before-effect | fixed per instruction (bytecode-v1 §6.1, abi-and-lifecycle §12 item 14); tests pin multi-fault codes; charge-before-effect (B.10) | design + test + proof (T1/T6) | P1/P2 |
| G.7 | Integer/width determinism: `usize` (C.2), shift masking, signedness, bool canonicality, enum discriminants, `ThreeWay` slot, casts | `ArithType`/`TYPES` explicit; canonical slot invariant; differential vs `rattle interpret --seed N`; tests on both targets | design + test | P1 |
| G.8 | Host-trace completeness: storage values, context, warm/cold classification | `H` is defined to include them (abi-and-lifecycle §12 items 9–10); a replayer replays `H` or re-executes the same transaction; full `H` capture is pending: current harness records IDs/args, not replies/warm sets | design | P1 |
| G.9 | `env::used_gas()` or outer-meter observations in a branch | forbidden: diagnostics only (B.11); a branch on outer gas would make success depend on Wasmtime's instruction counts | design + test | P1 |
| G.10 | NEAR protocol dependence: outer gas cost changes between releases; `finite-wasm` stack metering changes | protocol version pinned in the dossier; margin re-pinned per release (Q4; roadmap risk table); determinism is claimed per protocol version, not across | design + note | P0/P1 |

---

## 9. **H — Upgrade risks**

| # | Risk | Mitigation / check | Status | Land |
|---|---|---|---|---|
| H.1 | Old bytecode run by a new interpreter with different semantics/charges | new interpreter claiming `rattle-vm-v1` must run all old v1 bytecode with the same observable behaviour and `gas-v1` charges; subset cannot shrink; schedule cannot be re-priced under the same id; unknown version → `102`, unknown opcode → `107` at install/load | design (abi-and-lifecycle §13) + test | P1 |
| H.2 | Manifest pin checks: a manifest naming another profile/schedule/ABI/translator is accepted by the wrong interpreter | install and call check `profile_id`/`abi_version`/`bytecode_version` against the interpreter constants and `gas_schedule_id` against the compiled-in schedule; mismatches → `704`/`401`/`1xx`; `proof_status` never read by the interpreter | design + test | P1 |
| H.3 | Gas schedule change breaks deployed programs or silently re-prices | new schedule = new `gas_schedule_id`; interpreter supports only the schedules compiled in; old schedule kept compiled in (or old interpreter kept deployed) to run old programs; never edit `gas-v1` numbers | design | P1 |
| H.4 | Translator bump invalidates old manifests (finding) | `vm_spec::manifest::validate` now accepts `1..=TRANSLATOR_VERSION_V1`; call-time policy must preserve this range; equality only for future `VerifiedRuntime` claims | design + proposed (§J.2) | P1 |
| H.5 | Interpreter contract upgrade: owner can replace the wasm; no on-chain immutability; a malicious/compromised upgrade changes every program | no upgrade authority in v1 (Q10); the NEAR contract code hash is the real commitment; dossier pins it; recommended: frozen interpreter build, or an upgrade announced as a new identity in `b/build` with old programs preserved | design + note | P1 |
| H.6 | Data-section mode upgrade: bytecode embedded in wasm must be re-embedded and re-validated; interpreter+program are one code hash | redeploy = re-validate (`vm-validate`) + rebuild; one program per contract; no in-place upgrade of the guest program | design | P1 |
| H.7 | NEAR protocol upgrade: `finite-wasm`/Wasmtime/stack-metering changes; the outer budget margin shrinks; the validator compiled on-chain (if any) behaves with new gas | re-run Phase 0 benchmark per release, re-pin `(k, overhead, floor)`, re-audit the outer-cost table; document the measured protocol | design + P0/P1 | P0/P1 |
| H.8 | `proof_status` inflation: a deployer writes `VerifiedRuntime` / a consumer reads `VerifiedSource` as a runtime guarantee | install rejects `VerifiedRuntime` in v1; deployment policy defaults to `Unproven`; helpers can encode explicitly requested `VerifiedSource` without attesting it; `VerifiedSource` needs an attestation process that does not exist (Q5); trust-model §6's three prohibitions; manifest validate doc + tests; UI/docs may use "verified source, unverified runtime" only for attested VerifiedSource; Unproven means unverified source/runtime | design + test | P1 |
| H.9 | Interpreter wasm exceeds NEAR limits (4 MiB code, 16 MiB instrumented) if the full validator is compiled in | size budget < ~300 KB target; CI size check (`opt-level=z`, LTO); if the validator is added to `__vm_install` (J.1) measure the size delta; make it a build feature if needed | design + CI | P1 |
| H.10 | Interpreter recursion / stack usage exceeds NEAR's 8 KiB operand stack / `max_stack_height` | iterative interpreter (C.5); measure the wasm stack margin in Phase 0 (Q9) | design + P0 | P0/P1 |

---

## 10. **I — On-chain vs off-chain validation gap, and the attestor**

**Planned chain checks (host wrappers unimplemented).** With Q5's default,
full validation lives in deploy tooling; `__vm_install` must reject a different
manifest for an existing program ID (the bytecode hash does not bind metadata),
and check: request envelope, install policy, manifest `decode_valid`, ids against the
interpreter, `blake3(vm_validate::canonical_hash_bytes(bytecode)) == manifest.bytecode_hash`, header/directory/
`SUBSET` structure, `entry_points` bounds, caps (abi-and-lifecycle §2.3).

**What the tool checks.** The complete `vm-validate` checklist (bytecode-v1 §12
items 1–11) is the target, not an achieved guarantee. Current code checks full
opcode decode, layout invariants, reachable stack depths/targets and
`max_stack`/`temp_bytes` coverage. Typed-stack checks (including Bool returns),
WithStorage LIFO/balance and unreachable branch-target checks remain pending.

| # | Gap | Consequence | Mitigation / decision | Status | Land |
|---|---|---|---|---|---|
| I.1 | A deployer can bypass the tool and install bytes that pass only the cheap checks | The chain may execute bytecode that never satisfied `ValidBytecode` — the static premises the interpreter would like to assume (A.8) are not enforced; `T3`'s `is_valid_bytecode` premise holds only for validated installs | (a) compile the full validator into `__vm_install`/`__vm_validate` if the wasm size budget allows (measure the delta, H.9), or (b) harden the interpreter against arbitrary bytes (A.8 runtime checks, C.*) and state that the on-chain guarantee is `T1` over any bytes, with `ValidBytecode` a deploy-tool property; (c) a signed validation attestation (not built, Q5). **Recommendation: (a) if it fits, else (b) + document the premise gap** | proposed; decision needed | P1 |
| I.2 | Attestor trust: `proof_status = VerifiedSource` cannot be checked on-chain | A registry owner (or whoever writes the field) can claim it; consumers can be misled | v1: no attestor; `Unproven` by policy without attestation (helpers can encode `VerifiedSource`); a registry may store the manifest verbatim and treat the badge as metadata; the attestation content (commands, `rattle_commit`, source hash, verdict) is the dossier of examples/reduced-audit-surface/README.md, checked off-chain; a challenge window is a later design | design (Q5; trust-model §6) | P1 |
| I.3 | Off-chain tooling compromises: a compromised deploy tool (or the owner key) installs anything | The chain cannot tell a valid tool from a malicious one; it only checks the hash of the bytes it is given | the tool is audit surface (pure Rust, deterministic); `vm-validate` is fuzz-tested (T7); the on-chain hash check catches inconsistency between the manifest's claim and the bytes, not malice; keys are the perimeter | design + test | P1 |
| I.4 | Data-section mode: the contract's code hash commits to bytes, but nothing re-checks the validator's verdict on-chain | Same as I.1 but the commitment is stronger (code hash) and the attacker is the deployer themselves | build-time `vm-validate` + reproducible build + dossier; nothing else possible without on-chain validation | design + note | P1 |

---

## 11. **J — Findings and phase gates**

### J.1 Findings (concrete gaps to close before deployment)

| # | Finding | Where | Action | Land |
|---|---|---|---|---|
| J.1 | **On-chain validation gap**: the chain enforces only structural checks; full `vm-validate` is off-chain and optional for a deployer | §I.1, abi-and-lifecycle §2.3 | decide validator-on-chain vs runtime-hardened-against-any-bytes; if (b), the T3 premise must be stated as "validated bytecode" and the on-chain claim as T1 over arbitrary bytes | P1 |
| J.2 | Resolved: `manifest::validate` accepts `1..=current`, preserving older manifests on translator bumps | `crates/vm-spec/src/manifest.rs`; H.4 | retain `1..=current` at call time; equality only for future `VerifiedRuntime` | P1 |
| J.3 | **Storage-rent / install-policy DoS**: in an open state-mode registry, anyone can install programs; the contract account pays storage rent for every byte | abi-and-lifecycle §9, §2.3 | install policy: owner-only, or require attached deposit ≥ measured storage cost (NEAR storage cost per byte); refuse installs when the contract's storage balance would go negative at a pinned threshold; test the deposit arithmetic | P1 |
| J.4 | Resolved: complete checked four-region capacity, including ReadOnly and wasm-page alignment | `crates/vm-spec/src/limits.rs::{layout_fits,layout_fits_for}`; `crates/vm-validate/src/lib.rs::validate_with_limits`; `crates/vm-interp/src/lib.rs::compute_layout` before guest allocation | `limits::tests::layout_*` cover three-region sum, ReadOnly, alignment/add overflow and zero page size; validator `layout_rejects_aligned_*` tests include positive controls; interpreter `layout_rejects_full_capacity_and_alignment_overflow` covers capacity, overflow and caller memory too small | P0/P1 |
| J.5 | Resolved: checked shape caps bound `SWITCH` arms/keys (1024 each), `PlaceEnc` projections (16), record/enum-variant fields (1024), function parameters (1024) before allocation/iteration | `vm-spec/src/limits.rs`; `vm-validate/src/{types,tables,code}.rs`; `vm-exec-core/src/{decode,program}.rs` | `shape_caps_*` tests cover cap+1 rejection and exact-cap acceptance; validation-and-manifest §9 lists error codes. Outer-cost measurement remains J.10 | P1 |
| J.6 | Resolved: checked load-time `mem_init` pricing charges program initialization before execution and is in the MIR lift | §B.13, F.4; `gas-v1` §3.4 | `docs/gas-schedules/gas-v1.json` `memory_costs.mem_init` 1/byte; `crates/vm-gas/src/lib.rs` `GasCategory::MemInit` + `GasSchedule::mem_init_cost`; `crates/vm-interp/src/lib.rs::load_mem_init_cost` / `Interpreter::new_with_entry`; MIR lift term in `docs/design/verification-plan.md` G4/G7 and `docs/design/trust-model.md` §4.2 | `vm-gas` table/lookup tests; `vm-interp` load-charge, statics/frame, overflow and exact/short-boundary tests; conformance vectors now pay load `mem_init` (`mem_init` load 176–248 cycles) | P1 |
| J.7 | Resolved: host-ABI error codes 7xx live in `vm-interp::abi::HostCode` | abi-and-lifecycle §10.2 | retain the separate `HostCode` boundary; interpreter traps remain `ErrorCode` | P1 |
| J.8 | Resolved: `ReadContextV1::encode_borsh` rejects an empty predecessor or sender account with `ContextError::AccountIdEmpty` before writing anything, so the syscall adapter returns `600 ContextFault` for default and partially empty contexts | `crates/vm-types/src/lib.rs::ReadContextV1::encode_borsh`; `crates/vm-syscalls/src/lib.rs::TestSyscallHandler::ecall` | `vm-types`: `read_context_encode_rejects_empty_predecessor` and `read_context_encode_rejects_empty_sender` pass (sentinel buffer unchanged), `read_context_borsh_layout` and `read_context_encode_rejects_small_buffer_and_bad_version` pass (6 passed, 0 failed); `vm-syscalls`: `test_handler_read_context_rejects_empty_accounts_as_context_fault` passes for default and both partially empty contexts (no gas consumed or write), `test_handler_read_context_writes_borsh_bytes` and `test_handler_read_context_rejects_small_buffer` pass (10 passed, 0 failed); `vm-exec-core`: `syscall_wiring_pops_args_and_pushes_result` passes (46 passed, 0 failed); full `cargo test --workspace --no-fail-fast`: 215 passed, 0 failed | P1 |
| J.9 | Resolved: address-0 mapping, zero-size accesses, and `ADDRESS_OF` alignment/region rules pinned (address 0 is mapped `Executable`; size-0 `LOAD`/`STORE` performs no access and no alignment/region/bounds/permission fault while place pointer arithmetic still checks `u64` overflow → `BadAddress`; `ADDRESS_OF` returns the computed `u32` even unaligned/unmapped, preserving projection `OutOfBounds`/`BadAddress`) | §A.13, §A.14, §D.2; `docs/design/bytecode-v1.md` §5.4/§6.1–§6.3; `docs/design/memory-model.md` §2.1/§3 | `crates/vm-memory/src/lib.rs`: `address_zero_is_executable_readable_and_write_rejected`, `zero_size_accesses_never_mark_or_fault`, updated `bounds_fault_codes_are_3xx`/`regions_are_page_granular_and_checked`; `crates/vm-exec-core/src/lib.rs`: `address_zero_is_executable_readable_and_write_rejected_in_exec`, `zero_size_load_and_store_skip_memory_access_and_region_checks`, `zero_size_place_still_checks_pointer_arithmetic_and_bounds`, `address_of_returns_computed_address_without_alignment_or_region_checks`, `address_of_projection_faults_preserve_out_of_bounds_and_bad_address`, `store_via_address_of_unaligned_and_unmapped_addresses_faults`, `nonzero_place_access_at_region_end_and_address_overflow_faults`, `load_and_store_aggregate_round_trip`; `crates/vm-syscalls/src/lib.rs`: `zero_length_guest_buffers_are_noops`; `vm-memory` 11 passed, `vm-exec-core` 54 passed, `vm-syscalls` 11 passed; full `cargo test --workspace --no-fail-fast`: 226 passed, 0 failed | P1 |
| J.10 | Two-meter dominance unmeasured: charged-step `outer ≤ k · vm` plus terminal overhead needs data per opcode/syscall and per NEAR release | §B.11, H.7 | Phase 0 benchmark (min/median/max outer gas per VM cycle per opcode/syscall; absolute failed-charge terminal costs); outer-cost table in repo/CI; re-pin rule | P0/P1 |
| J.11 | Kani proves Rust MIR, release wasm has different overflow behaviour; `taint` of debug-only checks | §C.8 | explicit checked arithmetic only; no debug-only checks; consider `overflow-checks = true` and measure | P1 |
| J.12 | Partially implemented: guest storage key (1024), storage value / scan output / log data / cumulative log bytes per call (64 KiB each), log topics (4 events × 32 bytes; 148-byte blob) are capped with 501 `BadSyscallArgument`, including checked cumulative accounting. The validators exist and are tested, but no concrete storage/log host exists yet; `TestSyscallHandler` still returns `UnsupportedHostOperation` for those syscalls, so enforcement by a production adapter remains pending | `vm-spec/src/limits.rs`; `vm-syscalls/src/lib.rs::{validate_storage_key_len,validate_storage_value_len,validate_storage_scan_out_len,validate_log_topics_blob,CumulativeLogBudget}`; syscalls-v1 §3.4 | `vm-syscalls`: exact-cap and cap+1 size tests, topics count/length/truncation/trailing/exact-cap tests, cumulative budget exact-fill and unchanged-on-overflow tests pass (full workspace 229 passed, 0 failed); production handler still `todo!` | P1 |
| J.13 | State-mode hash verification policy at call time (cost vs tamper detection) | §A.11 | default install-time hash + call-time structural re-parse; optional full re-hash flag; measure its gas; document | P1 |
| J.14 | Assumption: NEAR gives a fresh (zeroed) wasm instance per call | §F.5 | verify in Phase 0 (deploy, call twice, check memory zeroed / no carry-over); if false, zero regions explicitly and charge | P0 |

### J.2 What must land in which phase

**Phase 0 (measurements and assumptions — must be evidenced in
`docs/research/phase0-results.md`):** the Tgas ratio (inner vs outer) per opcode
and syscall (J.10, B.11); interpreter wasm size (< 300 KB) and stack margin
(C.5, Q9); fresh-instance/zeroed-memory assumption (J.14); layout sum fits
(J.4); load-time cost and hash cost (J.6, J.13); the 50–200× overhead verdict.

**Phase 1 (must exist before any on-chain deployment):** every `proposed` row
that is a runtime check or a cap (A.3, A.8, A.12, B.5, B.7, B.8, B.9, B.12, B.13,
C.1–C.6, C.8, D.1–D.9, E.1–E.8); the full validator negative corpus + fuzz
(T7's evidence); gas table completeness and "no free path" test (B.1, B.2);
namespacing adversarial key tests (E.1, E.2); syscall ptr/len matrix (D.1,
D.10); Kani harnesses in CI (C.*); decisions on J.1–J.10, J.12–J.14; `proof_status`
enforced `Unproven` in tooling, `VerifiedRuntime` rejected at install (H.8);
CI size check (H.9).

**Phase 2 (proofs replace the tests as the guarantee):** T1 (determinism, memory
safety, slot invariant, step progress), T6 (G1–G8; B.1–B.6, B.11, B.13), T5
(footprint/validation; D.10), T7 (gate + validator soundness; A.1–A.9,
A.12–A.15, I.1), T2 (A.15), T3 (composition), T4/T8 decision (C.8, B.11, H.7).

---

## 12. **Review checklist for an auditor**

Read these in order; each line is a check with a place to look.

- [ ] **Bytecode container**: header fields and order checked before anything else (`parse_header`); directory strictly increasing, canonical packing, no trailing bytes; every mandatory section present once; `SUBSET` all-zero flags, `pointer_bits = 32`, `page_size = 65536` (bytecode-v1 §3, §12).
- [ ] **Validator completeness**: walk bytecode-v1 §12 items 1–11 against `vm-validate`; try to construct an input that passes validation but makes the interpreter write out of bounds (each static premise has a dynamic backstop in `vm-exec-core`, A.8).
- [ ] **Allocation discipline**: every count is checked against `ResourceLimits` before a `Vec` is built (A.3, C.7); no `with_capacity` from an attacker value; `layout_fits` checks the region sum (J.4).
- [ ] **Charging sites**: list every place `gas.charge` / `charge_memory` / syscall charge is called; confirm one per executed instruction, per memory touch, before every host call; confirm no `unwrap`/`checked_*` bypass; check the conformance test that the compiled tables equal `docs/gas-schedules/gas-v1.json` (B.1–B.2).
- [ ] **Gas arithmetic**: `u64` checked; `OutOfGas` before any effect; `words32`/`whitespace32` rounding without `+ 31` overflow; no refunds; the page index uses 4096, not 65536 (B.3–B.6).
- [ ] **Memory**: region table rights (`Executable`/`ReadOnly` read-only, `Heap`/`Stack` read-write); every `LOAD`/`STORE` path runs alignment → region → bounds → permission in the documented order; `ADDRESS_OF` and zero-size rules (A.14); overlap-safe copies (C.6).
- [ ] **Frames**: iterative interpreter; frame bytes computed in `u64`; locals/temp/stack zeroed on entry; `heap_mark` restored on every exit path (return, `Exit` crossing `WithStorage`, trap); `max_frames`/`max_stack` enforced (C.4–C.5).
- [ ] **Syscalls**: for each ID 1..=6: arity, argument order, validated buffers (readable vs writable), out-buffer budget, charge-before-host, result-slot meaning, status mapping; test the adversarial pointer/length matrix (D.*).
- [ ] **Namespacing**: guest writes can only reach `g/<hash>/`‖suffix; scan is confined and strips exactly 35 bytes (2 + 32 + 1); require write→scan→read round-trips, including the empty guest key; config/program keys unreachable (E.1–E.2, E.8).
- [ ] **Request decoding**: `CallRequestV1` exact length, `abi_version == 1`, selector is an index into `entry_points`, args length = sum of parameter sizes, canonical scalars/enums/padding, caps (E.7, abi-and-lifecycle §4–§5).
- [ ] **Context**: accounts validated (`AccountIdV1::from_bytes`), empty rejected → 600, length ≤ 169, version 1, no writes beyond `out_len` (D.9, E.3, J.8).
- [ ] **No hidden nondeterminism**: grep for `HashMap`, `std::time`, `rand`, `usize` in guest-visible arithmetic, `env::used_gas`, `as u32` on lengths; run the determinism checklist (abi-and-lifecycle §12) item by item; check `usize` usage on wasm32 (C.2, C.9, G.*).
- [ ] **Errors and reverts**: every nonzero status fails the NEAR call (panic/`Err`), never returns a success value; code ranges and 7xx mapping match abi-and-lifecycle §10; `OutOfGas` is 400 (abi-and-lifecycle §11).
- [ ] **Upgrade behaviour**: old bytecode under a new interpreter; manifest pin checks; `proof_status` rejected/limited; no claim of `VerifiedRuntime`; translator-version rule (H.*, J.2).
- [ ] **On-chain/off-chain gap**: what `__vm_install` actually checks vs what `vm-validate` checks; decide whether the runtime is self-defending for arbitrary bytes or the chain runs the validator; the T3 `is_valid_bytecode` premise is only as strong as this (I.1).
- [ ] **Claims**: every document and UI string claiming "verified source, unverified runtime" is conditioned on attestation; default Unproven means unverified source/runtime (trust-model §6); no "verified runtime" without `IsRunByVm` + progress + T8's TCB.
