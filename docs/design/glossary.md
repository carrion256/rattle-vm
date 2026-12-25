# Glossary — rattle-vm v1

**Status:** reference. Every term below is used in this repo's design docs and
crates with the meaning given here; where two meanings could be confused (block
vs page, memory-page warm vs storage-key warm, trusted vs proven, `VerifiedSource`
vs `VerifiedRuntime`) the entry says so explicitly. Citations are to the file
where the meaning is defined: `rattle: path` is the anthropics/rattle checkout at
commit `3237c149`; `ashen: path` is the reference RV64 VM checkout (not
vendored); `docs/…` and `crates/…` are this repo. "Defined in" gives the primary
sources; "See" gives the documents that use the term.

Terms are alphabetical. Acronyms are spelled out on first use.

---

**`.rvm`.** The bytecode container file: extension `.rvm`, magic `RVM\x01` (`[0x52,0x56,0x4D,0x01]`), little-endian everywhere, 28-byte header (magic, `bytecode_version`, `abi_version`, `profile_id`, flags), a canonical section directory, then sections `FUNCTIONS`(1) `TYPES`(2) `CONSTS`(3) `STATICS`(4) `CODE`(5) `SUBSET`(6) and optional `MANIFEST`(7). No relocations; branch targets are `u32` byte offsets inside a function's code slice; reserved opcode space `0x09xx`; unassigned numbers are invalid. Produced by `rattle-mir-lower`, checked by `vm-validate`, interpreted by `vm-interp`.
*Defined in:* `docs/design/bytecode-v1.md` §3, §5; `crates/vm-spec/src/bytecode.rs`; `docs/design/CONVENTIONS.md` §2, §6.

**AbortKind.** MIR's five *defined* aborts, which say why a run stopped: `UserAbort`, `StackOverflow`, `HeapOverflow`, `TypeOverflow`, `TableOverflow`. Not the same as a *fault* (undefined behaviour a proof must rule out). The VM maps them to `ErrorCode` 204/200/201/202/203 respectively; an explicit `Abort(kind)` lowers to `ABORT` with that kind byte.
*Defined in:* `rattle: compiler/mir/src/body.rt` lines 30–36; `crates/vm-spec/src/opcodes.rs` (`AbortKind::trap_code`); `docs/design/bytecode-v1.md` §5.1; "A fault is undefined behavior… An abort is defined", `rattle: logic/semantics/README.md`.
*See:* `docs/design/trust-model.md` §4.1 (resource aborts allowed).

**abstract cycle.** The unit of gas in `gas-v1`: a count of work, not a wasm instruction, not a millisecond. Denominations are abstract cycles for ashen parity, so a schedule change does not silently re-scale with a NEAR protocol release; the outer wasm gas is a separate resource ceiling. `Gas = u64`.
*Defined in:* `docs/design/CONVENTIONS.md` §9; `crates/vm-types/src/lib.rs` (`pub type Gas = u64`); `ashen: crates/vm-gas/src/lib.rs`.
*See:* `docs/design/abi-and-lifecycle.md` §7.4 (two meters).

**allowed escape (AllowedVmEscape).** The exact list of VM terminations that need not correspond to a MIR run (the analogue of Rattle's "unless the process is killed"): `OutOfGas`; a vanilla abort mirroring a MIR `AbortKind`; an `Unreachable`; a fault unreachable for proved-safe MIR; a host call the trace says failed; or a host-imposed syscall-limit/status trap explicitly named in trust-model §4.1 clause 2 (e.g. `BadSyscallArgument` 501 for `report` above `max_log_bytes_per_call`, `HostError` 5xx, `ReadOnlyMode` 503, `ContextFault` 600, `StorageFault` 601). It is a *list*, not "anything went wrong"; `progress` bounds it. The T3 fields are `refines` (the correspondence) and `allowed_escape` (the list).
*Defined in:* `docs/design/trust-model.md` §4.1 clause 2, §4.2; `docs/design/verification-plan.md` §2, §5.

**AnTT.** The proof assistant / proof checker Rattle is written in and proves in: definitions in `src/`, checks in `src/Proofs/` and `tests/`. AnTT's kernel, elaborator and cache are in Rattle's trusted base (new, not line-by-line read); "Proofs can't contain holes or add their own axioms". This repo's Phase 2 semantics and theorems are stated in AnTT.
*Defined in:* `rattle: logic/semantics/README.md` (first paragraph); `rattle: docs/THREAT_MODEL.md` ("What is trusted"); `rattle: examples/exprc/README.md` ("Connecting Rattle to AnTT").
*See:* `docs/design/trust-model.md` §3, §5; `docs/design/verification-plan.md`.

**block vs page.** A **block** is MIR's unit of allocated memory: "A pointer reaches only the allocation, or block, that it came from" (`rattle: logic/semantics/README.md`). A **page** is a *pricing overlay* in this VM: 4 KiB logical pages for warm/cold gas accounting; it never introduces a fault or changes a value (CONVENTIONS §4). Rattle's memory semantics has blocks, not pages; `map_pages` appears only because its x86 target has one. The wasm **memory page** (64 KiB) is a third, unrelated thing — the unit by which wasm memory is sized.
*Defined in:* `rattle: logic/semantics/README.md`; `rattle: library/heap/src/alloc.rt` (uses `map_pages`); `docs/design/CONVENTIONS.md` §4; `docs/design/ashen-alignment.md` §2 ("Literal 4 KiB page faults"); `docs/design/bytecode-v1.md` §4.4 (arena).
*See:* `docs/design/memory-model.md` (planned); "logical page"; "warm/cold".

**bytecode_hash / program id.** The 32-byte blake3 digest of the prefix then payload returned by `vm_validate::canonical_hash_parts(bytecode)` (header + seven-entry directory + tags 1..=7, then payload; no `MANIFEST` section, not raw bytes or simple truncation), so a manifest can be embedded without self-reference. It is the manifest's `bytecode_hash`, the state-key suffix of the program record, and the `program_id` a caller passes in `CallRequestV1`. All-zero is reserved (means "the embedded program" in data-section mode).
*Defined in:* `docs/design/bytecode-v1.md` §3.9; `crates/vm-spec/src/manifest.rs` (module docs); `docs/design/abi-and-lifecycle.md` §2.2, §4.
*See:* "manifest"; "state mode / data-section mode".

**canonical value encoding (CVE).** A serialization vocabulary for layout-exact MIR values (scalars LE at their width, aggregates as their `TYPES` memory-layout bytes with zero padding and canonical enum tags; for padding-free records with `u8` tags it coincides with Borsh). The v1 entry ABI is **raw-bytes** (no host-side CVE decode): arguments and returns are opaque byte slices referenced by `(ptr, len)` (§5.2–§5.4). CVE is retained for future ABI versions/off-chain tooling.

**data-section mode.** One of the two ways a program is held: the `.rvm` bytes are a static byte array compiled into the interpreter wasm's data section (one program per contract; deployment = contract deployment; the contract code hash is the commitment). Contrast **state mode** (many programs per contract, bytes in storage).
*Defined in:* `docs/design/CONVENTIONS.md` §14; `docs/design/open-questions.md` Q3; `docs/design/architecture.md` §5; `docs/design/abi-and-lifecycle.md` §1.
*See:* "state mode".

**denotation.** Rattle's library that gives MIR its meaning: `Operations`, `Constants`, `Tables`, `Denotation`, `Platform`, `Program` (plus `Context`, `Expressions`, `Intrinsics`, …). "A function means a tree" whose nodes are choices, operations and calls; a MIR run is one path through those choices (including the addresses the machine picks). Our lowering-simulation obligation relates the VM to the MIR denotation.
*Defined in:* `rattle: logic/semantics/README.md` ("A function means a tree" and the reading-order table); `rattle: logic/semantics/denotation/src/*.antt` (`Denotation.antt`, `Platform.antt`, `Program.antt`).
*See:* `docs/design/verification-plan.md` §2, §4, §7.

**deploy validation.** The full static check of a `.rvm` container and its manifest against the v1 profile and subset: header/ids, canonical directory, `SUBSET`, `TYPES`/`CONSTS`/`STATICS`/`FUNCTIONS` invariants, full `CODE` decode, reachable stack-depth/branch-target checks and entry points in `vm-validate`, plus a separately supplied canonical bytecode digest check against the manifest. Typed-stack consistency and WithStorage balance are enforced; unreachable-target checks in bytecode-v1 §12 remain pending. In v1 it runs **off-chain** in the deploy tool; the on-chain install only repeats cheap structural checks and the hash bind. Contrast **runtime checks** (dynamic traps the interpreter always enforces).
*Defined in:* `docs/design/bytecode-v1.md` §12; `docs/design/architecture.md` §3 step 3; `docs/design/open-questions.md` Q5; `docs/design/CONVENTIONS.md` §14 ("Deploy surface").
*See:* `docs/design/security-review.md` §I (on-chain/off-chain gap).

**differential oracle.** The reference MIR interpreter run with a fixed seed, `rattle interpret --seed N`: ~9.5k lines of Rattle, **proved safe** but **"isn't proved to agree with the semantics"**. It is used as a differential oracle for observable behaviour (output, termination) — evidence, never a proof; its addresses are random and x86-64-only. Our harness is `vm-conformance`.
*Defined in:* `rattle: compiler/interpreter/README.md`; `rattle: compiler/cli/src/arguments.rt` (`--seed`, `--max-interpreted-steps`); `docs/roadmap.md` Phase 1.
*See:* `docs/design/verification-plan.md` §6 (T4 option (c)); `docs/design/trust-model.md` §2.

**entry point.** A function that the host may call: an index in `manifest.entry_points` (a `FUNCTIONS` index, strictly increasing and duplicate-free). It is manifest data, not a wasm export; the contract has one `call` entry. The caller selects it by **selector** = its index in `entry_points`, never by a raw function index.
*Defined in:* `docs/design/CONVENTIONS.md` §10, §14; `docs/design/abi-and-lifecycle.md` §4–§5; `crates/vm-spec/src/manifest.rs` (`entry_points`).
*See:* "entry selector"; "manifest".

**entry selector.** The `u32` field in `CallRequestV1` that indexes `manifest.entry_points`; out of range → host code `702 BadSelector`. A selector is *not* a `FUNCTIONS` index.
*Defined in:* `docs/design/abi-and-lifecycle.md` §4, §5.1.

**gas-v1.** The versioned gas schedule for this profile: identifier `"gas-v1"` (`GAS_SCHEDULE_ID_V1`), canonical machine-readable `docs/gas-schedules/gas-v1.json` (schema `{id, version, schema_version, notes, tables{opcode_costs, memory_costs, syscall_costs}}`), human table `.md`, compiled into `no_std` const tables in `vm-gas` with a conformance test that JSON == tables. Priced **over lowered bytecode instruction sequences** plus per-4 KiB-page memory overlay and per-syscall (dispatch base + entry + per-32 B). Immutable: any change is a new schedule id.
*Defined in:* `docs/design/CONVENTIONS.md` §9; `crates/vm-spec/src/lib.rs` (`GAS_SCHEDULE_ID_V1`); `docs/design/open-questions.md` Q4; `ashen: docs/gas-schedules/gas-v1.json` (schema reference).

**host result code.** What a NEAR caller sees for an outcome: `0` for success, `1xx`–`6xx` pass-through of `vm-spec::ErrorCode`, and `7xx` for host-ABI / pre-VM errors (`vm_interp::abi::HostCode`, not part of `ErrorCode`; definitions implemented, emitting host wrappers still unimplemented). The intended delivery is the NEAR success value (return bytes) on success, or a deterministic panic message `RVM-ERR <code>` / `RVM-HOST-ERR <code>` on failure (which makes NEAR revert atomically).
*Defined in:* `docs/design/abi-and-lifecycle.md` §3.1, §10; `crates/vm-spec/src/error.rs`; `crates/vm-interp/src/abi.rs`.
*See:* "host trace".

**host trace (H).** The ordered sequence of exchanges with the host that a run consumes: context fields, storage reads' replies, scan results, log acknowledgements, and the storage-key warm/cold classification (from the adapter's per-call warm set, initially empty and independent of NEAR caches). In the theorem, `H` is an *input* fixed up front; a run must agree with it, and a replayer replays `H` (or the same transaction) rather than recomputing from another snapshot.
*Defined in:* `docs/design/trust-model.md` §4.1–§4.2; `docs/design/verification-plan.md` §2, §7 (T5); `docs/design/abi-and-lifecycle.md` §12 items 9–10.
*See:* "Platform row"; "warm/cold".

**IsCompiledFrom.** Rattle's x86-64/Linux backend theorem, the template for ours: "Every fair run of the executable corresponds to a fair run of its MIR, unless the process is killed. Each thread makes the same system calls…, requests and replies come in the same order, and both runs end the same way." Formal record in `linux/specs/Executable.antt` (line 370), stated against Rattle's model of x86-64 Linux; applies only to programs whose MIR cannot fault; does not cover foreign code.
*Defined in:* `rattle: compiler/backend/refinement/README.md`; `rattle: compiler/backend/refinement/linux/specs/Executable.antt:370`; `docs/design/trust-model.md` §2.

**IsRunByVm.** The theorem this VM owes, the analogue of `IsCompiledFrom` in the trust-model §4.2 record: for `P` lowered to `B` with manifest and `gas-v1`, every gas-bounded VM run on `B` with input `I`, host trace `H` and budget `G` either corresponds to a MIR run of `P` (same observables, same ending) or is one of the listed allowed escapes; plus a separate `progress` clause. It is about **VM semantics**, not about the Rust/wasm artifact (that needs the interpreter-agreement and WASM-last-mile obligations).
*Defined in:* `docs/design/trust-model.md` §4; `docs/design/verification-plan.md` §5 (T3).
*See:* "allowed escape"; "progress lemma".

**killed-process escape.** The "**unless the process is killed**" clause of `IsCompiledFrom` (on x86: a signal such as `SIGKILL` ends the process with no further effects). On the VM the analogue is `OutOfGas` (`ErrorCode 400`): the step relation stops at the first unaffordable charge and NEAR reverts the whole call. Mapping it is a proof subject: `OutOfGas` must be the only uncovered non-MIR termination, gas must be deterministic, and `progress` must hold.
*Defined in:* `docs/design/trust-model.md` §4.3; `rattle: compiler/backend/refinement/README.md` ("Signals: The process may be killed at any time").
*See:* "allowed escape".

**Kani.** A bounded model checker for Rust. Rattle-vm defines three supplemental harnesses (`crates/vm-exec-core/src/kani.rs`): eight-byte decoder non-panicking, error-code classification, and width-mask totality. Demonstrated runs, CI integration, arithmetic-table and gas proofs remain pending. It is **complementary evidence, not the guarantee**: it proves the Rust function (at Rust-MIR level, with debug overflow semantics), not the compiled wasm artifact, not a whole execution, and not NEAR's runtime.
*Defined in:* `docs/design/ashen-alignment.md` §2 ("Kani as the guarantee"); `docs/design/trust-model.md` §5; `docs/design/verification-plan.md` §6 (T4 option (c)).
*See:* `docs/design/security-review.md` §C.8.

**lowerer.** `rattle-mir-lower`: the std-side tool that reads Rattle `verdict --mir` `MirFile` (primary; `bodies` fallback only for non-generic programs), applies the subset gate, and emits the `.rvm` container plus the manifest. Deterministic; its output is defined by `LoweredTo(P, B)`; it is trusted until T2's simulation theorem is proved. It is **not** the Rattle compiler and does not run on-chain (ships no code; may shell out only in tools/tests).
*Defined in:* `docs/design/architecture.md` §2–§3; `docs/design/CONVENTIONS.md` §5, §6; `docs/design/verification-plan.md` §4.
*See:* "specializer"; "subset gate".

**logical page.** The 4 KiB pricing page of `gas-v1` memory accounting (`LOGICAL_PAGE_BYTES_V1 = 4096`, `LOCAL_PAGE_BYTES` / `PAGE_SIZE_BYTES` alias), deliberately equal to ashen's `PAGE_SIZE_BYTES` even though wasm pages are 64 KiB. Region bases, lengths and caller totals are page-rounded so they are also logical-page-aligned; the warm/dirty page table is indexed per logical page (`addr >> 12`); `max_logical_pages()` = `max_memory_bytes / 4096` (16 384 at the default 64 MiB guest-memory cap).
*Defined in:* `docs/design/CONVENTIONS.md` §4; `crates/vm-spec/src/limits.rs` (`LOGICAL_PAGE_BYTES_V1`, `max_logical_pages`); `ashen: crates/vm-memory` (4 KiB `PAGE_SIZE_BYTES`); `docs/design/ashen-alignment.md` §2.
*See:* "warm/cold"; "block vs page".

**LoweredTo.** The lowerer's correctness relation between a MIR program and its bytecode: `LoweredTo(P, B)` says `B` is what `rattle-mir-lower` emits for `P` (under `TRANSLATOR_VERSION_V1`, gate accepted). It is the hypothesis of the simulation obligation (T2) and the `is_lowered_from` field of `IsRunByVm`; the lowerer is trusted until T2 is proved.
*Defined in:* `docs/design/trust-model.md` §4.2 (`is_lowered_from`); `docs/design/verification-plan.md` §4 (T2); `docs/design/lowering.md` (planned).

**axiom pinning.** Rattle records every `extern`/foreign declaration as an unchecked axiom in `NAME.verdict.axioms`; one false axiom voids all guarantees. A non-`Unproven` manifest pins `allowed_axiom_profile` (`Empty`, `SyscallsV1Pure`, `SyscallsV1`) and `axiom_manifest_hash` (blake3 of the canonical sorted axiom list; `Empty` must equal `AXIOM_MANIFEST_EMPTY_HASH_V1`); `Unproven` carries `Unspecified` and all-zero `axiom_manifest_hash`/`mir_hash`; attested statuses require non-zero `mir_hash`.
*Defined in:* `docs/design/validation-and-manifest.md` §5; `crates/vm-spec/src/manifest.rs`.
*See:* "manifest"; "proof_status".

**manifest.** `ContractDeployManifestV1`: small, versioned, canonical little-endian metadata validated alongside the bytecode: `schema_version` 2, `profile_id` `rattle-vm-v1`, `rattle_commit` (40 hex), `mir_encoding` 1, `abi_version` 1, `gas_schedule_id` `gas-v1`, `translator_version` 1, `proof_status`, `allowed_axiom_profile`, `axiom_manifest_hash`, `bytecode_hash`, `mir_hash`, `entry_points`. Encoded layout: fixed LE header, length-prefixed strings, three 32-byte hashes, `u32` count + indices, no trailing bytes. It is data, not a proof; the interpreter never trusts it beyond the pin checks of abi-and-lifecycle §4.
*Defined in:* `docs/design/CONVENTIONS.md` §10; `crates/vm-spec/src/manifest.rs`; `docs/design/bytecode-v1.md` §3.9; `docs/design/abi-and-lifecycle.md` §2.2.
*See:* "proof_status"; "axiom pinning"; "bytecode_hash / program id".

**MIR.** Rattle's intermediate representation — "the language that source is lowered to, proved in and compiled from". 17 statements (`Assign, Store, Vector, Bulk, Call, ReadConstant, WithStorage, WithWitness, Cond, Switch, Block, Loop, Exit, Return, Label, Abort, Unreachable`) and ~28 rvalue forms; contracts/proofs are **about MIR**, and the source→MIR front end is trusted. The VM is a backend over MIR, never over source.
*Defined in:* `rattle: logic/semantics/README.md`; `rattle: compiler/mir/src/body.rt`; `rattle: compiler/mir/src/rvalue.rt`; `rattle: compiler/mir/src/operator.rt`; `docs/design/architecture.md` §1.
*See:* "MIR subset"; "denotation".

**MIR subset.** The v1 keep/reject decision over MIR: kept statements/rvalues/types (integer/bool/reference values, casts, aggregates, direct calls, `WithStorage`, and `Intrinsic::SystemCall` names in the closed §6.9 host-ABI allowlist) and rejected constructs (vectors, `Bulk`, `ReadConstant`, `WithWitness`, generic table args, fn pointers, thread/atomic/mapping intrinsics, other target system-call names, floats, 128-bit ints, pointer-observing intrinsics, `Method`/`Indirect` calls) — with reasons. Rule of thumb: when unsure, reject; it can grow with proofs, never shrink without breaking deployed contracts. The **proved fragment** (`S_proved`) is what T2 actually covers; the gate may accept no more than what the `VerifiedRuntime` claim covers.
*Defined in:* `docs/design/CONVENTIONS.md` §5; `docs/design/mir-subset-v1.md` (planned); `docs/design/verification-plan.md` §9 (T7).

**Observable.** What two runs are compared on: the terminal outcome (return bytes or terminal class / abort kind), the ordered list of host exchanges (requests and replies), the logs, and the storage writes — modelled on Rattle's `Behavior.antt` ("The observable behavior of a run"). `Observable vmRun ≡ Observable mirRun` and `SameEnding` are the equality clauses of `refines`.
*Defined in:* `docs/design/trust-model.md` §4.2; `docs/design/verification-plan.md` §2; `rattle: compiler/backend/refinement/README.md` (reading order: `Behavior.antt`).

**Platform row.** Rattle's model of one system call as a row of a `Platform`: a `SystemCall` with `footprint` (arguments, sent buffers, filled buffers), `accepts`, `exits`, `allows` (what the platform may reply given the trace so far), and `can_answer`; a call is two events, `requested` and `replied`, whose `Exchange` carries the request, the bytes received in filled buffers, and the result. Our v1 syscalls (IDs 1..=11) are modelled as rows of `wasm32_vm_platform`; that is what makes `H` a budget of allowed exchanges.
*Defined in:* `rattle: logic/semantics/denotation/src/Platform.antt` (lines 18–75); `docs/design/verification-plan.md` §7 (T5).

**profile.** The single contract profile this repo implements: `PROFILE_ID_V1 = "rattle-vm-v1"` — the whole contract of ISA, target, encodings and host ABI versioning. It appears in the `.rvm` header (`profile_id` field, 16 bytes NUL-padded in the header; `u16` string in the manifest). A different target/ISA/semantics is a different profile; interpreters reject other profiles (`103 BadProfile`).
*Defined in:* `docs/design/CONVENTIONS.md` §2; `crates/vm-spec/src/lib.rs`; `docs/design/abi-and-lifecycle.md` §13.

**program id.** See **bytecode_hash / program id**.

**progress lemma.** The clause paired with `refines` in `IsRunByVm`: if a MIR run of `P` on `I` with host trace `H` returns successfully with feasible resources/host replies within budget `G` (under `gas-v1` lifted to MIR operations), then the VM run on `B` with `I`, `H`, `G` completes with the same result and does not take the escape. Without it, "unless out of gas" could excuse every finite run (the escape clause would be vacuous). Its proof requires T2's budget-independent well-founded completion/prefix simulation and the gas obligations T6 (the VM never charges more than the lifted MIR accounting).
*Defined in:* `docs/design/trust-model.md` §4.1, §4.2 (`progress` field), §4.3 item 3; `docs/design/verification-plan.md` §8.

**proof_status.** The manifest's honest verification label, one of `Unproven` (nothing checked — the deployment-policy default without attestation; helper callers can explicitly encode `VerifiedSource` metadata without attesting it), `VerifiedSource` (Rattle checked the MIR contracts/proofs for this source; the VM refinement theorem does **not** cover execution), `VerifiedRuntime` (`VerifiedSource` and the VM refinement theorem, including `progress`, covers this bytecode/profile/gas version, with a published TCB for the artifact/WASM path — **not achievable in v1**). It is metadata; nothing on-chain proves it.
*Defined in:* `docs/design/CONVENTIONS.md` §10; `crates/vm-spec/src/manifest.rs` (`ProofStatus`); `docs/design/trust-model.md` §6.

**region.** One of the five guest-memory regions, in fixed order: `Null` (`[0, 65536)` reserved unmapped), `ReadOnly` (statics, read-only), `Heap` (dynamic arena, aggregates, read-write), `StorageStack` (strict-LIFO `WithStorage` blocks, read-write), `Stack` (frame locals/temp/operand reserves, VM-internal read-write; guest `Place`/syscall accesses reject it with 304/501). Region bases, lengths and caller totals are rounded to logical pages (4 KiB), so adjacent regions never share a logical page. A pointer is a `u32` address; every access is checked to lie entirely inside one region with the right permission and alignment (bytecode-v1 §6.1).
*Defined in:* `docs/design/CONVENTIONS.md` §4; `docs/design/memory-model.md` §2–§3; `docs/design/bytecode-v1.md` §6.1.

**registry.** The state-mode contract pattern of `examples/proof-carrying-registry`: one interpreter contract serving many programs, content-addressed by blake3 (`p/<hash>`, `m/<hash>`), each carrying its manifest and `proof_status`, with guest storage namespaced per program (`g/<hash>/…`). Installation is permissioned or deposit-funded; there is no separate registry contract and no trusted attestor in v1.
*Defined in:* `examples/proof-carrying-registry/README.md`; `docs/design/open-questions.md` Q10; `docs/design/abi-and-lifecycle.md` §9.
*See:* "state mode".

**single-threaded invariant (Invariant S).** The model's central assumption: during a VM run there is exactly one instruction stream (one pc, one frame stack, one memory, one gas counter, one host trace); a syscall is a synchronous request/response and the only suspension point. It excludes threads, atomics/fences, thread-locals, coroutines/async, promises/receipts, cross-contract calls and cross-shard receipts; it does not exclude sequential calls sharing storage through transactions. Enforced by the MIR `Target` fields (`has_threads = has_thread_locals = has_mapping = false`, with `has_system_calls = true` bounded by the closed §6.9 host-ABI allowlist), the subset gate and the `SUBSET` flags.
*Defined in:* `docs/design/CONVENTIONS.md` §3; `docs/design/abi-and-lifecycle.md` §8; `docs/design/architecture.md` §4; `rattle: logic/semantics/language/src/Target.antt`; "A target without threads is one core with interrupts off", `rattle: logic/semantics/README.md`.

**slot.** A 64-bit value (`Word = Value = u64`) in a local or on the operand stack, with the canonical representation every instruction preserves: `Unit` 0; `bool` 0/1; integer width `N` as the low `N` bits zero-extended to 64 (two's complement for signed); pointer/reference in the low 32 bits, upper zero; aggregate = `u32` address of its memory block. Width/signedness come from the instruction's `ArithType` or the `TYPES` entry.
*Defined in:* `docs/design/bytecode-v1.md` §1; `crates/vm-types/src/lib.rs` (`Word`, `Value`).

**specializer.** Rattle's **proved** specializer (`compiler/backend/passes/quick-specialize/`): "A proved program is compiled whole, by its verdict, and has the backend's theorem… The specializer's README says how that is proved" (`rattle: compiler/backend/README.md`). For proved programs it makes generic parameters, witness tables and vtables vanish from the MIR. The gate does **not** assume it ran: `WithWitness`, `ReadConstant`, table generic args are rejected unconditionally in v1.
*Defined in:* `rattle: compiler/backend/README.md`; `rattle: compiler/backend/passes/quick-specialize/`; `docs/research/feasibility-brief.md`; `docs/design/architecture.md` §3 step 2.
*See:* "witness table"; "lowerer".

**state mode.** One of the two ways a program is held (the default for multi-program contracts): the `.rvm` bytes and manifest live in NEAR contract storage under `p/<hash>` and `m/<hash>`, installed by a `__vm_install` call, read at call time with bounded storage reads. Guest storage is namespaced `g/<hash>/…`. Contrast **data-section mode**.
*Defined in:* `docs/design/CONVENTIONS.md` §14; `docs/design/open-questions.md` Q3, Q10; `docs/design/abi-and-lifecycle.md` §1, §2.3, §9.
*See:* "state namespacing"; "registry".

**state namespacing.** The key layout that keeps system records and per-program guest state apart: `p/`‖hash (bytecode), `m/`‖hash (manifest), `g/`‖hash‖`/`‖guest key (guest state), `c/`/`b/` (contract config/build info). Fixed byte prefixes, raw bytes, fixed 35-byte guest prefix; guest writes can only reach the suffix, so program bytes, manifests and another program's namespace are unreachable; scans are confined and strip exactly 35 bytes.
*Defined in:* `docs/design/abi-and-lifecycle.md` §9; `docs/design/security-review.md` §E.1–§E.2.

**subset gate.** The allowlist check enforced twice: at lowering time on MIR (`rattle-mir-lower`) and again at deploy time on the bytecode's metadata and opcode stream (`vm-validate`) — "the same allowlist is enforced twice; reject at deploy, never trust at runtime". Its soundness obligation is T7: `GateAccept(P) → P ∈ S_proved`, and `vm-validate` = `ValidBytecode`.
*Defined in:* `docs/design/CONVENTIONS.md` §5; `docs/design/bytecode-v1.md` §0, §12; `docs/design/verification-plan.md` §9.
*See:* "deploy validation".

**target bits32.** The MIR target this VM implements: `pointer_size = bits32` (`PointerSize.bits32` in `Target`), little-endian, `page_size = 65536`, `pointer_align = 4`, `has_threads = has_thread_locals = has_mapping = false`, and `has_system_calls = true` gated by the closed §6.9 host-ABI allowlist. Consequence: `usize`/`isize` are 32-bit (Rattle makes `usize` 32-bit unless a crate is `#![targets("x86_64-linux")]`), `GuestAddr = u32`, `Ref` type size 4. The record already exists in today's semantics, so no MIR semantics change is needed to state the VM target.
*Defined in:* `rattle: logic/semantics/language/src/Target.antt` lines 20–42; `rattle: docs/GUIDE.md` (via `docs/research/rattle-repo-map.md`); `docs/design/CONVENTIONS.md` §3–§4; `docs/design/trust-model.md` §4.2 (`wasm32_vm`).

**TCB (trusted computing base).** The set of components that must be assumed correct for a theorem to mean anything about the deployed contract. Rattle's TCB: AnTT kernel/elaborator/cache, the source→MIR frontend, the definitions (MIR semantics, logic, theorem statements, stdlib contracts), the x86/Linux model, the driver, the `rattle` bootstrap/build. rattle-vm's residual TCB is the table in trust-model §5 (frontend, AnTT, definitions, gate/lowerer, vm-spec/validator, VM semantics + interpreter port, NEAR Wasmtime + finite-wasm, host functions + adapter, build, gas schedule). Each theorem shrinks it; T8 (c) is the option that explicitly publishes the rest.
*Defined in:* `docs/design/trust-model.md` §5; `rattle: docs/THREAT_MODEL.md` ("What is trusted"); `docs/design/verification-plan.md` §10 (T8(c)).
*See:* "trusted vs proven".

**trusted vs proven.** **Proven** = checked by AnTT from the trusted definitions (a contract holds for all inputs, proofs cannot add axioms or holes). **Trusted** = assumed without proof, because it is a definition, a model, a kernel, a compiler, a driver, a build step, a hardware/OS/chain behaviour — listed in the TCB, "assumed to be correct". The two are not degrees of confidence; a trusted component that is wrong voids the proof. Rattle: "we trust the definitions: the semantics of MIR, the program logic's definitions and the statements of our theorems"; "the borrow checker and proof generator are not trusted, since AnTT checks their output".
*Defined in:* `rattle: docs/THREAT_MODEL.md`; `docs/design/trust-model.md` §3, §5; `rattle: compiler/backend/refinement/README.md` ("The theorem's statement is part of the trusted base").

**twin.** The pattern of `rattle: examples/exprc/README.md` ("A Verified Compiler in Rattle"): state a specification as an interpreter, write an AnTT `twin` of it, and prove the artifact's contract says it computes what the twin returns. "Importantly, the twins do not need to be trusted… If the twin disagreed with the interpreter on any expression, the first contract would fail to prove, so the Rattle code remains the source of truth." Our T4 option (a) uses this pattern for the VM step; T1 is the specification's semantics.
*Defined in:* `rattle: examples/exprc/README.md` ("Connecting Rattle to AnTT"); `docs/design/verification-plan.md` §6 (T4), §10 (T8(a)).

**verified source vs verified runtime (proof_status).** The distinction the manifest's `proof_status` encodes: **verified source** = Rattle/AnTT checked MIR contracts and proofs for this source (`VerifiedSource`); it says nothing about the VM run. **Verified runtime** = the source is verified *and* the VM refinement theorem (`IsRunByVm`, including `progress`) covers this bytecode/profile/gas version with a published TCB for the artifact/WASM path (`VerifiedRuntime`; not achievable in v1). `Unproven` is the deployment-policy default without attestation; helper callers can explicitly encode `VerifiedSource` metadata without attesting it. For attested `VerifiedSource` only, the honest label is **"Verified source, unverified runtime."** Default `Unproven` means **"Unverified source, unverified runtime."** Three prohibitions: never drop the qualifier; never emit `VerifiedRuntime` before the theorem + Phase 3 path; never treat `rattle interpret` output as a proof.
*Defined in:* `docs/design/trust-model.md` §6; `docs/design/CONVENTIONS.md` §10; `crates/vm-spec/src/manifest.rs` (`ProofStatus`).

**ValidBytecode.** The predicate T7(b) / the bytecode-v1 §12 checklist as a mathematical object: header, canonical directory, sections, `SUBSET`, `TYPES`, `CONSTS`, `STATICS`, `FUNCTIONS`, full `CODE` decode with typing and targets, `entry_points`, manifest hash and ids. It is the premise `is_valid_bytecode` of `IsRunByVm`; the interpreter may assume its static consequences but must still enforce dynamic traps. Current validator acceptance does not establish the full predicate (unreachable targets remain pending); typed-stack consistency and WithStorage balance are enforced, and host install wrappers are also unimplemented.
*Defined in:* `docs/design/verification-plan.md` §9 (T7), §11; `docs/design/bytecode-v1.md` §12; `docs/design/security-review.md` §I.

**verifier / attestor.** A **verifier** is what checks a proof: AnTT, driven by a `rattle` build, producing a verdict (`VerifiedSource` at best). An **attestor** is who or what records that verdict for a *deployed* manifest's `proof_status`: a governance process, a challengeable off-chain re-check, or nothing (v1 default). "The VM runs proven MIR; it never checks proofs, never proves `requires` for callers" — proof checking is off-chain. No attestor exists in v1; `VerifiedSource` is a claim consumers verify off-chain.
*Defined in:* `docs/design/open-questions.md` Q5; `docs/design/trust-model.md` §6; `examples/proof-carrying-registry/README.md` ("What makes the badge not fakeable (and what does not)"); `examples/reduced-audit-surface/README.md`.

**warm/cold.** Two *different* notions; keep them apart:
- **Memory-page warm/cold** — the VM's own pricing overlay over 4 KiB logical pages: a page is cold until its first touch in the call, then warm; a store to a clean page is priced as dirty-first-write. It changes only gas, never faults or values.
- **Storage-key warm/cold** — the adapter's deterministic per-call set, initially empty and never persisted across calls or derived from NEAR caches: decides whether `STORAGE_READ` is priced at `storage_read_warm` or `storage_read_cold`. It is an input to the run (part of the host trace `H`), not something the VM computes.
*Defined in:* `docs/design/CONVENTIONS.md` §4, §7, §9; `docs/design/abi-and-lifecycle.md` §6.1, §7.2, §12 items 8–9; `ashen: crates/vm-memory` (page-region/warm-cold); `docs/design/memory-model.md` (planned).
*See:* "logical page"; "block vs page".

**WithStorage.** A MIR statement that "runs a body with the local pointing to fresh stack memory" (`rattle: compiler/mir/src/body.rt` line 54). The memory is a fresh zeroed arena block sized by the type; its lifetime is the body, "freed however it is left" (`rattle: compiler/interpreter/src/denotation/frame.rt`). Lowered to `ALLOC_STORAGE ty, local` … `FREE_STORAGE` (bytecode-v1 §4.4, §8.4); `Exit` crossing a body emits frees first; `Return`/trap/frame teardown restores the frame's `heap_mark`; overflow → `HeapOverflow` 201.
*Defined in:* `rattle: compiler/mir/src/body.rt`; `docs/design/bytecode-v1.md` §4.4, §8.4; `rattle: compiler/interpreter/src/denotation/frame.rt`.

**witness table.** A run-time table of the implementations (witnesses) that meet a trait bound in generic MIR: "A witness is the impl that meets a bound, and a table is a witness at run time"; built by `reserve for_tables`, opened by `WithWitness`, read by `ReadConstant`/`GenericArg::{FromTable, TablePart}`, addressed by `TablePointer`. All rejected in v1 (the subset gate rejects them unconditionally, even though Rattle's proved specializer removes them for proved programs). There are no witness tables in `.rvm`.
*Defined in:* `rattle: logic/semantics/README.md` (generic code, tables, `reserve for_tables`); `rattle: compiler/mir/src/body.rt` (`WithWitness`), `rvalue.rt` (`GenericArg`); `docs/design/CONVENTIONS.md` §5; `docs/design/bytecode-v1.md` §10.

**words32.** ashen's 32-byte-word rounding `words32(bytes) = ceil(bytes / 32)`, used by `gas-v1` for per-32 B costs (syscall bytes, logs, bulk). Implemented without the `bytes + 31` overflow: `bytes / 32 + (bytes % 32 != 0)`. Everything "per 32 B" in the schedule means `words32`.
*Defined in:* `ashen: crates/vm-gas/src/lib.rs`; `docs/design/CONVENTIONS.md` §9.

---

## Terms not in v1 (so no reader invents them)

Bulk memory ops, vectors/SIMD, floating point, 128-bit integers, threads/atomics/
fences/thread-locals, coroutines/async/`await`, promises/receipts,
cross-contract calls, precompiles, `dyn`/function pointers, pointer provenance
(`addr`/`with_addr`/`offset`/`distance`), witness tables, AOT/JIT tiers, an
on-chain `rattle` compiler, runtime JSON parsing, `storage_remove`.
*Defined in:* `docs/design/CONVENTIONS.md` §5, §13; `docs/roadmap.md` "Not planned
for v1"; `docs/design/bytecode-v1.md` §10.
