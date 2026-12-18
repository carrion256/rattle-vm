# Precedents — interpreters-in-contracts and formal-verification hardware

## Running a VM inside a chain (the architecture we copy)

- **Aurora Engine** (Nearest: `aurora-is-near/aurora-engine` `ARCHITECTURE.md`):
  EVM execution as a smart contract on NEAR. Production code is `no_std` WASM,
  interacts with NEAR only via host functions (`engine-sdk` runtime traits), and has
  a native standalone replay path with the same engine logic. Characteristics:
  single contract on NEAR holds all EVM state; EVM bytecode stored in contract
  storage; gas mechanics implemented in Rust; async promise bridge for cross-chain
  calls. **Closest worked example of an interpreter-as-NEAR-contract.**
- **CKB-VM** (`nervosnetwork/ckb-vm`): pure-Rust implementation of the RISC-V ISA
  used as CKB's contract VM — a subset of a standard ISA, chosen for auditability
  and toolchain reuse; contracts are RISC-V ELF (in ashen the same idea, RV64IMC
  subset).
- **PolkaVM** (Polkadot): custom RISC-V-based VM for smart contracts (PVM); shows
  the "subset of a standard ISA as chain VM" pattern at protocol level.
- **wasmi** / **metered_wasmi** (Parity): deterministic metered WASM interpreter
  crates — relevant for the *outer* wasm contract and for metering design.
- **Cairo VM** (Starknet), **MoveVM** (Aptos/Sui), **FuelVM**: other chain VM
  families — not verified runtimes, but useful target-ABI comparison.

## Formal semantics & verified VMs (for the endgame)

- **WasmCert-Isabelle** (`WasmCert/WasmCert-Isabelle`): mechanisation of the
  WebAssembly 1.0 formal semantics in Isabelle/HOL; plus Conway/others' K/Coq
  attempts — shows what a *verified WASM target* would involve, and that wasm's
  official formal semantics is pen-and-paper plus mechanisations (not built into
  NEAR).
- **Rattle's own x86-64/Linux model** (`rattle/x86-model/`, Lean + AnTT): the
  existence proof that machine-model-based refinement is how Rattle does it; the
  backend theorem `IsCompiledFrom` is the template for `IsRunByVm`.
- **Rattle `examples/exprc`** — a verified compiler written in Rattle whose
  *specification is an interpreter* (twin pattern: the compiled artifact must do
  what the interpreter returns). This is the pattern to copy for the VM interpreter
  / bytecode semantics.
- **EVM formalisation (KEVM/Lem, Lean-EVM)** and **Riddle** etc.: external
  verification attempts for EVM; they show the scale of bytecode-level proofs and
  the value of a small VM subset.

## What to reuse from ashen (local reference, not vendored)

- `vm-spec` style (canonical constants, error codes, syscall IDs, limits);
- `vm-gas` `gas-v1.json` schema, `GasMeter` charge/refund, `words32` rounding;
- `vm-syscalls` `SyscallHandler::ecall` trait and stable ID module;
- `vm-memory` `LinearMemory` + region table + page-region enums;
- `vm-exec-core` `step`-style decoding and Kani harness approach;
- `vm-elf-validate` manifest shape (`toolchain_hash, abi_version,
  gas_schedule_id, translator_version, upgrade_policy`);
- `vm-conformance` corpus + gas snapshot tests.

See `docs/design/ashen-alignment.md` for what was carried over and what was
deliberately not.
