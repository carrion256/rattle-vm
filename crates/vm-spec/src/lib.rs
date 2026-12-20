#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Canonical specification for **rattle-vm v1** — the single contract profile
//! `rattle-vm-v1`: a stack-machine with a locals frame executing a subset of
//! Rattle MIR lowered to `.rvm` bytecode inside a `no_std` wasm32 interpreter
//! (NEAR-first).
//!
//! What is trusted here: this crate holds no runtime state and performs no
//! execution. It is the single source of truth for the constants, opcode
//! numbers, syscall IDs, error codes, resource-limit defaults, manifest schema
//! and container header/section layout that every other crate uses. The
//! instruction table in `opcodes::Opcode` and
//! `docs/design/bytecode-v1.md` must agree exactly; unassigned numbers are
//! invalid.
//!
//! Primary evidence (checkouts are not vendored):
//! - `rattle: compiler/mir/src/body.rt` (17 statements, `AbortKind`)
//! - `rattle: compiler/mir/src/rvalue.rt` (`Operand`, `Place`, `Projection`, `Rvalue`)
//! - `rattle: compiler/mir/src/operator.rt` (`UnaryOp`, `BinaryOp`, `Mode`)
//! - `rattle: compiler/mir/src/ty.rt` (`IntTy`, `Ty`, `Term`)
//! - `rattle: compiler/interpreter/src/language/operators.rt` (operator semantics)
//! - `ashen: crates/vm-spec/src/lib.rs` (naming/style parity)
//!
//! Design doc: `docs/design/bytecode-v1.md`; shared decisions:
//! `docs/design/CONVENTIONS.md`.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod bytecode;
pub mod error;
pub mod limits;
pub mod manifest;
pub mod opcodes;
pub mod syscalls;

pub use crate::bytecode::{BytecodeVersion, SectionTag};
pub use crate::error::{ErrorCode, STATUS_OK};
pub use crate::limits::ResourceLimits;
pub use crate::manifest::{AxiomProfile, ContractDeployManifestV1, ProofStatus};

/// The single contract profile implemented by this repository (CONVENTIONS §2).
pub const PROFILE_ID_V1: &str = "rattle-vm-v1";

/// Container/encoding version (`u16`), CONVENTIONS §2.
pub const BYTECODE_VERSION_V1: u16 = 1;

/// Host-call ABI version (`u16`), CONVENTIONS §2.
pub const CONTRACT_ABI_VERSION_V1: u16 = 1;

/// Versioned gas schedule identifier, CONVENTIONS §2.
pub const GAS_SCHEDULE_ID_V1: &str = "gas-v1";

/// Lowering pipeline version (`u16`): bump on any determinism-affecting change.
pub const TRANSLATOR_VERSION_V1: u16 = 1;

/// Manifest schema version (`u16`), CONVENTIONS §10.
pub const MANIFEST_SCHEMA_VERSION_V1: u16 = 1;

/// Magic bytes at offset 0 of every `.rvm` container: `RVM\x01`.
pub const BYTECODE_MAGIC: [u8; 4] = [0x52, 0x56, 0x4D, 0x01];

/// Canonical bytecode file extension (without the dot).
pub const BYTECODE_EXTENSION: &str = "rvm";

/// Logical pricing page size in bytes (4 KiB, ashen parity; CONVENTIONS §4).
pub const LOGICAL_PAGE_BYTES_V1: u64 = 4096;

/// wasm32 linear-memory page size in bytes (64 KiB; CONVENTIONS §3/§4).
pub const WASM_PAGE_BYTES_V1: u64 = 65_536;

/// Alias for the logical pricing page size, mirroring ashen's `PAGE_SIZE_BYTES`.
pub const PAGE_SIZE_BYTES: u64 = LOGICAL_PAGE_BYTES_V1;

/// Number of wasm pages at the NEAR max memory (128 MiB / 64 KiB = 2048).
pub const MAX_MEMORY_PAGES_V1: u64 = crate::limits::NEAR_MAX_MEMORY_BYTES_V1 / WASM_PAGE_BYTES_V1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_constants_are_frozen() {
        assert_eq!(PROFILE_ID_V1, "rattle-vm-v1");
        assert_eq!(BYTECODE_VERSION_V1, 1);
        assert_eq!(CONTRACT_ABI_VERSION_V1, 1);
        assert_eq!(GAS_SCHEDULE_ID_V1, "gas-v1");
        assert_eq!(TRANSLATOR_VERSION_V1, 1);
        assert_eq!(MANIFEST_SCHEMA_VERSION_V1, 1);
        assert_eq!(BYTECODE_MAGIC, [0x52, 0x56, 0x4D, 0x01]);
        assert_eq!(BYTECODE_EXTENSION, "rvm");
        assert_eq!(LOGICAL_PAGE_BYTES_V1, 4096);
        assert_eq!(WASM_PAGE_BYTES_V1, 65_536);
        assert_eq!(PAGE_SIZE_BYTES, LOGICAL_PAGE_BYTES_V1);
        assert_eq!(MAX_MEMORY_PAGES_V1, 2048);
    }
}
