//! Syscall ABI v1 constants (`docs/design/CONVENTIONS.md` §7).
//!
//! The host boundary is continuation-style (`SyscallHandler::ecall(id, regs,
//! memory, gas, schedule)`, mirroring `ashen: crates/vm-syscalls/src/lib.rs`),
//! but the **stable numeric IDs** and their names live here so the lowerer,
//! bytecode validator, interpreter and host adapters agree.
//!
//! | ID | Name | Cost name (`gas-v1`) | VM stack arity | Notes |
//! |---|---|---|---|---|
//! | 1 | `GAS_LEFT` | `gas_left` | 0 | result: remaining gas (`u64`) |
//! | 2 | `READ_CONTEXT` | `read_context` | 3 | `(field_mask, out_ptr, out_len)` -> bytes written; field-selective `ReadContextV1` |
//! | 3 | `STORAGE_READ` | `storage_read_warm` / `storage_read_cold` | 4 | `(key_ptr, key_len, out_ptr, out_len)` -> packed found/actual_len descriptor (0 if absent) |
//! | 4 | `STORAGE_WRITE` | `storage_write` | 4 | `(key_ptr, key_len, val_ptr, val_len)` -> 0 |
//! | 5 | `STORAGE_SCAN_RANGE` | — (unsupported in v1; 603) | 4 | `(prefix_ptr, prefix_len, out_ptr, out_len)` -> always `UnsupportedHostOperation` (603) |
//! | 6 | `EMIT_LOG` | `emit_log` | 4 | `(topics_ptr, topics_len, data_ptr, data_len)` -> 0 |
//! | 7 | `STORAGE_REMOVE` | `storage_remove` | 2 | `(key_ptr, key_len)` -> 0 (absent key is a no-op) |
//! | 8 | `KERNEL_CALL` | `kernel_call` | 4 | `(req_ptr, req_len, out_ptr, out_len)` -> actual output length; VM-internal synchronous kernel dispatch, no NEAR receipt |
//! | 9 | `KECCAK256` | `keccak256` | 3 | `(in_ptr, in_len, out_ptr)` -> `0`; fixed 32B digest at `out_ptr`, input capped at `MAX_PRECOMPILE_INPUT_BYTES_V1` (16 KiB), read-only |
//! | 10 | `ECRECOVER` | `ecrecover` | 3 | `(in_ptr, in_len, out_ptr)` -> `1` if recovered else `0`; fixed 128B EVM input (`digest\|\|v_word\|\|r\|\|s`), fixed 32B output (`12 zero bytes\|\|addr` or 32 zero bytes), read-only |
//! | 11 | `MULDIV256` | `muldiv256` | 4 | `(in_ptr, in_len, out_ptr, round_up)` -> `0` success (writes 32B BE quotient), `1` division by zero, `2` arithmetic overflow; fixed 96B BE input (`a\|\|y\|\|d`), `round_up` in `{0, 1}`, read-only |
//!
//! IDs `0` and `>= 64` are reserved (CONVENTIONS §7). IDs 12..=63 are
//! unassigned in v1 and rejected by the validator/interpreter. There are no
//! NEAR `call`/`static_call`/`return`/`promise` syscalls in v1; `KERNEL_CALL`
//! stays inside the VM/interpreter and creates no receipt, and `KECCAK256`/
//! `ECRECOVER`/`MULDIV256` are bounded read-only compute precompiles allowed
//! in static/view mode.
//!
//! ## Bytecode stack convention (`SYSCALL` opcode 0x0800)
//!
//! The guest pushes the argument slots in order (argument 0 deepest, argument
//! `arity - 1` on top of the value stack), then executes `SYSCALL id`. The
//! interpreter pops `arity(id)` slots and passes them as syscall registers
//! `a0..a{arity-1}` to `SyscallHandler::ecall`. On success (`STATUS_OK == 0`)
//! the interpreter pushes **one** result slot (the syscall's `a0` return value),
//! zero-extended to 64 bits. A non-zero host status must be a
//! `4xx`/`5xx`/`6xx` [`crate::error::ErrorCode`] (4xx are schedule/charge
//! failures from the syscall gas helpers; 5xx/6xx are syscall/host faults); the
//! interpreter traps with it (the call fails and the host reverts atomically).
//! Exact byte encodings of syscall arguments/outputs beyond pointers and lengths
//! are owned by `docs/design/syscalls-v1.md` (vm-syscalls).

/// Syscall IDs, names and arities for ABI version 1.
pub mod v1 {
    use vm_types::SyscallId;

    /// Returns remaining gas. Arity 0. Result: remaining gas (`u64`).
    pub const GAS_LEFT: SyscallId = 1;
    /// Reads selected host call context fields as `ReadContextV1` bytes. Arity 3.
    pub const READ_CONTEXT: SyscallId = 2;
    /// Reads a storage key into guest memory. Arity 4.
    pub const STORAGE_READ: SyscallId = 3;
    /// Writes a storage key from guest memory. Arity 4.
    pub const STORAGE_WRITE: SyscallId = 4;
    /// Prefix-scans storage into guest memory. Arity 4.
    pub const STORAGE_SCAN_RANGE: SyscallId = 5;
    /// Emits a log entry (topics + data). Arity 4.
    pub const EMIT_LOG: SyscallId = 6;
    /// Removes a storage key. Arity 2.
    pub const STORAGE_REMOVE: SyscallId = 7;
    /// Synchronously calls another pinned `.rvm` kernel inside the same VM call. Arity 4.
    pub const KERNEL_CALL: SyscallId = 8;
    /// Computes the Keccak-256 digest of guest bytes into a fixed 32-byte output buffer. Arity 3.
    pub const KECCAK256: SyscallId = 9;
    /// Recovers a 20-byte secp256k1 EVM address from a fixed 128-byte EVM precompile input. Arity 3.
    pub const ECRECOVER: SyscallId = 10;
    /// Checked 512-bit intermediate `a * y / d` over big-endian 256-bit operands (`floor` or `ceil`). Arity 4.
    pub const MULDIV256: SyscallId = 11;

    /// Request header bytes for `KERNEL_CALL`:
    /// `kernel_hash[32] || selector u32 LE || flags u32 LE || input_len u32 LE`.
    pub const KERNEL_CALL_REQUEST_HEADER_BYTES_V1: u64 = 44;
    /// `KERNEL_CALL` request flag: execute the child under static/read-only mode.
    pub const KERNEL_CALL_FLAG_STATIC_V1: u32 = 1;
    /// Fixed output length in bytes for `KECCAK256`.
    pub const KECCAK256_OUTPUT_BYTES_V1: u64 = 32;
    /// Fixed input length in bytes for `ECRECOVER`: `digest[32] || v_word[32] || r[32] || s[32]`.
    pub const ECRECOVER_INPUT_BYTES_V1: u64 = 128;
    /// Fixed output length in bytes for `ECRECOVER`: `12 zero bytes || address[20]` (or 32 zero bytes).
    pub const ECRECOVER_OUTPUT_BYTES_V1: u64 = 32;
    /// Fixed input length in bytes for `MULDIV256`: big-endian `a[32] || y[32] || d[32]`.
    pub const MULDIV256_INPUT_BYTES_V1: u64 = 96;
    /// Fixed output length in bytes for `MULDIV256`: 32-byte big-endian quotient.
    pub const MULDIV256_OUTPUT_BYTES_V1: u64 = 32;

    /// Lowest assigned v1 syscall ID.
    pub const MIN_SYSCALL_ID_V1: SyscallId = 1;
    /// Highest assigned v1 syscall ID.
    pub const MAX_SYSCALL_ID_V1: SyscallId = 11;
    /// Reserved low ID (never a valid syscall).
    pub const RESERVED_ID_ZERO: SyscallId = 0;
    /// IDs `>= 64` are reserved for future ABI extensions.
    pub const RESERVED_ID_MIN: SyscallId = 64;
    /// Highest ID in the v1 ABI window (`RESERVED_ID_MIN - 1`).
    pub const ABI_WINDOW_MAX: SyscallId = 63;

    /// Enumerated v1 syscalls (ordering matches the stable IDs 1..=11).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[repr(u32)]
    pub enum Syscall {
        GasLeft = GAS_LEFT,
        ReadContext = READ_CONTEXT,
        StorageRead = STORAGE_READ,
        StorageWrite = STORAGE_WRITE,
        StorageScanRange = STORAGE_SCAN_RANGE,
        EmitLog = EMIT_LOG,
        StorageRemove = STORAGE_REMOVE,
        KernelCall = KERNEL_CALL,
        Keccak256 = KECCAK256,
        Ecrecover = ECRECOVER,
        MulDiv256 = MULDIV256,
    }

    impl Syscall {
        /// Numeric syscall ID.
        pub const fn id(self) -> SyscallId {
            self as SyscallId
        }

        /// Decode an ID into a v1 syscall; `None` if unassigned/reserved.
        pub const fn from_id(id: SyscallId) -> Option<Self> {
            match id {
                GAS_LEFT => Some(Syscall::GasLeft),
                READ_CONTEXT => Some(Syscall::ReadContext),
                STORAGE_READ => Some(Syscall::StorageRead),
                STORAGE_WRITE => Some(Syscall::StorageWrite),
                STORAGE_SCAN_RANGE => Some(Syscall::StorageScanRange),
                EMIT_LOG => Some(Syscall::EmitLog),
                STORAGE_REMOVE => Some(Syscall::StorageRemove),
                KERNEL_CALL => Some(Syscall::KernelCall),
                KECCAK256 => Some(Syscall::Keccak256),
                ECRECOVER => Some(Syscall::Ecrecover),
                MULDIV256 => Some(Syscall::MulDiv256),
                _ => None,
            }
        }

        /// Canonical uppercase name (`GAS_LEFT`, ...).
        pub const fn name(self) -> &'static str {
            match self {
                Syscall::GasLeft => "GAS_LEFT",
                Syscall::ReadContext => "READ_CONTEXT",
                Syscall::StorageRead => "STORAGE_READ",
                Syscall::StorageWrite => "STORAGE_WRITE",
                Syscall::StorageScanRange => "STORAGE_SCAN_RANGE",
                Syscall::EmitLog => "EMIT_LOG",
                Syscall::StorageRemove => "STORAGE_REMOVE",
                Syscall::KernelCall => "KERNEL_CALL",
                Syscall::Keccak256 => "KECCAK256",
                Syscall::Ecrecover => "ECRECOVER",
                Syscall::MulDiv256 => "MULDIV256",
            }
        }

        /// Stable `gas-v1` cost-table key (snake_case), or `None` when a single
        /// entry cannot name the cost: `STORAGE_READ` has warm/cold entries
        /// selected by the host via `vm_syscalls::storage_read_cost_name`, and
        /// `STORAGE_SCAN_RANGE` is unsupported in v1.
        pub const fn cost_name(self) -> Option<&'static str> {
            match self {
                Syscall::GasLeft => Some("gas_left"),
                Syscall::ReadContext => Some("read_context"),
                Syscall::StorageRead => None,
                Syscall::StorageWrite => Some("storage_write"),
                Syscall::StorageScanRange => None,
                Syscall::EmitLog => Some("emit_log"),
                Syscall::StorageRemove => Some("storage_remove"),
                Syscall::KernelCall => Some("kernel_call"),
                Syscall::Keccak256 => Some("keccak256"),
                Syscall::Ecrecover => Some("ecrecover"),
                Syscall::MulDiv256 => Some("muldiv256"),
            }
        }

        /// Number of argument slots popped from the VM value stack.
        pub const fn arity(self) -> u32 {
            match self {
                Syscall::GasLeft => 0,
                Syscall::ReadContext => 3,
                Syscall::StorageRead => 4,
                Syscall::StorageWrite => 4,
                Syscall::StorageScanRange => 4,
                Syscall::EmitLog => 4,
                Syscall::StorageRemove => 2,
                Syscall::KernelCall => 4,
                Syscall::Keccak256 => 3,
                Syscall::Ecrecover => 3,
                Syscall::MulDiv256 => 4,
            }
        }

        /// Number of result slots pushed on success (always 1 in v1).
        pub const fn result_count(self) -> u32 {
            1
        }
    }

    /// Canonical uppercase name of a syscall ID, or `None` if unassigned/reserved.
    pub const fn name(id: SyscallId) -> Option<&'static str> {
        match Syscall::from_id(id) {
            Some(s) => Some(s.name()),
            None => None,
        }
    }

    /// `gas-v1` cost-table key of a syscall ID, or `None` if unassigned/reserved
    /// or unsupported without a schedule entry.
    pub const fn cost_name(id: SyscallId) -> Option<&'static str> {
        match Syscall::from_id(id) {
            Some(s) => s.cost_name(),
            None => None,
        }
    }

    /// VM stack argument arity of a syscall ID, or `None` if unassigned/reserved.
    pub const fn arity(id: SyscallId) -> Option<u32> {
        match Syscall::from_id(id) {
            Some(s) => Some(s.arity()),
            None => None,
        }
    }

    /// Decode an ID into a v1 syscall enum.
    pub const fn from_id(id: SyscallId) -> Option<Syscall> {
        Syscall::from_id(id)
    }

    /// True when `id` is assigned in the v1 ABI (1..=11).
    pub const fn is_valid_id(id: SyscallId) -> bool {
        id >= MIN_SYSCALL_ID_V1 && id <= MAX_SYSCALL_ID_V1
    }

    /// True when `id` is reserved (0 or >= 64) or unassigned (12..=63).
    pub const fn is_unassigned_id(id: SyscallId) -> bool {
        !is_valid_id(id)
    }
}

#[cfg(test)]
mod tests {
    use super::v1::*;

    #[test]
    fn ids_are_stable() {
        assert_eq!(GAS_LEFT, 1);
        assert_eq!(READ_CONTEXT, 2);
        assert_eq!(STORAGE_READ, 3);
        assert_eq!(STORAGE_WRITE, 4);
        assert_eq!(STORAGE_SCAN_RANGE, 5);
        assert_eq!(EMIT_LOG, 6);
        assert_eq!(STORAGE_REMOVE, 7);
        assert_eq!(KERNEL_CALL, 8);
        assert_eq!(KECCAK256, 9);
        assert_eq!(ECRECOVER, 10);
        assert_eq!(MULDIV256, 11);
        assert_eq!(KERNEL_CALL_REQUEST_HEADER_BYTES_V1, 44);
        assert_eq!(KERNEL_CALL_FLAG_STATIC_V1, 1);
        assert_eq!(KECCAK256_OUTPUT_BYTES_V1, 32);
        assert_eq!(ECRECOVER_INPUT_BYTES_V1, 128);
        assert_eq!(ECRECOVER_OUTPUT_BYTES_V1, 32);
        assert_eq!(MULDIV256_INPUT_BYTES_V1, 96);
        assert_eq!(MULDIV256_OUTPUT_BYTES_V1, 32);
        assert_eq!(MIN_SYSCALL_ID_V1, 1);
        assert_eq!(MAX_SYSCALL_ID_V1, 11);
        assert_eq!(RESERVED_ID_MIN, 64);
    }

    #[test]
    fn names_and_arities() {
        assert_eq!(name(1), Some("GAS_LEFT"));
        assert_eq!(name(2), Some("READ_CONTEXT"));
        assert_eq!(name(3), Some("STORAGE_READ"));
        assert_eq!(name(4), Some("STORAGE_WRITE"));
        assert_eq!(name(5), Some("STORAGE_SCAN_RANGE"));
        assert_eq!(name(6), Some("EMIT_LOG"));
        assert_eq!(name(7), Some("STORAGE_REMOVE"));
        assert_eq!(name(8), Some("KERNEL_CALL"));
        assert_eq!(name(9), Some("KECCAK256"));
        assert_eq!(name(10), Some("ECRECOVER"));
        assert_eq!(name(11), Some("MULDIV256"));
        assert_eq!(name(0), None);
        assert_eq!(name(12), None);
        assert_eq!(name(64), None);

        assert_eq!(cost_name(1), Some("gas_left"));
        assert_eq!(cost_name(2), Some("read_context"));
        assert_eq!(cost_name(3), None);
        assert_eq!(cost_name(4), Some("storage_write"));
        assert_eq!(cost_name(5), None);
        assert_eq!(cost_name(6), Some("emit_log"));
        assert_eq!(cost_name(7), Some("storage_remove"));
        assert_eq!(cost_name(8), Some("kernel_call"));
        assert_eq!(cost_name(9), Some("keccak256"));
        assert_eq!(cost_name(10), Some("ecrecover"));
        assert_eq!(cost_name(11), Some("muldiv256"));
        assert_eq!(cost_name(12), None);

        assert_eq!(arity(1), Some(0));
        assert_eq!(arity(2), Some(3));
        assert_eq!(arity(3), Some(4));
        assert_eq!(arity(4), Some(4));
        assert_eq!(arity(5), Some(4));
        assert_eq!(arity(6), Some(4));
        assert_eq!(arity(7), Some(2));
        assert_eq!(arity(8), Some(4));
        assert_eq!(arity(9), Some(3));
        assert_eq!(arity(10), Some(3));
        assert_eq!(arity(11), Some(4));
        assert_eq!(arity(12), None);
    }

    #[test]
    fn syscall_enum_round_trips() {
        for s in [
            Syscall::GasLeft,
            Syscall::ReadContext,
            Syscall::StorageRead,
            Syscall::StorageWrite,
            Syscall::StorageScanRange,
            Syscall::EmitLog,
            Syscall::StorageRemove,
            Syscall::KernelCall,
            Syscall::Keccak256,
            Syscall::Ecrecover,
            Syscall::MulDiv256,
        ] {
            assert_eq!(Syscall::from_id(s.id()), Some(s));
            assert_eq!(from_id(s.id()), Some(s));
            assert_eq!(name(s.id()), Some(s.name()));
            assert_eq!(arity(s.id()), Some(s.arity()));
            assert_eq!(s.result_count(), 1);
        }
    }

    #[test]
    fn reserved_ids_are_rejected() {
        for id in [0u32, 12, 13, 63, 64, 65, u32::MAX] {
            assert!(is_unassigned_id(id));
            assert!(!is_valid_id(id));
            assert_eq!(Syscall::from_id(id), None);
        }
        for id in 1..=11u32 {
            assert!(is_valid_id(id));
            assert!(!is_unassigned_id(id));
        }
    }
}
