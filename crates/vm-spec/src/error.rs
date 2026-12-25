//! Error, trap and status codes for **rattle-vm v1** (`docs/design/CONVENTIONS.md` §8).
//!
//! `0` is success ([`STATUS_OK`]); the non-zero codes are grouped by hundreds:
//!
//! | Range | Meaning |
//! |---|---|
//! | `0` | success (`ErrorCode::Ok`) |
//! | `1xx` | validation (malformed container, bad opcode, subset violation, bad layout) |
//! | `2xx` | traps / aborts (stack/heap/type/table overflow, user abort, unreachable, arithmetic faults) |
//! | `3xx` | memory faults (out-of-region, unaligned where forbidden, bad address, bounds) |
//! | `4xx` | gas (`OutOfGas`, `GasScheduleMismatch`, counter overflow) |
//! | `5xx` | syscall faults (illegal ID, bad pointer argument, host error passthrough) |
//! | `6xx` | host/runtime (context, storage, internal, unsupported host operation) |
//!
//! Codes are frozen once assigned; new codes take the next free number in
//! their range. Naming follows ashen's `vm_spec::ErrorCode` style (one hoisted
//! flat enum, explicit numeric discriminants).
//!
//! MIR `AbortKind` variants (`rattle: compiler/mir/src/body.rt`: `UserAbort`,
//! `StackOverflow`, `HeapOverflow`, `TypeOverflow`, `TableOverflow`) map onto
//! the `2xx` codes 204, 200, 201, 202, 203 respectively (see
//! [`crate::opcodes::AbortKind::trap_code`]).

/// `0` — success status (`ErrorCode::Ok`).
pub const STATUS_OK: u32 = 0;

/// Canonical numeric status/trap/error code (v1).
///
/// `#[repr(u32)]` so `as_u32` is a plain cast; `from_u32` is total over
/// assigned codes and returns `None` for unassigned ones.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    // ---- 0: success ---------------------------------------------------------
    Ok = 0,

    // ---- 1xx: validation ----------------------------------------------------
    /// Container truncated, bad header flag, or generic structural error.
    MalformedContainer = 100,
    /// Header magic is not `RVM\x01` (`[0x52, 0x56, 0x4D, 0x01]`).
    BadMagic = 101,
    /// `bytecode_version != BYTECODE_VERSION_V1`.
    UnsupportedBytecodeVersion = 102,
    /// Header `profile_id` is not `rattle-vm-v1`.
    BadProfile = 103,
    /// Section directory is malformed, out of order, or not canonically packed.
    BadSectionDirectory = 104,
    /// A mandatory section (`FUNCTIONS`, `TYPES`, `CONSTS`, `STATICS`, `CODE`, `SUBSET`) is absent.
    MissingSection = 105,
    /// A section tag appears more than once.
    DuplicateSection = 106,
    /// An opcode number is unassigned or its inline operands are invalid.
    BadOpcode = 107,
    /// The `SUBSET` flags/declared profile violate the v1 subset gate.
    SubsetViolation = 108,
    /// `TYPES` layout table is malformed or inconsistent.
    BadLayout = 109,
    /// `FUNCTIONS` table is malformed or its metadata invariants fail.
    BadFunctionTable = 110,
    /// `CONSTS` pool is malformed (bad type, non-canonical value, out of range).
    BadConstPool = 111,
    /// A branch/switch target is out of range or not an instruction boundary.
    BadBranchTarget = 112,
    /// Embedded `MANIFEST` section or manifest bytes are malformed (also used by
    /// `manifest::ContractDeployManifestV1::decode`/`validate`).
    BadManifest = 113,
    /// Header `abi_version != CONTRACT_ABI_VERSION_V1`.
    UnsupportedAbi = 114,
    /// `STATICS` table is malformed (alignment, packing, bounds).
    BadStaticTable = 115,
    /// `CODE` section fails instruction decoding (truncated instruction, bad
    /// operand tag, non-terminating function, trailing bytes).
    BadCode = 116,

    // ---- 2xx: traps / aborts ------------------------------------------------
    /// Call stack depth/frame limit, stack region, or operand stack overflow;
    /// also MIR `AbortKind::StackOverflow`.
    StackOverflow = 200,
    /// Heap/arena exhaustion (including `WithStorage` allocation); also MIR
    /// `AbortKind::HeapOverflow`.
    HeapOverflow = 201,
    /// MIR `AbortKind::TypeOverflow` (trait/type-level abort in source).
    TypeOverflow = 202,
    /// MIR `AbortKind::TableOverflow`.
    TableOverflow = 203,
    /// MIR `AbortKind::UserAbort` (explicit contract abort).
    UserAbort = 204,
    /// Execution reached `UNREACHABLE` (or fell past the end of a code slice).
    Unreachable = 205,
    /// Integer division or remainder by zero.
    DivisionByZero = 206,
    /// Strict-mode integer arithmetic/cast overflow (add/sub/mul/div/abs/cast).
    /// See `rattle: compiler/interpreter/src/language/operators.rt` `Fault::Overflow`.
    Overflow = 207,
    /// Strict-mode shift amount out of range (`Fault::ShiftOutOfRange`).
    ShiftOutOfRange = 208,
    /// Operand kind invalid for the instruction (defense-in-depth; validated
    /// bytecode should not hit this).
    InvalidOperand = 209,
    /// Reached the end of a function without `RETURN` (MIR `Fault::MissingReturn`,
    /// `rattle: compiler/interpreter/src/denotation/frame.rt`).
    MissingReturn = 210,

    // ---- 3xx: memory faults -------------------------------------------------
    /// Address lies outside every mapped region.
    OutOfRegion = 300,
    /// Access is not aligned to the type's alignment and the place is not
    /// marked `Unaligned`.
    UnalignedAccess = 301,
    /// Address arithmetic overflowed 32 bits, or the address is invalid/null
    /// where forbidden.
    BadAddress = 302,
    /// Access (or element index) extends past the end of the region/block/array.
    OutOfBounds = 303,
    /// Write to read-only/executable region, or execute/read violation.
    AccessViolation = 304,

    // ---- 4xx: gas -----------------------------------------------------------
    /// Gas meter exhausted; whole call traps and host reverts.
    OutOfGas = 400,
    /// Gas schedule identifier/version mismatch.
    GasScheduleMismatch = 401,
    /// Gas counter arithmetic overflow (should be unreachable with sane limits).
    GasOverflow = 402,

    // ---- 5xx: syscall faults ------------------------------------------------
    /// Syscall ID is 0, unassigned in 12..=63, or >= 64 (reserved).
    IllegalSyscall = 500,
    /// Bad syscall pointer/length argument, or output buffer too small.
    BadSyscallArgument = 501,
    /// Host returned an error; status passed through in the 5xx/6xx range.
    HostError = 502,
    /// A mutating syscall (`STORAGE_WRITE`, `STORAGE_REMOVE`) was attempted in
    /// view mode, where the host provides no mutable context.
    ReadOnlyMode = 503,

    // ---- 6xx: host / runtime ------------------------------------------------
    /// Host context unavailable or could not be encoded (e.g. `READ_CONTEXT`).
    ContextFault = 600,
    /// Host storage error not attributable to the guest argument.
    StorageFault = 601,
    /// Interpreter invariant violated (internal error).
    InternalError = 602,
    /// Host adapter does not support the requested operation.
    UnsupportedHostOperation = 603,
}

/// Every assigned [`ErrorCode`], in ascending numeric order. Useful for
/// exhaustive validation tests and tables.
pub const ALL_ERROR_CODES: [ErrorCode; 45] = [
    ErrorCode::Ok,
    ErrorCode::MalformedContainer,
    ErrorCode::BadMagic,
    ErrorCode::UnsupportedBytecodeVersion,
    ErrorCode::BadProfile,
    ErrorCode::BadSectionDirectory,
    ErrorCode::MissingSection,
    ErrorCode::DuplicateSection,
    ErrorCode::BadOpcode,
    ErrorCode::SubsetViolation,
    ErrorCode::BadLayout,
    ErrorCode::BadFunctionTable,
    ErrorCode::BadConstPool,
    ErrorCode::BadBranchTarget,
    ErrorCode::BadManifest,
    ErrorCode::UnsupportedAbi,
    ErrorCode::BadStaticTable,
    ErrorCode::BadCode,
    ErrorCode::StackOverflow,
    ErrorCode::HeapOverflow,
    ErrorCode::TypeOverflow,
    ErrorCode::TableOverflow,
    ErrorCode::UserAbort,
    ErrorCode::Unreachable,
    ErrorCode::DivisionByZero,
    ErrorCode::Overflow,
    ErrorCode::ShiftOutOfRange,
    ErrorCode::InvalidOperand,
    ErrorCode::MissingReturn,
    ErrorCode::OutOfRegion,
    ErrorCode::UnalignedAccess,
    ErrorCode::BadAddress,
    ErrorCode::OutOfBounds,
    ErrorCode::AccessViolation,
    ErrorCode::OutOfGas,
    ErrorCode::GasScheduleMismatch,
    ErrorCode::GasOverflow,
    ErrorCode::IllegalSyscall,
    ErrorCode::BadSyscallArgument,
    ErrorCode::HostError,
    ErrorCode::ReadOnlyMode,
    ErrorCode::ContextFault,
    ErrorCode::StorageFault,
    ErrorCode::InternalError,
    ErrorCode::UnsupportedHostOperation,
];

impl ErrorCode {
    /// Numeric status code (stable ABI value).
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Decode a numeric status code; `None` if unassigned.
    pub const fn from_u32(code: u32) -> Option<Self> {
        match code {
            0 => Some(ErrorCode::Ok),
            100 => Some(ErrorCode::MalformedContainer),
            101 => Some(ErrorCode::BadMagic),
            102 => Some(ErrorCode::UnsupportedBytecodeVersion),
            103 => Some(ErrorCode::BadProfile),
            104 => Some(ErrorCode::BadSectionDirectory),
            105 => Some(ErrorCode::MissingSection),
            106 => Some(ErrorCode::DuplicateSection),
            107 => Some(ErrorCode::BadOpcode),
            108 => Some(ErrorCode::SubsetViolation),
            109 => Some(ErrorCode::BadLayout),
            110 => Some(ErrorCode::BadFunctionTable),
            111 => Some(ErrorCode::BadConstPool),
            112 => Some(ErrorCode::BadBranchTarget),
            113 => Some(ErrorCode::BadManifest),
            114 => Some(ErrorCode::UnsupportedAbi),
            115 => Some(ErrorCode::BadStaticTable),
            116 => Some(ErrorCode::BadCode),
            200 => Some(ErrorCode::StackOverflow),
            201 => Some(ErrorCode::HeapOverflow),
            202 => Some(ErrorCode::TypeOverflow),
            203 => Some(ErrorCode::TableOverflow),
            204 => Some(ErrorCode::UserAbort),
            205 => Some(ErrorCode::Unreachable),
            206 => Some(ErrorCode::DivisionByZero),
            207 => Some(ErrorCode::Overflow),
            208 => Some(ErrorCode::ShiftOutOfRange),
            209 => Some(ErrorCode::InvalidOperand),
            210 => Some(ErrorCode::MissingReturn),
            300 => Some(ErrorCode::OutOfRegion),
            301 => Some(ErrorCode::UnalignedAccess),
            302 => Some(ErrorCode::BadAddress),
            303 => Some(ErrorCode::OutOfBounds),
            304 => Some(ErrorCode::AccessViolation),
            400 => Some(ErrorCode::OutOfGas),
            401 => Some(ErrorCode::GasScheduleMismatch),
            402 => Some(ErrorCode::GasOverflow),
            500 => Some(ErrorCode::IllegalSyscall),
            501 => Some(ErrorCode::BadSyscallArgument),
            502 => Some(ErrorCode::HostError),
            503 => Some(ErrorCode::ReadOnlyMode),
            600 => Some(ErrorCode::ContextFault),
            601 => Some(ErrorCode::StorageFault),
            602 => Some(ErrorCode::InternalError),
            603 => Some(ErrorCode::UnsupportedHostOperation),
            _ => None,
        }
    }

    /// Stable symbolic name (the enum variant identifier).
    pub const fn name(self) -> &'static str {
        match self {
            ErrorCode::Ok => "Ok",
            ErrorCode::MalformedContainer => "MalformedContainer",
            ErrorCode::BadMagic => "BadMagic",
            ErrorCode::UnsupportedBytecodeVersion => "UnsupportedBytecodeVersion",
            ErrorCode::BadProfile => "BadProfile",
            ErrorCode::BadSectionDirectory => "BadSectionDirectory",
            ErrorCode::MissingSection => "MissingSection",
            ErrorCode::DuplicateSection => "DuplicateSection",
            ErrorCode::BadOpcode => "BadOpcode",
            ErrorCode::SubsetViolation => "SubsetViolation",
            ErrorCode::BadLayout => "BadLayout",
            ErrorCode::BadFunctionTable => "BadFunctionTable",
            ErrorCode::BadConstPool => "BadConstPool",
            ErrorCode::BadBranchTarget => "BadBranchTarget",
            ErrorCode::BadManifest => "BadManifest",
            ErrorCode::UnsupportedAbi => "UnsupportedAbi",
            ErrorCode::BadStaticTable => "BadStaticTable",
            ErrorCode::BadCode => "BadCode",
            ErrorCode::StackOverflow => "StackOverflow",
            ErrorCode::HeapOverflow => "HeapOverflow",
            ErrorCode::TypeOverflow => "TypeOverflow",
            ErrorCode::TableOverflow => "TableOverflow",
            ErrorCode::UserAbort => "UserAbort",
            ErrorCode::Unreachable => "Unreachable",
            ErrorCode::DivisionByZero => "DivisionByZero",
            ErrorCode::Overflow => "Overflow",
            ErrorCode::ShiftOutOfRange => "ShiftOutOfRange",
            ErrorCode::InvalidOperand => "InvalidOperand",
            ErrorCode::MissingReturn => "MissingReturn",
            ErrorCode::OutOfRegion => "OutOfRegion",
            ErrorCode::UnalignedAccess => "UnalignedAccess",
            ErrorCode::BadAddress => "BadAddress",
            ErrorCode::OutOfBounds => "OutOfBounds",
            ErrorCode::AccessViolation => "AccessViolation",
            ErrorCode::OutOfGas => "OutOfGas",
            ErrorCode::GasScheduleMismatch => "GasScheduleMismatch",
            ErrorCode::GasOverflow => "GasOverflow",
            ErrorCode::IllegalSyscall => "IllegalSyscall",
            ErrorCode::BadSyscallArgument => "BadSyscallArgument",
            ErrorCode::HostError => "HostError",
            ErrorCode::ReadOnlyMode => "ReadOnlyMode",
            ErrorCode::ContextFault => "ContextFault",
            ErrorCode::StorageFault => "StorageFault",
            ErrorCode::InternalError => "InternalError",
            ErrorCode::UnsupportedHostOperation => "UnsupportedHostOperation",
        }
    }

    /// True for success (`Ok`).
    pub const fn is_ok(self) -> bool {
        matches!(self, ErrorCode::Ok)
    }

    /// True for validation codes (`1xx`).
    pub const fn is_validation(self) -> bool {
        self.as_u32() / 100 == 1
    }

    /// True for trap/abort codes (`2xx`).
    pub const fn is_trap(self) -> bool {
        self.as_u32() / 100 == 2
    }

    /// True for memory fault codes (`3xx`).
    pub const fn is_memory_fault(self) -> bool {
        self.as_u32() / 100 == 3
    }

    /// True for gas codes (`4xx`).
    pub const fn is_gas(self) -> bool {
        self.as_u32() / 100 == 4
    }

    /// True for syscall fault codes (`5xx`).
    pub const fn is_syscall_fault(self) -> bool {
        self.as_u32() / 100 == 5
    }

    /// True for host/runtime codes (`6xx`).
    pub const fn is_host_fault(self) -> bool {
        self.as_u32() / 100 == 6
    }
}

impl core::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Avoid `write!`/alloc: name + decimal code would need formatting of a
        // number; keep Display allocation-free and print the stable name.
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_codes_round_trip_and_match_ranges() {
        for &code in &ALL_ERROR_CODES {
            assert_eq!(ErrorCode::from_u32(code.as_u32()), Some(code));
            let n = code.as_u32();
            let range = n / 100;
            assert_eq!(code.is_validation(), range == 1);
            assert_eq!(code.is_trap(), range == 2);
            assert_eq!(code.is_memory_fault(), range == 3);
            assert_eq!(code.is_gas(), range == 4);
            assert_eq!(code.is_syscall_fault(), range == 5);
            assert_eq!(code.is_host_fault(), range == 6);
        }
    }

    #[test]
    fn status_ok_is_zero() {
        assert_eq!(STATUS_OK, 0);
        assert_eq!(ErrorCode::Ok.as_u32(), STATUS_OK);
        assert_eq!(ErrorCode::from_u32(0), Some(ErrorCode::Ok));
    }

    #[test]
    fn unassigned_codes_are_none() {
        for code in [1u32, 99, 117, 211, 305, 403, 504, 604, 1000, u32::MAX] {
            assert_eq!(ErrorCode::from_u32(code), None);
        }
    }

    #[test]
    fn codes_are_sorted_and_unique() {
        let mut prev: Option<u32> = None;
        for &code in &ALL_ERROR_CODES {
            let n = code.as_u32();
            if let Some(p) = prev {
                assert!(n > p);
            }
            prev = Some(n);
        }
    }
}
