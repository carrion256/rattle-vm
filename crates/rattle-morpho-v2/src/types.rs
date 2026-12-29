//! Shared types for the Morpho Vault V2 kernel reference suite.
//!
//! The suite models the EVM ABI types with explicit fixed-width values:
//! 20-byte addresses, 32-byte ids, checked 256-bit arithmetic, and
//! deterministic key-value storage (`storage_codec`). No kernel performs
//! external I/O directly; host effects enter through the port traits in
//! `ports`.

use alloc::vec::Vec;

/// EVM-compatible 20-byte account/contract address.
pub type Address = [u8; 20];

/// EVM-compatible 32-byte id / action hash / word.
pub type Bytes32 = [u8; 32];

/// Deterministic result type for every kernel entrypoint.
pub type VaultResult<T> = core::result::Result<T, VaultError>;

/// Kernel error enum. Variants mirror Morpho Vault V2 `ErrorsLib` plus
/// arithmetic/balance/port errors that Solidity expresses through checked
/// math or host-side reverts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    // Arithmetic / casting
    ArithmeticOverflow,
    DivisionByZero,
    CastOverflow,
    // Morpho ErrorsLib
    Abdicated,
    AbsoluteCapExceeded,
    AbsoluteCapNotDecreasing,
    AbsoluteCapNotIncreasing,
    ApproveReturnedFalse,
    ApproveReverted,
    AutomaticallyTimelocked,
    CannotReceiveShares,
    CannotReceiveAssets,
    CannotSendShares,
    CannotSendAssets,
    DataAlreadyPending,
    DataNotTimelocked,
    FeeInvariantBroken,
    FeeTooHigh,
    InvalidSigner,
    MaxRateTooHigh,
    NoCode,
    NotAdapter,
    NotInAdapterRegistry,
    PenaltyTooHigh,
    PermitDeadlineExpired,
    RelativeCapAboveOne,
    RelativeCapExceeded,
    RelativeCapNotDecreasing,
    RelativeCapNotIncreasing,
    TimelockNotDecreasing,
    TimelockNotExpired,
    TimelockNotIncreasing,
    TransferFromReturnedFalse,
    TransferFromReverted,
    TransferReturnedFalse,
    TransferReverted,
    Unauthorized,
    ZeroAbsoluteCap,
    ZeroAddress,
    ZeroAllocation,
    // Kernel/port additions
    InvalidInput,
    InsufficientBalance,
    InsufficientAllowance,
    AdapterFailure,
    StorageFailure,
}

/// Compact input bounds for ABI/action buffers.
pub const MAX_ACTION_BYTES: usize = 2048;
pub const MAX_ABI_BYTES: usize = 16 * 1024;
pub const MAX_ADAPTERS: usize = 64;

/// Convenience guard.
pub fn ensure(condition: bool, error: VaultError) -> VaultResult<()> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// An owned byte buffer alias (kept explicit for kernel port clarity).
pub type Bytes = Vec<u8>;
