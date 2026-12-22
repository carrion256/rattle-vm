//! View-mode syscall gating for the NEAR adapter (`abi-and-lifecycle` §3/§7.4, `syscalls-v1` §4).
//!
//! The adapter rejects mutating storage syscalls in view mode with
//! `ReadOnlyMode` (503), rejects unknown `READ_CONTEXT` mask bits with
//! `BadSyscallArgument` (501), and rejects call-only context bits with
//! `ContextFault` (600) (`docs/design/syscalls-v1.md` §4.2).

use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;
use vm_types::{SyscallId, READ_CONTEXT_FIELDS_KNOWN_V1, READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1};

/// Validate a syscall against view-mode restrictions.
///
/// `read_context_mask` is used only for `READ_CONTEXT`; callers pass 0 for
/// other syscalls.
pub fn validate_view_syscall(id: SyscallId, read_context_mask: u64) -> Result<(), ErrorCode> {
    match id {
        v1::STORAGE_WRITE | v1::STORAGE_REMOVE => Err(ErrorCode::ReadOnlyMode),
        v1::READ_CONTEXT => {
            if read_context_mask & !READ_CONTEXT_FIELDS_KNOWN_V1 != 0 {
                Err(ErrorCode::BadSyscallArgument)
            } else if read_context_mask & !READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 != 0 {
                Err(ErrorCode::ContextFault)
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_types::{
        READ_CONTEXT_FIELDS_CALL_ONLY_V1, READ_CONTEXT_FIELDS_KNOWN_V1,
        READ_CONTEXT_FIELD_ATTACHED_DEPOSIT, READ_CONTEXT_FIELD_PREDECESSOR,
        READ_CONTEXT_FIELD_SIGNER,
    };

    #[test]
    fn view_mode_blocks_mutating_syscalls_and_call_only_context() {
        assert_eq!(
            validate_view_syscall(v1::STORAGE_WRITE, 0),
            Err(ErrorCode::ReadOnlyMode)
        );
        assert_eq!(
            validate_view_syscall(v1::STORAGE_REMOVE, 0),
            Err(ErrorCode::ReadOnlyMode)
        );
        assert_eq!(validate_view_syscall(v1::STORAGE_READ, 0), Ok(()));
        assert_eq!(validate_view_syscall(v1::EMIT_LOG, 0), Ok(()));
        assert_eq!(validate_view_syscall(v1::GAS_LEFT, 0), Ok(()));
        assert_eq!(
            validate_view_syscall(v1::READ_CONTEXT, READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1),
            Ok(())
        );
        assert_eq!(
            validate_view_syscall(
                v1::READ_CONTEXT,
                READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 | READ_CONTEXT_FIELD_PREDECESSOR
            ),
            Err(ErrorCode::ContextFault)
        );
        assert_eq!(
            validate_view_syscall(
                v1::READ_CONTEXT,
                READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 | READ_CONTEXT_FIELD_SIGNER
            ),
            Err(ErrorCode::ContextFault)
        );
        assert_eq!(
            validate_view_syscall(
                v1::READ_CONTEXT,
                READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 | READ_CONTEXT_FIELD_ATTACHED_DEPOSIT
            ),
            Err(ErrorCode::ContextFault)
        );
        assert_eq!(
            validate_view_syscall(v1::READ_CONTEXT, 1u64 << 63),
            Err(ErrorCode::BadSyscallArgument)
        );
    }

    #[test]
    fn view_allowed_mask_is_the_known_mask_minus_call_only_fields() {
        assert_eq!(
            READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 & READ_CONTEXT_FIELDS_CALL_ONLY_V1,
            0
        );
        assert_eq!(
            READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1 | READ_CONTEXT_FIELDS_CALL_ONLY_V1,
            READ_CONTEXT_FIELDS_KNOWN_V1
        );
        assert_ne!(READ_CONTEXT_FIELDS_VIEW_ALLOWED_V1, 0);
    }
}
