//! Pure call-entry selection for the state-mode host adapter.

use vm_interp::abi::HostCode;
use vm_spec::bytecode::ExportEntry;
use vm_spec::manifest::ContractDeployManifestV1;

use crate::abi_wire::resolve_export_selector;

/// Validated export target resolved from the `.rvm` `EXPORTS` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedCallTarget {
    /// Matched `EXPORTS` entry (selector id, `FUNCTIONS` index, flags).
    pub entry: ExportEntry,
    /// Declared parameter count of `FUNCTIONS[entry.func_idx]`.
    pub param_count: u32,
}

/// Resolve a call `entry_selector` against validated bytecode and manifest metadata.
///
/// The selector resolves by `selector_id` in the mandatory `.rvm` `EXPORTS` table
/// (supporting dense 0-based and sparse/hashed selector IDs alike). The entry's
/// `is_view` flag must match `view_mode`, and the manifest's `entry_points` mirror
/// must match `EXPORTS[pos].func_idx` at the same ordinal position.
pub fn resolve_call_target(
    bytecode: &[u8],
    manifest: &ContractDeployManifestV1,
    selector: u32,
    view_mode: bool,
) -> Result<ResolvedCallTarget, HostCode> {
    let program = vm_interp::validate_bytecode_manifest_free(bytecode)
        .map_err(|_| HostCode::UnknownProgram)?;
    if program.exports.len() != manifest.entry_points.len() {
        return Err(HostCode::BadSelector);
    }
    let pos = program
        .exports
        .iter()
        .position(|entry| entry.selector_id == selector)
        .ok_or(HostCode::BadSelector)?;
    let entry = resolve_export_selector(&program.exports, selector, view_mode)?;
    let expected_func_idx = *manifest
        .entry_points
        .get(pos)
        .ok_or(HostCode::BadSelector)?;
    if entry.func_idx != expected_func_idx {
        return Err(HostCode::BadSelector);
    }
    let func = program
        .functions
        .get(entry.func_idx as usize)
        .ok_or(HostCode::ProgramMismatch)?;
    Ok(ResolvedCallTarget {
        entry,
        param_count: func.param_count,
    })
}

/// Resolve a call `entry_selector` and return its `FUNCTIONS` index.
pub fn resolve_call_entry(
    bytecode: &[u8],
    manifest: &ContractDeployManifestV1,
    selector: u32,
    view_mode: bool,
) -> Result<u32, HostCode> {
    resolve_call_target(bytecode, manifest, selector, view_mode).map(|target| target.entry.func_idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RETURN_42_RVM: &[u8] = include_bytes!("../tests/fixtures/return42.rvm");

    #[test]
    fn call_entry_resolves_exports_and_enforces_manifest_mirror() {
        let mut manifest = ContractDeployManifestV1::default();
        manifest.entry_points.push(0u32);
        assert_eq!(
            resolve_call_entry(RETURN_42_RVM, &manifest, 0, false),
            Ok(0)
        );
        assert_eq!(
            resolve_call_entry(RETURN_42_RVM, &manifest, 1, false),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_call_entry(RETURN_42_RVM, &manifest, 0, true),
            Err(HostCode::BadSelector)
        );
        let mut wrong_mirror = ContractDeployManifestV1::default();
        wrong_mirror.entry_points.push(1u32);
        assert_eq!(
            resolve_call_entry(RETURN_42_RVM, &wrong_mirror, 0, false),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_call_entry(b"bad", &manifest, 0, false),
            Err(HostCode::UnknownProgram)
        );
    }
}
