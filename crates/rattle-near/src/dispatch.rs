//! Pure call-entry selection for the state-mode host adapter.

use vm_interp::abi::HostCode;
use vm_spec::manifest::ContractDeployManifestV1;

use crate::abi_wire::resolve_export_selector;

/// Resolve a call `entry_selector` against validated bytecode and manifest metadata.
///
/// Selector bounds are checked against `manifest.entry_points`, then the export
/// must exist in EXPORTS with `is_view` unset and its `func_idx` must match the
/// manifest mirror entry.
pub fn resolve_call_entry(
    bytecode: &[u8],
    manifest: &ContractDeployManifestV1,
    selector: u32,
    view_mode: bool,
) -> Result<u32, HostCode> {
    let program = vm_interp::validate_bytecode_manifest_free(bytecode)
        .map_err(|_| HostCode::UnknownProgram)?;
    let selector_index = usize::try_from(selector).map_err(|_| HostCode::BadSelector)?;
    let expected_func_idx = *manifest
        .entry_points
        .get(selector_index)
        .ok_or(HostCode::BadSelector)?;
    let entry = resolve_export_selector(&program.exports, selector, view_mode)?;
    if entry.func_idx != expected_func_idx {
        return Err(HostCode::BadSelector);
    }
    Ok(entry.func_idx)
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
