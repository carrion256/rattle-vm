//! Assign root indices before lowering so MIR calls follow the same permutation.
use rattle_mir_lower::{LoweredProgram, MirProgram};
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_VIEW_V1};

/// Supply roots and (selector, expected function index, view) in selector order.
pub fn lower(mut program: MirProgram, exports: &[(u32, u32, bool)]) -> LoweredProgram {
    assert_eq!(program.roots.len(), exports.len());
    for (id, &(selector, _, _)) in program.roots.iter().zip(exports) {
        let root = program.functions.iter_mut().find(|f| f.id == *id).unwrap();
        // The lowerer sorts names lexically. Fixed-width prefixes sort before helpers.
        root.name = format!("00_{selector:08x}_{}", root.name);
    }
    let mut lowered = rattle_mir_lower::lower(&program).expect("lower Morpho kernel");
    assert_eq!(lowered.entry_points.len(), exports.len());
    lowered.image.exports = exports
        .iter()
        .zip(&lowered.entry_points)
        .map(|(&(selector_id, expected, view), &func_idx)| {
            assert_eq!(func_idx, expected);
            ExportEntry {
                selector_id,
                func_idx,
                flags: if view { EXPORT_FLAG_VIEW_V1 } else { 0 },
            }
        })
        .collect();
    lowered
}
