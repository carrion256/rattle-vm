#[test]
fn reusable_kernels_do_not_import_morpho_orchestration() {
    let forbidden = [
        "crate::adapter",
        "crate::allocation",
        "crate::authority",
        "crate::caps",
        "crate::erc4626",
        "crate::fees",
        "crate::gates",
        "crate::permit",
        "crate::router",
        "crate::share_token",
        "crate::storage_codec",
    ];
    for source in [
        include_str!("accrual.rs"),
        include_str!("decimal.rs"),
        include_str!("eip712.rs"),
        include_str!("exchange.rs"),
    ] {
        for needle in forbidden {
            assert!(!source.contains(needle), "{needle}");
        }
    }
}

#[test]
fn guest_primitives_replace_cross_kernel_predicate_imports() {
    for source in [
        include_str!("../../guest/adapter.rt"),
        include_str!("../../guest/admin_router.rt"),
        include_str!("../../guest/allocation.rt"),
        include_str!("../../guest/authority.rt"),
        include_str!("../../guest/blue.rt"),
        include_str!("../../guest/caps.rt"),
        include_str!("../../guest/eip712.rt"),
        include_str!("../../guest/erc4626.rt"),
        include_str!("../../guest/fees.rt"),
        include_str!("../../guest/gates.rt"),
        include_str!("../../guest/metadata.rt"),
        include_str!("../../guest/permit.rt"),
        include_str!("../../guest/share_token.rt"),
        include_str!("../../guest/timelock.rt"),
        include_str!("../../guest/token_entry.rt"),
        include_str!("../../guest/whitelist_gates.rt"),
    ] {
        assert!(!source.contains("crate::governance"));
        assert!(!source.contains("crate::authority::valid_address"));
        assert!(!source.contains("crate::token_entry::nonzero_address"));
    }
    assert!(!include_str!("../../guest/permit.rt").contains("share_token::{approve, next_nonce}"));
    assert!(!include_str!("../../guest/whitelist_gates.rt").contains("crate::share_token"));
    assert!(!include_str!("../../guest/erc4626.rt").contains("crate::token_entry"));
    assert!(!std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("guest/governance.rt")
        .exists());
}
