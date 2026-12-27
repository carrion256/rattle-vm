//! Package the hand-written MIR fixtures for local state-mode installs.
//! No source attestation; see docs/design/validation-and-manifest.md.
// Each standalone test target includes the same support modules.
#![allow(clippy::duplicate_mod)]

use std::{collections::BTreeSet, env, fmt::Write, fs, io, path::PathBuf};

#[allow(dead_code)]
#[path = "../tests/support/morpho_install.rs"]
mod morpho_install;

// Each integration suite owns its builder and also contains test-only helpers.
macro_rules! fixtures {
    ($($name:ident => $path:literal),+ $(,)?) => {
        $(
            // Keep linting each original test target independently.
            #[allow(dead_code, unused_imports, clippy::too_many_arguments, clippy::vec_init_then_push)]
            #[path = $path]
            mod $name;
        )+
        const FIXTURES: &[(&str, fn() -> (Vec<u8>, usize))] = &[
            $((stringify!($name), $name::fixture)),+
        ];
    };
}

fixtures! {
    morpho_adapter_config_u256 => "../tests/morpho_adapter_config_u256.rs",
    morpho_allocation_u256 => "../tests/morpho_allocation_u256.rs",
    morpho_authority_u256 => "../tests/morpho_authority_u256.rs",
    morpho_caps_u256 => "../tests/morpho_caps_u256.rs",
    morpho_deposit_withdraw => "../tests/morpho_deposit_withdraw.rs",
    morpho_deposit_withdraw_u256 => "../tests/morpho_deposit_withdraw_u256.rs",
    morpho_fees_accrual_u256 => "../tests/morpho_fees_accrual_u256.rs",
    morpho_fees_u256 => "../tests/morpho_fees_u256.rs",
    morpho_gates_u256 => "../tests/morpho_gates_u256.rs",
    morpho_mint_redeem_u256 => "../tests/morpho_mint_redeem_u256.rs",
    morpho_permit_u256 => "../tests/morpho_permit_u256.rs",
    morpho_router => "../tests/morpho_router.rs",
    morpho_share_token_u256 => "../tests/morpho_share_token_u256.rs",
    morpho_timelock_u256 => "../tests/morpho_timelock_u256.rs",
    morpho_whitelist_gates_u256 => "../tests/morpho_whitelist_gates_u256.rs",
}

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let dir = PathBuf::from(
        args.next()
            .expect("usage: build_morpho_artifacts OUTPUT_DIR"),
    );
    assert!(args.next().is_none(), "expected one output directory");
    fs::create_dir_all(&dir)?;
    let mut index = String::from("artifact\tmanifest\tbytes\texports\tbytecode_hash\n");
    let mut ids = BTreeSet::new();
    for &(name, build) in FIXTURES {
        let (code, exports) = build();
        let manifest = morpho_install::manifest_for(&code, exports);
        let hash = blake3::Hash::from(manifest.bytecode_hash);
        assert!(
            ids.insert(manifest.bytecode_hash),
            "duplicate image: {name}"
        );
        fs::write(dir.join(format!("{name}.rvm")), &code)?;
        fs::write(
            dir.join(format!("{name}.manifest")),
            manifest.encode().unwrap(),
        )?;
        writeln!(
            index,
            "{name}.rvm\t{name}.manifest\t{}\t{exports}\t{hash}",
            code.len()
        )
        .unwrap();
    }
    fs::write(dir.join("manifest.tsv"), index)?;
    println!("Wrote {} Morpho artifacts to {}", ids.len(), dir.display());
    Ok(())
}
