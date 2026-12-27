//! Exercise the documented builder and the state-mode install wire format
//! (docs/design/abi-and-lifecycle.md), not a live NEAR account.
#[path = "support/morpho_install.rs"]
mod morpho_install;

use rattle_near::abi_wire::canonical_bytecode_hash;
use std::{collections::BTreeSet, fmt::Write, fs, path::Path, process::Command};

const EXPECTED: [(&str, usize); 15] = [
    ("morpho_adapter_config_u256", 13),
    ("morpho_allocation_u256", 3),
    ("morpho_authority_u256", 13),
    ("morpho_caps_u256", 10),
    ("morpho_deposit_withdraw", 3),
    ("morpho_deposit_withdraw_u256", 3),
    ("morpho_fees_accrual_u256", 2),
    ("morpho_fees_u256", 15),
    ("morpho_gates_u256", 17),
    ("morpho_mint_redeem_u256", 3),
    ("morpho_permit_u256", 5),
    ("morpho_router", 93),
    ("morpho_share_token_u256", 18),
    ("morpho_timelock_u256", 12),
    ("morpho_whitelist_gates_u256", 28),
];

#[test]
fn emitted_morpho_artifacts_install_independently() {
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("morpho-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let first = root.join("first");
    let second = root.join("second");
    for dir in [&first, &second] {
        let status = Command::new(env!("CARGO"))
            .args([
                "run",
                "--quiet",
                "-p",
                "rattle-near",
                "--example",
                "build_morpho_artifacts",
                "--",
            ])
            .arg(dir)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(fs::read_dir(dir).unwrap().count(), 2 * EXPECTED.len() + 1);
    }
    let read = |name: &str| {
        let bytes = fs::read(first.join(name)).unwrap();
        assert!(
            bytes == fs::read(second.join(name)).unwrap(),
            "non-deterministic {name}"
        );
        bytes
    };
    let mut ids = BTreeSet::new();
    let mut expected = String::from("artifact\tmanifest\tbytes\texports\tbytecode_hash\n");
    for (name, exports) in EXPECTED {
        let code = read(&format!("{name}.rvm"));
        let manifest = read(&format!("{name}.manifest"));
        let id = canonical_bytecode_hash(&code).unwrap();
        assert!(ids.insert(id), "duplicate image: {name}");
        writeln!(
            expected,
            "{name}.rvm\t{name}.manifest\t{}\t{exports}\t{}",
            code.len(),
            blake3::Hash::from(id)
        )
        .unwrap();
        morpho_install::round_trip(&code, &manifest, exports);
    }
    assert_eq!(read("manifest.tsv"), expected.as_bytes());
    fs::remove_dir_all(root).unwrap();
}
