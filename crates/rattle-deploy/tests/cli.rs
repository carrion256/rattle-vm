use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rattle-deploy-cli-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[test]
fn cli_hash_manifest_verify_and_dossier_roundtrip() {
    let dir = temp_dir();
    let bytecode_path = dir.join("add.rvm");
    let manifest_path = dir.join("add.manifest");
    let bytecode = rattle_mir_lower::example::add_image().encode();
    fs::write(&bytecode_path, &bytecode).expect("write bytecode");
    let bin = env!("CARGO_BIN_EXE_rattle-deploy");

    let hash_out = Command::new(bin)
        .arg("hash")
        .arg(&bytecode_path)
        .output()
        .expect("hash run");
    assert!(hash_out.status.success());
    let expected = hex(&rattle_deploy::canonical_bytecode_hash(&bytecode).expect("digest"));
    assert_eq!(String::from_utf8_lossy(&hash_out.stdout).trim(), expected);

    let manifest_out = Command::new(bin)
        .arg("manifest")
        .arg(&bytecode_path)
        .arg(&manifest_path)
        .arg("--commit")
        .arg("0123456789abcdef0123456789abcdef01234567")
        .arg("--entry-point")
        .arg("0")
        .output()
        .expect("manifest run");
    assert!(
        manifest_out.status.success(),
        "{}",
        String::from_utf8_lossy(&manifest_out.stderr)
    );
    assert!(manifest_path.exists());

    let verify_out = Command::new(bin)
        .arg("verify")
        .arg(&bytecode_path)
        .arg(&manifest_path)
        .output()
        .expect("verify run");
    assert!(verify_out.status.success());
    let verify_text = String::from_utf8_lossy(&verify_out.stdout);
    assert!(verify_text.contains("ok"));
    assert!(verify_text.contains(&expected));

    let dossier_out = Command::new(bin)
        .arg("dossier")
        .arg(&bytecode_path)
        .arg(&manifest_path)
        .arg("--program")
        .arg("add")
        .arg("--source-hash")
        .arg("ab".repeat(32))
        .arg("--theorem")
        .arg("main.ensures")
        .output()
        .expect("dossier run");
    assert!(dossier_out.status.success());
    let dossier = String::from_utf8_lossy(&dossier_out.stdout);
    assert!(dossier.contains("program:        add"));
    assert!(dossier.contains("proof_status:   Unproven"));
    assert!(dossier.contains(&expected));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_disasm_and_run_work_on_add_image() {
    let dir = std::env::temp_dir().join(format!(
        "rattle-deploy-cli-disasm-run-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    let bytecode_path = dir.join("add.rvm");
    let bytecode = rattle_mir_lower::example::add_image().encode();
    fs::write(&bytecode_path, &bytecode).expect("write bytecode");
    let bin = env!("CARGO_BIN_EXE_rattle-deploy");

    let disasm_out = Command::new(bin)
        .arg("disasm")
        .arg(&bytecode_path)
        .output()
        .expect("disasm run");
    assert!(
        disasm_out.status.success(),
        "{}",
        String::from_utf8_lossy(&disasm_out.stderr)
    );
    let disasm = String::from_utf8_lossy(&disasm_out.stdout);
    assert!(disasm.contains("header:"));
    assert!(disasm.contains("profile: rattle-vm-v1"));
    assert!(disasm.contains("sections ("));
    assert!(disasm.contains("types ("));
    assert!(disasm.contains("constants ("));
    assert!(disasm.contains("exports ("));
    assert!(disasm.contains("functions (1):"));
    assert!(disasm.contains("fn 0 "));
    assert!(disasm.contains("Return"));

    let run_out = Command::new(bin)
        .arg("run")
        .arg(&bytecode_path)
        .arg("--entry")
        .arg("0")
        .arg("--gas")
        .arg("1000000")
        .output()
        .expect("run");
    assert!(
        run_out.status.success(),
        "{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_text = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        run_text.contains("return: "),
        "unexpected output: {run_text}"
    );
    assert!(run_text.contains("gas_consumed: "));
    assert!(run_text.contains("steps: "));

    let oom_gas_out = Command::new(bin)
        .arg("run")
        .arg(&bytecode_path)
        .arg("--gas")
        .arg("1")
        .output()
        .expect("run low gas");
    assert!(oom_gas_out.status.success());
    let oom_text = String::from_utf8_lossy(&oom_gas_out.stdout);
    assert!(oom_text.contains("trap: "), "unexpected output: {oom_text}");
    assert!(oom_text.contains("OutOfGas"));

    let _ = fs::remove_dir_all(&dir);
}
