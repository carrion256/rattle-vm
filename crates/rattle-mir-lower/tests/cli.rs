use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_rattle-mir-lower")
}

fn temp_path(name: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "rattle-mir-lower-cli-test-{}-{name}",
        std::process::id()
    ));
    path
}

// Mirrors Rattle's file checksum (crates/rattle-mir-lower/src/decode.rs).
fn rattle_checksum(bytes: &[u8]) -> [u8; 8] {
    const FOR_WORD: u64 = 0xd6b1_4c93_7e25_a8f7;
    const FOR_STATE: u64 = 0x8f3a_d52c_69e4_1b7d;

    fn mix_lane(state: u64, word: u64) -> u64 {
        (state ^ word.wrapping_mul(FOR_WORD))
            .rotate_left(29)
            .wrapping_mul(FOR_STATE)
    }

    fn mix_block(mut lanes: [u64; 4], block: &[u8; 32]) -> [u64; 4] {
        for (index, lane) in lanes.iter_mut().enumerate() {
            let start = index * 8;
            let mut word = [0u8; 8];
            word.copy_from_slice(&block[start..start + 8]);
            *lane = mix_lane(*lane, u64::from_le_bytes(word));
        }
        lanes
    }

    let mut lanes = [FOR_STATE; 4];
    let (chunks, remainder) = bytes.as_chunks::<32>();
    for block in chunks {
        lanes = mix_block(lanes, block);
    }
    let mut padded = [0u8; 32];
    padded[..remainder.len()].copy_from_slice(remainder);
    lanes = mix_block(lanes, &padded);
    let mut hash = bytes.len() as u64;
    for lane in lanes {
        hash = mix_lane(hash, lane);
    }
    hash.to_le_bytes()
}

fn push_with_checksum(out: &mut Vec<u8>, payload: &[u8]) {
    out.extend_from_slice(payload);
    out.extend_from_slice(&rattle_checksum(payload));
}

fn synthetic_mir_file() -> Vec<u8> {
    // Generics { parameter_count: 0, terms: [] }, parameters [], result
    // Int(U8), variables [Int(U8)], Entry::Start, body [Return(Copy(0))].
    let function_bytes: Vec<u8> = vec![
        0, 0, 0, 6, 0, 2, 2, 0, 0, 0, 6, 0, 0, 0x02, 0x06, 0, 0, 0, 13, 0, 0, 0, 0, 0,
    ];
    let mut payload = Vec::new();
    payload.extend_from_slice(&128u32.to_le_bytes()); // limit
    payload.extend_from_slice(&7u64.to_le_bytes()); // main root id
    payload.push(1); // 1 Unit
    payload.push(1); // 1 Named<PackedFunction>
    payload.extend_from_slice(&7u64.to_le_bytes()); // function id
    let name = b"app::main";
    payload.push(name.len() as u8);
    payload.extend_from_slice(name);
    payload.extend_from_slice(&(function_bytes.len() as u32).to_le_bytes());
    payload.extend_from_slice(&function_bytes);
    payload.push(0); // 0 declarations
    payload.push(0); // 0 hints/runs

    let mut file = b"rattle a557fe8609490d52 mir\n".to_vec();
    file.extend_from_slice(&0u64.to_le_bytes()); // versions
    push_with_checksum(&mut file, &128u32.to_le_bytes());
    push_with_checksum(&mut file, &payload);
    file
}

#[test]
fn help_flag_exits_zero_and_prints_usage() {
    let output = Command::new(bin_path())
        .arg("--help")
        .output()
        .expect("run rattle-mir-lower --help");
    assert!(output.status.success(), "expected exit 0");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Usage: rattle-mir-lower"));
}

#[test]
fn lowers_packed_mir_file_to_rvm() {
    let in_path = temp_path("sample.mir");
    let out_path = temp_path("sample.rvm");
    let _ = fs::remove_file(&out_path);
    let mir_bytes = synthetic_mir_file();
    fs::write(&in_path, &mir_bytes).expect("write synthetic mir");

    let output = Command::new(bin_path())
        .arg(&in_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .expect("run rattle-mir-lower on synthetic mir");
    let _ = fs::remove_file(&in_path);
    assert!(
        output.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let written = fs::read(&out_path).expect("read written .rvm");
    let _ = fs::remove_file(&out_path);

    assert!(written.starts_with(b"RVM\x01"));
    let expected = rattle_mir_lower::lower_file(&mir_bytes)
        .expect("lower synthetic mir")
        .encode();
    assert_eq!(written, expected);
}

#[test]
fn rejects_corrupted_input_and_missing_args() {
    let bad_in = temp_path("bad-input.mir");
    let bad_out = temp_path("bad-output.rvm");
    let _ = fs::remove_file(&bad_out);
    fs::write(&bad_in, b"not a valid mir file").expect("write bad input");

    let output = Command::new(bin_path())
        .arg(&bad_in)
        .arg("-o")
        .arg(&bad_out)
        .output()
        .expect("run rattle-mir-lower on bad input");
    let _ = fs::remove_file(&bad_in);
    assert!(!output.status.success(), "expected non-zero exit");
    assert!(!bad_out.exists(), "output file should not be created");

    let missing = Command::new(bin_path())
        .output()
        .expect("run rattle-mir-lower with no args");
    assert!(!missing.status.success(), "expected non-zero exit");
}
