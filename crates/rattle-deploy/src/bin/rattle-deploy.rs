//! Minimal off-chain deploy CLI (`crates/rattle-deploy`).
//!
//! Commands: hash, manifest, verify, dossier, disasm, run. No JSON/serde
//! dependency; flags are explicit and checked, and failures exit nonzero
//! without panics.

use std::env;
use std::fs;
use std::process::ExitCode;

use rattle_deploy::{
    canonical_bytecode_hash, disasm_bytecode, generate_manifest, render_attestation_dossier,
    run_bytecode, verify_artifact, DeployError, DossierContext, ManifestRequest, RunOutcome,
    DEFAULT_RUN_GAS_BUDGET,
};
use vm_spec::manifest::{AxiomProfile, ProofStatus};

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_32(text: &str) -> Result<[u8; 32], String> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(String::from("expected 64 hex characters"));
    }
    let mut out = [0u8; 32];
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for (index, byte) in out.iter_mut().enumerate() {
        let hi = nibble(bytes[index * 2]).ok_or_else(|| String::from("invalid hex digit"))?;
        let lo = nibble(bytes[index * 2 + 1]).ok_or_else(|| String::from("invalid hex digit"))?;
        *byte = (hi << 4) | lo;
    }
    Ok(out)
}

fn parse_axiom_profile(name: &str) -> Result<AxiomProfile, String> {
    match name {
        "unspecified" => Ok(AxiomProfile::Unspecified),
        "empty" => Ok(AxiomProfile::Empty),
        "syscalls-v1-pure" => Ok(AxiomProfile::SyscallsV1Pure),
        "syscalls-v1" => Ok(AxiomProfile::SyscallsV1),
        _ => Err(format!("unknown axiom profile {name:?}")),
    }
}

fn usage() -> &'static str {
    "usage:
  rattle-deploy hash <bytecode.rvm>
  rattle-deploy verify <bytecode.rvm> <manifest.bin>
  rattle-deploy manifest <bytecode.rvm> <out.manifest> --commit <40hex> [--entry-point <u32>]... [--mir-encoding <u16>] [--verified-source --axiom-profile <name> --axiom-hash <64hex> --mir-hash <64hex>]
  rattle-deploy dossier <bytecode.rvm> <manifest.bin> --program <name> --source-hash <64hex> [--theorem <text>]... [--assumption <text>]... [--reproduce <text>] [--tc <text>] [--residual <text>]
  rattle-deploy disasm <bytecode.rvm>
  rattle-deploy run <bytecode.rvm> [--entry <func_idx>] [--gas <budget>]"
}

fn read_bytecode(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|err| format!("read {path}: {err}"))
}

fn run_hash(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .ok_or_else(|| String::from("hash needs <bytecode.rvm>"))?;
    let bytes = read_bytecode(path)?;
    let hash =
        canonical_bytecode_hash(&bytes).map_err(|code| format!("hash rejected: {code:?}"))?;
    println!("{}", hex_encode(&hash));
    Ok(())
}

fn run_verify(args: &[String]) -> Result<(), String> {
    let bytecode_path = args
        .first()
        .ok_or_else(|| String::from("verify needs <bytecode.rvm> <manifest.bin>"))?;
    let manifest_path = args
        .get(1)
        .ok_or_else(|| String::from("verify needs <bytecode.rvm> <manifest.bin>"))?;
    let bytecode = read_bytecode(bytecode_path)?;
    let manifest_bytes =
        fs::read(manifest_path).map_err(|err| format!("read {manifest_path}: {err}"))?;
    let verified = verify_artifact(&bytecode, &manifest_bytes).map_err(|err| err.to_string())?;
    println!("ok");
    println!("bytecode_hash: {}", hex_encode(&verified.canonical_hash));
    println!("functions: {}", verified.function_count);
    println!("entry_points: {:?}", verified.exported_function_indices);
    Ok(())
}

fn run_manifest(args: &[String]) -> Result<(), String> {
    let bytecode_path = args
        .first()
        .ok_or_else(|| String::from("manifest needs <bytecode.rvm> <out.manifest>"))?;
    let out_path = args
        .get(1)
        .ok_or_else(|| String::from("manifest needs <bytecode.rvm> <out.manifest>"))?;
    let bytecode = read_bytecode(bytecode_path)?;
    let mut request = ManifestRequest {
        rattle_commit: String::new(),
        mir_encoding: 1,
        entry_points: Vec::new(),
        proof_status: ProofStatus::Unproven,
        allowed_axiom_profile: AxiomProfile::Unspecified,
        axiom_manifest_hash: [0u8; 32],
        mir_hash: [0u8; 32],
    };
    let mut i = 2usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = args.get(i + 1);
        match flag {
            "--commit" => {
                request.rattle_commit = value
                    .ok_or_else(|| String::from("--commit needs value"))?
                    .clone()
            }
            "--mir-encoding" => {
                request.mir_encoding = value
                    .ok_or_else(|| String::from("--mir-encoding needs value"))?
                    .parse()
                    .map_err(|_| String::from("bad --mir-encoding"))?
            }
            "--entry-point" => request.entry_points.push(
                value
                    .ok_or_else(|| String::from("--entry-point needs value"))?
                    .parse()
                    .map_err(|_| String::from("bad --entry-point"))?,
            ),
            "--verified-source" => request.proof_status = ProofStatus::VerifiedSource,
            "--verified-runtime" => {
                return Err(String::from("VerifiedRuntime is not accepted in v1"))
            }
            "--axiom-profile" => {
                request.allowed_axiom_profile = parse_axiom_profile(
                    value.ok_or_else(|| String::from("--axiom-profile needs value"))?,
                )?
            }
            "--axiom-hash" => {
                request.axiom_manifest_hash =
                    hex_decode_32(value.ok_or_else(|| String::from("--axiom-hash needs value"))?)?
            }
            "--mir-hash" => {
                request.mir_hash =
                    hex_decode_32(value.ok_or_else(|| String::from("--mir-hash needs value"))?)?
            }
            other => return Err(format!("unknown manifest flag {other:?}")),
        }
        if flag == "--verified-source" {
            i += 1;
        } else {
            i += 2;
        }
    }
    let generated =
        generate_manifest(&bytecode, &request).map_err(|err: DeployError| err.to_string())?;
    fs::write(out_path, &generated.manifest_bytes)
        .map_err(|err| format!("write {out_path}: {err}"))?;
    println!("manifest: {out_path}");
    println!("bytecode_hash: {}", hex_encode(&generated.canonical_hash));
    Ok(())
}

fn run_dossier(args: &[String]) -> Result<(), String> {
    let bytecode_path = args
        .first()
        .ok_or_else(|| String::from("dossier needs <bytecode.rvm> <manifest.bin>"))?;
    let manifest_path = args
        .get(1)
        .ok_or_else(|| String::from("dossier needs <bytecode.rvm> <manifest.bin>"))?;
    let bytecode = read_bytecode(bytecode_path)?;
    let manifest_bytes =
        fs::read(manifest_path).map_err(|err| format!("read {manifest_path}: {err}"))?;
    let verified = verify_artifact(&bytecode, &manifest_bytes).map_err(|err| err.to_string())?;
    let mut program = String::new();
    let mut source_hash = [0u8; 32];
    let mut source_hash_set = false;
    let mut theorems: Vec<String> = Vec::new();
    let mut assumptions: Vec<String> = Vec::new();
    let mut reproduce = String::new();
    let mut tc = String::new();
    let mut residual = String::new();
    let mut i = 2usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("{flag} needs value"))?;
        match flag {
            "--program" => program = value.clone(),
            "--source-hash" => {
                source_hash = hex_decode_32(value)?;
                source_hash_set = true;
            }
            "--theorem" => theorems.push(value.clone()),
            "--assumption" => assumptions.push(value.clone()),
            "--reproduce" => reproduce = value.clone(),
            "--tc" => tc = value.clone(),
            "--residual" => residual = value.clone(),
            other => return Err(format!("unknown dossier flag {other:?}")),
        }
        i += 2;
    }
    if program.is_empty() || !source_hash_set {
        return Err(String::from("dossier requires --program and --source-hash"));
    }
    let theorem_refs: Vec<&str> = theorems.iter().map(String::as_str).collect();
    let assumption_refs: Vec<&str> = assumptions.iter().map(String::as_str).collect();
    let context = DossierContext {
        program: &program,
        source_hash,
        theorems: &theorem_refs,
        assumptions: &assumption_refs,
        reproduce: &reproduce,
        tc: &tc,
        residual: &residual,
    };
    print!(
        "{}",
        render_attestation_dossier(&verified.manifest, &context)
    );
    Ok(())
}

fn run_disasm(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .ok_or_else(|| String::from("disasm needs <bytecode.rvm>"))?;
    let bytes = read_bytecode(path)?;
    let listing = disasm_bytecode(&bytes).map_err(|err| err.to_string())?;
    print!("{listing}");
    Ok(())
}

fn run_exec(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .ok_or_else(|| String::from("run needs <bytecode.rvm>"))?;
    let bytes = read_bytecode(path)?;
    let mut entry: u32 = 0;
    let mut gas_budget: u64 = DEFAULT_RUN_GAS_BUDGET;
    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("{flag} needs value"))?;
        match flag {
            "--entry" => {
                entry = value.parse().map_err(|_| String::from("bad --entry"))?;
            }
            "--gas" => {
                gas_budget = value.parse().map_err(|_| String::from("bad --gas"))?;
            }
            other => return Err(format!("unknown run flag {other:?}")),
        }
        i += 2;
    }
    let summary = run_bytecode(&bytes, entry, gas_budget).map_err(|err| err.to_string())?;
    match summary.outcome {
        RunOutcome::Returned(value) => println!("return: {value}"),
        RunOutcome::Trapped(err) => println!("trap: {err}"),
    }
    println!("gas_consumed: {}", summary.gas_consumed);
    println!("steps: {}", summary.steps);
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(command) = args.first() else {
        eprintln!("{}", usage());
        return ExitCode::from(2);
    };
    let result = match command.as_str() {
        "hash" => run_hash(&args[1..]),
        "verify" => run_verify(&args[1..]),
        "manifest" => run_manifest(&args[1..]),
        "dossier" => run_dossier(&args[1..]),
        "disasm" => run_disasm(&args[1..]),
        "run" => run_exec(&args[1..]),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            return ExitCode::SUCCESS;
        }
        other => Err(format!("unknown command {other:?}\n{}", usage())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}
