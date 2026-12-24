#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Off-chain deploy tooling for rattle-vm v1 (`docs/design/validation-and-manifest.md`
//! §6–§7, `docs/design/abi-and-lifecycle.md` §2.3, `docs/design/lowering.md` §9,
//! `examples/reduced-audit-surface/README.md`).
//!
//! What is trusted here: the deploy pipeline is audit-surface tooling. It runs
//! the canonical `vm-validate` validator, hashes the reconstructed manifest-free
//! container with blake3, builds and checks the v1 manifest, and renders a
//! deterministic dossier. Nothing here executes bytecode or validates proofs.

use std::fmt::Write as _;

use rattle_mir_lower::deploy::{build_manifest, set_bytecode_hash};
use rattle_mir_lower::LowerError;
use vm_exec_core::{decode_at, ExitReason, Operand, OperandRef, Projection, VmError};
use vm_interp::{Interpreter, DEFAULT_MEMORY_SIZE_BYTES_V1};
use vm_spec::error::ErrorCode;
use vm_spec::manifest::{AxiomProfile, ContractDeployManifestV1, ProofStatus};
use vm_syscalls::{TestSyscallHandler, TestSyscallMode};
use vm_validate::TypeLayout;

/// Everything the deploy tool needs from the attestation/verdict inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRequest {
    pub rattle_commit: String,
    pub mir_encoding: u16,
    pub entry_points: Vec<u32>,
    pub proof_status: ProofStatus,
    pub allowed_axiom_profile: AxiomProfile,
    pub axiom_manifest_hash: [u8; 32],
    pub mir_hash: [u8; 32],
}

/// Canonical manifest-free `.rvm` digest.
pub fn canonical_bytecode_hash(bytecode: &[u8]) -> Result<[u8; 32], ErrorCode> {
    let (prefix, payload) = vm_validate::canonical_hash_parts(bytecode)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&prefix);
    hasher.update(payload);
    Ok(*hasher.finalize().as_bytes())
}

/// A generated manifest plus its canonical bytes and digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedArtifact {
    pub manifest: ContractDeployManifestV1,
    pub manifest_bytes: Vec<u8>,
    pub canonical_hash: [u8; 32],
}

/// A verified manifest paired with its parsed program metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedArtifact {
    pub manifest: ContractDeployManifestV1,
    pub canonical_hash: [u8; 32],
    pub function_count: u32,
    pub exported_function_indices: Vec<u32>,
}

/// Deployment-tooling failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployError {
    /// Manifest-free bytecode validation failed (`1xx`).
    Bytecode(ErrorCode),
    /// Manifest decode/field/hash validation failed (`11x`).
    Manifest(ErrorCode),
    /// Manifest construction failed (`LowerError`).
    Lower(LowerError),
    /// `entry_points` does not equal the container's `EXPORTS` func_idx list.
    EntryPointMirror(Vec<u32>, Vec<u32>),
}

impl core::fmt::Display for DeployError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bytecode(code) => write!(f, "bytecode rejected: {code} ({:?})", code.as_u32()),
            Self::Manifest(code) => write!(f, "manifest rejected: {code} ({:?})", code.as_u32()),
            Self::Lower(err) => write!(f, "manifest build failed: {err}"),
            Self::EntryPointMirror(expected, found) => {
                write!(
                    f,
                    "entry_points {expected:?} != EXPORTS func indices {found:?}"
                )
            }
        }
    }
}

impl std::error::Error for DeployError {}

fn check_entry_point_mirror(entry_points: &[u32], exported: &[u32]) -> Result<(), DeployError> {
    if entry_points != exported {
        return Err(DeployError::EntryPointMirror(
            entry_points.to_vec(),
            exported.to_vec(),
        ));
    }
    Ok(())
}

/// Generate a canonical v1 manifest for manifest-free `.rvm` bytes.
pub fn generate_manifest(
    bytecode: &[u8],
    request: &ManifestRequest,
) -> Result<GeneratedArtifact, DeployError> {
    let program = vm_validate::validate_manifest_free(bytecode).map_err(DeployError::Bytecode)?;
    let exported = program.exported_function_indices();
    check_entry_point_mirror(&request.entry_points, &exported)?;
    let canonical_hash = canonical_bytecode_hash(bytecode).map_err(DeployError::Bytecode)?;
    let mut manifest = build_manifest(
        &request.rattle_commit,
        request.mir_encoding,
        request.entry_points.clone(),
        request.proof_status,
        request.allowed_axiom_profile,
        request.axiom_manifest_hash,
        request.mir_hash,
    )
    .map_err(DeployError::Lower)?;
    set_bytecode_hash(&mut manifest, canonical_hash);
    vm_validate::validate_manifest_for_program(&manifest, &canonical_hash, program.function_count)
        .map_err(DeployError::Manifest)?;
    let manifest_bytes = manifest.encode().map_err(DeployError::Manifest)?;
    Ok(GeneratedArtifact {
        manifest,
        manifest_bytes,
        canonical_hash,
    })
}

/// Verify manifest-free bytecode against a canonical manifest and its mirror.
pub fn verify_artifact(
    bytecode: &[u8],
    manifest_bytes: &[u8],
) -> Result<VerifiedArtifact, DeployError> {
    let manifest =
        ContractDeployManifestV1::decode_valid(manifest_bytes).map_err(DeployError::Manifest)?;
    vm_validate::validate_manifest_fields(&manifest).map_err(DeployError::Manifest)?;
    let program = vm_validate::validate_manifest_free(bytecode).map_err(DeployError::Bytecode)?;
    let canonical_hash = canonical_bytecode_hash(bytecode).map_err(DeployError::Bytecode)?;
    vm_validate::validate_manifest(&manifest, &canonical_hash).map_err(DeployError::Manifest)?;
    let exported = program.exported_function_indices();
    check_entry_point_mirror(&manifest.entry_points, &exported)?;
    Ok(VerifiedArtifact {
        manifest,
        canonical_hash,
        function_count: program.function_count,
        exported_function_indices: exported,
    })
}

/// Inputs to the deterministic auditor dossier (see
/// `examples/reduced-audit-surface/README.md`). The manifest supplies program
/// metadata, hashes, profile and proof status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DossierContext<'a> {
    pub program: &'a str,
    pub source_hash: [u8; 32],
    pub theorems: &'a [&'a str],
    pub assumptions: &'a [&'a str],
    pub reproduce: &'a str,
    pub tc: &'a str,
    pub residual: &'a str,
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

/// Render the reproducible attestation dossier deterministically.
pub fn render_attestation_dossier(
    manifest: &ContractDeployManifestV1,
    context: &DossierContext<'_>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "program:        {}", context.program);
    let _ = write!(out, "source hash:    ");
    push_hex(&mut out, &context.source_hash);
    let _ = writeln!(out);
    let _ = writeln!(out, "rattle commit:  {}", manifest.rattle_commit);
    let _ = writeln!(out, "mir encoding:   {}", manifest.mir_encoding);
    let _ = write!(out, "mir hash:       ");
    push_hex(&mut out, &manifest.mir_hash);
    let _ = writeln!(out);
    let _ = write!(out, "bytecode hash:  ");
    push_hex(&mut out, &manifest.bytecode_hash);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "profile:        {}  abi={}  gas={}  translator={}",
        manifest.profile_id,
        manifest.abi_version,
        manifest.gas_schedule_id,
        manifest.translator_version
    );
    let _ = writeln!(out, "proof_status:   {}", manifest.proof_status.name());
    let _ = write!(
        out,
        "axiom profile:  {}  digest: ",
        manifest.allowed_axiom_profile.name()
    );
    push_hex(&mut out, &manifest.axiom_manifest_hash);
    let _ = writeln!(out);
    let _ = writeln!(out, "theorems:       {}", context.theorems.join(", "));
    let _ = writeln!(out, "assumptions:    {}", context.assumptions.join("; "));
    let _ = writeln!(out, "reproduce:      {}", context.reproduce);
    let _ = writeln!(out, "tc:             {}", context.tc);
    let _ = writeln!(out, "residual:       {}", context.residual);
    out
}

/// Default gas budget for local `rattle-deploy run` invocations (`gas-v1` cycles).
pub const DEFAULT_RUN_GAS_BUDGET: u64 = 10_000_000;

/// Terminal outcome of [`run_bytecode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    /// Entry function returned a 64-bit slot value.
    Returned(u64),
    /// Execution trapped with a VM error.
    Trapped(VmError),
}

/// Summary of a local [`run_bytecode`] execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunSummary {
    pub outcome: RunOutcome,
    pub gas_consumed: u64,
    pub steps: u64,
}

fn format_operand_ref(r: OperandRef) -> String {
    match r {
        OperandRef::Local(i) => format!("local({i})"),
        OperandRef::Const(i) => format!("const({i})"),
    }
}

fn format_operand(out: &mut String, operand: &Operand, code: &[u8]) {
    match operand {
        Operand::None => {}
        Operand::Target(t) => {
            let _ = write!(out, " 0x{t:04x}");
        }
        Operand::Label(id) => {
            let _ = write!(out, " label({id})");
        }
        Operand::Abort(kind) => {
            let _ = write!(out, " {kind:?}");
        }
        Operand::ConstIndex(i) => {
            let _ = write!(out, " c{i}");
        }
        Operand::StaticIndex(i) => {
            let _ = write!(out, " s{i}");
        }
        Operand::Local(i) => {
            let _ = write!(out, " l{i}");
        }
        Operand::Place(place) => {
            let _ = write!(out, " {}, t{}", format_operand_ref(place.ptr), place.ty);
            for proj in &place.projections {
                match proj {
                    Projection::Field { variant, field } => {
                        let _ = write!(out, ".v{variant}.f{field}");
                    }
                    Projection::Element(idx) => {
                        let _ = write!(out, "[{}]", format_operand_ref(*idx));
                    }
                    Projection::Further(n) => {
                        let _ = write!(out, "+{}", format_operand_ref(*n));
                    }
                    Projection::Unaligned => {
                        let _ = write!(out, " unaligned");
                    }
                }
            }
        }
        Operand::AllocStorage { ty, local } => {
            let _ = write!(out, " t{ty}, l{local}");
        }
        Operand::UnaryArith { ty, mode } | Operand::BinaryArith { ty, mode } => {
            let _ = write!(out, " {ty:?} {mode:?}");
        }
        Operand::Cast { from_ty, to_ty } => {
            let _ = write!(out, " t{from_ty} -> t{to_ty}");
        }
        Operand::Construct { ty, variant } => {
            let _ = write!(out, " t{ty} v{variant}");
        }
        Operand::Extract { ty, variant, field } => {
            let _ = write!(out, " t{ty} v{variant} f{field}");
        }
        Operand::TypeIndex(ty) => {
            let _ = write!(out, " t{ty}");
        }
        Operand::Call(fn_idx) => {
            let _ = write!(out, " fn{fn_idx}");
        }
        Operand::Syscall(id) => {
            let _ = write!(out, " syscall({id})");
        }
        Operand::Switch(table) => {
            let _ = write!(out, " [");
            for i in 0..table.len() {
                if i > 0 {
                    let _ = write!(out, ", ");
                }
                if let Some(entry) = table.entry(code, i) {
                    let _ = write!(out, "{} -> 0x{:04x}", entry.key, entry.target);
                }
            }
            let _ = write!(out, "] otherwise 0x{:04x}", table.otherwise_target);
        }
    }
}

/// Disassemble a validated `.rvm` container into a deterministic human-readable
/// listing of its header, sections, types, constants, exports, and per-function
/// decoded instruction streams.
pub fn disasm_bytecode(bytecode: &[u8]) -> Result<String, DeployError> {
    let program = vm_validate::validate(bytecode).map_err(DeployError::Bytecode)?;
    let mut out = String::new();

    let profile_end = program
        .header
        .profile_id
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(program.header.profile_id.len());
    let profile = core::str::from_utf8(&program.header.profile_id[..profile_end]).unwrap_or("?");

    let _ = writeln!(out, "header:");
    let _ = writeln!(
        out,
        "  bytecode_version: {}  abi_version: {}  profile: {}  flags: 0x{:08x}",
        program.header.bytecode_version, program.header.abi_version, profile, program.header.flags
    );

    let _ = writeln!(out, "sections ({}):", program.section_entries.len());
    for entry in &program.section_entries {
        let _ = writeln!(
            out,
            "  {:?} offset={} len={}",
            entry.tag, entry.offset, entry.len
        );
    }

    let _ = writeln!(out, "types ({}):", program.types.len());
    for (idx, ty) in program.types.iter().enumerate() {
        let _ = write!(
            out,
            "  t{idx}: {:?} size={} align={} flags=0x{:02x}",
            ty.kind, ty.size, ty.align, ty.flags
        );
        match &ty.layout {
            TypeLayout::Scalar => {}
            TypeLayout::Record { fields } => {
                let _ = write!(out, " fields=[");
                for (fi, f) in fields.iter().enumerate() {
                    if fi > 0 {
                        let _ = write!(out, ", ");
                    }
                    let _ = write!(out, "+{}:t{}", f.offset, f.ty);
                }
                let _ = write!(out, "]");
            }
            TypeLayout::Enum {
                tag_offset,
                tag_size,
                variants,
            } => {
                let _ = write!(
                    out,
                    " tag_offset={tag_offset} tag_size={tag_size} variants={}",
                    variants.len()
                );
            }
            TypeLayout::Array {
                elem_ty,
                count,
                elem_stride,
            } => {
                let _ = write!(out, " [t{elem_ty}; {count}] stride={elem_stride}");
            }
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "constants ({}):", program.constants.len());
    for (idx, c) in program.constants.iter().enumerate() {
        let _ = writeln!(out, "  c{idx}: t{} = {} (0x{:x})", c.ty, c.value, c.value);
    }

    let _ = writeln!(out, "exports ({}):", program.exports.len());
    for exp in &program.exports {
        let _ = writeln!(
            out,
            "  selector={} func={} flags=0x{:08x}",
            exp.selector_id, exp.func_idx, exp.flags
        );
    }

    let _ = writeln!(out, "functions ({}):", program.functions.len());
    for (idx, func) in program.functions.iter().enumerate() {
        let _ = writeln!(
            out,
            "  fn {idx} (params={}, locals={}, ret=t{}, code={}..+{}):",
            func.param_count, func.local_count, func.return_ty, func.code_offset, func.code_len
        );
        let code = program
            .function_code(idx as u32)
            .ok_or(DeployError::Bytecode(ErrorCode::BadCode))?;
        let mut pc: usize = 0;
        while pc < code.len() {
            let decoded =
                decode_at(code, pc as u32).map_err(|e| DeployError::Bytecode(e.code()))?;
            let _ = write!(out, "    {pc:04x}: {:?}", decoded.opcode);
            format_operand(&mut out, &decoded.operand, code);
            let _ = writeln!(out);
            let step = decoded.len as usize;
            if step == 0 {
                return Err(DeployError::Bytecode(ErrorCode::BadCode));
            }
            pc = pc.saturating_add(step);
        }
    }

    Ok(out)
}

/// Execute a validated `.rvm` container locally using `vm_interp::Interpreter`
/// and `TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost)`.
pub fn run_bytecode(
    bytecode: &[u8],
    entry: u32,
    gas_budget: u64,
) -> Result<RunSummary, DeployError> {
    let program = vm_validate::validate(bytecode).map_err(DeployError::Bytecode)?;
    let func = program
        .function(entry)
        .ok_or(DeployError::Bytecode(ErrorCode::BadFunctionTable))?;

    let interp_res = if entry == 0 && func.param_count != 2 {
        Interpreter::new(bytecode, DEFAULT_MEMORY_SIZE_BYTES_V1, gas_budget)
    } else {
        Interpreter::new_with_entry(
            bytecode,
            DEFAULT_MEMORY_SIZE_BYTES_V1,
            gas_budget,
            entry,
            &[],
        )
    };

    let mut interp = match interp_res {
        Ok(i) => i,
        Err(err) => {
            return Ok(RunSummary {
                outcome: RunOutcome::Trapped(err),
                gas_consumed: 0,
                steps: 0,
            });
        }
    };

    let mut syscalls = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
    let mut steps: u64 = 0;
    let outcome = loop {
        if let Some(reason) = interp.state.halted {
            break RunOutcome::Returned(match reason {
                ExitReason::Return(v) => v,
            });
        }
        steps = steps.saturating_add(1);
        match interp.step(&mut syscalls) {
            Ok(()) => {}
            Err(err) => break RunOutcome::Trapped(err),
        }
    };

    let gas_consumed = gas_budget.saturating_sub(interp.gas_remaining());
    Ok(RunSummary {
        outcome,
        gas_consumed,
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rattle_mir_lower::example::add_image;
    use vm_spec::manifest::{ProofStatus, AXIOM_MANIFEST_EMPTY_HASH_V1};

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    fn request() -> ManifestRequest {
        ManifestRequest {
            rattle_commit: String::from(COMMIT),
            mir_encoding: 1,
            entry_points: vec![0],
            proof_status: ProofStatus::Unproven,
            allowed_axiom_profile: AxiomProfile::Unspecified,
            axiom_manifest_hash: [0u8; 32],
            mir_hash: [0u8; 32],
        }
    }

    #[test]
    fn generate_then_verify_roundtrips() {
        let bytecode = add_image().encode();
        let generated = generate_manifest(&bytecode, &request()).expect("manifest");
        assert_eq!(
            generated.canonical_hash,
            canonical_bytecode_hash(&bytecode).expect("hash")
        );
        let verified = verify_artifact(&bytecode, &generated.manifest_bytes).expect("verify");
        assert_eq!(verified.manifest, generated.manifest);
        assert_eq!(verified.function_count, 1);
        assert_eq!(verified.exported_function_indices, vec![0]);
    }

    #[test]
    fn rejects_digest_mismatch_embedded_manifest_and_mirror_drift() {
        let bytecode = add_image().encode();
        let generated = generate_manifest(&bytecode, &request()).expect("manifest");
        let mut tampered = generated.manifest.clone();
        tampered.bytecode_hash[0] ^= 1;
        let tampered_bytes = tampered.encode().expect("encode tampered");
        assert!(matches!(
            verify_artifact(&bytecode, &tampered_bytes),
            Err(DeployError::Manifest(_))
        ));

        let embedded = add_image()
            .encode_with_manifest(&generated.manifest)
            .expect("embedded container");
        assert!(matches!(
            verify_artifact(&embedded, &generated.manifest_bytes),
            Err(DeployError::Bytecode(_))
        ));

        let mut wrong_mirror = request();
        wrong_mirror.entry_points = vec![1];
        assert!(matches!(
            generate_manifest(&bytecode, &wrong_mirror),
            Err(DeployError::EntryPointMirror(_, _))
        ));
    }

    #[test]
    fn rejects_verified_runtime_and_zero_mir_encoding() {
        let bytecode = add_image().encode();
        let mut runtime = request();
        runtime.proof_status = ProofStatus::VerifiedRuntime;
        assert!(matches!(
            generate_manifest(&bytecode, &runtime),
            Err(DeployError::Lower(_))
        ));
        let mut zero_encoding = request();
        zero_encoding.mir_encoding = 0;
        assert!(matches!(
            generate_manifest(&bytecode, &zero_encoding),
            Err(DeployError::Manifest(_))
        ));
    }

    #[test]
    fn dossier_is_deterministic_and_reflects_manifest() {
        let bytecode = add_image().encode();
        let generated = generate_manifest(&bytecode, &request()).expect("manifest");
        let context = DossierContext {
            program: "add",
            source_hash: [0xAB; 32],
            theorems: &["main.ensures"],
            assumptions: &["storage keys unique", "oracle data outside TCB"],
            reproduce: "rattle verdict --mir -> rattle-mir-lower",
            tc: "vm-commit 740d656; NEAR protocol 88",
            residual: "IsRunByVm refinement not yet proved",
        };
        let first = render_attestation_dossier(&generated.manifest, &context);
        let second = render_attestation_dossier(&generated.manifest, &context);
        assert_eq!(first, second);
        assert!(first.contains("proof_status:   Unproven"));
        assert!(first.contains("axiom profile:  unspecified"));
        assert!(first.contains(
            "mir hash:       0000000000000000000000000000000000000000000000000000000000000000"
        ));
        assert!(first.contains("theorems:       main.ensures"));
        assert!(first.contains("rattle commit:  "));
    }

    #[test]
    fn verified_source_requires_and_renders_axiom_pin() {
        let bytecode = add_image().encode();
        let mut req = request();
        req.proof_status = ProofStatus::VerifiedSource;
        req.allowed_axiom_profile = AxiomProfile::Empty;
        req.axiom_manifest_hash = AXIOM_MANIFEST_EMPTY_HASH_V1;
        req.mir_hash = [7u8; 32];
        let generated = generate_manifest(&bytecode, &req).expect("manifest");
        let context = DossierContext {
            program: "add",
            source_hash: [0u8; 32],
            theorems: &[],
            assumptions: &[],
            reproduce: "",
            tc: "",
            residual: "",
        };
        let dossier = render_attestation_dossier(&generated.manifest, &context);
        assert!(dossier.contains("proof_status:   VerifiedSource"));
        assert!(dossier.contains("axiom profile:  empty"));
        assert!(
            dossier.contains("0707070707070707070707070707070707070707070707070707070707070707")
        );
    }

    #[test]
    fn disasm_and_run_add_image() {
        let bytecode = add_image().encode();
        let listing = disasm_bytecode(&bytecode).expect("disasm");
        assert!(listing.contains("header:"));
        assert!(listing.contains("rattle-vm-v1"));
        assert!(listing.contains("functions (1):"));
        assert!(listing.contains("Return"));

        let summary = run_bytecode(&bytecode, 0, DEFAULT_RUN_GAS_BUDGET).expect("run");
        assert!(matches!(summary.outcome, RunOutcome::Returned(_)));
        assert!(summary.gas_consumed > 0);
        assert!(summary.steps > 0);

        let trapped = run_bytecode(&bytecode, 0, 1).expect("low gas run");
        assert!(matches!(trapped.outcome, RunOutcome::Trapped(_)));
    }
}
