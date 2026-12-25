//! Synchronous, same-receipt kernel composition primitives
//! (`docs/design/kernel-composition.md`).
//!
//! What this module guarantees today:
//! - Same-receipt execution of pinned `.rvm` kernels through the
//!   existing interpreter and buffered host change set (no guest recursion).
//! - capability-gated host syscalls and transactional savepoints (see
//!   `near_host`); a failed kernel returns no change set, so the caller sees
//!   no partial storage/log effects.
//! - manifest hash/dependency validation and deterministic per-use royalty
//!   settlement.
//!
//! Guest-to-guest kernel calls still need the versioned v2 syscall surface
//! (`docs/design/syscalls-v1.md` freezes IDs 1..=7); this module supplies the
//! host execution boundary that v2 will dispatch into.

use alloc::vec::Vec;

use vm_exec_core::ExitReason;
use vm_interp::{
    validate_bytecode_manifest_free, Interpreter, RunError, DEFAULT_MEMORY_SIZE_BYTES_V1,
};
use vm_spec::limits::MAX_CALL_ARGS_BYTES_V1;
use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;
use vm_types::{AccountIdV1, Gas, SyscallId};

use crate::abi_wire::{canonical_bytecode_hash, copy_return_bytes_from_guest, ReturnCopyError};
use crate::near_host::{HostChangeSetV1, NearHost, NearHostBackend};

/// Maximum dependency entries one manifest may declare.
pub const MAX_KERNEL_DEPENDENCIES_V1: usize = 64;
/// Basis-point denominator for dependency royalty shares.
pub const ROYALTY_BPS_DENOMINATOR_V1: u16 = 10_000;

/// Capability mask for one kernel invocation (`NearHost` enforces these).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelCapabilitiesV1(u32);

impl KernelCapabilitiesV1 {
    pub const STORAGE_READ: Self = Self(1 << 0);
    pub const STORAGE_WRITE: Self = Self(1 << 1);
    pub const STORAGE_REMOVE: Self = Self(1 << 2);
    pub const READ_CONTEXT: Self = Self(1 << 3);
    pub const EMIT_LOG: Self = Self(1 << 4);
    pub const ALL: Self = Self(0x1F);
    pub const READ_ONLY: Self = Self(1 << 0 | 1 << 3);

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    pub const fn without(self, denied: Self) -> Self {
        Self(self.0 & !denied.0)
    }

    pub const fn intersection(self, mask: Self) -> Self {
        Self(self.0 & mask.0)
    }
}

/// Capability required by a v1 syscall, or `None` for always-available ones.
pub const fn required_capability_v1(id: SyscallId) -> Option<KernelCapabilitiesV1> {
    match id {
        v1::STORAGE_READ => Some(KernelCapabilitiesV1::STORAGE_READ),
        v1::STORAGE_WRITE => Some(KernelCapabilitiesV1::STORAGE_WRITE),
        v1::STORAGE_REMOVE => Some(KernelCapabilitiesV1::STORAGE_REMOVE),
        v1::READ_CONTEXT => Some(KernelCapabilitiesV1::READ_CONTEXT),
        v1::EMIT_LOG => Some(KernelCapabilitiesV1::EMIT_LOG),
        _ => None,
    }
}

/// One dependency pin and its share of the caller fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelDependencyV1 {
    pub code_hash: [u8; 32],
    pub royalty_bps: u16,
}

/// Kernel package manifest (host-side registry form; not a v1 manifest section).
#[derive(Clone, PartialEq, Eq)]
pub struct KernelManifestV1 {
    pub code_hash: [u8; 32],
    pub capabilities: KernelCapabilitiesV1,
    pub dependencies: Vec<KernelDependencyV1>,
    pub designer: AccountIdV1,
    /// Fee units owed per successful call (accounted separately from VM gas).
    pub call_fee: u64,
}

/// Resolved exported entrypoint from a kernel `.rvm` `EXPORTS` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelEntryV1 {
    pub selector_id: u32,
    pub func_idx: u32,
    pub param_count: u32,
    pub is_view: bool,
}

/// Validated installed kernel record.
#[derive(Clone, PartialEq, Eq)]
pub struct KernelRecordV1 {
    pub manifest: KernelManifestV1,
    pub bytecode: Vec<u8>,
    pub entries: Vec<KernelEntryV1>,
}

/// Kernel registry validation / installation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelRegistryErrorV1 {
    HashMismatch,
    InvalidBytecode(ErrorCode),
    InvalidCapabilities,
    EmptyDesigner,
    TooManyDependencies,
    DuplicateDependency,
    DependencyBpsOverflow,
    DependencyZeroShare,
    SelfDependency,
    MissingDependency([u8; 32]),
    DuplicateKernel,
    DependencyCycle,
}

/// Call mode for a kernel entrypoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelCallModeV1 {
    Call,
    Static,
}

/// Kernel execution failure; trapped executions carry gas already spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelCallErrorV1 {
    UnknownKernel,
    BadSelector,
    BadEntryAbi,
    BadInput,
    Load(ErrorCode),
    Trap {
        code: ErrorCode,
        gas_used: Gas,
    },
    StepLimit {
        gas_used: Gas,
    },
    ReturnCopy {
        error: ReturnCopyError,
        gas_used: Gas,
    },
    Registry(KernelRegistryErrorV1),
}

/// One settled designer royalty entry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RoyaltyShareV1 {
    pub designer: AccountIdV1,
    pub amount: u64,
}

/// Deterministic royalty ledger for one kernel call.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RoyaltyLedgerV1 {
    pub shares: Vec<RoyaltyShareV1>,
}

impl RoyaltyLedgerV1 {
    fn add(&mut self, designer: AccountIdV1, amount: u64) {
        if amount == 0 {
            return;
        }
        if let Some(share) = self.shares.iter_mut().find(|s| s.designer == designer) {
            share.amount = share.amount.saturating_add(amount);
        } else {
            self.shares.push(RoyaltyShareV1 { designer, amount });
        }
    }

    pub fn total(&self) -> u64 {
        self.shares
            .iter()
            .map(|s| s.amount)
            .fold(0u64, |acc, x| acc.saturating_add(x))
    }

    pub fn for_designer(&self, designer: AccountIdV1) -> u64 {
        self.shares
            .iter()
            .find(|s| s.designer == designer)
            .map(|s| s.amount)
            .unwrap_or(0)
    }
}

/// Validated in-memory kernel registry (dependency order enforced at install).
#[derive(Default, Clone, PartialEq, Eq)]
pub struct KernelRegistryV1 {
    kernels: Vec<KernelRecordV1>,
}

impl KernelRegistryV1 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.kernels.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kernels.is_empty()
    }

    pub fn get(&self, code_hash: &[u8; 32]) -> Option<&KernelRecordV1> {
        self.kernels
            .iter()
            .find(|record| &record.manifest.code_hash == code_hash)
    }

    /// Install a kernel after validating bytecode, hash, capabilities, and
    /// dependency pins. Dependencies must already exist, which rules out
    /// dependency cycles by construction.
    pub fn install(
        &mut self,
        manifest: KernelManifestV1,
        bytecode: Vec<u8>,
    ) -> Result<(), KernelRegistryErrorV1> {
        let digest =
            canonical_bytecode_hash(&bytecode).map_err(KernelRegistryErrorV1::InvalidBytecode)?;
        if digest != manifest.code_hash {
            return Err(KernelRegistryErrorV1::HashMismatch);
        }
        if KernelCapabilitiesV1::from_bits(manifest.capabilities.bits()).is_none() {
            return Err(KernelRegistryErrorV1::InvalidCapabilities);
        }
        if manifest.designer == AccountIdV1::empty() {
            return Err(KernelRegistryErrorV1::EmptyDesigner);
        }
        if self.get(&manifest.code_hash).is_some() {
            return Err(KernelRegistryErrorV1::DuplicateKernel);
        }
        if manifest.dependencies.len() > MAX_KERNEL_DEPENDENCIES_V1 {
            return Err(KernelRegistryErrorV1::TooManyDependencies);
        }
        let program = validate_bytecode_manifest_free(&bytecode)
            .map_err(KernelRegistryErrorV1::InvalidBytecode)?;
        let entries = program
            .exports
            .iter()
            .map(|entry| {
                let func = program.functions.get(entry.func_idx as usize).ok_or(
                    KernelRegistryErrorV1::InvalidBytecode(ErrorCode::BadFunctionTable),
                )?;
                Ok(KernelEntryV1 {
                    selector_id: entry.selector_id,
                    func_idx: entry.func_idx,
                    param_count: func.param_count,
                    is_view: entry.flags & vm_spec::bytecode::EXPORT_FLAG_VIEW_V1 != 0,
                })
            })
            .collect::<Result<Vec<_>, KernelRegistryErrorV1>>()?;

        let mut total_bps: u32 = 0;
        for (idx, dep) in manifest.dependencies.iter().enumerate() {
            if dep.code_hash == manifest.code_hash {
                return Err(KernelRegistryErrorV1::SelfDependency);
            }
            if dep.royalty_bps == 0 {
                return Err(KernelRegistryErrorV1::DependencyZeroShare);
            }
            if manifest.dependencies[..idx]
                .iter()
                .any(|prev| prev.code_hash == dep.code_hash)
            {
                return Err(KernelRegistryErrorV1::DuplicateDependency);
            }
            if self.get(&dep.code_hash).is_none() {
                return Err(KernelRegistryErrorV1::MissingDependency(dep.code_hash));
            }
            total_bps = total_bps
                .checked_add(u32::from(dep.royalty_bps))
                .ok_or(KernelRegistryErrorV1::DependencyBpsOverflow)?;
            if total_bps > u32::from(ROYALTY_BPS_DENOMINATOR_V1) {
                return Err(KernelRegistryErrorV1::DependencyBpsOverflow);
            }
        }

        self.kernels.push(KernelRecordV1 {
            manifest,
            bytecode,
            entries,
        });
        Ok(())
    }

    /// Settle a call fee across the designer and transitive dependencies.
    /// Shares round down at each edge; dust stays with the root designer.
    pub fn settle_royalties(
        &self,
        code_hash: &[u8; 32],
        call_fee: u64,
    ) -> Result<RoyaltyLedgerV1, KernelRegistryErrorV1> {
        let mut ledger = RoyaltyLedgerV1::default();
        let mut path = Vec::new();
        self.settle_into(code_hash, call_fee, 0, &mut path, &mut ledger)?;
        Ok(ledger)
    }

    fn settle_into(
        &self,
        code_hash: &[u8; 32],
        amount: u64,
        depth: usize,
        path: &mut Vec<[u8; 32]>,
        ledger: &mut RoyaltyLedgerV1,
    ) -> Result<(), KernelRegistryErrorV1> {
        if depth > MAX_KERNEL_DEPENDENCIES_V1 || path.iter().any(|hash| hash == code_hash) {
            return Err(KernelRegistryErrorV1::DependencyCycle);
        }
        let record = self
            .get(code_hash)
            .ok_or(KernelRegistryErrorV1::MissingDependency(*code_hash))?;
        path.push(*code_hash);
        let mut child_total: u64 = 0;
        for dep in &record.manifest.dependencies {
            let share = ((u128::from(amount) * u128::from(dep.royalty_bps))
                / u128::from(ROYALTY_BPS_DENOMINATOR_V1)) as u64;
            child_total = child_total.saturating_add(share);
            self.settle_into(&dep.code_hash, share, depth + 1, path, ledger)?;
        }
        path.pop();
        let residual = amount.saturating_sub(child_total);
        ledger.add(record.manifest.designer, residual);
        Ok(())
    }
}

/// Successful synchronous kernel call with buffered effects.
pub struct KernelCallOutcomeV1 {
    pub code_hash: [u8; 32],
    pub returned: Vec<u8>,
    pub change_set: HostChangeSetV1,
    pub gas_used: Gas,
    pub royalties: RoyaltyLedgerV1,
}

/// Execute one installed kernel synchronously in the caller's receipt.
///
/// The executor owns a fresh `NearHost` for the kernel namespace and returns
/// the buffered change set; no backend storage/log effect applies on failure.
/// Static mode denies every mutating/logging syscall (503) and the manifest
/// capability mask denies un-granted syscalls (603) before charging.
pub fn execute_kernel_v1<B: NearHostBackend>(
    registry: &KernelRegistryV1,
    code_hash: &[u8; 32],
    selector: u32,
    input: &[u8],
    gas_limit: Gas,
    mode: KernelCallModeV1,
    backend: B,
) -> Result<KernelCallOutcomeV1, KernelCallErrorV1> {
    let record = registry
        .get(code_hash)
        .ok_or(KernelCallErrorV1::UnknownKernel)?;
    if input.len() as u64 > MAX_CALL_ARGS_BYTES_V1 {
        return Err(KernelCallErrorV1::BadInput);
    }
    let entry = record
        .entries
        .iter()
        .find(|entry| entry.selector_id == selector)
        .ok_or(KernelCallErrorV1::BadSelector)?;
    if entry.param_count != 2 {
        return Err(KernelCallErrorV1::BadEntryAbi);
    }
    if mode == KernelCallModeV1::Call && entry.is_view {
        return Err(KernelCallErrorV1::BadSelector);
    }
    let mut host = NearHost::new(backend, *code_hash, false);
    host.set_capabilities(record.manifest.capabilities);
    host.set_static_mode(mode == KernelCallModeV1::Static);
    let mut interp = Interpreter::new_with_entry(
        &record.bytecode,
        DEFAULT_MEMORY_SIZE_BYTES_V1,
        gas_limit,
        entry.func_idx,
        input,
    )
    .map_err(|err| KernelCallErrorV1::Load(err.code()))?;
    let outcome = interp.run(&mut host, u64::MAX);
    let gas_used = interp.gas.consumed();
    match outcome {
        Ok(ExitReason::Return(descriptor)) => {
            let returned = copy_return_bytes_from_guest(descriptor, &interp.memory)
                .map_err(|error| KernelCallErrorV1::ReturnCopy { error, gas_used })?;
            let royalties = registry
                .settle_royalties(code_hash, record.manifest.call_fee)
                .map_err(KernelCallErrorV1::Registry)?;
            let change_set = host.take_change_set(&returned);
            Ok(KernelCallOutcomeV1 {
                code_hash: *code_hash,
                returned,
                change_set,
                gas_used,
                royalties,
            })
        }
        Err(RunError::Trap(err)) => Err(KernelCallErrorV1::Trap {
            code: err.code(),
            gas_used,
        }),
        Err(RunError::StepLimit) => Err(KernelCallErrorV1::StepLimit { gas_used }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_interp::abi::HostCode;
    use vm_memory::{LinearMemory, PageRegion};
    use vm_syscalls::SyscallHandler;
    use vm_types::ReadContextV1;

    const LIFECYCLE_RVM: &[u8] = include_bytes!("../tests/fixtures/lifecycle_lowered.rvm");
    const RETURN42_RVM: &[u8] = include_bytes!("../tests/fixtures/return42.rvm");
    const SEL_ECHO_LOG: u32 = 0x1122_3344;
    const SEL_VIEW_WRITE: u32 = 0x5566_7788;

    #[derive(Default)]
    struct TestBackend {
        storage: Vec<(Vec<u8>, Vec<u8>)>,
        logs: Vec<Vec<u8>>,
        returned: Option<Vec<u8>>,
        failed: Option<Vec<u8>>,
    }

    impl NearHostBackend for TestBackend {
        fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
            Ok(Vec::new())
        }
        fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
            Ok(1_000_000_000)
        }
        fn storage_read(
            &mut self,
            key: &[u8],
            _max_len: u64,
        ) -> Result<Option<Vec<u8>>, ErrorCode> {
            Ok(self
                .storage
                .iter()
                .find(|(k, _)| k.as_slice() == key)
                .map(|(_, v)| v.clone()))
        }
        fn storage_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), ErrorCode> {
            if let Some((_, existing)) = self.storage.iter_mut().find(|(k, _)| k.as_slice() == key)
            {
                *existing = value.to_vec();
            } else {
                self.storage.push((key.to_vec(), value.to_vec()));
            }
            Ok(())
        }
        fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
            self.storage.retain(|(k, _)| k.as_slice() != key);
            Ok(())
        }
        fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
            Err(ErrorCode::ContextFault)
        }
        fn log_utf8(&mut self, bytes: &[u8]) {
            self.logs.push(bytes.to_vec());
        }
        fn value_return(&mut self, bytes: &[u8]) {
            self.returned = Some(bytes.to_vec());
        }
        fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode {
            self.failed = Some(bytes.to_vec());
            ErrorCode::UserAbort
        }
    }

    fn designer(name: &[u8]) -> AccountIdV1 {
        AccountIdV1::from_bytes(name).expect("valid test account")
    }

    fn manifest(
        bytecode: &[u8],
        capabilities: KernelCapabilitiesV1,
        dependencies: Vec<KernelDependencyV1>,
        who: AccountIdV1,
        call_fee: u64,
    ) -> KernelManifestV1 {
        KernelManifestV1 {
            code_hash: canonical_bytecode_hash(bytecode).expect("canonical hash"),
            capabilities,
            dependencies,
            designer: who,
            call_fee,
        }
    }

    fn installed_lifecycle() -> KernelRegistryV1 {
        let mut registry = KernelRegistryV1::new();
        let manifest = manifest(
            LIFECYCLE_RVM,
            KernelCapabilitiesV1::ALL,
            Vec::new(),
            designer(b"root.near"),
            1_000,
        );
        registry
            .install(manifest, LIFECYCLE_RVM.to_vec())
            .expect("install kernel");
        registry
    }

    #[test]
    fn capabilities_and_static_mode_gate_syscalls_before_effects() {
        let registry = installed_lifecycle();
        let hash = canonical_bytecode_hash(LIFECYCLE_RVM).expect("hash");

        let mut caps = KernelCapabilitiesV1::ALL;
        caps = caps.without(KernelCapabilitiesV1::EMIT_LOG);
        let mut no_log_registry = KernelRegistryV1::new();
        let no_log_manifest = manifest(LIFECYCLE_RVM, caps, Vec::new(), designer(b"root.near"), 0);
        no_log_registry
            .install(no_log_manifest, LIFECYCLE_RVM.to_vec())
            .expect("install no-log kernel");
        let denied = execute_kernel_v1(
            &no_log_registry,
            &hash,
            SEL_ECHO_LOG,
            b"hello",
            10_000_000,
            KernelCallModeV1::Call,
            TestBackend::default(),
        );
        let denied = match denied {
            Ok(_) => panic!("missing EMIT_LOG capability must fail"),
            Err(error) => error,
        };
        match denied {
            KernelCallErrorV1::Trap { code, gas_used } => {
                assert_eq!(code, ErrorCode::UnsupportedHostOperation);
                assert!(gas_used > 0);
            }
            other => panic!("unexpected error {other:?}"),
        }

        let static_result = execute_kernel_v1(
            &registry,
            &hash,
            SEL_ECHO_LOG,
            b"hello",
            10_000_000,
            KernelCallModeV1::Static,
            TestBackend::default(),
        );
        match static_result {
            Err(KernelCallErrorV1::Trap { code, .. }) => {
                assert_eq!(code, ErrorCode::ReadOnlyMode)
            }
            Err(other) => panic!("unexpected static error {other:?}"),
            Ok(_) => panic!("static call must block log emission"),
        }
    }

    #[test]
    fn synchronous_call_returns_buffered_effect_set_and_royalties() {
        let registry = installed_lifecycle();
        let hash = canonical_bytecode_hash(LIFECYCLE_RVM).expect("hash");
        let outcome = execute_kernel_v1(
            &registry,
            &hash,
            SEL_ECHO_LOG,
            b"hello",
            10_000_000,
            KernelCallModeV1::Call,
            TestBackend::default(),
        )
        .expect("kernel call succeeds");
        assert_eq!(outcome.returned, b"hello");
        assert_eq!(outcome.change_set.logs.len(), 1);
        assert_eq!(outcome.change_set.returned, b"hello");
        assert!(outcome.change_set.logs[0].data.len() >= b"hello".len());
        assert_eq!(outcome.royalties.total(), 1_000);
        assert_eq!(
            outcome.royalties.for_designer(designer(b"root.near")),
            1_000
        );
        assert!(outcome.gas_used > 0);
    }

    #[test]
    fn failed_call_returns_gas_spent_and_no_effects() {
        let registry = installed_lifecycle();
        let hash = canonical_bytecode_hash(LIFECYCLE_RVM).expect("hash");
        let err = execute_kernel_v1(
            &registry,
            &hash,
            SEL_VIEW_WRITE,
            b"hello",
            10_000_000,
            KernelCallModeV1::Static,
            TestBackend::default(),
        );
        let err = match err {
            Ok(_) => panic!("static mutation traps"),
            Err(error) => error,
        };
        match err {
            KernelCallErrorV1::Trap { code, gas_used } => {
                assert_eq!(code, ErrorCode::ReadOnlyMode);
                assert!(gas_used > 0);
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn registry_validates_hashes_dependencies_and_cycles() {
        let root_manifest = manifest(
            RETURN42_RVM,
            KernelCapabilitiesV1::ALL,
            Vec::new(),
            designer(b"root.near"),
            0,
        );
        let root_hash = root_manifest.code_hash;
        let mut registry = KernelRegistryV1::new();
        registry
            .install(root_manifest.clone(), RETURN42_RVM.to_vec())
            .expect("install root");
        assert_eq!(
            registry.install(root_manifest, RETURN42_RVM.to_vec()),
            Err(KernelRegistryErrorV1::DuplicateKernel)
        );
        let self_manifest = manifest(
            LIFECYCLE_RVM,
            KernelCapabilitiesV1::ALL,
            vec![KernelDependencyV1 {
                code_hash: canonical_bytecode_hash(LIFECYCLE_RVM).expect("hash"),
                royalty_bps: 10,
            }],
            designer(b"dep.near"),
            0,
        );
        assert_eq!(
            registry.install(self_manifest, LIFECYCLE_RVM.to_vec()),
            Err(KernelRegistryErrorV1::SelfDependency)
        );
        let missing_dep = manifest(
            LIFECYCLE_RVM,
            KernelCapabilitiesV1::ALL,
            vec![KernelDependencyV1 {
                code_hash: [7u8; 32],
                royalty_bps: 10,
            }],
            designer(b"dep.near"),
            0,
        );
        assert_eq!(
            registry.install(missing_dep, LIFECYCLE_RVM.to_vec()),
            Err(KernelRegistryErrorV1::MissingDependency([7u8; 32]))
        );
        let too_much = manifest(
            LIFECYCLE_RVM,
            KernelCapabilitiesV1::ALL,
            vec![KernelDependencyV1 {
                code_hash: root_hash,
                royalty_bps: 10_001,
            }],
            designer(b"dep.near"),
            0,
        );
        assert_eq!(
            registry.install(too_much, LIFECYCLE_RVM.to_vec()),
            Err(KernelRegistryErrorV1::DependencyBpsOverflow)
        );
        let mut wrong_hash = manifest(
            LIFECYCLE_RVM,
            KernelCapabilitiesV1::ALL,
            Vec::new(),
            designer(b"x.near"),
            0,
        );
        wrong_hash.code_hash[0] ^= 1;
        assert_eq!(
            registry.install(wrong_hash, LIFECYCLE_RVM.to_vec()),
            Err(KernelRegistryErrorV1::HashMismatch)
        );
    }

    #[test]
    fn royalty_settlement_splits_transitively_and_keeps_dust() {
        let root_manifest = manifest(
            RETURN42_RVM,
            KernelCapabilitiesV1::ALL,
            Vec::new(),
            designer(b"base.near"),
            0,
        );
        let root_hash = root_manifest.code_hash;
        let mut registry = KernelRegistryV1::new();
        registry
            .install(root_manifest, RETURN42_RVM.to_vec())
            .expect("install base");
        let dependent = manifest(
            LIFECYCLE_RVM,
            KernelCapabilitiesV1::ALL,
            vec![KernelDependencyV1 {
                code_hash: root_hash,
                royalty_bps: 2_500,
            }],
            designer(b"top.near"),
            1_000,
        );
        let top_hash = dependent.code_hash;
        registry
            .install(dependent, LIFECYCLE_RVM.to_vec())
            .expect("install dependent");
        let ledger = registry.settle_royalties(&top_hash, 1_000).expect("settle");
        assert_eq!(ledger.total(), 1_000);
        assert_eq!(ledger.for_designer(designer(b"top.near")), 750);
        assert_eq!(ledger.for_designer(designer(b"base.near")), 250);
        let odd = registry
            .settle_royalties(&top_hash, 1)
            .expect("settle dust");
        assert_eq!(odd.total(), 1);
        assert_eq!(odd.for_designer(designer(b"top.near")), 1);
        assert_eq!(odd.for_designer(designer(b"base.near")), 0);
    }

    #[test]
    fn host_savepoint_rolls_back_pending_writes_and_logs() {
        let mut host = NearHost::new(TestBackend::default(), [9u8; 32], false);
        let mark = host.savepoint();
        let mut memory = LinearMemory::new(8192);
        memory.set_region(0, 4096, PageRegion::Heap).expect("heap");
        memory.copy_into(0, b"key").expect("key");
        memory.copy_into(8, b"val").expect("val");
        let mut gas = vm_gas::GasMeter::new(1_000_000);
        let schedule = vm_gas::GasSchedule::v1();
        host.ecall(
            v1::STORAGE_WRITE,
            &[0, 3, 8, 3],
            &mut memory,
            &mut gas,
            schedule,
        )
        .expect("write");
        host.ecall(v1::EMIT_LOG, &[0, 0, 8, 3], &mut memory, &mut gas, schedule)
            .expect("log");
        host.rollback_to(mark);
        let after = host.take_change_set(b"after");
        assert!(after.storage_changes.is_empty());
        assert!(after.logs.is_empty());
    }
}
