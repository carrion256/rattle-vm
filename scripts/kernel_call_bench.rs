//! Sandbox only. The lifecycle entry point deliberately lacks a kernel scheduler.
use crate::abi_wire::canonical_bytecode_hash;
use crate::kernels::{
    execute_kernel_v1, KernelCallModeV1, KernelCapabilitiesV1, KernelDependencyV1,
    KernelManifestV1, KernelRegistryV1,
};
use crate::near_host::{NearHostBackend, WasmNearBackend};
use alloc::vec;
use vm_types::AccountIdV1;

#[no_mangle]
pub extern "C" fn bench_kernel_call() {
    let child = include_bytes!("child.rvm");
    let caller = include_bytes!("caller.rvm");
    let child_hash = canonical_bytecode_hash(child).unwrap();
    let root = canonical_bytecode_hash(caller).unwrap();
    let dependency = KernelDependencyV1 {
        code_hash: child_hash,
        royalty_bps: 2500,
    };
    let mut registry = KernelRegistryV1::new();
    for (code_hash, code, dependencies) in [
        (child_hash, child.as_slice(), vec![]),
        (root, caller.as_slice(), vec![dependency]),
    ] {
        let manifest = KernelManifestV1 {
            code_hash,
            capabilities: KernelCapabilitiesV1::ALL,
            dependencies,
            designer: AccountIdV1::from_bytes(b"bench.near").unwrap(),
            call_fee: 100,
        };
        registry.install(manifest, code.to_vec()).unwrap();
    }
    let request = WasmNearBackend.input(44 + 64).unwrap();
    let Ok(result) = execute_kernel_v1(
        &registry,
        &root,
        1,
        &request,
        50_000_000,
        KernelCallModeV1::Call,
        WasmNearBackend,
    ) else {
        WasmNearBackend.fail_utf8(b"kernel execution failed");
        return;
    };
    // Each child logs its input and each resumed parent logs the copied reply.
    let mut report = result.gas_used.to_le_bytes().to_vec();
    report.extend(result.royalties.total().to_le_bytes());
    for log in result.change_set.logs {
        report.extend(log.data);
    }
    WasmNearBackend.value_return(&report);
}
