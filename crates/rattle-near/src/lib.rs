//! Minimal Phase 0 NEAR wrapper around `vm-interp`.
//!
//! Trusted here: only the ABI boundary and one hand-lowered program. Guest
//! memory, gas and syscall semantics remain `vm-interp`'s responsibility.
//! See `docs/roadmap.md` Phase 0 and `docs/design/abi-and-lifecycle.md`.

#![cfg_attr(all(not(test), target_arch = "wasm32"), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec::Vec;
use vm_exec_core::ExitReason;
use vm_interp::Interpreter;
use vm_syscalls::SyscallHandler;
use vm_types::SyscallId;

/// Export name for the smoke call: `rattle_run() -> u64` (little-endian bytes).
pub const ENTRY_EXPORT: &str = "rattle_run";

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Hand-lowered `.rvm` for `PUSH_CONST 0; RETURN` with const 0 = 42.
///
/// Section layout follows `docs/design/bytecode-v1.md` §3/§5; this doubles as
/// the first Phase 0 conformance vector.
pub fn hand_lowered_return_42() -> Vec<u8> {
    let mut functions = Vec::new();
    for v in [1u32, 0, 8, 0, 0, 0, 0, 4, 0, 0] {
        put_u32(&mut functions, v);
    }

    let mut types = Vec::new();
    put_u32(&mut types, 1);
    types.extend_from_slice(&[2, 0]); // Int, unsigned
    put_u32(&mut types, 8);
    put_u32(&mut types, 8);

    let mut consts = Vec::new();
    put_u32(&mut consts, 1);
    put_u32(&mut consts, 0);
    consts.extend_from_slice(&42u64.to_le_bytes());

    let statics = 0u32.to_le_bytes();

    let mut code = Vec::new();
    put_u16(&mut code, 0x0100); // PUSH_CONST
    put_u32(&mut code, 0);
    put_u16(&mut code, 0x0000); // RETURN

    let mut subset = Vec::new();
    for v in [0u32, 32, 65_536, 0] {
        put_u32(&mut subset, v);
    }

    let mut exports = Vec::new();
    for v in [1u32, 0, 0, 0] {
        put_u32(&mut exports, v);
    }

    let sections: [(u16, &[u8]); 7] = [
        (1, &functions),
        (2, &types),
        (3, &consts),
        (4, &statics),
        (5, &code),
        (6, &subset),
        (7, &exports),
    ];

    let mut out = Vec::new();
    out.extend_from_slice(&[0x52, 0x56, 0x4D, 0x01]); // "RVM\x01"
    put_u16(&mut out, 1); // bytecode_version
    put_u16(&mut out, 1); // abi_version
    out.extend_from_slice(b"rattle-vm-v1");
    out.extend_from_slice(&[0u8; 4]);
    put_u32(&mut out, 0); // flags
    put_u32(&mut out, sections.len() as u32);

    let mut cursor: usize = 28 + 4 + 10 * sections.len();
    for (tag, body) in sections {
        cursor = (cursor + 3) & !3;
        put_u16(&mut out, tag);
        put_u32(&mut out, cursor as u32);
        put_u32(&mut out, body.len() as u32);
        cursor += body.len();
    }
    for (_, body) in sections {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(body);
    }
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

struct NoHost;

impl SyscallHandler for NoHost {
    fn ecall(
        &mut self,
        _id: SyscallId,
        _args: &[u64],
        _memory: &mut vm_memory::LinearMemory,
        _gas: &mut vm_gas::GasMeter,
        _schedule: &vm_gas::GasSchedule,
    ) -> Result<u64, vm_spec::ErrorCode> {
        Err(vm_spec::ErrorCode::UnsupportedHostOperation)
    }
}

/// Run the hand-lowered program and return its returned scalar.
pub fn run_hand_lowered() -> Result<u64, &'static str> {
    let bytes = hand_lowered_return_42();
    let mut interp = Interpreter::new(&bytes, 131_072, 1_000_000).map_err(|_| "load failed")?;
    let mut host = NoHost;
    let ExitReason::Return(value) = interp.run(&mut host, 100).map_err(|_| "run failed")?;
    Ok(value)
}

/// ABI entry: returns the result as 8 little-endian bytes (u64 word).
#[no_mangle]
pub extern "C" fn rattle_run() -> u64 {
    run_hand_lowered().unwrap_or(u64::MAX)
}

#[cfg(all(not(test), target_arch = "wasm32"))]
mod wasm_support {
    use core::alloc::{GlobalAlloc, Layout};
    use core::panic::PanicInfo;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const HEAP_BYTES: usize = 4 * 1024 * 1024;
    static mut HEAP: [u8; HEAP_BYTES] = [0; HEAP_BYTES];
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct BumpAllocator;

    // Single-threaded wasm contract; bump allocation, no deallocation.
    unsafe impl GlobalAlloc for BumpAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let base = core::ptr::addr_of_mut!(HEAP) as usize;
            let align = layout.align().max(1);
            let start = NEXT.fetch_add(0, Ordering::Relaxed);
            let aligned = (base + start + align - 1) & !(align - 1);
            let offset = aligned - base;
            let end = offset.checked_add(layout.size()).unwrap_or(usize::MAX);
            if end > HEAP_BYTES {
                return core::ptr::null_mut();
            }
            NEXT.store(end, Ordering::Relaxed);
            aligned as *mut u8
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }

    #[global_allocator]
    static ALLOCATOR: BumpAllocator = BumpAllocator;

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        loop {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hand_lowered_program_returns_42_bytes() {
        assert_eq!(run_hand_lowered(), Ok(42));
        assert_eq!(rattle_run().to_le_bytes(), [42, 0, 0, 0, 0, 0, 0, 0]);
    }
}
