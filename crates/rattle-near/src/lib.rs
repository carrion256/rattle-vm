//! Minimal Phase 0 NEAR wrapper around `vm-interp`.
//!
//! Trusted here: only the ABI boundary and one hand-lowered program. Guest
//! memory, gas and syscall semantics remain `vm-interp`'s responsibility.
//! Exports `rattle_run` and the dedicated `view` smoke method (both `() -> ()`),
//! each returning the 8-byte little-endian scalar via `env.value_return`.
//! `view` uses a pinned view budget and never calls `env::prepaid_gas()`.
//! See `docs/roadmap.md` Phase 0 and `docs/design/abi-and-lifecycle.md` §3,
//! §6.2, §7.4.

#![cfg_attr(all(not(test), target_arch = "wasm32"), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use vm_exec_core::ExitReason;
use vm_interp::Interpreter;
use vm_syscalls::SyscallHandler;
use vm_types::{Gas, SyscallId};

/// Export name for the smoke call; returns 8 little-endian bytes via `env.value_return`.
pub const ENTRY_EXPORT: &str = "rattle_run";

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
extern "C" {
    fn value_return(value_len: u64, value_ptr: u64);
}

/// Pinned VM budget for the dedicated `view` smoke export (never derived from
/// `env::prepaid_gas()`, which panics `ProhibitedInView`; abi-and-lifecycle
/// §3/§6.2/§7.4). Re-pinned per interpreter/protocol release by the full wrapper.
pub const VIEW_VM_BUDGET_V1: Gas = 1_000_000;

/// Checked-in hand-lowered `.rvm` for `PUSH_CONST 0; RETURN` with const 0 = 42.
///
/// Section layout follows `docs/design/bytecode-v1.md` §3/§5; this doubles as
/// the first Phase 0 conformance vector.
const RETURN_42_RVM: &[u8] = include_bytes!("../tests/fixtures/return42.rvm");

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

fn run_hand_lowered_with_budget(budget: Gas) -> Result<u64, &'static str> {
    let mut interp = Interpreter::new(RETURN_42_RVM, 131_072, budget).map_err(|_| "load failed")?;
    let mut host = NoHost;
    let ExitReason::Return(value) = interp.run(&mut host, 100).map_err(|_| "run failed")?;
    Ok(value)
}

/// Run the hand-lowered smoke program and return its returned scalar.
pub fn run_hand_lowered() -> Result<u64, &'static str> {
    run_hand_lowered_with_budget(1_000_000)
}

/// Run the hand-lowered smoke program with the pinned view budget.
pub fn run_hand_lowered_view() -> Result<u64, &'static str> {
    run_hand_lowered_with_budget(VIEW_VM_BUDGET_V1)
}

fn return_word_bytes(word: u64) -> [u8; 8] {
    word.to_le_bytes()
}

#[cfg(target_arch = "wasm32")]
fn finish_word(word: u64) {
    let bytes = return_word_bytes(word);
    unsafe {
        value_return(bytes.len() as u64, bytes.as_ptr() as u64);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn finish_word(word: u64) {
    let _ = return_word_bytes(word);
}

/// NEAR ABI entry: writes the 8 little-endian result bytes via `env.value_return`.
#[no_mangle]
pub extern "C" fn rattle_run() {
    finish_word(run_hand_lowered().unwrap_or(u64::MAX));
}

/// Dedicated view export: fixed `VIEW_VM_BUDGET_V1`, no `prepaid_gas` import.
#[no_mangle]
pub extern "C" fn view() {
    finish_word(run_hand_lowered_view().unwrap_or(u64::MAX));
}

#[cfg(any(test, all(not(test), target_arch = "wasm32")))]
mod freelist;

#[cfg(all(not(test), target_arch = "wasm32"))]
mod wasm_support {
    use crate::freelist::FreeList;
    use core::alloc::{GlobalAlloc, Layout};
    use core::panic::PanicInfo;

    const HEAP_BYTES: usize = 4 * 1024 * 1024;
    const HEAP_ALIGN: usize = 8;
    static mut HEAP: [u8; HEAP_BYTES] = [0; HEAP_BYTES];
    static mut STATE: Option<FreeList> = None;

    struct FreeListAllocator;

    // Single-threaded wasm contract: one sorted free list over a 4 MiB static heap.
    unsafe impl GlobalAlloc for FreeListAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let raw = core::ptr::addr_of_mut!(HEAP) as usize;
            let base = (raw + HEAP_ALIGN - 1) & !(HEAP_ALIGN - 1);
            let end = (raw + HEAP_BYTES) & !(HEAP_ALIGN - 1);
            unsafe {
                let state = &mut *core::ptr::addr_of_mut!(STATE);
                if state.is_none() {
                    *state = Some(FreeList::new(base, end));
                }
                match state.as_mut() {
                    Some(list) => list.alloc(layout.size(), layout.align()),
                    None => core::ptr::null_mut(),
                }
            }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            unsafe {
                let state = &mut *core::ptr::addr_of_mut!(STATE);
                if let Some(list) = state.as_mut() {
                    list.dealloc(ptr);
                }
            }
        }
    }

    #[global_allocator]
    static ALLOCATOR: FreeListAllocator = FreeListAllocator;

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
        assert_eq!(return_word_bytes(42), [42, 0, 0, 0, 0, 0, 0, 0]);
        rattle_run();
    }

    #[test]
    fn view_export_uses_pinned_budget_without_prepaid_gas() {
        assert!(VIEW_VM_BUDGET_V1 > 0);
        assert_eq!(run_hand_lowered_view(), Ok(42));
        assert_eq!(return_word_bytes(42), [42, 0, 0, 0, 0, 0, 0, 0]);
        view();
    }
}
