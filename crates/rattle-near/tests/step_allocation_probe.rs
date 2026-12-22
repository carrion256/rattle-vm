//! Counting-allocator probe for interpreter load/warm-up and per-step allocations.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use vm_interp::Interpreter;
use vm_syscalls::{TestSyscallHandler, TestSyscallMode};
use vm_types::Gas;

struct CountingAllocator;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static REALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static REALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::SeqCst);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::SeqCst);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_CALLS.fetch_add(1, Ordering::SeqCst);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        REALLOC_CALLS.fetch_add(1, Ordering::SeqCst);
        REALLOC_BYTES.fetch_add(new_size, Ordering::SeqCst);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

#[derive(Clone, Copy, Debug)]
struct AllocSnapshot {
    alloc_calls: usize,
    alloc_bytes: usize,
    realloc_calls: usize,
    realloc_bytes: usize,
}

fn reset() {
    ALLOC_CALLS.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    REALLOC_CALLS.store(0, Ordering::SeqCst);
    REALLOC_BYTES.store(0, Ordering::SeqCst);
}

fn snapshot() -> AllocSnapshot {
    AllocSnapshot {
        alloc_calls: ALLOC_CALLS.load(Ordering::SeqCst),
        alloc_bytes: ALLOC_BYTES.load(Ordering::SeqCst),
        realloc_calls: REALLOC_CALLS.load(Ordering::SeqCst),
        realloc_bytes: REALLOC_BYTES.load(Ordering::SeqCst),
    }
}

fn measure(name: &str, bytes: &[u8], memory_size: u32, budget: Gas) {
    reset();
    let before_new = snapshot();
    let mut interp = Interpreter::new(bytes, memory_size, budget).expect("fixture loads");
    let after_new = snapshot();
    let load_gas = budget - interp.gas_remaining();

    let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
    let after_host = snapshot();
    reset();

    let mut steps = 0u64;
    let mut steps_with_alloc = 0u64;
    let mut max_step_alloc_calls = 0u64;
    let mut step_alloc_calls = 0u64;
    let mut step_alloc_bytes = 0u64;
    let mut trap_code = None;

    while interp.state.halted.is_none() {
        let before_step = snapshot();
        let result = interp.step(&mut host);
        let after_step = snapshot();
        let alloc_calls = (after_step.alloc_calls - before_step.alloc_calls) as u64;
        let alloc_bytes = (after_step.alloc_bytes - before_step.alloc_bytes
            + after_step.realloc_bytes - before_step.realloc_bytes) as u64;
        steps += 1;
        step_alloc_calls += alloc_calls;
        step_alloc_bytes += alloc_bytes;
        if alloc_calls > 0 || alloc_bytes > 0 {
            steps_with_alloc += 1;
            max_step_alloc_calls = max_step_alloc_calls.max(alloc_calls);
        }
        if let Err(err) = result {
            trap_code = Some(err.code().as_u32());
            break;
        }
    }

    let load_alloc_calls = (after_new.alloc_calls - before_new.alloc_calls) as u64;
    let load_alloc_bytes = (after_new.alloc_bytes - before_new.alloc_bytes
        + after_new.realloc_bytes - before_new.realloc_bytes) as u64;
    let host_alloc_calls = (after_host.alloc_calls - after_new.alloc_calls) as u64;
    let host_alloc_bytes = (after_host.alloc_bytes - after_new.alloc_bytes
        + after_host.realloc_bytes - after_new.realloc_bytes) as u64;
    let load_realloc_calls = (after_new.realloc_calls - before_new.realloc_calls) as u64;
    let total_gas = interp.gas_remaining();
    let consumed = budget - total_gas;

    println!(
        "alloc-probe fixture={name} memory_size={memory_size} budget={budget} steps={steps} trap={trap_code:?} load_gas={load_gas} exec_gas={} total_gas_consumed={consumed} load_alloc_calls={load_alloc_calls} load_alloc_bytes={load_alloc_bytes} load_realloc_calls={load_realloc_calls} host_setup_alloc_calls={host_alloc_calls} host_setup_alloc_bytes={host_alloc_bytes} step_alloc_calls={step_alloc_calls} step_alloc_bytes={step_alloc_bytes} steps_with_alloc={steps_with_alloc} max_step_alloc_calls={max_step_alloc_calls}",
        consumed.saturating_sub(load_gas)
    );

    assert!(steps > 0, "fixture must execute VM steps");
    assert_eq!(trap_code, None, "fixture must halt normally");
    assert_eq!(steps_with_alloc, 0, "per-step path must be allocation-free");
}

#[test]
fn measure_step_decode_allocations_and_warmup() {
    measure("return42", include_bytes!("fixtures/return42.rvm"), 131_072, 1_000_000);
    measure("empty_loop", include_bytes!("fixtures/gas/empty_loop.rvm"), 131_072, 2_000_000);
}
