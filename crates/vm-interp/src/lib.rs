#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Reference interpreter for **rattle-vm v1** (`docs/design/interpreter.md`).
//!
//! What is trusted here: the interpreter is the artifact that would run inside
//! the NEAR contract (`docs/design/architecture.md` §5). It performs **no**
//! proof checking and **no** deploy validation — bytecode is assumed validated
//! by `vm-validate`; `Program::parse` only does the structural parsing needed
//! to execute. Dynamic traps (gas, stack/heap limits, memory faults,
//! arithmetic faults, syscall statuses) are enforced by `vm-exec-core::step`.
//! The host boundary is a `vm_syscalls::SyscallHandler`; this crate only owns
//! the fixed region layout, program loading, the entry frame, the step loop,
//! and the host-ABI error definitions in [`abi`] (not yet wired to callers).
//!
//! Entry model (`docs/design/CONVENTIONS.md` §14): there is no one wasm export
//! per MIR function; the host adapter picks an entry index from the manifest's
//! `entry_points` and calls [`Interpreter::new_with_entry`] (or [`Interpreter::new`]
//! for function 0) — [`Interpreter::enter`] restarts execution at an arbitrary
//! entry with scalar argument slots placed in its parameter locals.

pub mod abi;

use vm_exec_core::{
    step as core_step, ExitReason, MemoryLayout, Program, StepOutcome, VmError, VmState,
};
use vm_gas::{GasMeter, GasSchedule};
use vm_memory::{LinearMemory, PageRegion};
use vm_spec::limits::ResourceLimits;
use vm_spec::ErrorCode;
use vm_syscalls::SyscallHandler;
use vm_types::{Gas, GuestAddr, Word};

/// Default maximum wasm/guest memory for tests and reference runs (128 MiB
/// minus nothing: NEAR's max linear memory, `docs/research/near-constraints.md`).
pub const DEFAULT_MEMORY_SIZE_BYTES_V1: GuestAddr = (128 * 1024 * 1024) as GuestAddr;

/// Reference interpreter state: VM state + guest memory + gas meter + schedule.
pub struct Interpreter {
    /// VM execution state (current frame, call-frame stack, program metadata).
    pub state: VmState,
    /// Guest linear memory with the fixed regions (`Executable`, `ReadOnly`,
    /// `Heap`, `Stack`).
    pub memory: LinearMemory,
    /// `gas-v1` meter (abstract cycles).
    pub gas: GasMeter,
    /// The compiled-in `gas-v1` schedule (`GasSchedule::v1()`).
    pub schedule: &'static GasSchedule,
}

/// Round `value` up to a multiple of `page` (0 stays 0).
/// Zero page size and alignment overflow are rejected.
fn round_up(value: u64, page: u64) -> Option<u64> {
    if page == 0 {
        return None;
    }
    let remainder = value % page;
    if remainder == 0 {
        Some(value)
    } else {
        value.checked_add(page - remainder)
    }
}

/// Checked load-time `mem_init` charge for `bytecode_bytes + statics_bytes +
/// frame_bytes` initialized at program load (`docs/design/gas-v1.md` §3.4).
/// Returns `GasOverflow` (402) on checked-add/multiplication overflow.
pub fn load_mem_init_cost(
    bytecode_bytes: u64,
    statics_bytes: u64,
    frame_bytes: u64,
) -> Result<Gas, ErrorCode> {
    let total = bytecode_bytes
        .checked_add(statics_bytes)
        .and_then(|bytes| bytes.checked_add(frame_bytes))
        .ok_or(ErrorCode::GasOverflow)?;
    GasSchedule::v1().mem_init_cost(total)
}

/// Deterministic fixed region layout (`docs/design/CONVENTIONS.md` §4):
/// `Executable` at 0, then `ReadOnly`, `Heap`, `Stack`, each page-aligned
/// (wasm page 64 KiB). Returns `(layout, sizes)` where sizes are used to call
/// `LinearMemory::set_region`.
fn compute_layout(
    bytecode_len: u64,
    readonly_data: u64,
    memory_size: u64,
    limits: ResourceLimits,
) -> Result<(MemoryLayout, u64, u64, u64, u64), ErrorCode> {
    if !limits.layout_fits_for(bytecode_len, readonly_data) {
        return Err(ErrorCode::MalformedContainer);
    }
    let exec_size =
        round_up(bytecode_len, limits.wasm_page_bytes).ok_or(ErrorCode::MalformedContainer)?;
    let ro_size =
        round_up(readonly_data, limits.wasm_page_bytes).ok_or(ErrorCode::MalformedContainer)?;
    let fixed = exec_size
        .checked_add(ro_size)
        .ok_or(ErrorCode::MalformedContainer)?;
    if fixed > memory_size {
        // The caller-provided memory_size cannot host the bytecode image.
        return Err(ErrorCode::InternalError);
    }
    let remaining = memory_size
        .checked_sub(fixed)
        .ok_or(ErrorCode::InternalError)?;
    // Stack gets its cap first (it hosts frames and aggregate locals); heap
    // takes the remainder up to its cap.
    let stack_size = if limits.max_stack_bytes < remaining {
        limits.max_stack_bytes
    } else {
        remaining
    };
    let after_stack = remaining
        .checked_sub(stack_size)
        .ok_or(ErrorCode::InternalError)?;
    let heap_size = if limits.max_heap_bytes < after_stack {
        limits.max_heap_bytes
    } else {
        after_stack
    };
    let readonly_base = exec_size;
    let heap_base = readonly_base
        .checked_add(ro_size)
        .ok_or(ErrorCode::InternalError)?;
    let heap_limit = heap_base
        .checked_add(heap_size)
        .ok_or(ErrorCode::InternalError)?;
    let stack_base = heap_limit;
    let stack_limit = stack_base
        .checked_add(stack_size)
        .ok_or(ErrorCode::InternalError)?;
    if stack_limit > u32::MAX as u64 {
        return Err(ErrorCode::InternalError);
    }
    let layout = MemoryLayout {
        readonly_base: readonly_base as GuestAddr,
        heap_base: heap_base as GuestAddr,
        heap_limit: heap_limit as GuestAddr,
        stack_base: stack_base as GuestAddr,
        stack_limit: stack_limit as GuestAddr,
    };
    Ok((layout, exec_size, ro_size, heap_size, stack_size))
}

impl Interpreter {
    /// Load a `.rvm` container, lay out guest memory and set up the entry
    /// frame for function 0.
    ///
    /// `memory_size` is the total guest linear memory in bytes (at most
    /// `u32::MAX`-bounded; `LinearMemory::new_with_limits` enforces the
    /// `ResourceLimits` caps). Minimal checks performed here (all others are
    /// `vm-validate`'s job at deploy time): container header and canonical
    /// section directory (`vm_spec::bytecode::parse_container`), presence of
    /// the six mandatory sections, `SUBSET` profile validation
    /// (`SubsetInfoV1::parse_valid`), section-body structure and counts against
    /// `ResourceLimits` defaults (`vm_exec_core::Program::parse`), code slices
    /// within `CODE`, local/return type indices in `TYPES`, statics within the
    /// `ReadOnly` region, and function 0 being a valid entry.
    ///
    /// Program load is metered before any guest-memory copy or first
    /// instruction: one checked `mem_init` charge for the bytes initialized at
    /// load (`bytecode_len + statics_bytes + entry_frame_bytes`; `gas-v1` §3.4).
    /// A budget below that charge fails with `OutOfGas` (400) and no
    /// interpreter is returned.
    pub fn new(bytecode: &[u8], memory_size: GuestAddr, gas_limit: Gas) -> Result<Self, VmError> {
        Self::new_with_entry(bytecode, memory_size, gas_limit, 0)
    }

    /// Like [`Interpreter::new`], but starts at entry function `entry_fn`.
    pub fn new_with_entry(
        bytecode: &[u8],
        memory_size: GuestAddr,
        gas_limit: Gas,
        entry_fn: u32,
    ) -> Result<Self, VmError> {
        let program = Program::parse(bytecode)?;
        let entry_function = program
            .function(entry_fn)
            .ok_or(ErrorCode::BadFunctionTable)?;
        let entry_frame_bytes = vm_exec_core::frame_bytes_for(entry_function);
        let limits = ResourceLimits::default();
        let readonly_data = program.statics_data_bytes();
        let (layout, exec_size, ro_size, heap_size, stack_size) = compute_layout(
            bytecode.len() as u64,
            readonly_data,
            memory_size as u64,
            limits,
        )?;
        // Statics must fit the ReadOnly region computed for them.
        for s in &program.statics {
            let end = u64::from(s.offset)
                .checked_add(u64::from(s.size))
                .ok_or(ErrorCode::BadStaticTable)?;
            if end > ro_size {
                return Err(ErrorCode::BadStaticTable.into());
            }
        }

        let mut statics_bytes: u64 = 0;
        for s in &program.statics {
            statics_bytes = statics_bytes
                .checked_add(s.bytes.len() as u64)
                .ok_or(ErrorCode::GasOverflow)?;
        }
        let load_cost = load_mem_init_cost(
            bytecode.len() as u64,
            statics_bytes,
            u64::from(entry_frame_bytes),
        )?;
        let mut gas = GasMeter::new(gas_limit);
        gas.charge(load_cost)?;

        // Do not expose unused capacity beyond the four mapped regions.
        let mut memory = LinearMemory::new_with_limits(layout.stack_limit, limits);
        memory.copy_into(0, bytecode)?;
        memory.set_region(0, exec_size as usize, PageRegion::Executable)?;
        if heap_size > 0 {
            memory.set_region(layout.heap_base, heap_size as usize, PageRegion::Heap)?;
        }
        if stack_size > 0 {
            memory.set_region(layout.stack_base, stack_size as usize, PageRegion::Stack)?;
        }
        // Copy statics into ReadOnly (`docs/design/bytecode-v1.md` §3.6).
        for s in &program.statics {
            if s.size > 0 && !s.bytes.is_empty() {
                let addr = layout
                    .readonly_base
                    .checked_add(s.offset)
                    .ok_or(ErrorCode::BadAddress)?;
                memory
                    .copy_into(addr, &s.bytes)
                    .map_err(|_| ErrorCode::BadStaticTable)?;
            }
        }

        // Initializers must be copied while these pages are still writable.
        if ro_size > 0 {
            memory.set_region(layout.readonly_base, ro_size as usize, PageRegion::ReadOnly)?;
        }

        let state = VmState::new(program, entry_fn, layout)?;
        Ok(Self {
            state,
            memory,
            gas,
            schedule: GasSchedule::v1(),
        })
    }

    /// Restart execution at `fn_index` with scalar argument slots placed in
    /// the parameter locals `0..args.len()-1` (the entry ABI is host-adapter
    /// territory; this helper exists for conformance and host marshalling).
    ///
    /// Requires `args.len() == function.param_count` and every parameter local
    /// to be scalar/Unit (aggregate arguments are passed as their guest
    /// address in a scalar `Ref`/`u32` local; aggregate locals themselves are
    /// not supported as entry parameters here). Resets the operand stack, the
    /// call-frame stack and the stack-region bump pointer.
    pub fn enter(&mut self, fn_index: u32, args: &[Word]) -> Result<(), VmError> {
        let program = self.state.program.clone();
        let param_count = match program.function(fn_index) {
            Some(f) => f.param_count,
            None => return Err(ErrorCode::BadFunctionTable.into()),
        };
        if args.len() as u32 != param_count {
            return Err(ErrorCode::InvalidOperand.into());
        }
        let layout = self.state.layout;
        let mut state = VmState::new(program, fn_index, layout)?;
        for (i, arg) in args.iter().enumerate() {
            let local = match state
                .program
                .function(fn_index)
                .and_then(|f| f.locals.get(i))
            {
                Some(l) => *l,
                None => return Err(ErrorCode::InvalidOperand.into()),
            };
            let is_agg = match state.program.type_info(local.ty) {
                Some(t) => t.is_aggregate(),
                None => return Err(ErrorCode::BadLayout.into()),
            };
            if is_agg {
                return Err(ErrorCode::InvalidOperand.into());
            }
            state.locals[i] = *arg;
        }
        self.state = state;
        Ok(())
    }

    /// Execute one VM instruction. `Ok(())` on `Continue` or on a clean halt
    /// (check `self.state.is_halted()` / use [`Interpreter::run`] to observe
    /// the return value); traps return `Err(VmError)`.
    pub fn step<H: SyscallHandler>(&mut self, syscalls: &mut H) -> Result<(), VmError> {
        match core_step(
            &mut self.state,
            &mut self.memory,
            syscalls,
            &mut self.gas,
            self.schedule,
        )? {
            StepOutcome::Continue => Ok(()),
            StepOutcome::Halted(_) => Ok(()),
        }
    }

    /// Run until the entry function returns or a trap/fault occurs.
    ///
    /// `max_steps` is a host-side safety bound on instructions executed (not
    /// VM gas): if it is reached without a halt, `ErrorCode::InternalError`
    /// (602) is returned — the host adapter should size `max_steps` from the
    /// outer wasm gas budget. Gas exhaustion inside the VM yields
    /// `ErrorCode::OutOfGas` (400) from the step itself.
    pub fn run<H: SyscallHandler>(
        &mut self,
        syscalls: &mut H,
        max_steps: u64,
    ) -> Result<ExitReason, VmError> {
        let mut steps: u64 = 0;
        loop {
            if let Some(reason) = self.state.halted {
                return Ok(reason);
            }
            if steps >= max_steps {
                return Err(ErrorCode::InternalError.into());
            }
            steps += 1;
            match core_step(
                &mut self.state,
                &mut self.memory,
                syscalls,
                &mut self.gas,
                self.schedule,
            )? {
                StepOutcome::Continue => {}
                StepOutcome::Halted(reason) => return Ok(reason),
            }
        }
    }

    /// Remaining VM gas (`gas-v1` abstract cycles).
    pub fn gas_remaining(&self) -> Gas {
        self.gas.remaining()
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    extern crate std;

    use super::*;
    use alloc::vec::Vec;
    use vm_syscalls::TestSyscallHandler;

    #[test]
    fn layout_rejects_full_capacity_and_alignment_overflow() {
        let limits = ResourceLimits {
            max_memory_bytes: 65_536,
            max_heap_bytes: 0,
            max_stack_bytes: 0,
            ..ResourceLimits::default_limits()
        };
        assert_eq!(
            compute_layout(1, 1, 131_072, limits).unwrap_err(),
            ErrorCode::MalformedContainer
        );
        assert_eq!(
            compute_layout(u64::MAX, 0, 131_072, limits).unwrap_err(),
            ErrorCode::MalformedContainer
        );
        assert_eq!(round_up(u64::MAX, 65_536), None);
        assert_eq!(round_up(0, 65_536), Some(0));
        assert_eq!(round_up(0, 0), None);
        assert_eq!(
            compute_layout(1, 0, 65_535, limits).unwrap_err(),
            ErrorCode::InternalError
        );
        assert!(compute_layout(1, 0, 65_536, limits).is_ok());
    }

    fn put_u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    /// Build a canonical v1 container whose function 0 is
    /// `PUSH_CONST 0; RETURN` (const 0 = 42, return type `Int` u64).
    fn build_container(const_value: u64) -> Vec<u8> {
        build_container_with_static(const_value, &[])
    }

    fn build_container_with_static(const_value: u64, data: &[u8]) -> Vec<u8> {
        let mut functions = Vec::new();
        put_u32(&mut functions, 1); // function_count
        put_u32(&mut functions, 0); // code_offset
        put_u32(&mut functions, 8); // code_len
        put_u32(&mut functions, 0); // param_count
        put_u32(&mut functions, 0); // local_count
        put_u32(&mut functions, 0); // local_bytes
        put_u32(&mut functions, 0); // temp_bytes
        put_u32(&mut functions, 4); // max_stack
        put_u32(&mut functions, 0); // max_storage_depth
        put_u32(&mut functions, 0); // return_ty

        let mut types = Vec::new();
        put_u32(&mut types, 1); // type_count
        types.push(2u8); // TypeKind::Int
        types.push(0u8); // flags: unsigned
        put_u32(&mut types, 8); // size
        put_u32(&mut types, 8); // align

        let mut consts = Vec::new();
        put_u32(&mut consts, 1); // const_count
        put_u32(&mut consts, 0); // ty
        put_u64(&mut consts, const_value);

        let mut statics = Vec::new();
        put_u32(&mut statics, u32::from(!data.is_empty()));
        if !data.is_empty() {
            put_u32(&mut statics, 1); // align
            put_u32(&mut statics, 0); // offset
            put_u32(&mut statics, data.len() as u32);
            statics.extend_from_slice(data);
        }

        let mut code = Vec::new();
        put_u16(&mut code, 0x0100); // PUSH_CONST
        put_u32(&mut code, 0);
        put_u16(&mut code, 0x0000); // RETURN

        let mut subset = Vec::new();
        put_u32(&mut subset, 0);
        put_u32(&mut subset, 32);
        put_u32(&mut subset, 65_536);
        put_u32(&mut subset, 0);

        let sections: [(u16, &[u8]); 6] = [
            (1, functions.as_slice()),
            (2, types.as_slice()),
            (3, consts.as_slice()),
            (4, statics.as_slice()),
            (5, code.as_slice()),
            (6, subset.as_slice()),
        ];
        let mut out = Vec::new();
        out.extend_from_slice(&[0x52, 0x56, 0x4D, 0x01]); // "RVM\x01"
        put_u16(&mut out, 1); // bytecode_version
        put_u16(&mut out, 1); // abi_version
        out.extend_from_slice(b"rattle-vm-v1");
        out.extend_from_slice(&[0u8; 4]);
        put_u32(&mut out, 0); // flags
        put_u32(&mut out, 6); // section_count

        // Directory entries: tag u16, offset u32, len u32.
        let mut cursor: usize = 28 + 4 + 6 * 10; // 92, already 4-aligned
        let mut table: Vec<(u16, u32, u32)> = Vec::new();
        for (tag, body) in sections.iter() {
            cursor = (cursor + 3) & !3usize;
            table.push((*tag, cursor as u32, body.len() as u32));
            cursor += body.len();
        }
        for (tag, offset, len) in &table {
            put_u16(&mut out, *tag);
            put_u32(&mut out, *offset);
            put_u32(&mut out, *len);
        }
        for (i, entry) in sections.iter().enumerate() {
            let target = table[i].1 as usize;
            while out.len() < target {
                out.push(0);
            }
            out.extend_from_slice(entry.1);
        }
        out
    }

    fn expect_new_err(result: Result<Interpreter, VmError>) -> VmError {
        match result {
            Ok(_) => panic!("expected Interpreter::new to fail"),
            Err(err) => err,
        }
    }

    fn expected_load_cost(bytes: &[u8]) -> Gas {
        let program = Program::parse(bytes).expect("parse container");
        let statics_bytes: u64 = program
            .statics
            .iter()
            .map(|s| s.bytes.len() as u64)
            .sum();
        let frame_bytes = vm_exec_core::frame_bytes_for(
            program.function(0).expect("entry function"),
        ) as u64;
        load_mem_init_cost(bytes.len() as u64, statics_bytes, frame_bytes).expect("load cost")
    }

    #[test]
    fn runs_push_const_return() {
        let bytes = build_container(42);
        let mut interp = Interpreter::new(&bytes, 131_072, 1_000_000).expect("load");
        let mut syscalls = TestSyscallHandler::new();
        let reason = interp.run(&mut syscalls, 100).expect("run");
        assert_eq!(reason, ExitReason::Return(42));
        assert!(interp.state.is_halted());
        assert_eq!(syscalls.calls, 0);
        assert!(interp.gas_remaining() < 1_000_000);
        // A halted interpreter returns the same reason without charging gas.
        let before = interp.gas_remaining();
        let again = interp.run(&mut syscalls, 100).expect("halted run");
        assert_eq!(again, ExitReason::Return(42));
        assert_eq!(interp.gas_remaining(), before);
    }

    #[test]
    fn step_surface_advances_and_halts() {
        let bytes = build_container(7);
        let mut interp = Interpreter::new(&bytes, 131_072, 1_000_000).expect("load");
        let mut syscalls = TestSyscallHandler::new();
        interp.step(&mut syscalls).expect("step 1");
        assert!(!interp.state.is_halted());
        interp.step(&mut syscalls).expect("step 2");
        assert!(interp.state.is_halted());
        assert_eq!(interp.state.halted, Some(ExitReason::Return(7)));
    }

    #[test]
    fn rejects_bad_header_and_small_memory() {
        let mut bytes = build_container(1);
        bytes[0] = 0; // break magic
        let err = expect_new_err(Interpreter::new(&bytes, 131_072, 1_000));
        assert_eq!(err.code(), ErrorCode::BadMagic);

        let good = build_container(1);
        let err2 = expect_new_err(Interpreter::new(&good, 1024, 1_000));
        assert_eq!(err2.code(), ErrorCode::InternalError);
    }

    #[test]
    fn out_of_gas_returns_error() {
        let bytes = build_container(1);
        let expected_load = expected_load_cost(&bytes);
        let mut interp = Interpreter::new(&bytes, 131_072, expected_load).expect("load");
        let mut syscalls = TestSyscallHandler::new();
        let err = interp.run(&mut syscalls, 100).expect_err("out of gas");
        assert_eq!(err.code(), ErrorCode::OutOfGas);
    }

    #[test]
    fn load_charges_mem_init_before_first_instruction() {
        let bytes = build_container(42);
        let expected_load = expected_load_cost(&bytes);
        assert!(expected_load > 0);
        let mut interp = Interpreter::new(&bytes, 131_072, expected_load + 100).expect("load");
        assert_eq!(interp.gas.consumed(), expected_load);
        assert_eq!(interp.gas_remaining(), 100);
        let mut syscalls = TestSyscallHandler::new();
        let reason = interp.run(&mut syscalls, 100).expect("run");
        assert_eq!(reason, ExitReason::Return(42));
        // PUSH_CONST (base 1 + 6 bytes) + RETURN (base 5 + 2 bytes) = 14.
        assert_eq!(interp.gas_remaining(), 86);
    }

    #[test]
    fn load_mem_init_boundary_is_exact() {
        let bytes = build_container(1);
        let expected_load = expected_load_cost(&bytes);
        let mut exact = Interpreter::new(&bytes, 131_072, expected_load).expect("exact load");
        assert_eq!(exact.gas.consumed(), expected_load);
        assert_eq!(exact.gas_remaining(), 0);
        let mut syscalls = TestSyscallHandler::new();
        let err = exact.run(&mut syscalls, 100).expect_err("zero execution budget");
        assert_eq!(err.code(), ErrorCode::OutOfGas);
        assert_eq!(exact.gas_remaining(), 0);
        let short = expect_new_err(Interpreter::new(&bytes, 131_072, expected_load - 1));
        assert_eq!(short.code(), ErrorCode::OutOfGas);
    }

    #[test]
    fn load_charges_statics_and_entry_frame_bytes() {
        let plain = build_container(1);
        let with_static = build_container_with_static(1, &[1, 2, 3]);
        let plain_cost = expected_load_cost(&plain);
        let static_cost = expected_load_cost(&with_static);
        let added_bytes = (with_static.len() - plain.len()) as u64 + 3;
        let rate = GasSchedule::v1().memory("mem_init").expect("mem_init rate");
        assert_eq!(static_cost, plain_cost + added_bytes * rate);
    }

    #[test]
    fn load_mem_init_pricing_is_checked() {
        assert_eq!(load_mem_init_cost(1, 2, 3), Ok(6));
        assert_eq!(
            load_mem_init_cost(u64::MAX, 1, 0),
            Err(ErrorCode::GasOverflow)
        );
    }

    #[test]
    fn run_reports_step_budget_exhaustion() {
        let bytes = build_container(1);
        let mut interp = Interpreter::new(&bytes, 131_072, 1_000_000).expect("load");
        let mut syscalls = TestSyscallHandler::new();
        // Program needs 2 steps; budget 1 is exhausted before the RETURN step.
        let err = interp.run(&mut syscalls, 1).expect_err("step budget");
        assert_eq!(err.code(), ErrorCode::InternalError);
    }

    #[test]
    fn enter_restarts_entry_with_scalar_args() {
        let bytes = build_container(3);
        let mut interp = Interpreter::new(&bytes, 131_072, 1_000_000).expect("load");
        let mut syscalls = TestSyscallHandler::new();
        let _ = interp.run(&mut syscalls, 100).expect("run");
        assert!(interp.state.is_halted());
        // Function 0 has zero params; re-entering with zero args restarts it.
        interp.enter(0, &[]).expect("enter");
        assert!(!interp.state.is_halted());
        let reason = interp.run(&mut syscalls, 100).expect("rerun");
        assert_eq!(reason, ExitReason::Return(3));
        // Wrong arity is rejected.
        assert!(interp.enter(0, &[1, 2]).is_err());
        assert!(interp.enter(9, &[]).is_err());
    }

    #[test]
    fn unmapped_tail_is_inaccessible() {
        let bytes = build_container(1);
        let mut interp = Interpreter::new(&bytes, DEFAULT_MEMORY_SIZE_BYTES_V1, 1_000).unwrap();
        let end = interp.state.layout.stack_limit;
        assert!(end < DEFAULT_MEMORY_SIZE_BYTES_V1);
        assert_eq!(interp.memory.len(), end as usize);
        assert_eq!(interp.memory.read_u8(end), Err(ErrorCode::OutOfRegion));
        assert_eq!(interp.memory.write_u8(end, 1), Err(ErrorCode::OutOfRegion));
        assert_eq!(interp.memory.read_u8(end - 1), Ok(0));
    }

    #[test]
    fn operand_stack_reservation_enforces_frame_boundary() {
        let bytes = build_container(1); // max_stack = 4: 32 logical bytes
        for capacity in [0, 31] {
            let err = expect_new_err(Interpreter::new(&bytes, 65_536 + capacity, 1_000));
            assert_eq!(err.code(), ErrorCode::StackOverflow);
        }
        let interp = Interpreter::new(&bytes, 65_536 + 32, 1_000).unwrap();
        assert_eq!(interp.state.stack_top, interp.state.layout.stack_limit);
    }

    #[test]
    fn statics_copied_to_readonly() {
        assert_eq!(DEFAULT_MEMORY_SIZE_BYTES_V1, 134_217_728);
        let bytes = build_container_with_static(1, &[1, 2, 3]);
        let mut interp = Interpreter::new(&bytes, 196_608, 1_000_000).expect("load");
        assert_eq!(interp.state.layout.stack_limit, 196_608);
        assert_eq!(interp.memory.slice(65_536, 3).unwrap(), &[1, 2, 3]);
        assert_eq!(
            interp.memory.page_region(65_536),
            Some(PageRegion::ReadOnly)
        );
        assert_eq!(
            interp.memory.write_u8(65_536, 9),
            Err(ErrorCode::AccessViolation)
        );
        assert_eq!(interp.state.layout.readonly_base, 65_536);
        assert_eq!(interp.memory.len(), 196_608);
        let mut syscalls = TestSyscallHandler::new();
        let _ = interp.run(&mut syscalls, 100).expect("run");
    }
}
