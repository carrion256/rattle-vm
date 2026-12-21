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
//! proof checking and does not re-run full deploy validation on the hot path —
//! validated bytecode is assumed; `Program::parse` only does the structural
//! parsing needed to execute. Dynamic traps (gas, stack/heap limits, memory
//! faults, arithmetic faults, syscall statuses) are enforced by
//! `vm-exec-core::step`. The host boundary is a `vm_syscalls::SyscallHandler`;
//! this crate owns the fixed region layout, program loading, the entry frame,
//! the step loop, and re-exports [`vm_validate::validate`] as
//! [`validate_bytecode`] so the one-time `__vm_install` path validates with the
//! same parser as deploy tooling (architecture §5, checklist §4).
//!
//! Entry model (`docs/design/CONVENTIONS.md` §14): there is no one wasm export
//! per MIR function; the host adapter resolves a selector id in the container's
//! mandatory `EXPORTS` table (never the manifest's off-chain mirror) and calls
//! [`Interpreter::new_with_entry`] (or [`Interpreter::new`] for function 0) —
//! [`Interpreter::enter`] restarts execution at an arbitrary entry with scalar
//! argument slots placed in its parameter locals.

pub mod abi;

/// Deploy/install-time validation using the canonical `vm-validate` parser
/// (re-exported so `__vm_install` can run it on-chain before storing bytes).
pub use vm_validate::{
    validate as validate_bytecode, validate_manifest_free as validate_bytecode_manifest_free,
    validate_with_limits as validate_bytecode_with_limits,
};

use vm_exec_core::{
    step as core_step, ExitReason, MemoryLayout, Program, StepOutcome, VmError, VmState,
};
use vm_gas::{words32, GasMeter, GasSchedule};
use vm_memory::{LinearMemory, PageRegion};
use vm_spec::limits::{
    ResourceLimits, LOGICAL_PAGE_BYTES_V1, MAX_CALL_ARGS_BYTES_V1, MAX_GUEST_ADDRESSABLE_BYTES_V1,
    NEAR_INITIAL_MEMORY_BYTES_V1, NULL_PAGE_BYTES_V1,
};
use vm_spec::ErrorCode;
use vm_syscalls::SyscallHandler;
use vm_types::{Gas, GuestAddr, Word};

/// Default maximum wasm/guest memory for tests and reference runs (64 MiB:
/// NEAR's normalized initial memory; leaves headroom inside its 128 MiB ceiling
/// for interpreter Vecs, .rvm buffers and the wasm shadow stack).
pub const DEFAULT_MEMORY_SIZE_BYTES_V1: GuestAddr = NEAR_INITIAL_MEMORY_BYTES_V1 as GuestAddr;

/// Terminal failure of [`Interpreter::run`]: a VM trap/fault or the host step
/// bound. The step bound is a harness safety stop, not a guest-visible
/// `ErrorCode` (`docs/design/interpreter.md` §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunError {
    /// VM trap/fault from [`vm_exec_core::step`].
    Trap(VmError),
    /// The host-supplied `max_steps` bound was exhausted before a halt.
    StepLimit,
}

/// Reference interpreter state: VM state + guest memory + gas meter + schedule.
pub struct Interpreter {
    /// VM execution state (current frame, call-frame stack, program metadata).
    pub state: VmState,
    /// Guest linear memory with the fixed regions (`Null`, `ReadOnly`,
    /// `Heap`, `StorageStack`, `Stack`).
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

/// Checked load-time charge for the canonical manifest-free container copy
/// (`bytecode_bytes`) plus `statics_bytes` at `mem_init`, and the entry
/// frame zeroing at `mem_zero_per_32b * words32(frame_bytes)`
/// (`docs/design/gas-v1.md` §3.4). Returns `GasOverflow` (402) on overflow.
pub fn load_mem_init_cost(
    bytecode_bytes: u64,
    statics_bytes: u64,
    frame_bytes: u64,
) -> Result<Gas, ErrorCode> {
    let schedule = GasSchedule::v1();
    let copy_bytes = bytecode_bytes
        .checked_add(statics_bytes)
        .ok_or(ErrorCode::GasOverflow)?;
    let copy_cost = schedule.mem_init_cost(copy_bytes)?;
    let zero_rate = schedule
        .memory("mem_zero_per_32b")
        .ok_or(ErrorCode::GasScheduleMismatch)?;
    let zero_cost = words32(frame_bytes)
        .checked_mul(zero_rate)
        .ok_or(ErrorCode::GasOverflow)?;
    copy_cost
        .checked_add(zero_cost)
        .ok_or(ErrorCode::GasOverflow)
}

/// Round `value` down to a multiple of `page` (0 stays 0).
fn round_down(value: u64, page: u64) -> u64 {
    if page == 0 {
        0
    } else {
        value - (value % page)
    }
}

/// Deterministic fixed region layout (`docs/design/CONVENTIONS.md` §4):
/// `[0, 65536)` is reserved unmapped (`Null`), then `ReadOnly`, `Heap`,
/// `StorageStack` (strict LIFO `WithStorage` blocks), `Stack`. The bytecode
/// container stays in host memory (no guest `Executable` region), so layout
/// addresses are independent of the optional embedded `MANIFEST` and of the
/// container size. ``Heap`` and ``StorageStack`` are disjoint: dynamic guest
/// allocations cannot be rewound by ``FREE_STORAGE``/``RETURN``.
/// `caller_memory_size` is rounded down to a logical-page multiple; all region
/// bases/sizes are page-aligned so no two regions share a 4 KiB page.
/// Returns `(layout, ro_size, heap_size, stack_size)`; `StorageStack` occupies
/// `[layout.heap_limit, layout.stack_base)`.
fn compute_layout(
    bytecode_len: u64,
    readonly_data: u64,
    memory_size: u64,
    limits: ResourceLimits,
) -> Result<(MemoryLayout, u64, u64, u64), ErrorCode> {
    if bytecode_len > limits.max_bytecode_bytes {
        return Err(ErrorCode::MalformedContainer);
    }
    if !limits.layout_fits_for(readonly_data) {
        return Err(ErrorCode::MalformedContainer);
    }
    let page = LOGICAL_PAGE_BYTES_V1;
    let usable = round_down(memory_size, page);
    let ro_size =
        round_up(readonly_data, limits.wasm_page_bytes).ok_or(ErrorCode::MalformedContainer)?;
    let fixed = NULL_PAGE_BYTES_V1
        .checked_add(ro_size)
        .ok_or(ErrorCode::MalformedContainer)?;
    if fixed > usable {
        // The caller-provided memory_size cannot host the fixed regions.
        return Err(ErrorCode::MalformedContainer);
    }
    let remaining = usable.checked_sub(fixed).ok_or(ErrorCode::InternalError)?;
    // Stack gets its cap first (it hosts frames and aggregate locals), then
    // the dedicated StorageStack for WithStorage blocks, then dynamic Heap
    // takes the remainder up to its cap. Each size is rounded down to the
    // logical page so bases stay page-aligned.
    let stack_cap = if limits.max_stack_bytes < remaining {
        limits.max_stack_bytes
    } else {
        remaining
    };
    let stack_size = round_down(stack_cap, page);
    let after_stack = remaining
        .checked_sub(stack_size)
        .ok_or(ErrorCode::InternalError)?;
    let storage_cap = if limits.max_storage_bytes < after_stack {
        limits.max_storage_bytes
    } else {
        after_stack
    };
    let storage_size = round_down(storage_cap, page);
    let after_storage = after_stack
        .checked_sub(storage_size)
        .ok_or(ErrorCode::InternalError)?;
    let heap_cap = if limits.max_heap_bytes < after_storage {
        limits.max_heap_bytes
    } else {
        after_storage
    };
    let heap_size = round_down(heap_cap, page);
    let readonly_base = NULL_PAGE_BYTES_V1;
    let heap_base = readonly_base
        .checked_add(ro_size)
        .ok_or(ErrorCode::InternalError)?;
    let heap_limit = heap_base
        .checked_add(heap_size)
        .ok_or(ErrorCode::InternalError)?;
    let storage_base = heap_limit;
    let storage_limit = storage_base
        .checked_add(storage_size)
        .ok_or(ErrorCode::InternalError)?;
    let stack_base = storage_limit;
    let stack_limit = stack_base
        .checked_add(stack_size)
        .ok_or(ErrorCode::InternalError)?;
    if stack_limit > MAX_GUEST_ADDRESSABLE_BYTES_V1 {
        return Err(ErrorCode::InternalError);
    }
    let layout = MemoryLayout {
        readonly_base: readonly_base as GuestAddr,
        heap_base: heap_base as GuestAddr,
        heap_limit: heap_limit as GuestAddr,
        storage_base: storage_base as GuestAddr,
        storage_limit: storage_limit as GuestAddr,
        stack_base: stack_base as GuestAddr,
        stack_limit: stack_limit as GuestAddr,
    };
    Ok((layout, ro_size, heap_size, stack_size))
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
    /// the six program-table sections (mandatory `EXPORTS` is enforced by
    /// `vm-validate` on the install path), `SUBSET` profile validation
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
        let (layout, ro_size, heap_size, stack_size) = compute_layout(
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
        let canonical_bytecode_bytes = vm_spec::bytecode::canonical_manifest_free_len(bytecode)?;
        let load_cost = load_mem_init_cost(
            canonical_bytecode_bytes,
            statics_bytes,
            u64::from(entry_frame_bytes),
        )?;
        let mut gas = GasMeter::new(gas_limit);
        gas.charge(load_cost)?;

        // Do not expose unused capacity beyond the mapped regions. Page 0
        // `[0, 65536)` stays unmapped so null pointers fault with a 3xx error;
        // the bytecode container stays in host memory, not guest memory.
        let mut memory = LinearMemory::new_with_limits(layout.stack_limit, limits);
        memory.set_region(0, NULL_PAGE_BYTES_V1 as usize, PageRegion::Null)?;
        if heap_size > 0 {
            memory.set_region(layout.heap_base, heap_size as usize, PageRegion::Heap)?;
        }
        let storage_size = layout
            .stack_base
            .checked_sub(layout.heap_limit)
            .ok_or(ErrorCode::InternalError)? as usize;
        if storage_size > 0 {
            memory.set_region(layout.heap_limit, storage_size, PageRegion::StorageStack)?;
        }
        if stack_size > 0 {
            memory.set_region(layout.stack_base, stack_size as usize, PageRegion::Stack)?;
        }
        // Copy statics into ReadOnly while their pages are still default Heap
        // (writable), then mark the region read-only.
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
        if ro_size > 0 {
            memory.set_region(layout.readonly_base, ro_size as usize, PageRegion::ReadOnly)?;
        }

        let state = VmState::new(program, entry_fn, layout)?;
        // Entry frame bytes must start zeroed even when Stack pages are reused
        // across calls (architecture §4/§7). Stack is VM-internal, not
        // guest-addressable, so zeroing uses the internal accessor.
        memory.internal_zero_range(layout.stack_base, u64::from(entry_frame_bytes) as usize)?;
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
        if args.len() != param_count as usize {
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
            let meta = match state.program.type_info(local.ty) {
                Some(t) => t,
                None => return Err(ErrorCode::BadLayout.into()),
            };
            if meta.is_aggregate() || !vm_exec_core::is_canonical_scalar(meta, *arg) {
                return Err(ErrorCode::InvalidOperand.into());
            }
            state.locals[i] = *arg;
        }
        self.memory.reset_for_call();
        self.state = state;
        Ok(())
    }

    /// Enter `fn_index` through the v1 raw-bytes entry ABI
    /// (`docs/design/abi-and-lifecycle.md` §5.2–§5.3): copy `input` verbatim
    /// into a zeroed guest `Heap` slice at `Heap.base`, set the entry
    /// function's two scalar parameter locals to `(ptr, len)`, and advance
    /// `heap_mark` past the input buffer. Returns `(ptr, len)` on success.
    ///
    /// The entry function must have exactly two scalar parameters; aggregate
    /// entry parameters are not decoded by the host. Capacity/arity failures
    /// are reported as `VmError` codes (`HeapOverflow`, `InvalidOperand`).
    pub fn enter_raw_bytes(
        &mut self,
        fn_index: u32,
        input: &[u8],
    ) -> Result<(GuestAddr, u32), VmError> {
        let input_len = input.len() as u64;
        if input_len > MAX_CALL_ARGS_BYTES_V1 || input_len > u32::MAX as u64 {
            return Err(ErrorCode::InvalidOperand.into());
        }
        let layout = self.state.layout;
        let ptr = layout.heap_base;
        let end = u64::from(ptr)
            .checked_add(input_len)
            .ok_or(ErrorCode::BadAddress)?;
        let aligned = end
            .checked_add(7)
            .map(|v| v & !7u64)
            .ok_or(ErrorCode::BadAddress)?;
        if aligned > u64::from(layout.heap_limit) || aligned > u32::MAX as u64 {
            return Err(ErrorCode::HeapOverflow.into());
        }
        let len = input_len as u32;
        self.enter(fn_index, &[u64::from(ptr), u64::from(len)])?;
        self.memory.zero_range(ptr, input.len())?;
        if !input.is_empty() {
            self.memory.copy_into(ptr, input)?;
        }
        self.state.heap_arena.restore(aligned as GuestAddr);
        self.state.heap_mark = aligned as GuestAddr;
        Ok((ptr, len))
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
    /// VM gas): if it is reached without a halt, `RunError::StepLimit` is
    /// returned — the host adapter should size `max_steps` from the outer wasm
    /// gas budget (production hosts use `u64::MAX`; gas bounds real work).
    /// Gas exhaustion inside the VM yields `RunError::Trap(VmError::Gas(OutOfGas))`.
    pub fn run<H: SyscallHandler>(
        &mut self,
        syscalls: &mut H,
        max_steps: u64,
    ) -> Result<ExitReason, RunError> {
        let mut steps: u64 = 0;
        loop {
            if let Some(reason) = self.state.halted {
                return Ok(reason);
            }
            if steps >= max_steps {
                return Err(RunError::StepLimit);
            }
            steps += 1;
            match core_step(
                &mut self.state,
                &mut self.memory,
                syscalls,
                &mut self.gas,
                self.schedule,
            ) {
                Ok(StepOutcome::Continue) => {}
                Ok(StepOutcome::Halted(reason)) => return Ok(reason),
                Err(err) => return Err(RunError::Trap(err)),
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
            max_memory_bytes: NULL_PAGE_BYTES_V1 + 65_536 - 1,
            max_heap_bytes: 0,
            max_stack_bytes: 0,
            max_storage_bytes: 0,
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
            compute_layout(1, 0, NULL_PAGE_BYTES_V1 - 1, limits).unwrap_err(),
            ErrorCode::MalformedContainer
        );
        assert!(compute_layout(1, 0, NULL_PAGE_BYTES_V1, limits).is_ok());
        // Caller memory sizes are rounded down to the 4 KiB logical page and
        // every region base stays page-aligned.
        let full = ResourceLimits::default_limits();
        let odd = NULL_PAGE_BYTES_V1 + 65_536 + 4096 * 3 + 1234;
        let (layout, _ro, _heap, stack) = compute_layout(1, 0, odd, full).unwrap();
        assert_eq!(layout.readonly_base, NULL_PAGE_BYTES_V1 as GuestAddr);
        assert_eq!(layout.readonly_base % 4096, 0);
        assert_eq!(layout.heap_base % 4096, 0);
        assert_eq!(layout.stack_base % 4096, 0);
        assert_eq!(layout.stack_limit % 4096, 0);
        let expected_usable = round_down(odd, 4096);
        assert_eq!(stack, expected_usable - NULL_PAGE_BYTES_V1);
        assert_eq!(u64::from(layout.stack_limit), expected_usable);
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
        build_container_full(const_value, data, None)
    }

    fn build_container_full(const_value: u64, data: &[u8], manifest: Option<&[u8]>) -> Vec<u8> {
        build_container_with_locals(const_value, data, manifest, &[])
    }

    fn build_container_with_locals(
        const_value: u64,
        data: &[u8],
        manifest: Option<&[u8]>,
        locals: &[(u32, u32, u32)],
    ) -> Vec<u8> {
        build_container_with_types(const_value, data, manifest, locals, &[(2, 0, 8, 8)])
    }

    fn build_container_with_types(
        const_value: u64,
        data: &[u8],
        manifest: Option<&[u8]>,
        locals: &[(u32, u32, u32)],
        types_spec: &[(u8, u8, u32, u32)],
    ) -> Vec<u8> {
        let mut functions = Vec::new();
        put_u32(&mut functions, 1); // function_count
        put_u32(&mut functions, 0); // code_offset
        put_u32(&mut functions, 8); // code_len
        put_u32(&mut functions, locals.len() as u32); // param_count
        put_u32(&mut functions, locals.len() as u32); // local_count
        put_u32(
            &mut functions,
            locals.iter().map(|(_, size, _)| *size).sum::<u32>(),
        ); // local_bytes
        put_u32(&mut functions, 0); // temp_bytes
        put_u32(&mut functions, 4); // max_stack
        put_u32(&mut functions, 0); // max_storage_depth
        put_u32(&mut functions, 0); // return_ty
        for (offset, size, ty) in locals.iter() {
            put_u32(&mut functions, *offset);
            put_u32(&mut functions, *size);
            put_u32(&mut functions, *ty);
        }

        let mut types = Vec::new();
        put_u32(&mut types, types_spec.len() as u32);
        for (kind, flags, size, align) in types_spec {
            types.push(*kind);
            types.push(*flags);
            put_u32(&mut types, *size);
            put_u32(&mut types, *align);
        }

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

        // Mandatory EXPORTS table: selector 0 -> function 0, no flags.
        let mut exports = Vec::new();
        put_u32(&mut exports, 1);
        put_u32(&mut exports, 0);
        put_u32(&mut exports, 0);
        put_u32(&mut exports, 0);

        let mut sections: Vec<(u16, &[u8])> = alloc::vec![
            (1, functions.as_slice()),
            (2, types.as_slice()),
            (3, consts.as_slice()),
            (4, statics.as_slice()),
            (5, code.as_slice()),
            (6, subset.as_slice()),
            (7, exports.as_slice()),
        ];
        if let Some(m) = manifest {
            sections.push((8, m));
        }
        let mut out = Vec::new();
        out.extend_from_slice(&[0x52, 0x56, 0x4D, 0x01]); // "RVM\x01"
        put_u16(&mut out, 1); // bytecode_version
        put_u16(&mut out, 1); // abi_version
        out.extend_from_slice(b"rattle-vm-v1");
        out.extend_from_slice(&[0u8; 4]);
        put_u32(&mut out, 0); // flags
        put_u32(&mut out, sections.len() as u32); // section_count

        // Directory entries: tag u16, offset u32, len u32.
        let mut cursor: usize = 28 + 4 + 10 * sections.len();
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

    fn expect_trap(err: RunError) -> VmError {
        match err {
            RunError::Trap(vm_err) => vm_err,
            other => panic!("expected VM trap, got {other:?}"),
        }
    }

    fn expected_load_cost(bytes: &[u8]) -> Gas {
        let program = Program::parse(bytes).expect("parse container");
        let statics_bytes: u64 = program.statics.iter().map(|s| s.bytes.len() as u64).sum();
        let frame_bytes =
            vm_exec_core::frame_bytes_for(program.function(0).expect("entry function")) as u64;
        let canonical = vm_spec::bytecode::canonical_manifest_free_len(bytes)
            .expect("canonical manifest-free length");
        load_mem_init_cost(canonical, statics_bytes, frame_bytes).expect("load cost")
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
        assert_eq!(err2.code(), ErrorCode::MalformedContainer);
    }

    #[test]
    fn out_of_gas_returns_error() {
        let bytes = build_container(1);
        let expected_load = expected_load_cost(&bytes);
        let mut interp = Interpreter::new(&bytes, 131_072, expected_load).expect("load");
        let mut syscalls = TestSyscallHandler::new();
        let err = interp.run(&mut syscalls, 100).expect_err("out of gas");
        assert_eq!(expect_trap(err).code(), ErrorCode::OutOfGas);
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
        let err = exact
            .run(&mut syscalls, 100)
            .expect_err("zero execution budget");
        assert_eq!(expect_trap(err).code(), ErrorCode::OutOfGas);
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
        // 3 copy bytes * mem_init(1) + words32(3) * mem_zero(1) = 4.
        assert_eq!(load_mem_init_cost(1, 2, 3), Ok(4));
        assert_eq!(
            load_mem_init_cost(u64::MAX, 1, 0),
            Err(ErrorCode::GasOverflow)
        );
    }

    #[test]
    fn embedded_manifest_does_not_change_load_charge() {
        let base = build_container(42);
        let with_manifest = build_container_full(42, &[], Some(&[9u8; 64]));
        assert!(with_manifest.len() > base.len());
        let base_cost = expected_load_cost(&base);
        let manifest_cost = expected_load_cost(&with_manifest);
        assert_eq!(manifest_cost, base_cost);
        let interp = Interpreter::new(&with_manifest, 262_144, base_cost + 100).expect("load");
        assert_eq!(interp.gas.consumed(), base_cost);
        assert_eq!(interp.gas_remaining(), 100);
    }

    #[test]
    fn run_reports_step_budget_exhaustion() {
        let bytes = build_container(1);
        let mut interp = Interpreter::new(&bytes, 131_072, 1_000_000).expect("load");
        let mut syscalls = TestSyscallHandler::new();
        // Program needs 2 steps; budget 1 is exhausted before the RETURN step.
        let err = interp.run(&mut syscalls, 1).expect_err("step budget");
        assert_eq!(err, RunError::StepLimit);
    }

    #[test]
    fn gas_bounds_production_run_before_step_limit() {
        // Production callers pass u64::MAX: gas, not the budget, must end the call.
        let bytes = build_container(1);
        let expected_load = expected_load_cost(&bytes);
        let mut interp = Interpreter::new(&bytes, 131_072, expected_load).expect("load");
        let mut syscalls = TestSyscallHandler::new();
        let err = interp
            .run(&mut syscalls, u64::MAX)
            .expect_err("gas must bound the run");
        assert_eq!(expect_trap(err).code(), ErrorCode::OutOfGas);
    }

    #[test]
    fn enter_resets_stack_heap_storage_and_memory_page_state() {
        let bytes = build_container_with_locals(42, &[], None, &[(0, 8, 0), (8, 8, 0)]);
        let mut interp = Interpreter::new(&bytes, 4_194_304, 1_000_000).expect("load");
        let layout = interp.state.layout;
        interp.enter(0, &[1, 2]).expect("first enter");
        let initial_stack_top = interp.state.stack_top;
        let initial_heap_mark = interp.state.heap_mark;
        let initial_frame_base = interp.state.frame_base;

        // Dirty all per-frame and memory state, then re-enter with new args.
        interp
            .memory
            .copy_into(layout.heap_base, b"dirty!")
            .expect("dirty heap");
        interp
            .memory
            .mark_range_warm(layout.heap_base, 6)
            .expect("warm");
        let heap_page = (layout.heap_base as usize / vm_memory::LOGICAL_PAGE_BYTES) as u32;
        interp.memory.mark_dirty(heap_page);
        interp.state.heap_arena.restore(layout.heap_base + 32);
        interp.state.heap_mark = layout.heap_base + 32;
        interp
            .state
            .storage_arena
            .alloc(8, 8)
            .expect("storage push");
        interp.state.storage_marks.push(layout.storage_base);
        interp.state.stack_top = layout.stack_base + 64;
        interp.state.stack.push(0x55);
        interp.state.pc = 7;
        interp.state.halted = Some(ExitReason::Return(9));
        interp.state.frames.push(vm_exec_core::Frame {
            fn_index: 0,
            pc: 7,
            locals: alloc::vec![9],
            stack: alloc::vec![9],
            frame_base: layout.stack_base,
            stack_top: layout.stack_base + 64,
            heap_mark: layout.stack_base,
            storage_mark: (layout.storage_base, 1),
            storage_marks: alloc::vec![layout.storage_base],
        });

        interp.enter(0, &[7, 8]).expect("re-enter");
        assert_eq!(interp.state.pc, 0);
        assert_eq!(interp.state.locals, alloc::vec![7, 8]);
        assert!(interp.state.stack.is_empty());
        assert!(interp.state.frames.is_empty());
        assert!(!interp.state.is_halted());
        assert_eq!(interp.state.frame_base, initial_frame_base);
        assert_eq!(interp.state.stack_top, initial_stack_top);
        assert_eq!(interp.state.heap_mark, initial_heap_mark);
        assert_eq!(interp.state.heap_arena.cursor(), initial_heap_mark);
        assert!(interp.state.storage_marks.is_empty());
        assert_eq!(interp.state.storage_arena.mark(), (layout.storage_base, 0));
        assert_eq!(
            interp.memory.read_bytes(layout.heap_base, 6).expect("read"),
            [0u8; 6]
        );
        assert!(!interp.memory.is_warm(heap_page));
        assert!(!interp.memory.is_dirty(heap_page));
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
    fn enter_rejects_noncanonical_scalar_args() {
        let types = [(2u8, 0u8, 8u32, 8u32), (1, 0, 1, 1), (3, 0, 4, 4)];
        let bool_bytes = build_container_with_types(3, &[], None, &[(0, 1, 1)], &types);
        let mut interp = Interpreter::new(&bool_bytes, 131_072, 1_000_000).expect("bool load");
        interp.enter(0, &[1]).expect("canonical bool");
        assert_eq!(
            interp.enter(0, &[2]).unwrap_err().code(),
            ErrorCode::InvalidOperand
        );
        let ref_bytes = build_container_with_types(3, &[], None, &[(0, 4, 2)], &types);
        let mut interp = Interpreter::new(&ref_bytes, 131_072, 1_000_000).expect("ref load");
        interp
            .enter(0, &[u64::from(u32::MAX)])
            .expect("canonical ref");
        assert_eq!(
            interp
                .enter(0, &[u64::from(u32::MAX) + 1])
                .unwrap_err()
                .code(),
            ErrorCode::InvalidOperand
        );
    }

    #[test]
    fn enter_raw_bytes_copies_input_to_heap_and_sets_params() {
        let bytes = build_container_with_locals(42, &[], None, &[(0, 8, 0), (8, 8, 0)]);
        let mut interp = Interpreter::new(&bytes, 4_194_304, 1_000_000).expect("load");
        let input = b"hello";
        let (ptr, len) = interp.enter_raw_bytes(0, input).expect("raw enter");
        assert_eq!(len, 5);
        assert_eq!(ptr, interp.state.layout.heap_base);
        assert_eq!(interp.memory.slice(ptr, 5).expect("slice"), input);
        assert_eq!(interp.state.locals[0], u64::from(ptr));
        assert_eq!(interp.state.locals[1], 5);
        assert_eq!(interp.state.heap_mark, ptr + 8); // align8(5) = 8
        assert_eq!(interp.state.heap_arena.cursor(), ptr + 8);
        let mut syscalls = TestSyscallHandler::new();
        let reason = interp.run(&mut syscalls, 100).expect("run");
        assert_eq!(reason, ExitReason::Return(42));

        let zero_param = build_container(42);
        let mut interp2 = Interpreter::new(&zero_param, 4_194_304, 1_000_000).expect("load");
        assert_eq!(
            interp2.enter_raw_bytes(0, b"x").unwrap_err().code(),
            ErrorCode::InvalidOperand
        );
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
        assert_eq!(
            interp.memory.read_u8(end - 1),
            Err(ErrorCode::AccessViolation)
        );
        assert_eq!(interp.memory.internal_read_u8(end - 1), Ok(0));
    }

    #[test]
    fn operand_stack_reservation_enforces_frame_boundary() {
        let bytes = build_container(1); // max_stack = 4: 32 logical bytes
                                        // Container layout: unmapped null page (64 KiB), no Executable region.
                                        // Caller memory is rounded down to the 4 KiB logical page, so the
                                        // smallest usable Stack region is one page (4096 bytes).
        let fixed: GuestAddr = NULL_PAGE_BYTES_V1 as GuestAddr;
        for capacity in [0u32, 4095] {
            let err = expect_new_err(Interpreter::new(&bytes, fixed + capacity, 1_000));
            assert_eq!(err.code(), ErrorCode::StackOverflow);
        }
        let interp = Interpreter::new(&bytes, fixed + 4096, 1_000).unwrap();
        assert_eq!(interp.state.layout.stack_base, fixed);
        assert_eq!(interp.state.layout.stack_limit, fixed + 4096);
        assert_eq!(interp.state.stack_top, fixed + 32);
    }

    #[test]
    fn malformed_and_mutated_containers_are_structured_errors() {
        let original = build_container(42);
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for len in 0..original.len() {
            cases.push(original[..len].to_vec());
        }
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2 {
            for offset in 0..original.len() {
                for replacement in [0x00u8, 0xFFu8] {
                    let mut bytes = original.clone();
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    bytes[offset] = replacement ^ ((state >> 32) as u8);
                    cases.push(bytes);
                }
                let mut bytes = original.clone();
                bytes[offset] ^= 1 << (offset % 8);
                cases.push(bytes);
            }
        }
        for bytes in cases {
            if validate_bytecode(&bytes).is_err() {
                continue;
            }
            let mut interp = match Interpreter::new(&bytes, 196_608, 10_000) {
                Ok(interp) => interp,
                Err(err) => {
                    assert_ne!(err.code(), ErrorCode::InternalError);
                    continue;
                }
            };
            let mut syscalls = TestSyscallHandler::new();
            if let Err(err) = interp.run(&mut syscalls, 32) {
                let vm_err = match err {
                    RunError::Trap(err) => err,
                    RunError::StepLimit => continue,
                };
                assert_ne!(vm_err.code(), ErrorCode::InternalError);
            }
        }
    }

    #[test]
    fn statics_copied_to_readonly() {
        assert_eq!(DEFAULT_MEMORY_SIZE_BYTES_V1, 67_108_864);
        let bytes = build_container_with_static(1, &[1, 2, 3]);
        let mut interp = Interpreter::new(&bytes, 196_608, 1_000_000).expect("load");
        assert_eq!(interp.state.layout.stack_limit, 196_608);
        let readonly_base: GuestAddr = NULL_PAGE_BYTES_V1 as GuestAddr;
        assert_eq!(
            interp.memory.slice(readonly_base, 3).unwrap().as_slice(),
            &[1, 2, 3]
        );
        assert_eq!(
            interp.memory.page_region(readonly_base),
            Some(PageRegion::ReadOnly)
        );
        assert_eq!(
            interp.memory.write_u8(readonly_base, 9),
            Err(ErrorCode::AccessViolation)
        );
        assert_eq!(interp.state.layout.readonly_base, readonly_base);
        assert_eq!(interp.memory.len(), 196_608);
        let mut syscalls = TestSyscallHandler::new();
        let _ = interp.run(&mut syscalls, 100).expect("run");
    }
}
