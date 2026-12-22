//! VM execution state, explicit call-frame stack and error type.
//!
//! Design: `docs/design/interpreter.md` §State; stack/frame layout:
//! `docs/design/bytecode-v1.md` §4; Q9 in `docs/open-questions.md` (guest
//! calls never use wasm recursion). The current frame's `pc`, `locals` and
//! operand `stack` live directly on `VmState`; suspended caller frames live in
//! the explicit `frames: Vec<FrameRecord>` slab-backed stack. `FrameRecord`s hold no wasm call state,
//! so guest call depth is bounded by `ResourceLimits::max_frames` and the
//! `Stack` region, never by the 8 KiB wasm operand stack
//! (`docs/research/near-constraints.md`).

use alloc::vec::Vec;

use vm_memory::{BumpArena, ShadowStackArena};
use vm_spec::ErrorCode;
use vm_types::{GuestAddr, Word};

use crate::program::{FunctionInfo, Program};

/// Errors from decoding/execution. Always carries a `vm_spec::ErrorCode`.
///
/// `code()` returns the numeric `ErrorCode`; `Display` prints a short
/// label plus the stable code name and number (allocation-free).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    /// Trap or abort (`2xx`), e.g. `UserAbort` 204, `StackOverflow` 200,
    /// `Overflow` 207.
    Trap(ErrorCode),
    /// Guest memory fault (`3xx`), e.g. `OutOfRegion` 300.
    Memory(ErrorCode),
    /// Gas fault (`4xx`), e.g. `OutOfGas` 400.
    Gas(ErrorCode),
    /// Syscall/host fault (`4xx`/`5xx`/`6xx`), e.g. `IllegalSyscall` 500 or gas 400.
    Syscall(ErrorCode),
    /// Decode/validation-level fault (`1xx`), e.g. `BadOpcode` 107,
    /// `BadCode` 116.
    Decode(ErrorCode),
}

impl VmError {
    /// Classify an `ErrorCode` into the matching `VmError` variant by its
    /// hundred-range (`docs/design/CONVENTIONS.md` §8).
    pub const fn from_code(code: ErrorCode) -> Self {
        let n = code.as_u32();
        if n >= 100 && n < 200 {
            VmError::Decode(code)
        } else if n >= 200 && n < 300 {
            VmError::Trap(code)
        } else if n >= 300 && n < 400 {
            VmError::Memory(code)
        } else if n >= 400 && n < 500 {
            VmError::Gas(code)
        } else if n >= 500 && n < 700 {
            VmError::Syscall(code)
        } else {
            // `Ok` (0) is never an error; callers that pass it get a
            // deterministic trap classification rather than a panic.
            VmError::Trap(code)
        }
    }

    /// The underlying numeric status code.
    pub const fn code(&self) -> ErrorCode {
        match self {
            VmError::Trap(c) => *c,
            VmError::Memory(c) => *c,
            VmError::Gas(c) => *c,
            VmError::Syscall(c) => *c,
            VmError::Decode(c) => *c,
        }
    }

    /// True for trap/abort codes (`2xx`).
    pub const fn is_trap(&self) -> bool {
        matches!(self, VmError::Trap(_))
    }
}

impl From<ErrorCode> for VmError {
    fn from(code: ErrorCode) -> Self {
        VmError::from_code(code)
    }
}

impl core::fmt::Display for VmError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let label = match self {
            VmError::Trap(_) => "trap",
            VmError::Memory(_) => "memory fault",
            VmError::Gas(_) => "gas fault",
            VmError::Syscall(_) => "syscall fault",
            VmError::Decode(_) => "decode error",
        };
        let code = self.code();
        write!(f, "vm {}: {} ({})", label, code.name(), code.as_u32())
    }
}

/// Guest address bounds of the fixed linear-memory regions
/// (`docs/design/CONVENTIONS.md` §4: `Null`, `ReadOnly`, `Heap`,
/// `StorageStack`, `Stack`, page-aligned). Values are byte addresses; all
/// `*_limit` fields are exclusive ends. `Heap` and `StorageStack` are disjoint:
/// frame `heap_mark` restores only dynamic Heap allocations while
/// `WithStorage` blocks live in their own LIFO `StorageStack` arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryLayout {
    /// Base of the `ReadOnly` region (statics live at `readonly_base + STATICS[i].offset`).
    pub readonly_base: GuestAddr,
    /// Base of the dynamic `Heap` region (bump-allocated guest allocations).
    pub heap_base: GuestAddr,
    /// Exclusive end of the dynamic `Heap` region.
    pub heap_limit: GuestAddr,
    /// Base of the `StorageStack` region (strict LIFO `WithStorage` blocks).
    pub storage_base: GuestAddr,
    /// Exclusive end of the `StorageStack` region.
    pub storage_limit: GuestAddr,
    /// Base of the `Stack` region (frames allocated upward from here).
    pub stack_base: GuestAddr,
    /// Exclusive end of the `Stack` region (= `ResourceLimits::max_stack_bytes` cap).
    pub stack_limit: GuestAddr,
}

/// A suspended caller frame stored as a fixed-size record on preallocated
/// slabs (`docs/design/interpreter.md` §4). No per-frame `Vec`s are owned;
/// locals, operand slots, and `WithStorage` marks live in the flat slabs on
/// `VmState` at the recorded base indices. No `pc` of the callee is stored —
/// the callee's state is the live fields on `VmState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRecord {
    /// Function index of the suspended caller.
    pub fn_index: u32,
    /// Resume offset (byte offset into the caller's `CODE` slice) — the
    /// instruction after the `CALL`.
    pub resume_pc: u32,
    /// Caller's frame base in the Stack region (aggregate local/temp storage).
    pub frame_base: GuestAddr,
    /// Dynamic Heap bump-arena mark at caller entry; restored when the callee
    /// returns (frees callee allocations only — never `WithStorage`).
    pub entry_heap_mark: GuestAddr,
    /// Slab index where the caller's local slots begin.
    pub locals_base: usize,
    /// Slab index where the caller's operand stack begins.
    pub stack_base_idx: usize,
    /// Marks-slab index where the caller's `WithStorage` marks begin.
    pub marks_base_idx: usize,
    /// `StorageStack` shadow-stack mark `(cursor, depth)` at caller entry;
    /// restored when the callee returns to pop every callee `WithStorage` block.
    pub entry_storage_mark: (GuestAddr, usize),
}

/// Why a run halted cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    /// The entry function executed `RETURN` with this slot value. Aggregate
    /// results are returned as a guest address (`u32` zero-extended); the
    /// host adapter reads the bytes from guest memory (it owns the `Heap`/
    /// `Stack` region lifetime).
    Return(Word),
}

impl ExitReason {
    /// The returned slot value.
    pub const fn value(self) -> Word {
        match self {
            ExitReason::Return(v) => v,
        }
    }
}

/// Result of a single `step`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOutcome {
    /// One instruction executed; the VM is not halted.
    Continue,
    /// The VM halted cleanly (entry `RETURN`); further `step` calls return
    /// the same outcome without charging gas.
    Halted(ExitReason),
}

/// Mutable execution state for one VM run.
///
/// Fields `pc`, `locals`, `stack` describe the **current** frame; `frames`
/// is the explicit stack of suspended caller frames (bottom = outermost).
/// `halted` is set once the entry function returns; a halted state is
/// idempotent under `step`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmState {
    /// Loaded program metadata (functions, types, consts, statics, code).
    pub program: Program,
    /// Current function index (`FUNCTIONS` table).
    pub fn_index: u32,
    /// Current byte offset into the current function's `CODE` slice.
    pub pc: u32,
    /// Current frame's local slots, one `Word` per local (`local_count`).
    /// Scalar/Unit locals hold their canonical slot; aggregate locals hold
    /// `0` and are addressed via `frame_base + local.offset`.
    pub locals: Vec<Word>,
    /// Current frame's operand stack of `Word` slots (`docs/design/CONVENTIONS.md` §6).
    pub stack: Vec<Word>,
    /// Explicit call-frame stack of suspended callers (no wasm recursion, Q9).
    /// Each record indexes the flat `slab`/`marks_slab`; `Vec::with_capacity`
    /// preallocates the frame slab so CALL/RETURN do not allocate per call.
    pub frames: Vec<FrameRecord>,
    /// Set when the entry function returns; `None` while running.
    pub halted: Option<ExitReason>,
    /// Suspended caller locals and operand slots, packed per frame by CALL and
    /// truncated on RETURN. Preallocated to the Stack region's slot capacity.
    pub slab: Vec<Word>,
    /// Suspended caller `WithStorage` block-start marks (`ALLOC_STORAGE`).
    pub marks_slab: Vec<GuestAddr>,
    /// Current frame's base address in the `Stack` region (local/temp storage).
    pub frame_base: GuestAddr,
    /// Dynamic Heap bump arena for guest allocations (separate from
    /// `WithStorage`; frame `heap_mark` restores only this arena).
    pub heap_arena: BumpArena,
    /// Dedicated strict-LIFO `StorageStack` arena for `WithStorage` blocks.
    pub storage_arena: ShadowStackArena,
    /// Heap arena bump pointer at current frame entry.
    pub heap_mark: GuestAddr,
    /// `WithStorage` block-start marks for the current frame
    /// (`ALLOC_STORAGE` pushes, `FREE_STORAGE` pops `storage_arena`).
    pub storage_marks: Vec<GuestAddr>,
    /// `StorageStack` mark at current frame entry (for frame teardown).
    pub storage_mark: (GuestAddr, usize),
    /// Next free byte of the `Stack` region (grows upward per frame).
    pub stack_top: GuestAddr,
    /// Bounds of the fixed guest regions.
    pub layout: MemoryLayout,
    /// Maximum simultaneously active call frames (`ResourceLimits::max_frames`, default 1024).
    pub max_frames: u32,
}

impl VmState {
    /// Build initial state for entry function `entry_fn`, allocating its frame
    /// storage at the bottom of the `Stack` region.
    ///
    /// Initial locals are zeroed (`docs/design/bytecode-v1.md` §4.2: "All
    /// locals are initialized to zero on frame entry (deterministic)").
    /// Traps `StackOverflow` (200) if the entry frame does not fit the Stack
    /// region; `BadFunctionTable` (110) for an out-of-range entry index;
    /// `BadLayout` (109) for a local type index out of range.
    pub fn new(program: Program, entry_fn: u32, layout: MemoryLayout) -> Result<Self, VmError> {
        let function = program
            .function(entry_fn)
            .ok_or(ErrorCode::BadFunctionTable)?;
        let frame_bytes = frame_bytes_for(function);
        let frame_base = layout.stack_base;
        let stack_top = frame_base
            .checked_add(frame_bytes)
            .ok_or(ErrorCode::BadAddress)?;
        if stack_top > layout.stack_limit {
            return Err(ErrorCode::StackOverflow.into());
        }
        // Validate that every local's type index exists (cheap structural check).
        for local in &function.locals {
            if program.type_info(local.ty).is_none() {
                return Err(ErrorCode::BadLayout.into());
            }
        }
        let local_count = function.local_count as usize;
        let mut max_locals = local_count;
        let mut max_stack = function.max_stack as usize;
        let mut max_marks = function.max_storage_depth as usize;
        for f in &program.functions {
            max_locals = max_locals.max(f.local_count as usize);
            max_stack = max_stack.max(f.max_stack as usize);
            max_marks = max_marks.max(f.max_storage_depth as usize);
        }
        let mut locals = Vec::with_capacity(max_locals);
        locals.resize(local_count, 0);
        let defaults = vm_spec::limits::ResourceLimits::default();
        let max_frames = defaults.max_frames;
        let stack_slots = (layout.stack_limit.saturating_sub(layout.stack_base) as usize) / 8;
        let marks_bound = u64::from(defaults.max_frames)
            .saturating_mul(u64::from(defaults.max_storage_depth_per_frame));
        let marks_capacity = (max_marks as u64)
            .saturating_mul(u64::from(max_frames))
            .min(marks_bound) as usize;
        Ok(Self {
            program,
            fn_index: entry_fn,
            pc: 0,
            locals,
            stack: Vec::with_capacity(max_stack),
            frames: Vec::with_capacity(max_frames as usize),
            halted: None,
            slab: Vec::with_capacity(stack_slots),
            marks_slab: Vec::with_capacity(marks_capacity),
            frame_base,
            heap_arena: BumpArena::new(layout.heap_base, layout.heap_limit),
            storage_arena: ShadowStackArena::with_capacity(
                layout.storage_base,
                layout.storage_limit,
                marks_capacity,
            ),
            heap_mark: layout.heap_base,
            storage_marks: Vec::with_capacity(max_marks),
            storage_mark: (layout.storage_base, 0),
            stack_top,
            layout,
            max_frames,
        })
    }

    /// True once the entry function has returned.
    pub fn is_halted(&self) -> bool {
        self.halted.is_some()
    }

    /// Metadata of the current function, if the index is in range.
    pub fn current_function(&self) -> Option<&FunctionInfo> {
        self.program.function(self.fn_index)
    }

    /// Restore both arenas and the current frame's `WithStorage` marks to the
    /// entry base after a trap (memory-model.md §4.1: traps leave no blocks).
    pub fn unwind_trap(&mut self) {
        self.storage_arena.reset();
        self.storage_marks.clear();
        self.storage_mark = self.storage_arena.mark();
        self.heap_arena.restore(self.heap_arena.base());
        self.heap_mark = self.heap_arena.base();
    }
}

/// Bytes a frame occupies in the `Stack` region (multiple of 8):
/// `align_up(local_bytes + temp_bytes + max_stack * 8, 8)`. Operand slots
/// physically live in vectors, but still reserve their logical guest Stack
/// capacity (bytecode-v1 §4.2), independent of the storage strategy.
pub fn frame_bytes_for(function: &FunctionInfo) -> u32 {
    let total = (function.local_bytes as u64)
        .saturating_add(function.temp_bytes as u64)
        .saturating_add((function.max_stack as u64) * 8)
        .saturating_add(7);
    let aligned = total & !7u64;
    if aligned > u32::MAX as u64 {
        u32::MAX
    } else {
        aligned as u32
    }
}
