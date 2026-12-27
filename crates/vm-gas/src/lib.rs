#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Compiled-in `gas-v1` schedule, gas meter and pricing primitives for
//! **rattle-vm v1** (`docs/design/CONVENTIONS.md` §9,
//! `docs/design/gas-v1.md`, `docs/gas-schedules/gas-v1.{json,md}`).
//!
//! What is trusted here: the schedule is a *definition* of cost. This crate
//! holds the canonical numbers as `const` tables compiled into the
//! interpreter (`no_std`, no runtime JSON parsing), charges them through
//! [`GasMeter`], and offers lookups for opcodes, named memory events (including
//! the load-time `mem_init` rate) and syscalls. It does **not** decide when a cost is charged — that happens at
//! the call sites in `vm-exec-core` and `vm-syscalls`. There is no wall-clock
//! or wasm-gas input here; gas is deterministic abstract cycles.
//!
//! `docs/gas-schedules/gas-v1.json` is the canonical machine-readable
//! artifact; a `vm-conformance` test diffs it against
//! [`OPCODE_COST_TABLE_V1`], [`MEMORY_COST_TABLE_V1`] and
//! [`SYSCALL_COST_TABLE_V1`] (names, numbers and notes are identical).
//!
//! Denomination and shape come from `ashen: crates/vm-gas/src/lib.rs` and
//! `ashen: docs/gas-schedules/gas-v1.json` (reference checkout, not
//! vendored): abstract cycles, `words32(bytes) = ceil(bytes / 32)`, a
//! `GasMeter` with `charge`/`refund`, and `opcode_costs`/`memory_costs`/
//! `syscall_costs` tables. Costs are re-priced per **MIR-shaped bytecode
//! opcode** (`vm_spec::opcodes::Opcode`), not per RV64 instruction; which
//! numbers were carried from ashen and which are new/divergent is recorded in
//! `docs/design/gas-v1.md` §9.
//!
//! `GasMeter::refund` is retained only for API parity. V1 execution/charging
//! never calls it; no execution path may add refunds (CONVENTIONS §15).
//!
//! Syscall note: [`GasSchedule::syscall`] returns `&'static SyscallCost` for a
//! v1 syscall ID. `STORAGE_READ` (ID 3) has two schedule entries
//! (`storage_read_warm` and `storage_read_cold`) chosen by the host warm set;
//! `syscall(3)` returns the **warm** entry, and callers pick cold via
//! [`GasSchedule::syscall_by_name`] / [`GasSchedule::storage_read`]. A
//! syscall's total is `syscall_dispatch_base() + base + per_32b_input *
//! words32(input_bytes) + per_32b_output * words32(output_bytes)`, with
//! `emit_log` mapping topics (32-byte words) to `per_32b_input` (20) and data
//! bytes to `per_32b_output` (4) — see `docs/gas-schedules/gas-v1.md`.
//!
//! Evidence:
//! - `ashen: crates/vm-gas/src/lib.rs` (`words32`, `GasMeter`,
//!   `GasSchedule::v1()`, `SyscallCost`)
//! - `ashen: docs/gas-schedules/gas-v1.json` (schema and transferred numbers)
//! - `vm_spec::opcodes::Opcode`, `vm_spec::syscalls::v1`, `vm_spec::ErrorCode`

use vm_spec::opcodes::Opcode;
use vm_spec::syscalls::v1 as syscall_ids;
use vm_spec::ErrorCode;
use vm_types::{Gas, SyscallId};

#[cfg(kani)]
mod kani;

/// Round `bytes` up to 32-byte words (`ceil(bytes / 32)`; 0 bytes -> 0 words).
///
/// Matches `ashen: crates/vm-gas/src/lib.rs` `words32`.
pub fn words32(bytes: u64) -> u64 {
    (bytes / 32) + if bytes.is_multiple_of(32) { 0 } else { 1 }
}

/// Tracks remaining gas for one VM execution call.
///
/// Same shape/semantics as `ashen: crates/vm-gas/src/lib.rs` `GasMeter`, with
/// one deliberate hardening: [`GasMeter::refund`] caps `remaining` at `limit`
/// so `consumed() = limit - remaining` can never underflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GasMeter {
    limit: Gas,
    remaining: Gas,
}

impl GasMeter {
    /// Create a meter with `limit` abstract cycles available.
    pub const fn new(limit: Gas) -> Self {
        Self {
            limit,
            remaining: limit,
        }
    }

    /// Total gas limit the meter was created with.
    pub const fn limit(&self) -> Gas {
        self.limit
    }

    /// Remaining gas.
    pub const fn remaining(&self) -> Gas {
        self.remaining
    }

    /// Gas consumed so far (`limit - remaining`).
    pub const fn consumed(&self) -> Gas {
        self.limit - self.remaining
    }

    /// Charge `amount` cycles.
    ///
    /// If `amount > remaining`, returns `Err(ErrorCode::OutOfGas)` (400) and
    /// leaves the meter unchanged (the call is about to trap and revert).
    pub fn charge(&mut self, amount: Gas) -> Result<(), ErrorCode> {
        if self.remaining < amount {
            return Err(ErrorCode::OutOfGas);
        }
        self.remaining -= amount;
        Ok(())
    }

    /// Refund `amount` cycles, capped at `limit` (never exceeds the limit).
    ///
    /// API parity only: v1 execution/charging must never call this method or
    /// otherwise add refunds (CONVENTIONS §15).
    #[cfg(any(test, kani))]
    pub fn refund(&mut self, amount: Gas) {
        let room = self.limit - self.remaining;
        if amount >= room {
            self.remaining = self.limit;
        } else {
            self.remaining += amount;
        }
    }
}

/// Named cost categories matching the `name` keys of the `gas-v1` tables
/// (`docs/gas-schedules/gas-v1.json`).
///
/// The first group (`Assign`..`Syscall`) names the opcode-cost categories;
/// the second group (`LoadWarmStackRodataAligned`..`PredecodePerByte`) names
/// the memory-cost entries. [`GasCategory::as_str`] returns the exact JSON
/// `name` (snake_case). This differs from ashen's breakdown enum
/// (`ashen: crates/vm-gas/src/lib.rs` `GasCategory`), which labels profiling
/// buckets rather than schedule entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GasCategory {
    // ---- opcode-cost categories --------------------------------------------
    Assign,
    Stack,
    Arith,
    ShiftBitmanip,
    Mul,
    DivRem,
    Compare,
    Load,
    Store,
    AddressOf,
    AllocStorage,
    FreeStorage,
    Cast,
    Aggregate,
    LayoutQuery,
    Branch,
    Switch,
    Label,
    Call,
    Return,
    Abort,
    Syscall,
    // ---- memory-cost categories --------------------------------------------
    LoadWarmStackRodataAligned,
    LoadColdStackRodata,
    LoadWarmHeapData,
    LoadColdHeapData,
    StoreWarmStack,
    StoreWarmHeapData,
    StoreColdHeapData,
    PageBoundaryCrossPenalty,
    PageFaultFirstTouch,
    DirtyPageFirstWrite,
    PredecodePerByte,
    MemInit,
    MemCopyPer32b,
    MemZeroPer32b,
}

impl GasCategory {
    /// Exact `gas-v1` JSON `name` of this category.
    pub const fn as_str(self) -> &'static str {
        match self {
            GasCategory::Assign => "assign",
            GasCategory::Stack => "stack",
            GasCategory::Arith => "arith",
            GasCategory::ShiftBitmanip => "shift_bitmanip",
            GasCategory::Mul => "mul",
            GasCategory::DivRem => "div_rem",
            GasCategory::Compare => "compare",
            GasCategory::Load => "load",
            GasCategory::Store => "store",
            GasCategory::AddressOf => "address_of",
            GasCategory::AllocStorage => "alloc_storage",
            GasCategory::FreeStorage => "free_storage",
            GasCategory::Cast => "cast",
            GasCategory::Aggregate => "aggregate",
            GasCategory::LayoutQuery => "layout_query",
            GasCategory::Branch => "branch",
            GasCategory::Switch => "switch",
            GasCategory::Label => "label",
            GasCategory::Call => "call",
            GasCategory::Return => "return",
            GasCategory::Abort => "abort",
            GasCategory::Syscall => "syscall",
            GasCategory::LoadWarmStackRodataAligned => "load_warm_stack_rodata_aligned",
            GasCategory::LoadColdStackRodata => "load_cold_stack_rodata",
            GasCategory::LoadWarmHeapData => "load_warm_heap_data",
            GasCategory::LoadColdHeapData => "load_cold_heap_data",
            GasCategory::StoreWarmStack => "store_warm_stack",
            GasCategory::StoreWarmHeapData => "store_warm_heap_data",
            GasCategory::StoreColdHeapData => "store_cold_heap_data",
            GasCategory::PageBoundaryCrossPenalty => "page_boundary_cross_penalty",
            GasCategory::PageFaultFirstTouch => "page_fault_first_touch",
            GasCategory::DirtyPageFirstWrite => "dirty_page_first_write",
            GasCategory::PredecodePerByte => "predecode_per_byte",
            GasCategory::MemInit => "mem_init",
            GasCategory::MemCopyPer32b => "mem_copy_per_32b",
            GasCategory::MemZeroPer32b => "mem_zero_per_32b",
        }
    }

    /// Decode a JSON `name` back to a category, or `None` if unknown.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "assign" => Some(GasCategory::Assign),
            "stack" => Some(GasCategory::Stack),
            "arith" => Some(GasCategory::Arith),
            "shift_bitmanip" => Some(GasCategory::ShiftBitmanip),
            "mul" => Some(GasCategory::Mul),
            "div_rem" => Some(GasCategory::DivRem),
            "compare" => Some(GasCategory::Compare),
            "load" => Some(GasCategory::Load),
            "store" => Some(GasCategory::Store),
            "address_of" => Some(GasCategory::AddressOf),
            "alloc_storage" => Some(GasCategory::AllocStorage),
            "free_storage" => Some(GasCategory::FreeStorage),
            "cast" => Some(GasCategory::Cast),
            "aggregate" => Some(GasCategory::Aggregate),
            "layout_query" => Some(GasCategory::LayoutQuery),
            "branch" => Some(GasCategory::Branch),
            "switch" => Some(GasCategory::Switch),
            "label" => Some(GasCategory::Label),
            "call" => Some(GasCategory::Call),
            "return" => Some(GasCategory::Return),
            "abort" => Some(GasCategory::Abort),
            "syscall" => Some(GasCategory::Syscall),
            "load_warm_stack_rodata_aligned" => Some(GasCategory::LoadWarmStackRodataAligned),
            "load_cold_stack_rodata" => Some(GasCategory::LoadColdStackRodata),
            "load_warm_heap_data" => Some(GasCategory::LoadWarmHeapData),
            "load_cold_heap_data" => Some(GasCategory::LoadColdHeapData),
            "store_warm_stack" => Some(GasCategory::StoreWarmStack),
            "store_warm_heap_data" => Some(GasCategory::StoreWarmHeapData),
            "store_cold_heap_data" => Some(GasCategory::StoreColdHeapData),
            "page_boundary_cross_penalty" => Some(GasCategory::PageBoundaryCrossPenalty),
            "page_fault_first_touch" => Some(GasCategory::PageFaultFirstTouch),
            "dirty_page_first_write" => Some(GasCategory::DirtyPageFirstWrite),
            "predecode_per_byte" => Some(GasCategory::PredecodePerByte),
            "mem_init" => Some(GasCategory::MemInit),
            "mem_copy_per_32b" => Some(GasCategory::MemCopyPer32b),
            "mem_zero_per_32b" => Some(GasCategory::MemZeroPer32b),
            _ => None,
        }
    }
}

/// Category of an [`Opcode`] in the `gas-v1` opcode-cost table.
///
/// Exhaustive over every `Opcode` variant (no wildcard): adding an opcode to
/// `vm-spec` fails to compile here until it is priced.
pub const fn opcode_category(op: Opcode) -> GasCategory {
    match op {
        // 0x00xx control
        Opcode::Return => GasCategory::Return,
        Opcode::Jump => GasCategory::Branch,
        Opcode::JumpIfZero => GasCategory::Branch,
        Opcode::Switch => GasCategory::Switch,
        Opcode::Exit => GasCategory::Branch,
        Opcode::Label => GasCategory::Label,
        Opcode::Abort => GasCategory::Abort,
        Opcode::Unreachable => GasCategory::Abort,
        // 0x01xx stack / const / exchange
        Opcode::PushConst => GasCategory::Assign,
        Opcode::PushStatic => GasCategory::Assign,
        Opcode::Pop => GasCategory::Stack,
        Opcode::Dup => GasCategory::Stack,
        Opcode::Swap => GasCategory::Stack,
        // 0x02xx locals
        Opcode::GetLocal => GasCategory::Assign,
        Opcode::SetLocal => GasCategory::Assign,
        // 0x03xx memory
        Opcode::Load => GasCategory::Load,
        Opcode::Store => GasCategory::Store,
        Opcode::AddressOf => GasCategory::AddressOf,
        Opcode::VariantAt => GasCategory::Aggregate,
        Opcode::AllocStorage => GasCategory::AllocStorage,
        Opcode::FreeStorage => GasCategory::FreeStorage,
        // 0x04xx integer arithmetic / logic
        Opcode::UnaryNeg => GasCategory::Arith,
        Opcode::UnaryNot => GasCategory::Arith,
        Opcode::UnaryAbs => GasCategory::Arith,
        Opcode::UnaryLeadingZeros => GasCategory::ShiftBitmanip,
        Opcode::UnaryTrailingZeros => GasCategory::ShiftBitmanip,
        Opcode::UnaryCountOnes => GasCategory::ShiftBitmanip,
        Opcode::UnarySwapBytes => GasCategory::ShiftBitmanip,
        Opcode::UnaryReverseBits => GasCategory::ShiftBitmanip,
        Opcode::BinaryAdd => GasCategory::Arith,
        Opcode::BinarySub => GasCategory::Arith,
        Opcode::BinaryMul => GasCategory::Mul,
        Opcode::BinaryDiv => GasCategory::DivRem,
        Opcode::BinaryRem => GasCategory::DivRem,
        Opcode::BinaryMin => GasCategory::Arith,
        Opcode::BinaryMax => GasCategory::Arith,
        Opcode::BinaryBitAnd => GasCategory::Arith,
        Opcode::BinaryBitOr => GasCategory::Arith,
        Opcode::BinaryBitXor => GasCategory::Arith,
        Opcode::BinaryBitNand => GasCategory::Arith,
        Opcode::BinaryShl => GasCategory::ShiftBitmanip,
        Opcode::BinaryShr => GasCategory::ShiftBitmanip,
        Opcode::BinaryRotateLeft => GasCategory::ShiftBitmanip,
        Opcode::BinaryRotateRight => GasCategory::ShiftBitmanip,
        Opcode::BinaryBitDeposit => GasCategory::ShiftBitmanip,
        Opcode::BinaryBitExtract => GasCategory::ShiftBitmanip,
        Opcode::BinaryCarrylessMul => GasCategory::Mul,
        Opcode::BinaryEq => GasCategory::Compare,
        Opcode::BinaryNe => GasCategory::Compare,
        Opcode::BinaryLt => GasCategory::Compare,
        Opcode::BinaryLe => GasCategory::Compare,
        Opcode::BinaryGt => GasCategory::Compare,
        Opcode::BinaryGe => GasCategory::Compare,
        Opcode::BinaryThreeWay => GasCategory::Compare,
        Opcode::PtrEq => GasCategory::Compare,
        Opcode::PtrNe => GasCategory::Compare,
        // 0x05xx casts
        Opcode::Cast => GasCategory::Cast,
        Opcode::TruncatingCast => GasCategory::Cast,
        Opcode::SaturatingCast => GasCategory::Cast,
        Opcode::BitCast => GasCategory::Cast,
        // 0x06xx aggregates / layout queries
        Opcode::Construct => GasCategory::Aggregate,
        Opcode::Extract => GasCategory::Aggregate,
        Opcode::VariantOf => GasCategory::Aggregate,
        Opcode::SizeOf => GasCategory::LayoutQuery,
        Opcode::AlignOf => GasCategory::LayoutQuery,
        // 0x07xx calls
        Opcode::Call => GasCategory::Call,
        // 0x08xx host / syscall
        Opcode::Syscall => GasCategory::Syscall,
    }
}

// ---------------------------------------------------------------------------
// gas-v1 cost constants (single source for the compiled tables and lookups)
// ---------------------------------------------------------------------------

// Opcode-cost categories (abstract cycles).
const OPCODE_ASSIGN: Gas = 1;
const OPCODE_STACK: Gas = 1;
const OPCODE_ARITH: Gas = 1;
const OPCODE_SHIFT_BITMANIP: Gas = 2;
const OPCODE_MUL: Gas = 5;
const OPCODE_DIV_REM: Gas = 20;
const OPCODE_COMPARE: Gas = 1;
const OPCODE_LOAD: Gas = 2;
const OPCODE_STORE: Gas = 2;
const OPCODE_ADDRESS_OF: Gas = 1;
const OPCODE_ALLOC_STORAGE: Gas = 50;
const OPCODE_FREE_STORAGE: Gas = 2;
const OPCODE_CAST: Gas = 2;
const OPCODE_AGGREGATE: Gas = 4;
const OPCODE_LAYOUT_QUERY: Gas = 1;
const OPCODE_BRANCH: Gas = 2;
const OPCODE_SWITCH: Gas = 2;
const OPCODE_LABEL: Gas = 1;
const OPCODE_CALL: Gas = 10;
const OPCODE_RETURN: Gas = 5;
const OPCODE_ABORT: Gas = 1;
const OPCODE_SYSCALL: Gas = 1;

// Memory/page costs (abstract cycles; identical numbers to ashen gas-v1).
const MEM_LOAD_WARM_STACK_RODATA_ALIGNED: Gas = 2;
const MEM_LOAD_COLD_STACK_RODATA: Gas = 6;
const MEM_LOAD_WARM_HEAP_DATA: Gas = 4;
const MEM_LOAD_COLD_HEAP_DATA: Gas = 10;
const MEM_STORE_WARM_STACK: Gas = 2;
const MEM_STORE_WARM_HEAP_DATA: Gas = 6;
const MEM_STORE_COLD_HEAP_DATA: Gas = 12;
const MEM_PAGE_BOUNDARY_CROSS_PENALTY: Gas = 4;
const MEM_PAGE_FAULT_FIRST_TOUCH: Gas = 50;
const MEM_DIRTY_PAGE_FIRST_WRITE: Gas = 10;
const MEM_PREDECODE_PER_BYTE: Gas = 1;
const MEM_MEM_INIT: Gas = 1;
const MEM_COPY_PER_32B: Gas = 2;
const MEM_ZERO_PER_32B: Gas = 1;

// Syscall dispatch base and entry costs (abstract cycles; transferred from
// ashen gas-v1 and mapped onto per_32b_input/per_32b_output as documented).
/// Fixed `syscall_dispatch_base` added to every v1 syscall (30).
pub const SYSCALL_DISPATCH_BASE_V1: Gas = 30;

const SC_DISPATCH_BASE_BASE: Gas = 30;
const SC_GAS_LEFT_BASE: Gas = 5;
const SC_READ_CONTEXT_BASE: Gas = 20;
const SC_STORAGE_READ_WARM_BASE: Gas = 8_000;
const SC_STORAGE_READ_WARM_IN: Gas = 4;
const SC_STORAGE_READ_WARM_OUT: Gas = 4;
const SC_STORAGE_READ_COLD_BASE: Gas = 24_000;
const SC_STORAGE_READ_COLD_IN: Gas = 8;
const SC_STORAGE_READ_COLD_OUT: Gas = 8;
const SC_STORAGE_WRITE_BASE: Gas = 32_000;
const SC_STORAGE_WRITE_IN: Gas = 8;
const SC_STORAGE_WRITE_OUT: Gas = 0;
const SC_STORAGE_REMOVE_BASE: Gas = 12_000;
const SC_STORAGE_REMOVE_IN: Gas = 4;
const SC_STORAGE_REMOVE_OUT: Gas = 0;
const SC_EMIT_LOG_BASE: Gas = 6_000;
const SC_EMIT_LOG_IN: Gas = 800;
const SC_EMIT_LOG_OUT: Gas = 160;
const SC_KERNEL_CALL_BASE: Gas = 500;
const SC_KERNEL_CALL_IN: Gas = 4;
const SC_KERNEL_CALL_OUT: Gas = 4;
const SC_KECCAK256_BASE: Gas = 2_000;
const SC_KECCAK256_IN: Gas = 6;
const SC_KECCAK256_OUT: Gas = 0;
const SC_ECRECOVER_BASE: Gas = 3_000;
const SC_ECRECOVER_IN: Gas = 4;
const SC_ECRECOVER_OUT: Gas = 0;
const SC_MULDIV256_BASE: Gas = 5_000;
const SC_MULDIV256_IN: Gas = 8;
const SC_MULDIV256_OUT: Gas = 0;

/// Syscall-specific cost entry: base charge plus per-32-byte-word input and
/// output charges (`SyscallCost` shape fixed by the v1 API).
///
/// Total for a syscall is `syscall_dispatch_base() + base +
/// per_32b_input * words32(input_bytes) + per_32b_output * words32(output_bytes)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallCost {
    /// Fixed base cost of the syscall (before dispatch base and per-word terms).
    pub base: Gas,
    /// Cost per 32-byte input word (`words32(input_bytes)`).
    pub per_32b_input: Gas,
    /// Cost per 32-byte output word (`words32(output_bytes)`).
    pub per_32b_output: Gas,
}

const SC_DISPATCH_BASE: SyscallCost = SyscallCost {
    base: SC_DISPATCH_BASE_BASE,
    per_32b_input: 0,
    per_32b_output: 0,
};
const SC_GAS_LEFT: SyscallCost = SyscallCost {
    base: SC_GAS_LEFT_BASE,
    per_32b_input: 0,
    per_32b_output: 0,
};
const SC_READ_CONTEXT: SyscallCost = SyscallCost {
    base: SC_READ_CONTEXT_BASE,
    per_32b_input: 0,
    per_32b_output: 0,
};
const SC_STORAGE_READ_WARM: SyscallCost = SyscallCost {
    base: SC_STORAGE_READ_WARM_BASE,
    per_32b_input: SC_STORAGE_READ_WARM_IN,
    per_32b_output: SC_STORAGE_READ_WARM_OUT,
};
const SC_STORAGE_READ_COLD: SyscallCost = SyscallCost {
    base: SC_STORAGE_READ_COLD_BASE,
    per_32b_input: SC_STORAGE_READ_COLD_IN,
    per_32b_output: SC_STORAGE_READ_COLD_OUT,
};
const SC_STORAGE_WRITE: SyscallCost = SyscallCost {
    base: SC_STORAGE_WRITE_BASE,
    per_32b_input: SC_STORAGE_WRITE_IN,
    per_32b_output: SC_STORAGE_WRITE_OUT,
};
const SC_STORAGE_REMOVE: SyscallCost = SyscallCost {
    base: SC_STORAGE_REMOVE_BASE,
    per_32b_input: SC_STORAGE_REMOVE_IN,
    per_32b_output: SC_STORAGE_REMOVE_OUT,
};
const SC_EMIT_LOG: SyscallCost = SyscallCost {
    base: SC_EMIT_LOG_BASE,
    per_32b_input: SC_EMIT_LOG_IN,
    per_32b_output: SC_EMIT_LOG_OUT,
};
const SC_KERNEL_CALL: SyscallCost = SyscallCost {
    base: SC_KERNEL_CALL_BASE,
    per_32b_input: SC_KERNEL_CALL_IN,
    per_32b_output: SC_KERNEL_CALL_OUT,
};
const SC_KECCAK256: SyscallCost = SyscallCost {
    base: SC_KECCAK256_BASE,
    per_32b_input: SC_KECCAK256_IN,
    per_32b_output: SC_KECCAK256_OUT,
};
const SC_ECRECOVER: SyscallCost = SyscallCost {
    base: SC_ECRECOVER_BASE,
    per_32b_input: SC_ECRECOVER_IN,
    per_32b_output: SC_ECRECOVER_OUT,
};
const SC_MULDIV256: SyscallCost = SyscallCost {
    base: SC_MULDIV256_BASE,
    per_32b_input: SC_MULDIV256_IN,
    per_32b_output: SC_MULDIV256_OUT,
};

// Addressable static cells so `syscall()` can return true `&'static` refs.
static SC_DISPATCH_BASE_CELL: SyscallCost = SC_DISPATCH_BASE;
static SC_GAS_LEFT_CELL: SyscallCost = SC_GAS_LEFT;
static SC_READ_CONTEXT_CELL: SyscallCost = SC_READ_CONTEXT;
static SC_STORAGE_READ_WARM_CELL: SyscallCost = SC_STORAGE_READ_WARM;
static SC_STORAGE_READ_COLD_CELL: SyscallCost = SC_STORAGE_READ_COLD;
static SC_STORAGE_WRITE_CELL: SyscallCost = SC_STORAGE_WRITE;
static SC_STORAGE_REMOVE_CELL: SyscallCost = SC_STORAGE_REMOVE;
static SC_EMIT_LOG_CELL: SyscallCost = SC_EMIT_LOG;
static SC_KERNEL_CALL_CELL: SyscallCost = SC_KERNEL_CALL;
static SC_KECCAK256_CELL: SyscallCost = SC_KECCAK256;
static SC_ECRECOVER_CELL: SyscallCost = SC_ECRECOVER;
static SC_MULDIV256_CELL: SyscallCost = SC_MULDIV256;

/// One row of the compiled `opcode_costs` table (mirrors the JSON entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpcodeCostEntry {
    /// Category name (snake_case, identical to JSON `name`).
    pub name: &'static str,
    /// Cost in abstract cycles.
    pub cost: Gas,
    /// Human note (identical to JSON `notes`).
    pub notes: &'static str,
}

/// One row of the compiled `memory_costs` table (mirrors the JSON entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryCostEntry {
    /// Cost name (snake_case, identical to JSON `name`).
    pub name: &'static str,
    /// Cost in abstract cycles.
    pub cost: Gas,
    /// Human note (identical to JSON `notes`).
    pub notes: &'static str,
}

/// One row of the compiled `syscall_costs` table (mirrors the JSON entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallCostEntry {
    /// Cost name (snake_case, identical to JSON `name`).
    pub name: &'static str,
    /// Fixed base cost (before dispatch base and per-word terms).
    pub base: Gas,
    /// Cost per 32-byte input word.
    pub per_32b_input: Gas,
    /// Cost per 32-byte output word.
    pub per_32b_output: Gas,
    /// Human note (identical to JSON `notes`).
    pub notes: &'static str,
}

/// Compiled `gas-v1` `tables.opcode_costs` (22 categories).
pub const OPCODE_COST_TABLE_V1: [OpcodeCostEntry; 22] = [
    OpcodeCostEntry {
        name: "assign",
        cost: OPCODE_ASSIGN,
        notes: "local/const moves (PUSH_CONST, PUSH_STATIC, GET_LOCAL, SET_LOCAL)",
    },
    OpcodeCostEntry {
        name: "stack",
        cost: OPCODE_STACK,
        notes: "operand-stack bookkeeping (POP, DUP, SWAP)",
    },
    OpcodeCostEntry {
        name: "arith",
        cost: OPCODE_ARITH,
        notes: "integer add/sub/neg/abs/min/max/bitwise (ashen alu analogue)",
    },
    OpcodeCostEntry {
        name: "shift_bitmanip",
        cost: OPCODE_SHIFT_BITMANIP,
        notes: "shifts, rotates, bit count/deposit/extract, byte/bit reversal (ashen shift_bitmanip analogue)",
    },
    OpcodeCostEntry {
        name: "mul",
        cost: OPCODE_MUL,
        notes: "integer multiply and carryless multiply (ashen mul analogue)",
    },
    OpcodeCostEntry {
        name: "div_rem",
        cost: OPCODE_DIV_REM,
        notes: "integer divide and remainder (ashen div_rem analogue)",
    },
    OpcodeCostEntry {
        name: "compare",
        cost: OPCODE_COMPARE,
        notes: "integer comparisons and three-way compare (result bool or i8)",
    },
    OpcodeCostEntry {
        name: "load",
        cost: OPCODE_LOAD,
        notes: "LOAD instruction base; memory/page overlay charged separately",
    },
    OpcodeCostEntry {
        name: "store",
        cost: OPCODE_STORE,
        notes: "STORE instruction base; memory/page overlay charged separately",
    },
    OpcodeCostEntry {
        name: "address_of",
        cost: OPCODE_ADDRESS_OF,
        notes: "ADDRESS_OF place computation; no memory access",
    },
    OpcodeCostEntry {
        name: "alloc_storage",
        cost: OPCODE_ALLOC_STORAGE,
        notes: "ALLOC_STORAGE block first-touch analogue of a WithStorage block (ashen page_fault_first_touch=50)",
    },
    OpcodeCostEntry {
        name: "free_storage",
        cost: OPCODE_FREE_STORAGE,
        notes: "FREE_STORAGE arena mark restore (new category, no ashen counterpart)",
    },
    OpcodeCostEntry {
        name: "cast",
        cost: OPCODE_CAST,
        notes: "CAST/TRUNCATING_CAST/SATURATING_CAST/BIT_CAST (includes range checks)",
    },
    OpcodeCostEntry {
        name: "aggregate",
        cost: OPCODE_AGGREGATE,
        notes: "CONSTRUCT/EXTRACT/VARIANT_OF/VARIANT_AT aggregate access",
    },
    OpcodeCostEntry {
        name: "layout_query",
        cost: OPCODE_LAYOUT_QUERY,
        notes: "SIZE_OF/ALIGN_OF type-layout query",
    },
    OpcodeCostEntry {
        name: "branch",
        cost: OPCODE_BRANCH,
        notes: "JUMP/JUMP_IF_ZERO/EXIT (ashen branch_jump analogue; taken/not-taken normalized)",
    },
    OpcodeCostEntry {
        name: "switch",
        cost: OPCODE_SWITCH,
        notes: "SWITCH dispatch base; key scans are covered by predecode_per_byte",
    },
    OpcodeCostEntry {
        name: "label",
        cost: OPCODE_LABEL,
        notes: "LABEL no-op anchor",
    },
    OpcodeCostEntry {
        name: "call",
        cost: OPCODE_CALL,
        notes: "direct CALL frame setup and marshalling (new category, no ashen counterpart)",
    },
    OpcodeCostEntry {
        name: "return",
        cost: OPCODE_RETURN,
        notes: "RETURN frame teardown and copy-out (new category, no ashen counterpart)",
    },
    OpcodeCostEntry {
        name: "abort",
        cost: OPCODE_ABORT,
        notes: "ABORT/UNREACHABLE terminal trap",
    },
    OpcodeCostEntry {
        name: "syscall",
        cost: OPCODE_SYSCALL,
        notes: "SYSCALL instruction base; dispatch_base 30 plus syscall entry charged separately",
    },
];

/// Compiled `gas-v1` `tables.memory_costs` (14 entries: 11 numbers carried
/// from ashen gas-v1, with pricing-overlay wording on the page notes, plus the
/// rattle-vm load-time `mem_init` rate and per-32B copy/zero rates).
pub const MEMORY_COST_TABLE_V1: [MemoryCostEntry; 14] = [
    MemoryCostEntry {
        name: "load_warm_stack_rodata_aligned",
        cost: MEM_LOAD_WARM_STACK_RODATA_ALIGNED,
        notes: "aligned load from warm stack/rodata page",
    },
    MemoryCostEntry {
        name: "load_cold_stack_rodata",
        cost: MEM_LOAD_COLD_STACK_RODATA,
        notes: "load from cold stack/rodata page",
    },
    MemoryCostEntry {
        name: "load_warm_heap_data",
        cost: MEM_LOAD_WARM_HEAP_DATA,
        notes: "aligned load from warm heap/data page",
    },
    MemoryCostEntry {
        name: "load_cold_heap_data",
        cost: MEM_LOAD_COLD_HEAP_DATA,
        notes: "load from cold heap/data page",
    },
    MemoryCostEntry {
        name: "store_warm_stack",
        cost: MEM_STORE_WARM_STACK,
        notes: "store to warm stack page",
    },
    MemoryCostEntry {
        name: "store_warm_heap_data",
        cost: MEM_STORE_WARM_HEAP_DATA,
        notes: "store to warm heap/data page",
    },
    MemoryCostEntry {
        name: "store_cold_heap_data",
        cost: MEM_STORE_COLD_HEAP_DATA,
        notes: "store to cold heap/data page",
    },
    MemoryCostEntry {
        name: "page_boundary_cross_penalty",
        cost: MEM_PAGE_BOUNDARY_CROSS_PENALTY,
        notes: "applied when a single access crosses a 4 KiB page boundary",
    },
    MemoryCostEntry {
        name: "page_fault_first_touch",
        cost: MEM_PAGE_FAULT_FIRST_TOUCH,
        notes: "applied once per newly touched 4 KiB page (pricing overlay, never a guest fault)",
    },
    MemoryCostEntry {
        name: "dirty_page_first_write",
        cost: MEM_DIRTY_PAGE_FIRST_WRITE,
        notes: "applied once per page on first write",
    },
    MemoryCostEntry {
        name: "predecode_per_byte",
        cost: MEM_PREDECODE_PER_BYTE,
        notes: "charged per byte when decoding/predecoding an instruction (prevents free CPU work)",
    },
    MemoryCostEntry {
        name: "mem_init",
        cost: MEM_MEM_INIT,
        notes: "per byte copied at load: canonical manifest-free container copy + STATICS copy",
    },
    MemoryCostEntry {
        name: "mem_copy_per_32b",
        cost: MEM_COPY_PER_32B,
        notes: "per 32B word copied by aggregate LOAD/STORE/SET_LOCAL/CONSTRUCT/EXTRACT/CALL/RETURN",
    },
    MemoryCostEntry {
        name: "mem_zero_per_32b",
        cost: MEM_ZERO_PER_32B,
        notes: "per 32B word zero-filled by ALLOC_STORAGE, CONSTRUCT temp zeroing, CALL frame zeroing and load-time entry-frame zeroing",
    },
];

/// Compiled `gas-v1` `tables.syscall_costs` (dispatch base + priced v1
/// syscalls; `storage_read` has warm and cold entries; `storage_scan_range`
/// is unsupported in v1 and returns 603 without a schedule entry).
pub const SYSCALL_COST_TABLE_V1: [SyscallCostEntry; 12] = [
    SyscallCostEntry {
        name: "dispatch_base",
        base: SC_DISPATCH_BASE.base,
        per_32b_input: SC_DISPATCH_BASE.per_32b_input,
        per_32b_output: SC_DISPATCH_BASE.per_32b_output,
        notes: "added to all syscalls",
    },
    SyscallCostEntry {
        name: "gas_left",
        base: SC_GAS_LEFT.base,
        per_32b_input: SC_GAS_LEFT.per_32b_input,
        per_32b_output: SC_GAS_LEFT.per_32b_output,
        notes: "query remaining gas budget",
    },
    SyscallCostEntry {
        name: "read_context",
        base: SC_READ_CONTEXT.base,
        per_32b_input: SC_READ_CONTEXT.per_32b_input,
        per_32b_output: SC_READ_CONTEXT.per_32b_output,
        notes: "read sender/value/block metadata",
    },
    SyscallCostEntry {
        name: "storage_read_warm",
        base: SC_STORAGE_READ_WARM.base,
        per_32b_input: SC_STORAGE_READ_WARM.per_32b_input,
        per_32b_output: SC_STORAGE_READ_WARM.per_32b_output,
        notes: "warm read; key_len (per 32B input word) + declared out_len + worst-case full-value bound (per 32B output word); no refunds",
    },
    SyscallCostEntry {
        name: "storage_read_cold",
        base: SC_STORAGE_READ_COLD.base,
        per_32b_input: SC_STORAGE_READ_COLD.per_32b_input,
        per_32b_output: SC_STORAGE_READ_COLD.per_32b_output,
        notes: "cold read; key_len (per 32B input word) + declared out_len + worst-case full-value bound (per 32B output word); no refunds",
    },
    SyscallCostEntry {
        name: "storage_write",
        base: SC_STORAGE_WRITE.base,
        per_32b_input: SC_STORAGE_WRITE.per_32b_input,
        per_32b_output: SC_STORAGE_WRITE.per_32b_output,
        notes: "charged on key_len + val_len + worst-case evicted prior value (budget-bounded, per 32B input word)",
    },
    SyscallCostEntry {
        name: "storage_remove",
        base: SC_STORAGE_REMOVE.base,
        per_32b_input: SC_STORAGE_REMOVE.per_32b_input,
        per_32b_output: SC_STORAGE_REMOVE.per_32b_output,
        notes: "key delete; charged on key_len (per 32B input word), capped at MAX_STORAGE_KEY_BYTES_V1",
    },
    SyscallCostEntry {
        name: "emit_log",
        base: SC_EMIT_LOG.base,
        per_32b_input: SC_EMIT_LOG.per_32b_input,
        per_32b_output: SC_EMIT_LOG.per_32b_output,
        notes: "topics (topic_count * 32 input bytes; per 32B word) + declared data_len (output); no refunds",
    },
    SyscallCostEntry {
        name: "kernel_call",
        base: SC_KERNEL_CALL.base,
        per_32b_input: SC_KERNEL_CALL.per_32b_input,
        per_32b_output: SC_KERNEL_CALL.per_32b_output,
        notes: "synchronous VM-internal kernel call: request_len (per 32B input word) + declared out_len (per 32B output word); child VM gas charged separately; no receipts",
    },
    SyscallCostEntry {
        name: "keccak256",
        base: SC_KECCAK256.base,
        per_32b_input: SC_KECCAK256.per_32b_input,
        per_32b_output: SC_KECCAK256.per_32b_output,
        notes: "Keccak-256 hash precompile: in_len (per 32B input word, capped at MAX_PRECOMPILE_INPUT_BYTES_V1), fixed 32B output; read-only",
    },
    SyscallCostEntry {
        name: "ecrecover",
        base: SC_ECRECOVER.base,
        per_32b_input: SC_ECRECOVER.per_32b_input,
        per_32b_output: SC_ECRECOVER.per_32b_output,
        notes: "secp256k1 ECDSA address recovery precompile: fixed 128B EVM input (4x32B input words), fixed 32B output; read-only",
    },
    SyscallCostEntry {
        name: "muldiv256",
        base: SC_MULDIV256.base,
        per_32b_input: SC_MULDIV256.per_32b_input,
        per_32b_output: SC_MULDIV256.per_32b_output,
        notes: "checked 512-bit intermediate U256 mulDiv precompile: fixed 96B BE input (3x32B input words: a||y||d), fixed 32B BE output; read-only",
    },
];

/// The `gas-v1` schedule lookups (all tables are compiled-in constants).
///
/// `GasSchedule` is a zero-sized handle; [`GasSchedule::v1`] returns the one
/// static instance. There is no runtime parsing and no mutable state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GasSchedule;

static GAS_V1_SCHEDULE: GasSchedule = GasSchedule;

impl Default for GasSchedule {
    fn default() -> Self {
        Self
    }
}

impl GasSchedule {
    /// Const constructor (unit handle; all data lives in the const tables).
    pub const fn new() -> Self {
        Self
    }

    /// The canonical compiled-in `gas-v1` schedule.
    pub fn v1() -> &'static GasSchedule {
        &GAS_V1_SCHEDULE
    }

    /// Cost of one bytecode instruction, in abstract cycles.
    ///
    /// Returns a positive cost for every [`Opcode`] variant (exhaustive
    /// `opcode_category` mapping). Memory/page overlays and syscall costs are
    /// charged separately at the execution call sites.
    pub fn opcode(&self, op: Opcode) -> Gas {
        // Index directly by the wire opcode rather than branching twice per step.
        const COSTS: [u8; Opcode::Syscall as usize + 1] = {
            let mut costs = [0; Opcode::Syscall as usize + 1];
            let mut i = 0;
            while i < vm_spec::opcodes::ALL_OPCODES.len() {
                let op = vm_spec::opcodes::ALL_OPCODES[i];
                let cost = GasSchedule.category(opcode_category(op));
                assert!(cost > 0 && cost <= u8::MAX as Gas);
                costs[op as usize] = cost as u8;
                i += 1;
            }
            costs
        };
        Gas::from(COSTS[op as usize])
    }

    /// Cost of a named category from either compiled table (`opcode_costs`
    /// or `memory_costs`); see [`GasCategory`].
    pub const fn category(&self, c: GasCategory) -> Gas {
        match c {
            GasCategory::Assign => OPCODE_ASSIGN,
            GasCategory::Stack => OPCODE_STACK,
            GasCategory::Arith => OPCODE_ARITH,
            GasCategory::ShiftBitmanip => OPCODE_SHIFT_BITMANIP,
            GasCategory::Mul => OPCODE_MUL,
            GasCategory::DivRem => OPCODE_DIV_REM,
            GasCategory::Compare => OPCODE_COMPARE,
            GasCategory::Load => OPCODE_LOAD,
            GasCategory::Store => OPCODE_STORE,
            GasCategory::AddressOf => OPCODE_ADDRESS_OF,
            GasCategory::AllocStorage => OPCODE_ALLOC_STORAGE,
            GasCategory::FreeStorage => OPCODE_FREE_STORAGE,
            GasCategory::Cast => OPCODE_CAST,
            GasCategory::Aggregate => OPCODE_AGGREGATE,
            GasCategory::LayoutQuery => OPCODE_LAYOUT_QUERY,
            GasCategory::Branch => OPCODE_BRANCH,
            GasCategory::Switch => OPCODE_SWITCH,
            GasCategory::Label => OPCODE_LABEL,
            GasCategory::Call => OPCODE_CALL,
            GasCategory::Return => OPCODE_RETURN,
            GasCategory::Abort => OPCODE_ABORT,
            GasCategory::Syscall => OPCODE_SYSCALL,
            GasCategory::LoadWarmStackRodataAligned => MEM_LOAD_WARM_STACK_RODATA_ALIGNED,
            GasCategory::LoadColdStackRodata => MEM_LOAD_COLD_STACK_RODATA,
            GasCategory::LoadWarmHeapData => MEM_LOAD_WARM_HEAP_DATA,
            GasCategory::LoadColdHeapData => MEM_LOAD_COLD_HEAP_DATA,
            GasCategory::StoreWarmStack => MEM_STORE_WARM_STACK,
            GasCategory::StoreWarmHeapData => MEM_STORE_WARM_HEAP_DATA,
            GasCategory::StoreColdHeapData => MEM_STORE_COLD_HEAP_DATA,
            GasCategory::PageBoundaryCrossPenalty => MEM_PAGE_BOUNDARY_CROSS_PENALTY,
            GasCategory::PageFaultFirstTouch => MEM_PAGE_FAULT_FIRST_TOUCH,
            GasCategory::DirtyPageFirstWrite => MEM_DIRTY_PAGE_FIRST_WRITE,
            GasCategory::PredecodePerByte => MEM_PREDECODE_PER_BYTE,
            GasCategory::MemInit => MEM_MEM_INIT,
            GasCategory::MemCopyPer32b => MEM_COPY_PER_32B,
            GasCategory::MemZeroPer32b => MEM_ZERO_PER_32B,
        }
    }

    /// Look up a memory/page cost by its `gas-v1` JSON name; `None` if unknown.
    pub fn memory(&self, name: &str) -> Option<Gas> {
        match name {
            "load_warm_stack_rodata_aligned" => Some(MEM_LOAD_WARM_STACK_RODATA_ALIGNED),
            "load_cold_stack_rodata" => Some(MEM_LOAD_COLD_STACK_RODATA),
            "load_warm_heap_data" => Some(MEM_LOAD_WARM_HEAP_DATA),
            "load_cold_heap_data" => Some(MEM_LOAD_COLD_HEAP_DATA),
            "store_warm_stack" => Some(MEM_STORE_WARM_STACK),
            "store_warm_heap_data" => Some(MEM_STORE_WARM_HEAP_DATA),
            "store_cold_heap_data" => Some(MEM_STORE_COLD_HEAP_DATA),
            "page_boundary_cross_penalty" => Some(MEM_PAGE_BOUNDARY_CROSS_PENALTY),
            "page_fault_first_touch" => Some(MEM_PAGE_FAULT_FIRST_TOUCH),
            "dirty_page_first_write" => Some(MEM_DIRTY_PAGE_FIRST_WRITE),
            "predecode_per_byte" => Some(MEM_PREDECODE_PER_BYTE),
            "mem_init" => Some(MEM_MEM_INIT),
            "mem_copy_per_32b" => Some(MEM_COPY_PER_32B),
            "mem_zero_per_32b" => Some(MEM_ZERO_PER_32B),
            _ => None,
        }
    }

    /// Checked load-time `mem_init` charge for `bytes` initialized at program
    /// load (`bytes * mem_init`). Overflow returns `GasOverflow` (402).
    pub fn mem_init_cost(&self, bytes: u64) -> Result<Gas, ErrorCode> {
        bytes
            .checked_mul(self.category(GasCategory::MemInit))
            .ok_or(ErrorCode::GasOverflow)
    }

    /// Syscall-specific cost entry for a v1 syscall ID (1..=11), else `None`.
    ///
    /// For `STORAGE_READ` (ID 3) this returns the **warm** entry
    /// (`storage_read_warm`); the host warm set selects warm vs cold, and the
    /// cold entry is available through [`Self::syscall_by_name`] or
    /// [`Self::storage_read`]. The total syscall charge also includes
    /// [`Self::syscall_dispatch_base`] (30).
    pub fn syscall(&self, id: SyscallId) -> Option<&'static SyscallCost> {
        match id {
            syscall_ids::GAS_LEFT => Some(&SC_GAS_LEFT_CELL),
            syscall_ids::READ_CONTEXT => Some(&SC_READ_CONTEXT_CELL),
            syscall_ids::STORAGE_READ => Some(&SC_STORAGE_READ_WARM_CELL),
            syscall_ids::STORAGE_WRITE => Some(&SC_STORAGE_WRITE_CELL),
            syscall_ids::STORAGE_REMOVE => Some(&SC_STORAGE_REMOVE_CELL),
            syscall_ids::EMIT_LOG => Some(&SC_EMIT_LOG_CELL),
            syscall_ids::KERNEL_CALL => Some(&SC_KERNEL_CALL_CELL),
            syscall_ids::KECCAK256 => Some(&SC_KECCAK256_CELL),
            syscall_ids::ECRECOVER => Some(&SC_ECRECOVER_CELL),
            syscall_ids::MULDIV256 => Some(&SC_MULDIV256_CELL),
            _ => None,
        }
    }

    /// Fixed dispatch base added to every syscall (30).
    pub fn syscall_dispatch_base(&self) -> Gas {
        SYSCALL_DISPATCH_BASE_V1
    }

    /// Look up a syscall cost entry by its `gas-v1` JSON name (including
    /// `dispatch_base`, `storage_read_warm`, `storage_read_cold`), else `None`.
    pub fn syscall_by_name(&self, name: &str) -> Option<&'static SyscallCost> {
        match name {
            "dispatch_base" => Some(&SC_DISPATCH_BASE_CELL),
            "gas_left" => Some(&SC_GAS_LEFT_CELL),
            "read_context" => Some(&SC_READ_CONTEXT_CELL),
            "storage_read_warm" => Some(&SC_STORAGE_READ_WARM_CELL),
            "storage_read_cold" => Some(&SC_STORAGE_READ_COLD_CELL),
            "storage_write" => Some(&SC_STORAGE_WRITE_CELL),
            "storage_remove" => Some(&SC_STORAGE_REMOVE_CELL),
            "emit_log" => Some(&SC_EMIT_LOG_CELL),
            "kernel_call" => Some(&SC_KERNEL_CALL_CELL),
            "keccak256" => Some(&SC_KECCAK256_CELL),
            "ecrecover" => Some(&SC_ECRECOVER_CELL),
            "muldiv256" => Some(&SC_MULDIV256_CELL),
            _ => None,
        }
    }

    /// `storage_read` entry for the host-decided warm state (`true` = warm).
    pub fn storage_read(&self, warm: bool) -> &'static SyscallCost {
        if warm {
            &SC_STORAGE_READ_WARM_CELL
        } else {
            &SC_STORAGE_READ_COLD_CELL
        }
    }

    /// Compiled `opcode_costs` table (for conformance diff against JSON).
    pub fn opcode_costs(&self) -> &'static [OpcodeCostEntry] {
        &OPCODE_COST_TABLE_V1
    }

    /// Compiled `memory_costs` table (for conformance diff against JSON).
    pub fn memory_costs(&self) -> &'static [MemoryCostEntry] {
        &MEMORY_COST_TABLE_V1
    }

    /// Compiled `syscall_costs` table (for conformance diff against JSON).
    pub fn syscall_costs(&self) -> &'static [SyscallCostEntry] {
        &SYSCALL_COST_TABLE_V1
    }

    /// Look up an opcode-cost category by its JSON `name`.
    pub fn opcode_cost_by_name(&self, name: &str) -> Option<Gas> {
        let mut i = 0usize;
        while i < OPCODE_COST_TABLE_V1.len() {
            if OPCODE_COST_TABLE_V1[i].name == name {
                return Some(OPCODE_COST_TABLE_V1[i].cost);
            }
            i += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_spec::opcodes::ALL_OPCODES;
    use vm_spec::syscalls::v1 as ids;

    #[test]
    fn words32_rounds_up_to_32_byte_words() {
        assert_eq!(words32(0), 0);
        assert_eq!(words32(1), 1);
        assert_eq!(words32(31), 1);
        assert_eq!(words32(32), 1);
        assert_eq!(words32(33), 2);
        assert_eq!(words32(64), 2);
        assert_eq!(words32(4096), 128);
        assert_eq!(words32(32 * 1000 + 1), 1001);
        assert_eq!(words32(u64::MAX), 576_460_752_303_423_488);
    }

    #[test]
    fn meter_charges_refunds_and_reports_out_of_gas() {
        let mut meter = GasMeter::new(1000);
        assert_eq!(meter.limit(), 1000);
        assert_eq!(meter.remaining(), 1000);
        assert_eq!(meter.consumed(), 0);

        meter.charge(100).expect("charge 100");
        assert_eq!(meter.remaining(), 900);
        assert_eq!(meter.consumed(), 100);

        // Exact charge succeeds; zero charge is always free.
        meter.charge(900).expect("charge exact remainder");
        assert_eq!(meter.remaining(), 0);
        assert_eq!(meter.consumed(), 1000);
        meter.charge(0).expect("zero charge");

        // Out of gas leaves the meter unchanged and returns 400.
        assert_eq!(meter.charge(1), Err(ErrorCode::OutOfGas));
        assert_eq!(meter.remaining(), 0);
        assert_eq!(meter.consumed(), 1000);

        meter.refund(50);
        assert_eq!(meter.remaining(), 50);
        assert_eq!(meter.consumed(), 950);

        // Refund is capped at the limit (divergence from ashen's unbounded add).
        meter.refund(u64::MAX);
        assert_eq!(meter.remaining(), 1000);
        assert_eq!(meter.consumed(), 0);
    }

    #[test]
    fn schedule_identity_and_spot_costs() {
        let schedule = GasSchedule::v1();
        assert_eq!(schedule.syscall_dispatch_base(), 30);
        assert_eq!(schedule.syscall_dispatch_base(), SYSCALL_DISPATCH_BASE_V1);

        // Transferred ashen opcode anchors.
        assert_eq!(schedule.opcode(Opcode::BinaryAdd), 1);
        assert_eq!(schedule.opcode(Opcode::BinaryShl), 2);
        assert_eq!(schedule.opcode(Opcode::Jump), 2);
        assert_eq!(schedule.opcode(Opcode::BinaryMul), 5);
        assert_eq!(schedule.opcode(Opcode::BinaryDiv), 20);
        assert_eq!(schedule.opcode(Opcode::BinaryRem), 20);

        // New MIR/bytecode-op categories.
        assert_eq!(schedule.opcode(Opcode::PushConst), 1);
        assert_eq!(schedule.opcode(Opcode::GetLocal), 1);
        assert_eq!(schedule.opcode(Opcode::Pop), 1);
        assert_eq!(schedule.opcode(Opcode::Load), 2);
        assert_eq!(schedule.opcode(Opcode::Store), 2);
        assert_eq!(schedule.opcode(Opcode::AddressOf), 1);
        assert_eq!(schedule.opcode(Opcode::AllocStorage), 50);
        assert_eq!(schedule.opcode(Opcode::FreeStorage), 2);
        assert_eq!(schedule.opcode(Opcode::Cast), 2);
        assert_eq!(schedule.opcode(Opcode::Construct), 4);
        assert_eq!(schedule.opcode(Opcode::SizeOf), 1);
        assert_eq!(schedule.opcode(Opcode::Switch), 2);
        assert_eq!(schedule.opcode(Opcode::Call), 10);
        assert_eq!(schedule.opcode(Opcode::Return), 5);
        assert_eq!(schedule.opcode(Opcode::Abort), 1);
        assert_eq!(schedule.opcode(Opcode::Syscall), 1);
        assert_eq!(schedule.opcode(Opcode::BinaryEq), 1);

        // Transferred ashen memory numbers.
        assert_eq!(schedule.memory("load_warm_stack_rodata_aligned"), Some(2));
        assert_eq!(schedule.memory("load_cold_stack_rodata"), Some(6));
        assert_eq!(schedule.memory("load_warm_heap_data"), Some(4));
        assert_eq!(schedule.memory("load_cold_heap_data"), Some(10));
        assert_eq!(schedule.memory("store_warm_stack"), Some(2));
        assert_eq!(schedule.memory("store_warm_heap_data"), Some(6));
        assert_eq!(schedule.memory("store_cold_heap_data"), Some(12));
        assert_eq!(schedule.memory("page_boundary_cross_penalty"), Some(4));
        assert_eq!(schedule.memory("page_fault_first_touch"), Some(50));
        assert_eq!(schedule.memory("dirty_page_first_write"), Some(10));
        assert_eq!(schedule.memory("predecode_per_byte"), Some(1));
        assert_eq!(schedule.memory("mem_init"), Some(1));
        assert_eq!(schedule.mem_init_cost(0), Ok(0));
        assert_eq!(schedule.mem_init_cost(4096), Ok(4096));
        assert_eq!(schedule.mem_init_cost(u64::MAX), Ok(u64::MAX));
        assert_eq!(schedule.memory("not_a_cost"), None);
    }

    #[test]
    fn every_opcode_has_a_positive_cost() {
        let schedule = GasSchedule::v1();
        for &op in &ALL_OPCODES {
            let cost = schedule.opcode(op);
            assert!(cost > 0);
            assert_eq!(cost, schedule.category(opcode_category(op)));
        }
    }

    #[test]
    fn compiled_tables_agree_with_lookup_methods() {
        let schedule = GasSchedule::v1();

        assert_eq!(schedule.opcode_costs().len(), 22);
        for entry in schedule.opcode_costs() {
            let category = GasCategory::from_name(entry.name).expect("category name");
            assert_eq!(category.as_str(), entry.name);
            assert_eq!(schedule.category(category), entry.cost);
            assert_eq!(schedule.opcode_cost_by_name(entry.name), Some(entry.cost));
        }

        assert_eq!(schedule.memory_costs().len(), 14);
        for entry in schedule.memory_costs() {
            let category = GasCategory::from_name(entry.name).expect("category name");
            assert_eq!(category.as_str(), entry.name);
            assert_eq!(schedule.category(category), entry.cost);
            assert_eq!(schedule.memory(entry.name), Some(entry.cost));
        }

        assert_eq!(schedule.syscall_costs().len(), 12);
        let mut i = 0usize;
        while i < schedule.syscall_costs().len() {
            let entry = &schedule.syscall_costs()[i];
            let cost = schedule.syscall_by_name(entry.name).expect("syscall name");
            assert_eq!(cost.base, entry.base);
            assert_eq!(cost.per_32b_input, entry.per_32b_input);
            assert_eq!(cost.per_32b_output, entry.per_32b_output);
            assert_eq!(schedule.syscall_by_name("missing"), None);
            i += 1;
        }
    }

    #[test]
    fn syscall_ids_and_warm_cold_mapping() {
        let schedule = GasSchedule::v1();

        assert_eq!(schedule.syscall(ids::GAS_LEFT).expect("gas_left").base, 5);
        assert_eq!(schedule.syscall(ids::READ_CONTEXT).expect("ctx").base, 20);
        assert_eq!(
            schedule.syscall(ids::STORAGE_READ).expect("read").base,
            8_000
        );
        assert_eq!(
            schedule
                .syscall(ids::STORAGE_READ)
                .expect("read")
                .per_32b_output,
            4
        );
        assert_eq!(
            schedule
                .syscall(ids::STORAGE_READ)
                .expect("read")
                .per_32b_input,
            4
        );
        assert_eq!(
            schedule.syscall(ids::STORAGE_WRITE).expect("write").base,
            32_000
        );
        assert_eq!(
            schedule
                .syscall(ids::STORAGE_WRITE)
                .expect("write")
                .per_32b_input,
            8
        );
        // v1 does not schedule prefix scan: the adapter returns 603.
        assert_eq!(schedule.syscall(ids::STORAGE_SCAN_RANGE), None);
        let kernel_call = schedule.syscall(ids::KERNEL_CALL).expect("kernel_call");
        assert_eq!(kernel_call.base, 500);
        assert_eq!(kernel_call.per_32b_input, 4);
        assert_eq!(kernel_call.per_32b_output, 4);
        let keccak256 = schedule.syscall(ids::KECCAK256).expect("keccak256");
        assert_eq!(keccak256.base, 2_000);
        assert_eq!(keccak256.per_32b_input, 6);
        assert_eq!(keccak256.per_32b_output, 0);
        assert_eq!(schedule.syscall_by_name("keccak256"), Some(keccak256));
        let ecrecover = schedule.syscall(ids::ECRECOVER).expect("ecrecover");
        assert_eq!(ecrecover.base, 3_000);
        assert_eq!(ecrecover.per_32b_input, 4);
        assert_eq!(ecrecover.per_32b_output, 0);
        assert_eq!(schedule.syscall_by_name("ecrecover"), Some(ecrecover));
        let muldiv256 = schedule.syscall(ids::MULDIV256).expect("muldiv256");
        assert_eq!(muldiv256.base, 5_000);
        assert_eq!(muldiv256.per_32b_input, 8);
        assert_eq!(muldiv256.per_32b_output, 0);
        assert_eq!(schedule.syscall_by_name("muldiv256"), Some(muldiv256));
        assert_eq!(schedule.syscall(ids::EMIT_LOG).expect("log").base, 6_000);
        assert_eq!(
            schedule.syscall(ids::EMIT_LOG).expect("log").per_32b_input,
            800
        );
        assert_eq!(
            schedule.syscall(ids::EMIT_LOG).expect("log").per_32b_output,
            160
        );

        // Cold storage read is the second entry for ID 3.
        let cold = schedule.storage_read(false);
        assert_eq!(cold.base, 24_000);
        assert_eq!(cold.per_32b_output, 8);
        assert_eq!(cold.per_32b_input, 8);
        assert_eq!(schedule.syscall_by_name("storage_read_cold"), Some(cold));
        assert_eq!(schedule.storage_read(true).base, 8_000);

        let remove = schedule.syscall(ids::STORAGE_REMOVE).expect("remove");
        assert_eq!(remove.base, 12_000);
        assert_eq!(remove.per_32b_input, 4);
        assert_eq!(remove.per_32b_output, 0);
        // Unassigned/reserved IDs have no cost entry.
        for id in [0u32, 12, 13, 63, 64, 65, u32::MAX] {
            assert_eq!(schedule.syscall(id), None);
        }
        // Dispatch base matches the table entry.
        let dispatch = schedule.syscall_by_name("dispatch_base").expect("dispatch");
        assert_eq!(dispatch.base, 30);
        assert_eq!(schedule.syscall_dispatch_base(), dispatch.base);
    }
}
