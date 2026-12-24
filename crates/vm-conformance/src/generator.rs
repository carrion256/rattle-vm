//! Seeded deterministic Rattle-free valid-program generator and invariant sweep
//! (Covey #3334).
//!
//! Generates bounded, reproducible `.rvm` v1 containers directly from `vm-spec`
//! encodings — with no Rattle compiler or oracle binary dependency — spanning:
//!
//! 1. **Control** (`JUMP`, `JUMP_IF_ZERO`, `SWITCH`, `EXIT`, `LABEL`, bounded loops, `ABORT`, `UNREACHABLE`)
//! 2. **Operands & literals** (`Unit`, `Bool`, signed/unsigned 8/16/32/64-bit consts, `PUSH_STATIC`, `POP`, `DUP`, `SWAP`, locals)
//! 3. **Arithmetic & casts** (unary/binary ops across modes, comparisons, three-way, all 4 casts, intentional `Overflow`/`DivisionByZero`/`ShiftOutOfRange` traps)
//! 4. **Aggregates** (`Record`, `Enum`, `Array`, `CONSTRUCT`, `EXTRACT`, `VARIANT_OF`, `SIZE_OF`, `ALIGN_OF`, aggregate locals)
//! 5. **Memory & projections** (`ALLOC_STORAGE`, `FREE_STORAGE`, `LOAD`, `STORE`, `ADDRESS_OF`, `VARIANT_AT`, `PtrEq`, `PtrNe`, `Field`/`Element`/`Further`/`Unaligned`, and 3xx memory faults)
//! 6. **Calls & recursion** (multi-function direct `CALL`, scalar & aggregate params/returns, bounded recursion with frame-depth variations)
//! 7. **Syscalls** (`GAS_LEFT`, `READ_CONTEXT`, `STORAGE_READ`/`WRITE`/`REMOVE`, `EMIT_LOG`, deferred `STORAGE_SCAN_RANGE` 603, and 501 traps)
//! 8. **Raw entry ABI** (`new_with_entry`, `(ptr, len)` heap buffer reads, selector 0 and non-zero export selectors)
//!
//! Every generated program is checked for validator acceptance, expected
//! exit/return/trap behavior, gas conservation & monotonicity, zero VM
//! divergence across gas / memory-size / call-depth variations, no post-OOG
//! effects (storage/logs/memory/meter), and bit-identical deterministic reruns.

use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::corpus::{
    array_type, bool_type, build_rvm, build_rvm_full, build_rvm_with_statics, enum_type, int_type,
    load_cost_for, push_u32, record_type, ref_type, unit_type, CodeBuilder, FnSpec, StaticSpec,
    DEFAULT_GAS_LIMIT, DEFAULT_MEMORY_SIZE,
};
use crate::{ExpectedExit, SyscallCall, SyscallStrategy, TestSyscallHost};
use vm_exec_core::op::{OperandRef, Projection};
use vm_exec_core::ExitReason;
use vm_interp::{Interpreter, RunError};
use vm_spec::limits::ResourceLimits;
use vm_spec::opcodes::{AbortKind, ArithMode, ArithType, Opcode};
use vm_spec::syscalls::v1 as syscall_v1;
use vm_spec::ErrorCode;
use vm_syscalls::{TestSyscallHandler, TestSyscallMode};
use vm_types::{Gas, GuestAddr, Word};

/// Fixed default seed for the deterministic Phase-1 generator sweep.
pub const DEFAULT_GENERATOR_SEED: u64 = 0x5256_4D31_C0DE_3334;

/// Default number of cases per program family (8 families * 12 = 96 bounded cases).
pub const DEFAULT_CASES_PER_FAMILY: usize = 12;

/// Hard step cap per generated case so sweeps always stay bounded and fast.
pub const DEFAULT_GENERATOR_MAX_STEPS: u64 = 4_096;

/// Memory sizes used to assert zero VM divergence under linear-memory variations.
pub const MEMORY_VARIATION_SIZES: [GuestAddr; 3] =
    [3 * 1024 * 1024, DEFAULT_MEMORY_SIZE, 8 * 1024 * 1024];

/// Program families produced by [`generate_programs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProgramFamily {
    Control,
    OperandsAndLiterals,
    ArithmeticAndCasts,
    Aggregates,
    MemoryAndProjections,
    CallsAndRecursion,
    Syscalls,
    RawEntry,
}

/// All 8 generator families, in deterministic order.
pub const ALL_FAMILIES: [ProgramFamily; 8] = [
    ProgramFamily::Control,
    ProgramFamily::OperandsAndLiterals,
    ProgramFamily::ArithmeticAndCasts,
    ProgramFamily::Aggregates,
    ProgramFamily::MemoryAndProjections,
    ProgramFamily::CallsAndRecursion,
    ProgramFamily::Syscalls,
    ProgramFamily::RawEntry,
];

/// Configuration for [`generate_programs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeneratorConfig {
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Number of cases generated for each [`ProgramFamily`].
    pub cases_per_family: usize,
    /// Per-case step limit.
    pub max_steps: u64,
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            seed: DEFAULT_GENERATOR_SEED,
            cases_per_family: DEFAULT_CASES_PER_FAMILY,
            max_steps: DEFAULT_GENERATOR_MAX_STEPS,
        }
    }
}

/// One reproducible generated valid `.rvm` test case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedProgram {
    /// Stable index within the generated batch.
    pub id: usize,
    /// Human-readable deterministic case label.
    pub name: String,
    /// Construct family represented by this case.
    pub family: ProgramFamily,
    /// Canonically packed `.rvm` v1 container bytes.
    pub bytecode: Vec<u8>,
    /// Entry function index (`FUNCTIONS` table).
    pub entry_fn: u32,
    /// Optional raw entry input bytes (`new_with_entry` when `Some`).
    pub raw_input: Option<Vec<u8>>,
    /// Generous gas limit for normal reference execution.
    pub gas_limit: Gas,
    /// Bounded step cap.
    pub max_steps: u64,
    /// Expected terminal exit classification.
    pub expected_exit: ExpectedExit,
    /// Exact expected return slot when `expected_exit == ExpectedExit::Ok` and not `GAS_LEFT`-dependent.
    pub expected_return: Option<Word>,
    /// True when the return value linearly includes a `GAS_LEFT` reading.
    pub gas_dependent_return: bool,
    /// Expected peak `frames.len()` reached during execution.
    pub expected_peak_call_depth: u32,
    /// True when syscall arguments embed `StorageStack` pointers whose numeric value shifts with memory size.
    pub uses_storage_ptrs_in_syscalls: bool,
}

/// Deterministic `SplitMix64` PRNG (no external dependency, cross-platform identical).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn pick(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }

    pub fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        lo + (self.next_u64() % (hi_inclusive - lo + 1))
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xFF) as u8);
        }
        out
    }
}

fn gen_control_case(
    id: usize,
    slot: usize,
    rng: &mut SplitMix64,
    max_steps: u64,
) -> GeneratedProgram {
    match slot % 3 {
        0 => {
            // Bounded countdown loop: acc starts at `init`, adds `step` for `iters` iterations,
            // exits via EXIT when counter == 0.
            let init = rng.range_u64(1, 50);
            let step = rng.range_u64(1, 17);
            let iters = rng.range_u64(1, 10);
            let expected = init + step * iters;

            let mut cb = CodeBuilder::new();
            let l_loop = cb.new_label();
            let l_exit = cb.new_label();
            let l_body = cb.new_label();

            cb.push_const(0); // init
            cb.set_local(0); // acc
            cb.push_const(1); // iters
            cb.set_local(1); // counter

            cb.bind_label(l_loop);
            cb.label_marker(1);
            cb.get_local(1);
            cb.push_const(2); // 0
            cb.arith(Opcode::BinaryNe, ArithType::U64, ArithMode::Strict);
            cb.jump_if_zero(l_exit);
            cb.jump(l_body);

            cb.bind_label(l_body);
            cb.get_local(0);
            cb.push_const(3); // step
            cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
            cb.set_local(0);

            cb.get_local(1);
            cb.push_const(4); // 1
            cb.arith(Opcode::BinarySub, ArithType::U64, ArithMode::Strict);
            cb.set_local(1);
            cb.jump(l_loop);

            cb.bind_label(l_exit);
            let l_done = cb.new_label();
            cb.exit_to(l_done);

            cb.bind_label(l_done);
            cb.get_local(0);
            cb.ret();

            let code = cb.finish();
            let spec =
                FnSpec::with_locals(code.len() as u32, 0, 0, 2, 0, 0, &[(0, None), (0, None)]);
            let bytecode = build_rvm(
                &[int_type(8, false)],
                &[(0, init), (0, iters), (0, 0), (0, step), (0, 1)],
                &[spec],
                code,
            );
            GeneratedProgram {
                id,
                name: format!("control_loop_{slot}"),
                family: ProgramFamily::Control,
                bytecode,
                entry_fn: 0,
                raw_input: None,
                gas_limit: DEFAULT_GAS_LIMIT,
                max_steps,
                expected_exit: ExpectedExit::Ok,
                expected_return: Some(expected),
                gas_dependent_return: false,
                expected_peak_call_depth: 0,
                uses_storage_ptrs_in_syscalls: false,
            }
        }
        1 => {
            // Seeded SWITCH with 3..=5 strictly increasing keys + otherwise arm.
            let n_arms = 3 + rng.pick(3);
            let mut keys = Vec::with_capacity(n_arms);
            let mut values = Vec::with_capacity(n_arms);
            let mut cursor = rng.range_u64(1, 10);
            for _ in 0..n_arms {
                keys.push(cursor);
                values.push(rng.range_u64(100, 999));
                cursor += rng.range_u64(2, 11);
            }
            let otherwise_val = rng.range_u64(1000, 1999);
            let hit_arm = rng.pick(n_arms + 1);
            let (scrutinee, expected) = if hit_arm < n_arms {
                (keys[hit_arm], values[hit_arm])
            } else {
                (cursor + 7, otherwise_val)
            };

            let mut cb = CodeBuilder::new();
            let arm_labels: Vec<usize> = (0..n_arms).map(|_| cb.new_label()).collect();
            let l_other = cb.new_label();
            let entries: Vec<(u64, usize)> = keys
                .iter()
                .copied()
                .zip(arm_labels.iter().copied())
                .collect();

            cb.push_const(0); // scrutinee
            cb.switch(&entries, l_other);
            for (idx, &lbl) in arm_labels.iter().enumerate() {
                cb.bind_label(lbl);
                cb.push_const((idx + 1) as u32);
                cb.ret();
            }
            cb.bind_label(l_other);
            cb.push_const((n_arms + 1) as u32);
            cb.ret();

            let code = cb.finish();
            let mut consts = vec![(0u32, scrutinee)];
            for &val in &values {
                consts.push((0, val));
            }
            consts.push((0, otherwise_val));
            let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 1, 0, 0, &[]);
            let bytecode = build_rvm(&[int_type(8, false)], &consts, &[spec], code);
            GeneratedProgram {
                id,
                name: format!("control_switch_{slot}"),
                family: ProgramFamily::Control,
                bytecode,
                entry_fn: 0,
                raw_input: None,
                gas_limit: DEFAULT_GAS_LIMIT,
                max_steps,
                expected_exit: ExpectedExit::Ok,
                expected_return: Some(expected),
                gas_dependent_return: false,
                expected_peak_call_depth: 0,
                uses_storage_ptrs_in_syscalls: false,
            }
        }
        _ => {
            // Seeded terminal trap: all 5 AbortKinds + Unreachable.
            let mut cb = CodeBuilder::new();
            let expected_code = match (slot / 3) % 6 {
                0 => {
                    cb.abort(AbortKind::UserAbort);
                    ErrorCode::UserAbort
                }
                1 => {
                    cb.abort(AbortKind::StackOverflow);
                    ErrorCode::StackOverflow
                }
                2 => {
                    cb.abort(AbortKind::HeapOverflow);
                    ErrorCode::HeapOverflow
                }
                3 => {
                    cb.abort(AbortKind::TypeOverflow);
                    ErrorCode::TypeOverflow
                }
                4 => {
                    cb.abort(AbortKind::TableOverflow);
                    ErrorCode::TableOverflow
                }
                _ => {
                    cb.unreachable();
                    ErrorCode::Unreachable
                }
            };
            let code = cb.finish();
            let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 0, 0, 0, &[]);
            let bytecode = build_rvm(&[int_type(8, false)], &[], &[spec], code);
            GeneratedProgram {
                id,
                name: format!("control_trap_{slot}"),
                family: ProgramFamily::Control,
                bytecode,
                entry_fn: 0,
                raw_input: None,
                gas_limit: DEFAULT_GAS_LIMIT,
                max_steps,
                expected_exit: ExpectedExit::Trap(expected_code),
                expected_return: None,
                gas_dependent_return: false,
                expected_peak_call_depth: 0,
                uses_storage_ptrs_in_syscalls: false,
            }
        }
    }
}

fn gen_operands_literals_case(
    id: usize,
    slot: usize,
    rng: &mut SplitMix64,
    max_steps: u64,
) -> GeneratedProgram {
    // Types: 0=u64, 1=u8, 2=u16, 3=u32, 4=i16, 5=bool, 6=Unit, 7=Ref.
    let v_u8 = (rng.next_u64() & 0xFF) as u8;
    let v_u16 = (rng.next_u64() & 0xFFFF) as u16;
    let v_u32 = (rng.next_u64() & 0xFFFF_FFFF) as u32;
    let v_bool = rng.pick(2) as u64;
    let static_word = rng.next_u64() & 0x0000_FFFF_FFFF_FFFF;
    let static_bytes = static_word.to_le_bytes();
    let v_i16_pos = rng.range_u64(1, 500) as u16;

    // Expression:
    // (u64(v_u8) + u64(v_u16) + u64(v_u32) + v_bool + u64(v_i16_pos)) ^ static_word
    // Also exercises Unit const + POP, DUP + POP, SWAP + SUB (non-commutative).
    let lhs = u64::from(v_u8) + u64::from(v_u16) + u64::from(v_u32) + v_bool + u64::from(v_i16_pos);
    let expected = (lhs ^ static_word).wrapping_add(u64::from(v_u16).wrapping_sub(u64::from(v_u8)));

    let mut cb = CodeBuilder::new();
    cb.push_const(5); // Unit
    cb.pop();
    cb.push_static(0);
    cb.set_local(0);

    cb.push_const(0); // u8
    cb.cast(Opcode::Cast, 1, 0);
    cb.push_const(1); // u16
    cb.cast(Opcode::Cast, 2, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.push_const(2); // u32
    cb.cast(Opcode::Cast, 3, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.push_const(3); // bool
    cb.cast(Opcode::Cast, 5, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.push_const(4); // i16 positive
    cb.cast(Opcode::Cast, 4, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.place_op(Opcode::Load, OperandRef::Local(0), 0, &[]);
    cb.arith(Opcode::BinaryBitXor, ArithType::U64, ArithMode::Strict);
    cb.dup();
    cb.pop();
    cb.set_local(1);

    // Push u8 then u16, SWAP -> [u16, u8], wrapping sub -> u16 - u8
    cb.push_const(0);
    cb.cast(Opcode::Cast, 1, 0);
    cb.push_const(1);
    cb.cast(Opcode::Cast, 2, 0);
    cb.swap();
    cb.arith(Opcode::BinarySub, ArithType::U64, ArithMode::Wrapping);

    cb.get_local(1);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Wrapping);
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[(7, None), (0, None)]);
    let bytecode = build_rvm_with_statics(
        &[
            int_type(8, false), // 0: u64
            int_type(1, false), // 1: u8
            int_type(2, false), // 2: u16
            int_type(4, false), // 3: u32
            int_type(2, true),  // 4: i16
            bool_type(),        // 5: bool
            unit_type(),        // 6: Unit
            ref_type(),         // 7: Ref
        ],
        &[
            (1, u64::from(v_u8)),
            (2, u64::from(v_u16)),
            (3, u64::from(v_u32)),
            (5, v_bool),
            (4, u64::from(v_i16_pos)),
            (6, 0),
        ],
        &[StaticSpec {
            align: 8,
            bytes: &static_bytes,
        }],
        &[spec],
        code,
    );
    GeneratedProgram {
        id,
        name: format!("operands_literals_{slot}"),
        family: ProgramFamily::OperandsAndLiterals,
        bytecode,
        entry_fn: 0,
        raw_input: None,
        gas_limit: DEFAULT_GAS_LIMIT,
        max_steps,
        expected_exit: ExpectedExit::Ok,
        expected_return: Some(expected),
        gas_dependent_return: false,
        expected_peak_call_depth: 0,
        uses_storage_ptrs_in_syscalls: false,
    }
}

fn gen_arith_casts_case(
    id: usize,
    slot: usize,
    rng: &mut SplitMix64,
    max_steps: u64,
) -> GeneratedProgram {
    if slot % 4 == 3 {
        // Intentional deterministic arithmetic traps: DivByZero, Strict Add Overflow, ShiftOutOfRange.
        let mut cb = CodeBuilder::new();
        let (consts, expected_err) = match (slot / 4) % 3 {
            0 => {
                let x = rng.range_u64(1, 1000);
                cb.push_const(0);
                cb.push_const(1);
                cb.arith(Opcode::BinaryDiv, ArithType::U64, ArithMode::Strict);
                cb.ret();
                (vec![(0, x), (0, 0)], ErrorCode::DivisionByZero)
            }
            1 => {
                let delta = rng.range_u64(1, 100);
                cb.push_const(0);
                cb.push_const(1);
                cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
                cb.ret();
                (vec![(0, u64::MAX), (0, delta)], ErrorCode::Overflow)
            }
            _ => {
                let shift = rng.range_u64(64, 128);
                cb.push_const(0);
                cb.push_const(1);
                cb.arith(Opcode::BinaryShl, ArithType::U64, ArithMode::Strict);
                cb.ret();
                (vec![(0, 1), (0, shift)], ErrorCode::ShiftOutOfRange)
            }
        };
        let code = cb.finish();
        let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 2, 0, 0, &[]);
        let bytecode = build_rvm(&[int_type(8, false)], &consts, &[spec], code);
        return GeneratedProgram {
            id,
            name: format!("arith_trap_{slot}"),
            family: ProgramFamily::ArithmeticAndCasts,
            bytecode,
            entry_fn: 0,
            raw_input: None,
            gas_limit: DEFAULT_GAS_LIMIT,
            max_steps,
            expected_exit: ExpectedExit::Trap(expected_err),
            expected_return: None,
            gas_dependent_return: false,
            expected_peak_call_depth: 0,
            uses_storage_ptrs_in_syscalls: false,
        };
    }

    // Randomized arithmetic + bitmanip + casts expression with exact Rust oracle.
    let a = rng.next_u64();
    let b = rng.range_u64(1, 0xFFFF_FFFF);
    let shift = rng.range_u64(0, 63);
    let mut acc = a.wrapping_add(b);
    acc = acc.wrapping_mul(b | 1);
    acc = acc.rotate_left(shift as u32);
    let div_res = acc / (b | 1);
    let rem_res = acc % (b | 1);
    let trunc_u16 = (div_res & 0xFFFF) as u16;
    let sat_u8 = rem_res.min(255) as u8;
    let bit_res = (div_res ^ rem_res).count_ones() as u64;
    let expected = u64::from(trunc_u16)
        .wrapping_add(u64::from(sat_u8))
        .wrapping_add(bit_res);

    let mut cb = CodeBuilder::new();
    cb.push_const(0); // a
    cb.push_const(1); // b
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Wrapping);
    cb.push_const(2); // b | 1
    cb.arith(Opcode::BinaryMul, ArithType::U64, ArithMode::Wrapping);
    cb.push_const(3); // shift
    cb.arith(Opcode::BinaryRotateLeft, ArithType::U64, ArithMode::Strict);
    cb.set_local(0); // acc

    cb.get_local(0);
    cb.push_const(2);
    cb.arith(Opcode::BinaryDiv, ArithType::U64, ArithMode::Strict);
    cb.set_local(1); // div_res

    cb.get_local(0);
    cb.push_const(2);
    cb.arith(Opcode::BinaryRem, ArithType::U64, ArithMode::Strict);
    cb.set_local(2); // rem_res

    cb.get_local(1);
    cb.cast(Opcode::TruncatingCast, 0, 1); // u64 -> u16
    cb.cast(Opcode::Cast, 1, 0);

    cb.get_local(2);
    cb.cast(Opcode::SaturatingCast, 0, 2); // u64 -> u8
    cb.cast(Opcode::Cast, 2, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Wrapping);

    cb.get_local(1);
    cb.get_local(2);
    cb.arith(Opcode::BinaryBitXor, ArithType::U64, ArithMode::Strict);
    cb.arith(Opcode::UnaryCountOnes, ArithType::U64, ArithMode::Strict);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Wrapping);
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(
        code.len() as u32,
        0,
        0,
        3,
        0,
        0,
        &[(0, None), (0, None), (0, None)],
    );
    let bytecode = build_rvm(
        &[int_type(8, false), int_type(2, false), int_type(1, false)],
        &[(0, a), (0, b), (0, b | 1), (0, shift)],
        &[spec],
        code,
    );
    GeneratedProgram {
        id,
        name: format!("arith_casts_{slot}"),
        family: ProgramFamily::ArithmeticAndCasts,
        bytecode,
        entry_fn: 0,
        raw_input: None,
        gas_limit: DEFAULT_GAS_LIMIT,
        max_steps,
        expected_exit: ExpectedExit::Ok,
        expected_return: Some(expected),
        gas_dependent_return: false,
        expected_peak_call_depth: 0,
        uses_storage_ptrs_in_syscalls: false,
    }
}

fn gen_aggregates_case(
    id: usize,
    slot: usize,
    rng: &mut SplitMix64,
    max_steps: u64,
) -> GeneratedProgram {
    // Record { a: u64 @ 0, b: u32 @ 8, c: u16 @ 12 } (size 16, align 8)
    // Enum (size 16, align 8, tag @ 0 size 4):
    //   v0: disc = d0, fields []
    //   v1: disc = d1, fields [(8, u64)]
    //   v2: disc = d2, fields [(8, u32)]
    let f_a = rng.range_u64(1, 50_000);
    let f_b = rng.range_u64(1, 10_000) as u32;
    let f_c = rng.range_u64(1, 1_000) as u16;
    let d0 = rng.range_u64(1, 5);
    let d1 = d0 + rng.range_u64(1, 5);
    let d2 = d1 + rng.range_u64(1, 5);
    let chosen_variant = rng.pick(3) as u32;
    let payload_u64 = rng.range_u64(1, 50_000);
    let payload_u32 = rng.range_u64(1, 10_000) as u32;

    let (chosen_disc, chosen_payload) = match chosen_variant {
        0 => (d0, 0u64),
        1 => (d1, payload_u64),
        _ => (d2, u64::from(payload_u32)),
    };
    let expected = f_a + u64::from(f_b) + u64::from(f_c) + chosen_disc + chosen_payload + 16 + 8;

    let mut cb = CodeBuilder::new();
    cb.push_const(0); // f_a
    cb.push_const(1); // f_b
    cb.push_const(2); // f_c
    cb.construct(3, 0);
    cb.set_local(0);

    cb.get_local(0);
    cb.extract(3, 0, 0);
    cb.get_local(0);
    cb.extract(3, 0, 1);
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.get_local(0);
    cb.extract(3, 0, 2);
    cb.cast(Opcode::Cast, 2, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    match chosen_variant {
        0 => cb.construct(4, 0),
        1 => {
            cb.push_const(3);
            cb.construct(4, 1);
        }
        _ => {
            cb.push_const(4);
            cb.construct(4, 2);
        }
    }
    cb.set_local(1);

    cb.get_local(1);
    cb.variant_of(4);
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    if chosen_variant == 1 {
        cb.get_local(1);
        cb.extract(4, 1, 0);
        cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    } else if chosen_variant == 2 {
        cb.get_local(1);
        cb.extract(4, 2, 0);
        cb.cast(Opcode::Cast, 1, 0);
        cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    }

    cb.size_of(3);
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.align_of(3);
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(
        code.len() as u32,
        0,
        16,
        4,
        0,
        0,
        &[(3, Some(16)), (4, Some(16))],
    );
    let bytecode = build_rvm(
        &[
            int_type(8, false),                                                     // 0: u64
            int_type(4, false),                                                     // 1: u32
            int_type(2, false),                                                     // 2: u16
            record_type(16, 8, &[(0, 0), (8, 1), (12, 2)]),                         // 3: Record
            enum_type(16, 8, 0, 4, &[(d0, &[]), (d1, &[(8, 0)]), (d2, &[(8, 1)])]), // 4: Enum
        ],
        &[
            (0, f_a),
            (1, u64::from(f_b)),
            (2, u64::from(f_c)),
            (0, payload_u64),
            (1, u64::from(payload_u32)),
        ],
        &[spec],
        code,
    );
    GeneratedProgram {
        id,
        name: format!("aggregates_{slot}"),
        family: ProgramFamily::Aggregates,
        bytecode,
        entry_fn: 0,
        raw_input: None,
        gas_limit: DEFAULT_GAS_LIMIT,
        max_steps,
        expected_exit: ExpectedExit::Ok,
        expected_return: Some(expected),
        gas_dependent_return: false,
        expected_peak_call_depth: 0,
        uses_storage_ptrs_in_syscalls: false,
    }
}

fn gen_memory_projections_case(
    id: usize,
    slot: usize,
    rng: &mut SplitMix64,
    max_steps: u64,
) -> GeneratedProgram {
    if slot % 4 == 3 {
        // Seeded deterministic 3xx memory fault cases:
        // 0: Null page load -> OutOfRegion (300)
        // 1: Array element OOB -> OutOfBounds (303)
        // 2: Store into ReadOnly static -> AccessViolation (304)
        match (slot / 4) % 3 {
            0 => {
                let addr = rng.range_u64(0, 1024) * 8;
                let mut cb = CodeBuilder::new();
                cb.place_op(Opcode::Load, OperandRef::Const(0), 0, &[]);
                cb.ret();
                let code = cb.finish();
                let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 1, 0, 0, &[]);
                let bytecode = build_rvm(
                    &[int_type(8, false), ref_type()],
                    &[(1, addr)],
                    &[spec],
                    code,
                );
                return GeneratedProgram {
                    id,
                    name: format!("memory_fault_null_{slot}"),
                    family: ProgramFamily::MemoryAndProjections,
                    bytecode,
                    entry_fn: 0,
                    raw_input: None,
                    gas_limit: DEFAULT_GAS_LIMIT,
                    max_steps,
                    expected_exit: ExpectedExit::Trap(ErrorCode::OutOfRegion),
                    expected_return: None,
                    gas_dependent_return: false,
                    expected_peak_call_depth: 0,
                    uses_storage_ptrs_in_syscalls: false,
                };
            }
            1 => {
                let oob_index = rng.range_u64(4, 16);
                let mut cb = CodeBuilder::new();
                cb.alloc_storage(3, 0);
                cb.place_op(
                    Opcode::Load,
                    OperandRef::Local(0),
                    3,
                    &[Projection::Element(OperandRef::Const(0))],
                );
                cb.free_storage();
                cb.ret();
                let code = cb.finish();
                let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 1, 1, 0, &[(2, None)]);
                let bytecode = build_rvm(
                    &[
                        int_type(8, false),
                        int_type(4, false),
                        ref_type(),
                        array_type(32, 8, 0, 4, 8),
                    ],
                    &[(1, oob_index)],
                    &[spec],
                    code,
                );
                return GeneratedProgram {
                    id,
                    name: format!("memory_fault_oob_{slot}"),
                    family: ProgramFamily::MemoryAndProjections,
                    bytecode,
                    entry_fn: 0,
                    raw_input: None,
                    gas_limit: DEFAULT_GAS_LIMIT,
                    max_steps,
                    expected_exit: ExpectedExit::Trap(ErrorCode::OutOfBounds),
                    expected_return: None,
                    gas_dependent_return: false,
                    expected_peak_call_depth: 0,
                    uses_storage_ptrs_in_syscalls: false,
                };
            }
            _ => {
                let mut cb = CodeBuilder::new();
                cb.push_static(0);
                cb.set_local(0);
                cb.push_const(0);
                cb.place_op(Opcode::Store, OperandRef::Local(0), 0, &[]);
                cb.push_const(0);
                cb.ret();
                let code = cb.finish();
                let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 1, 0, 0, &[(1, None)]);
                let bytecode = build_rvm_with_statics(
                    &[int_type(8, false), ref_type()],
                    &[(0, 99)],
                    &[StaticSpec {
                        align: 8,
                        bytes: &[0u8; 8],
                    }],
                    &[spec],
                    code,
                );
                return GeneratedProgram {
                    id,
                    name: format!("memory_fault_ro_store_{slot}"),
                    family: ProgramFamily::MemoryAndProjections,
                    bytecode,
                    entry_fn: 0,
                    raw_input: None,
                    gas_limit: DEFAULT_GAS_LIMIT,
                    max_steps,
                    expected_exit: ExpectedExit::Trap(ErrorCode::AccessViolation),
                    expected_return: None,
                    gas_dependent_return: false,
                    expected_peak_call_depth: 0,
                    uses_storage_ptrs_in_syscalls: false,
                };
            }
        }
    }

    // Valid nested StorageStack allocations + Array/Record/Enum projections + PtrEq/PtrNe.
    let v0 = rng.range_u64(1, 10_000);
    let v1 = rng.range_u64(1, 10_000);
    let v2 = rng.range_u64(1, 10_000);
    let disc = rng.range_u64(2, 50);
    let expected = v0 + v1 + v2 + disc + 2; // +1 PtrEq(p0, p0) +1 PtrNe(p0, p1)

    let mut cb = CodeBuilder::new();
    cb.alloc_storage(4, 0); // l0: [u64; 3]
    cb.alloc_storage(5, 1); // l1: Enum

    cb.push_const(0); // v0
    cb.place_op(
        Opcode::Store,
        OperandRef::Local(0),
        4,
        &[Projection::Element(OperandRef::Const(3))], // idx 0
    );
    cb.push_const(1); // v1
    cb.place_op(
        Opcode::Store,
        OperandRef::Local(0),
        4,
        &[Projection::Element(OperandRef::Const(4))], // idx 1
    );
    cb.push_const(2); // v2
    cb.place_op(
        Opcode::Store,
        OperandRef::Local(0),
        4,
        &[Projection::Element(OperandRef::Const(5))], // idx 2
    );

    cb.push_const(0);
    cb.construct(5, 1);
    cb.place_op(Opcode::Store, OperandRef::Local(1), 5, &[]);

    cb.place_op(
        Opcode::AddressOf,
        OperandRef::Local(0),
        4,
        &[Projection::Element(OperandRef::Const(3))],
    );
    cb.set_local(2); // p0
    cb.place_op(
        Opcode::AddressOf,
        OperandRef::Local(0),
        4,
        &[Projection::Element(OperandRef::Const(4))],
    );
    cb.set_local(3); // p1

    // Load v0 directly, v1 via Further(1) + Unaligned from p0, v2 via Element(2)
    cb.place_op(Opcode::Load, OperandRef::Local(2), 0, &[]);
    cb.place_op(
        Opcode::Load,
        OperandRef::Local(2),
        0,
        &[
            Projection::Further(OperandRef::Const(4)),
            Projection::Unaligned,
        ],
    );
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.place_op(
        Opcode::Load,
        OperandRef::Local(0),
        4,
        &[Projection::Element(OperandRef::Const(5))],
    );
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    // VariantAt(*l1) -> disc
    cb.place_op(Opcode::VariantAt, OperandRef::Local(1), 5, &[]);
    cb.cast(Opcode::Cast, 1, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    // PtrEq(p0, p0) + PtrNe(p0, p1)
    cb.get_local(2);
    cb.get_local(2);
    cb.ptr_eq();
    cb.cast(Opcode::Cast, 2, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    cb.get_local(2);
    cb.get_local(3);
    cb.ptr_ne();
    cb.cast(Opcode::Cast, 2, 0);
    cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

    cb.free_storage();
    cb.free_storage();
    cb.ret();

    let code = cb.finish();
    let spec = FnSpec::with_locals(
        code.len() as u32,
        0,
        16,
        3,
        2,
        0,
        &[(3, None), (3, None), (3, None), (3, None)],
    );
    let bytecode = build_rvm(
        &[
            int_type(8, false),                                     // 0: u64
            int_type(4, false),                                     // 1: u32
            bool_type(),                                            // 2: bool
            ref_type(),                                             // 3: Ref
            array_type(24, 8, 0, 3, 8),                             // 4: [u64; 3]
            enum_type(16, 8, 0, 4, &[(0, &[]), (disc, &[(8, 0)])]), // 5: Enum
        ],
        &[(0, v0), (0, v1), (0, v2), (1, 0), (1, 1), (1, 2)],
        &[spec],
        code,
    );
    GeneratedProgram {
        id,
        name: format!("memory_projections_{slot}"),
        family: ProgramFamily::MemoryAndProjections,
        bytecode,
        entry_fn: 0,
        raw_input: None,
        gas_limit: DEFAULT_GAS_LIMIT,
        max_steps,
        expected_exit: ExpectedExit::Ok,
        expected_return: Some(expected),
        gas_dependent_return: false,
        expected_peak_call_depth: 0,
        uses_storage_ptrs_in_syscalls: false,
    }
}

fn gen_calls_recursion_case(
    id: usize,
    slot: usize,
    rng: &mut SplitMix64,
    max_steps: u64,
) -> GeneratedProgram {
    // Bounded recursive function `fn 1(n: u64, acc: u64) -> u64`:
    //   if n == 0 { return acc; }
    //   alloc temp storage block (proves CALL/RETURN restores StorageStack cleanly),
    //   call fn 1(n - 1, acc + n), free storage, return.
    // Entry `fn 0` calls `fn 1(depth, seed_base)` -> peak frames.len() == depth + 1!
    let depth = 1 + (slot % 7) as u64; // 1..=7 -> peak frames 2..=8
    let seed_base = rng.range_u64(1, 200);
    let expected = seed_base + depth * (depth + 1) / 2;

    let mut f0 = CodeBuilder::new();
    f0.push_const(0); // depth
    f0.push_const(1); // seed_base
    f0.call(1);
    f0.ret();
    let code0 = f0.finish();

    let mut f1 = CodeBuilder::new();
    let l_base = f1.new_label();
    f1.get_local(0); // n
    f1.push_const(2); // 0
    f1.arith(Opcode::BinaryNe, ArithType::U64, ArithMode::Strict);
    f1.jump_if_zero(l_base);

    // Recursive case: allocate 8B storage, store n, reload, recurse, free.
    f1.alloc_storage(0, 2);
    f1.get_local(0);
    f1.place_op(Opcode::Store, OperandRef::Local(2), 0, &[]);
    f1.get_local(0);
    f1.push_const(3); // 1
    f1.arith(Opcode::BinarySub, ArithType::U64, ArithMode::Strict);
    f1.get_local(1);
    f1.place_op(Opcode::Load, OperandRef::Local(2), 0, &[]);
    f1.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    f1.call(1);
    f1.free_storage();
    f1.ret();

    f1.bind_label(l_base);
    f1.get_local(1);
    f1.ret();
    let code1 = f1.finish();

    let spec0 = FnSpec::with_locals(code0.len() as u32, 0, 0, 2, 0, 0, &[]);
    let spec1 = FnSpec::with_locals(
        code1.len() as u32,
        2,
        0,
        3,
        1,
        0,
        &[(0, None), (0, None), (1, None)],
    );
    let mut code = code0;
    code.extend_from_slice(&code1);
    let bytecode = build_rvm(
        &[int_type(8, false), ref_type()],
        &[(0, depth), (0, seed_base), (0, 0), (0, 1)],
        &[spec0, spec1],
        code,
    );
    GeneratedProgram {
        id,
        name: format!("calls_recursion_depth_{depth}_{slot}"),
        family: ProgramFamily::CallsAndRecursion,
        bytecode,
        entry_fn: 0,
        raw_input: None,
        gas_limit: DEFAULT_GAS_LIMIT,
        max_steps,
        expected_exit: ExpectedExit::Ok,
        expected_return: Some(expected),
        gas_dependent_return: false,
        expected_peak_call_depth: (depth + 1) as u32,
        uses_storage_ptrs_in_syscalls: false,
    }
}

fn gen_syscalls_case(
    id: usize,
    slot: usize,
    rng: &mut SplitMix64,
    max_steps: u64,
) -> GeneratedProgram {
    match slot % 3 {
        0 => {
            // Stateful storage + context + log sequence with seeded keys/values/topics.
            let key_len = 2 + rng.pick(6);
            let val_len = 2 + rng.pick(8);
            let key_bytes = rng.bytes(key_len);
            let val_bytes = rng.bytes(val_len);
            let log_len = 3 + rng.pick(8);
            let log_data = rng.bytes(log_len);

            let n_topics = rng.pick(3); // 0..=2 topics
            let mut topics_blob = Vec::new();
            if n_topics > 0 {
                push_u32(&mut topics_blob, n_topics as u32);
                for _ in 0..n_topics {
                    let tb = rng.bytes(4);
                    push_u32(&mut topics_blob, tb.len() as u32);
                    topics_blob.extend_from_slice(&tb);
                }
            }

            // 1. STORAGE_WRITE(key, val)
            // 2. STORAGE_READ(key, buf, 32) -> (1<<63) | val_len
            // 3. EMIT_LOG(topics, log_data)
            // 4. READ_CONTEXT(BLOCK_HEIGHT, buf, 32) -> 13
            // 5. STORAGE_REMOVE(key)
            // Return = val_len + 13 + first_val_byte
            let expected = (val_len as u64) + 13 + u64::from(val_bytes[0]);

            let mut cb = CodeBuilder::new();
            cb.alloc_storage(3, 0); // l0 = 32B StorageStack buffer

            // STORAGE_WRITE
            cb.push_static(0);
            cb.push_const(0); // key_len
            cb.push_static(1);
            cb.push_const(1); // val_len
            cb.syscall(syscall_v1::STORAGE_WRITE as u16);
            cb.pop();

            // STORAGE_READ into l0
            cb.push_static(0);
            cb.push_const(0);
            cb.get_local(0);
            cb.push_const(2); // 32
            cb.syscall(syscall_v1::STORAGE_READ as u16);
            cb.push_const(3); // mask low 32 bits -> val_len
            cb.arith(Opcode::BinaryBitAnd, ArithType::U64, ArithMode::Strict);

            // Load val_bytes[0] from l0
            cb.place_op(Opcode::Load, OperandRef::Local(0), 1, &[]);
            cb.cast(Opcode::Cast, 1, 0);
            cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

            // EMIT_LOG
            if topics_blob.is_empty() {
                cb.push_const(4); // 0
                cb.push_const(4); // 0
            } else {
                cb.push_static(3);
                cb.push_const(6); // topics_blob.len()
            }
            cb.push_static(2);
            cb.push_const(5); // log_data.len()
            cb.syscall(syscall_v1::EMIT_LOG as u16);
            cb.pop();

            // READ_CONTEXT(BLOCK_HEIGHT, l0, 32) -> 13
            cb.push_const(7); // BLOCK_HEIGHT
            cb.get_local(0);
            cb.push_const(2); // 32
            cb.syscall(syscall_v1::READ_CONTEXT as u16);
            cb.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);

            // STORAGE_REMOVE
            cb.push_static(0);
            cb.push_const(0);
            cb.syscall(syscall_v1::STORAGE_REMOVE as u16);
            cb.pop();

            cb.free_storage();
            cb.ret();

            let code = cb.finish();
            let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 5, 1, 0, &[(2, None)]);
            let mut statics = vec![
                StaticSpec {
                    align: 1,
                    bytes: &key_bytes,
                },
                StaticSpec {
                    align: 1,
                    bytes: &val_bytes,
                },
                StaticSpec {
                    align: 1,
                    bytes: &log_data,
                },
            ];
            if !topics_blob.is_empty() {
                statics.push(StaticSpec {
                    align: 1,
                    bytes: &topics_blob,
                });
            }
            let bytecode = build_rvm_with_statics(
                &[
                    int_type(8, false),
                    int_type(1, false),
                    ref_type(),
                    array_type(32, 1, 1, 32, 1),
                ],
                &[
                    (0, key_len as u64),
                    (0, val_len as u64),
                    (0, 32),
                    (0, u64::from(u32::MAX)),
                    (0, 0),
                    (0, log_data.len() as u64),
                    (0, topics_blob.len() as u64),
                    (0, vm_types::READ_CONTEXT_FIELD_BLOCK_HEIGHT),
                ],
                &statics,
                &[spec],
                code,
            );
            GeneratedProgram {
                id,
                name: format!("syscalls_stateful_{slot}"),
                family: ProgramFamily::Syscalls,
                bytecode,
                entry_fn: 0,
                raw_input: None,
                gas_limit: DEFAULT_GAS_LIMIT,
                max_steps,
                expected_exit: ExpectedExit::Ok,
                expected_return: Some(expected),
                gas_dependent_return: false,
                expected_peak_call_depth: 0,
                uses_storage_ptrs_in_syscalls: true,
            }
        }
        1 => {
            // GAS_LEFT + EMIT_LOG (return depends linearly on gas budget).
            let payload_len = 1 + rng.pick(8);
            let payload = rng.bytes(payload_len);
            let mut cb = CodeBuilder::new();
            cb.push_const(0);
            cb.push_const(0);
            cb.push_static(0);
            cb.push_const(1);
            cb.syscall(syscall_v1::EMIT_LOG as u16);
            cb.pop();
            cb.syscall(syscall_v1::GAS_LEFT as u16);
            cb.ret();
            let code = cb.finish();
            let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
            let bytecode = build_rvm_with_statics(
                &[int_type(8, false)],
                &[(0, 0), (0, payload.len() as u64)],
                &[StaticSpec {
                    align: 1,
                    bytes: &payload,
                }],
                &[spec],
                code,
            );
            GeneratedProgram {
                id,
                name: format!("syscalls_gas_left_log_{slot}"),
                family: ProgramFamily::Syscalls,
                bytecode,
                entry_fn: 0,
                raw_input: None,
                gas_limit: DEFAULT_GAS_LIMIT,
                max_steps,
                expected_exit: ExpectedExit::Ok,
                expected_return: None,
                gas_dependent_return: true,
                expected_peak_call_depth: 0,
                uses_storage_ptrs_in_syscalls: false,
            }
        }
        _ => {
            // Syscall trap case: deferred ID 5 (603) or empty key / bad mask (501).
            let mut cb = CodeBuilder::new();
            let (consts, expected_err) = match (slot / 3) % 2 {
                0 => {
                    cb.push_const(0);
                    cb.push_const(0);
                    cb.push_const(0);
                    cb.push_const(0);
                    cb.syscall(syscall_v1::STORAGE_SCAN_RANGE as u16);
                    cb.ret();
                    (vec![(0, 0)], ErrorCode::UnsupportedHostOperation)
                }
                _ => {
                    cb.push_const(0); // invalid unknown mask bit
                    cb.push_const(1);
                    cb.push_const(1);
                    cb.syscall(syscall_v1::READ_CONTEXT as u16);
                    cb.ret();
                    (vec![(0, 1u64 << 30), (0, 0)], ErrorCode::BadSyscallArgument)
                }
            };
            let code = cb.finish();
            let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 4, 0, 0, &[]);
            let bytecode = build_rvm(&[int_type(8, false)], &consts, &[spec], code);
            GeneratedProgram {
                id,
                name: format!("syscalls_trap_{slot}"),
                family: ProgramFamily::Syscalls,
                bytecode,
                entry_fn: 0,
                raw_input: None,
                gas_limit: DEFAULT_GAS_LIMIT,
                max_steps,
                expected_exit: ExpectedExit::Trap(expected_err),
                expected_return: None,
                gas_dependent_return: false,
                expected_peak_call_depth: 0,
                uses_storage_ptrs_in_syscalls: false,
            }
        }
    }
}

fn gen_raw_entry_case(
    id: usize,
    slot: usize,
    rng: &mut SplitMix64,
    max_steps: u64,
) -> GeneratedProgram {
    // Raw entry `(ptr: u32, len: u32) -> u64`: emits raw_input via EMIT_LOG(0, 0, ptr, len)
    // and returns `ptr + len` (Heap.base == 65536 is invariant across memory sizes).
    // Alternates selector 0 (fn 0) and non-zero selector 9 (fn 1).
    let input_len = 1 + rng.pick(12);
    let raw_input = rng.bytes(input_len);
    let expected = 65_536u64 + (input_len as u64);
    let use_nonzero_entry = slot % 2 == 1;

    let mut entry = CodeBuilder::new();
    // EMIT_LOG(0, 0, ptr, len)
    entry.push_const(0);
    entry.push_const(0);
    entry.get_local(0);
    entry.get_local(1);
    entry.syscall(syscall_v1::EMIT_LOG as u16);
    entry.pop();

    // Return u64(ptr) + u64(len)
    entry.get_local(0);
    entry.cast(Opcode::Cast, 1, 0);
    entry.get_local(1);
    entry.cast(Opcode::Cast, 1, 0);
    entry.arith(Opcode::BinaryAdd, ArithType::U64, ArithMode::Strict);
    entry.ret();
    let entry_code = entry.finish();
    let entry_spec = FnSpec::with_locals(
        entry_code.len() as u32,
        2,
        0,
        4,
        0,
        0,
        &[(1, None), (1, None)],
    );

    let (bytecode, entry_fn) = if use_nonzero_entry {
        let mut dummy = CodeBuilder::new();
        dummy.push_const(0);
        dummy.ret();
        let dummy_code = dummy.finish();
        let dummy_spec = FnSpec::with_locals(dummy_code.len() as u32, 0, 0, 1, 0, 0, &[]);
        let mut code = dummy_code;
        code.extend_from_slice(&entry_code);
        (
            build_rvm_full(
                &[int_type(8, false), int_type(4, false)],
                &[(0, 0)],
                &[],
                &[dummy_spec, entry_spec],
                code,
                &[(9, 1, 0)],
            ),
            1,
        )
    } else {
        (
            build_rvm(
                &[int_type(8, false), int_type(4, false)],
                &[(0, 0)],
                &[entry_spec],
                entry_code,
            ),
            0,
        )
    };

    GeneratedProgram {
        id,
        name: format!("raw_entry_{slot}"),
        family: ProgramFamily::RawEntry,
        bytecode,
        entry_fn,
        raw_input: Some(raw_input),
        gas_limit: DEFAULT_GAS_LIMIT,
        max_steps,
        expected_exit: ExpectedExit::Ok,
        expected_return: Some(expected),
        gas_dependent_return: false,
        expected_peak_call_depth: 0,
        uses_storage_ptrs_in_syscalls: false,
    }
}

/// Generate a deterministic, bounded suite of valid `.rvm` v1 programs covering
/// all 8 construct families.
pub fn generate_programs(config: GeneratorConfig) -> Vec<GeneratedProgram> {
    let mut rng = SplitMix64::new(config.seed);
    let total = ALL_FAMILIES.len() * config.cases_per_family;
    let mut out = Vec::with_capacity(total);
    let mut id = 0usize;
    for &family in &ALL_FAMILIES {
        for slot in 0..config.cases_per_family {
            let program = match family {
                ProgramFamily::Control => gen_control_case(id, slot, &mut rng, config.max_steps),
                ProgramFamily::OperandsAndLiterals => {
                    gen_operands_literals_case(id, slot, &mut rng, config.max_steps)
                }
                ProgramFamily::ArithmeticAndCasts => {
                    gen_arith_casts_case(id, slot, &mut rng, config.max_steps)
                }
                ProgramFamily::Aggregates => {
                    gen_aggregates_case(id, slot, &mut rng, config.max_steps)
                }
                ProgramFamily::MemoryAndProjections => {
                    gen_memory_projections_case(id, slot, &mut rng, config.max_steps)
                }
                ProgramFamily::CallsAndRecursion => {
                    gen_calls_recursion_case(id, slot, &mut rng, config.max_steps)
                }
                ProgramFamily::Syscalls => gen_syscalls_case(id, slot, &mut rng, config.max_steps),
                ProgramFamily::RawEntry => gen_raw_entry_case(id, slot, &mut rng, config.max_steps),
            };
            out.push(program);
            id += 1;
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StepSnapshot {
    pre_consumed: Gas,
    post_consumed: Gas,
    opcode: Opcode,
    pre_logs: Vec<Vec<u8>>,
    pre_storage: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TracedRun {
    exit: ExpectedExit,
    returned: Option<Word>,
    steps: u64,
    load_cost: Gas,
    total_consumed: Gas,
    gas_remaining: Gas,
    peak_call_depth: u32,
    syscalls: Vec<SyscallCall>,
    logs: Vec<Vec<u8>>,
    storage: Vec<(Vec<u8>, Vec<u8>)>,
    snapshots: Vec<StepSnapshot>,
}

fn execute_traced(
    case: &GeneratedProgram,
    memory_size: GuestAddr,
    gas_limit: Gas,
    max_frames_override: Option<u32>,
    record_snapshots: bool,
) -> Result<TracedRun, String> {
    let mut interp = match case.raw_input.as_deref() {
        Some(input) => Interpreter::new_with_entry(
            &case.bytecode,
            memory_size,
            gas_limit,
            case.entry_fn,
            input,
        ),
        None => Interpreter::new(&case.bytecode, memory_size, gas_limit),
    }
    .map_err(|err| format!("init failed: {err:?}"))?;

    if let Some(limit) = max_frames_override {
        interp.state.max_frames = limit;
    }

    let load_consumed = interp.gas.consumed();
    if interp.gas.remaining() + load_consumed != gas_limit {
        return Err(format!(
            "gas conservation violated at load: {} + {} != {gas_limit}",
            interp.gas.remaining(),
            load_consumed
        ));
    }

    let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
    let mut prev_consumed = load_consumed;
    let mut prev_remaining = interp.gas.remaining();
    let mut steps: u64 = 0;
    let mut peak_call_depth: u32 = 0;
    let mut snapshots = Vec::new();

    let outcome: Result<ExitReason, RunError> = loop {
        if let Some(reason) = interp.state.halted {
            break Ok(reason);
        }
        if steps >= case.max_steps {
            break Err(RunError::StepLimit);
        }

        let pre_consumed = interp.gas.consumed();
        let pre_logs = if record_snapshots {
            host.logs().to_vec()
        } else {
            Vec::new()
        };
        let pre_storage = if record_snapshots {
            host.storage().to_vec()
        } else {
            Vec::new()
        };
        let opcode = {
            let func = interp
                .state
                .program
                .function(interp.state.fn_index)
                .ok_or("invalid fn_index")?;
            let start = func.code_offset as usize;
            let end = start + func.code_len as usize;
            let slice = &interp.state.program.code[start..end];
            vm_exec_core::decode_at(slice, interp.state.pc)
                .map_err(|err| format!("decode failed: {err:?}"))?
                .opcode
        };

        steps += 1;
        let step_res = interp.step(&mut host);
        let depth = interp.state.frames.len() as u32;
        if depth > peak_call_depth {
            peak_call_depth = depth;
        }

        let consumed = interp.gas.consumed();
        let remaining = interp.gas.remaining();
        if consumed + remaining != gas_limit {
            return Err(format!(
                "gas conservation violated at step {steps}: {consumed} + {remaining} != {gas_limit}"
            ));
        }
        if consumed < prev_consumed || remaining > prev_remaining {
            return Err(format!(
                "gas monotonicity violated at step {steps}: {prev_consumed}->{consumed}"
            ));
        }
        if step_res.is_ok() && consumed == prev_consumed {
            return Err(format!(
                "zero-cost instruction at step {steps} ({opcode:?})"
            ));
        }

        if record_snapshots {
            snapshots.push(StepSnapshot {
                pre_consumed,
                post_consumed: consumed,
                opcode,
                pre_logs,
                pre_storage,
            });
        }

        prev_consumed = consumed;
        prev_remaining = remaining;

        if let Err(err) = step_res {
            if interp.state.storage_arena.depth() != 0 || !interp.state.storage_marks.is_empty() {
                return Err(format!("trap {err:?} did not unwind storage arena/marks"));
            }
            break Err(RunError::Trap(err));
        }
    };

    let (exit, returned) = match outcome {
        Ok(reason) => (ExpectedExit::Ok, Some(reason.value())),
        Err(RunError::StepLimit) => (ExpectedExit::StepLimit, None),
        Err(RunError::Trap(err)) => (ExpectedExit::Trap(err.code()), None),
    };

    Ok(TracedRun {
        exit,
        returned,
        steps,
        load_cost: load_consumed,
        total_consumed: interp.gas.consumed(),
        gas_remaining: interp.gas.remaining(),
        peak_call_depth,
        syscalls: host.trace().to_vec(),
        logs: host.logs().to_vec(),
        storage: host.storage().to_vec(),
        snapshots,
    })
}

/// Summary report returned by [`run_invariant_sweep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepSummary {
    /// Seed used for generation.
    pub seed: u64,
    /// Total valid cases generated and verified.
    pub total_cases: usize,
    /// Cases that completed normally (`ExpectedExit::Ok`).
    pub ok_cases: usize,
    /// Cases that trapped with an expected `ErrorCode`.
    pub trap_cases: usize,
    /// Total VM instruction steps executed across reference runs.
    pub reference_steps: u64,
    /// Number of gas-variation comparison runs executed.
    pub gas_variation_runs: usize,
    /// Number of memory-size variation comparison runs executed.
    pub memory_variation_runs: usize,
    /// Number of call-depth variation runs (both matching and `StackOverflow` boundary).
    pub call_depth_variation_runs: usize,
    /// Number of OOG cut-point runs verifying zero post-OOG effects.
    pub oog_no_effect_checks: usize,
    /// Distinct opcodes executed across the generated suite.
    pub distinct_opcodes_executed: usize,
}

/// Verify every required invariant on a single [`GeneratedProgram`].
fn verify_one_program(
    case: &GeneratedProgram,
    summary: &mut SweepSummary,
    seen_opcodes: &mut [bool],
) -> Result<(), String> {
    // 1. Validator acceptance (never panics, never rejects).
    match catch_unwind(AssertUnwindSafe(|| {
        vm_interp::validate_bytecode(&case.bytecode)
    })) {
        Ok(Ok(_)) => {}
        Ok(Err(code)) => {
            return Err(format!(
                "case {} ({}): validator rejected valid generated program: {code:?}",
                case.id, case.name
            ));
        }
        Err(_) => {
            return Err(format!(
                "case {} ({}): validator panicked",
                case.id, case.name
            ));
        }
    }

    // 2. Reference run inside catch_unwind with step-by-step gas conservation/monotonicity.
    let reference = catch_unwind(AssertUnwindSafe(|| {
        execute_traced(case, DEFAULT_MEMORY_SIZE, case.gas_limit, None, true)
    }))
    .map_err(|_| format!("case {} ({}): execution panicked", case.id, case.name))?
    .map_err(|err| format!("case {} ({}): {err}", case.id, case.name))?;

    if reference.exit == ExpectedExit::StepLimit {
        return Err(format!(
            "case {} ({}): hit step cap {}",
            case.id, case.name, case.max_steps
        ));
    }
    if reference.exit != case.expected_exit {
        return Err(format!(
            "case {} ({}): exit {:?}, expected {:?}",
            case.id, case.name, reference.exit, case.expected_exit
        ));
    }
    if let Some(expected_ret) = case.expected_return {
        if reference.returned != Some(expected_ret) {
            return Err(format!(
                "case {} ({}): returned {:?}, expected Some({expected_ret})",
                case.id, case.name, reference.returned
            ));
        }
    }
    if reference.peak_call_depth != case.expected_peak_call_depth {
        return Err(format!(
            "case {} ({}): peak call depth {}, expected {}",
            case.id, case.name, reference.peak_call_depth, case.expected_peak_call_depth
        ));
    }
    if case.family == ProgramFamily::RawEntry {
        if let Some(input) = case.raw_input.as_ref() {
            if reference.logs != vec![input.clone()] {
                return Err(format!(
                    "case {} ({}): raw entry log {:?}, expected {:?}",
                    case.id, case.name, reference.logs, input
                ));
            }
        }
    }

    for snap in &reference.snapshots {
        if let Some(pos) = vm_spec::opcodes::ALL_OPCODES
            .iter()
            .position(|&op| op == snap.opcode)
        {
            seen_opcodes[pos] = true;
        }
    }
    summary.reference_steps += reference.steps;
    match reference.exit {
        ExpectedExit::Ok => summary.ok_cases += 1,
        ExpectedExit::Trap(_) => summary.trap_cases += 1,
        ExpectedExit::StepLimit => {}
    }

    // 3. Deterministic rerun: second identical execution matches bit-for-bit.
    let rerun = execute_traced(case, DEFAULT_MEMORY_SIZE, case.gas_limit, None, false)
        .map_err(|err| format!("case {} ({}) rerun: {err}", case.id, case.name))?;
    if (
        rerun.exit,
        rerun.returned,
        rerun.steps,
        rerun.total_consumed,
        rerun.gas_remaining,
        &rerun.syscalls,
        &rerun.logs,
        &rerun.storage,
    ) != (
        reference.exit,
        reference.returned,
        reference.steps,
        reference.total_consumed,
        reference.gas_remaining,
        &reference.syscalls,
        &reference.logs,
        &reference.storage,
    ) {
        return Err(format!(
            "case {} ({}): deterministic rerun diverged",
            case.id, case.name
        ));
    }

    // 4. Zero VM divergence under gas-budget variations.
    let deltas: [Gas; 3] = [0, 4_096, 250_000];
    let base_budget = reference.total_consumed;
    let exact_run = execute_traced(case, DEFAULT_MEMORY_SIZE, base_budget, None, false)
        .map_err(|err| format!("case {} ({}) exact-gas run: {err}", case.id, case.name))?;
    for &delta in &deltas {
        let budget = base_budget + delta;
        let varied = execute_traced(case, DEFAULT_MEMORY_SIZE, budget, None, false)
            .map_err(|err| format!("case {} ({}) gas+{delta}: {err}", case.id, case.name))?;
        summary.gas_variation_runs += 1;
        if varied.exit != reference.exit
            || varied.steps != reference.steps
            || varied.total_consumed != reference.total_consumed
            || varied.gas_remaining != budget - reference.total_consumed
            || varied.logs != reference.logs
            || varied.storage != reference.storage
        {
            return Err(format!(
                "case {} ({}): gas+{delta} diverged in exit/steps/gas/logs/storage",
                case.id, case.name
            ));
        }
        if case.gas_dependent_return {
            let base_ret = exact_run
                .returned
                .ok_or_else(|| format!("case {} ({}): missing return", case.id, case.name))?;
            let varied_ret = varied.returned.ok_or_else(|| {
                format!("case {} ({}): missing varied return", case.id, case.name)
            })?;
            if varied_ret != base_ret + delta {
                return Err(format!(
                    "case {} ({}): GAS_LEFT return delta mismatch: {varied_ret} != {base_ret} + {delta}",
                    case.id, case.name
                ));
            }
        } else if varied.returned != reference.returned || varied.syscalls != reference.syscalls {
            return Err(format!(
                "case {} ({}): gas+{delta} diverged in return/syscalls",
                case.id, case.name
            ));
        }
    }

    // 5. Zero VM divergence under linear-memory size variations.
    for &mem_size in &MEMORY_VARIATION_SIZES {
        let varied = execute_traced(case, mem_size, case.gas_limit, None, false)
            .map_err(|err| format!("case {} ({}) mem={mem_size}: {err}", case.id, case.name))?;
        summary.memory_variation_runs += 1;
        if varied.exit != reference.exit
            || varied.returned != reference.returned
            || varied.steps != reference.steps
            || varied.total_consumed != reference.total_consumed
            || varied.gas_remaining != reference.gas_remaining
            || varied.logs != reference.logs
            || varied.storage != reference.storage
        {
            return Err(format!(
                "case {} ({}): memory variation {mem_size} diverged",
                case.id, case.name
            ));
        }
        if !case.uses_storage_ptrs_in_syscalls && varied.syscalls != reference.syscalls {
            return Err(format!(
                "case {} ({}): memory variation {mem_size} diverged in syscall trace",
                case.id, case.name
            ));
        }
    }

    // 6. Zero VM divergence under call-depth (max_frames) variations + tight-depth StackOverflow check.
    let d = reference.peak_call_depth;
    let sufficient_depths = [d.max(1), d + 8, ResourceLimits::default().max_frames];
    for &max_frames in &sufficient_depths {
        let varied = execute_traced(
            case,
            DEFAULT_MEMORY_SIZE,
            case.gas_limit,
            Some(max_frames),
            false,
        )
        .map_err(|err| {
            format!(
                "case {} ({}) max_frames={max_frames}: {err}",
                case.id, case.name
            )
        })?;
        summary.call_depth_variation_runs += 1;
        if varied.exit != reference.exit
            || varied.returned != reference.returned
            || varied.steps != reference.steps
            || varied.total_consumed != reference.total_consumed
            || varied.syscalls != reference.syscalls
            || varied.logs != reference.logs
            || varied.storage != reference.storage
        {
            return Err(format!(
                "case {} ({}): call-depth max_frames={max_frames} diverged",
                case.id, case.name
            ));
        }
    }
    if d >= 1 {
        let too_shallow = execute_traced(
            case,
            DEFAULT_MEMORY_SIZE,
            case.gas_limit,
            Some(d - 1),
            false,
        )
        .map_err(|err| {
            format!(
                "case {} ({}) max_frames={}: {err}",
                case.id,
                case.name,
                d - 1
            )
        })?;
        summary.call_depth_variation_runs += 1;
        if too_shallow.exit != ExpectedExit::Trap(ErrorCode::StackOverflow) {
            return Err(format!(
                "case {} ({}): max_frames={} expected StackOverflow, got {:?}",
                case.id,
                case.name,
                d - 1,
                too_shallow.exit
            ));
        }
    }

    // 7. No post-OOG effects:
    //    (a) load_cost - 1 fails before any execution with OutOfGas.
    let load = load_cost_for(&case.bytecode, case.entry_fn);
    if load > 0 {
        let init_err = match case.raw_input.as_deref() {
            Some(input) => Interpreter::new_with_entry(
                &case.bytecode,
                DEFAULT_MEMORY_SIZE,
                load - 1,
                case.entry_fn,
                input,
            )
            .err(),
            None => Interpreter::new(&case.bytecode, DEFAULT_MEMORY_SIZE, load - 1).err(),
        };
        if init_err.map(|e| e.code()) != Some(ErrorCode::OutOfGas) {
            return Err(format!(
                "case {} ({}): load_cost - 1 must fail init with OutOfGas",
                case.id, case.name
            ));
        }
        summary.oog_no_effect_checks += 1;
    }

    //    (b) exact load_cost traps OutOfGas on instruction 0 with zero effects.
    let zero_exec = execute_traced(case, DEFAULT_MEMORY_SIZE, load, None, false)
        .map_err(|err| format!("case {} ({}) zero-exec OOG: {err}", case.id, case.name))?;
    if zero_exec.exit != ExpectedExit::Trap(ErrorCode::OutOfGas)
        || zero_exec.gas_remaining != 0
        || !zero_exec.logs.is_empty()
        || !zero_exec.storage.is_empty()
        || !zero_exec.syscalls.is_empty()
    {
        return Err(format!(
            "case {} ({}): zero-exec OOG had post-OOG effect or wrong exit {:?}",
            case.id, case.name, zero_exec.exit
        ));
    }
    summary.oog_no_effect_checks += 1;

    //    (c) For every SYSCALL step (and the final step when multi-step), starve budget right
    //        before the step's charge (post_consumed - 1) and verify OutOfGas with ZERO side effects
    //        beyond the pre-step snapshot!
    let mut cut_indices: Vec<usize> = reference
        .snapshots
        .iter()
        .enumerate()
        .filter_map(|(i, s)| matches!(s.opcode, Opcode::Syscall | Opcode::Store).then_some(i))
        .collect();
    if let Some(last) = reference.snapshots.len().checked_sub(1) {
        if !cut_indices.contains(&last) {
            cut_indices.push(last);
        }
    }
    for idx in cut_indices {
        let snap = &reference.snapshots[idx];
        if snap.post_consumed <= snap.pre_consumed {
            continue;
        }
        let starved_budget = snap.post_consumed - 1;
        if starved_budget < load {
            continue;
        }
        let oog = execute_traced(case, DEFAULT_MEMORY_SIZE, starved_budget, None, false)
            .map_err(|err| format!("case {} ({}) OOG@{idx}: {err}", case.id, case.name))?;
        summary.oog_no_effect_checks += 1;
        if oog.exit != ExpectedExit::Trap(ErrorCode::OutOfGas) {
            return Err(format!(
                "case {} ({}) OOG@{idx}: expected OutOfGas, got {:?}",
                case.id, case.name, oog.exit
            ));
        }
        if oog.logs != snap.pre_logs {
            return Err(format!(
                "case {} ({}) OOG@{idx}: post-OOG log effect detected ({:?} != {:?})",
                case.id, case.name, oog.logs, snap.pre_logs
            ));
        }
        if oog.storage != snap.pre_storage {
            return Err(format!(
                "case {} ({}) OOG@{idx}: post-OOG storage effect detected ({:?} != {:?})",
                case.id, case.name, oog.storage, snap.pre_storage
            ));
        }
        if oog.steps != (idx as u64) + 1 {
            return Err(format!(
                "case {} ({}) OOG@{idx}: executed {} steps, expected {}",
                case.id,
                case.name,
                oog.steps,
                idx + 1
            ));
        }
    }

    Ok(())
}

/// Run the full deterministic generator and invariant sweep for `config`.
pub fn run_invariant_sweep(config: GeneratorConfig) -> Result<SweepSummary, String> {
    let programs = generate_programs(config);
    let repeated = generate_programs(config);
    if programs != repeated {
        return Err("generator is not deterministic for identical GeneratorConfig".into());
    }

    let mut summary = SweepSummary {
        seed: config.seed,
        total_cases: programs.len(),
        ok_cases: 0,
        trap_cases: 0,
        reference_steps: 0,
        gas_variation_runs: 0,
        memory_variation_runs: 0,
        call_depth_variation_runs: 0,
        oog_no_effect_checks: 0,
        distinct_opcodes_executed: 0,
    };
    let mut seen_opcodes = vec![false; vm_spec::opcodes::ALL_OPCODES.len()];

    for program in &programs {
        verify_one_program(program, &mut summary, &mut seen_opcodes)?;
    }

    summary.distinct_opcodes_executed = seen_opcodes.iter().filter(|&&b| b).count();
    Ok(summary)
}

/// Verify explicitly that an OOG on a guest `STORE` overlay charge leaves destination
/// guest memory bytes untouched and the gas meter unchanged.
pub fn verify_store_oog_leaves_guest_memory_untouched() -> Result<(), String> {
    // AllocStorage(u64, l0); PushConst(0xDEAD_BEEF); Store(*l0, u64); FreeStorage; Return.
    let mut cb = CodeBuilder::new();
    cb.alloc_storage(0, 0);
    cb.push_const(0); // 0xDEAD_BEEF
    cb.place_op(Opcode::Store, OperandRef::Local(0), 0, &[]);
    cb.free_storage();
    cb.push_const(0);
    cb.ret();
    let code = cb.finish();
    let spec = FnSpec::with_locals(code.len() as u32, 0, 0, 1, 1, 0, &[(1, None)]);
    let bytecode = build_rvm(
        &[int_type(8, false), ref_type()],
        &[(0, 0xDEAD_BEEF)],
        &[spec],
        code,
    );
    vm_interp::validate_bytecode(&bytecode)
        .map_err(|e| format!("store OOG fixture validation failed: {e:?}"))?;

    // Measure exact gas consumed before and after STORE (step index 2: 0=AllocStorage, 1=PushConst, 2=Store).
    let mut probe = Interpreter::new(&bytecode, DEFAULT_MEMORY_SIZE, DEFAULT_GAS_LIMIT)
        .map_err(|e| format!("probe init: {e:?}"))?;
    let mut host = TestSyscallHost::new(SyscallStrategy::RejectAll);
    probe
        .step(&mut host)
        .map_err(|e| format!("step 0: {e:?}"))?;
    let storage_addr = probe.state.locals[0] as GuestAddr;
    probe
        .step(&mut host)
        .map_err(|e| format!("step 1: {e:?}"))?;
    let before_store = probe.gas.consumed();
    probe
        .step(&mut host)
        .map_err(|e| format!("step 2: {e:?}"))?;
    let after_store = probe.gas.consumed();
    let written = probe
        .memory
        .slice(storage_addr, 8)
        .map_err(|e| format!("probe slice: {e:?}"))?;
    if written.as_slice() != 0xDEAD_BEEFu64.to_le_bytes() {
        return Err("reference STORE did not write expected bytes".into());
    }

    // Starve by 1 cycle so STORE fails inside its overlay charge (after dispatch base+predecode).
    let starved_budget = after_store - 1;
    let mut oog_interp = Interpreter::new(&bytecode, DEFAULT_MEMORY_SIZE, starved_budget)
        .map_err(|e| format!("oog init: {e:?}"))?;
    let mut oog_host = TestSyscallHost::new(SyscallStrategy::RejectAll);
    oog_interp
        .step(&mut oog_host)
        .map_err(|e| format!("oog step 0: {e:?}"))?;
    let oog_addr = oog_interp.state.locals[0] as GuestAddr;
    oog_interp
        .step(&mut oog_host)
        .map_err(|e| format!("oog step 1: {e:?}"))?;
    if oog_interp.gas.consumed() != before_store {
        return Err("unexpected pre-store gas consumed".into());
    }
    let err = oog_interp
        .step(&mut oog_host)
        .err()
        .ok_or("starved STORE unexpectedly succeeded")?;
    if err.code() != ErrorCode::OutOfGas {
        return Err(format!("expected OutOfGas on STORE, got {err:?}"));
    }
    let after_oog_bytes = oog_interp
        .memory
        .slice(oog_addr, 8)
        .map_err(|e| format!("oog slice: {e:?}"))?;
    if after_oog_bytes.as_slice() != [0u8; 8] {
        return Err(format!(
            "post-OOG STORE mutated guest memory: {after_oog_bytes:?}"
        ));
    }
    Ok(())
}
