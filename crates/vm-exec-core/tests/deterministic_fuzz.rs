//! Deterministic PRNG seed-sweep tests for `vm-exec-core`.
//!
//! Exercises:
//! 1. Arbitrary, opcode-guided, and mutated bytecode execution under tight gas
//!    limits — verifying zero panics, bounded gas consumption, and only valid
//!    non-`Ok` [`ErrorCode`] traps.
//! 2. Deterministic replay — identical seed, program, and gas budget always
//!    yield the exact same exit outcome, step count, and gas consumed.

use vm_exec_core::{
    step, ExitReason, FieldInfo, FunctionInfo, LocalInfo, MemoryLayout, Program, StaticInfo,
    StepOutcome, TypeInfo, VmError, VmState,
};
use vm_gas::{GasMeter, GasSchedule};
use vm_memory::{LinearMemory, PageRegion};
use vm_spec::bytecode::{TypeKind, TYPE_FLAG_SIGNED};
use vm_spec::opcodes::{ArithMode, ArithType, Opcode, ALL_OPCODES};
use vm_spec::ErrorCode;
use vm_syscalls::NullSyscallHandler;
use vm_types::Word;

/// Deterministic SplitMix64 PRNG (zero external dependencies).
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_u64_range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        let span = hi_inclusive - lo + 1;
        lo + (self.next_u64() % span)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunOutcome {
    Halted(ExitReason),
    Error(ErrorCode),
    StepLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunResult {
    outcome: RunOutcome,
    gas_consumed: u64,
    steps: usize,
}

fn fuzz_layout_and_memory() -> (MemoryLayout, LinearMemory) {
    // Page-aligned compact regions (4 KiB logical pages) after the 64 KiB Null guard.
    let readonly_base: u32 = 0x1_0000;
    let heap_base: u32 = 0x1_1000;
    let heap_limit: u32 = 0x1_3000;
    let storage_base: u32 = 0x1_3000;
    let storage_limit: u32 = 0x1_5000;
    let stack_base: u32 = 0x1_5000;
    let stack_limit: u32 = 0x1_7000;

    let mut memory = LinearMemory::new(stack_limit);
    memory
        .set_region(readonly_base, 0x1000, PageRegion::ReadOnly)
        .expect("readonly region");
    memory
        .set_region(
            heap_base,
            (heap_limit - heap_base) as usize,
            PageRegion::Heap,
        )
        .expect("heap region");
    memory
        .set_region(
            storage_base,
            (storage_limit - storage_base) as usize,
            PageRegion::StorageStack,
        )
        .expect("storage region");
    memory
        .set_region(
            stack_base,
            (stack_limit - stack_base) as usize,
            PageRegion::Stack,
        )
        .expect("stack region");

    let layout = MemoryLayout {
        readonly_base,
        heap_base,
        heap_limit,
        storage_base,
        storage_limit,
        stack_base,
        stack_limit,
    };
    (layout, memory)
}

fn scalar_type(kind: TypeKind, flags: u8, size: u32, align: u32) -> TypeInfo {
    TypeInfo {
        kind,
        flags,
        size,
        align,
        fields: Vec::new(),
        tag_offset: 0,
        tag_size: 0,
        variants: Vec::new(),
        elem_ty: 0,
        count: 0,
        elem_stride: 0,
    }
}

fn fuzz_types() -> Vec<TypeInfo> {
    vec![
        // 0: Unit
        scalar_type(TypeKind::Unit, 0, 0, 1),
        // 1: Bool
        scalar_type(TypeKind::Bool, 0, 1, 1),
        // 2: u64
        scalar_type(TypeKind::Int, 0, 8, 8),
        // 3: i64
        scalar_type(TypeKind::Int, TYPE_FLAG_SIGNED, 8, 8),
        // 4: Ref
        scalar_type(TypeKind::Ref, 0, 4, 4),
        // 5: Record { u64, u64 }
        TypeInfo {
            kind: TypeKind::Record,
            flags: 0,
            size: 16,
            align: 8,
            fields: vec![
                FieldInfo { offset: 0, ty: 2 },
                FieldInfo { offset: 8, ty: 2 },
            ],
            tag_offset: 0,
            tag_size: 0,
            variants: Vec::new(),
            elem_ty: 0,
            count: 0,
            elem_stride: 0,
        },
    ]
}

fn build_program(code: Vec<u8>, consts: Vec<Word>) -> Program {
    let code_len = code.len() as u32;
    let locals = vec![
        LocalInfo {
            offset: 0,
            size: 8,
            ty: 2,
        },
        LocalInfo {
            offset: 8,
            size: 8,
            ty: 2,
        },
        LocalInfo {
            offset: 16,
            size: 8,
            ty: 4,
        },
        LocalInfo {
            offset: 24,
            size: 16,
            ty: 5,
        },
    ];
    let func = FunctionInfo {
        code_offset: 0,
        code_len,
        param_count: 0,
        local_count: locals.len() as u32,
        local_bytes: 40,
        temp_bytes: 32,
        max_stack: 32,
        max_storage_depth: 8,
        return_ty: 2,
        locals,
    };

    // Mark every offset as a candidate boundary so random jumps exercise
    // decoding from arbitrary offsets as well as valid instruction boundaries.
    let word_count = code.len().div_ceil(64);
    let boundaries = vec![vec![u64::MAX; word_count.max(1)]];

    Program {
        functions: vec![func],
        types: fuzz_types(),
        consts,
        statics: vec![StaticInfo {
            align: 8,
            offset: 0,
            size: 8,
            bytes: 0x0102_0304_0506_0708u64.to_le_bytes().to_vec(),
        }],
        code,
        boundaries,
    }
}

fn assert_valid_error_code(err: VmError) {
    let code = err.code();
    assert_ne!(
        code,
        ErrorCode::Ok,
        "VmError must never carry ErrorCode::Ok"
    );
    assert_eq!(
        ErrorCode::from_u32(code.as_u32()),
        Some(code),
        "VmError carried unrecognized ErrorCode: {code:?}"
    );
}

fn run_program(code: Vec<u8>, consts: Vec<Word>, gas_budget: u64, max_steps: usize) -> RunResult {
    let program = build_program(code, consts);
    let (layout, mut memory) = fuzz_layout_and_memory();
    let mut state = VmState::new(program, 0, layout).expect("fuzz VmState::new");
    let mut gas = GasMeter::new(gas_budget);
    let mut syscalls = NullSyscallHandler;
    let schedule = GasSchedule::v1();

    let mut steps = 0usize;
    let outcome = loop {
        if steps >= max_steps {
            break RunOutcome::StepLimit;
        }
        steps += 1;
        match step(&mut state, &mut memory, &mut syscalls, &mut gas, schedule) {
            Ok(StepOutcome::Continue) => {}
            Ok(StepOutcome::Halted(reason)) => break RunOutcome::Halted(reason),
            Err(err) => {
                assert_valid_error_code(err);
                break RunOutcome::Error(err.code());
            }
        }
    };

    let gas_consumed = gas_budget
        .checked_sub(gas.remaining())
        .expect("gas remaining must never exceed initial budget");
    RunResult {
        outcome,
        gas_consumed,
        steps,
    }
}

fn gen_arbitrary_code(rng: &mut Rng) -> (Vec<u8>, Vec<Word>) {
    let len = rng.next_usize(129);
    let mut code = Vec::with_capacity(len);
    for _ in 0..len {
        code.push(rng.next_u8());
    }
    let consts = (0..8).map(|_| rng.next_u64()).collect();
    (code, consts)
}

fn gen_opcode_guided_code(rng: &mut Rng) -> (Vec<u8>, Vec<Word>) {
    let count = rng.next_usize(24) + 1;
    let mut code = Vec::with_capacity(count * 8);
    for _ in 0..count {
        let op = ALL_OPCODES[rng.next_usize(ALL_OPCODES.len())];
        code.extend_from_slice(&op.to_u16().to_le_bytes());
        // Append 0..=10 random operand bytes so valid opcodes decode with
        // varied operands, truncated tails, or follow-on instructions.
        let extra = rng.next_usize(11);
        for _ in 0..extra {
            code.push(rng.next_u8());
        }
    }
    let consts = (0..8).map(|_| rng.next_u64()).collect();
    (code, consts)
}

fn baseline_valid_program() -> (Vec<u8>, Vec<Word>) {
    let mut code = Vec::new();
    // PUSH_CONST 0
    code.extend_from_slice(&Opcode::PushConst.to_u16().to_le_bytes());
    code.extend_from_slice(&0u32.to_le_bytes());
    // SET_LOCAL 0
    code.extend_from_slice(&Opcode::SetLocal.to_u16().to_le_bytes());
    code.extend_from_slice(&0u32.to_le_bytes());
    // GET_LOCAL 0
    code.extend_from_slice(&Opcode::GetLocal.to_u16().to_le_bytes());
    code.extend_from_slice(&0u32.to_le_bytes());
    // PUSH_CONST 1
    code.extend_from_slice(&Opcode::PushConst.to_u16().to_le_bytes());
    code.extend_from_slice(&1u32.to_le_bytes());
    // ADD u64 wrapping
    code.extend_from_slice(&Opcode::BinaryAdd.to_u16().to_le_bytes());
    code.push(ArithType::U64.as_u8());
    code.push(ArithMode::Wrapping.as_u8());
    // DUP
    code.extend_from_slice(&Opcode::Dup.to_u16().to_le_bytes());
    // POP
    code.extend_from_slice(&Opcode::Pop.to_u16().to_le_bytes());
    // RETURN
    code.extend_from_slice(&Opcode::Return.to_u16().to_le_bytes());

    (code, vec![40, 2, 0, u64::MAX, 1, 7, 13, 256])
}

fn mutate_bytes(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    let mutations = rng.next_usize(6) + 1;
    for _ in 0..mutations {
        match rng.next_usize(4) {
            0 if !out.is_empty() => {
                // Flip a random bit.
                let idx = rng.next_usize(out.len());
                let bit = 1u8 << (rng.next_usize(8) as u8);
                out[idx] ^= bit;
            }
            1 if !out.is_empty() => {
                // Overwrite a random byte.
                let idx = rng.next_usize(out.len());
                out[idx] = rng.next_u8();
            }
            2 if !out.is_empty() => {
                // Truncate at a random offset.
                let new_len = rng.next_usize(out.len());
                out.truncate(new_len);
            }
            _ => {
                // Insert a random byte.
                let idx = rng.next_usize(out.len() + 1);
                let byte = rng.next_u8();
                out.insert(idx, byte);
            }
        }
    }
    out
}

#[test]
fn arbitrary_bytecode_seed_sweep_never_panics_and_traps_valid_codes() {
    for seed in 0..256u64 {
        let mut rng = Rng::new(seed ^ 0xA5A5_5A5A_0000_0001);
        let (code, consts) = gen_arbitrary_code(&mut rng);
        let gas_budget = rng.next_u64_range(1, 2_000);
        let res = run_program(code, consts, gas_budget, 256);
        assert!(res.gas_consumed <= gas_budget);
    }

    for seed in 0..256u64 {
        let mut rng = Rng::new(seed ^ 0x5A5A_A5A5_0000_0002);
        let (code, consts) = gen_opcode_guided_code(&mut rng);
        let gas_budget = rng.next_u64_range(1, 5_000);
        let res = run_program(code, consts, gas_budget, 256);
        assert!(res.gas_consumed <= gas_budget);
    }
}

#[test]
fn mutated_valid_program_seed_sweep_never_panics() {
    let (base_code, base_consts) = baseline_valid_program();
    // Sanity check that the unmutated baseline halts cleanly with 42.
    let baseline = run_program(base_code.clone(), base_consts.clone(), 10_000, 64);
    assert_eq!(baseline.outcome, RunOutcome::Halted(ExitReason::Return(42)));

    for seed in 0..128u64 {
        let mut rng = Rng::new(seed ^ 0xDEAD_BEEF_0000_0003);
        let mutated = mutate_bytes(&mut rng, &base_code);
        let gas_budget = rng.next_u64_range(1, 1_000);
        let res = run_program(mutated, base_consts.clone(), gas_budget, 256);
        assert!(res.gas_consumed <= gas_budget);
    }
}

#[test]
fn deterministic_replay_identical_outcome_and_gas() {
    let (base_code, base_consts) = baseline_valid_program();

    for seed in 0..128u64 {
        let mut rng = Rng::new(seed ^ 0xCAFE_BABE_0000_0004);
        let (code, consts) = match seed % 3 {
            0 => gen_arbitrary_code(&mut rng),
            1 => gen_opcode_guided_code(&mut rng),
            _ => (mutate_bytes(&mut rng, &base_code), base_consts.clone()),
        };
        let gas_budget = rng.next_u64_range(1, 4_000);

        let first = run_program(code.clone(), consts.clone(), gas_budget, 256);
        let second = run_program(code, consts, gas_budget, 256);
        assert_eq!(
            first, second,
            "seed {seed} produced non-deterministic replay"
        );
    }
}
