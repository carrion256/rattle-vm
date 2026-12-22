//! Deterministic conformance corpus for v1.
//!
//! The bytecode is assembled in-process from the `vm-spec` encodings
//! (`docs/design/bytecode-v1.md` §3/§5) so the corpus has no external file
//! dependency and every vector's container layout is auditable here.
//!
//! These tiny vectors pin exit classification and exact gas remaining. The
//! `gas_tests` snapshot independently checks the compiled schedule against
//! `docs/gas-schedules/gas-v1.json`.

use super::{ConformanceVector, ExpectedExit, SyscallStrategy};
use vm_exec_core::{frame_bytes_for, Program};
use vm_types::{Gas, GuestAddr};

/// Memory size handed to `vm-interp::Interpreter::new` for tiny vectors
/// (4 MiB, inside the 128 MiB NEAR ceiling; generous so fixed region layouts
/// always fit — RECONCILE with `vm-interp`'s minimum memory requirement).
pub const DEFAULT_MEMORY_SIZE: GuestAddr = 4 * 1024 * 1024;

/// Default VM gas budget for vectors that are expected to complete.
pub const DEFAULT_GAS_LIMIT: Gas = 1_000_000;

/// Default step cap: tiny programs finish far below this.
pub const DEFAULT_MAX_STEPS: u64 = 1_000_000;

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn int_type(size: u32, signed: bool) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.push(vm_spec::bytecode::TypeKind::Int.as_u8());
    entry.push(if signed {
        vm_spec::bytecode::TYPE_FLAG_SIGNED
    } else {
        0
    });
    push_u32(&mut entry, size);
    push_u32(&mut entry, size);
    entry
}

#[derive(Clone)]
struct FnSpec {
    code_len: u32,
    param_count: u32,
    local_count: u32,
    local_bytes: u32,
    temp_bytes: u32,
    max_stack: u32,
    return_ty: u32,
    locals: Vec<(u32, u32, u32)>,
}

fn build_rvm(types: &[Vec<u8>], consts: &[(u32, u64)], specs: &[FnSpec], code: Vec<u8>) -> Vec<u8> {
    let exports: Vec<(u32, u32, u32)> = (0..specs.len())
        .map(|index| (index as u32, index as u32, 0))
        .collect();
    build_rvm_with_exports(types, consts, specs, code, &exports)
}

fn build_rvm_with_exports(
    types: &[Vec<u8>],
    consts: &[(u32, u64)],
    specs: &[FnSpec],
    code: Vec<u8>,
    exports: &[(u32, u32, u32)],
) -> Vec<u8> {
    // Section bodies.
    let mut types_body: Vec<u8> = Vec::new();
    push_u32(&mut types_body, types.len() as u32);
    for entry in types.iter() {
        types_body.extend_from_slice(entry);
    }

    let mut consts_body: Vec<u8> = Vec::new();
    push_u32(&mut consts_body, consts.len() as u32);
    for (ty, value) in consts.iter() {
        push_u32(&mut consts_body, *ty);
        push_u64(&mut consts_body, *value);
    }

    let statics_body: Vec<u8> = 0u32.to_le_bytes().to_vec();

    let mut functions_body: Vec<u8> = Vec::new();
    push_u32(&mut functions_body, specs.len() as u32);
    let mut code_offset: u32 = 0;
    for spec in specs.iter() {
        push_u32(&mut functions_body, code_offset);
        push_u32(&mut functions_body, spec.code_len);
        push_u32(&mut functions_body, spec.param_count);
        push_u32(&mut functions_body, spec.local_count);
        push_u32(&mut functions_body, spec.local_bytes);
        push_u32(&mut functions_body, spec.temp_bytes);
        push_u32(&mut functions_body, spec.max_stack);
        push_u32(&mut functions_body, 0); // max_storage_depth
        push_u32(&mut functions_body, spec.return_ty);
        for (offset, size, ty) in spec.locals.iter() {
            push_u32(&mut functions_body, *offset);
            push_u32(&mut functions_body, *size);
            push_u32(&mut functions_body, *ty);
        }
        code_offset += spec.code_len;
    }

    let mut subset_body: Vec<u8> = Vec::new();
    push_u32(&mut subset_body, 0); // flags
    push_u32(&mut subset_body, 32); // pointer_bits
    push_u32(&mut subset_body, 65_536); // page_size
    push_u32(&mut subset_body, 0); // reserved

    let mut exports_body: Vec<u8> = Vec::new();
    push_u32(&mut exports_body, exports.len() as u32);
    for (selector, func_idx, flags) in exports.iter() {
        push_u32(&mut exports_body, *selector);
        push_u32(&mut exports_body, *func_idx);
        push_u32(&mut exports_body, *flags);
    }

    let sections: Vec<(u16, Vec<u8>)> = vec![
        (
            vm_spec::bytecode::SectionTag::Functions.as_u16(),
            functions_body,
        ),
        (vm_spec::bytecode::SectionTag::Types.as_u16(), types_body),
        (vm_spec::bytecode::SectionTag::Consts.as_u16(), consts_body),
        (
            vm_spec::bytecode::SectionTag::Statics.as_u16(),
            statics_body,
        ),
        (vm_spec::bytecode::SectionTag::Code.as_u16(), code),
        (vm_spec::bytecode::SectionTag::Subset.as_u16(), subset_body),
        (
            vm_spec::bytecode::SectionTag::Exports.as_u16(),
            exports_body,
        ),
    ];

    // Header + directory + canonically packed sections.
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&vm_spec::BYTECODE_MAGIC);
    push_u16(&mut out, vm_spec::BYTECODE_VERSION_V1);
    push_u16(&mut out, vm_spec::CONTRACT_ABI_VERSION_V1);
    out.extend_from_slice(&vm_spec::bytecode::profile_id_field());
    push_u32(&mut out, 0); // flags
    push_u32(&mut out, sections.len() as u32);

    let dir_end =
        vm_spec::bytecode::HEADER_LEN + 4 + sections.len() * vm_spec::bytecode::DIRECTORY_ENTRY_LEN;
    let mut entries: Vec<(u16, u32, u32)> = Vec::new();
    let mut offset = align4(dir_end);
    for (tag, body) in sections.iter() {
        entries.push((*tag, offset as u32, body.len() as u32));
        offset = align4(offset + body.len());
    }
    for (tag, off, len) in entries.iter() {
        push_u16(&mut out, *tag);
        push_u32(&mut out, *off);
        push_u32(&mut out, *len);
    }
    let first = align4(dir_end);
    while out.len() < first {
        out.push(0);
    }
    for (index, (_, body)) in sections.iter().enumerate() {
        let target = entries[index].1 as usize;
        while out.len() < target {
            out.push(0);
        }
        out.extend_from_slice(body);
        if index + 1 < sections.len() {
            let next = align4(out.len());
            while out.len() < next {
                out.push(0);
            }
        }
    }
    out
}

/// Checked load-time `mem_init` charge for a corpus container (entry function 0).
fn load_cost(bytecode: &[u8]) -> Gas {
    load_cost_for(bytecode, 0)
}

/// Checked load-time `mem_init` charge for a corpus container entered at `entry_fn`.
fn load_cost_for(bytecode: &[u8], entry_fn: u32) -> Gas {
    let program = Program::parse(bytecode).expect("corpus container parses");
    let statics_bytes: u64 = program.statics.iter().map(|s| s.bytes.len() as u64).sum();
    let frame_bytes =
        frame_bytes_for(program.function(entry_fn).expect("entry function present")) as u64;
    let canonical = vm_spec::bytecode::canonical_manifest_free_len(bytecode)
        .expect("canonical manifest-free length");
    vm_interp::load_mem_init_cost(canonical, statics_bytes, frame_bytes).expect("load cost")
}

/// `PUSH_CONST 0; RETURN` (8 bytes).
fn code_return_const() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0100);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0000);
    code
}

/// `GET_LOCAL 0; GET_LOCAL 1; BINARY_ADD u64 Strict; RETURN` (18 bytes).
fn code_add() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0410);
    code.push(3); // ArithType::U64
    code.push(0); // ArithMode::Strict
    push_u16(&mut code, 0x0000);
    code
}

/// `ABORT UserAbort` (3 bytes).
fn code_abort() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0006);
    code.push(0);
    code
}

/// `PUSH_CONST 0; PUSH_CONST 1; BINARY_DIV u64 Strict; RETURN` (18 bytes).
fn code_div_by_zero() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0100);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0100);
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0413);
    code.push(3); // U64
    code.push(0); // Strict
    push_u16(&mut code, 0x0000);
    code
}

fn return_const_bytecode() -> Vec<u8> {
    let spec = FnSpec {
        code_len: 8,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        return_ty: 0,
        locals: vec![],
    };
    build_rvm(
        &[int_type(8, false)],
        &[(0, 7)],
        &[spec],
        code_return_const(),
    )
}

fn gas_left_vector() -> ConformanceVector {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0800); // SYSCALL
    push_u16(&mut code, 1); // GAS_LEFT
    push_u16(&mut code, 0x0000); // RETURN
    let spec = FnSpec {
        code_len: 6,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        return_ty: 0,
        locals: vec![],
    };
    let mut result = vector(
        "gas_left_charges_itself",
        build_rvm(&[int_type(8, false)], &[], &[spec], code),
        DEFAULT_GAS_LIMIT,
        ExpectedExit::Ok,
        Some(999_744),
    ); // Load 209 (canonical container + entry frame word); SYSCALL 1+4, handler 30+5, RETURN 5+2.
    result.syscall_strategy = SyscallStrategy::DeterministicTestHost;
    result
}

fn gas_left_out_of_gas_vector() -> ConformanceVector {
    let mut result = gas_left_vector();
    result.name = "gas_left_insufficient_handler_budget";
    // Load paid first; 30 cycles remain for execution.
    result.gas_limit = load_cost(&result.bytecode) + 30;
    result.expected_exit = ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas);
    result.expected_gas_remaining = Some(25); // 1+4 paid; combined handler charge fails.
    result
}

fn add_bytecode() -> Vec<u8> {
    let spec = FnSpec {
        code_len: 18,
        param_count: 2,
        local_count: 2,
        local_bytes: 16,
        temp_bytes: 0,
        max_stack: 2,
        return_ty: 0,
        locals: vec![(0, 8, 0), (8, 8, 0)],
    };
    build_rvm(&[int_type(8, false)], &[], &[spec], code_add())
}

fn abort_bytecode() -> Vec<u8> {
    let spec = FnSpec {
        code_len: 3,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 0,
        return_ty: 0,
        locals: vec![],
    };
    build_rvm(&[int_type(8, false)], &[], &[spec], code_abort())
}

fn div_by_zero_bytecode() -> Vec<u8> {
    let spec = FnSpec {
        code_len: 18,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 2,
        return_ty: 0,
        locals: vec![],
    };
    build_rvm(
        &[int_type(8, false)],
        &[(0, 7), (0, 0)],
        &[spec],
        code_div_by_zero(),
    )
}

fn vector(
    name: &'static str,
    bytecode: Vec<u8>,
    gas_limit: Gas,
    expected_exit: ExpectedExit,
    expected_gas_remaining: Option<Gas>,
) -> ConformanceVector {
    ConformanceVector {
        name,
        bytecode,
        initial_memory_size: DEFAULT_MEMORY_SIZE,
        gas_limit,
        max_steps: DEFAULT_MAX_STEPS,
        syscall_strategy: SyscallStrategy::RejectAll,
        expected_exit,
        expected_gas_remaining,
        expected_return: None,
        expected_logs: Vec::new(),
        expected_host_events: Vec::new(),
        entry_fn: 0,
        raw_input: None,
    }
}

/// Two-parameter raw-bytes entry signature `(ptr: u32, len: u32) -> return_ty`.
fn raw_entry_spec(code_len: u32, return_ty: u32) -> FnSpec {
    FnSpec {
        code_len,
        param_count: 2,
        local_count: 2,
        local_bytes: 16,
        temp_bytes: 0,
        max_stack: 1,
        return_ty,
        locals: vec![(0, 8, 0), (8, 8, 0)],
    }
}

/// `GET_LOCAL 1; RETURN`: returns the raw input length.
fn raw_entry_returns_len_bytecode() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0000);
    let spec = raw_entry_spec(code.len() as u32, 0);
    build_rvm(
        &[int_type(4, false), int_type(1, false)],
        &[],
        &[spec],
        code,
    )
}

/// `GET_LOCAL 0; RETURN`: returns the host-populated raw input pointer (`Heap.base`).
fn raw_entry_returns_pointer_bytecode() -> Vec<u8> {
    let mut code = Vec::new();
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 0);
    push_u16(&mut code, 0x0000);
    let spec = raw_entry_spec(code.len() as u32, 0);
    build_rvm(
        &[int_type(4, false), int_type(1, false)],
        &[],
        &[spec],
        code,
    )
}

/// Non-zero export selector `7 -> func_idx 1`; function 1 is the raw entry.
fn raw_entry_nonzero_selector_bytecode() -> Vec<u8> {
    let mut code = code_return_const(); // func 0 (unused)
    let fn0_len = code.len() as u32;
    push_u16(&mut code, 0x0200);
    push_u32(&mut code, 1);
    push_u16(&mut code, 0x0000);
    let fn1_len = code.len() as u32 - fn0_len;
    let fn0 = FnSpec {
        code_len: fn0_len,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: 1,
        return_ty: 0,
        locals: vec![],
    };
    let fn1 = raw_entry_spec(fn1_len, 0);
    build_rvm_with_exports(
        &[int_type(4, false), int_type(1, false)],
        &[(0, 7)],
        &[fn0, fn1],
        code,
        &[(7, 1, 0)],
    )
}

/// Canonical v1 conformance vectors.
///
/// Gas and exit classification are fully specified. Each vector's bytecode is
/// a complete, canonically packed `.rvm` container (header, directory, sections).
pub fn vectors_v1() -> Vec<ConformanceVector> {
    vec![
        gas_left_vector(),
        gas_left_out_of_gas_vector(),
        {
            let mut v = vector(
                "return_const_7",
                return_const_bytecode(),
                DEFAULT_GAS_LIMIT,
                ExpectedExit::Ok,
                Some(999_765), // Load 221; bases 1 + 5; predecode 6 + 2 bytes.
            );
            v.expected_return = Some(7);
            v
        },
        vector(
            "add_two_u64_locals",
            add_bytecode(),
            DEFAULT_GAS_LIMIT,
            ExpectedExit::Ok,
            Some(999_729), // Load 245; bases 1 + 1 + 1 + 5; predecode 18 bytes.
        ),
        vector(
            "abort_user",
            abort_bytecode(),
            DEFAULT_GAS_LIMIT,
            ExpectedExit::Trap(vm_spec::ErrorCode::UserAbort),
            Some(999_792), // Load 204; ABORT base 1 + 3 bytes before trap.
        ),
        vector(
            "out_of_gas_zero_budget",
            return_const_bytecode(),
            load_cost(&return_const_bytecode()),
            ExpectedExit::Trap(vm_spec::ErrorCode::OutOfGas),
            Some(0), // Load paid; zero execution budget; failed first dispatch leaves 0.
        ),
        vector(
            "div_by_zero_traps",
            div_by_zero_bytecode(),
            DEFAULT_GAS_LIMIT,
            ExpectedExit::Trap(vm_spec::ErrorCode::DivisionByZero),
            Some(999_717), // Load 245; bases 1 + 1 + 20; 16 bytes; RETURN never executes.
        ),
        {
            let bytecode = raw_entry_returns_len_bytecode();
            let mut v = vector(
                "raw_entry_returns_input_len",
                bytecode.clone(),
                DEFAULT_GAS_LIMIT,
                ExpectedExit::Ok,
                Some(
                    DEFAULT_GAS_LIMIT - load_cost_for(&bytecode, 0) - 14, // GET_LOCAL 1 + predecode 6; RETURN 5 + predecode 2
                ),
            );
            v.raw_input = Some(vec![1, 2, 3]);
            v.expected_return = Some(3);
            v
        },
        {
            let bytecode = raw_entry_returns_pointer_bytecode();
            let mut v = vector(
                "raw_entry_returns_input_ptr",
                bytecode.clone(),
                DEFAULT_GAS_LIMIT,
                ExpectedExit::Ok,
                Some(
                    DEFAULT_GAS_LIMIT - load_cost_for(&bytecode, 0) - 14, // GET_LOCAL 0 + RETURN
                ),
            );
            v.raw_input = Some(vec![42]);
            v.expected_return = Some(65536); // Heap.base: 64 KiB null page, no statics
            v
        },
        {
            let bytecode = raw_entry_nonzero_selector_bytecode();
            let mut v = vector(
                "raw_entry_nonzero_selector",
                bytecode.clone(),
                DEFAULT_GAS_LIMIT,
                ExpectedExit::Ok,
                Some(
                    DEFAULT_GAS_LIMIT - load_cost_for(&bytecode, 1) - 14, // GET_LOCAL 1 + RETURN
                ),
            );
            v.entry_fn = 1;
            v.raw_input = Some(vec![10, 20]);
            v.expected_return = Some(2);
            v
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use vm_exec_core::ExitReason;
    use vm_gas::GasMeter;
    use vm_interp::Interpreter;
    use vm_spec::bytecode::{
        SectionTag, DIRECTORY_ENTRIES_OFFSET, DIRECTORY_ENTRY_LEN, HEADER_LEN, SUBSET_FLAG_THREADS,
    };
    use vm_spec::opcodes::Opcode;
    use vm_spec::syscalls::v1;
    use vm_syscalls::{TestSyscallHandler, TestSyscallMode};

    const SEEDED_PROPERTY_SEED: u64 = 0x9E37_79B9_7F4A_7C15;
    const SEEDED_PROPERTY_CASES: usize = 64;
    const SEEDED_MAX_STEPS: usize = 128;

    struct SplitMix64 {
        state: u64,
    }

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn pick(&mut self, bound: usize) -> usize {
            (self.next_u64() % bound as u64) as usize
        }

        fn bytes(&mut self, len: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                out.push(self.next_u64() as u8);
            }
            out
        }

        fn random_bytes(&mut self) -> Vec<u8> {
            let len = self.pick(9);
            self.bytes(len)
        }
    }

    #[derive(Clone, Debug)]
    struct GeneratedCase {
        kind: u8,
        bytecode: Vec<u8>,
        entry_fn: u32,
        raw_input: Option<Vec<u8>>,
        gas_limit: Gas,
    }

    fn generated_valid_v1_cases(seed: u64, count: usize) -> Vec<GeneratedCase> {
        let mut rng = SplitMix64::new(seed);
        let mut cases = Vec::with_capacity(count);
        for index in 0..count {
            let kind = (index % 7) as u8;
            let (bytecode, entry_fn, raw_input) = match kind {
                0 => {
                    let width = [1u32, 2, 4, 8][rng.pick(4)];
                    let mask = if width == 8 {
                        u64::MAX
                    } else {
                        (1u64 << (width * 8)) - 1
                    };
                    let value = rng.next_u64() & mask;
                    let spec = FnSpec {
                        code_len: 8,
                        param_count: 0,
                        local_count: 0,
                        local_bytes: 0,
                        temp_bytes: 0,
                        max_stack: 1,
                        return_ty: 0,
                        locals: vec![],
                    };
                    (
                        build_rvm(
                            &[int_type(width, false)],
                            &[(0, value)],
                            &[spec],
                            code_return_const(),
                        ),
                        0,
                        None,
                    )
                }
                1 => {
                    let max_stack = 2 + rng.pick(7) as u32;
                    let spec = FnSpec {
                        code_len: 18,
                        param_count: 2,
                        local_count: 2,
                        local_bytes: 16,
                        temp_bytes: 0,
                        max_stack,
                        return_ty: 0,
                        locals: vec![(0, 8, 0), (8, 8, 0)],
                    };
                    (
                        build_rvm(&[int_type(8, false)], &[], &[spec], code_add()),
                        0,
                        None,
                    )
                }
                2 => (
                    raw_entry_returns_len_bytecode(),
                    0,
                    Some(rng.random_bytes()),
                ),
                3 => (
                    raw_entry_returns_pointer_bytecode(),
                    0,
                    Some(rng.random_bytes()),
                ),
                4 => (
                    raw_entry_nonzero_selector_bytecode(),
                    1,
                    Some(rng.random_bytes()),
                ),
                5 => (abort_bytecode(), 0, None),
                _ => (div_by_zero_bytecode(), 0, None),
            };
            cases.push(GeneratedCase {
                kind,
                bytecode,
                entry_fn,
                raw_input,
                gas_limit: DEFAULT_GAS_LIMIT,
            });
        }
        cases
    }

    fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    }

    fn write_u16_le(bytes: &mut [u8], off: usize, value: u16) {
        bytes[off..off + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32_le(bytes: &mut [u8], off: usize, value: u32) {
        bytes[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn section_range(bytes: &[u8], tag: u16) -> Option<(usize, usize)> {
        if bytes.len() < HEADER_LEN + 4 {
            return None;
        }
        let count = read_u32_le(bytes, HEADER_LEN) as usize;
        for i in 0..count {
            let base = DIRECTORY_ENTRIES_OFFSET + i * DIRECTORY_ENTRY_LEN;
            if base + DIRECTORY_ENTRY_LEN > bytes.len() {
                return None;
            }
            if u16::from_le_bytes([bytes[base], bytes[base + 1]]) == tag {
                return Some((
                    read_u32_le(bytes, base + 2) as usize,
                    read_u32_le(bytes, base + 6) as usize,
                ));
            }
        }
        None
    }

    fn assert_structured_rejection(label: &str, bytes: &[u8]) {
        let outcome = catch_unwind(AssertUnwindSafe(|| vm_interp::validate_bytecode(bytes)));
        match outcome {
            Ok(Ok(_)) => panic!("validator accepted mutation {label}"),
            Ok(Err(code)) => assert_ne!(code.as_u32(), 0, "zero error code for {label}"),
            Err(_) => panic!("validator panicked on mutation {label}"),
        }
    }

    fn assert_out_of_profile_mutations_rejected(index: usize, bytes: &[u8]) {
        let mut truncated = bytes.to_vec();
        truncated.pop();
        assert_structured_rejection(&format!("case {index}: truncate"), &truncated);

        let mut bad_magic = bytes.to_vec();
        bad_magic[0] ^= 0x01;
        assert_structured_rejection(&format!("case {index}: bad magic"), &bad_magic);

        let (subset_off, _) = section_range(bytes, SectionTag::Subset.as_u16())
            .expect("generated container has SUBSET");
        let mut subset_violation = bytes.to_vec();
        write_u32_le(&mut subset_violation, subset_off, SUBSET_FLAG_THREADS);
        assert_structured_rejection(
            &format!("case {index}: out-of-profile subset flag"),
            &subset_violation,
        );

        let (code_off, _) =
            section_range(bytes, SectionTag::Code.as_u16()).expect("generated container has CODE");
        let mut unassigned_opcode = bytes.to_vec();
        write_u16_le(&mut unassigned_opcode, code_off, 0x0008);
        assert_structured_rejection(
            &format!("case {index}: unassigned opcode"),
            &unassigned_opcode,
        );

        let (types_off, _) = section_range(bytes, SectionTag::Types.as_u16())
            .expect("generated container has TYPES");
        let mut unknown_kind = bytes.to_vec();
        unknown_kind[types_off + 4] = 0xFF;
        assert_structured_rejection(&format!("case {index}: unknown type kind"), &unknown_kind);
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum BoundedExit {
        Returned,
        Trapped,
        StepCap,
    }

    fn execute_bounded(case: &GeneratedCase, max_steps: usize) -> (usize, BoundedExit) {
        let mut interp = if let Some(input) = case.raw_input.as_deref() {
            vm_interp::Interpreter::new_with_entry(
                &case.bytecode,
                DEFAULT_MEMORY_SIZE,
                case.gas_limit,
                case.entry_fn,
                input,
            )
            .expect("generated valid container loads")
        } else {
            vm_interp::Interpreter::new(&case.bytecode, DEFAULT_MEMORY_SIZE, case.gas_limit)
                .expect("generated valid container loads")
        };
        let mut host = vm_syscalls::TestSyscallHandler::new_with_mode(
            vm_syscalls::TestSyscallMode::DeterministicTestHost,
        );
        let mut steps = 0usize;
        while steps < max_steps && interp.state.halted.is_none() {
            steps += 1;
            if interp.step(&mut host).is_err() {
                return (steps, BoundedExit::Trapped);
            }
        }
        if interp.state.halted.is_some() {
            (steps, BoundedExit::Returned)
        } else {
            (steps, BoundedExit::StepCap)
        }
    }

    #[test]
    fn deterministic_seeded_valid_v1_containers_validate_and_execute_bounded() {
        let cases = generated_valid_v1_cases(SEEDED_PROPERTY_SEED, SEEDED_PROPERTY_CASES);
        assert_eq!(cases.len(), SEEDED_PROPERTY_CASES);

        for (index, case) in cases.iter().enumerate() {
            let validation = catch_unwind(AssertUnwindSafe(|| {
                vm_interp::validate_bytecode(&case.bytecode)
            }));
            match validation {
                Ok(Ok(_)) => {}
                Ok(Err(code)) => panic!(
                    "generated case {index} (kind {}) rejected: {:?}",
                    case.kind, code
                ),
                Err(_) => panic!("validator panicked on generated case {index}"),
            }

            let execution =
                catch_unwind(AssertUnwindSafe(|| execute_bounded(case, SEEDED_MAX_STEPS)));
            let (steps, outcome) = match execution {
                Ok(result) => result,
                Err(_) => panic!("execution panicked on generated case {index}"),
            };
            assert!(steps > 0, "generated case {index} executed zero steps");
            assert!(
                steps <= SEEDED_MAX_STEPS,
                "generated case {index} exceeded cap"
            );
            assert_ne!(
                outcome,
                BoundedExit::StepCap,
                "generated case {index} did not terminate within {SEEDED_MAX_STEPS} steps"
            );
            match case.kind {
                5 | 6 => assert_eq!(
                    outcome,
                    BoundedExit::Trapped,
                    "generated case {index} should trap"
                ),
                _ => assert_eq!(
                    outcome,
                    BoundedExit::Returned,
                    "generated case {index} should return"
                ),
            }

            assert_out_of_profile_mutations_rejected(index, &case.bytecode);
        }
    }

    #[test]
    fn vectors_are_well_formed_containers() {
        for vector in vectors_v1() {
            assert!(
                vector.bytecode.starts_with(&vm_spec::BYTECODE_MAGIC),
                "{}: missing magic",
                vector.name
            );
            assert!(vector.bytecode.len() >= vm_spec::bytecode::HEADER_LEN + 4);
            assert!(vector.max_steps > 0, "{}: max_steps sanity", vector.name);
            assert!(
                vector.expected_gas_remaining.is_some(),
                "{}: gas is pinned",
                vector.name
            );
        }
    }

    #[test]
    fn vector_names_are_unique() {
        let vectors = vectors_v1();
        for (i, a) in vectors.iter().enumerate() {
            for b in vectors.iter().skip(i + 1) {
                assert_ne!(a.name, b.name, "duplicate vector name {}", a.name);
            }
        }
    }

    #[test]
    fn raw_entry_vectors_cover_entry_fn_and_raw_input_abi() {
        let vectors = vectors_v1();
        let len = vectors
            .iter()
            .find(|v| v.name == "raw_entry_returns_input_len")
            .expect("raw entry len vector");
        assert_eq!(len.entry_fn, 0);
        assert_eq!(len.raw_input.as_deref(), Some(&[1u8, 2, 3][..]));
        assert_eq!(len.expected_return, Some(3));

        let ptr = vectors
            .iter()
            .find(|v| v.name == "raw_entry_returns_input_ptr")
            .expect("raw entry ptr vector");
        assert_eq!(ptr.raw_input.as_deref(), Some(&[42u8][..]));
        assert_eq!(ptr.expected_return, Some(65536));

        let selector = vectors
            .iter()
            .find(|v| v.name == "raw_entry_nonzero_selector")
            .expect("non-zero selector vector");
        assert_eq!(selector.entry_fn, 1);
        assert_eq!(selector.raw_input.as_deref(), Some(&[10u8, 20][..]));
        assert_eq!(selector.expected_return, Some(2));
    }

    #[test]
    fn host_code_rejections_cover_7xx_and_vm_codes_are_disjoint() {
        for code in 700u32..=708 {
            let host = vm_interp::abi::HostCode::from_u32(code).expect("assigned host code");
            assert_eq!(host.as_u32(), code);
            assert_eq!(vm_spec::ErrorCode::from_u32(code), None);
        }
        assert_eq!(vm_interp::abi::HostCode::from_u32(699), None);
        assert_eq!(vm_interp::abi::HostCode::from_u32(709), None);
    }

    fn emit_log_program_bytecode() -> Vec<u8> {
        let mut code = Vec::new();
        for _ in 0..4 {
            push_u16(&mut code, Opcode::PushConst.to_u16());
            push_u32(&mut code, 0);
        }
        push_u16(&mut code, Opcode::Syscall.to_u16());
        push_u16(&mut code, v1::EMIT_LOG as u16);
        push_u16(&mut code, Opcode::Pop.to_u16());
        push_u16(&mut code, Opcode::PushConst.to_u16());
        push_u32(&mut code, 0);
        push_u16(&mut code, Opcode::Return.to_u16());
        let spec = FnSpec {
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 0,
            local_bytes: 0,
            temp_bytes: 0,
            max_stack: 4,
            return_ty: 0,
            locals: vec![],
        };
        build_rvm(&[int_type(8, false)], &[(0, 0)], &[spec], code)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ObservedRun {
        steps: usize,
        returned: u64,
        consumed: Gas,
        remaining: Gas,
        trace: Vec<vm_syscalls::TestSyscallCall>,
        logs: Vec<Vec<u8>>,
    }

    fn observe_completed_run(bytecode: &[u8], budget: Gas) -> ObservedRun {
        let mut interp = Interpreter::new(bytecode, DEFAULT_MEMORY_SIZE, budget)
            .expect("valid fixture must load");
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let loaded_remaining = interp.gas.remaining();
        let loaded_consumed = interp.gas.consumed();
        assert_eq!(
            loaded_remaining + loaded_consumed,
            budget,
            "gas conservation broken after load"
        );
        assert_eq!(interp.gas.limit(), budget);

        let mut previous_consumed = loaded_consumed;
        let mut previous_remaining = loaded_remaining;
        let mut steps = 0usize;
        while interp.state.halted.is_none() && steps < DEFAULT_MAX_STEPS as usize {
            steps += 1;
            let result = interp.step(&mut host);
            let remaining = interp.gas.remaining();
            let consumed = interp.gas.consumed();
            assert_eq!(
                remaining + consumed,
                budget,
                "gas conservation broken at step {steps}"
            );
            assert!(
                consumed >= previous_consumed,
                "total charged decreased at step {steps}"
            );
            assert!(
                remaining <= previous_remaining,
                "remaining increased at step {steps}"
            );
            assert_eq!(
                consumed - previous_consumed,
                previous_remaining - remaining,
                "charge delta mismatch at step {steps}"
            );
            previous_consumed = consumed;
            previous_remaining = remaining;
            result.expect("completed fixture must not trap");
        }
        assert!(
            steps > 0 && steps < DEFAULT_MAX_STEPS as usize,
            "fixture did not complete inside the step cap"
        );
        let Some(ExitReason::Return(word)) = interp.state.halted.as_ref() else {
            panic!("completed fixture must halt with Return");
        };
        let consumed = interp.gas.consumed();
        let remaining = interp.gas.remaining();
        assert_eq!(remaining + consumed, budget);
        ObservedRun {
            steps,
            returned: *word,
            consumed,
            remaining,
            trace: host.trace().to_vec(),
            logs: host.logs().to_vec(),
        }
    }

    #[test]
    fn gas_conservation_and_charge_monotonicity_hold_during_completed_execution() {
        let bytecode = emit_log_program_bytecode();
        vm_interp::validate_bytecode(&bytecode).expect("fixture must validate");
        let run = observe_completed_run(&bytecode, DEFAULT_GAS_LIMIT);
        assert_eq!(run.returned, 0);
        assert_eq!(run.consumed + run.remaining, DEFAULT_GAS_LIMIT);
        assert_eq!(
            run.trace.len(),
            1,
            "EMIT_LOG must be observed in host trace"
        );
        assert_eq!(run.trace[0].id, v1::EMIT_LOG);
        assert_eq!(run.trace[0].args, vec![0, 0, 0, 0]);
        assert_eq!(run.logs, vec![Vec::<u8>::new()]);
    }

    #[test]
    fn failed_charge_leaves_meter_and_interpreter_gas_unchanged() {
        let mut meter = GasMeter::new(100);
        meter.charge(30).expect("initial charge fits");
        let before = (meter.limit(), meter.remaining(), meter.consumed());
        assert_eq!(before.1 + before.2, before.0);
        let err = meter
            .charge(71)
            .expect_err("charge beyond remaining must fail");
        assert_eq!(err, vm_spec::ErrorCode::OutOfGas);
        assert_eq!(
            (meter.limit(), meter.remaining(), meter.consumed()),
            before,
            "failed meter charge must be a no-op"
        );

        let bytecode = emit_log_program_bytecode();
        let load = load_cost(&bytecode);
        let mut interp = Interpreter::new(&bytecode, DEFAULT_MEMORY_SIZE, load)
            .expect("exact load budget must succeed");
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        let before = (
            interp.gas.limit(),
            interp.gas.remaining(),
            interp.gas.consumed(),
        );
        let err = interp
            .step(&mut host)
            .expect_err("first instruction dispatch charge must fail at zero remaining");
        assert_eq!(err.code(), vm_spec::ErrorCode::OutOfGas);
        let after = (
            interp.gas.limit(),
            interp.gas.remaining(),
            interp.gas.consumed(),
        );
        assert_eq!(after, before, "failed interpreter charge must be a no-op");
        assert_eq!(after.0, load);
        assert_eq!(after.1 + after.2, load);
    }

    #[test]
    fn completed_traces_and_consumption_are_identical_across_budgets() {
        let bytecode = emit_log_program_bytecode();
        let budgets = [
            DEFAULT_GAS_LIMIT,
            DEFAULT_GAS_LIMIT + 12_345,
            DEFAULT_GAS_LIMIT + 777_777,
        ];
        let runs: Vec<ObservedRun> = budgets
            .iter()
            .map(|&budget| observe_completed_run(&bytecode, budget))
            .collect();
        for run in &runs {
            assert!(!run.trace.is_empty());
            assert!(!run.logs.is_empty());
        }
        let first = &runs[0];
        for (budget, run) in budgets.iter().zip(runs.iter()).skip(1) {
            assert_eq!(run.steps, first.steps);
            assert_eq!(run.returned, first.returned);
            assert_eq!(run.consumed, first.consumed);
            assert_eq!(run.trace, first.trace);
            assert_eq!(run.logs, first.logs);
            assert_eq!(run.remaining, *budget - first.consumed);
        }
    }

    fn reference_type_metadata() -> Vec<u8> {
        let mut entry = vec![vm_spec::bytecode::TypeKind::Ref.as_u8(), 0];
        // TypeKind::Ref: size 4, alignment 4 (bytecode-v1 §5.2).
        push_u32(&mut entry, 4);
        push_u32(&mut entry, 4);
        entry
    }

    fn memory_load_fault_bytecode(pointer: u64, unaligned_projection: bool) -> Vec<u8> {
        let mut code = Vec::new();
        push_u16(&mut code, Opcode::Load.to_u16());
        code.push(1); // OperandTag::Const
        push_u32(&mut code, 0); // const pool entry 0
        push_u32(&mut code, 0); // final type: U64 scalar
        if unaligned_projection {
            push_u16(&mut code, 1);
            code.push(3); // ProjectionTag::Unaligned
        } else {
            push_u16(&mut code, 0);
        }
        push_u16(&mut code, Opcode::Return.to_u16());
        let spec = FnSpec {
            code_len: code.len() as u32,
            param_count: 0,
            local_count: 0,
            local_bytes: 0,
            temp_bytes: 0,
            max_stack: 1,
            return_ty: 0,
            locals: vec![],
        };
        build_rvm(
            &[int_type(8, false), reference_type_metadata()],
            &[(1, pointer)],
            &[spec],
            code,
        )
    }

    fn default_memory_heap_limit() -> u64 {
        let limits = vm_spec::limits::ResourceLimits::default();
        let page = limits.logical_page_bytes;
        let round_down = |bytes: u64| bytes / page * page;
        let usable = round_down(u64::from(DEFAULT_MEMORY_SIZE));
        let null = vm_spec::limits::NULL_PAGE_BYTES_V1;
        let mut remaining = usable.saturating_sub(null);
        let stack = round_down(limits.max_stack_bytes.min(remaining));
        remaining = remaining.saturating_sub(stack);
        let storage = round_down(limits.max_storage_bytes.min(remaining));
        remaining = remaining.saturating_sub(storage);
        let heap = round_down(limits.max_heap_bytes.min(remaining));
        null.saturating_add(heap)
    }

    fn memory_fault_code(bytecode: &[u8], memory_size: u32) -> vm_spec::ErrorCode {
        let mut interp = Interpreter::new(bytecode, memory_size, DEFAULT_GAS_LIMIT)
            .expect("memory fault fixture must load");
        let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
        interp
            .step(&mut host)
            .expect_err("guest memory escape must fault on the first LOAD")
            .code()
    }

    #[test]
    fn bounded_memory_guest_escapes_return_deterministic_3xx_codes() {
        let heap_limit = default_memory_heap_limit();
        let cases = [
            (
                "null_region_out_of_region",
                0u64,
                false,
                DEFAULT_MEMORY_SIZE,
                vm_spec::ErrorCode::OutOfRegion,
            ),
            (
                "unaligned_heap_access",
                65_537u64,
                false,
                DEFAULT_MEMORY_SIZE,
                vm_spec::ErrorCode::UnalignedAccess,
            ),
            (
                "high_address_bad_address",
                0x8000_0000u64,
                false,
                DEFAULT_MEMORY_SIZE,
                vm_spec::ErrorCode::BadAddress,
            ),
            (
                "heap_boundary_escape_out_of_bounds",
                heap_limit - 4,
                true,
                DEFAULT_MEMORY_SIZE,
                vm_spec::ErrorCode::OutOfBounds,
            ),
            (
                "stack_region_access_violation",
                65_536u64,
                false,
                131_072u32,
                vm_spec::ErrorCode::AccessViolation,
            ),
        ];
        for (name, pointer, unaligned, memory_size, expected) in cases {
            let bytecode = memory_load_fault_bytecode(pointer, unaligned);
            vm_interp::validate_bytecode(&bytecode)
                .unwrap_or_else(|e| panic!("{name} fixture must validate: {e}"));
            let first = memory_fault_code(&bytecode, memory_size);
            let second = memory_fault_code(&bytecode, memory_size);
            assert_eq!(first, expected, "{name}: first run fault code");
            assert_eq!(second, expected, "{name}: second run fault code");
            assert_eq!(first.as_u32() / 100, 3, "{name}: must be a 3xx fault");
        }
    }
}
