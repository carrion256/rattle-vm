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
    use super::vectors_v1;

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
}
