//! Deterministically rebuild the gas-benchmark .rvm fixtures checked in under
//! tests/fixtures/gas/. Run with:
//!   cargo run -p rattle-near --example build_gas_bench_fixtures
use std::fs;
use std::path::PathBuf;

use vm_spec::opcodes::{ArithMode, ArithType, Opcode};

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_const(out: &mut Vec<u8>, const_idx: u32) {
    put_u16(out, Opcode::PushConst.to_u16());
    put_u32(out, const_idx);
}

fn get_local(out: &mut Vec<u8>, local_idx: u32) {
    put_u16(out, Opcode::GetLocal.to_u16());
    put_u32(out, local_idx);
}

fn set_local(out: &mut Vec<u8>, local_idx: u32) {
    put_u16(out, Opcode::SetLocal.to_u16());
    put_u32(out, local_idx);
}

fn arith(out: &mut Vec<u8>, opcode: Opcode, ty: ArithType, mode: ArithMode) {
    put_u16(out, opcode.to_u16());
    out.push(ty.as_u8());
    out.push(mode.as_u8());
}

fn jump(out: &mut Vec<u8>, opcode: Opcode, target: u32) {
    put_u16(out, opcode.to_u16());
    put_u32(out, target);
}

fn load(out: &mut Vec<u8>, ptr_const: u32, ty: u32) {
    put_u16(out, Opcode::Load.to_u16());
    out.push(1); // OperandTag::Const
    put_u32(out, ptr_const);
    put_u32(out, ty);
    put_u16(out, 0); // no projections
}

fn store(out: &mut Vec<u8>, ptr_const: u32, ty: u32) {
    put_u16(out, Opcode::Store.to_u16());
    out.push(1); // OperandTag::Const
    put_u32(out, ptr_const);
    put_u32(out, ty);
    put_u16(out, 0); // no projections
}

fn call(out: &mut Vec<u8>, fn_idx: u32) {
    put_u16(out, Opcode::Call.to_u16());
    put_u32(out, fn_idx);
}

fn syscall(out: &mut Vec<u8>, id: u16) {
    put_u16(out, Opcode::Syscall.to_u16());
    put_u16(out, id);
}

fn pop(out: &mut Vec<u8>) {
    put_u16(out, Opcode::Pop.to_u16());
}

fn ret(out: &mut Vec<u8>) {
    put_u16(out, Opcode::Return.to_u16());
}

fn patch_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

struct FixtureFn {
    code: Vec<u8>,
    local_count: u32,
    max_stack: u32,
}

/// Single scalar type (Int, unsigned, 8 bytes) + scalar const pool + one
/// exported function 0. Container layout follows bytecode-v1 §3/§5.
fn build_rvm_with_static(consts: &[u64], fns: &[FixtureFn], static_data: &[u8]) -> Vec<u8> {
    let mut functions = Vec::new();
    put_u32(&mut functions, fns.len() as u32);
    let mut code = Vec::new();
    for f in fns {
        put_u32(&mut functions, code.len() as u32); // code_offset
        put_u32(&mut functions, f.code.len() as u32); // code_len
        put_u32(&mut functions, 0); // param_count
        put_u32(&mut functions, f.local_count);
        put_u32(&mut functions, f.local_count * 8); // local_bytes
        put_u32(&mut functions, 0); // temp_bytes
        put_u32(&mut functions, f.max_stack);
        put_u32(&mut functions, 0); // max_storage_depth
        put_u32(&mut functions, 0); // return_ty
        for i in 0..f.local_count {
            put_u32(&mut functions, i * 8);
            put_u32(&mut functions, 8);
            put_u32(&mut functions, 0);
        }
        code.extend_from_slice(&f.code);
    }

    let mut types = Vec::new();
    put_u32(&mut types, 1);
    types.extend_from_slice(&[2, 0]); // Int, unsigned
    put_u32(&mut types, 8);
    put_u32(&mut types, 8);

    let mut const_bytes = Vec::new();
    put_u32(&mut const_bytes, consts.len() as u32);
    for value in consts {
        put_u32(&mut const_bytes, 0); // type 0
        const_bytes.extend_from_slice(&value.to_le_bytes());
    }

    let mut statics = Vec::new();
    if static_data.is_empty() {
        put_u32(&mut statics, 0);
    } else {
        put_u32(&mut statics, 1);
        put_u32(&mut statics, 8);
        put_u32(&mut statics, 0);
        put_u32(&mut statics, static_data.len() as u32);
        statics.extend_from_slice(static_data);
    }

    let mut subset = Vec::new();
    for v in [0u32, 32, 65_536, 0] {
        put_u32(&mut subset, v);
    }

    let mut exports = Vec::new();
    for v in [1u32, 0, 0, 0] {
        put_u32(&mut exports, v);
    }

    let sections: [(u16, &[u8]); 7] = [
        (1, &functions),
        (2, &types),
        (3, &const_bytes),
        (4, &statics),
        (5, &code),
        (6, &subset),
        (7, &exports),
    ];

    let mut out = Vec::new();
    out.extend_from_slice(&[0x52, 0x56, 0x4D, 0x01]);
    put_u16(&mut out, 1);
    put_u16(&mut out, 1);
    out.extend_from_slice(b"rattle-vm-v1");
    out.extend_from_slice(&[0u8; 4]);
    put_u32(&mut out, 0);
    put_u32(&mut out, sections.len() as u32);

    let mut cursor: usize = 28 + 4 + 10 * sections.len();
    for (tag, body) in sections {
        cursor = (cursor + 3) & !3;
        put_u16(&mut out, tag);
        put_u32(&mut out, cursor as u32);
        put_u32(&mut out, body.len() as u32);
        cursor += body.len();
    }
    for (_, body) in sections {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(body);
    }
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn build_rvm(consts: &[u64], fns: &[FixtureFn]) -> Vec<u8> {
    build_rvm_with_static(consts, fns, &[])
}

fn loop_fixture(
    consts: &[u64],
    local_count: u32,
    init_acc: bool,
    init_store: Option<(u32, u32)>,
    body: &[u8],
) -> Vec<u8> {
    let mut code = Vec::new();
    push_const(&mut code, 0); // iteration count from const 0
    set_local(&mut code, 0);
    if init_acc {
        push_const(&mut code, 2); // accumulator = 0
        set_local(&mut code, 1);
    }
    if let Some((ptr_const, value_const)) = init_store {
        push_const(&mut code, value_const);
        store(&mut code, ptr_const, 0);
    }
    let loop_start = code.len() as u32;
    code.extend_from_slice(body);
    get_local(&mut code, 0);
    push_const(&mut code, 1); // 1
    arith(
        &mut code,
        Opcode::BinarySub,
        ArithType::U64,
        ArithMode::Strict,
    );
    set_local(&mut code, 0);
    get_local(&mut code, 0);
    let jz_pos = code.len();
    jump(&mut code, Opcode::JumpIfZero, 0);
    jump(&mut code, Opcode::Jump, loop_start);
    let end = code.len() as u32;
    patch_u32(&mut code, jz_pos + 2, end);
    get_local(&mut code, 0);
    ret(&mut code);

    build_rvm(
        consts,
        &[FixtureFn {
            code,
            local_count,
            max_stack: 8,
        }],
    )
}

fn empty_loop() -> Vec<u8> {
    loop_fixture(&[1000, 1], 1, false, None, &[])
}

fn arith_loop() -> Vec<u8> {
    let consts = [1000, 1, 0];
    let mut body = Vec::new();
    for op in [Opcode::BinaryAdd, Opcode::BinarySub, Opcode::BinaryBitXor] {
        get_local(&mut body, 1);
        push_const(&mut body, 2); // 0
        arith(&mut body, op, ArithType::U64, ArithMode::Strict);
        set_local(&mut body, 1);
    }
    get_local(&mut body, 1);
    push_const(&mut body, 1); // 1
    arith(
        &mut body,
        Opcode::BinaryMul,
        ArithType::U64,
        ArithMode::Strict,
    );
    set_local(&mut body, 1);
    loop_fixture(&consts, 2, true, None, &body)
}

fn call_loop() -> Vec<u8> {
    let consts = [1000, 1, 42];
    let mut body = Vec::new();
    call(&mut body, 1);
    pop(&mut body);

    let mut callee = Vec::new();
    push_const(&mut callee, 2);
    ret(&mut callee);

    // Build the caller with the callee appended so CALL 1 targets a real function.
    let mut caller_code = Vec::new();
    push_const(&mut caller_code, 0);
    set_local(&mut caller_code, 0);
    let loop_start = caller_code.len() as u32;
    caller_code.extend_from_slice(&body);
    get_local(&mut caller_code, 0);
    push_const(&mut caller_code, 1);
    arith(
        &mut caller_code,
        Opcode::BinarySub,
        ArithType::U64,
        ArithMode::Strict,
    );
    set_local(&mut caller_code, 0);
    get_local(&mut caller_code, 0);
    let jz_pos = caller_code.len();
    jump(&mut caller_code, Opcode::JumpIfZero, 0);
    jump(&mut caller_code, Opcode::Jump, loop_start);
    let end = caller_code.len() as u32;
    patch_u32(&mut caller_code, jz_pos + 2, end);
    get_local(&mut caller_code, 0);
    ret(&mut caller_code);

    build_rvm(
        &consts,
        &[
            FixtureFn {
                code: caller_code,
                local_count: 1,
                max_stack: 8,
            },
            FixtureFn {
                code: callee,
                local_count: 0,
                max_stack: 4,
            },
        ],
    )
}

fn memory_loop() -> Vec<u8> {
    let consts = [1000, 1, 65536, 0];
    let mut body = Vec::new();
    push_const(&mut body, 3);
    store(&mut body, 2, 0); // initialize the Heap page before reading it
    load(&mut body, 2, 0);
    pop(&mut body);
    loop_fixture(&consts, 1, false, None, &body)
}

fn storage_read_loop() -> Vec<u8> {
    let consts = [30, 1, 65536, 4, 65544, 64];
    let mut body = Vec::new();
    for idx in 2..=5 {
        push_const(&mut body, idx);
    }
    syscall(&mut body, 3); // STORAGE_READ
    pop(&mut body);
    loop_fixture(&consts, 1, false, Some((2, 1)), &body)
}

fn terminal_bad_opcode() -> Vec<u8> {
    build_rvm(
        &[],
        &[FixtureFn {
            code: vec![0xFF, 0xFF],
            local_count: 0,
            max_stack: 0,
        }],
    )
}

fn terminal_memory_charge_oog() -> Vec<u8> {
    let consts = [65536];
    let mut code = Vec::new();
    push_const(&mut code, 0);
    load(&mut code, 0, 0);
    ret(&mut code);
    build_rvm_with_static(
        &consts,
        &[FixtureFn {
            code,
            local_count: 0,
            max_stack: 4,
        }],
        &[0u8; 8],
    )
}

fn terminal_syscall_charge_oog() -> Vec<u8> {
    let consts = [65536, 4, 131072, 64, 0];
    let mut code = Vec::new();
    for idx in 0..=3 {
        push_const(&mut code, idx);
    }
    syscall(&mut code, 3); // STORAGE_READ
    pop(&mut code);
    push_const(&mut code, 4);
    ret(&mut code);
    build_rvm_with_static(
        &consts,
        &[FixtureFn {
            code,
            local_count: 0,
            max_stack: 8,
        }],
        &[1u8; 8],
    )
}

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gas");
    fs::create_dir_all(&dir).expect("create fixture dir");
    let fixtures = [
        ("empty_loop.rvm", empty_loop()),
        ("arith_loop.rvm", arith_loop()),
        ("call_loop.rvm", call_loop()),
        ("memory_loop.rvm", memory_loop()),
        ("storage_read_loop.rvm", storage_read_loop()),
        ("terminal_bad_opcode.rvm", terminal_bad_opcode()),
        (
            "terminal_memory_charge_oog.rvm",
            terminal_memory_charge_oog(),
        ),
        (
            "terminal_syscall_charge_oog.rvm",
            terminal_syscall_charge_oog(),
        ),
    ];
    for (name, bytes) in fixtures {
        let path = dir.join(name);
        fs::write(&path, &bytes).expect("write fixture");
        println!("wrote {} ({} bytes)", path.display(), bytes.len());
    }
    let bad_container = dir.join("terminal_bad_container.rvm");
    fs::write(&bad_container, b"bad").expect("write bad container");
    println!(
        "wrote {} ({} bytes)",
        bad_container.display(),
        fs::metadata(&bad_container).unwrap().len()
    );
}
