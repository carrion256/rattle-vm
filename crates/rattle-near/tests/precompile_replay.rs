//! Host-adapter and VM-step replay tests for precompile syscalls
//! `KECCAK256` (ID 9), `ECRECOVER` (ID 10), and `MULDIV256` (ID 11).

use rattle_morpho_v2::crypto::{keccak256, PrecompilePort, SoftwarePrecompile};
use rattle_morpho_v2::u256::U256;
use rattle_near::kernels::KernelCapabilitiesV1;
use rattle_near::near_host::{compute_mul_div_u256, NearHost, NearHostBackend, WasmNearBackend};
use vm_exec_core::{
    step, ExitReason, FunctionInfo, MemoryLayout, Program, StepOutcome, TypeInfo, VmState,
};
use vm_gas::{words32, GasMeter, GasSchedule};
use vm_interp::abi::HostCode;
use vm_memory::{LinearMemory, PageRegion};
use vm_spec::bytecode::TypeKind;
use vm_spec::limits::MAX_PRECOMPILE_INPUT_BYTES_V1;
use vm_spec::opcodes::Opcode;
use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;
use vm_syscalls::SyscallHandler;
use vm_types::{AccountIdV1, Gas, ReadContextV1, Word, READ_CONTEXT_VERSION_V1};

/// secp256k1 curve order `n`.
const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// secp256k1 generator `G.x`.
const SECP256K1_GX: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

struct SoftwarePrecompileBackend {
    precompile: SoftwarePrecompile,
    override_error: Option<HostCode>,
    keccak_calls: u32,
    ecrecover_calls: u32,
    muldiv_calls: u32,
}

impl SoftwarePrecompileBackend {
    fn new() -> Self {
        Self {
            precompile: SoftwarePrecompile,
            override_error: None,
            keccak_calls: 0,
            ecrecover_calls: 0,
            muldiv_calls: 0,
        }
    }

    fn with_error(code: HostCode) -> Self {
        Self {
            precompile: SoftwarePrecompile,
            override_error: Some(code),
            keccak_calls: 0,
            ecrecover_calls: 0,
            muldiv_calls: 0,
        }
    }
}

impl NearHostBackend for SoftwarePrecompileBackend {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Ok(Vec::new())
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        Ok(1_000_000_000)
    }

    fn storage_read(&mut self, _key: &[u8], _max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        Ok(None)
    }

    fn storage_write(&mut self, _key: &[u8], _value: &[u8]) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn storage_remove(&mut self, _key: &[u8]) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
        Ok(ReadContextV1 {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: AccountIdV1::empty(),
            signer_account_id: AccountIdV1::empty(),
            attached_deposit: 0,
            block_height: 0,
            block_timestamp: 0,
            block_index: 0,
            epoch_height: 0,
            random_seed: [0u8; 32],
            current_account_id: AccountIdV1::empty(),
            storage_usage: 0,
            account_balance: 0,
        })
    }

    fn keccak256(&mut self, data: &[u8]) -> Result<[u8; 32], HostCode> {
        self.keccak_calls += 1;
        if let Some(err) = self.override_error {
            return Err(err);
        }
        Ok(self.precompile.keccak256(data))
    }

    fn ecrecover(
        &mut self,
        digest: &[u8; 32],
        v: u8,
        r: &[u8; 32],
        s: &[u8; 32],
    ) -> Result<Option<[u8; 20]>, HostCode> {
        self.ecrecover_calls += 1;
        if let Some(err) = self.override_error {
            return Err(err);
        }
        Ok(self.precompile.ecrecover(digest, v, r, s))
    }

    fn mul_div_u256(
        &mut self,
        a: &[u8; 32],
        y: &[u8; 32],
        d: &[u8; 32],
        round_up: bool,
    ) -> Result<([u8; 32], u8), HostCode> {
        self.muldiv_calls += 1;
        if let Some(err) = self.override_error {
            return Err(err);
        }
        compute_mul_div_u256(a, y, d, round_up)
    }

    fn log_utf8(&mut self, _bytes: &[u8]) {}

    fn value_return(&mut self, _bytes: &[u8]) {}

    fn fail_utf8(&mut self, _bytes: &[u8]) -> ErrorCode {
        ErrorCode::HostError
    }
}

/// Guest memory layout with distinct Null, ReadOnly, Heap, StorageStack, and Stack regions.
fn make_memory() -> LinearMemory {
    let mut mem = LinearMemory::new(256 * 1024);
    mem.set_region(0, 65_536, PageRegion::Null).expect("null");
    mem.set_region(65_536, 4_096, PageRegion::ReadOnly)
        .expect("readonly");
    mem.set_region(69_632, 65_536, PageRegion::Heap)
        .expect("heap");
    mem.set_region(135_168, 4_096, PageRegion::StorageStack)
        .expect("storage stack");
    mem.set_region(139_264, 16_384, PageRegion::Stack)
        .expect("stack");
    mem.set_region(155_648, 256 * 1024 - 155_648, PageRegion::Null)
        .expect("tail null");
    mem
}

const RO_BASE: u32 = 65_536;
const HEAP_BASE: u32 = 69_632;
const STORAGE_STACK_BASE: u32 = 135_168;
const STACK_BASE: u32 = 139_264;

fn make_host(view_mode: bool) -> NearHost<SoftwarePrecompileBackend> {
    NearHost::new(SoftwarePrecompileBackend::new(), [0x55u8; 32], view_mode)
}

#[path = "support/recovery_vector.rs"]
mod recovery_vector;
use recovery_vector::known_eth_vector;

fn sub_be_u256(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    for i in (0..32).rev() {
        let lhs = u16::from(a[i]);
        let rhs = u16::from(b[i]) + borrow;
        if lhs >= rhs {
            out[i] = (lhs - rhs) as u8;
            borrow = 0;
        } else {
            out[i] = (lhs + 256 - rhs) as u8;
            borrow = 1;
        }
    }
    assert_eq!(borrow, 0, "underflow in sub_be_u256");
    out
}

fn pack_ecrecover_input(
    digest: &[u8; 32],
    v_word: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
) -> [u8; 128] {
    let mut out = [0u8; 128];
    out[0..32].copy_from_slice(digest);
    out[32..64].copy_from_slice(v_word);
    out[64..96].copy_from_slice(r);
    out[96..128].copy_from_slice(s);
    out
}

fn expected_syscall_charge(schedule: &GasSchedule, id: u32, in_len: u64, out_len: u64) -> Gas {
    let entry = schedule.syscall(id).expect("scheduled precompile syscall");
    schedule.syscall_dispatch_base()
        + entry.base
        + entry.per_32b_input * words32(in_len)
        + entry.per_32b_output * words32(out_len)
}

#[test]
fn keccak256_known_vectors_and_page_overlay() {
    let mut host = make_host(false);
    let mut memory = make_memory();
    let schedule = GasSchedule::v1();
    let mut gas = GasMeter::new(1_000_000);

    // 1. Empty input with in_ptr == 0.
    let expected_empty: [u8; 32] = [
        0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03,
        0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85,
        0xa4, 0x70,
    ];
    let out_ptr = u64::from(HEAP_BASE + 128);
    let before = gas.remaining();
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[0, 0, out_ptr],
            &mut memory,
            &mut gas,
            schedule
        ),
        Ok(0)
    );
    assert_eq!(
        memory.slice(out_ptr as u32, 32).expect("digest"),
        expected_empty
    );
    assert_eq!(
        before - gas.remaining(),
        expected_syscall_charge(schedule, v1::KECCAK256, 0, 32)
    );

    // 2. "abc" from ReadOnly region into Heap output.
    memory
        .set_region(RO_BASE, 4_096, PageRegion::Heap)
        .expect("stage ro");
    memory.copy_into(RO_BASE, b"abc").expect("load ro");
    memory
        .set_region(RO_BASE, 4_096, PageRegion::ReadOnly)
        .expect("seal ro");
    memory.reset_for_call();
    let expected_abc: [u8; 32] = [
        0x4e, 0x03, 0x65, 0x7a, 0xea, 0x45, 0xa9, 0x4f, 0xc7, 0xd4, 0x7b, 0xa8, 0x26, 0xc8, 0xd6,
        0x67, 0xc0, 0xd1, 0xe6, 0xe3, 0x3a, 0x64, 0xa0, 0x36, 0xec, 0x44, 0xf5, 0x8f, 0xa1, 0x2d,
        0x6c, 0x45,
    ];
    let out_ptr2 = u64::from(HEAP_BASE + 256);
    let before = gas.remaining();
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[u64::from(RO_BASE), 3, out_ptr2],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Ok(0)
    );
    assert_eq!(
        memory.slice(out_ptr2 as u32, 32).expect("abc digest"),
        expected_abc
    );
    assert_eq!(
        before - gas.remaining(),
        expected_syscall_charge(schedule, v1::KECCAK256, 3, 32)
    );
    assert!(memory.is_warm(RO_BASE / 4096));
    assert!(memory.is_dirty(out_ptr2 as u32 / 4096));

    // 3. Max allowed input size (MAX_PRECOMPILE_INPUT_BYTES_V1 = 16 KiB) succeeds.
    let max_len = MAX_PRECOMPILE_INPUT_BYTES_V1 as usize;
    let big_input = vec![0x42u8; max_len];
    let big_in_ptr = HEAP_BASE + 4096;
    let big_out_ptr = HEAP_BASE + 4096 + max_len as u32 + 64;
    memory.copy_into(big_in_ptr, &big_input).expect("big input");
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[
                u64::from(big_in_ptr),
                MAX_PRECOMPILE_INPUT_BYTES_V1,
                u64::from(big_out_ptr)
            ],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Ok(0)
    );
    assert_eq!(
        memory.slice(big_out_ptr, 32).expect("big digest"),
        keccak256(&big_input)
    );
    assert_eq!(host.backend().keccak_calls, 3);
}

// The recovery benchmark reuses the first input word as its output buffer.
#[test]
fn ecrecover_in_place_reads_before_overwriting_digest() {
    let (digest, v, r, s, address) = known_eth_vector();
    let mut v_word = [0; 32];
    v_word[31] = v;
    let input = pack_ecrecover_input(&digest, &v_word, &r, &s);
    let mut memory = make_memory();
    memory.copy_into(HEAP_BASE, &input).unwrap();
    let mut host = make_host(false);
    let ptr = u64::from(HEAP_BASE);
    assert_eq!(
        host.ecall(
            v1::ECRECOVER,
            &[ptr, 128, ptr],
            &mut memory,
            &mut GasMeter::new(5_000_000),
            GasSchedule::v1(),
        ),
        Ok(1)
    );
    assert_eq!(host.backend().ecrecover_calls, 1);
    let mut expected = input;
    expected[..12].fill(0);
    expected[12..32].copy_from_slice(&address);
    assert_eq!(memory.slice(HEAP_BASE, 128).unwrap(), expected);
}

#[test]
fn ecrecover_valid_v27_v28_and_invalid_recovery_cases() {
    let mut host = make_host(false);
    let mut memory = make_memory();
    let schedule = GasSchedule::v1();
    let mut gas = GasMeter::new(5_000_000);

    let (digest, v, r, s, expected_addr) = known_eth_vector();
    let mut expected_out = [0u8; 32];
    expected_out[12..32].copy_from_slice(&expected_addr);

    let in_ptr = HEAP_BASE;
    let out_ptr = HEAP_BASE + 256;

    // 1. Valid low-s (v = 27) signature recovers expected address and returns 1.
    let mut v_word = [0u8; 32];
    v_word[31] = v;
    let payload = pack_ecrecover_input(&digest, &v_word, &r, &s);
    memory.copy_into(in_ptr, &payload).expect("in");
    memory.copy_into(out_ptr, &[0xFFu8; 32]).expect("sentinel");
    let before = gas.remaining();
    assert_eq!(
        host.ecall(
            v1::ECRECOVER,
            &[u64::from(in_ptr), 128, u64::from(out_ptr)],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Ok(1)
    );
    assert_eq!(memory.slice(out_ptr, 32).expect("out"), expected_out);
    assert_eq!(
        before - gas.remaining(),
        expected_syscall_charge(schedule, v1::ECRECOVER, 128, 32)
    );

    // 2. Malleable high-s twin (v = 28, s' = n - s) recovers the same address and returns 1.
    let high_s = sub_be_u256(&SECP256K1_N, &s);
    let mut v28_word = [0u8; 32];
    v28_word[31] = 28;
    let high_s_payload = pack_ecrecover_input(&digest, &v28_word, &r, &high_s);
    memory
        .copy_into(in_ptr, &high_s_payload)
        .expect("high-s in");
    memory.copy_into(out_ptr, &[0xEEu8; 32]).expect("sentinel");
    assert_eq!(
        host.ecall(
            v1::ECRECOVER,
            &[u64::from(in_ptr), 128, u64::from(out_ptr)],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Ok(1)
    );
    assert_eq!(memory.slice(out_ptr, 32).expect("out"), expected_out);

    // 3. Invalid v byte (high 31 bytes zero) -> charges gas, returns 0, writes 32 zero bytes.
    for bad_v in [0u8, 1, 26, 29, 35, 255] {
        let mut bad_v_word = [0u8; 32];
        bad_v_word[31] = bad_v;
        let bad_payload = pack_ecrecover_input(&digest, &bad_v_word, &r, &s);
        memory.copy_into(in_ptr, &bad_payload).expect("bad v in");
        memory.copy_into(out_ptr, &[0xAAu8; 32]).expect("sentinel");
        let before_case = gas.remaining();
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[u64::from(in_ptr), 128, u64::from(out_ptr)],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(0),
            "bad v={bad_v}"
        );
        assert_eq!(
            before_case - gas.remaining(),
            expected_syscall_charge(schedule, v1::ECRECOVER, 128, 32)
        );
        assert_eq!(
            memory.slice(out_ptr, 32).expect("zeroed"),
            [0u8; 32],
            "bad v={bad_v}"
        );
    }

    // 4. Invalid scalars and point-at-infinity -> returns 0 with 32 zero bytes.
    let zero = [0u8; 32];
    let mut non_curve_r = [0u8; 32];
    non_curve_r[31] = 5;
    let mut one = [0u8; 32];
    one[31] = 1;
    let invalid_cases = [
        ("zero_r", digest, 27u8, zero, s),
        ("zero_s", digest, 27u8, r, zero),
        ("r_ge_n", digest, 27u8, SECP256K1_N, s),
        ("non_curve_r", digest, 27u8, non_curve_r, s),
        ("point_at_infinity", one, 27u8, SECP256K1_GX, one),
    ];
    for (label, d, v_byte, r_val, s_val) in invalid_cases {
        let mut vw = [0u8; 32];
        vw[31] = v_byte;
        let bad_payload = pack_ecrecover_input(&d, &vw, &r_val, &s_val);
        memory.copy_into(in_ptr, &bad_payload).expect("invalid in");
        memory.copy_into(out_ptr, &[0xBBu8; 32]).expect("sentinel");
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[u64::from(in_ptr), 128, u64::from(out_ptr)],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(0),
            "{label}"
        );
        assert_eq!(
            memory.slice(out_ptr, 32).expect("zeroed"),
            [0u8; 32],
            "{label}"
        );
    }
}

#[test]
fn precompile_malformed_arguments_trap_501_before_charge() {
    let mut host = make_host(false);
    let mut memory = make_memory();
    let schedule = GasSchedule::v1();
    let mut gas = GasMeter::new(1_000_000);
    let start_gas = gas.remaining();

    let in_ptr = u64::from(HEAP_BASE);
    let out_ptr = u64::from(HEAP_BASE + 512);
    memory
        .copy_into(out_ptr as u32, &[0xCCu8; 32])
        .expect("sentinel");

    // KECCAK256: in_len > MAX_PRECOMPILE_INPUT_BYTES_V1 traps 501 before charge.
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[in_ptr, MAX_PRECOMPILE_INPUT_BYTES_V1 + 1, out_ptr],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    // Pointer upper 32 bits set.
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[in_ptr | (1u64 << 32), 4, out_ptr],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[in_ptr, 4, out_ptr | (1u64 << 32)],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    // Out-of-bounds / wrong region (ReadOnly output, Stack input/output, Null non-zero).
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[in_ptr, 4, u64::from(RO_BASE)],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[u64::from(STACK_BASE), 4, out_ptr],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[in_ptr, 4, u64::from(STACK_BASE)],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[128, 0, out_ptr],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    // Output crossing beyond mapped Heap end.
    let near_heap_end = u64::from(HEAP_BASE + 65_536 - 16);
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[in_ptr, 4, near_heap_end],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );

    // ECRECOVER: wrong in_len traps 501 before charge.
    for bad_len in [0u64, 32, 127, 129, MAX_PRECOMPILE_INPUT_BYTES_V1 + 1] {
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[in_ptr, bad_len, out_ptr],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Err(ErrorCode::BadSyscallArgument),
            "bad_len={bad_len}"
        );
    }

    // ECRECOVER: non-zero byte anywhere in v_word[0..31] traps 501 before charge.
    let (digest, _, r, s, _) = known_eth_vector();
    for bad_idx in [0usize, 15, 30] {
        let mut bad_v_word = [0u8; 32];
        bad_v_word[bad_idx] = 0x01;
        bad_v_word[31] = 27;
        let payload = pack_ecrecover_input(&digest, &bad_v_word, &r, &s);
        memory.copy_into(in_ptr as u32, &payload).expect("payload");
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[in_ptr, 128, out_ptr],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Err(ErrorCode::BadSyscallArgument),
            "bad v_word[{bad_idx}]"
        );
    }

    // ECRECOVER: out-of-bounds input or output traps 501 before charge.
    assert_eq!(
        host.ecall(
            v1::ECRECOVER,
            &[u64::from(HEAP_BASE + 65_536 - 64), 128, out_ptr],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    assert_eq!(
        host.ecall(
            v1::ECRECOVER,
            &[in_ptr, 128, u64::from(RO_BASE)],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    // Wrong arity traps 501 before charge.
    assert_eq!(
        host.ecall(v1::KECCAK256, &[in_ptr, 4], &mut memory, &mut gas, schedule),
        Err(ErrorCode::BadSyscallArgument)
    );
    assert_eq!(
        host.ecall(
            v1::ECRECOVER,
            &[in_ptr, 128, out_ptr, 0],
            &mut memory,
            &mut gas,
            schedule
        ),
        Err(ErrorCode::BadSyscallArgument)
    );

    assert_eq!(gas.remaining(), start_gas);
    assert_eq!(host.backend().keccak_calls, 0);
    assert_eq!(host.backend().ecrecover_calls, 0);
    assert_eq!(
        memory.slice(out_ptr as u32, 32).expect("untouched"),
        [0xCCu8; 32]
    );
}

#[test]
fn precompile_oog_leaves_gas_untouched_and_writes_no_output() {
    let mut host = make_host(false);
    let mut memory = make_memory();
    let schedule = GasSchedule::v1();

    let in_ptr = HEAP_BASE;
    let out_ptr = HEAP_BASE + 256;

    // KECCAK256 OOG with budget = required - 1.
    memory.copy_into(in_ptr, b"hello world").expect("in");
    memory.copy_into(out_ptr, &[0x99u8; 32]).expect("sentinel");
    let keccak_cost = expected_syscall_charge(schedule, v1::KECCAK256, 11, 32);
    let mut gas = GasMeter::new(keccak_cost - 1);
    assert_eq!(
        host.ecall(
            v1::KECCAK256,
            &[u64::from(in_ptr), 11, u64::from(out_ptr)],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::OutOfGas)
    );
    assert_eq!(gas.remaining(), keccak_cost - 1);
    assert_eq!(host.backend().keccak_calls, 0);
    assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0x99u8; 32]);

    // ECRECOVER OOG with budget = required - 1.
    let (digest, v, r, s, _) = known_eth_vector();
    let mut v_word = [0u8; 32];
    v_word[31] = v;
    let payload = pack_ecrecover_input(&digest, &v_word, &r, &s);
    memory.copy_into(in_ptr, &payload).expect("in");
    memory.copy_into(out_ptr, &[0x88u8; 32]).expect("sentinel");
    let ecrecover_cost = expected_syscall_charge(schedule, v1::ECRECOVER, 128, 32);
    let mut gas2 = GasMeter::new(ecrecover_cost - 1);
    assert_eq!(
        host.ecall(
            v1::ECRECOVER,
            &[u64::from(in_ptr), 128, u64::from(out_ptr)],
            &mut memory,
            &mut gas2,
            schedule,
        ),
        Err(ErrorCode::OutOfGas)
    );
    assert_eq!(gas2.remaining(), ecrecover_cost - 1);
    assert_eq!(host.backend().ecrecover_calls, 0);
    assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0x88u8; 32]);
}

fn assert_all_pages_cold_and_clean(memory: &LinearMemory) {
    for page in 0..memory.page_count() {
        assert!(!memory.is_warm(page), "page {page} unexpectedly warm");
        assert!(!memory.is_dirty(page), "page {page} unexpectedly dirty");
    }
}

#[test]
fn ecrecover_malformed_pointers_trap_501_without_charge_or_page_touch() {
    let mut host = make_host(false);
    let mut memory = make_memory();
    let schedule = GasSchedule::v1();
    let mut gas = GasMeter::new(1_000_000);
    let start_gas = gas.remaining();

    let (digest, v, r, s, _) = known_eth_vector();
    let mut v_word = [0u8; 32];
    v_word[31] = v;
    let payload = pack_ecrecover_input(&digest, &v_word, &r, &s);

    // Valid signature bytes across region boundaries isolate the permission check.
    memory.set_region(RO_BASE, 4096, PageRegion::Heap).unwrap();
    memory.copy_into(HEAP_BASE - 64, &payload[..64]).unwrap();
    memory.copy_into(HEAP_BASE, &payload[64..]).unwrap();
    memory
        .set_region(RO_BASE, 4096, PageRegion::ReadOnly)
        .unwrap();
    memory
        .copy_into(STORAGE_STACK_BASE - 64, &payload[..64])
        .unwrap();
    memory
        .copy_into(STORAGE_STACK_BASE, &payload[64..])
        .unwrap();

    let valid_in = u64::from(HEAP_BASE + 128);
    let valid_out = u64::from(HEAP_BASE + 512);
    memory.copy_into(valid_in as u32, &payload).unwrap();
    memory.copy_into(valid_out as u32, &[0xD5; 32]).unwrap();
    assert_all_pages_cold_and_clean(&memory);

    let end = memory.len() as u64;
    let heap = u64::from(HEAP_BASE);
    let storage = u64::from(STORAGE_STACK_BASE);
    let stack = u64::from(STACK_BASE);
    let ro = u64::from(RO_BASE);
    let cases = [
        ("oversized_in_hi_bit", valid_in | (1u64 << 32), valid_out),
        ("oversized_out_hi_bit", valid_in, valid_out | (1u64 << 32)),
        ("oversized_in_u64_max", u64::MAX, valid_out),
        ("oversized_out_u64_max", valid_in, u64::MAX),
        ("in_u32_wrap", u64::from(u32::MAX - 64), valid_out),
        ("out_u32_wrap", valid_in, u64::from(u32::MAX - 16)),
        ("in_past_mem_end", end, valid_out),
        ("out_past_mem_end", valid_in, end),
        ("in_cross_null_to_ro", ro - 64, valid_out),
        ("in_cross_ro_to_heap", heap - 64, valid_out),
        ("in_cross_heap_to_storage", storage - 64, valid_out),
        ("in_cross_storage_to_stack", stack - 64, valid_out),
        ("out_cross_ro_to_heap", valid_in, heap - 16),
        ("out_cross_heap_to_storage", valid_in, storage - 16),
        ("out_cross_storage_to_stack", valid_in, stack - 16),
        ("out_cross_stack_to_null", valid_in, stack + 16_384 - 16),
        ("in_null_zero", 0, valid_out),
        ("out_null_zero", valid_in, 0),
        ("in_stack", stack, valid_out),
        ("out_stack", valid_in, stack),
        ("out_readonly", valid_in, ro),
    ];

    for (label, in_ptr, out_ptr) in cases {
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[in_ptr, 128, out_ptr],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Err(ErrorCode::BadSyscallArgument),
            "{label}"
        );
        assert_eq!(gas.remaining(), start_gas, "{label}: gas charged");
        assert_eq!(host.backend().ecrecover_calls, 0, "{label}: backend called");
        assert_eq!(
            memory.slice(valid_out as u32, 32).expect("sentinel"),
            [0xD5u8; 32],
            "{label}: output mutated"
        );
        assert_all_pages_cold_and_clean(&memory);
    }

    assert_eq!(
        memory.slice(HEAP_BASE, 64).expect("heap head"),
        &payload[64..]
    );
    assert_eq!(
        memory
            .slice(STORAGE_STACK_BASE - 64, 64)
            .expect("heap tail"),
        &payload[..64]
    );
    assert_eq!(
        memory
            .slice(STORAGE_STACK_BASE, 64)
            .expect("storage stack head"),
        &payload[64..]
    );
}

#[test]
fn ecrecover_checks_last_output_byte_before_charging_or_writing() {
    let schedule = GasSchedule::v1();
    let cost = expected_syscall_charge(schedule, v1::ECRECOVER, 128, 32);
    let mut host = make_host(false);
    let mut memory = make_memory();
    let out = STACK_BASE - 32;
    memory.copy_into(out, &[0xa5; 32]).unwrap();
    // Only 31 bytes writable, then exactly 32 but one cycle short.
    for (ptr, error) in [
        (out + 1, ErrorCode::BadSyscallArgument),
        (out, ErrorCode::OutOfGas),
    ] {
        let mut gas = GasMeter::new(cost - 1);
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[u64::from(HEAP_BASE), 128, u64::from(ptr)],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Err(error)
        );
        assert_eq!(gas.remaining(), cost - 1);
        assert_eq!(host.backend().ecrecover_calls, 0);
        assert_eq!(memory.slice(out, 32).unwrap(), [0xa5; 32]);
        assert_all_pages_cold_and_clean(&memory);
    }
}

#[test]
fn ecrecover_oog_leaves_meter_output_pages_and_backend_untouched() {
    let schedule = GasSchedule::v1();
    let ecrecover_cost = expected_syscall_charge(schedule, v1::ECRECOVER, 128, 32);

    let (digest, v, r, s, _) = known_eth_vector();
    let mut v_word = [0u8; 32];
    v_word[31] = v;
    let payload = pack_ecrecover_input(&digest, &v_word, &r, &s);

    let layouts = [
        ("single_page", HEAP_BASE, HEAP_BASE + 4_096, 0x88u8),
        (
            "cross_page",
            HEAP_BASE + 4_096 - 64,
            HEAP_BASE + 3 * 4_096 - 16,
            0x77u8,
        ),
    ];

    for (label, in_ptr, out_ptr, sentinel) in layouts {
        for budget in [0, ecrecover_cost - 1] {
            let mut host = make_host(false);
            let mut memory = make_memory();
            memory.copy_into(in_ptr, &payload).expect("in");
            memory
                .copy_into(out_ptr, &[sentinel; 32])
                .expect("sentinel");
            assert_all_pages_cold_and_clean(&memory);

            let mut gas = GasMeter::new(budget);
            assert_eq!(
                host.ecall(
                    v1::ECRECOVER,
                    &[u64::from(in_ptr), 128, u64::from(out_ptr)],
                    &mut memory,
                    &mut gas,
                    schedule,
                ),
                Err(ErrorCode::OutOfGas),
                "{label} budget={budget}"
            );
            assert_eq!(gas.remaining(), budget, "{label} budget={budget}: meter");
            assert_eq!(
                host.backend().ecrecover_calls,
                0,
                "{label} budget={budget}: backend"
            );
            assert_eq!(
                memory.slice(out_ptr, 32).expect("out"),
                [sentinel; 32],
                "{label} budget={budget}: output"
            );
            assert_eq!(
                memory.slice(in_ptr, 128).expect("in"),
                payload,
                "{label} budget={budget}: input"
            );
            assert_all_pages_cold_and_clean(&memory);
        }
    }
}

#[test]
fn ecrecover_exact_charge_cross_page_input_and_overlap_preserve_digest() {
    let schedule = GasSchedule::v1();
    let ecrecover_cost = expected_syscall_charge(schedule, v1::ECRECOVER, 128, 32);

    let (digest, v, r, s, expected_addr) = known_eth_vector();
    let mut v_word = [0u8; 32];
    v_word[31] = v;
    let payload = pack_ecrecover_input(&digest, &v_word, &r, &s);
    let mut expected_out = [0u8; 32];
    expected_out[12..32].copy_from_slice(&expected_addr);

    // Straddle a page with the digest, then with an output overlapping v and r.
    let boundary = HEAP_BASE + 4096;
    for (in_ptr, out_ptr) in [
        (boundary - 16, boundary + 4096),
        (boundary - 64, boundary - 16),
    ] {
        let mut host = make_host(false);
        let mut memory = make_memory();
        memory.copy_into(in_ptr, &payload).unwrap();
        assert_all_pages_cold_and_clean(&memory);
        let mut gas = GasMeter::new(ecrecover_cost);
        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[u64::from(in_ptr), 128, u64::from(out_ptr)],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(1)
        );
        assert_eq!(gas.remaining(), 0);
        assert_eq!(gas.consumed(), ecrecover_cost);
        assert_eq!(host.backend().ecrecover_calls, 1);
        assert_eq!(memory.slice(out_ptr, 32).unwrap(), expected_out);
        let mut expected = payload;
        if out_ptr < in_ptr + 128 {
            expected[48..80].copy_from_slice(&expected_out);
        }
        assert_eq!(memory.slice(in_ptr, 128).unwrap(), expected);

        let first = memory.logical_page(boundary) - 1;
        let (warm, dirty) = if out_ptr < boundary {
            (first..=first + 1, first..=first + 1)
        } else {
            (first..=first + 2, first + 2..=first + 2)
        };
        for page in 0..memory.page_count() {
            assert_eq!(memory.is_warm(page), warm.contains(&page));
            assert_eq!(memory.is_dirty(page), dirty.contains(&page));
        }
    }
}

#[test]
fn static_mode_view_mode_and_zero_capabilities_permit_precompiles() {
    let mut memory = make_memory();
    let schedule = GasSchedule::v1();
    let (digest, v, r, s, expected_addr) = known_eth_vector();
    let mut v_word = [0u8; 32];
    v_word[31] = v;
    let payload = pack_ecrecover_input(&digest, &v_word, &r, &s);

    memory.copy_into(HEAP_BASE, &payload).expect("in");
    let out_ptr = STORAGE_STACK_BASE;

    for view_mode in [false, true] {
        let mut host = make_host(view_mode);
        host.set_static_mode(true);
        host.set_capabilities(KernelCapabilitiesV1::from_bits(0).expect("empty caps"));
        let mut gas = GasMeter::new(1_000_000);

        assert_eq!(
            host.ecall(
                v1::KECCAK256,
                &[u64::from(HEAP_BASE), 32, u64::from(out_ptr)],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(0)
        );
        assert_eq!(memory.slice(out_ptr, 32).expect("hash"), keccak256(&digest));

        assert_eq!(
            host.ecall(
                v1::ECRECOVER,
                &[u64::from(HEAP_BASE), 128, u64::from(out_ptr)],
                &mut memory,
                &mut gas,
                schedule,
            ),
            Ok(1)
        );
        let mut expected_out = [0u8; 32];
        expected_out[12..32].copy_from_slice(&expected_addr);
        assert_eq!(memory.slice(out_ptr, 32).expect("addr"), expected_out);
    }
}

#[test]
fn backend_error_mapping_and_native_default_backend_unsupported() {
    let mut memory = make_memory();
    let schedule = GasSchedule::v1();
    let (digest, v, r, s, _) = known_eth_vector();
    let mut v_word = [0u8; 32];
    v_word[31] = v;
    let payload = pack_ecrecover_input(&digest, &v_word, &r, &s);
    memory.copy_into(HEAP_BASE, &payload).expect("in");
    let out_ptr = HEAP_BASE + 256;
    memory.copy_into(out_ptr, &[0x77u8; 32]).expect("sentinel");

    // Native WasmNearBackend uses default trait impl -> UnsupportedHostOperation (603).
    let mut native_host = NearHost::new(WasmNearBackend, [0x11u8; 32], false);
    let mut gas = GasMeter::new(1_000_000);
    assert_eq!(
        native_host.ecall(
            v1::KECCAK256,
            &[u64::from(HEAP_BASE), 32, u64::from(out_ptr)],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::UnsupportedHostOperation)
    );
    assert_eq!(
        native_host.ecall(
            v1::ECRECOVER,
            &[u64::from(HEAP_BASE), 128, u64::from(out_ptr)],
            &mut memory,
            &mut gas,
            schedule,
        ),
        Err(ErrorCode::UnsupportedHostOperation)
    );
    assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0x77u8; 32]);

    // Non-UnsupportedOperation HostCode maps to HostError (502).
    let mut failing_host = NearHost::new(
        SoftwarePrecompileBackend::with_error(HostCode::BadRequest),
        [0x12u8; 32],
        false,
    );
    let mut gas2 = GasMeter::new(1_000_000);
    assert_eq!(
        failing_host.ecall(
            v1::KECCAK256,
            &[u64::from(HEAP_BASE), 32, u64::from(out_ptr)],
            &mut memory,
            &mut gas2,
            schedule,
        ),
        Err(ErrorCode::HostError)
    );
    assert_eq!(
        failing_host.ecall(
            v1::ECRECOVER,
            &[u64::from(HEAP_BASE), 128, u64::from(out_ptr)],
            &mut memory,
            &mut gas2,
            schedule,
        ),
        Err(ErrorCode::HostError)
    );
    assert_eq!(memory.slice(out_ptr, 32).expect("untouched"), [0x77u8; 32]);
}

fn push_u16(code: &mut Vec<u8>, v: u16) {
    code.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(code: &mut Vec<u8>, v: u32) {
    code.extend_from_slice(&v.to_le_bytes());
}

fn run_single_syscall_vm(
    syscall_id: u16,
    args: &[u64],
    memory: &mut LinearMemory,
    host: &mut NearHost<SoftwarePrecompileBackend>,
    budget: Gas,
) -> Result<(Word, Gas), ErrorCode> {
    let mut code = Vec::new();
    for idx in 0u32..(args.len() as u32) {
        push_u16(&mut code, Opcode::PushConst.to_u16());
        push_u32(&mut code, idx);
    }
    push_u16(&mut code, Opcode::Syscall.to_u16());
    push_u16(&mut code, syscall_id);
    push_u16(&mut code, Opcode::Return.to_u16());

    let u64_ty = TypeInfo {
        kind: TypeKind::Int,
        flags: 0,
        size: 8,
        align: 8,
        fields: Vec::new(),
        tag_offset: 0,
        tag_size: 0,
        variants: Vec::new(),
        elem_ty: 0,
        count: 0,
        elem_stride: 0,
    };
    let func = FunctionInfo {
        code_offset: 0,
        code_len: code.len() as u32,
        param_count: 0,
        local_count: 0,
        local_bytes: 0,
        temp_bytes: 0,
        max_stack: (args.len() as u32).max(4),
        max_storage_depth: 0,
        return_ty: 0,
        locals: Vec::new(),
    };
    let boundaries = vec![Program::compute_boundaries(&code).expect("boundaries")];
    let program = Program {
        functions: vec![func],
        types: vec![u64_ty],
        consts: args.to_vec(),
        statics: Vec::new(),
        code,
        boundaries,
    };
    let layout = MemoryLayout {
        readonly_base: RO_BASE,
        heap_base: HEAP_BASE,
        heap_limit: HEAP_BASE + 65_536,
        storage_base: STORAGE_STACK_BASE,
        storage_limit: STORAGE_STACK_BASE + 4_096,
        stack_base: STACK_BASE,
        stack_limit: STACK_BASE + 16_384,
    };
    let mut state = VmState::new(program, 0, layout).expect("vm state");
    let mut gas = GasMeter::new(budget);
    let schedule = GasSchedule::v1();
    for _ in 0..32 {
        match step(&mut state, memory, host, &mut gas, schedule) {
            Ok(StepOutcome::Continue) => {}
            Ok(StepOutcome::Halted(ExitReason::Return(val))) => {
                return Ok((val, gas.consumed()));
            }
            Err(err) => return Err(err.code()),
        }
    }
    panic!("VM did not halt within 32 steps");
}

fn pack_muldiv_input(a: U256, y: U256, d: U256) -> [u8; 96] {
    let mut out = [0u8; 96];
    out[0..32].copy_from_slice(&a.to_be_bytes());
    out[32..64].copy_from_slice(&y.to_be_bytes());
    out[64..96].copy_from_slice(&d.to_be_bytes());
    out
}

#[test]
fn vm_step_replay_keccak256_and_ecrecover_through_near_host() {
    let mut memory = make_memory();
    let mut host = make_host(false);
    host.set_static_mode(true);

    // Replay KECCAK256("abc") via Opcode::Syscall.
    memory.copy_into(HEAP_BASE, b"abc").expect("in");
    let out_keccak = HEAP_BASE + 64;
    let (ret, gas_used) = run_single_syscall_vm(
        v1::KECCAK256 as u16,
        &[u64::from(HEAP_BASE), 3, u64::from(out_keccak)],
        &mut memory,
        &mut host,
        1_000_000,
    )
    .expect("keccak vm run");
    assert_eq!(ret, 0);
    assert!(gas_used > 0);
    assert_eq!(
        memory.slice(out_keccak, 32).expect("keccak out"),
        keccak256(b"abc")
    );

    // Replay ECRECOVER via Opcode::Syscall.
    let (digest, v, r, s, expected_addr) = known_eth_vector();
    let mut v_word = [0u8; 32];
    v_word[31] = v;
    let payload = pack_ecrecover_input(&digest, &v_word, &r, &s);
    let ec_in = HEAP_BASE + 128;
    let ec_out = HEAP_BASE + 384;
    memory.copy_into(ec_in, &payload).expect("ec in");
    let (ret, gas_used) = run_single_syscall_vm(
        v1::ECRECOVER as u16,
        &[u64::from(ec_in), 128, u64::from(ec_out)],
        &mut memory,
        &mut host,
        1_000_000,
    )
    .expect("ecrecover vm run");
    assert_eq!(ret, 1);
    assert!(gas_used > 0);
    let mut expected_out = [0u8; 32];
    expected_out[12..32].copy_from_slice(&expected_addr);
    assert_eq!(memory.slice(ec_out, 32).expect("ec out"), expected_out);
}

#[test]
fn vm_step_replay_muldiv256_through_near_host_and_native_default() {
    let mut memory = make_memory();
    let mut host = make_host(true);
    host.set_static_mode(true);
    host.set_capabilities(KernelCapabilitiesV1::from_bits(0).expect("empty caps"));

    let md_in = HEAP_BASE + 512;
    let md_out = STORAGE_STACK_BASE;

    // 1. 6 * 7 / 3 = 14 (floor and ceil).
    let exact_payload = pack_muldiv_input(U256::from_u64(6), U256::from_u64(7), U256::from_u64(3));
    memory.copy_into(md_in, &exact_payload).expect("exact in");
    for round_up in [0u64, 1] {
        let (ret, gas_used) = run_single_syscall_vm(
            v1::MULDIV256 as u16,
            &[u64::from(md_in), 96, u64::from(md_out), round_up],
            &mut memory,
            &mut host,
            1_000_000,
        )
        .expect("muldiv exact");
        assert_eq!(ret, 0);
        // 4*PUSH_CONST (4*(1+6)=28) + SYSCALL (1+4=5) + handler (5054) + RETURN (5+2=7) = 5094.
        assert_eq!(gas_used, 5_094);
        assert_eq!(
            memory.slice(md_out, 32).expect("out"),
            U256::from_u64(14).to_be_bytes()
        );
    }

    // 2. Rounding: 1 * 1 / 2 -> floor 0, ceil 1.
    let half_payload = pack_muldiv_input(U256::from_u64(1), U256::from_u64(1), U256::from_u64(2));
    memory.copy_into(md_in, &half_payload).expect("half in");
    let (ret_floor, _) = run_single_syscall_vm(
        v1::MULDIV256 as u16,
        &[u64::from(md_in), 96, u64::from(md_out), 0],
        &mut memory,
        &mut host,
        1_000_000,
    )
    .expect("muldiv floor");
    assert_eq!(ret_floor, 0);
    assert_eq!(
        memory.slice(md_out, 32).expect("floor 0"),
        U256::ZERO.to_be_bytes()
    );
    let (ret_ceil, _) = run_single_syscall_vm(
        v1::MULDIV256 as u16,
        &[u64::from(md_in), 96, u64::from(md_out), 1],
        &mut memory,
        &mut host,
        1_000_000,
    )
    .expect("muldiv ceil");
    assert_eq!(ret_ceil, 0);
    assert_eq!(
        memory.slice(md_out, 32).expect("ceil 1"),
        U256::ONE.to_be_bytes()
    );

    // 3. Division by zero -> status 1, output untouched.
    let divzero_payload = pack_muldiv_input(U256::from_u64(5), U256::from_u64(9), U256::ZERO);
    memory.copy_into(md_in, &divzero_payload).expect("divzero");
    memory.copy_into(md_out, &[0xABu8; 32]).expect("sentinel");
    let (ret_dz, gas_dz) = run_single_syscall_vm(
        v1::MULDIV256 as u16,
        &[u64::from(md_in), 96, u64::from(md_out), 0],
        &mut memory,
        &mut host,
        1_000_000,
    )
    .expect("muldiv divzero");
    assert_eq!(ret_dz, 1);
    assert_eq!(gas_dz, 5_094);
    assert_eq!(memory.slice(md_out, 32).expect("untouched"), [0xABu8; 32]);

    // 4. Arithmetic overflow -> status 2, output untouched.
    let ovf_payload = pack_muldiv_input(U256::MAX, U256::from_u64(2), U256::ONE);
    memory.copy_into(md_in, &ovf_payload).expect("ovf");
    memory.copy_into(md_out, &[0xCDu8; 32]).expect("sentinel");
    let (ret_ovf, gas_ovf) = run_single_syscall_vm(
        v1::MULDIV256 as u16,
        &[u64::from(md_in), 96, u64::from(md_out), 1],
        &mut memory,
        &mut host,
        1_000_000,
    )
    .expect("muldiv ovf");
    assert_eq!(ret_ovf, 2);
    assert_eq!(gas_ovf, 5_094);
    assert_eq!(memory.slice(md_out, 32).expect("untouched"), [0xCDu8; 32]);

    // 5. Native WasmNearBackend uses default trait impl -> UnsupportedHostOperation (603).
    let mut native_host = NearHost::new(WasmNearBackend, [0x77u8; 32], false);
    let mut gas = GasMeter::new(1_000_000);
    assert_eq!(
        native_host.ecall(
            v1::MULDIV256,
            &[u64::from(md_in), 96, u64::from(md_out), 0],
            &mut memory,
            &mut gas,
            GasSchedule::v1(),
        ),
        Err(ErrorCode::UnsupportedHostOperation)
    );
    assert_eq!(host.backend().muldiv_calls, 6);
}

#[test]
fn muldiv256_failed_charge_output_capacity_and_rollback() {
    let sched = GasSchedule::v1();
    let cost = expected_syscall_charge(sched, v1::MULDIV256, 96, 32);
    let ok_in = pack_muldiv_input(U256::from_u64(6), U256::from_u64(7), U256::from_u64(3));
    for (in_p, out_p, tag) in [
        (HEAP_BASE + 64, HEAP_BASE + 4_096, 0x88u8),
        (HEAP_BASE + 4_096 - 48, HEAP_BASE + 3 * 4_096 - 16, 0x77),
    ] {
        for budget in [0, cost - 1] {
            let (mut h, mut m, mut g) = (make_host(false), make_memory(), GasMeter::new(budget));
            m.copy_into(in_p, &ok_in).unwrap();
            m.copy_into(out_p, &[tag; 32]).unwrap();
            assert_all_pages_cold_and_clean(&m);
            let a = [u64::from(in_p), 96, u64::from(out_p), 0];
            let r = h.ecall(v1::MULDIV256, &a, &mut m, &mut g, sched);
            assert_eq!((r, g.remaining()), (Err(ErrorCode::OutOfGas), budget));
            assert_eq!(h.backend().muldiv_calls, 0);
            assert_eq!(m.slice(out_p, 32).unwrap(), [tag; 32]);
            assert_eq!(m.slice(in_p, 96).unwrap(), ok_in);
            assert_all_pages_cold_and_clean(&m);
            if budget == cost - 1 {
                m.copy_into(HEAP_BASE, b"keyval").unwrap();
                let w = [u64::from(HEAP_BASE), 3, u64::from(HEAP_BASE + 3), 3];
                let mut wg = GasMeter::new(1_000_000);
                let wr = h.ecall(v1::STORAGE_WRITE, &w, &mut m, &mut wg, sched);
                assert_eq!(wr, Ok(0));
                let staged = h.savepoint();
                let r2 = h.ecall(v1::MULDIV256, &a, &mut m, &mut g, sched);
                assert_eq!((r2, g.remaining()), (Err(ErrorCode::OutOfGas), budget));
                assert_eq!(m.slice(out_p, 32).unwrap(), [tag; 32]);
                let _ = h.finish_vm_failure(ErrorCode::OutOfGas);
                assert!(h.take_change_set(&[]).storage_changes.is_empty());
                h.rollback_to(staged);
                assert_eq!(h.take_change_set(&[]).storage_changes.len(), 1);
            }
        }
    }
    let (mut h, mut m, in_p) = (make_host(false), make_memory(), HEAP_BASE + 128);
    m.copy_into(STORAGE_STACK_BASE - 16, &[0xD1; 16]).unwrap();
    m.copy_into(STACK_BASE - 16, &[0xD3; 16]).unwrap();
    let (s, st) = (u64::from(STORAGE_STACK_BASE), u64::from(STACK_BASE));
    let bad = [s - 16, st - 16, u64::from(RO_BASE), st, 0];
    let hi = [u64::from(u32::MAX - 16), s | (1 << 32)];
    let dz = pack_muldiv_input(U256::from_u64(5), U256::from_u64(9), U256::ZERO);
    let ovf = pack_muldiv_input(U256::MAX, U256::from_u64(2), U256::ONE);
    for (payload, ru) in [(dz, 0u64), (ovf, 1)] {
        m.copy_into(in_p, &payload).unwrap();
        for out_p in bad.into_iter().chain(hi) {
            for budget in [0, 1_000_000] {
                let (mut g, a) = (GasMeter::new(budget), [u64::from(in_p), 96, out_p, ru]);
                let r = h.ecall(v1::MULDIV256, &a, &mut m, &mut g, sched);
                assert_eq!(r, Err(ErrorCode::BadSyscallArgument));
                assert_eq!((g.remaining(), h.backend().muldiv_calls), (budget, 0));
                assert_all_pages_cold_and_clean(&m);
            }
        }
    }
    assert_eq!(m.slice(STORAGE_STACK_BASE - 16, 16).unwrap(), [0xD1; 16]);
    assert_eq!(m.slice(STACK_BASE - 16, 16).unwrap(), [0xD3; 16]);
}

#[test]
fn muldiv256_exact_charge_cross_page_overlay_on_success_and_statuses() {
    let (sched, bnd) = (GasSchedule::v1(), HEAP_BASE + 4_096);
    let cost = expected_syscall_charge(sched, v1::MULDIV256, 96, 32);
    let (in_p, disj, ov) = (bnd - 48, bnd + 2 * 4_096 - 16, bnd - 16);
    let ok_in = pack_muldiv_input(U256::from_u64(6), U256::from_u64(7), U256::from_u64(3));
    let dz_in = pack_muldiv_input(U256::from_u64(5), U256::from_u64(9), U256::ZERO);
    let ovf_in = pack_muldiv_input(U256::MAX, U256::from_u64(2), U256::ONE);
    let q14 = U256::from_u64(14).to_be_bytes();
    for (payload, ru, out_p, status, tag) in [
        (ok_in, 0u64, disj, 0u64, 0xA0u8),
        (ok_in, 1, ov, 0, 0xA1),
        (dz_in, 0, disj, 1, 0xB1),
        (ovf_in, 1, disj, 2, 0xC2),
        (ovf_in, 0, ov, 2, 0xC3),
    ] {
        let (mut h, mut m, mut g) = (make_host(false), make_memory(), GasMeter::new(cost));
        m.copy_into(out_p, &[tag; 32]).unwrap();
        m.copy_into(in_p, &payload).unwrap();
        assert_all_pages_cold_and_clean(&m);
        let a = [u64::from(in_p), 96, u64::from(out_p), ru];
        let r = h.ecall(v1::MULDIV256, &a, &mut m, &mut g, sched);
        assert_eq!((r, g.remaining(), g.consumed()), (Ok(status), 0, cost));
        assert_eq!(h.backend().muldiv_calls, 1);
        let (is_ov, mut want_in) = (out_p == ov, payload);
        if !is_ov {
            let want_out = if status == 0 { q14 } else { [tag; 32] };
            assert_eq!(m.slice(out_p, 32).unwrap(), want_out);
        } else if status == 0 {
            want_in[32..64].copy_from_slice(&q14);
        }
        assert_eq!(m.slice(in_p, 96).unwrap(), want_in);
        let p0 = m.logical_page(bnd) - 1;
        let (warm, dirty): (&[u32], &[u32]) = match (status == 0, is_ov) {
            (true, false) => (&[p0, p0 + 1, p0 + 2, p0 + 3], &[p0 + 2, p0 + 3]),
            (true, true) => (&[p0, p0 + 1], &[p0, p0 + 1]),
            (false, _) => (&[p0, p0 + 1], &[]),
        };
        for p in 0..m.page_count() {
            assert_eq!(m.is_warm(p), warm.contains(&p));
            assert_eq!(m.is_dirty(p), dirty.contains(&p));
        }
    }
}

fn muldiv_nonzero_vector() -> ([u8; 96], [u8; 32], [u8; 32]) {
    let q_floor: [u8; 32] = core::array::from_fn(|i| 0x10u8 + i as u8);
    let mut q_ceil = q_floor;
    q_ceil[31] += 1;
    let mut max_minus_one = [0xffu8; 32];
    max_minus_one[31] = 0xfe;
    let payload = pack_muldiv_input(
        U256::MAX,
        U256::from_be_bytes(q_floor),
        U256::from_be_bytes(max_minus_one),
    );
    (payload, q_floor, q_ceil)
}

#[test]
fn muldiv256_output_last_byte_boundary_exact_and_oog() {
    let schedule = GasSchedule::v1();
    let cost = expected_syscall_charge(schedule, v1::MULDIV256, 96, 32);
    let (input, _, ceil) = muldiv_nonzero_vector();
    for end in [STORAGE_STACK_BASE, STACK_BASE] {
        let mut host = make_host(false);
        let mut memory = make_memory();
        memory.copy_into(HEAP_BASE, &input).unwrap();
        memory.copy_into(end - 33, &[0xa5; 33]).unwrap();
        memory.internal_copy_into(end, &[0x5a]).unwrap();
        for (offset, budget, error) in [
            (31, cost, ErrorCode::BadSyscallArgument),
            (31, 0, ErrorCode::BadSyscallArgument),
            (32, cost - 1, ErrorCode::OutOfGas),
        ] {
            let mut gas = GasMeter::new(budget);
            let args = [u64::from(HEAP_BASE), 96, u64::from(end - offset), 1];
            assert_eq!(
                host.ecall(v1::MULDIV256, &args, &mut memory, &mut gas, schedule),
                Err(error)
            );
            assert_eq!((gas.remaining(), host.backend().muldiv_calls), (budget, 0));
            assert_eq!(memory.slice(end - 33, 33).unwrap(), [0xa5; 33]);
            assert_eq!(memory.internal_slice(end, 1).unwrap(), [0x5a]);
            assert_all_pages_cold_and_clean(&memory);
        }
        let mut gas = GasMeter::new(cost);
        let args = [u64::from(HEAP_BASE), 96, u64::from(end - 32), 1];
        assert_eq!(
            host.ecall(v1::MULDIV256, &args, &mut memory, &mut gas, schedule),
            Ok(0)
        );
        assert_eq!((gas.remaining(), host.backend().muldiv_calls), (0, 1));
        assert_eq!(memory.slice(end - 32, 32).unwrap(), ceil);
        assert_eq!(memory.slice(end - 33, 1).unwrap(), [0xa5]);
        assert_eq!(memory.internal_slice(end, 1).unwrap(), [0x5a]);
        assert!(memory.is_dirty(memory.logical_page(end - 1)));
        assert!(!memory.is_warm(memory.logical_page(end)));
        assert!(!memory.is_dirty(memory.logical_page(end)));
    }
}

#[test]
fn muldiv256_partial_overlap_writes_only_on_success() {
    let schedule = GasSchedule::v1();
    let cost = expected_syscall_charge(schedule, v1::MULDIV256, 96, 32);
    let (valid, floor, ceil) = muldiv_nonzero_vector();
    let zero = pack_muldiv_input(U256::MAX, U256::from_u64(2), U256::ZERO);
    let overflow = pack_muldiv_input(U256::MAX, U256::from_u64(2), U256::ONE);
    let input = HEAP_BASE + 4096;
    let out = input - 16;
    for (payload, round, result, quotient) in [
        (valid, 0, Ok(0), Some(floor)),
        (valid, 1, Ok(0), Some(ceil)),
        (zero, 0, Ok(1), None),
        (overflow, 1, Ok(2), None),
        (valid, 0, Err(ErrorCode::HostError), None),
    ] {
        let mut host = if result.is_err() {
            NearHost::new(
                SoftwarePrecompileBackend::with_error(HostCode::BadRequest),
                [0x13; 32],
                false,
            )
        } else {
            make_host(false)
        };
        let mut memory = make_memory();
        let mut expected = [0xc7; 113];
        expected[17..].copy_from_slice(&payload);
        memory.copy_into(out - 1, &expected).unwrap();
        let mut gas = GasMeter::new(cost);
        let args = [u64::from(input), 96, u64::from(out), round];
        assert_eq!(
            host.ecall(v1::MULDIV256, &args, &mut memory, &mut gas, schedule),
            result
        );
        assert_eq!((gas.remaining(), host.backend().muldiv_calls), (0, 1));
        if let Some(q) = quotient {
            expected[1..33].copy_from_slice(&q);
        }
        assert_eq!(memory.slice(out - 1, expected.len()).unwrap(), expected);
        let first = memory.logical_page(out);
        let second = memory.logical_page(input);
        assert_eq!(memory.is_warm(first), quotient.is_some());
        assert!(memory.is_warm(second));
        for page in [first, second] {
            assert_eq!(memory.is_dirty(page), quotient.is_some());
        }
    }
}
