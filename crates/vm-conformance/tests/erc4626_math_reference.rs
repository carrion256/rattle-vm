//! Wide-precision property/fuzz reference and guest gas-ceiling checks for
//! the ERC-4626-like vault integer core (`examples/erc4626_like_vault`).

use rattle_mir_lower::{decode_file_bytes, lower};
use vm_conformance::corpus::DEFAULT_MEMORY_SIZE;

const WAD: u128 = 1_000_000_000_000_000_000;
const RAY_FACTOR: u128 = 1_000_000_000;
const MAX_DENOM: u64 = 0x7FFF_FFFF_FFFF_FFFF;

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn reference_floor(a: u64, b: u64, d: u64) -> Option<u64> {
    if d == 0 || d > MAX_DENOM {
        return None;
    }
    let q = (u128::from(a) * u128::from(b)) / u128::from(d);
    u64::try_from(q).ok()
}

fn reference_ceil(a: u64, b: u64, d: u64) -> Option<u64> {
    if d == 0 || d > MAX_DENOM {
        return None;
    }
    let product = u128::from(a) * u128::from(b);
    let q = product / u128::from(d);
    let r = product % u128::from(d);
    let q = if r == 0 { q } else { q.checked_add(1)? };
    u64::try_from(q).ok()
}

/// Independent model of the legacy bounded product.
fn software_parts(a: u64, b: u64) -> (u64, u64) {
    let a0 = u128::from(a & 0xFFFF_FFFF);
    let a1 = u128::from(a >> 32);
    let b0 = u128::from(b & 0xFFFF_FFFF);
    let b1 = u128::from(b >> 32);
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 32) + (p01 & 0xFFFF_FFFF) + (p10 & 0xFFFF_FFFF);
    let hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    let lo = (p00 & 0xFFFF_FFFF) | (mid << 32);
    (lo as u64, hi as u64)
}

fn software_div128(lo: u64, hi: u64, d: u64, ceil: bool) -> Option<u64> {
    if d == 0 || d > MAX_DENOM {
        return None;
    }
    let mut q = 0u64;
    let mut r = 0u64;
    let mut pos = 128u64;
    while pos > 0 {
        pos -= 1;
        let bit = if pos < 64 {
            (lo >> pos) & 1
        } else {
            (hi >> (pos - 64)) & 1
        };
        r = (r << 1) | bit;
        if r >= d {
            r -= d;
            if pos < 64 {
                q |= 1 << pos;
            } else {
                return None;
            }
        }
    }
    if ceil && r != 0 {
        q = q.checked_add(1)?;
    }
    Some(q)
}

fn software_floor(a: u64, b: u64, d: u64) -> Option<u64> {
    let (lo, hi) = software_parts(a, b);
    software_div128(lo, hi, d, false)
}

fn software_ceil(a: u64, b: u64, d: u64) -> Option<u64> {
    let (lo, hi) = software_parts(a, b);
    software_div128(lo, hi, d, true)
}

fn deposit_shares(assets: u64, total_assets: u64, total_supply: u64) -> Option<u64> {
    software_floor(
        assets,
        total_supply.checked_add(1)?,
        total_assets.checked_add(1)?,
    )
}

fn withdraw_shares(assets: u64, total_assets: u64, total_supply: u64) -> Option<u64> {
    software_ceil(
        assets,
        total_supply.checked_add(1)?,
        total_assets.checked_add(1)?,
    )
}

fn redeem_assets(shares: u64, total_assets: u64, total_supply: u64) -> Option<u64> {
    software_floor(
        shares,
        total_assets.checked_add(1)?,
        total_supply.checked_add(1)?,
    )
}

fn wad_to_ray(wad: u64) -> u128 {
    u128::from(wad) * RAY_FACTOR
}

fn ray_to_wad_floor(lo: u64, hi: u64) -> Option<u64> {
    software_div128(lo, hi, RAY_FACTOR as u64, false)
}

fn ray_to_wad_ceil(lo: u64, hi: u64) -> Option<u64> {
    software_div128(lo, hi, RAY_FACTOR as u64, true)
}

#[test]
fn software_mul_div_matches_u128_reference_and_rounds_protocol_favored() {
    let mut state = 0xA5A5_1234_DEAD_BEEF;
    let boundaries = [0u64, 1, 2, 3, 10, MAX_DENOM, u64::MAX];
    for &d in &[0u64, 1, 2, 3, 7, 1000, MAX_DENOM, MAX_DENOM + 1, u64::MAX] {
        for &a in &boundaries {
            for &b in &boundaries {
                assert_eq!(software_floor(a, b, d), reference_floor(a, b, d));
                assert_eq!(software_ceil(a, b, d), reference_ceil(a, b, d));
            }
        }
    }
    for _ in 0..20_000 {
        let a = splitmix(&mut state);
        let b = splitmix(&mut state);
        let d = match splitmix(&mut state) % 4 {
            0 => (splitmix(&mut state) % 64) + 1,
            1 => splitmix(&mut state) & 0xFFFF_FFFF,
            2 => (splitmix(&mut state) & MAX_DENOM) | 1,
            _ => splitmix(&mut state) & MAX_DENOM,
        };
        let f = software_floor(a, b, d);
        let fc = software_ceil(a, b, d);
        assert_eq!(f, reference_floor(a, b, d));
        assert_eq!(fc, reference_ceil(a, b, d));
        if let (Some(fl), Some(cl)) = (f, fc) {
            assert!(cl >= fl);
            assert!(cl - fl <= 1);
        }
    }
}

#[test]
fn systematic_rounding_and_wad_ray_invariants_hold() {
    // Deposit floor, withdraw ceil, redeem floor on zero/dust boundaries.
    assert_eq!(deposit_shares(0, 0, 0), Some(0));
    assert_eq!(deposit_shares(1, 0, 0), Some(1));
    assert_eq!(deposit_shares(1, 3, 2), Some(0));
    assert_eq!(withdraw_shares(1, 3, 4), Some(2));
    assert_eq!(withdraw_shares(1, 3, 2), Some(1));
    assert_eq!(redeem_assets(1, 4, 2), Some(1));
    assert_eq!(redeem_assets(1, 3, 2), Some(1));
    // Quotient and ceil carry boundaries reject rather than wrap.
    assert_eq!(software_floor(u64::MAX, u64::MAX, 1), None);
    assert_eq!(software_ceil(u64::MAX, 1, 1), Some(u64::MAX));
    assert_eq!(software_ceil(u64::MAX, 1, 2), Some(1 << 63));
    assert_eq!(
        software_floor(MAX_DENOM, MAX_DENOM, MAX_DENOM),
        Some(MAX_DENOM)
    );
    assert_eq!(software_floor(1, 1, 0), None);
    assert_eq!(software_floor(1, 1, MAX_DENOM + 1), None);
    // WAD scaling and fee rounding.
    assert_eq!(
        software_floor(WAD as u64, WAD as u64, WAD as u64),
        Some(WAD as u64)
    );
    assert_eq!(software_floor(1, 1, WAD as u64), Some(0));
    assert_eq!(software_ceil(1, 1, WAD as u64), Some(1));
    assert_eq!(
        software_floor(1001, 1_000_000_000_000_000, WAD as u64),
        Some(1)
    );
    assert_eq!(
        software_ceil(1001, 1_000_000_000_000_000, WAD as u64),
        Some(2)
    );
    // RAY pair round-trips WAD values and rounds dust explicitly.
    for value in [0u64, 1, 2_000_000_000_000_000_000, u64::MAX / 2] {
        let ray = wad_to_ray(value);
        let lo = ray as u64;
        let hi = (ray >> 64) as u64;
        assert_eq!(ray_to_wad_floor(lo, hi), Some(value));
        assert_eq!(ray_to_wad_ceil(lo, hi), Some(value));
    }
    assert_eq!(ray_to_wad_floor(1, 0), Some(0));
    assert_eq!(ray_to_wad_ceil(1, 0), Some(1));
    assert_eq!(ray_to_wad_floor(999_999_999, 0), Some(0));
}

#[cfg(feature = "blue-sweep")]
fn compile_vault() -> rattle_mir_lower::MirProgram {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/erc4626_like_vault/src/main.rt");
    let dir = std::env::temp_dir().join(format!("vault-math-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let out = dir.join("vault.bodies");
    let status =
        std::process::Command::new(vm_conformance::differential::rattle_bin_from_env().unwrap())
            .arg("bodies")
            .arg(src)
            .args(["--crate-name", "erc4626_like_vault", "--output"])
            .arg(&out)
            .status()
            .unwrap();
    assert!(status.success());
    let bytes = std::fs::read(&out).unwrap();
    std::fs::remove_file(out).unwrap();
    std::fs::remove_dir(dir).unwrap();
    let program = decode_file_bytes(&bytes).unwrap();
    let fixture = include_bytes!("../../rattle-near/tests/fixtures/erc4626_math.bodies");
    assert_eq!(
        program.functions,
        decode_file_bytes(fixture).unwrap().functions,
        "stale guest fixture"
    );
    assert!(program
        .functions
        .iter()
        .any(|f| f.name.ends_with("::word::mul_div_u64")));
    program
}

#[cfg(feature = "blue-sweep")]
#[test]
fn native_word_rounding_and_traps() {
    use vm_exec_core::{ExitReason, VmState};
    use vm_interp::{Interpreter, RunError};
    use vm_syscalls::NullSyscallHandler;

    let mut program = compile_vault();
    let entry = program
        .functions
        .iter()
        .find(|f| f.name.ends_with("::bounded_mul_div"))
        .unwrap();
    program.roots = vec![entry.id];
    let image = lower(&program).unwrap();
    let code = image.encode();
    // (2^65 - 1) / 2 rounds down to MAX but up to MAX + 1.
    let carry = (((1u128 << 65) - 1) / 31) as u64;
    for (a, b, d) in [
        (7, 5, 3),
        (6, 7, 3),
        (u64::MAX, 2, 7),
        // Wide products on either side of the first nonzero quotient byte.
        (u64::MAX, 127, MAX_DENOM),
        (u64::MAX, 128, MAX_DENOM),
        (u64::MAX, MAX_DENOM, MAX_DENOM),
        (0, 1, 1),
        (7, 0, 1),
        (carry, 31, 2),
        (u64::MAX, 2, 1),
        (0, 1, 0),
        (1, 1, MAX_DENOM + 1),
    ] {
        for (up, expected) in [
            (false, reference_floor(a, b, d)),
            (true, reference_ceil(a, b, d)),
        ] {
            let mut vm = Interpreter::new(&code, DEFAULT_MEMORY_SIZE, 5_000_000).unwrap();
            vm.state =
                VmState::new(vm.state.program, image.entry_points[0], vm.state.layout).unwrap();
            vm.state.locals[..4].copy_from_slice(&[a, b, d, u64::from(up)]);
            let result = vm.run(&mut NullSyscallHandler, 1_000_000);
            match (result, expected) {
                (Ok(ExitReason::Return(n)), Some(q)) => assert_eq!(n, q),
                (Err(RunError::Trap(err)), None) => {
                    assert_eq!(err.code(), vm_spec::ErrorCode::DivisionByZero)
                }
                _ => panic!("{a} * {b} / {d}, up={up}: {result:?}, expected {expected:?}"),
            }
        }
    }
}

#[test]
fn guest_math_fixture_runs_within_gas_ceiling() {
    let fixture = include_bytes!("../../rattle-near/tests/fixtures/erc4626_math.bodies");
    let mut program = decode_file_bytes(fixture).expect("decode guest bodies");
    let main_id = program
        .functions
        .iter()
        .find(|f| f.name.ends_with("::main"))
        .expect("main")
        .id;
    program.roots = vec![main_id];
    let lowered = lower(&program).expect("lower guest math");
    let bytecode = lowered.encode();
    // Canonical lowering orders functions by name; resolve the entry dynamically.
    let entry_fn = lowered.entry_points[0];
    let gas_limit = 5_000_000u64;
    // `run_vector` defaults to entry 0 for non-raw functions. Select the lowered
    // root explicitly so this test does not depend on canonical name ordering.
    let mut interpreter = vm_interp::Interpreter::new(&bytecode, DEFAULT_MEMORY_SIZE, gas_limit)
        .expect("construct guest interpreter");
    interpreter.state = vm_exec_core::VmState::new(
        interpreter.state.program,
        entry_fn,
        interpreter.state.layout,
    )
    .expect("enter lowered root");
    assert_eq!(
        interpreter.run(&mut vm_syscalls::NullSyscallHandler, 1_000_000),
        Ok(vm_exec_core::ExitReason::Return(0))
    );
    let consumed = gas_limit - interpreter.gas_remaining();
    eprintln!("guest math consumed {consumed} gas");
    assert!(consumed > 0);
    assert!(
        consumed <= 180_000,
        "guest math gas {consumed} exceeds ceiling"
    );
}
