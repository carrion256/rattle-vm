//! Compile checked-in Rattle; select compiler-emitted functions only.
//! See docs/design/conformance.md §(c). No MIR body construction.
#![cfg(feature = "blue-sweep")]

use rattle_mir_lower::{decode_bodies_bytes, lower};
use rattle_morpho_v2::{share_token, storage_codec::MemoryStorage, u256::U256};
use std::{fs, path::Path, process::Command};
use vm_conformance::corpus::{DEFAULT_MAX_STEPS, DEFAULT_MEMORY_SIZE};
use vm_exec_core::ExitReason;
use vm_interp::Interpreter;
use vm_syscalls::NullSyscallHandler;

#[test]
fn native_sibling_module() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/module_probe");
    let dir = std::env::temp_dir().join(format!("rattle-module-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let rattle = vm_conformance::differential::rattle_bin_from_env().unwrap();
    let bodies = |name: &str| {
        Command::new(&rattle)
            .arg("bodies")
            .arg(dir.join(format!("{name}.rt")))
            .args(["--crate-name", name, "--output"])
            .arg(dir.join(format!("{name}.bodies")))
            .output()
            .unwrap()
    };

    fs::copy(fixtures.join("consumer.rt"), dir.join("consumer.rt")).unwrap();
    let missing = bodies("consumer");
    assert!(!missing.status.success());
    let error = String::from_utf8_lossy(&missing.stderr);
    assert!(error.contains("helper.rt"), "{error}");

    fs::copy(fixtures.join("helper.rt"), dir.join("helper.rt")).unwrap();
    let compile_probe = |name: &str| {
        let result = bodies(name);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        decode_bodies_bytes(&fs::read(dir.join(format!("{name}.bodies"))).unwrap()).unwrap()
    };
    let helper = compile_probe("helper");
    assert_eq!(helper.functions[0].name, "helper::twice");
    // The consumer must resolve the source, not a previous compilation output.
    fs::remove_file(dir.join("helper.bodies")).unwrap();
    let mut consumer = compile_probe("consumer");
    fs::remove_dir_all(dir).unwrap();

    let main = consumer
        .functions
        .iter()
        .find(|f| f.name == "consumer::main")
        .unwrap();
    consumer.roots = vec![main.id];
    assert!(consumer
        .functions
        .iter()
        .any(|f| f.name == "consumer::helper::twice"));
    let image = lower(&consumer).unwrap();
    assert_eq!(image.image.functions.len(), 2, "main must reach twice");
    let code = image.encode();
    let mut vm = Interpreter::new(&code, DEFAULT_MEMORY_SIZE, 5_000_000).unwrap();
    vm.state = vm_exec_core::VmState::new(vm.state.program, image.entry_points[0], vm.state.layout)
        .unwrap();
    let ExitReason::Return(value) = vm.run(&mut NullSyscallHandler, DEFAULT_MAX_STEPS).unwrap();
    assert_eq!(value, 42);
}

type Images = std::collections::BTreeMap<&'static str, (Vec<u8>, u32)>;

fn compile(dir: &Path, names: &[&'static str]) -> Images {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let blue = root.join("../../examples/morpho_blue/src");
    for module in ["word.rt", "market.rt", "vault.rt"] {
        fs::copy(blue.join(module), dir.join(module)).unwrap();
    }
    for file in fs::read_dir(root.join("../rattle-morpho-v2/guest")).unwrap() {
        let file = file.unwrap();
        if file.path().extension().is_some_and(|ext| ext == "rt") {
            let target = dir.join(file.file_name());
            assert!(!target.exists(), "duplicate module: {}", target.display());
            fs::copy(file.path(), target).unwrap();
        }
    }
    let src = dir.join("main.rt");
    let bodies = dir.join("morpho.bodies");
    let status = Command::new(vm_conformance::differential::rattle_bin_from_env().unwrap())
        .arg("bodies")
        .arg(src)
        .args(["--crate-name", "morpho", "--output"])
        .arg(&bodies)
        .status()
        .unwrap();
    assert!(status.success());
    let mut program = decode_bodies_bytes(&fs::read(bodies).unwrap()).unwrap();
    for name in [
        "word::main_mul_div",
        "market::main_apply",
        "vault::main_order",
    ] {
        let qualified = format!("morpho::{name}");
        assert!(
            program.functions.iter().any(|f| f.name == qualified),
            "missing {qualified}"
        );
    }
    names
        .iter()
        .map(|name| {
            let f = program
                .functions
                .iter()
                .find(|f| f.name.rsplit("::").next() == Some(*name))
                .unwrap_or_else(|| panic!("missing {name}"));
            program.roots = vec![f.id];
            let image = lower(&program).unwrap();
            let code = image.encode();
            fs::write(dir.join(format!("{name}.rvm")), &code).unwrap();
            eprintln!(
                "{name}.rvm: {} bytes, entry {}",
                code.len(),
                image.entry_points[0]
            );
            (*name, (code, image.entry_points[0]))
        })
        .collect()
}

fn call((code, entry): &(Vec<u8>, u32), words: &mut [U256], op: u64, ok: bool) {
    let input: Vec<_> = words.iter().flat_map(|x| x.to_le_bytes()).collect();
    let mut vm = Interpreter::new(code, DEFAULT_MEMORY_SIZE, 5_000_000).unwrap();
    vm.state = vm_exec_core::VmState::new(vm.state.program, *entry, vm.state.layout).unwrap();
    let f = vm.state.program.function(*entry).unwrap();
    assert_eq!(f.locals[0].size as usize, input.len());
    let addr = vm.state.frame_base + f.locals[0].offset;
    vm.memory.internal_copy_into(addr, &input).unwrap();
    vm.state.locals[1] = op;
    let ExitReason::Return(result) = vm.run(&mut NullSyscallHandler, DEFAULT_MAX_STEPS).unwrap();
    let out = vm
        .memory
        .internal_slice(result as u32, input.len())
        .unwrap();
    let status = vm
        .memory
        .internal_slice(result as u32 + input.len() as u32, 8)
        .unwrap();
    assert_eq!(status, u64::from(ok).to_le_bytes(), "op {op}");
    if !ok {
        assert_eq!(out, input, "rollback op {op}");
    }
    for (w, &b) in words.iter_mut().zip(out.as_chunks::<32>().0) {
        *w = U256::from_le_bytes(b);
    }
}

#[test]
fn source_kernels() {
    let output = std::env::var_os("MORPHO_SOURCE_OUT");
    let dir = output
        .as_ref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("morpho-source-{}", std::process::id()))
        });
    fs::create_dir(&dir).expect("use a new output directory");
    let codes = compile(
        &dir,
        &[
            "share_token",
            "authority",
            "timelock",
            "gates",
            "whitelist",
            "adapter",
            "caps",
            "allocation",
            "fees",
            "erc4626",
            "router",
            "token_router",
            "blue",
            "metadata",
            "admin_router",
            "eip712",
        ],
    );
    let mut packet = [U256::ZERO; 13];
    packet[1] = U256::ONE;
    packet[3] = U256::from_u64(70);
    let mut s = MemoryStorage::new();
    share_token::create_shares(&mut s, [1; 20], packet[3]).unwrap();
    call(&codes["share_token"], &mut packet, 1, true);
    assert_eq!(packet[4], share_token::balance_of(&s, [1; 20]));
    assert_eq!(packet[6], share_token::total_supply(&s));
    packet[3] = U256::from_u64(71);
    call(&codes["share_token"], &mut packet, 2, false);
    governance(&codes);
    adapters(&codes);
    capital(&codes);
    accounting(&codes);
    transfers(&codes["token_router"]);
    token_views(&codes["token_router"]);
    token_metadata(&codes["metadata"]);
    admin_dispatch(&codes["admin_router"]);
    signatures(&codes);
    blue_vault(&codes["blue"]);
    if output.is_none() {
        fs::remove_dir_all(dir).unwrap();
    }
}

// Fixed signatures from the permit reference test key [0x17; 32].
// Only the two crypto primitives run outside Rattle on the guest path.
fn signatures(codes: &Images) {
    use rattle_morpho_v2::{crypto::ecrecover, permit, whitelist_gates};
    let owner = [
        0x7e, 0x9f, 0xb4, 0x0f, 0x66, 0xc4, 0xe1, 0x32, 0xfa, 0x5e, 0x64, 0xe4, 0x9f, 0x30, 0x7e,
        0x02, 0xb7, 0x65, 0x40, 0xf8,
    ];
    let address = |a: [u8; 20]| {
        let mut b = [0; 32];
        b[12..].copy_from_slice(&a);
        U256::from_be_bytes(b)
    };
    let n = U256::from_u64;
    let vectors = [
        (1,28,"dcfcdaa948305c87eb9d61ffe53dcfcd75379878f69c07863a5b206fa4fcf6a3732c9ea4a80527700a7d814597d7f1053869975ca7acc73e8a331de56f4d010e"),
        (2,27,"a3044ca065501d8af28aff9bebdc6d8fcca7d0f246cbd85d15d8acc0c71a25260ad1bdad1ff27da656e34b586b8cb9aea34ef9b52c45a881a96bb8143d7d0209")
    ];
    for (op, v, sig) in vectors {
        let raw: [u8; 64] =
            std::array::from_fn(|i| u8::from_str_radix(&sig[2 * i..2 * i + 2], 16).unwrap());
        let value = if op == 1 { n(30) } else { n(1) };
        let mut p = [U256::ZERO; 18];
        p[..8].copy_from_slice(&[
            n(1),
            address([3; 20]),
            address(owner),
            address([2; 20]),
            value,
            n(0),
            n(10),
            n(11),
        ]);
        call(&codes["eip712"], &mut p, op, false);
        p[7] = n(10);
        let domain = permit::domain_separator(n(1), [3; 20]);
        let hash = if op == 1 {
            permit::permit_struct_hash(owner, [2; 20], value, n(0), n(10)).unwrap()
        } else {
            whitelist_gates::hash_set_is_whitelisted_struct(owner, [2; 20], true, n(0), n(10))
                .unwrap()
        };
        let expected = permit::permit_digest(&domain, &hash);
        for changed in [true, false] {
            p[1] = address([if changed { 4 } else { 3 }; 20]);
            call(&codes["eip712"], &mut p, op, true);
            let digest = hash_guest_words(&p);
            assert_eq!(digest == expected, !changed);
            let signer = address(
                ecrecover(
                    &digest,
                    v,
                    raw[..32].try_into().unwrap(),
                    raw[32..].try_into().unwrap(),
                )
                .unwrap_or_default(),
            );
            assert_eq!(signer == address(owner), !changed);
            signed_action(codes, op, &p, signer, !changed);
        }
    }
}

fn hash_guest_words(p: &[U256]) -> [u8; 32] {
    use rattle_morpho_v2::crypto::keccak256;
    let bytes: Vec<_> = p[8..17].iter().flat_map(|w| w.to_be_bytes()).collect();
    let mut preimage = p[17].to_be_bytes()[30..].to_vec();
    preimage.extend(keccak256(&bytes[..96]));
    preimage.extend(keccak256(&bytes[96..]));
    keccak256(&preimage)
}

fn signed_action(codes: &Images, op: u64, p: &[U256], signer: U256, ok: bool) {
    let mut t = [U256::ZERO; 13];
    t[1] = p[2];
    t[2] = p[3];
    t[3] = p[4];
    t[9] = p[5];
    t[10] = signer;
    t[11] = p[7];
    t[12] = p[6];
    let (image, action, slot) = if op == 1 {
        (&codes["share_token"], 7, 7)
    } else {
        t[2] = p[4];
        t[3] = U256::ONE;
        (&codes["whitelist"], 5, 4)
    };
    call(image, &mut t, action, ok);
    if ok {
        assert_eq!(t[slot], p[4]);
        assert_eq!(t[8], U256::ONE);
        call(image, &mut t, action, false);
    }
}

fn admin_dispatch(image: &(Vec<u8>, u32)) {
    use rattle_morpho_v2::{abi::selector, caps};
    let op = |sig| u64::from(u32::from_be_bytes(selector(sig)));
    let n = U256::from_u64;
    let mut state = MemoryStorage::new();
    let mut p = [
        1, 2, 3, 0, 0, 1, 20, 0, 19, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]
    .map(n);
    let up = op("increaseAbsoluteCap(bytes,uint256)");
    let down = op("decreaseAbsoluteCap(bytes,uint256)");
    call(image, &mut p, up, false);
    p[8] = n(20);
    p[7] = n(1);
    call(image, &mut p, up, false);
    p[7] = n(0);
    p[9] = U256::MAX;
    call(
        image,
        &mut p,
        up,
        caps::increase_absolute_cap(&mut state, [0; 32], U256::MAX).is_ok(),
    );
    p[9] = n(100);
    call(
        image,
        &mut p,
        up,
        caps::increase_absolute_cap(&mut state, [0; 32], n(100)).is_ok(),
    );
    assert_eq!(p[10], caps::absolute_cap(&state, [0; 32]));
    assert_eq!(&p[5..7], &[U256::ZERO; 2]);
    call(image, &mut p, up, false);
    p[9] = n(90);
    call(image, &mut p, down, false);
    p[3] = n(1);
    call(
        image,
        &mut p,
        down,
        caps::decrease_absolute_cap(&mut state, [0; 32], n(90)).is_ok(),
    );
    assert_eq!(p[10], caps::absolute_cap(&state, [0; 32]));
    call(image, &mut p, op("setOwner(address)"), false);
    p[2] = n(1);
    call(image, &mut p, op("setOwner(address)"), true);
    assert_eq!(p[0], n(90));
}

fn token_views(image: &(Vec<u8>, u32)) {
    let mut packet = [0, 1, 2, 0, 17, 8, 25, 4, 2, 0, 0, 0, 0].map(U256::from_u64);
    for (signature, slot) in [
        ("balanceOf(address)", 4),
        ("totalSupply()", 6),
        ("allowance(address,address)", 7),
        ("nonces(address)", 8),
    ] {
        let selector = u32::from_be_bytes(rattle_morpho_v2::abi::selector(signature));
        let mut expected = packet;
        expected[3] = packet[slot];
        call(image, &mut packet, selector.into(), true);
        assert_eq!(packet, expected);
    }
}

fn token_metadata(image: &(Vec<u8>, u32)) {
    let mut state = MemoryStorage::new();
    let mut t = [U256::ZERO; 197];
    let n = U256::from_u64;
    t[0] = n(65);
    t[64] = n(66);
    t[192] = n(1);
    t[193] = n(1);
    t[195] = n(18);
    call(
        image,
        &mut t,
        1,
        share_token::initialize(&mut state, "A", "B", 18, n(0)).is_ok(),
    );
    for len in [0, 2048, 2049] {
        let name = "x".repeat(len);
        t[128..192].fill(U256::from_le_bytes([b'x'; 32]));
        t[194] = n(len as u64);
        call(
            image,
            &mut t,
            2,
            share_token::set_name(&mut state, &name).is_ok(),
        );
        let raw: Vec<_> = t[..64].iter().flat_map(|v| v.to_le_bytes()).collect();
        assert_eq!(
            &raw[..t[192].checked_to_u64().unwrap() as usize],
            share_token::name(&state)
        );
    }
    t[128..192].fill(U256::ZERO);
    t[128] = n(90);
    t[194] = n(1);
    call(
        image,
        &mut t,
        3,
        share_token::set_symbol(&mut state, "Z").is_ok(),
    );
    assert_eq!(t[64].to_le_bytes()[0], share_token::symbol(&state)[0]);
}

fn transfers(image: &(Vec<u8>, u32)) {
    use rattle_morpho_v2::abi::selector;
    let op = |sig| u64::from(u32::from_be_bytes(selector(sig)));
    let n = U256::from_u64;
    let addr = |i| {
        let mut a = [0; 20];
        a[19] = i;
        a
    };
    let mut s = MemoryStorage::new();
    share_token::create_shares(&mut s, addr(1), n(70)).unwrap();
    let mut p = [1, 1, 2, 50, 70, 0, 70, 0, 0, 0, 1, 10, 10].map(n);
    call(
        image,
        &mut p,
        op("approve(address,uint256)"),
        share_token::approve(&mut s, addr(1), addr(2), n(50)).is_ok(),
    );
    p[0] = n(2);
    for amount in [51, 20, 31, 30] {
        p[3] = n(amount);
        let ok = share_token::transfer_from(&mut s, addr(2), addr(1), addr(2), n(amount)).is_ok();
        call(
            image,
            &mut p,
            op("transferFrom(address,address,uint256)"),
            ok,
        );
        assert_eq!(p[4], share_token::balance_of(&s, addr(1)));
        assert_eq!(p[5], share_token::balance_of(&s, addr(2)));
        assert_eq!(p[7], share_token::allowance(&s, addr(1), addr(2)));
    }
    // Trusted recovery port result; no signature verification in this state test.
    let permit = op("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)");
    p[10] = n(0);
    call(image, &mut p, permit, false);
    p[10] = n(1);
    call(image, &mut p, permit, true);
    assert_eq!(p[8], n(1));
    assert_eq!(p[7], n(30));
    call(image, &mut p, permit, false);
}

fn blue_vault(image: &(Vec<u8>, u32)) {
    use rattle_morpho_v2::blue::{
        vault::{Order, Vault},
        Action, Amount, PRICE_SCALE,
    };
    let n = U256::from_u64;
    let mut p = [U256::ZERO; 20];
    let mut v = Vault::default();
    p[6] = n(10_000);
    p[7] = PRICE_SCALE;
    p[8] = n(100_000_000_000_000_000);
    p[10] = n(800_000_000_000_000_000);
    p[16] = n(10_000_000_000_000_000);
    v.position.collateral = p[6];
    v.market.price = p[7];
    v.market.fee_wad = p[8];
    v.market.lltv = p[10];
    for (op, user, amount, now) in [
        (9, 0, 10_000, 1),
        (3, 0, 8000, 1),
        (3, 0, 1, 1),
        (10, 0, 3000, 11),
        (12, 1, 1000, 11),
        (11, 1, 100, 11),
    ] {
        p[14] = n(amount);
        p[15] = n(now);
        p[18] = n(user);
        let accepted = if op == 3 {
            v.market.apply(
                &mut v.position,
                Action::Borrow,
                Amount::Assets(p[14]),
                now,
                p[16],
            )
        } else {
            let order = match op {
                9 => Order::Deposit(p[14]),
                10 => Order::Withdraw(p[14]),
                11 => Order::Redeem(p[14]),
                12 => Order::Mint(p[14]),
                _ => unreachable!(),
            };
            v.execute(user as usize, order, now, p[16])
        };
        call(image, &mut p, op, accepted.is_ok());
        check_ledger(&v, &p);
    }
    call(image, &mut p, 14, true);
    assert_eq!(p[19], v.invested().unwrap());
}

fn check_ledger(v: &rattle_morpho_v2::blue::vault::Vault, p: &[U256]) {
    let m = v.market;
    assert_eq!(
        p[..14],
        [
            m.supply.assets,
            m.supply.shares,
            v.position.supply_shares,
            m.borrow.assets,
            m.borrow.shares,
            v.position.borrow_shares,
            v.position.collateral,
            m.price,
            m.fee_wad,
            m.fee_shares,
            m.lltv,
            U256::from_u64(m.last_update),
            v.balances[0],
            v.balances[1]
        ]
    );
}

fn adapters(codes: &Images) {
    use rattle_morpho_v2::adapter;
    let n = U256::from_u64;
    let mut s = MemoryStorage::new();
    let mut adapter_state = [U256::ZERO; 11];
    adapter_state[0] = n(1);
    let mut addr = [0; 20];
    addr[19] = 1;
    for _ in 0..2 {
        call(
            &codes["adapter"],
            &mut adapter_state,
            1,
            adapter::add_adapter(&mut s, addr).is_ok(),
        );
        assert_eq!(adapter_state[2], n(adapter::adapters_len(&s)));
    }
}

fn capital(codes: &Images) {
    use rattle_morpho_v2::{caps, u256::I256};
    let n = U256::from_u64;
    let mut s = MemoryStorage::new();
    let id = [3; 32];
    let mut c = [0, 0, 0, 0, 200].map(n);
    call(
        &codes["caps"],
        &mut c,
        1,
        caps::increase_absolute_cap(&mut s, id, n(200)).is_ok(),
    );
    let half = n(500_000_000_000_000_000);
    c[4] = half;
    call(
        &codes["caps"],
        &mut c,
        3,
        caps::increase_relative_cap(&mut s, id, half).is_ok(),
    );
    c[4] = n(101);
    call(
        &codes["caps"],
        &mut c,
        5,
        caps::set_first_total_assets_if_unset(&mut s, n(101)).is_ok(),
    );
    let mut a = [
        0,
        200,
        500_000_000_000_000_000,
        101,
        0,
        0,
        1,
        0,
        0,
        101,
        20_000_000_000_000_000,
        0,
        0,
    ]
    .map(n);
    for delta in [50, 1] {
        let ok = caps::update_allocation(&mut s, &[id], I256::from_u256(n(delta))).is_ok();
        c[4] = n(delta);
        a[4] = n(delta);
        call(&codes["caps"], &mut c, 6, ok);
        call(&codes["allocation"], &mut a, 1, ok);
        assert_eq!(c[0], caps::allocation(&s, id));
        assert_eq!(a[0], c[0]);
    }
    a[5] = n(1);
    call(&codes["allocation"], &mut a, 3, true);
    assert_eq!(a[0], n(49));
    assert_eq!(a[11], n(3));
}

fn accounting(codes: &Images) {
    use rattle_morpho_v2::{
        fees, gates::AllowAllPredicate, mock_adapter::MockAdapterPort, ports::MemoryAssetPort,
    };
    let n = U256::from_u64;
    let mut s = MemoryStorage::new();
    let mut asset = MemoryAssetPort::new(18);
    let adapters = MockAdapterPort::new();
    let vault = [2; 20];
    let rate = n(50_000_000_000);
    let perf = n(100_000_000_000_000_000);
    let mut recipient = [0; 20];
    recipient[19] = 1;
    fees::initialize(&mut s, n(1_000_000), 10, rate).unwrap();
    share_token::create_shares(&mut s, vault, n(1_000_000)).unwrap();
    asset.mint(vault, n(1_100_000)).unwrap();
    fees::set_performance_fee_recipient(&mut s, recipient).unwrap();
    fees::set_performance_fee(&mut s, perf).unwrap();
    let mut f = [U256::ZERO; 20];
    f[..6].copy_from_slice(&[1_000_000, 1_000_000, 0, 10, 9, 1_100_000].map(n));
    f[6..9].copy_from_slice(&[rate, n(1), perf]);
    f[10..14].copy_from_slice(&[1, 0, 1, 1].map(n));
    call(&codes["fees"], &mut f, 7, false);
    let now = 1_000_010;
    f[4] = n(now);
    let view = fees::accrue_interest(
        &mut s,
        &mut asset,
        &adapters,
        &AllowAllPredicate,
        vault,
        now,
    )
    .unwrap();
    call(&codes["fees"], &mut f, 7, true);
    assert_eq!(f[0], view.new_total_assets);
    assert_eq!(f[14], view.performance_fee_shares);
    assert_eq!(f[1], share_token::total_supply(&s));
    assert!(f[14] > U256::ZERO);
    assert_eq!(fees::last_update(&s), now);
    vault_orders(codes, &s, &mut asset, vault, &f);
}

fn vault_orders(
    codes: &Images,
    s: &MemoryStorage,
    asset: &mut rattle_morpho_v2::ports::MemoryAssetPort,
    vault: [u8; 20],
    f: &[U256],
) {
    use rattle_morpho_v2::{erc4626, gates::AllowAllPredicate, mock_adapter::MockAdapterPort};
    let n = U256::from_u64;
    let adapters = MockAdapterPort::new();
    let now = rattle_morpho_v2::fees::last_update(s);
    let mut v = [0, 0, 1_000_000, 0, 18, 101, 2, 2, 2, 1, 1, 0, 0].map(n);
    v[..2].copy_from_slice(&f[..2]);
    for (i, quote) in [
        erc4626::preview_deposit,
        erc4626::preview_mint,
        erc4626::preview_withdraw,
        erc4626::preview_redeem,
    ]
    .into_iter()
    .enumerate()
    {
        let value = quote(s, asset, &adapters, &AllowAllPredicate, vault, now, n(101)).unwrap();
        let mut order = v;
        call(&codes["erc4626"], &mut order, i as u64 + 1, true);
        assert_eq!(order[12 - i % 2], value);
        let selector = [
            erc4626::deposit_selector(),
            erc4626::mint_selector(),
            erc4626::withdraw_selector(),
            erc4626::redeem_selector(),
        ][i];
        let mut routed = v;
        call(
            &codes["router"],
            &mut routed,
            u32::from_be_bytes(selector).into(),
            true,
        );
        assert_eq!(order, routed);
        call(&codes["router"], &mut routed, 0, false);
        order[9] = n(0);
        call(&codes["erc4626"], &mut order, i as u64 + 1, false);
    }
}

fn governance(codes: &Images) {
    use rattle_morpho_v2::{authority, timelock};
    let n = U256::from_u64;
    let mut s = MemoryStorage::new();
    let mut a = [0, 0, 0, 1, 1, 2, 0, 0].map(n);
    let mut owner = [0; 20];
    owner[19] = 1;
    let mut curator = [0; 20];
    curator[19] = 2;
    for _ in 0..2 {
        call(
            &codes["authority"],
            &mut a,
            1,
            authority::initialize(&mut s, owner, curator).is_ok(),
        );
    }
    assert_eq!(a[..3], [n(1), n(2), n(1)]);
    let mut t = [10, 0, 1, 4, 10, 0, 0, 0, 0].map(n);
    let key = 1u32.to_be_bytes();
    timelock::set_timelock(&mut s, key, n(10)).unwrap();
    call(
        &codes["timelock"],
        &mut t,
        3,
        timelock::submit(&mut s, &key, n(10)).is_ok(),
    );
    assert_eq!(t[6], timelock::executable_at(&s, &key));
    for now in [19, 20] {
        t[4] = n(now);
        call(
            &codes["timelock"],
            &mut t,
            4,
            timelock::consume_for_execution(&mut s, &key, n(now)).is_ok(),
        );
    }
    assert_eq!(t[5], n(0));
    let mut g = [1, 2, 2, 0].map(n);
    call(&codes["gates"], &mut g, 2, true);
    call(&codes["gates"], &mut g, 1, false);
    let mut w = [1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 9, 10].map(n);
    call(&codes["whitelist"], &mut w, 5, false);
    call(&codes["whitelist"], &mut w, 2, true);
    call(&codes["whitelist"], &mut w, 5, true);
    assert_eq!(w[4], n(1));
    assert_eq!(w[8], n(1));
    call(&codes["whitelist"], &mut w, 5, false);
}
