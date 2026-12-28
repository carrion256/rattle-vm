//! Test-only raw entry: one durable key, no Rust checkpoint injection.
//! See docs/design/syscalls-v1.md and docs/design/conformance.md §(c).
use crate::corpus::{DEFAULT_MAX_STEPS, DEFAULT_MEMORY_SIZE};
use crate::differential::{prepare_source, SweepConfig, WorkDir};
use rattle_mir_lower::{decode_file_bytes, lower, mir::*};
use rattle_morpho_v2::blue::vault::Vault;
use vm_exec_core::ExitReason;
use vm_interp::{abi::decode_return_descriptor, Interpreter};
use vm_spec::bytecode::EXPORT_FLAG_VIEW_V1;
use vm_syscalls::{storage_read_result, v1, TestSyscallHandler, TestSyscallMode};

// Twelve four-limb words plus LLTV and timestamp, all u64-aligned.
const SIZE: u64 = 12 * 32 + 16;
const KEY: u8 = 1;

fn bytes(v: Vault) -> Vec<u8> {
    let m = v.market;
    let p = v.position;
    // Pin the compiled layout, not declaration order: both balances precede
    // the market, and the two scalar fields follow its ten words.
    let mut data = Vec::new();
    for n in [
        v.balances[0],
        v.balances[1],
        m.supply.assets,
        m.supply.shares,
        p.supply_shares,
        m.borrow.assets,
        m.borrow.shares,
        p.borrow_shares,
        p.collateral,
        m.price,
        m.fee_wad,
        m.fee_shares,
    ] {
        data.extend(n.to_le_bytes());
    }
    data.extend(m.lltv.checked_to_u64().unwrap().to_le_bytes());
    data.extend(m.last_update.to_le_bytes());
    data
}

// Same raw input length convention as the ERC-4626 lifecycle fixture.
// The length selects a bounded command, never an expected result.
fn entry_body(key: u64, target: u64, init: Option<u64>) -> Vec<Statement> {
    use Operand::Copy;
    use Statement::*;
    let u32_ty = Ty::Int(IntTy::U32);
    let word = Ty::Int(IntTy::U64);
    let n = |x: u64| Operand::Constant(word, x);
    let io = |name: &[u8]| {
        Assign(
            4,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(name.to_vec()),
                vec![Copy(3), n(1), Copy(2), n(SIZE)],
            ),
        )
    };
    let eq = |value| Assign(5, Rvalue::Binary(BinaryOp::Eq, word, Copy(4), n(value)));
    let call = |callee, args| Call(5, FunctionRef::Function(callee, vec![]), args);
    let mut body = vec![
        Assign(3, Rvalue::StaticPointer(key)),
        io(b"rattle_storage_read"),
    ];
    let require_ledger = vec![
        eq(storage_read_result(true, SIZE as u32)),
        Cond(
            Copy(5),
            vec![],
            vec![Return(n(if init.is_some() { 2 } else { 0 }))],
        ),
    ];
    let length = Assign(4, Rvalue::Cast(u32_ty, word, Copy(1)));
    if let Some(init) = init {
        body.extend([
            eq(0),
            Cond(Copy(5), vec![call(init, vec![Copy(2)])], require_ledger),
            length,
            call(target, vec![Copy(2), Copy(4)]),
            Cond(
                Copy(5),
                vec![io(b"rattle_storage_write"), Return(n(1))],
                vec![],
            ),
        ]);
    } else {
        // Views never initialize a missing ledger or reach a write syscall.
        body.extend(require_ledger);
        body.extend([
            length,
            call(target, vec![Copy(2), Copy(4), Copy(0)]),
            Cond(Copy(5), vec![], vec![Return(n(0))]),
            Assign(4, Rvalue::Cast(u32_ty, word, Copy(0))),
            Assign(
                4,
                Rvalue::Binary(BinaryOp::BitOr, word, Copy(4), n(32 << 32)),
            ),
            Return(Copy(4)),
        ]);
    }
    body
}

fn entry(id: u64, key: u64, name: &str, target: u64, init: Option<u64>) -> Function {
    use Statement::*;
    let u32_ty = Ty::Int(IntTy::U32);
    let word = Ty::Int(IntTy::U64);
    let body = entry_body(key, target, init);
    Function {
        id,
        name: format!("blue_vault::{name}"),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::FixedArray(word, SIZE / 8)],
        },
        parameters: vec![u32_ty, u32_ty],
        result: word,
        variables: vec![Ty::RawPointer, Ty::RawPointer, word, Ty::Bool],
        entry: Entry::Start,
        body: vec![
            WithStorage(2, Ty::Term(0), body),
            Return(Operand::Constant(word, 0)),
        ],
    }
}

fn fixture(cfg: &SweepConfig, work: &WorkDir) -> (Vec<u8>, [u32; 3]) {
    prepare_source(&cfg.source_crate, &cfg.rattle_bin, work).unwrap();
    let mut program =
        decode_file_bytes(&std::fs::read(work.path.join("source.bodies")).unwrap()).unwrap();
    let find = |suffix: &str| {
        program
            .functions
            .iter()
            .find(|f| f.name.ends_with(suffix))
            .unwrap()
            .id
    };
    let id = program
        .functions
        .iter()
        .map(|f| f.id)
        .chain(program.declarations.iter().map(|d| d.id))
        .max()
        .unwrap()
        + 1;
    let key = id + 1;
    // Lowering orders entry indices by function name.
    let roots = [
        entry(
            id,
            key,
            "entry",
            find("::main_dispatch"),
            Some(find("::main_init")),
        ),
        entry(
            id + 2,
            key,
            "total_assets",
            find("::main_total_assets"),
            None,
        ),
        entry(id + 3, key, "user_shares", find("::main_user_shares"), None),
    ];
    program.roots = roots.iter().map(|f| f.id).collect();
    program.functions.extend(roots);
    program.declarations.push(Declaration {
        id: key,
        name: "ledger".into(),
        kind: DeclarationKind::Static(Static {
            id: key,
            name: "ledger".into(),
            terms: vec![],
            ty: Ty::Int(IntTy::U8),
            initial: Constant::Scalar(Ty::Int(IntTy::U8), KEY.into()),
            writable: false,
        }),
    });
    let mut code = lower(&program).unwrap();
    for export in &mut code.image.exports[1..] {
        export.flags = EXPORT_FLAG_VIEW_V1;
    }
    (code.encode(), code.entry_points.try_into().unwrap())
}

pub(super) fn replay(cfg: &SweepConfig, work: &WorkDir, rows: impl Iterator<Item = (bool, Vault)>) {
    let (bytecode, [mutate, total_assets, user_shares]) = fixture(cfg, work);
    let mut last = None;
    let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
    for (i, (accepted, expected)) in rows.enumerate() {
        let step = i + 1;
        let mut vm = Interpreter::new_with_entry(
            &bytecode,
            DEFAULT_MEMORY_SIZE,
            cfg.vm_gas_limit,
            mutate,
            &vec![0; step],
        )
        .unwrap();
        let before = host.storage().to_vec();
        host = host.next_call();
        let at = format!("seed {} step {step}", cfg.seed_start);
        let ExitReason::Return(ok) = vm
            .run(&mut host, DEFAULT_MAX_STEPS)
            .unwrap_or_else(|e| panic!("{at}: {e:?}"));
        assert_eq!(ok, u64::from(accepted), "{at}");
        let trace: Vec<_> = host.trace().iter().map(|c| c.id).collect();
        if accepted {
            assert_eq!(trace, [v1::STORAGE_READ, v1::STORAGE_WRITE], "{at}");
        } else {
            assert_eq!(trace, [v1::STORAGE_READ], "{at}");
            assert_eq!(host.storage(), before, "rollback {at}");
        }
        assert_eq!(host.storage(), &[(vec![KEY], bytes(expected))], "{at}");
        last = Some(expected);
    }
    check_views(
        cfg,
        &bytecode,
        [total_assets, user_shares],
        host,
        last.unwrap(),
    );
}

fn check_views(
    cfg: &SweepConfig,
    bytecode: &[u8],
    [total_assets, user_shares]: [u32; 2],
    mut host: TestSyscallHandler,
    vault: Vault,
) {
    let before = host.storage().to_vec();
    for (entry, len, expected) in [
        (user_shares, 32, Some(vault.balances[0])),
        (user_shares, 33, Some(vault.balances[1])),
        (total_assets, 32, Some(vault.invested().unwrap())),
        (user_shares, 34, None),
        (total_assets, 31, None),
    ] {
        let at = format!("seed {} view {entry} len {len}", cfg.seed_start);
        host = host.next_call();
        let mut vm = Interpreter::new_with_entry(
            bytecode,
            DEFAULT_MEMORY_SIZE,
            cfg.vm_gas_limit,
            entry,
            &vec![0xff; len],
        )
        .unwrap();
        let ExitReason::Return(result) = vm.run(&mut host, DEFAULT_MAX_STEPS).unwrap();
        assert_eq!(host.trace().len(), 1, "{at}");
        assert_eq!(host.trace()[0].id, v1::STORAGE_READ, "{at}");
        assert_eq!(host.storage(), before, "{at}");
        if let Some(value) = expected {
            let (ptr, size) = decode_return_descriptor(result);
            assert_eq!((ptr, size), (vm.state.layout.heap_base, 32), "{at}");
            assert_eq!(
                vm.memory.read_bytes(ptr, 32).unwrap(),
                value.to_le_bytes(),
                "{at}"
            );
        } else {
            assert_eq!(result, 0, "{at}");
        }
    }
}
