//! Test-only raw entry: one durable key, no Rust checkpoint injection.
//! See docs/design/syscalls-v1.md and docs/design/conformance.md §(c).
use crate::corpus::{DEFAULT_MAX_STEPS, DEFAULT_MEMORY_SIZE};
use crate::differential::{prepare_source, SweepConfig, WorkDir};
use rattle_mir_lower::{decode_file_bytes, lower, mir::*};
use rattle_morpho_v2::blue::vault::Vault;
use vm_exec_core::ExitReason;
use vm_interp::Interpreter;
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
fn entry(id: u64, key: u64, init: u64, dispatch: u64) -> Function {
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
    let body = vec![
        Assign(3, Rvalue::StaticPointer(key)),
        io(b"rattle_storage_read"),
        eq(0),
        Cond(
            Copy(5),
            vec![call(init, vec![Copy(2)])],
            vec![
                eq(storage_read_result(true, SIZE as u32)),
                Cond(Copy(5), vec![], vec![Return(n(2))]),
            ],
        ),
        Assign(4, Rvalue::Cast(u32_ty, word, Copy(1))),
        call(dispatch, vec![Copy(2), Copy(4)]),
        Cond(
            Copy(5),
            vec![io(b"rattle_storage_write"), Return(n(1))],
            vec![],
        ),
    ];
    Function {
        id,
        name: "blue_vault::entry".into(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::FixedArray(word, SIZE / 8)],
        },
        parameters: vec![u32_ty, u32_ty],
        result: word,
        variables: vec![Ty::RawPointer, Ty::RawPointer, word, Ty::Bool],
        entry: Entry::Start,
        body: vec![WithStorage(2, Ty::Term(0), body), Return(n(0))],
    }
}

pub(super) fn replay(cfg: &SweepConfig, work: &WorkDir, rows: impl Iterator<Item = (bool, Vault)>) {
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
    program
        .functions
        .push(entry(id, key, find("::main_init"), find("::main_dispatch")));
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
    program.roots = vec![id];
    let code = lower(&program).unwrap();
    let bytecode = code.encode();
    let mut host = TestSyscallHandler::new_with_mode(TestSyscallMode::DeterministicTestHost);
    for (i, (accepted, expected)) in rows.enumerate() {
        let step = i + 1;
        let mut vm = Interpreter::new_with_entry(
            &bytecode,
            DEFAULT_MEMORY_SIZE,
            cfg.vm_gas_limit,
            code.entry_points[0],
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
    }
}
