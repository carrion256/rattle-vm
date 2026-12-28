use super::*;
use vm_spec::limits::{ResourceLimits, MAX_STORAGE_KEY_BYTES_V1, MAX_STORAGE_VALUE_BYTES_V1};

fn ec(
    h: &mut NearHost<MockBackend>,
    id: SyscallId,
    args: &[u64],
    m: &mut LinearMemory,
    g: &mut GasMeter,
) -> Result<u64, ErrorCode> {
    h.ecall(id, args, m, g, GasSchedule::v1())
}

#[test]
fn storage_write_rejects_invalid_key_and_value_before_charging() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(4 * 4096);
    mem.set_region(0, 4096, PageRegion::Null).unwrap();
    mem.set_region(4096, 4096, PageRegion::Stack).unwrap();
    let mut gas = GasMeter::new(0);
    let cases: &[&[u64]] = &[
        &[8192, 0, 8192, 1],
        &[8192, MAX_STORAGE_KEY_BYTES_V1 + 1, 8192, 1],
        &[8192, 1, 8192, MAX_STORAGE_VALUE_BYTES_V1 + 1],
        &[1u64 << 32, 1, 8192, 1],
        &[8192, 1, 1u64 << 32, 0],
        &[0, 1, 8192, 1],
        &[8191, 2, 8192, 1],
        &[8192, 1, 4096, 1],
        &[8192, 1, 1, 0],
        &[8192, 1, 4096, 0],
        &[8192, 1, 16384, 0],
        &[8192, 1, 16383, 2],
        &[8192, 1, 8192],
    ];
    for args in cases {
        assert_eq!(
            ec(&mut host, v1::STORAGE_WRITE, args, &mut mem, &mut gas),
            Err(ErrorCode::BadSyscallArgument)
        );
    }
    assert_eq!(
        (gas.remaining(), host.storage_io_budget.used_bytes()),
        (0, 0)
    );
    assert!(
        host.warm_keys.is_empty()
            && host.pending_changes.is_empty()
            && host.backend().storage.is_empty()
    );
    assert!((0..mem.page_count()).all(|p| !mem.is_warm(p) && !mem.is_dirty(p)));
}

#[test]
fn storage_write_exact_cost_oog_isolation_and_cross_page_warmth() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(6 * 4096);
    mem.set_region(0, 4096, PageRegion::Null).unwrap();
    mem.copy_into(8191, b"abc").unwrap();
    mem.copy_into(16383, &[0xAB; 30]).unwrap();
    let args = &[8191, 3, 16383, 30];
    let key = guest_storage_key(&host.current_program_id(), b"abc");
    let input = storage_write_charge_bytes(3, 30, &ResourceLimits::default_limits()).unwrap();
    let cost = 30 + 32_000 + 8 * vm_gas::words32(input);
    assert_eq!(cost, 48_430);

    let mut short = GasMeter::new(cost - 1);
    assert_eq!(
        ec(&mut host, v1::STORAGE_WRITE, args, &mut mem, &mut short),
        Err(ErrorCode::OutOfGas)
    );
    assert_eq!(
        (short.remaining(), host.storage_io_budget.used_bytes()),
        (cost - 1, 0)
    );
    assert!(
        !host.warm_keys.contains(&key)
            && host.pending_changes.is_empty()
            && host.backend().storage.is_empty()
    );
    assert!((0..6).all(|p| !mem.is_warm(p) && !mem.is_dirty(p)));

    let mut exact = GasMeter::new(cost);
    assert_eq!(
        ec(&mut host, v1::STORAGE_WRITE, args, &mut mem, &mut exact),
        Ok(0)
    );
    assert_eq!(
        (exact.remaining(), host.storage_io_budget.used_bytes()),
        (0, input)
    );
    assert!(host.warm_keys.contains(&key));
    assert_eq!(
        [0, 1, 2, 3, 4, 5].map(|p| mem.is_warm(p)),
        [false, true, true, true, true, false]
    );
    assert!((0..6).all(|p| !mem.is_dirty(p)));
}

#[test]
fn storage_write_empty_value_null_ptr_and_cross_page_warmth() {
    let input = storage_write_charge_bytes(3, 0, &ResourceLimits::default_limits()).unwrap();
    let cost = 30 + 32_000 + 8 * vm_gas::words32(input);
    assert_eq!(cost, 48_422);
    for val_ptr in [0u64, 12288] {
        let mut host = make_host(false);
        let key = guest_storage_key(&host.current_program_id(), b"abc");
        host.backend_mut().storage_write(&key, b"old").unwrap();
        let mut mem = LinearMemory::new(4 * 4096);
        mem.copy_into(8191, b"abc").unwrap();
        mem.set_region(0, 4096, PageRegion::Null).unwrap();
        mem.set_region(4096, 2 * 4096, PageRegion::ReadOnly)
            .unwrap();
        let mut gas = GasMeter::new(cost);
        assert_eq!(
            ec(
                &mut host,
                v1::STORAGE_WRITE,
                &[8191, 3, val_ptr, 0],
                &mut mem,
                &mut gas
            ),
            Ok(0)
        );
        assert_eq!(gas.remaining(), 0);
        assert_eq!(
            [0, 1, 2, 3].map(|p| mem.is_warm(p)),
            [false, true, true, false]
        );
        assert!((0..4).all(|p| !mem.is_dirty(p)));
        let mut rgas = GasMeter::new(1_000_000);
        assert_eq!(
            ec(
                &mut host,
                v1::STORAGE_READ,
                &[8191, 3, 12288, 4],
                &mut mem,
                &mut rgas
            ),
            Ok(storage_read_result(true, 0))
        );
        assert_eq!(host.backend().storage, vec![(key, b"old".to_vec())]);
    }
}

#[test]
fn storage_write_overlay_commit_and_rollback() {
    let mut host = make_host(false);
    let k1 = guest_storage_key(&host.current_program_id(), b"k1");
    let k2 = guest_storage_key(&host.current_program_id(), b"k2");
    host.backend_mut().storage_write(&k1, b"old").unwrap();
    let mut mem = LinearMemory::new(4096);
    mem.copy_into(0, b"k1k2newtmpfinbad").unwrap();
    let mut gas = GasMeter::new(1_000_000);

    let (read, write) = (v1::STORAGE_READ, v1::STORAGE_WRITE);
    let read_k1 = &[0, 2, 64, 4];
    let read_k2 = &[2, 2, 64, 4];
    let mark = host.savepoint();
    assert_eq!(
        ec(&mut host, write, &[0, 2, 4, 3], &mut mem, &mut gas),
        Ok(0)
    );
    assert_eq!(
        ec(&mut host, write, &[2, 2, 7, 3], &mut mem, &mut gas),
        Ok(0)
    );
    assert_eq!(host.backend().storage, vec![(k1.clone(), b"old".to_vec())]);
    assert_eq!(
        ec(&mut host, read, read_k1, &mut mem, &mut gas),
        Ok(storage_read_result(true, 3))
    );
    assert_eq!(
        (mem.slice(64, 3).unwrap(), host.backend().storage_reads),
        (b"new".to_vec(), 0)
    );

    let io_before = host.storage_io_budget.used_bytes();
    host.rollback_to(mark);
    assert_eq!(host.storage_io_budget.used_bytes(), io_before);
    assert!(host.pending_changes.is_empty());
    assert_eq!(
        ec(&mut host, read, read_k1, &mut mem, &mut gas),
        Ok(storage_read_result(true, 3))
    );
    assert_eq!(mem.slice(64, 3).unwrap(), b"old");
    assert_eq!(ec(&mut host, read, read_k2, &mut mem, &mut gas), Ok(0));
    assert_eq!(host.backend().storage_reads, 2);

    assert_eq!(
        ec(&mut host, write, &[0, 2, 10, 3], &mut mem, &mut gas),
        Ok(0)
    );
    assert_eq!(
        ec(&mut host, write, &[2, 2, 0, 0], &mut mem, &mut gas),
        Ok(0)
    );
    let mut cs = host.take_change_set(b"");
    assert_eq!(host.backend().storage, vec![(k1.clone(), b"old".to_vec())]);
    host.commit_storage_changes(&mut cs).unwrap();
    let committed = vec![(k1, b"fin".to_vec()), (k2, Vec::new())];
    assert_eq!(host.backend().storage, committed);
    assert_eq!(
        ec(&mut host, write, &[0, 2, 13, 3], &mut mem, &mut gas),
        Ok(0)
    );
    host.finish_vm_failure(ErrorCode::OutOfGas);
    assert!(host.pending_changes.is_empty() && host.backend().storage == committed);
}
