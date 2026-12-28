use super::*;
use vm_spec::limits::{MAX_STORAGE_IO_BYTES_PER_CALL_V1, MAX_STORAGE_VALUE_BYTES_V1};

#[test]
fn remove_rejects_bad_keys_and_exhausted_io_before_charging() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(3 * 4096);
    mem.set_region(0, 4096, PageRegion::Null).unwrap();
    mem.set_region(8192, 4096, PageRegion::Stack).unwrap();
    let mut gas = GasMeter::new(0);
    for args in [
        [4096, 0],
        [4096, 1025],
        [1 << 32, 1],
        [0, 1],
        [8191, 2],
        [12288, 1],
    ] {
        assert_eq!(
            host.ecall(
                v1::STORAGE_REMOVE,
                &args,
                &mut mem,
                &mut gas,
                GasSchedule::v1()
            ),
            Err(ErrorCode::BadSyscallArgument),
            "{args:?}"
        );
    }
    assert_eq!(host.storage_io_budget.used_bytes(), 0);
    let used = MAX_STORAGE_IO_BYTES_PER_CALL_V1 - MAX_STORAGE_VALUE_BYTES_V1;
    host.storage_io_budget.commit_io(used).unwrap();
    assert_eq!(
        host.ecall(
            v1::STORAGE_REMOVE,
            &[4096, 1],
            &mut mem,
            &mut gas,
            GasSchedule::v1()
        ),
        Err(ErrorCode::BadSyscallArgument)
    );
    assert_eq!(host.storage_io_budget.used_bytes(), used);
    assert!(host.pending_changes.is_empty());
    assert!((0..3).all(|p| !mem.is_warm(p) && !mem.is_dirty(p)));
}

#[test]
fn remove_warms_only_validated_pages_after_exact_charge() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(4 * 4096);
    let bytes = [0xab; 33];
    mem.copy_into(8191, &bytes).unwrap();
    mem.set_region(4096, 8192, PageRegion::ReadOnly).unwrap();
    let key = guest_storage_key(&host.current_program_id(), &bytes);
    host.backend_mut().storage_write(&key, b"old").unwrap();
    host.warm_keys.insert(key.clone());
    let args = &[8191, 33];
    let cost = 30 + 12_000 + 4 * 2;
    let mut short = GasMeter::new(cost - 1);
    assert_eq!(
        host.ecall(
            v1::STORAGE_REMOVE,
            args,
            &mut mem,
            &mut short,
            GasSchedule::v1()
        ),
        Err(ErrorCode::OutOfGas)
    );
    assert_eq!(short.remaining(), cost - 1);
    assert_eq!(host.storage_io_budget.used_bytes(), 0);
    assert!(host.warm_keys.contains(&key));
    assert!(host.pending_changes.is_empty());
    assert!((0..4).all(|p| !mem.is_warm(p) && !mem.is_dirty(p)));

    let mut exact = GasMeter::new(cost);
    assert_eq!(
        host.ecall(
            v1::STORAGE_REMOVE,
            args,
            &mut mem,
            &mut exact,
            GasSchedule::v1()
        ),
        Ok(0)
    );
    assert_eq!(exact.remaining(), 0);
    assert_eq!(
        host.storage_io_budget.used_bytes(),
        33 + MAX_STORAGE_VALUE_BYTES_V1
    );
    assert_eq!(
        [0, 1, 2, 3].map(|p| mem.is_warm(p)),
        [false, true, true, false]
    );
    assert!((0..4).all(|p| !mem.is_dirty(p)));
    assert!(!host.warm_keys.contains(&key));
    assert_eq!(host.backend().storage, vec![(key, b"old".to_vec())]);
    let mut changes = host.take_change_set(b"");
    host.commit_storage_changes(&mut changes).unwrap();
    assert!(host.backend().storage.is_empty());
}

#[test]
fn remove_shadows_pending_write_until_rollback() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(4096);
    mem.copy_into(0, b"knew").unwrap();
    let mut gas = GasMeter::new(1_000_000);
    let schedule = GasSchedule::v1();
    host.ecall(
        v1::STORAGE_WRITE,
        &[0, 1, 1, 3],
        &mut mem,
        &mut gas,
        schedule,
    )
    .unwrap();
    let mark = host.savepoint();
    host.ecall(v1::STORAGE_REMOVE, &[0, 1], &mut mem, &mut gas, schedule)
        .unwrap();
    let read = &[0, 1, 64, 3];
    assert_eq!(
        host.ecall(v1::STORAGE_READ, read, &mut mem, &mut gas, schedule),
        Ok(0)
    );
    let spent = host.storage_io_budget.used_bytes();
    host.rollback_to(mark);
    assert_eq!(host.storage_io_budget.used_bytes(), spent);
    assert_eq!(
        host.ecall(v1::STORAGE_READ, read, &mut mem, &mut gas, schedule),
        Ok(storage_read_result(true, 3))
    );
    assert_eq!(mem.slice(64, 3).unwrap(), b"new");
    assert_eq!(host.backend().storage_reads, 0);
}
