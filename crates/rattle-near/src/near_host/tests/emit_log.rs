use super::*;
use vm_spec::limits::{MAX_LOG_BYTES_PER_CALL_V1, MAX_LOG_DATA_BYTES_V1, MAX_LOG_TOPICS_BYTES_V1};

fn ec(
    h: &mut NearHost<MockBackend>,
    args: &[u64],
    m: &mut LinearMemory,
    g: &mut GasMeter,
) -> Result<u64, ErrorCode> {
    h.ecall(v1::EMIT_LOG, args, m, g, GasSchedule::v1())
}

fn max_topics_blob() -> Vec<u8> {
    let mut blob = 4u32.to_le_bytes().to_vec();
    for tag in 1..=4 {
        blob.extend(32u32.to_le_bytes());
        blob.extend([tag; 32]);
    }
    blob
}

#[test]
fn emit_log_rejects_malformed_topics_before_charging() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(2 * 4096);
    mem.set_region(0, 4096, PageRegion::Null).unwrap();
    let mut gas = GasMeter::new(0);

    let mut oversized = max_topics_blob();
    oversized.push(0);

    let blobs = [
        vec![0],
        vec![1, 0, 0],
        [5u32.to_le_bytes().as_slice(), &[0; 20]].concat(),
        u32::MAX.to_le_bytes().to_vec(),
        vec![1, 0, 0, 0, 0, 0],
        [&[1, 0, 0, 0, 33, 0, 0, 0][..], &[0xAA; 33]].concat(),
        vec![1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF],
        vec![1, 0, 0, 0, 4, 0, 0, 0, 1, 2, 3],
        vec![0, 0, 0, 0, 0],
        vec![1, 0, 0, 0, 2, 0, 0, 0, b'a', b'b', 0],
        oversized,
    ];
    for blob in &blobs {
        mem.copy_into(4096, blob).unwrap();
        assert_eq!(
            ec(
                &mut host,
                &[4096, blob.len() as u64, 0, 0],
                &mut mem,
                &mut gas
            ),
            Err(ErrorCode::BadSyscallArgument),
            "blob len={}",
            blob.len()
        );
    }
    assert_eq!((gas.remaining(), host.log_budget.used_bytes()), (0, 0));
    assert!(host.logs.is_empty() && host.backend().logs.is_empty());
    assert!((0..mem.page_count()).all(|p| !mem.is_warm(p) && !mem.is_dirty(p)));
}

#[test]
fn emit_log_rejects_invalid_pointers_arity_and_modes_before_charging() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(4 * 4096);
    mem.copy_into(8192, &[0; 4]).unwrap();
    mem.set_region(0, 4096, PageRegion::Null).unwrap();
    mem.set_region(4096, 4096, PageRegion::Stack).unwrap();
    let mut gas = GasMeter::new(0);

    let cases: &[&[u64]] = &[
        &[0, 0, 0],
        &[0, 0, 0, 0, 0],
        &[1u64 << 32, 0, 0, 0],
        &[0, 1u64 << 32, 0, 0],
        &[0, 0, 1u64 << 32, 0],
        &[0, 0, 0, 1u64 << 32],
        &[1, 0, 0, 0],
        &[4096, 0, 0, 0],
        &[16384, 0, 0, 0],
        &[0, 0, 1, 0],
        &[0, 0, 4096, 0],
        &[0, 0, 16384, 0],
        &[0, 4, 0, 0],
        &[4096, 4, 0, 0],
        &[8191, 4, 0, 0],
        &[16381, 4, 0, 0],
        &[u64::from(u32::MAX), 4, 0, 0],
        &[8192, 4, 0, 1],
        &[8192, 4, 4096, 1],
        &[8192, 4, 8191, 2],
        &[8192, 4, 16383, 2],
        &[8192, 4, u64::from(u32::MAX), 1],
    ];
    for args in cases {
        assert_eq!(
            ec(&mut host, args, &mut mem, &mut gas),
            Err(ErrorCode::BadSyscallArgument),
            "{args:?}"
        );
    }

    host.set_static_mode(true);
    assert_eq!(
        ec(&mut host, &[0, 0, 0, 0], &mut mem, &mut gas),
        Err(ErrorCode::ReadOnlyMode)
    );
    host.set_static_mode(false);
    host.set_capabilities(KernelCapabilitiesV1::ALL.without(KernelCapabilitiesV1::EMIT_LOG));
    assert_eq!(
        ec(&mut host, &[0, 0, 0, 0], &mut mem, &mut gas),
        Err(ErrorCode::UnsupportedHostOperation)
    );

    assert_eq!((gas.remaining(), host.log_budget.used_bytes()), (0, 0));
    assert!(host.logs.is_empty() && host.backend().logs.is_empty());
    assert!((0..mem.page_count()).all(|p| !mem.is_warm(p) && !mem.is_dirty(p)));
}

#[test]
fn emit_log_enforces_event_and_cumulative_limits_before_charging() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(19 * 4096);
    let max_topics = max_topics_blob();
    assert_eq!(max_topics.len() as u64, MAX_LOG_TOPICS_BYTES_V1);
    mem.copy_into(4096, &max_topics).unwrap();
    mem.copy_into(4608, &[0; 4]).unwrap();
    mem.set_region(0, 4096, PageRegion::Null).unwrap();

    let mut zero_gas = GasMeter::new(0);
    for args in [
        [0, 0, 8192, MAX_LOG_DATA_BYTES_V1 + 1],
        [4608, 4, 8192, MAX_LOG_DATA_BYTES_V1],
        [
            4096,
            MAX_LOG_TOPICS_BYTES_V1,
            8192,
            MAX_LOG_BYTES_PER_CALL_V1 - MAX_LOG_TOPICS_BYTES_V1 + 1,
        ],
    ] {
        assert_eq!(
            ec(&mut host, &args, &mut mem, &mut zero_gas),
            Err(ErrorCode::BadSyscallArgument),
            "{args:?}"
        );
    }
    assert_eq!(host.log_budget.used_bytes(), 0);
    assert!(host.logs.is_empty() && host.backend().logs.is_empty());
    assert!((0..mem.page_count()).all(|p| !mem.is_warm(p) && !mem.is_dirty(p)));

    // Max-size topics blob (4 x 32B = 148B) + 100B data leaves remaining budget.
    let first_cost = 30 + 6_000 + 800 * 4 + 160 * vm_gas::words32(100);
    assert_eq!(first_cost, 9_870);
    let mut g1 = GasMeter::new(first_cost);
    assert_eq!(
        ec(
            &mut host,
            &[4096, MAX_LOG_TOPICS_BYTES_V1, 8192, 100],
            &mut mem,
            &mut g1,
        ),
        Ok(0)
    );
    let used = MAX_LOG_TOPICS_BYTES_V1 + 100;
    assert_eq!((g1.remaining(), host.log_budget.used_bytes()), (0, used));
    assert_eq!(host.logs.len(), 1);

    // One byte over the remaining cumulative budget fails before charging or warming pages 3..19.
    let rem = MAX_LOG_BYTES_PER_CALL_V1 - used;
    assert_eq!(
        ec(&mut host, &[0, 0, 8192, rem + 1], &mut mem, &mut zero_gas),
        Err(ErrorCode::BadSyscallArgument)
    );
    assert_eq!(host.log_budget.used_bytes(), used);
    assert_eq!(host.logs.len(), 1);
    assert!((3..mem.page_count()).all(|p| !mem.is_warm(p) && !mem.is_dirty(p)));

    // Exact remaining budget succeeds, then any nonzero log fails while zero-byte log still fits.
    let fill_cost = 30 + 6_000 + 160 * vm_gas::words32(rem);
    assert_eq!(fill_cost, 332_590);
    let mut g2 = GasMeter::new(fill_cost);
    assert_eq!(ec(&mut host, &[0, 0, 8192, rem], &mut mem, &mut g2), Ok(0));
    assert_eq!(
        (g2.remaining(), host.log_budget.used_bytes()),
        (0, MAX_LOG_BYTES_PER_CALL_V1)
    );
    assert_eq!(
        ec(&mut host, &[0, 0, 8192, 1], &mut mem, &mut zero_gas),
        Err(ErrorCode::BadSyscallArgument)
    );
    assert_eq!(
        ec(&mut host, &[4608, 4, 0, 0], &mut mem, &mut zero_gas),
        Err(ErrorCode::BadSyscallArgument)
    );
    let mut g3 = GasMeter::new(6_030);
    assert_eq!(ec(&mut host, &[0, 0, 0, 0], &mut mem, &mut g3), Ok(0));
    assert_eq!(
        (
            g3.remaining(),
            host.log_budget.used_bytes(),
            host.logs.len()
        ),
        (0, MAX_LOG_BYTES_PER_CALL_V1, 3)
    );
}

#[test]
fn emit_log_exact_cost_oog_isolation_and_cross_page_warmth() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(6 * 4096);
    // 3 short topics = 19B blob (words32(19) == 1 != 3), proving per-topic pricing.
    let topics = vec![
        3, 0, 0, 0, 1, 0, 0, 0, b't', 0, 0, 0, 0, 2, 0, 0, 0, b'h', b'i',
    ];
    assert_eq!(topics.len(), 19);
    let data = [0xCDu8; 33];
    mem.copy_into(8191, &topics).unwrap();
    mem.copy_into(16383, &data).unwrap();
    mem.set_region(0, 4096, PageRegion::Null).unwrap();
    mem.set_region(4096, 2 * 4096, PageRegion::ReadOnly)
        .unwrap();
    mem.set_region(12288, 2 * 4096, PageRegion::StorageStack)
        .unwrap();

    let args = &[8191, topics.len() as u64, 16383, data.len() as u64];
    let cost = 30 + 6_000 + 800 * 3 + 160 * vm_gas::words32(33);
    assert_eq!(cost, 8_750);

    // Neither an empty meter nor a one-cycle shortfall may warm either range.
    for available in [0, cost - 1] {
        let mut gas = GasMeter::new(available);
        assert_eq!(
            ec(&mut host, args, &mut mem, &mut gas),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(gas.remaining(), available);
        assert_eq!(host.log_budget.used_bytes(), 0);
        assert!(host.logs.is_empty() && host.backend().logs.is_empty());
        assert!((0..6).all(|p| !mem.is_warm(p) && !mem.is_dirty(p)));
    }

    let mut exact = GasMeter::new(cost);
    assert_eq!(ec(&mut host, args, &mut mem, &mut exact), Ok(0));
    assert_eq!(
        (exact.remaining(), host.log_budget.used_bytes()),
        (0, (topics.len() + data.len()) as u64)
    );
    assert_eq!(
        [0, 1, 2, 3, 4, 5].map(|p| mem.is_warm(p)),
        [false, true, true, true, true, false]
    );
    assert!((0..6).all(|p| !mem.is_dirty(p)));
    assert_eq!(host.logs, vec![(topics, data.to_vec())]);
    assert!(host.backend().logs.is_empty());
}

#[test]
fn emit_log_valid_empty_ranges_warm_only_nonempty_pages() {
    let cases = [
        (
            [0, 0, 0, 0],
            6_030,
            0,
            [false, false, false, false],
            vec![],
            vec![],
        ),
        (
            [4096, 0, 12288, 0],
            6_030,
            0,
            [false, false, false, false],
            vec![],
            vec![],
        ),
        (
            [8192, 0, 4096, 0],
            6_030,
            0,
            [false, false, false, false],
            vec![],
            vec![],
        ),
        (
            [0, 0, 8192, 1],
            6_190,
            1,
            [false, false, true, false],
            vec![],
            b"z".to_vec(),
        ),
        (
            [4096, 4, 12288, 0],
            6_030,
            4,
            [false, true, false, false],
            vec![0, 0, 0, 0],
            vec![],
        ),
    ];
    for (args, cost, budget, expected_warm, expected_topics, expected_data) in cases {
        let mut host = make_host(false);
        let mut mem = LinearMemory::new(4 * 4096);
        mem.copy_into(4096, &[0; 4]).unwrap();
        mem.copy_into(8192, b"z").unwrap();
        mem.set_region(0, 4096, PageRegion::Null).unwrap();
        mem.set_region(4096, 4096, PageRegion::ReadOnly).unwrap();
        mem.set_region(12288, 4096, PageRegion::StorageStack)
            .unwrap();

        let mut exact = GasMeter::new(cost);
        assert_eq!(
            ec(&mut host, &args, &mut mem, &mut exact),
            Ok(0),
            "{args:?}"
        );
        assert_eq!(
            (exact.remaining(), host.log_budget.used_bytes()),
            (0, budget)
        );
        assert_eq!([0, 1, 2, 3].map(|p| mem.is_warm(p)), expected_warm);
        assert!((0..4).all(|p| !mem.is_dirty(p)));
        assert_eq!(host.logs, vec![(expected_topics, expected_data)]);
        assert!(host.backend().logs.is_empty());
    }
}

#[test]
fn emit_log_buffers_orders_rolls_back_flushes_and_discards_on_failure() {
    let mut host = make_host(false);
    let mut mem = LinearMemory::new(4096);
    let t1 = vec![1, 0, 0, 0, 2, 0, 0, 0, 0x00, 0xFF];
    let d1 = [0xDEu8, 0xAD];
    let d2 = [0xFEu8, 0x01];
    let d3 = [0xBEu8, 0xEF];
    mem.copy_into(0, &t1).unwrap();
    mem.copy_into(64, &d1).unwrap();
    mem.copy_into(96, &d2).unwrap();
    mem.copy_into(128, &d3).unwrap();
    let mut gas = GasMeter::new(1_000_000);

    assert_eq!(
        ec(&mut host, &[0, t1.len() as u64, 64, 2], &mut mem, &mut gas),
        Ok(0)
    );
    assert!(host.backend().logs.is_empty());

    let mark = host.savepoint();
    assert_eq!(ec(&mut host, &[0, 0, 96, 2], &mut mem, &mut gas), Ok(0));
    let spent_budget = host.log_budget.used_bytes();
    assert_eq!((host.logs.len(), spent_budget), (2, t1.len() as u64 + 4));

    host.rollback_to(mark);
    assert_eq!(
        (host.logs.len(), host.log_budget.used_bytes()),
        (1, spent_budget)
    );
    assert!(host.backend().logs.is_empty());

    assert_eq!(ec(&mut host, &[0, 0, 128, 2], &mut mem, &mut gas), Ok(0));
    let cs = host.take_change_set(b"ret");
    assert!(host.logs.is_empty() && host.backend().logs.is_empty());
    assert_eq!(
        cs.logs,
        vec![
            HostLogEventV1 {
                topics: t1.clone(),
                data: d1.to_vec(),
            },
            HostLogEventV1 {
                topics: Vec::new(),
                data: d3.to_vec(),
            },
        ]
    );
    host.finish_change_set(&cs);
    assert_eq!(
        host.backend().logs,
        vec![
            b"RVM-LOG 010000000200000000ff:dead".to_vec(),
            b"RVM-LOG :beef".to_vec(),
        ]
    );
    assert_eq!(host.backend().returned.as_deref(), Some(b"ret".as_slice()));

    let mut failed = make_host(false);
    assert_eq!(
        ec(
            &mut failed,
            &[0, t1.len() as u64, 64, 2],
            &mut mem,
            &mut gas
        ),
        Ok(0)
    );
    assert_eq!(failed.logs.len(), 1);
    failed.finish_vm_failure(ErrorCode::OutOfGas);
    assert!(
        failed.logs.is_empty()
            && failed.backend().logs.is_empty()
            && failed.backend().returned.is_none()
            && failed.take_change_set(b"").logs.is_empty()
    );
}
