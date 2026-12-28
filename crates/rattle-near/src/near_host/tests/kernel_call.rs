use super::*;
use ErrorCode as E;

const HDR: u64 = v1::KERNEL_CALL_REQUEST_HEADER_BYTES_V1;

fn sched() -> NearHost<MockBackend> {
    NearHost::new_scheduled(MockBackend::new(), [0x11; 32])
}

fn req_bytes(hash: [u8; 32], sel: u32, flags: u32, input_len: u32, input: &[u8]) -> Vec<u8> {
    [
        hash.as_slice(),
        &sel.to_le_bytes(),
        &flags.to_le_bytes(),
        &input_len.to_le_bytes(),
        input,
    ]
    .concat()
}

#[test]
fn kernel_call_rejects_invalid_requests_headers_pointers_and_output_at_zero_gas() {
    let mut h = sched();
    let mut m = LinearMemory::new(5 * 4096);
    let hi_flag = v1::KERNEL_CALL_FLAG_STATIC_V1 | (1 << 31);
    for (addr, buf) in [
        (4096, req_bytes([0x11; 32], 1, 0, 0, &[])),
        (4160, req_bytes([0x11; 32], 1, 2, 0, &[])),
        (4224, req_bytes([0x11; 32], 1, hi_flag, 0, &[])),
        (4288, req_bytes([0x11; 32], 1, 0, 1, &[])),
        (4352, req_bytes([0x11; 32], 1, 0, 2, b"abc")),
    ] {
        m.copy_into(addr, &buf).unwrap();
    }
    m.copy_into(8192, &[0xA5; 16]).unwrap();
    m.set_region(0, 4096, PageRegion::Null).unwrap();
    m.set_region(4096, 4096, PageRegion::ReadOnly).unwrap();
    m.set_region(12288, 4096, PageRegion::Stack).unwrap();
    m.set_region(16384, 4096, PageRegion::StorageStack).unwrap();

    let mut z = GasMeter::new(0);
    let bad: &[&[u64]] = &[
        &[4096, HDR, 8192],
        &[4096, HDR, 8192, 16, 0],
        &[4096, HDR - 1, 8192, 16],
        &[4096, HDR + MAX_CALL_ARGS_BYTES_V1 + 1, 8192, 16],
        &[4096, HDR, 8192, MAX_RETURN_BYTES_V1 + 1],
        &[4096 | (1u64 << 32), HDR, 8192, 16],
        &[0, HDR, 8192, 16],
        &[12288, HDR, 8192, 16],
        &[8180, HDR, 8192, 16],
        &[20460, HDR, 8192, 16],
        &[u64::from(u32::MAX), HDR, 8192, 16],
        &[4160, HDR, 8192, 16],
        &[4224, HDR, 8192, 16],
        &[4288, HDR, 8192, 16],
        &[4352, HDR + 3, 8192, 16],
        &[4096, HDR, 8192 | (1u64 << 32), 16],
        &[4096, HDR, 1, 0],
        &[4096, HDR, 4096, 0],
        &[4096, HDR, 12288, 0],
        &[4096, HDR, 20480, 0],
        &[4096, HDR, 0, 1],
        &[4096, HDR, 4096, 1],
        &[4096, HDR, 12288, 1],
        &[4096, HDR, 12280, 16],
        &[4096, HDR, 20472, 16],
        &[4096, HDR, u64::from(u32::MAX), 1],
    ];
    for args in bad {
        let res = h.ecall(v1::KERNEL_CALL, args, &mut m, &mut z, GasSchedule::v1());
        assert_eq!(res, Err(E::BadSyscallArgument), "{args:?}");
    }
    assert!(z.remaining() == 0 && h.take_pending_kernel_call().is_none());
    assert_eq!(m.slice(8192, 16).unwrap(), [0xA5; 16]);
    assert!((0..m.page_count()).all(|p| !m.is_warm(p) && !m.is_dirty(p)));
}

#[test]
fn kernel_call_rejects_static_capability_and_pending_before_charging() {
    let mut h = sched();
    let mut m = LinearMemory::new(3 * 4096);
    let static_req = req_bytes([0x44; 32], 9, v1::KERNEL_CALL_FLAG_STATIC_V1, 0, &[]);
    let mut_req = req_bytes([0x33; 32], 7, 0, 0, &[]);
    m.copy_into(4096, &mut_req).unwrap();
    m.copy_into(4160, &static_req).unwrap();
    m.copy_into(8192, &[0xC3; 8]).unwrap();
    m.copy_into(8256, &static_req).unwrap();
    m.set_region(0, 4096, PageRegion::Null).unwrap();
    m.set_region(4096, 4096, PageRegion::ReadOnly).unwrap();

    let mut z = GasMeter::new(0);
    let mut_call = &[4096, HDR, 8192, 8];
    h.set_static_mode(true);
    assert_eq!(
        h.ecall(v1::KERNEL_CALL, mut_call, &mut m, &mut z, GasSchedule::v1()),
        Err(E::ReadOnlyMode)
    );
    h.set_static_mode(false);
    h.push_kernel_scope([0x22; 32], KernelCapabilitiesV1::ALL, true);
    assert_eq!(
        h.ecall(v1::KERNEL_CALL, mut_call, &mut m, &mut z, GasSchedule::v1()),
        Err(E::ReadOnlyMode)
    );
    assert!(h.take_pending_kernel_call().is_none());
    assert!((0..3).all(|p| !m.is_warm(p) && !m.is_dirty(p)));

    // Static flag passes the static gate; null 0-len output queues at exact gas.
    let static_null = &[4160, HDR, 0, 0];
    assert_eq!(
        h.ecall(
            v1::KERNEL_CALL,
            static_null,
            &mut m,
            &mut z,
            GasSchedule::v1()
        ),
        Err(E::OutOfGas)
    );
    let cost = 30 + 500 + 4 * vm_gas::words32(HDR);
    let mut exact = GasMeter::new(cost);
    assert_eq!(
        h.ecall(
            v1::KERNEL_CALL,
            static_null,
            &mut m,
            &mut exact,
            GasSchedule::v1()
        ),
        Ok(0)
    );
    assert_eq!((cost, exact.remaining()), (538, 0));
    assert!((0..3).all(|p| m.is_warm(p) == (p == 1) && !m.is_dirty(p)));

    // Pending dispatch traps InternalError at zero gas without disturbing state.
    let p2_call = &[8256, HDR, 8192, 8];
    assert_eq!(
        h.ecall(v1::KERNEL_CALL, p2_call, &mut m, &mut z, GasSchedule::v1()),
        Err(E::InternalError)
    );
    assert!(z.remaining() == 0 && !m.is_warm(2) && !m.is_dirty(2));
    assert_eq!(m.slice(8192, 8).unwrap(), [0xC3; 8]);
    let q = h.take_pending_kernel_call().unwrap();
    assert_eq!((q.kernel_hash, q.input), ([0x44; 32], Vec::new()));
    assert_eq!(
        (q.selector, q.static_call, q.out_ptr, q.out_len),
        (9, true, 0, 0)
    );
    assert!(h.take_pending_kernel_call().is_none());

    assert!(h.pop_kernel_scope());
    h.set_capabilities(KernelCapabilitiesV1::ALL.without(KernelCapabilitiesV1::KERNEL_CALL));
    let cap = h.ecall(v1::KERNEL_CALL, p2_call, &mut m, &mut z, GasSchedule::v1());
    assert_eq!(cap, Err(E::UnsupportedHostOperation));
    assert!(z.remaining() == 0 && !m.is_warm(2) && !m.is_dirty(2));
    assert!(h.take_pending_kernel_call().is_none() && m.slice(8192, 8).unwrap() == [0xC3; 8]);
}

#[test]
fn kernel_call_cross_page_exact_gas_oog_isolation_and_queued_fields() {
    let mut h = sched();
    let mut m = LinearMemory::new(6 * 4096);
    let hash: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7) ^ 0x5A);
    let (sel, payload) = (0x1234_5678, b"0123456789abcdefghijk");
    let req = req_bytes(hash, sel, 0, payload.len() as u32, payload);
    let (req_len, out_len) = (req.len() as u64, 33u64);
    assert_eq!(req_len, 65);
    m.copy_into(8191, &req).unwrap();
    m.copy_into(16380, &[0xEE; 33]).unwrap();
    m.set_region(0, 4096, PageRegion::Null).unwrap();
    m.set_region(4096, 8192, PageRegion::ReadOnly).unwrap();
    m.set_region(12288, 8192, PageRegion::StorageStack).unwrap();

    let args = &[8191, req_len, 16380, out_len];
    let cost = 30 + 500 + 4 * vm_gas::words32(req_len) + 4 * vm_gas::words32(out_len);
    assert_eq!(cost, 550);
    for avail in [0, cost - 1] {
        let mut s = GasMeter::new(avail);
        assert_eq!(
            h.ecall(v1::KERNEL_CALL, args, &mut m, &mut s, GasSchedule::v1()),
            Err(E::OutOfGas)
        );
        assert!(s.remaining() == avail && h.take_pending_kernel_call().is_none());
        assert_eq!(m.slice(16380, 33).unwrap(), [0xEE; 33]);
        assert!((0..6).all(|p| !m.is_warm(p) && !m.is_dirty(p)));
    }

    let mut exact = GasMeter::new(cost);
    assert_eq!(
        h.ecall(v1::KERNEL_CALL, args, &mut m, &mut exact, GasSchedule::v1()),
        Ok(0)
    );
    assert_eq!(exact.remaining(), 0);
    assert!((0..6).all(|p| m.is_warm(p) == (1..=2).contains(&p) && !m.is_dirty(p)));
    assert_eq!(m.slice(16380, 33).unwrap(), [0xEE; 33]);
    let q = h.take_pending_kernel_call().unwrap();
    assert_eq!((q.kernel_hash, q.input), (hash, payload.to_vec()));
    assert_eq!(
        (q.selector, q.static_call, q.out_ptr, q.out_len),
        (sel, false, 16380, out_len)
    );
    assert!(h.take_pending_kernel_call().is_none());
}
