//! Full-width `U256`/`I256` lowered MIR/`.rvm` Morpho Vault V2
//! `allocation::allocate` and `allocation::deallocate` integration test.
//!
//! # What this test exercises
//!
//! - Constructs a deterministic MIR program (`rattle_mir_lower::mir`) implementing
//!   `rattle_morpho_v2::allocation::{allocate, deallocate}` over the exact
//!   `rattle-morpho-v2` storage keys (`storage_codec::{scalar_key, map_key}`)
//!   and value encodings:
//!   - `adapter::is_adapter` (`map_key("adapter", "is_adapter", &adapter)`)
//!   - `adapter::adapter_registry` (`scalar_key("adapter", "adapter_registry")`)
//!   - `caps::allocation` (`map_key("caps", "allocation", &id)`)
//!   - `caps::absolute_cap` (`map_key("caps", "absolute_cap", &id)`)
//!   - `caps::relative_cap` (`map_key("caps", "relative_cap", &id)`)
//!   - `caps::first_total_assets` (`scalar_key("caps", "first_total_assets")`)
//! - Lowers both the adapter-registry check (`h_registry_check`) and the mock
//!   market adapter dispatch (`h_mock_adapter_dispatch`) into Rattle MIR bytecode
//!   inside the validated `.rvm` container, so every allocation/deallocation path
//!   executes lowered bytecode end-to-end (never native `allocation::allocate` /
//!   `deallocate` on the execution path; the Rust reference serves only as oracle).
//! - Dynamically constructs Morpho `map_key` buffers in guest `WithStorage`
//!   memory for arbitrary 20-byte adapter addresses and 32-byte cap IDs
//!   (including duplicate IDs, multi-ID batches, empty ID lists, and `[0u8; 32]`).
//! - Uses direct host-ABI syscalls (`rattle_storage_read` ID 3,
//!   `rattle_storage_write` ID 4, `report` -> `EMIT_LOG` ID 6, and
//!   `rattle_muldiv256` ID 11 for 512-bit intermediate `mul_div_down` relative
//!   cap bounds) with zero bytecode patching, validated by both
//!   `vm_interp::validate_bytecode` and `vm_interp::validate_bytecode_manifest_free`.
//! - Executes through `vm_interp::Interpreter` + `NearHost` + deterministic
//!   `NearHostBackend` + staged host `MemoryAssetPort` & adapter-custody port
//!   rollback, verifying byte-for-byte Morpho storage parity against
//!   `rattle_morpho_v2::{allocation, caps, adapter, ports, mock_adapter, storage_codec, u256}`.
//! - Measures and pins deterministic cold vs warm VM gas via `GasMeter`
//!   (warmed via read-only `c_warmup_view` on the same `NearHost`), verifying
//!   `warm < cold` and exact `gas-v1` cold/warm storage deltas.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition, UnaryOp,
};
use rattle_morpho_v2::adapter;
use rattle_morpho_v2::allocation;
use rattle_morpho_v2::caps;
use rattle_morpho_v2::mock_adapter::{MockAdapterPort, MockAdapterRegistry};
use rattle_morpho_v2::ports::{AssetPort, MemoryAssetPort};
use rattle_morpho_v2::storage_codec::{map_key, scalar_key, MemoryStorage, VaultStorage};
use rattle_morpho_v2::types::{Address, Bytes32, VaultError};
use rattle_morpho_v2::u256::{I256, U256};
use rattle_near::abi_wire::{canonical_bytecode_hash, copy_return_bytes_from_guest};
use rattle_near::near_host::{compute_mul_div_u256, encode_log_frame, NearHost, NearHostBackend};
use rattle_near::storage_keys::guest_storage_key;
use vm_exec_core::ExitReason;
use vm_gas::{words32, GasSchedule};
use vm_interp::abi::HostCode;
use vm_interp::{Interpreter, RunError, DEFAULT_MEMORY_SIZE_BYTES_V1};
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_VIEW_V1};
use vm_spec::limits::ResourceLimits;
use vm_spec::opcodes::Opcode;
use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;
use vm_types::{AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_VERSION_V1};

const VAULT_ADDR: Address = [0x10; 20];
const ADAPTER_A: Address = [0xA1; 20];
const ADAPTER_B: Address = [0xA2; 20];
const ADAPTER_UNLISTED: Address = [0xA9; 20];
const ADAPTER_UNCONFIGURED: Address = [0xAA; 20];
const REGISTRY_ADDR: Address = [0xEE; 20];
const ALLOCATOR_ADDR: Address = [0x21; 20];
const SENTINEL_ADDR: Address = [0x22; 20];
const ZERO_ADDR: Address = [0x00; 20];

const ID_0: Bytes32 = [0x11; 32];
const ID_1: Bytes32 = [0x22; 32];
const ID_2: Bytes32 = [0x33; 32];
const ID_ZERO: Bytes32 = [0x00; 32];

const ASSET_DECIMALS: u8 = 6;
const INITIAL_NOW: u64 = 1_700_000_000;
const VM_GAS_BUDGET: Gas = 6_000_000;

const MAX_RETURNED_IDS: usize = 4;
const CALL_INPUT_LEN: u64 = 52; // 20B adapter + 32B BE assets
const ADAPTER_RES_HEADER_BYTES: u64 = 40; // 1B neg + 1B count + 6B pad + 32B BE delta_mag
const ADAPTER_RES_MAX_BYTES: u64 = ADAPTER_RES_HEADER_BYTES + (MAX_RETURNED_IDS as u64) * 32; // 168
const MCALL_RECORD_BYTES: u64 = 48; // 8B call_count LE + 1B is_deallocate + 7B pad + 32B BE assets

// Test-only storage prefixes for the lowered MIR mock adapter and mock registry.
// Disjoint from Morpho's `b"mv2\x01"` namespace so vault state compares byte-for-byte
// against `rattle_morpho_v2`'s `MemoryStorage`.
const MOCK_REG_PREFIX: &[u8] = b"mreg\x01";
const MOCK_ADAPTER_PREFIX: &[u8] = b"madp\x01";
const MOCK_CALL_PREFIX: &[u8] = b"mcall\x01";

const FN_ALLOCATE_IDX: u32 = 0;
const FN_DEALLOCATE_IDX: u32 = 1;
const FN_WARMUP_VIEW_IDX: u32 = 2;

const SEL_ALLOCATE: u32 = 0x2010;
const SEL_DEALLOCATE: u32 = 0x2011;
const SEL_WARMUP_VIEW: u32 = 0x2012;

const ID_FN_ALLOCATE: u64 = 1;
const ID_FN_DEALLOCATE: u64 = 2;
const ID_FN_WARMUP_VIEW: u64 = 3;
const ID_FN_EXEC_ALLOCATION: u64 = 10;
const ID_FN_REQUIRE_ADAPTER: u64 = 11;
const ID_FN_REGISTRY_CHECK: u64 = 12;
const ID_FN_MOCK_ADAPTER_DISPATCH: u64 = 13;
const ID_FN_COPY_BYTES: u64 = 14;
const ID_FN_SWAP_U256: u64 = 15;
const ID_FN_U256_IS_ZERO: u64 = 16;
const ID_FN_U256_LT: u64 = 17;
const ID_FN_U256_ADD_CHECKED: u64 = 18;
const ID_FN_U256_SUB_CHECKED: u64 = 19;
const ID_FN_U256_ADD_SIGNED: u64 = 20;
const ID_FN_MULDIV256: u64 = 21;
const ID_FN_READ_BOOL: u64 = 22;
const ID_FN_READ_ADDR20_NONZERO: u64 = 23;
const ID_FN_READ_U256: u64 = 24;
const ID_FN_WRITE_U256: u64 = 25;

const ID_TYPE_U256_SLOT: u64 = 100;
const ID_TYPE_MULDIV_INPUT: u64 = 101;
const ID_TYPE_ADDR20: u64 = 102;
const ID_TYPE_KEY_BUF: u64 = 103;
const ID_TYPE_ADAPTER_RES: u64 = 104;
const ID_TYPE_MCALL_REC: u64 = 105;
const ID_TYPE_ALLOC_WS: u64 = 106;

const ID_TYPE_STATIC_IS_ADAPTER_PFX: u64 = 110;
const ID_TYPE_STATIC_REGISTRY_KEY: u64 = 111;
const ID_TYPE_STATIC_FIRST_TA_KEY: u64 = 112;
const ID_TYPE_STATIC_ALLOC_PFX: u64 = 113;
const ID_TYPE_STATIC_ABS_CAP_PFX: u64 = 114;
const ID_TYPE_STATIC_REL_CAP_PFX: u64 = 115;
const ID_TYPE_STATIC_MREG_PFX: u64 = 116;
const ID_TYPE_STATIC_MADP_PFX: u64 = 117;
const ID_TYPE_STATIC_MCALL_PFX: u64 = 118;

const ID_STATIC_IS_ADAPTER_PFX: u64 = 210;
const ID_STATIC_REGISTRY_KEY: u64 = 211;
const ID_STATIC_FIRST_TA_KEY: u64 = 212;
const ID_STATIC_ALLOC_PFX: u64 = 213;
const ID_STATIC_ABS_CAP_PFX: u64 = 214;
const ID_STATIC_REL_CAP_PFX: u64 = 215;
const ID_STATIC_MREG_PFX: u64 = 216;
const ID_STATIC_MADP_PFX: u64 = 217;
const ID_STATIC_MCALL_PFX: u64 = 218;

// Workspace U256Slot field indices inside `AllocWorkspace` (8 x 32B = 256B).
const WS_DELTA_MAG: u32 = 0;
const WS_CURRENT: u32 = 1;
const WS_NEXT: u32 = 2;
const WS_ABS_CAP: u32 = 3;
const WS_REL_CAP: u32 = 4;
const WS_FIRST_TA: u32 = 5;
const WS_WAD: u32 = 6;
const WS_MAX_REL: u32 = 7;

// Exact deterministic `.rvm` size and `gas-v1` measurements for this lowered
// full-width U256/I256 Morpho allocation slice (19 functions; direct SYSCALL
// 3/4/6/11 bindings with zero bytecode patching).
const EXPECTED_MULDIV256_SYSCALL_GAS: Gas = 30 + 5_000 + 3 * 8; // 5_054
const PINNED_RVM_BYTES: usize = 16_248;
const PINNED_CODE_BYTES: usize = 8_934;
const PINNED_WARMUP_VIEW_GAS: Gas = 590_172;
const PINNED_ALLOCATE_COLD_GAS: Gas = 796_528;
const PINNED_ALLOCATE_WARM_GAS: Gas = 506_048;
const PINNED_ALLOCATE_DELTA_GAS: Gas = 290_480;
const PINNED_DEALLOCATE_COLD_GAS: Gas = 433_571;
const PINNED_DEALLOCATE_WARM_GAS: Gas = 312_535;
const PINNED_DEALLOCATE_DELTA_GAS: Gas = 121_036;

/// Construct a `U256` from four big-endian 64-bit limbs `[msw, .., lsw]`.
const fn u256_from_be_limbs(limbs: [u64; 4]) -> U256 {
    let b0 = limbs[0].to_be_bytes();
    let b1 = limbs[1].to_be_bytes();
    let b2 = limbs[2].to_be_bytes();
    let b3 = limbs[3].to_be_bytes();
    U256::from_be_bytes([
        b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7], b1[0], b1[1], b1[2], b1[3], b1[4],
        b1[5], b1[6], b1[7], b2[0], b2[1], b2[2], b2[3], b2[4], b2[5], b2[6], b2[7], b3[0], b3[1],
        b3[2], b3[3], b3[4], b3[5], b3[6], b3[7],
    ])
}

// Full-width U256/I256 vectors exceeding u64::MAX with cross-limb carry/borrow
// and non-zero remainder floor rounding on relative cap (`WAD / 3`).
const INITIAL_FIRST_TOTAL_ASSETS: U256 = u256_from_be_limbs([0, 0, 20, 0x0000_0000_0000_0007]);
const ID0_ABS_CAP: U256 = u256_from_be_limbs([0, 0, 15, 0x0000_0000_0000_0000]);
const ID1_ABS_CAP: U256 = u256_from_be_limbs([0, 0, 18, 0x0000_0000_0000_0000]);
const INITIAL_ID0_ALLOC: U256 = u256_from_be_limbs([0, 0, 2, 0xFFFF_FFFF_FFFF_F000]);
const INITIAL_ID1_ALLOC: U256 = u256_from_be_limbs([0, 0, 3, 0x0000_0000_0001_0000]);
const ALLOCATE_ASSETS: U256 = u256_from_be_limbs([0, 0, 1, 0x0000_0000_0002_3456]);
const DEALLOCATE_ASSETS: U256 = u256_from_be_limbs([0, 0, 1, 0x0000_0000_0005_0000]);
const INITIAL_VAULT_IDLE_ASSETS: U256 = u256_from_be_limbs([0, 0, 10, 0x0000_0000_0000_0000]);
const INITIAL_ADAPTER_A_ASSETS: U256 = u256_from_be_limbs([0, 0, 5, 0x0000_0000_0000_0000]);
const INITIAL_ADAPTER_A_ALLOWANCE: U256 = u256_from_be_limbs([0, 0, 4, 0x0000_0000_0000_0000]);

#[derive(Default, Clone, PartialEq, Eq, Debug)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    logs: Vec<Vec<u8>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
    muldiv_calls: u32,
    fail_storage_writes: bool,
}

struct TestNearBackend {
    kv: Rc<RefCell<KvState>>,
}

impl TestNearBackend {
    fn new(kv: Rc<RefCell<KvState>>) -> Self {
        Self { kv }
    }
}

impl NearHostBackend for TestNearBackend {
    fn input(&mut self, _max_len: u64) -> Result<Vec<u8>, HostCode> {
        Err(HostCode::UnsupportedOperation)
    }

    fn prepaid_gas(&mut self) -> Result<Gas, HostCode> {
        Ok(300_000_000_000_000)
    }

    fn storage_read(&mut self, key: &[u8], max_len: u64) -> Result<Option<Vec<u8>>, ErrorCode> {
        let state = self.kv.borrow();
        match state.entries.get(key) {
            None => Ok(None),
            Some(value) => {
                if value.len() as u64 > max_len {
                    return Err(ErrorCode::StorageFault);
                }
                Ok(Some(value.clone()))
            }
        }
    }

    fn storage_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), ErrorCode> {
        let mut state = self.kv.borrow_mut();
        if state.fail_storage_writes {
            return Err(ErrorCode::StorageFault);
        }
        state.entries.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn storage_remove(&mut self, key: &[u8]) -> Result<(), ErrorCode> {
        self.kv.borrow_mut().entries.remove(key);
        Ok(())
    }

    fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
        Ok(ReadContextV1 {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: AccountIdV1::from_bytes(b"allocator.near").expect("allocator"),
            signer_account_id: AccountIdV1::from_bytes(b"allocator.near").expect("signer"),
            attached_deposit: 0,
            block_height: 1,
            block_timestamp: INITIAL_NOW,
            block_index: 1,
            epoch_height: 1,
            random_seed: [0u8; 32],
            current_account_id: AccountIdV1::from_bytes(b"vault.near").expect("vault"),
            storage_usage: 0,
            account_balance: 0,
        })
    }

    fn mul_div_u256(
        &mut self,
        a: &[u8; 32],
        y: &[u8; 32],
        d: &[u8; 32],
        round_up: bool,
    ) -> Result<([u8; 32], u8), HostCode> {
        self.kv.borrow_mut().muldiv_calls += 1;
        let a_u = U256::from_be_bytes(*a);
        let y_u = U256::from_be_bytes(*y);
        let d_u = U256::from_be_bytes(*d);
        let morpho_res = if round_up {
            a_u.mul_div_up(y_u, d_u)
        } else {
            a_u.mul_div_down(y_u, d_u)
        };
        let result = match morpho_res {
            Ok(q) => (q.to_be_bytes(), 0),
            Err(VaultError::DivisionByZero) => ([0u8; 32], 1),
            Err(VaultError::ArithmeticOverflow) => ([0u8; 32], 2),
            Err(_) => return Err(HostCode::UnsupportedOperation),
        };
        assert_eq!(
            compute_mul_div_u256(a, y, d, round_up),
            Ok(result),
            "rattle_morpho_v2::u256::U256 and near_host::compute_mul_div_u256 must agree"
        );
        Ok(result)
    }

    fn log_utf8(&mut self, bytes: &[u8]) {
        self.kv.borrow_mut().logs.push(bytes.to_vec());
    }

    fn value_return(&mut self, bytes: &[u8]) {
        self.kv.borrow_mut().returned = Some(bytes.to_vec());
    }

    fn fail_utf8(&mut self, bytes: &[u8]) -> ErrorCode {
        self.kv.borrow_mut().failure = Some(bytes.to_vec());
        ErrorCode::HostError
    }
}

/// View over one program's guest storage namespace (`0x01 || program_id || key`)
/// implementing `rattle_morpho_v2::storage_codec::VaultStorage`.
struct NamespacedKvView {
    kv: Rc<RefCell<KvState>>,
    program_id: [u8; 32],
}

impl NamespacedKvView {
    fn new(kv: Rc<RefCell<KvState>>, program_id: [u8; 32]) -> Self {
        Self { kv, program_id }
    }

    /// Extract all Morpho Vault V2 keys (`b"mv2\x01..."`) under this program's
    /// namespace into a `MemoryStorage` for exact byte-for-byte oracle parity.
    fn morpho_snapshot(&self) -> MemoryStorage {
        let mut out = MemoryStorage::new();
        let mut prefix = Vec::with_capacity(1 + 32 + 4);
        prefix.push(0x01);
        prefix.extend_from_slice(&self.program_id);
        prefix.extend_from_slice(b"mv2\x01");
        let kv = self.kv.borrow();
        for (full_key, val) in &kv.entries {
            if full_key.starts_with(&prefix) {
                out.put(&full_key[33..], val);
            }
        }
        out
    }
}

impl VaultStorage for NamespacedKvView {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let prefixed = guest_storage_key(&self.program_id, key);
        self.kv.borrow().entries.get(&prefixed).cloned()
    }

    fn put(&mut self, key: &[u8], value: &[u8]) {
        let prefixed = guest_storage_key(&self.program_id, key);
        self.kv
            .borrow_mut()
            .entries
            .insert(prefixed, value.to_vec());
    }

    fn del(&mut self, key: &[u8]) {
        let prefixed = guest_storage_key(&self.program_id, key);
        self.kv.borrow_mut().entries.remove(&prefixed);
    }
}

/// Host-side port bundle holding ERC-20 asset custody (`MemoryAssetPort`) and a
/// deterministic host adapter custody mirror (recorded only on committed VM
/// execution and rolled back atomically on any failure).
#[derive(Clone, PartialEq, Eq, Debug)]
struct HostAllocationPorts {
    asset: MemoryAssetPort,
    adapter_calls: BTreeMap<Address, u64>,
    last_settlement: Option<(Address, bool, U256, I256, Vec<Bytes32>)>,
}

impl HostAllocationPorts {
    fn new(asset: MemoryAssetPort) -> Self {
        Self {
            asset,
            adapter_calls: BTreeMap::new(),
            last_settlement: None,
        }
    }

    fn record_settlement(
        &mut self,
        adapter_addr: Address,
        is_deallocate: bool,
        assets: U256,
        change: I256,
        ids: Vec<Bytes32>,
    ) {
        let count = self.adapter_calls.entry(adapter_addr).or_insert(0);
        *count = count.saturating_add(1);
        self.last_settlement = Some((adapter_addr, is_deallocate, assets, change, ids));
    }
}

// ============================================================================
// Wire codecs for the lowered MIR mock registry, mock adapter, and entry ABI
// ============================================================================

fn mock_registry_key(registry: Address, adapter_addr: Address) -> Vec<u8> {
    let mut k = Vec::with_capacity(MOCK_REG_PREFIX.len() + 40);
    k.extend_from_slice(MOCK_REG_PREFIX);
    k.extend_from_slice(&registry);
    k.extend_from_slice(&adapter_addr);
    k
}

fn mock_adapter_config_key(adapter_addr: Address) -> Vec<u8> {
    let mut k = Vec::with_capacity(MOCK_ADAPTER_PREFIX.len() + 20);
    k.extend_from_slice(MOCK_ADAPTER_PREFIX);
    k.extend_from_slice(&adapter_addr);
    k
}

fn mock_adapter_call_key(adapter_addr: Address) -> Vec<u8> {
    let mut k = Vec::with_capacity(MOCK_CALL_PREFIX.len() + 20);
    k.extend_from_slice(MOCK_CALL_PREFIX);
    k.extend_from_slice(&adapter_addr);
    k
}

fn set_vm_registry_member<S: VaultStorage>(
    storage: &mut S,
    registry: Address,
    adapter_addr: Address,
    registered: bool,
) {
    let key = mock_registry_key(registry, adapter_addr);
    if registered {
        storage.put(&key, &[1]);
    } else {
        storage.del(&key);
    }
}

fn encode_adapter_config_raw(delta_neg: u8, delta_mag: U256, ids: &[Bytes32]) -> Vec<u8> {
    assert!(ids.len() <= MAX_RETURNED_IDS);
    let mut buf = Vec::with_capacity(ADAPTER_RES_HEADER_BYTES as usize + ids.len() * 32);
    buf.push(delta_neg);
    buf.push(ids.len() as u8);
    buf.extend_from_slice(&[0u8; 6]);
    buf.extend_from_slice(&delta_mag.to_be_bytes());
    for id in ids {
        buf.extend_from_slice(id);
    }
    buf
}

fn configure_vm_adapter<S: VaultStorage>(
    storage: &mut S,
    adapter_addr: Address,
    ids: &[Bytes32],
    change: I256,
) {
    let raw = encode_adapter_config_raw(u8::from(change.is_negative()), change.magnitude(), ids);
    storage.put(&mock_adapter_config_key(adapter_addr), &raw);
}

fn seed_vm_adapter_call_zero<S: VaultStorage>(storage: &mut S, adapter_addr: Address) {
    storage.put(
        &mock_adapter_call_key(adapter_addr),
        &[0u8; MCALL_RECORD_BYTES as usize],
    );
}

fn read_vm_adapter_call<S: VaultStorage>(
    storage: &S,
    adapter_addr: Address,
) -> Option<(u64, bool, U256)> {
    let raw = storage.get(&mock_adapter_call_key(adapter_addr))?;
    assert_eq!(raw.len(), MCALL_RECORD_BYTES as usize);
    let count = u64::from_le_bytes(raw[0..8].try_into().expect("u64"));
    let is_dealloc = raw[8] != 0;
    let assets = U256::from_be_bytes(raw[16..48].try_into().expect("u256"));
    Some((count, is_dealloc, assets))
}

fn encode_call_input(adapter_addr: Address, assets: U256) -> [u8; CALL_INPUT_LEN as usize] {
    let mut buf = [0u8; CALL_INPUT_LEN as usize];
    buf[0..20].copy_from_slice(&adapter_addr);
    buf[20..52].copy_from_slice(&assets.to_be_bytes());
    buf
}

fn decode_allocation_return(bytes: &[u8]) -> Result<(I256, Vec<Bytes32>), ErrorCode> {
    if bytes.len() < ADAPTER_RES_HEADER_BYTES as usize {
        return Err(ErrorCode::BadLayout);
    }
    let neg_byte = bytes[0];
    if neg_byte > 1 {
        return Err(ErrorCode::BadLayout);
    }
    let id_count = bytes[1] as usize;
    if id_count > MAX_RETURNED_IDS
        || bytes.len() != ADAPTER_RES_HEADER_BYTES as usize + id_count * 32
    {
        return Err(ErrorCode::BadLayout);
    }
    let mag_raw: [u8; 32] = bytes[8..40].try_into().map_err(|_| ErrorCode::BadLayout)?;
    let mag = U256::from_be_bytes(mag_raw);
    // Canonical `-0` invariant enforced in guest bytecode: if mag == 0, neg must be 0.
    if mag.is_zero() && neg_byte != 0 {
        return Err(ErrorCode::BadLayout);
    }
    let change = I256::from_parts(neg_byte == 1, mag);
    let mut ids = Vec::with_capacity(id_count);
    for idx in 0..id_count {
        let start = ADAPTER_RES_HEADER_BYTES as usize + idx * 32;
        let id: Bytes32 = bytes[start..start + 32]
            .try_into()
            .map_err(|_| ErrorCode::BadLayout)?;
        ids.push(id);
    }
    Ok((change, ids))
}

/// Exact `storage_codec::map_key` prefix before the fixed-size key payload.
fn map_key_prefix(module: &str, name: &str, key_len: usize) -> Vec<u8> {
    let dummy = vec![0xA5u8; key_len];
    let full = map_key(module, name, &dummy);
    let prefix_len = full.len() - key_len;
    assert_eq!(&full[prefix_len..], dummy.as_slice());
    full[..prefix_len].to_vec()
}

// ============================================================================
// Compact MIR construction helpers
// ============================================================================

fn bytes_static_decls(
    type_id: u64,
    static_id: u64,
    name: &str,
    bytes: &[u8],
) -> (Declaration, Declaration) {
    let ty_decl = Declaration {
        id: type_id,
        name: format!("KeyTy_{name}"),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U8); bytes.len()]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let fields = bytes
        .iter()
        .map(|&b| Constant::Scalar(Ty::Int(IntTy::U8), u128::from(b)))
        .collect();
    let static_decl = Declaration {
        id: static_id,
        name: name.to_string(),
        kind: DeclarationKind::Static(Static {
            id: static_id,
            name: name.to_string(),
            terms: vec![Term::Named(type_id, Vec::new())],
            ty: Ty::Term(0),
            initial: Constant::Aggregate(Ty::Term(0), 0, fields),
            writable: false,
        }),
    };
    (ty_decl, static_decl)
}

fn place_field(ptr_local: u32, term_idx: u32, field: u32) -> Place {
    Place {
        pointer: Operand::Copy(ptr_local),
        ty: Ty::Term(term_idx),
        projections: vec![Projection::Field(0, field)],
    }
}

fn place_u8_at(ptr_local: u32, offset: Operand) -> Place {
    Place {
        pointer: Operand::Copy(ptr_local),
        ty: Ty::Int(IntTy::U8),
        projections: vec![Projection::Further(offset)],
    }
}

fn raw_ptr_from_u32_stmt(dst_ref_local: u32, src_u32_local: u32) -> Statement {
    Statement::Assign(
        dst_ref_local,
        Rvalue::AddressOf(Place {
            pointer: Operand::Constant(Ty::RawPointer, 0),
            ty: Ty::Int(IntTy::U8),
            projections: vec![Projection::Further(Operand::Copy(src_u32_local))],
        }),
    )
}

fn abort_if(cond_local: u32) -> Statement {
    Statement::Cond(
        Operand::Copy(cond_local),
        vec![Statement::Abort(AbortKind::UserAbort)],
        Vec::new(),
    )
}

fn call_fn(dst: u32, fn_id: u64, args: Vec<Operand>) -> Statement {
    Statement::Call(dst, FunctionRef::Function(fn_id, Vec::new()), args)
}

/// Emit `dst_buf = prefix_static || part_ptr[0..part_len]`.
#[allow(clippy::too_many_arguments)]
fn build_key2_stmts(
    prefix_static_id: u64,
    prefix_len: u64,
    part_ptr_local: u32,
    part_len: u64,
    key_buf_local: u32,
    tmp_pfx_local: u32,
    tmp_dst_local: u32,
    unit_local: u32,
) -> Vec<Statement> {
    vec![
        Statement::Assign(tmp_pfx_local, Rvalue::StaticPointer(prefix_static_id)),
        call_fn(
            unit_local,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(tmp_pfx_local),
                Operand::Copy(key_buf_local),
                Operand::Constant(Ty::Int(IntTy::U32), prefix_len),
            ],
        ),
        Statement::Assign(
            tmp_dst_local,
            Rvalue::AddressOf(place_u8_at(
                key_buf_local,
                Operand::Constant(Ty::Int(IntTy::U32), prefix_len),
            )),
        ),
        call_fn(
            unit_local,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(part_ptr_local),
                Operand::Copy(tmp_dst_local),
                Operand::Constant(Ty::Int(IntTy::U32), part_len),
            ],
        ),
    ]
}

// ============================================================================
// Lowered MIR functions
// ============================================================================

/// `fn h_copy_bytes(src: RawPointer, dst: RawPointer, len: u32) -> ()`
fn build_copy_bytes_helper() -> Function {
    // Params: 0 = src, 1 = dst, 2 = len
    // Vars: 3 = i (u32), 4 = done (bool), 5 = byte (u8)
    let body = vec![
        Statement::Assign(
            3,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                4,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Copy(2),
                ),
            ),
            Statement::Cond(Operand::Copy(4), vec![Statement::Exit(1)], Vec::new()),
            Statement::Assign(5, Rvalue::Load(place_u8_at(0, Operand::Copy(3)))),
            Statement::Store(place_u8_at(1, Operand::Copy(3)), Operand::Copy(5)),
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(3),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
        ])]),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

    Function {
        id: ID_FN_COPY_BYTES,
        name: "h_copy_bytes".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::RawPointer, Ty::RawPointer, Ty::Int(IntTy::U32)],
        result: Ty::Unit,
        variables: vec![Ty::Int(IntTy::U32), Ty::Bool, Ty::Int(IntTy::U8)],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_swap_u256(src: RawPointer, dst: RawPointer) -> ()`
fn build_swap_u256_helper() -> Function {
    let mut body = Vec::with_capacity(13);
    for i in 0..4u32 {
        body.push(Statement::Assign(2 + i, Rvalue::Load(place_field(0, 0, i))));
    }
    for i in 0..4u32 {
        body.push(Statement::Assign(
            6 + i,
            Rvalue::Unary(
                UnaryOp::SwapBytes,
                Ty::Int(IntTy::U64),
                Operand::Copy(2 + i),
            ),
        ));
    }
    for i in 0..4u32 {
        body.push(Statement::Store(place_field(1, 0, i), Operand::Copy(6 + i)));
    }
    body.push(Statement::Return(Operand::Constant(Ty::Unit, 0)));

    Function {
        id: ID_FN_SWAP_U256,
        name: "h_swap_u256".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::RawPointer],
        result: Ty::Unit,
        variables: vec![Ty::Int(IntTy::U64); 8],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_u256_is_zero(a: RawPointer) -> bool`
fn build_u256_is_zero_helper() -> Function {
    let body = vec![
        Statement::Assign(1, Rvalue::Load(place_field(0, 0, 0))),
        Statement::Assign(2, Rvalue::Load(place_field(0, 0, 1))),
        Statement::Assign(3, Rvalue::Load(place_field(0, 0, 2))),
        Statement::Assign(4, Rvalue::Load(place_field(0, 0, 3))),
        Statement::Assign(
            1,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(1),
                Operand::Copy(2),
            ),
        ),
        Statement::Assign(
            3,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Copy(4),
            ),
        ),
        Statement::Assign(
            1,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(1),
                Operand::Copy(3),
            ),
        ),
        Statement::Assign(
            5,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Return(Operand::Copy(5)),
    ];

    Function {
        id: ID_FN_U256_IS_ZERO,
        name: "h_u256_is_zero".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer],
        result: Ty::Bool,
        variables: vec![
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Bool,
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_u256_lt(a: RawPointer, b: RawPointer) -> bool`
fn build_u256_lt_helper() -> Function {
    let mut body = Vec::new();
    for limb in 0..3u32 {
        body.push(Statement::Assign(2, Rvalue::Load(place_field(0, 0, limb))));
        body.push(Statement::Assign(3, Rvalue::Load(place_field(1, 0, limb))));
        body.push(Statement::Assign(
            4,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(2),
                Operand::Copy(3),
            ),
        ));
        body.push(Statement::Cond(
            Operand::Copy(4),
            vec![
                Statement::Assign(
                    5,
                    Rvalue::Binary(
                        BinaryOp::Lt,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(2),
                        Operand::Copy(3),
                    ),
                ),
                Statement::Return(Operand::Copy(5)),
            ],
            Vec::new(),
        ));
    }
    body.push(Statement::Assign(2, Rvalue::Load(place_field(0, 0, 3))));
    body.push(Statement::Assign(3, Rvalue::Load(place_field(1, 0, 3))));
    body.push(Statement::Assign(
        5,
        Rvalue::Binary(
            BinaryOp::Lt,
            Ty::Int(IntTy::U64),
            Operand::Copy(2),
            Operand::Copy(3),
        ),
    ));
    body.push(Statement::Return(Operand::Copy(5)));

    Function {
        id: ID_FN_U256_LT,
        name: "h_u256_lt".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::RawPointer],
        result: Ty::Bool,
        variables: vec![Ty::Int(IntTy::U64), Ty::Int(IntTy::U64), Ty::Bool, Ty::Bool],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_u256_add_checked(a: RawPointer, b: RawPointer, out: RawPointer) -> ()`
/// Traps with `ErrorCode::Overflow` (207) on 256-bit carry-out.
fn build_u256_add_checked_helper() -> Function {
    // Params: 0 = a, 1 = b, 2 = out
    // Vars: 3..=6 = a0..a3, 7..=10 = b0..b3, 11..=14 = s0..s3,
    //       15 = carry (u64), 16 = tmp (u64), 17 = c1_b (bool), 18 = c2_b (bool),
    //       19 = c1 (u64), 20 = c2 (u64), 21 = ovf (bool), 22 = trap_tmp (u64)
    let mut body = Vec::new();
    for i in 0..4u32 {
        body.push(Statement::Assign(3 + i, Rvalue::Load(place_field(0, 0, i))));
        body.push(Statement::Assign(7 + i, Rvalue::Load(place_field(1, 0, i))));
    }
    // Limb 3 (LSW): s3 = a3 +% b3; carry = (s3 < a3) as u64
    body.extend([
        Statement::Assign(
            14,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Copy(10),
            ),
        ),
        Statement::Assign(
            17,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(14),
                Operand::Copy(6),
            ),
        ),
        Statement::Assign(
            15,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(17)),
        ),
    ]);
    // Limbs 2 and 1: tmp = ai +% bi; si = tmp +% carry; carry = (tmp < ai) | (si < tmp)
    for (a_loc, b_loc, s_loc) in [(5u32, 9u32, 13u32), (4, 8, 12)] {
        body.extend([
            Statement::Assign(
                16,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Wrapping),
                    Ty::Int(IntTy::U64),
                    Operand::Copy(a_loc),
                    Operand::Copy(b_loc),
                ),
            ),
            Statement::Assign(
                17,
                Rvalue::Binary(
                    BinaryOp::Lt,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(16),
                    Operand::Copy(a_loc),
                ),
            ),
            Statement::Assign(
                19,
                Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(17)),
            ),
            Statement::Assign(
                s_loc,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Wrapping),
                    Ty::Int(IntTy::U64),
                    Operand::Copy(16),
                    Operand::Copy(15),
                ),
            ),
            Statement::Assign(
                18,
                Rvalue::Binary(
                    BinaryOp::Lt,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(s_loc),
                    Operand::Copy(16),
                ),
            ),
            Statement::Assign(
                20,
                Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(18)),
            ),
            Statement::Assign(
                15,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(19),
                    Operand::Copy(20),
                ),
            ),
        ]);
    }
    // Limb 0 (MSW): tmp = a0 +% b0; s0 = tmp +% carry; ovf = (tmp < a0) | (s0 < tmp)
    body.extend([
        Statement::Assign(
            16,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Copy(7),
            ),
        ),
        Statement::Assign(
            17,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(16),
                Operand::Copy(3),
            ),
        ),
        Statement::Assign(
            11,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(16),
                Operand::Copy(15),
            ),
        ),
        Statement::Assign(
            18,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(11),
                Operand::Copy(16),
            ),
        ),
        Statement::Assign(
            21,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Bool,
                Operand::Copy(17),
                Operand::Copy(18),
            ),
        ),
        Statement::Cond(
            Operand::Copy(21),
            vec![Statement::Assign(
                22,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U64),
                    Operand::Constant(Ty::Int(IntTy::U64), u64::MAX),
                    Operand::Constant(Ty::Int(IntTy::U64), 1),
                ),
            )],
            Vec::new(),
        ),
    ]);
    for i in 0..4u32 {
        body.push(Statement::Store(
            place_field(2, 0, i),
            Operand::Copy(11 + i),
        ));
    }
    body.push(Statement::Return(Operand::Constant(Ty::Unit, 0)));

    Function {
        id: ID_FN_U256_ADD_CHECKED,
        name: "h_u256_add_checked".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::RawPointer, Ty::RawPointer],
        result: Ty::Unit,
        variables: vec![
            Ty::Int(IntTy::U64), // 3: a0
            Ty::Int(IntTy::U64), // 4: a1
            Ty::Int(IntTy::U64), // 5: a2
            Ty::Int(IntTy::U64), // 6: a3
            Ty::Int(IntTy::U64), // 7: b0
            Ty::Int(IntTy::U64), // 8: b1
            Ty::Int(IntTy::U64), // 9: b2
            Ty::Int(IntTy::U64), // 10: b3
            Ty::Int(IntTy::U64), // 11: s0
            Ty::Int(IntTy::U64), // 12: s1
            Ty::Int(IntTy::U64), // 13: s2
            Ty::Int(IntTy::U64), // 14: s3
            Ty::Int(IntTy::U64), // 15: carry
            Ty::Int(IntTy::U64), // 16: tmp
            Ty::Bool,            // 17: c1_b
            Ty::Bool,            // 18: c2_b
            Ty::Int(IntTy::U64), // 19: c1
            Ty::Int(IntTy::U64), // 20: c2
            Ty::Bool,            // 21: ovf
            Ty::Int(IntTy::U64), // 22: trap_tmp
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_u256_sub_checked(a: RawPointer, b: RawPointer, out: RawPointer) -> ()`
/// Aborts with `UserAbort` (204) on underflow.
fn build_u256_sub_checked_helper() -> Function {
    // Params: 0 = a, 1 = b, 2 = out
    // Vars: 3..=6 = a0..a3, 7..=10 = b0..b3, 11..=14 = d0..d3,
    //       15 = borrow (u64), 16 = tmp (u64), 17 = br1_b (bool), 18 = br2_b (bool),
    //       19 = br1 (u64), 20 = br2 (u64), 21 = unf (bool)
    let mut body = Vec::new();
    for i in 0..4u32 {
        body.push(Statement::Assign(3 + i, Rvalue::Load(place_field(0, 0, i))));
        body.push(Statement::Assign(7 + i, Rvalue::Load(place_field(1, 0, i))));
    }
    // Limb 3 (LSW): borrow = (a3 < b3) as u64; d3 = a3 -% b3
    body.extend([
        Statement::Assign(
            17,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Copy(10),
            ),
        ),
        Statement::Assign(
            15,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(17)),
        ),
        Statement::Assign(
            14,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Copy(10),
            ),
        ),
    ]);
    // Limbs 2 and 1: br1 = (ai < bi); tmp = ai -% bi; br2 = (tmp < borrow); di = tmp -% borrow; borrow = br1 | br2
    for (a_loc, b_loc, d_loc) in [(5u32, 9u32, 13u32), (4, 8, 12)] {
        body.extend([
            Statement::Assign(
                17,
                Rvalue::Binary(
                    BinaryOp::Lt,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(a_loc),
                    Operand::Copy(b_loc),
                ),
            ),
            Statement::Assign(
                19,
                Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(17)),
            ),
            Statement::Assign(
                16,
                Rvalue::Binary(
                    BinaryOp::Sub(Mode::Wrapping),
                    Ty::Int(IntTy::U64),
                    Operand::Copy(a_loc),
                    Operand::Copy(b_loc),
                ),
            ),
            Statement::Assign(
                18,
                Rvalue::Binary(
                    BinaryOp::Lt,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(16),
                    Operand::Copy(15),
                ),
            ),
            Statement::Assign(
                20,
                Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(18)),
            ),
            Statement::Assign(
                d_loc,
                Rvalue::Binary(
                    BinaryOp::Sub(Mode::Wrapping),
                    Ty::Int(IntTy::U64),
                    Operand::Copy(16),
                    Operand::Copy(15),
                ),
            ),
            Statement::Assign(
                15,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(19),
                    Operand::Copy(20),
                ),
            ),
        ]);
    }
    // Limb 0 (MSW): br1 = (a0 < b0); tmp = a0 -% b0; br2 = (tmp < borrow); d0 = tmp -% borrow; unf = br1 | br2
    body.extend([
        Statement::Assign(
            17,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Copy(7),
            ),
        ),
        Statement::Assign(
            16,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Copy(7),
            ),
        ),
        Statement::Assign(
            18,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(16),
                Operand::Copy(15),
            ),
        ),
        Statement::Assign(
            11,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(16),
                Operand::Copy(15),
            ),
        ),
        Statement::Assign(
            21,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Bool,
                Operand::Copy(17),
                Operand::Copy(18),
            ),
        ),
        abort_if(21),
    ]);
    for i in 0..4u32 {
        body.push(Statement::Store(
            place_field(2, 0, i),
            Operand::Copy(11 + i),
        ));
    }
    body.push(Statement::Return(Operand::Constant(Ty::Unit, 0)));

    Function {
        id: ID_FN_U256_SUB_CHECKED,
        name: "h_u256_sub_checked".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::RawPointer, Ty::RawPointer],
        result: Ty::Unit,
        variables: vec![
            Ty::Int(IntTy::U64), // 3: a0
            Ty::Int(IntTy::U64), // 4: a1
            Ty::Int(IntTy::U64), // 5: a2
            Ty::Int(IntTy::U64), // 6: a3
            Ty::Int(IntTy::U64), // 7: b0
            Ty::Int(IntTy::U64), // 8: b1
            Ty::Int(IntTy::U64), // 9: b2
            Ty::Int(IntTy::U64), // 10: b3
            Ty::Int(IntTy::U64), // 11: d0
            Ty::Int(IntTy::U64), // 12: d1
            Ty::Int(IntTy::U64), // 13: d2
            Ty::Int(IntTy::U64), // 14: d3
            Ty::Int(IntTy::U64), // 15: borrow
            Ty::Int(IntTy::U64), // 16: tmp
            Ty::Bool,            // 17: br1_b
            Ty::Bool,            // 18: br2_b
            Ty::Int(IntTy::U64), // 19: br1
            Ty::Int(IntTy::U64), // 20: br2
            Ty::Bool,            // 21: unf
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_u256_add_signed(cur: RawPointer, delta_neg: u32, delta_mag: RawPointer, out: RawPointer) -> ()`
fn build_u256_add_signed_helper() -> Function {
    // Params: 0 = cur, 1 = delta_neg (0 or 1), 2 = delta_mag, 3 = out
    // Vars: 4 = is_neg (bool), 5 = unit_tmp
    let body = vec![
        Statement::Assign(
            4,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(4),
            vec![call_fn(
                5,
                ID_FN_U256_SUB_CHECKED,
                vec![Operand::Copy(0), Operand::Copy(2), Operand::Copy(3)],
            )],
            vec![call_fn(
                5,
                ID_FN_U256_ADD_CHECKED,
                vec![Operand::Copy(0), Operand::Copy(2), Operand::Copy(3)],
            )],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

    Function {
        id: ID_FN_U256_ADD_SIGNED,
        name: "h_u256_add_signed".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![
            Ty::RawPointer,
            Ty::Int(IntTy::U32),
            Ty::RawPointer,
            Ty::RawPointer,
        ],
        result: Ty::Unit,
        variables: vec![Ty::Bool, Ty::Unit],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_muldiv256(a, y, d, out: RawPointer, round_up: u32) -> ()`
/// Direct `SYSCALL 11` (`rattle_muldiv256`).
fn build_muldiv256_helper() -> Function {
    let body = vec![
        Statement::WithStorage(
            5,
            Ty::Term(0),
            vec![Statement::WithStorage(
                6,
                Ty::Term(1),
                vec![
                    Statement::Assign(7, Rvalue::AddressOf(place_field(5, 0, 0))),
                    Statement::Assign(8, Rvalue::AddressOf(place_field(5, 0, 1))),
                    Statement::Assign(9, Rvalue::AddressOf(place_field(5, 0, 2))),
                    call_fn(
                        10,
                        ID_FN_SWAP_U256,
                        vec![Operand::Copy(0), Operand::Copy(7)],
                    ),
                    call_fn(
                        10,
                        ID_FN_SWAP_U256,
                        vec![Operand::Copy(1), Operand::Copy(8)],
                    ),
                    call_fn(
                        10,
                        ID_FN_SWAP_U256,
                        vec![Operand::Copy(2), Operand::Copy(9)],
                    ),
                    Statement::Assign(
                        11,
                        Rvalue::Intrinsic(
                            Intrinsic::SystemCall(b"rattle_muldiv256".to_vec()),
                            vec![
                                Operand::Copy(5),
                                Operand::Constant(Ty::Int(IntTy::U32), 96),
                                Operand::Copy(6),
                                Operand::Copy(4),
                            ],
                        ),
                    ),
                    Statement::Assign(
                        12,
                        Rvalue::Binary(
                            BinaryOp::Ne,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(11),
                            Operand::Constant(Ty::Int(IntTy::U64), 0),
                        ),
                    ),
                    abort_if(12),
                    call_fn(
                        10,
                        ID_FN_SWAP_U256,
                        vec![Operand::Copy(6), Operand::Copy(3)],
                    ),
                ],
            )],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

    Function {
        id: ID_FN_MULDIV256,
        name: "h_muldiv256".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_MULDIV_INPUT, Vec::new()),
                Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
            ],
        },
        parameters: vec![
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Int(IntTy::U32),
        ],
        result: Ty::Unit,
        variables: vec![
            Ty::RawPointer,      // 5: in_buf
            Ty::RawPointer,      // 6: be_out
            Ty::RawPointer,      // 7: in_a
            Ty::RawPointer,      // 8: in_y
            Ty::RawPointer,      // 9: in_d
            Ty::Unit,            // 10: unit_tmp
            Ty::Int(IntTy::U64), // 11: status
            Ty::Bool,            // 12: status_nonzero
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_read_bool(key: RawPointer, key_len: u32) -> bool`
/// Matches `storage_codec::get_bool`: absent -> false, [0] -> false, [1] -> true,
/// anything else (wrong length or byte >= 2) -> `UserAbort`.
fn build_read_bool_helper() -> Function {
    // Params: 0 = key, 1 = key_len
    // Vars: 2 = buf_ptr (RawPointer), 3 = desc (u64), 4 = cond (bool), 5 = val (u8)
    let body = vec![
        Statement::WithStorage(
            2,
            Ty::Int(IntTy::U8),
            vec![
                Statement::Assign(
                    3,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(2),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
                        ],
                    ),
                ),
                Statement::Assign(
                    4,
                    Rvalue::Binary(
                        BinaryOp::Eq,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(3),
                        Operand::Constant(Ty::Int(IntTy::U64), 0),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(4),
                    vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
                    Vec::new(),
                ),
                Statement::Assign(
                    4,
                    Rvalue::Binary(
                        BinaryOp::Ne,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(3),
                        Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 1),
                    ),
                ),
                abort_if(4),
                Statement::Assign(
                    5,
                    Rvalue::Load(Place {
                        pointer: Operand::Copy(2),
                        ty: Ty::Int(IntTy::U8),
                        projections: Vec::new(),
                    }),
                ),
                Statement::Assign(
                    4,
                    Rvalue::Binary(
                        BinaryOp::Gt,
                        Ty::Int(IntTy::U8),
                        Operand::Copy(5),
                        Operand::Constant(Ty::Int(IntTy::U8), 1),
                    ),
                ),
                abort_if(4),
                Statement::Assign(
                    4,
                    Rvalue::Binary(
                        BinaryOp::Eq,
                        Ty::Int(IntTy::U8),
                        Operand::Copy(5),
                        Operand::Constant(Ty::Int(IntTy::U8), 1),
                    ),
                ),
                Statement::Return(Operand::Copy(4)),
            ],
        ),
        Statement::Unreachable,
    ];

    Function {
        id: ID_FN_READ_BOOL,
        name: "h_read_bool".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32)],
        result: Ty::Bool,
        variables: vec![
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::Bool,
            Ty::Int(IntTy::U8),
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_read_addr20_nonzero(key: RawPointer, key_len: u32, out: RawPointer) -> bool`
/// Matches `storage_codec::get_address` + `addr != [0u8; 20]`.
fn build_read_addr20_nonzero_helper() -> Function {
    // Params: 0 = key, 1 = key_len, 2 = out
    // Vars: 3 = desc (u64), 4 = cond (bool), 5 = i (u32), 6 = acc (u8), 7 = byte (u8)
    let body = vec![
        Statement::Assign(
            3,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Copy(1),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ],
            ),
        ),
        Statement::Assign(
            4,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(4),
            vec![
                Statement::Assign(
                    5,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
                ),
                Statement::Block(vec![Statement::Loop(vec![
                    Statement::Assign(
                        4,
                        Rvalue::Binary(
                            BinaryOp::Ge,
                            Ty::Int(IntTy::U32),
                            Operand::Copy(5),
                            Operand::Constant(Ty::Int(IntTy::U32), 20),
                        ),
                    ),
                    Statement::Cond(Operand::Copy(4), vec![Statement::Exit(1)], Vec::new()),
                    Statement::Store(
                        place_u8_at(2, Operand::Copy(5)),
                        Operand::Constant(Ty::Int(IntTy::U8), 0),
                    ),
                    Statement::Assign(
                        5,
                        Rvalue::Binary(
                            BinaryOp::Add(Mode::Strict),
                            Ty::Int(IntTy::U32),
                            Operand::Copy(5),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
                        ),
                    ),
                ])]),
                Statement::Return(Operand::Constant(Ty::Bool, 0)),
            ],
            Vec::new(),
        ),
        Statement::Assign(
            4,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 20),
            ),
        ),
        abort_if(4),
        Statement::Assign(
            5,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Assign(6, Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U8), 0))),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                4,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(5),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ),
            ),
            Statement::Cond(Operand::Copy(4), vec![Statement::Exit(1)], Vec::new()),
            Statement::Assign(7, Rvalue::Load(place_u8_at(2, Operand::Copy(5)))),
            Statement::Assign(
                6,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Int(IntTy::U8),
                    Operand::Copy(6),
                    Operand::Copy(7),
                ),
            ),
            Statement::Assign(
                5,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(5),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
        ])]),
        Statement::Assign(
            4,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U8),
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U8), 0),
            ),
        ),
        Statement::Return(Operand::Copy(4)),
    ];

    Function {
        id: ID_FN_READ_ADDR20_NONZERO,
        name: "h_read_addr20_nonzero".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        result: Ty::Bool,
        variables: vec![
            Ty::Int(IntTy::U64),
            Ty::Bool,
            Ty::Int(IntTy::U32),
            Ty::Int(IntTy::U8),
            Ty::Int(IntTy::U8),
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_read_u256(key: RawPointer, key_len: u32, out: RawPointer) -> ()`
fn build_read_u256_helper() -> Function {
    let body = vec![
        Statement::Assign(
            3,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(0),
                    Operand::Copy(1),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 32),
                ],
            ),
        ),
        Statement::Assign(
            4,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(4),
            vec![
                Statement::Store(
                    place_field(2, 0, 0),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Store(
                    place_field(2, 0, 1),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Store(
                    place_field(2, 0, 2),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Store(
                    place_field(2, 0, 3),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
                Statement::Return(Operand::Constant(Ty::Unit, 0)),
            ],
            Vec::new(),
        ),
        Statement::Assign(
            5,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 32),
            ),
        ),
        abort_if(5),
        call_fn(6, ID_FN_SWAP_U256, vec![Operand::Copy(2), Operand::Copy(2)]),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

    Function {
        id: ID_FN_READ_U256,
        name: "h_read_u256".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        result: Ty::Unit,
        variables: vec![Ty::Int(IntTy::U64), Ty::Bool, Ty::Bool, Ty::Unit],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_write_u256(key: RawPointer, key_len: u32, val: RawPointer) -> ()`
fn build_write_u256_helper() -> Function {
    let body = vec![
        Statement::WithStorage(
            3,
            Ty::Term(0),
            vec![
                call_fn(4, ID_FN_SWAP_U256, vec![Operand::Copy(2), Operand::Copy(3)]),
                Statement::Assign(
                    5,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(3),
                            Operand::Constant(Ty::Int(IntTy::U32), 32),
                        ],
                    ),
                ),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

    Function {
        id: ID_FN_WRITE_U256,
        name: "h_write_u256".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::RawPointer],
        result: Ty::Unit,
        variables: vec![Ty::RawPointer, Ty::Unit, Ty::Int(IntTy::U64)],
        entry: Entry::Start,
        body,
    }
}

/// Lowered MIR mock adapter registry check:
/// `fn h_registry_check(registry_ptr: RawPointer, adapter_ptr: RawPointer) -> ()`
/// Reads `b"mreg\x01" || registry_20 || adapter_20` (45 bytes) via `h_read_bool`
/// and aborts (`UserAbort`) if not registered.
fn build_registry_check_helper() -> Function {
    // Params: 0 = registry_ptr, 1 = adapter_ptr
    // Vars: 2 = key_buf, 3 = pfx_ptr, 4 = dst_ptr, 5 = unit_tmp, 6 = is_reg (bool), 7 = not_reg (bool)
    let pfx_len = MOCK_REG_PREFIX.len() as u64;
    let total_len = pfx_len + 40;
    let body = vec![
        Statement::WithStorage(
            2,
            Ty::Term(0),
            vec![
                Statement::Assign(3, Rvalue::StaticPointer(ID_STATIC_MREG_PFX)),
                call_fn(
                    5,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(3),
                        Operand::Copy(2),
                        Operand::Constant(Ty::Int(IntTy::U32), pfx_len),
                    ],
                ),
                Statement::Assign(
                    4,
                    Rvalue::AddressOf(place_u8_at(
                        2,
                        Operand::Constant(Ty::Int(IntTy::U32), pfx_len),
                    )),
                ),
                call_fn(
                    5,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(0),
                        Operand::Copy(4),
                        Operand::Constant(Ty::Int(IntTy::U32), 20),
                    ],
                ),
                Statement::Assign(
                    4,
                    Rvalue::AddressOf(place_u8_at(
                        2,
                        Operand::Constant(Ty::Int(IntTy::U32), pfx_len + 20),
                    )),
                ),
                call_fn(
                    5,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(1),
                        Operand::Copy(4),
                        Operand::Constant(Ty::Int(IntTy::U32), 20),
                    ],
                ),
                call_fn(
                    6,
                    ID_FN_READ_BOOL,
                    vec![
                        Operand::Copy(2),
                        Operand::Constant(Ty::Int(IntTy::U32), total_len),
                    ],
                ),
                Statement::Assign(7, Rvalue::Unary(UnaryOp::Not, Ty::Bool, Operand::Copy(6))),
                abort_if(7),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

    Function {
        id: ID_FN_REGISTRY_CHECK,
        name: "h_registry_check".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_KEY_BUF, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::RawPointer],
        result: Ty::Unit,
        variables: vec![
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Unit,
            Ty::Bool,
            Ty::Bool,
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_require_adapter(adapter_ptr: RawPointer, check_registry: u32) -> ()`
/// Enforces `is_adapter[adapter] == true` (`NotAdapter`), and when `check_registry != 0`
/// and `adapter_registry != [0u8; 20]`, invokes `h_registry_check` (`NotInAdapterRegistry`).
fn build_require_adapter_helper(is_adapter_pfx_len: u64, reg_key_len: u64) -> Function {
    // Params: 0 = adapter_ptr, 1 = check_registry
    // Vars: 2 = key_buf, 3 = reg_buf (Addr20), 4 = tmp_pfx, 5 = tmp_dst,
    //       6 = unit_tmp, 7 = flag_b (bool), 8 = cond (bool)
    let is_adapter_key_len = is_adapter_pfx_len + 20;
    let mut inner = build_key2_stmts(
        ID_STATIC_IS_ADAPTER_PFX,
        is_adapter_pfx_len,
        0,
        20,
        2,
        4,
        5,
        6,
    );
    inner.extend([
        call_fn(
            7,
            ID_FN_READ_BOOL,
            vec![
                Operand::Copy(2),
                Operand::Constant(Ty::Int(IntTy::U32), is_adapter_key_len),
            ],
        ),
        Statement::Assign(8, Rvalue::Unary(UnaryOp::Not, Ty::Bool, Operand::Copy(7))),
        abort_if(8),
        Statement::Assign(
            8,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(8),
            vec![Statement::WithStorage(
                3,
                Ty::Term(1),
                vec![
                    Statement::Assign(4, Rvalue::StaticPointer(ID_STATIC_REGISTRY_KEY)),
                    call_fn(
                        7,
                        ID_FN_READ_ADDR20_NONZERO,
                        vec![
                            Operand::Copy(4),
                            Operand::Constant(Ty::Int(IntTy::U32), reg_key_len),
                            Operand::Copy(3),
                        ],
                    ),
                    Statement::Cond(
                        Operand::Copy(7),
                        vec![call_fn(
                            6,
                            ID_FN_REGISTRY_CHECK,
                            vec![Operand::Copy(3), Operand::Copy(0)],
                        )],
                        Vec::new(),
                    ),
                ],
            )],
            Vec::new(),
        ),
    ]);

    let body = vec![
        Statement::WithStorage(2, Ty::Term(0), inner),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

    Function {
        id: ID_FN_REQUIRE_ADAPTER,
        name: "h_require_adapter".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
                Term::Named(ID_TYPE_ADDR20, Vec::new()),
            ],
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32)],
        result: Ty::Unit,
        variables: vec![
            Ty::RawPointer, // 2: key_buf
            Ty::RawPointer, // 3: reg_buf
            Ty::RawPointer, // 4: tmp_pfx
            Ty::RawPointer, // 5: tmp_dst
            Ty::Unit,       // 6: unit_tmp
            Ty::Bool,       // 7: flag_b
            Ty::Bool,       // 8: cond
        ],
        entry: Entry::Start,
        body,
    }
}

/// Lowered MIR mock market adapter dispatch:
/// `fn h_mock_adapter_dispatch(adapter_ptr, is_deallocate: u32, assets_be_ptr, out_res_ptr) -> ()`
///
/// Reads configured `(delta_neg, id_count, delta_mag_be, ids[0..id_count])` from
/// `b"madp\x01" || adapter_20`, validates wire layout and canonicalizes `-0` to `+0`,
/// and records the invocation in `b"mcall\x01" || adapter_20` via `rattle_storage_write`.
fn build_mock_adapter_dispatch_helper() -> Function {
    // Params: 0 = adapter_ptr, 1 = is_deallocate (u32), 2 = assets_be_ptr, 3 = out_res_ptr
    // Terms: 0 = KeyBuf, 1 = AdapterRes, 2 = U256Slot, 3 = MockCallRec
    // Vars:
    //  4 = key_buf (RawPointer)
    //  5 = tmp_pfx (RawPointer)
    //  6 = tmp_dst (RawPointer)
    //  7 = unit_tmp (Unit)
    //  8 = desc (u64)
    //  9 = read_len (u64)
    // 10 = cond (bool)
    // 11 = delta_neg_u8 (u8)
    // 12 = id_count_u8 (u8)
    // 13 = expected_len (u64)
    // 14 = id_count_u64 (u64)
    // 15 = mag_ptr (RawPointer)
    // 16 = mcall_buf (RawPointer)
    // 17 = call_count (u64)
    // 18 = is_dealloc_u8 (u8)
    // 19 = mcall_assets_ptr (RawPointer)
    let madp_pfx_len = MOCK_ADAPTER_PREFIX.len() as u64;
    let madp_key_len = madp_pfx_len + 20;
    let mcall_pfx_len = MOCK_CALL_PREFIX.len() as u64;
    let mcall_key_len = mcall_pfx_len + 20;

    let mut inner = build_key2_stmts(ID_STATIC_MADP_PFX, madp_pfx_len, 0, 20, 4, 5, 6, 7);
    inner.extend([
        // Read adapter config directly into `out_res_ptr` (168B max).
        Statement::Assign(
            8,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), madp_key_len),
                    Operand::Copy(3),
                    Operand::Constant(Ty::Int(IntTy::U32), ADAPTER_RES_MAX_BYTES),
                ],
            ),
        ),
        // Absent config => unconfigured adapter => AdapterFailure (`UserAbort`).
        Statement::Assign(
            10,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(8),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        abort_if(10),
        // Extract actual stored length (mask off found bit 63) and validate header/id_count.
        Statement::Assign(
            9,
            Rvalue::Binary(
                BinaryOp::BitAnd,
                Ty::Int(IntTy::U64),
                Operand::Copy(8),
                Operand::Constant(Ty::Int(IntTy::U64), 0x7FFF_FFFF_FFFF_FFFF),
            ),
        ),
        Statement::Assign(
            10,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(9),
                Operand::Constant(Ty::Int(IntTy::U64), ADAPTER_RES_HEADER_BYTES),
            ),
        ),
        abort_if(10),
        Statement::Assign(
            10,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U64),
                Operand::Copy(9),
                Operand::Constant(Ty::Int(IntTy::U64), ADAPTER_RES_MAX_BYTES),
            ),
        ),
        abort_if(10),
        Statement::Assign(11, Rvalue::Load(place_field(3, 1, 0))),
        Statement::Assign(12, Rvalue::Load(place_field(3, 1, 1))),
        Statement::Assign(
            10,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U8),
                Operand::Copy(11),
                Operand::Constant(Ty::Int(IntTy::U8), 1),
            ),
        ),
        abort_if(10),
        Statement::Assign(
            10,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U8),
                Operand::Copy(12),
                Operand::Constant(Ty::Int(IntTy::U8), MAX_RETURNED_IDS as u64),
            ),
        ),
        abort_if(10),
        Statement::Assign(
            14,
            Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U64), Operand::Copy(12)),
        ),
        Statement::Assign(
            13,
            Rvalue::Binary(
                BinaryOp::Mul(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(14),
                Operand::Constant(Ty::Int(IntTy::U64), 32),
            ),
        ),
        Statement::Assign(
            13,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(13),
                Operand::Constant(Ty::Int(IntTy::U64), ADAPTER_RES_HEADER_BYTES),
            ),
        ),
        Statement::Assign(
            10,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(9),
                Operand::Copy(13),
            ),
        ),
        abort_if(10),
        // Canonicalize `-0` -> `+0` (matching `I256::from_parts`).
        Statement::Assign(15, Rvalue::AddressOf(place_field(3, 1, 2))),
        call_fn(10, ID_FN_U256_IS_ZERO, vec![Operand::Copy(15)]),
        Statement::Cond(
            Operand::Copy(10),
            vec![Statement::Store(
                place_field(3, 1, 0),
                Operand::Constant(Ty::Int(IntTy::U8), 0),
            )],
            Vec::new(),
        ),
    ]);
    // Record adapter call in VM storage under `b"mcall\x01" || adapter_20`.
    inner.extend(build_key2_stmts(
        ID_STATIC_MCALL_PFX,
        mcall_pfx_len,
        0,
        20,
        4,
        5,
        6,
        7,
    ));
    inner.push(Statement::WithStorage(
        16,
        Ty::Term(3),
        vec![
            Statement::Assign(
                8,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                    vec![
                        Operand::Copy(4),
                        Operand::Constant(Ty::Int(IntTy::U32), mcall_key_len),
                        Operand::Copy(16),
                        Operand::Constant(Ty::Int(IntTy::U32), MCALL_RECORD_BYTES),
                    ],
                ),
            ),
            Statement::Assign(
                10,
                Rvalue::Binary(
                    BinaryOp::Eq,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(8),
                    Operand::Constant(Ty::Int(IntTy::U64), 0),
                ),
            ),
            Statement::Cond(
                Operand::Copy(10),
                vec![Statement::Assign(
                    17,
                    Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U64), 0)),
                )],
                vec![
                    Statement::Assign(
                        10,
                        Rvalue::Binary(
                            BinaryOp::Ne,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(8),
                            Operand::Constant(
                                Ty::Int(IntTy::U64),
                                (1u64 << 63) | MCALL_RECORD_BYTES,
                            ),
                        ),
                    ),
                    abort_if(10),
                    Statement::Assign(17, Rvalue::Load(place_field(16, 3, 0))),
                ],
            ),
            Statement::Assign(
                17,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U64),
                    Operand::Copy(17),
                    Operand::Constant(Ty::Int(IntTy::U64), 1),
                ),
            ),
            Statement::Store(place_field(16, 3, 0), Operand::Copy(17)),
            Statement::Assign(
                18,
                Rvalue::TruncatingCast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U8), Operand::Copy(1)),
            ),
            Statement::Store(place_field(16, 3, 1), Operand::Copy(18)),
            Statement::Assign(19, Rvalue::AddressOf(place_field(16, 3, 2))),
            call_fn(
                7,
                ID_FN_COPY_BYTES,
                vec![
                    Operand::Copy(2),
                    Operand::Copy(19),
                    Operand::Constant(Ty::Int(IntTy::U32), 32),
                ],
            ),
            Statement::Assign(
                8,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                    vec![
                        Operand::Copy(4),
                        Operand::Constant(Ty::Int(IntTy::U32), mcall_key_len),
                        Operand::Copy(16),
                        Operand::Constant(Ty::Int(IntTy::U32), MCALL_RECORD_BYTES),
                    ],
                ),
            ),
        ],
    ));

    let body = vec![
        Statement::WithStorage(4, Ty::Term(0), inner),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

    Function {
        id: ID_FN_MOCK_ADAPTER_DISPATCH,
        name: "h_mock_adapter_dispatch".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
                Term::Named(ID_TYPE_ADAPTER_RES, Vec::new()),
                Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
                Term::Named(ID_TYPE_MCALL_REC, Vec::new()),
            ],
        },
        parameters: vec![
            Ty::RawPointer,
            Ty::Int(IntTy::U32),
            Ty::RawPointer,
            Ty::RawPointer,
        ],
        result: Ty::Unit,
        variables: vec![
            Ty::RawPointer,      // 4: key_buf
            Ty::RawPointer,      // 5: tmp_pfx
            Ty::RawPointer,      // 6: tmp_dst
            Ty::Unit,            // 7: unit_tmp
            Ty::Int(IntTy::U64), // 8: desc
            Ty::Int(IntTy::U64), // 9: read_len
            Ty::Bool,            // 10: cond
            Ty::Int(IntTy::U8),  // 11: delta_neg_u8
            Ty::Int(IntTy::U8),  // 12: id_count_u8
            Ty::Int(IntTy::U64), // 13: expected_len
            Ty::Int(IntTy::U64), // 14: id_count_u64
            Ty::RawPointer,      // 15: mag_ptr
            Ty::RawPointer,      // 16: mcall_buf
            Ty::Int(IntTy::U64), // 17: call_count
            Ty::Int(IntTy::U8),  // 18: is_dealloc_u8
            Ty::RawPointer,      // 19: mcall_assets_ptr
        ],
        entry: Entry::Start,
        body,
    }
}

/// Shared allocation/deallocation execution core lowered to Rattle bytecode:
/// `fn h_exec_allocation(input_ptr: u32, input_len: u32, is_deallocate: u32) -> u64`
fn build_exec_allocation_helper(
    alloc_pfx_len: u64,
    abs_cap_pfx_len: u64,
    rel_cap_pfx_len: u64,
    first_ta_key_len: u64,
) -> Function {
    // Params: 0 = input_ptr (u32), 1 = input_len (u32), 2 = is_deallocate (u32)
    // Terms: 0 = AllocWorkspace, 1 = AdapterRes, 2 = KeyBuf, 3 = U256Slot
    // Vars:
    //  3 = cond (bool)
    //  4 = input_ref (RawPointer)
    //  5 = assets_be_ptr (RawPointer)
    //  6 = check_reg (u32)
    //  7 = unit_tmp (Unit)
    //  8 = ws_ptr (RawPointer)
    //  9 = res_ptr (RawPointer)
    // 10 = key_buf (RawPointer)
    // 11 = tmp_pfx (RawPointer)
    // 12 = tmp_dst (RawPointer)
    // 13 = p_delta_mag (RawPointer)
    // 14 = p_current (RawPointer)
    // 15 = p_next (RawPointer)
    // 16 = p_abs_cap (RawPointer)
    // 17 = p_rel_cap (RawPointer)
    // 18 = p_first_ta (RawPointer)
    // 19 = p_wad (RawPointer)
    // 20 = p_max_rel (RawPointer)
    // 21 = delta_neg_u8 (u8)
    // 22 = id_count_u8 (u8)
    // 23 = delta_neg (u32)
    // 24 = id_count (u32)
    // 25 = ids_base (RawPointer)
    // 26 = idx (u32)
    // 27 = id_ptr (RawPointer)
    // 28 = has_first_ta (bool)
    // 29 = is_dealloc_b (bool)
    // 30 = ret_len_u32 (u32)
    // 31 = ret_len_u64 (u64)
    // 32 = report_res (u64)
    // 33 = ptr64 (u64)
    // 34 = ret_desc (u64)
    let alloc_key_len = alloc_pfx_len + 32;
    let abs_cap_key_len = abs_cap_pfx_len + 32;
    let rel_cap_key_len = rel_cap_pfx_len + 32;

    // Loop body for each returned cap id `idx in 0..id_count`.
    let mut alloc_branch = vec![
        // next = current.checked_add_signed(delta)
        call_fn(
            7,
            ID_FN_U256_ADD_SIGNED,
            vec![
                Operand::Copy(14),
                Operand::Copy(23),
                Operand::Copy(13),
                Operand::Copy(15),
            ],
        ),
    ];
    // Read absolute_cap[id] -> enforce abs_cap > 0 and next <= abs_cap.
    alloc_branch.extend(build_key2_stmts(
        ID_STATIC_ABS_CAP_PFX,
        abs_cap_pfx_len,
        27,
        32,
        10,
        11,
        12,
        7,
    ));
    alloc_branch.extend([
        call_fn(
            7,
            ID_FN_READ_U256,
            vec![
                Operand::Copy(10),
                Operand::Constant(Ty::Int(IntTy::U32), abs_cap_key_len),
                Operand::Copy(16),
            ],
        ),
        call_fn(3, ID_FN_U256_IS_ZERO, vec![Operand::Copy(16)]),
        abort_if(3), // ZeroAbsoluteCap
        call_fn(3, ID_FN_U256_LT, vec![Operand::Copy(16), Operand::Copy(15)]),
        abort_if(3), // AbsoluteCapExceeded (abs_cap < next)
    ]);
    // Read relative_cap[id] -> enforce rel_cap <= WAD and (rel_cap == WAD || next <= mul_div_down(first_ta, rel_cap, WAD)).
    alloc_branch.extend(build_key2_stmts(
        ID_STATIC_REL_CAP_PFX,
        rel_cap_pfx_len,
        27,
        32,
        10,
        11,
        12,
        7,
    ));
    alloc_branch.extend([
        call_fn(
            7,
            ID_FN_READ_U256,
            vec![
                Operand::Copy(10),
                Operand::Constant(Ty::Int(IntTy::U32), rel_cap_key_len),
                Operand::Copy(17),
            ],
        ),
        call_fn(3, ID_FN_U256_LT, vec![Operand::Copy(19), Operand::Copy(17)]),
        abort_if(3), // RelativeCapAboveOne (WAD < rel_cap)
        call_fn(3, ID_FN_U256_LT, vec![Operand::Copy(17), Operand::Copy(19)]),
        Statement::Cond(
            Operand::Copy(3),
            vec![
                // Lazy-load `first_total_assets` once across the batch (matching `caps::update_allocation`).
                Statement::Assign(3, Rvalue::Unary(UnaryOp::Not, Ty::Bool, Operand::Copy(28))),
                Statement::Cond(
                    Operand::Copy(3),
                    vec![
                        Statement::Assign(11, Rvalue::StaticPointer(ID_STATIC_FIRST_TA_KEY)),
                        call_fn(
                            7,
                            ID_FN_READ_U256,
                            vec![
                                Operand::Copy(11),
                                Operand::Constant(Ty::Int(IntTy::U32), first_ta_key_len),
                                Operand::Copy(18),
                            ],
                        ),
                        Statement::Assign(28, Rvalue::Operand(Operand::Constant(Ty::Bool, 1))),
                    ],
                    Vec::new(),
                ),
                call_fn(
                    7,
                    ID_FN_MULDIV256,
                    vec![
                        Operand::Copy(18),
                        Operand::Copy(17),
                        Operand::Copy(19),
                        Operand::Copy(20),
                        Operand::Constant(Ty::Int(IntTy::U32), 0), // floor (mul_div_down)
                    ],
                ),
                call_fn(3, ID_FN_U256_LT, vec![Operand::Copy(20), Operand::Copy(15)]),
                abort_if(3), // RelativeCapExceeded (max_rel < next)
            ],
            Vec::new(),
        ),
    ]);
    // Persist updated allocation[id] into NearHost overlay (visible to subsequent duplicate ids;
    // discarded atomically if any later iteration traps).
    alloc_branch.extend(build_key2_stmts(
        ID_STATIC_ALLOC_PFX,
        alloc_pfx_len,
        27,
        32,
        10,
        11,
        12,
        7,
    ));
    alloc_branch.push(call_fn(
        7,
        ID_FN_WRITE_U256,
        vec![
            Operand::Copy(10),
            Operand::Constant(Ty::Int(IntTy::U32), alloc_key_len),
            Operand::Copy(15),
        ],
    ));

    // Deallocate branch: enforce current > 0, apply signed delta, persist (no allocate-only caps).
    let dealloc_branch = vec![
        call_fn(3, ID_FN_U256_IS_ZERO, vec![Operand::Copy(14)]),
        abort_if(3), // ZeroAllocation
        call_fn(
            7,
            ID_FN_U256_ADD_SIGNED,
            vec![
                Operand::Copy(14),
                Operand::Copy(23),
                Operand::Copy(13),
                Operand::Copy(15),
            ],
        ),
        call_fn(
            7,
            ID_FN_WRITE_U256,
            vec![
                Operand::Copy(10),
                Operand::Constant(Ty::Int(IntTy::U32), alloc_key_len),
                Operand::Copy(15),
            ],
        ),
    ];

    let mut loop_body = vec![
        Statement::Assign(
            3,
            Rvalue::Binary(
                BinaryOp::Ge,
                Ty::Int(IntTy::U32),
                Operand::Copy(26),
                Operand::Copy(24),
            ),
        ),
        Statement::Cond(Operand::Copy(3), vec![Statement::Exit(1)], Vec::new()),
        Statement::Assign(
            27,
            Rvalue::AddressOf(Place {
                pointer: Operand::Copy(25),
                ty: Ty::Term(3),
                projections: vec![Projection::Further(Operand::Copy(26))],
            }),
        ),
    ];
    loop_body.extend(build_key2_stmts(
        ID_STATIC_ALLOC_PFX,
        alloc_pfx_len,
        27,
        32,
        10,
        11,
        12,
        7,
    ));
    loop_body.extend([
        call_fn(
            7,
            ID_FN_READ_U256,
            vec![
                Operand::Copy(10),
                Operand::Constant(Ty::Int(IntTy::U32), alloc_key_len),
                Operand::Copy(14),
            ],
        ),
        Statement::Cond(Operand::Copy(29), dealloc_branch, alloc_branch),
        Statement::Assign(
            26,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Copy(26),
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            ),
        ),
    ]);

    let ws_inner = vec![
        Statement::Assign(13, Rvalue::AddressOf(place_field(8, 0, WS_DELTA_MAG))),
        Statement::Assign(14, Rvalue::AddressOf(place_field(8, 0, WS_CURRENT))),
        Statement::Assign(15, Rvalue::AddressOf(place_field(8, 0, WS_NEXT))),
        Statement::Assign(16, Rvalue::AddressOf(place_field(8, 0, WS_ABS_CAP))),
        Statement::Assign(17, Rvalue::AddressOf(place_field(8, 0, WS_REL_CAP))),
        Statement::Assign(18, Rvalue::AddressOf(place_field(8, 0, WS_FIRST_TA))),
        Statement::Assign(19, Rvalue::AddressOf(place_field(8, 0, WS_WAD))),
        Statement::Assign(20, Rvalue::AddressOf(place_field(8, 0, WS_MAX_REL))),
        // Initialize WAD = 1_000_000_000_000_000_000.
        Statement::Store(
            place_field(19, 3, 3),
            Operand::Constant(Ty::Int(IntTy::U64), 1_000_000_000_000_000_000),
        ),
        // Dispatch lowered MIR mock adapter helper.
        call_fn(
            7,
            ID_FN_MOCK_ADAPTER_DISPATCH,
            vec![
                Operand::Copy(4),
                Operand::Copy(2),
                Operand::Copy(5),
                Operand::Copy(9),
            ],
        ),
        Statement::Assign(21, Rvalue::Load(place_field(9, 1, 0))),
        Statement::Assign(22, Rvalue::Load(place_field(9, 1, 1))),
        Statement::Assign(
            23,
            Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(21)),
        ),
        Statement::Assign(
            24,
            Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(22)),
        ),
        // Decode delta magnitude from BE bytes at AdapterRes.field(2) into native limbs.
        Statement::Assign(11, Rvalue::AddressOf(place_field(9, 1, 2))),
        call_fn(
            7,
            ID_FN_SWAP_U256,
            vec![Operand::Copy(11), Operand::Copy(13)],
        ),
        Statement::Assign(25, Rvalue::AddressOf(place_field(9, 1, 3))),
        Statement::Assign(
            26,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Assign(28, Rvalue::Operand(Operand::Constant(Ty::Bool, 0))),
        Statement::Assign(
            29,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(2),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ),
        ),
        Statement::Block(vec![Statement::Loop(loop_body)]),
        // Compute return payload length = 40 + id_count * 32, emit canonical log, copy to Heap.
        Statement::Assign(
            30,
            Rvalue::Binary(
                BinaryOp::Mul(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Copy(24),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        Statement::Assign(
            30,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Copy(30),
                Operand::Constant(Ty::Int(IntTy::U32), ADAPTER_RES_HEADER_BYTES),
            ),
        ),
        Statement::Assign(
            32,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"report".to_vec()),
                vec![Operand::Copy(9), Operand::Copy(30)],
            ),
        ),
        call_fn(
            7,
            ID_FN_COPY_BYTES,
            vec![Operand::Copy(9), Operand::Copy(4), Operand::Copy(30)],
        ),
    ];

    let body = vec![
        // Enforce exact 52-byte input `[adapter(20) || assets_be(32)]`.
        Statement::Assign(
            3,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), CALL_INPUT_LEN),
            ),
        ),
        abort_if(3),
        raw_ptr_from_u32_stmt(4, 0),
        Statement::Assign(
            5,
            Rvalue::AddressOf(place_u8_at(4, Operand::Constant(Ty::Int(IntTy::U32), 20))),
        ),
        // Allocate checks allowlist + optional registry; deallocate checks allowlist only.
        Statement::Assign(
            3,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U32),
                Operand::Copy(2),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ),
        ),
        Statement::Assign(
            6,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U32), Operand::Copy(3)),
        ),
        call_fn(
            7,
            ID_FN_REQUIRE_ADAPTER,
            vec![Operand::Copy(4), Operand::Copy(6)],
        ),
        Statement::WithStorage(
            8,
            Ty::Term(0),
            vec![Statement::WithStorage(
                9,
                Ty::Term(1),
                vec![Statement::WithStorage(10, Ty::Term(2), ws_inner)],
            )],
        ),
        Statement::Assign(
            33,
            Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(0)),
        ),
        Statement::Assign(
            31,
            Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(30)),
        ),
        Statement::Assign(
            31,
            Rvalue::Binary(
                BinaryOp::Shl(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(31),
                Operand::Constant(Ty::Int(IntTy::U64), 32),
            ),
        ),
        Statement::Assign(
            34,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(33),
                Operand::Copy(31),
            ),
        ),
        Statement::Return(Operand::Copy(34)),
    ];

    Function {
        id: ID_FN_EXEC_ALLOCATION,
        name: "h_exec_allocation".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_ALLOC_WS, Vec::new()),
                Term::Named(ID_TYPE_ADAPTER_RES, Vec::new()),
                Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
                Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
            ],
        },
        parameters: vec![
            Ty::Int(IntTy::U32),
            Ty::Int(IntTy::U32),
            Ty::Int(IntTy::U32),
        ],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 3: cond
            Ty::RawPointer,      // 4: input_ref / adapter_ptr
            Ty::RawPointer,      // 5: assets_be_ptr
            Ty::Int(IntTy::U32), // 6: check_reg
            Ty::Unit,            // 7: unit_tmp
            Ty::RawPointer,      // 8: ws_ptr
            Ty::RawPointer,      // 9: res_ptr
            Ty::RawPointer,      // 10: key_buf
            Ty::RawPointer,      // 11: tmp_pfx
            Ty::RawPointer,      // 12: tmp_dst
            Ty::RawPointer,      // 13: p_delta_mag
            Ty::RawPointer,      // 14: p_current
            Ty::RawPointer,      // 15: p_next
            Ty::RawPointer,      // 16: p_abs_cap
            Ty::RawPointer,      // 17: p_rel_cap
            Ty::RawPointer,      // 18: p_first_ta
            Ty::RawPointer,      // 19: p_wad
            Ty::RawPointer,      // 20: p_max_rel
            Ty::Int(IntTy::U8),  // 21: delta_neg_u8
            Ty::Int(IntTy::U8),  // 22: id_count_u8
            Ty::Int(IntTy::U32), // 23: delta_neg
            Ty::Int(IntTy::U32), // 24: id_count
            Ty::RawPointer,      // 25: ids_base
            Ty::Int(IntTy::U32), // 26: idx
            Ty::RawPointer,      // 27: id_ptr
            Ty::Bool,            // 28: has_first_ta
            Ty::Bool,            // 29: is_dealloc_b
            Ty::Int(IntTy::U32), // 30: ret_len_u32
            Ty::Int(IntTy::U64), // 31: ret_len_u64
            Ty::Int(IntTy::U64), // 32: report_res
            Ty::Int(IntTy::U64), // 33: ptr64
            Ty::Int(IntTy::U64), // 34: ret_desc
        ],
        entry: Entry::Start,
        body,
    }
}

fn build_thin_entry_fn(id: u64, name: &str, is_deallocate: u64) -> Function {
    let body = vec![
        call_fn(
            2,
            ID_FN_EXEC_ALLOCATION,
            vec![
                Operand::Copy(0),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), is_deallocate),
            ],
        ),
        Statement::Return(Operand::Copy(2)),
    ];
    Function {
        id,
        name: name.to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![Ty::Int(IntTy::U64)],
        entry: Entry::Start,
        body,
    }
}

/// Read-only warmup view entrypoint (`EXPORT_FLAG_VIEW_V1`):
/// warms every present storage key touched by `a_allocate` / `b_deallocate`
/// without performing any `STORAGE_WRITE`, returning 32-byte BE `first_total_assets`.
fn build_warmup_view_fn(
    is_adapter_pfx_len: u64,
    reg_key_len: u64,
    alloc_pfx_len: u64,
    abs_cap_pfx_len: u64,
    rel_cap_pfx_len: u64,
    first_ta_key_len: u64,
) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: 0 = AdapterRes, 1 = KeyBuf, 2 = U256Slot, 3 = MockCallRec
    // Vars:
    //  2 = cond (bool)
    //  3 = input_ref (RawPointer)
    //  4 = res_ptr (RawPointer)
    //  5 = key_buf (RawPointer)
    //  6 = u256_tmp (RawPointer)
    //  7 = mcall_tmp (RawPointer)
    //  8 = tmp_pfx (RawPointer)
    //  9 = tmp_dst (RawPointer)
    // 10 = unit_tmp (Unit)
    // 11 = desc (u64)
    // 12 = id_count_u8 (u8)
    // 13 = id_count (u32)
    // 14 = ids_base (RawPointer)
    // 15 = idx (u32)
    // 16 = id_ptr (RawPointer)
    // 17 = ptr64 (u64)
    // 18 = ret_desc (u64)
    let _ = (is_adapter_pfx_len, reg_key_len);
    let madp_pfx_len = MOCK_ADAPTER_PREFIX.len() as u64;
    let madp_key_len = madp_pfx_len + 20;
    let mcall_pfx_len = MOCK_CALL_PREFIX.len() as u64;
    let mcall_key_len = mcall_pfx_len + 20;
    let alloc_key_len = alloc_pfx_len + 32;
    let abs_cap_key_len = abs_cap_pfx_len + 32;
    let rel_cap_key_len = rel_cap_pfx_len + 32;

    let mut id_loop = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ge,
                Ty::Int(IntTy::U32),
                Operand::Copy(15),
                Operand::Copy(13),
            ),
        ),
        Statement::Cond(Operand::Copy(2), vec![Statement::Exit(1)], Vec::new()),
        Statement::Assign(
            16,
            Rvalue::AddressOf(Place {
                pointer: Operand::Copy(14),
                ty: Ty::Term(2),
                projections: vec![Projection::Further(Operand::Copy(15))],
            }),
        ),
    ];
    id_loop.extend(build_key2_stmts(
        ID_STATIC_ALLOC_PFX,
        alloc_pfx_len,
        16,
        32,
        5,
        8,
        9,
        10,
    ));
    id_loop.push(call_fn(
        10,
        ID_FN_READ_U256,
        vec![
            Operand::Copy(5),
            Operand::Constant(Ty::Int(IntTy::U32), alloc_key_len),
            Operand::Copy(6),
        ],
    ));
    id_loop.extend(build_key2_stmts(
        ID_STATIC_ABS_CAP_PFX,
        abs_cap_pfx_len,
        16,
        32,
        5,
        8,
        9,
        10,
    ));
    id_loop.push(call_fn(
        10,
        ID_FN_READ_U256,
        vec![
            Operand::Copy(5),
            Operand::Constant(Ty::Int(IntTy::U32), abs_cap_key_len),
            Operand::Copy(6),
        ],
    ));
    id_loop.extend(build_key2_stmts(
        ID_STATIC_REL_CAP_PFX,
        rel_cap_pfx_len,
        16,
        32,
        5,
        8,
        9,
        10,
    ));
    id_loop.extend([
        call_fn(
            10,
            ID_FN_READ_U256,
            vec![
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), rel_cap_key_len),
                Operand::Copy(6),
            ],
        ),
        Statement::Assign(
            15,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Copy(15),
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            ),
        ),
    ]);

    let mut inner = Vec::new();
    // Warm allowlist + registry + optional registry membership (read-only).
    inner.push(call_fn(
        10,
        ID_FN_REQUIRE_ADAPTER,
        vec![Operand::Copy(3), Operand::Constant(Ty::Int(IntTy::U32), 1)],
    ));
    // Warm mock adapter config key.
    inner.extend(build_key2_stmts(
        ID_STATIC_MADP_PFX,
        madp_pfx_len,
        3,
        20,
        5,
        8,
        9,
        10,
    ));
    inner.extend([
        Statement::Assign(
            11,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(5),
                    Operand::Constant(Ty::Int(IntTy::U32), madp_key_len),
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), ADAPTER_RES_MAX_BYTES),
                ],
            ),
        ),
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(11),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        abort_if(2),
    ]);
    // Warm mock adapter call record key (if present).
    inner.extend(build_key2_stmts(
        ID_STATIC_MCALL_PFX,
        mcall_pfx_len,
        3,
        20,
        5,
        8,
        9,
        10,
    ));
    inner.extend([
        Statement::Assign(
            11,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(5),
                    Operand::Constant(Ty::Int(IntTy::U32), mcall_key_len),
                    Operand::Copy(7),
                    Operand::Constant(Ty::Int(IntTy::U32), MCALL_RECORD_BYTES),
                ],
            ),
        ),
        // Warm per-id cap slots.
        Statement::Assign(12, Rvalue::Load(place_field(4, 0, 1))),
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U8),
                Operand::Copy(12),
                Operand::Constant(Ty::Int(IntTy::U8), MAX_RETURNED_IDS as u64),
            ),
        ),
        abort_if(2),
        Statement::Assign(
            13,
            Rvalue::Cast(Ty::Int(IntTy::U8), Ty::Int(IntTy::U32), Operand::Copy(12)),
        ),
        Statement::Assign(14, Rvalue::AddressOf(place_field(4, 0, 3))),
        Statement::Assign(
            15,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Block(vec![Statement::Loop(id_loop)]),
        // Warm `first_total_assets` and write its 32-byte BE value to `input_ref`.
        Statement::Assign(8, Rvalue::StaticPointer(ID_STATIC_FIRST_TA_KEY)),
        call_fn(
            10,
            ID_FN_READ_U256,
            vec![
                Operand::Copy(8),
                Operand::Constant(Ty::Int(IntTy::U32), first_ta_key_len),
                Operand::Copy(6),
            ],
        ),
        call_fn(
            10,
            ID_FN_SWAP_U256,
            vec![Operand::Copy(6), Operand::Copy(3)],
        ),
    ]);

    let body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), CALL_INPUT_LEN),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(
            4,
            Ty::Term(0),
            vec![Statement::WithStorage(
                5,
                Ty::Term(1),
                vec![Statement::WithStorage(
                    6,
                    Ty::Term(2),
                    vec![Statement::WithStorage(7, Ty::Term(3), inner)],
                )],
            )],
        ),
        Statement::Assign(
            17,
            Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(0)),
        ),
        Statement::Assign(
            18,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(17),
                Operand::Constant(Ty::Int(IntTy::U64), 32u64 << 32),
            ),
        ),
        Statement::Return(Operand::Copy(18)),
    ];

    Function {
        id: ID_FN_WARMUP_VIEW,
        name: "c_warmup_view".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_ADAPTER_RES, Vec::new()),
                Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
                Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
                Term::Named(ID_TYPE_MCALL_REC, Vec::new()),
            ],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 2: cond
            Ty::RawPointer,      // 3: input_ref
            Ty::RawPointer,      // 4: res_ptr
            Ty::RawPointer,      // 5: key_buf
            Ty::RawPointer,      // 6: u256_tmp
            Ty::RawPointer,      // 7: mcall_tmp
            Ty::RawPointer,      // 8: tmp_pfx
            Ty::RawPointer,      // 9: tmp_dst
            Ty::Unit,            // 10: unit_tmp
            Ty::Int(IntTy::U64), // 11: desc
            Ty::Int(IntTy::U8),  // 12: id_count_u8
            Ty::Int(IntTy::U32), // 13: id_count
            Ty::RawPointer,      // 14: ids_base
            Ty::Int(IntTy::U32), // 15: idx
            Ty::RawPointer,      // 16: id_ptr
            Ty::Int(IntTy::U64), // 17: ptr64
            Ty::Int(IntTy::U64), // 18: ret_desc
        ],
        entry: Entry::Start,
        body,
    }
}

fn allocation_type_decls() -> Vec<Declaration> {
    let u256_slot = Declaration {
        id: ID_TYPE_U256_SLOT,
        name: "U256Slot".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U64); 4]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let muldiv_input = Declaration {
        id: ID_TYPE_MULDIV_INPUT,
        name: "MulDivInput".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
            },
            variants: vec![vec![Ty::Term(0); 3]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let addr20 = Declaration {
        id: ID_TYPE_ADDR20,
        name: "Addr20".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U8); 20]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let key_buf = Declaration {
        id: ID_TYPE_KEY_BUF,
        name: "KeyBuf".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U8); 80]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let adapter_res = Declaration {
        id: ID_TYPE_ADAPTER_RES,
        name: "AdapterRes".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
            },
            variants: vec![vec![
                Ty::Int(IntTy::U8), // 0: delta_neg (offset 0)
                Ty::Int(IntTy::U8), // 1: id_count (offset 1)
                Ty::Term(0),        // 2: delta_mag_be (offset 8)
                Ty::Term(0),        // 3: id0 (offset 40)
                Ty::Term(0),        // 4: id1 (offset 72)
                Ty::Term(0),        // 5: id2 (offset 104)
                Ty::Term(0),        // 6: id3 (offset 136)
            ]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let mcall_rec = Declaration {
        id: ID_TYPE_MCALL_REC,
        name: "MockCallRec".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
            },
            variants: vec![vec![
                Ty::Int(IntTy::U64), // 0: call_count (offset 0)
                Ty::Int(IntTy::U8),  // 1: is_deallocate (offset 8)
                Ty::Term(0),         // 2: assets_be (offset 16)
            ]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let alloc_ws = Declaration {
        id: ID_TYPE_ALLOC_WS,
        name: "AllocWorkspace".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
            },
            variants: vec![vec![Ty::Term(0); 8]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    vec![
        u256_slot,
        muldiv_input,
        addr20,
        key_buf,
        adapter_res,
        mcall_rec,
        alloc_ws,
    ]
}

struct LoweredMorphoAllocationSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    function_count: usize,
    code_bytes: usize,
    static_count: usize,
}

fn build_lowered_morpho_allocation_slice() -> LoweredMorphoAllocationSlice {
    let pfx_is_adapter = map_key_prefix(adapter::MODULE, "is_adapter", 20);
    let key_registry = scalar_key(adapter::MODULE, "adapter_registry");
    let key_first_ta = scalar_key(caps::MODULE, "first_total_assets");
    let pfx_alloc = map_key_prefix(caps::MODULE, "allocation", 32);
    let pfx_abs_cap = map_key_prefix(caps::MODULE, "absolute_cap", 32);
    let pfx_rel_cap = map_key_prefix(caps::MODULE, "relative_cap", 32);

    let mut declarations = allocation_type_decls();
    for (ty_id, st_id, name, bytes) in [
        (
            ID_TYPE_STATIC_IS_ADAPTER_PFX,
            ID_STATIC_IS_ADAPTER_PFX,
            "pfx_is_adapter",
            pfx_is_adapter.as_slice(),
        ),
        (
            ID_TYPE_STATIC_REGISTRY_KEY,
            ID_STATIC_REGISTRY_KEY,
            "k_adapter_registry",
            key_registry.as_slice(),
        ),
        (
            ID_TYPE_STATIC_FIRST_TA_KEY,
            ID_STATIC_FIRST_TA_KEY,
            "k_first_total_assets",
            key_first_ta.as_slice(),
        ),
        (
            ID_TYPE_STATIC_ALLOC_PFX,
            ID_STATIC_ALLOC_PFX,
            "pfx_caps_allocation",
            pfx_alloc.as_slice(),
        ),
        (
            ID_TYPE_STATIC_ABS_CAP_PFX,
            ID_STATIC_ABS_CAP_PFX,
            "pfx_caps_absolute_cap",
            pfx_abs_cap.as_slice(),
        ),
        (
            ID_TYPE_STATIC_REL_CAP_PFX,
            ID_STATIC_REL_CAP_PFX,
            "pfx_caps_relative_cap",
            pfx_rel_cap.as_slice(),
        ),
        (
            ID_TYPE_STATIC_MREG_PFX,
            ID_STATIC_MREG_PFX,
            "pfx_mock_registry",
            MOCK_REG_PREFIX,
        ),
        (
            ID_TYPE_STATIC_MADP_PFX,
            ID_STATIC_MADP_PFX,
            "pfx_mock_adapter",
            MOCK_ADAPTER_PREFIX,
        ),
        (
            ID_TYPE_STATIC_MCALL_PFX,
            ID_STATIC_MCALL_PFX,
            "pfx_mock_call",
            MOCK_CALL_PREFIX,
        ),
    ] {
        let (ty_decl, st_decl) = bytes_static_decls(ty_id, st_id, name, bytes);
        declarations.push(ty_decl);
        declarations.push(st_decl);
    }

    let program = MirProgram {
        functions: vec![
            build_thin_entry_fn(ID_FN_ALLOCATE, "a_allocate", 0),
            build_thin_entry_fn(ID_FN_DEALLOCATE, "b_deallocate", 1),
            build_warmup_view_fn(
                pfx_is_adapter.len() as u64,
                key_registry.len() as u64,
                pfx_alloc.len() as u64,
                pfx_abs_cap.len() as u64,
                pfx_rel_cap.len() as u64,
                key_first_ta.len() as u64,
            ),
            build_exec_allocation_helper(
                pfx_alloc.len() as u64,
                pfx_abs_cap.len() as u64,
                pfx_rel_cap.len() as u64,
                key_first_ta.len() as u64,
            ),
            build_require_adapter_helper(pfx_is_adapter.len() as u64, key_registry.len() as u64),
            build_registry_check_helper(),
            build_mock_adapter_dispatch_helper(),
            build_copy_bytes_helper(),
            build_swap_u256_helper(),
            build_u256_is_zero_helper(),
            build_u256_lt_helper(),
            build_u256_add_checked_helper(),
            build_u256_sub_checked_helper(),
            build_u256_add_signed_helper(),
            build_muldiv256_helper(),
            build_read_bool_helper(),
            build_read_addr20_nonzero_helper(),
            build_read_u256_helper(),
            build_write_u256_helper(),
        ],
        declarations,
        roots: vec![ID_FN_ALLOCATE, ID_FN_DEALLOCATE, ID_FN_WARMUP_VIEW],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("full-width Morpho allocation MIR lowers directly");
    assert_eq!(lowered.image.functions.len(), 19);
    assert_eq!(
        lowered.entry_points,
        vec![FN_ALLOCATE_IDX, FN_DEALLOCATE_IDX, FN_WARMUP_VIEW_IDX]
    );

    // Verify direct syscall bindings (STORAGE_READ=3, STORAGE_WRITE=4, EMIT_LOG=6, MULDIV256=11)
    // exist in the lowered code section with zero bytecode patching.
    for syscall_id in [
        v1::STORAGE_READ,
        v1::STORAGE_WRITE,
        v1::EMIT_LOG,
        v1::MULDIV256,
    ] {
        let instr = [
            (Opcode::Syscall.to_u16() & 0xFF) as u8,
            (Opcode::Syscall.to_u16() >> 8) as u8,
            (syscall_id as u16 & 0xFF) as u8,
            (syscall_id as u16 >> 8) as u8,
        ];
        assert!(
            lowered.image.code.windows(4).any(|w| w == instr),
            "lowered code section must contain direct SYSCALL {syscall_id}"
        );
    }

    lowered.image.exports = vec![
        ExportEntry {
            selector_id: SEL_ALLOCATE,
            func_idx: FN_ALLOCATE_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_DEALLOCATE,
            func_idx: FN_DEALLOCATE_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_WARMUP_VIEW,
            func_idx: FN_WARMUP_VIEW_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
    ];

    let bytecode = lowered.encode();
    let validated = vm_interp::validate_bytecode(&bytecode)
        .expect("lowered allocation .rvm container must pass vm_interp::validate_bytecode");
    assert_eq!(validated.exports().len(), 3);
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered allocation .rvm container must pass manifest-free validation");
    let program_id = canonical_bytecode_hash(&bytecode).expect("canonical bytecode hash");

    LoweredMorphoAllocationSlice {
        bytecode,
        program_id,
        function_count: lowered.image.functions.len(),
        code_bytes: lowered.image.code.len(),
        static_count: lowered.image.statics.len(),
    }
}

// ============================================================================
// VM execution + staged host port settlement / atomic rollback helpers
// ============================================================================

fn run_vm_raw_entry(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    entry_fn: u32,
    raw_input: &[u8],
    budget: Gas,
) -> Result<(Vec<u8>, Gas), ErrorCode> {
    let mut interp = Interpreter::new_with_entry(
        bytecode,
        DEFAULT_MEMORY_SIZE_BYTES_V1,
        budget,
        entry_fn,
        raw_input,
    )
    .map_err(|err| err.code())?;

    match interp.run(host, u64::MAX) {
        Ok(ExitReason::Return(descriptor)) => {
            let out_bytes = copy_return_bytes_from_guest(descriptor, &interp.memory)
                .map_err(|_| ErrorCode::OutOfBounds)?;
            Ok((out_bytes, interp.gas.consumed()))
        }
        Err(RunError::Trap(vm_err)) => Err(vm_err.code()),
        Err(RunError::StepLimit) => Err(ErrorCode::OutOfGas),
    }
}

/// Execute lowered `.rvm` `a_allocate(adapter, assets)` with staged host
/// `MemoryAssetPort::transfer(VAULT, adapter, assets)` and atomic rollback on
/// VM trap, asset transfer failure, or storage commit failure.
fn execute_staged_allocate_u256(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    ports: &mut HostAllocationPorts,
    adapter_addr: Address,
    assets: U256,
    budget: Gas,
) -> Result<(I256, Vec<Bytes32>, Vec<u8>, Gas), ErrorCode> {
    let raw_input = encode_call_input(adapter_addr, assets);
    match run_vm_raw_entry(bytecode, host, FN_ALLOCATE_IDX, &raw_input, budget) {
        Ok((ret_bytes, gas_used)) => {
            let (change, ids) = decode_allocation_return(&ret_bytes)?;
            let mut cs = host.take_change_set(&ret_bytes);
            let ports_snapshot = ports.clone();
            if ports
                .asset
                .transfer(VAULT_ADDR, adapter_addr, assets)
                .is_err()
            {
                *ports = ports_snapshot;
                host.finish_vm_failure(ErrorCode::HostError);
                return Err(ErrorCode::HostError);
            }
            ports.record_settlement(adapter_addr, false, assets, change, ids.clone());
            if let Err(code) = host.commit_storage_changes(&mut cs) {
                *ports = ports_snapshot;
                host.finish_vm_failure(code);
                return Err(code);
            }
            host.finish_change_set(&cs);
            Ok((change, ids, ret_bytes, gas_used))
        }
        Err(code) => {
            host.finish_vm_failure(code);
            Err(code)
        }
    }
}

/// Execute lowered `.rvm` `b_deallocate(adapter, assets)` with staged host
/// `MemoryAssetPort::transfer_from(VAULT, adapter, VAULT, assets)` and atomic
/// rollback on VM trap, asset transfer failure, or storage commit failure.
fn execute_staged_deallocate_u256(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    ports: &mut HostAllocationPorts,
    adapter_addr: Address,
    assets: U256,
    budget: Gas,
) -> Result<(I256, Vec<Bytes32>, Vec<u8>, Gas), ErrorCode> {
    let raw_input = encode_call_input(adapter_addr, assets);
    match run_vm_raw_entry(bytecode, host, FN_DEALLOCATE_IDX, &raw_input, budget) {
        Ok((ret_bytes, gas_used)) => {
            let (change, ids) = decode_allocation_return(&ret_bytes)?;
            let mut cs = host.take_change_set(&ret_bytes);
            let ports_snapshot = ports.clone();
            if ports
                .asset
                .transfer_from(VAULT_ADDR, adapter_addr, VAULT_ADDR, assets)
                .is_err()
            {
                *ports = ports_snapshot;
                host.finish_vm_failure(ErrorCode::HostError);
                return Err(ErrorCode::HostError);
            }
            ports.record_settlement(adapter_addr, true, assets, change, ids.clone());
            if let Err(code) = host.commit_storage_changes(&mut cs) {
                *ports = ports_snapshot;
                host.finish_vm_failure(code);
                return Err(code);
            }
            host.finish_change_set(&cs);
            Ok((change, ids, ret_bytes, gas_used))
        }
        Err(code) => {
            host.finish_vm_failure(code);
            Err(code)
        }
    }
}

fn expected_cold_vs_warm_delta(present_reads: &[(usize, u64)]) -> Gas {
    let schedule = GasSchedule::v1();
    let limits = ResourceLimits::default_limits();
    let cold = schedule.storage_read(false);
    let warm = schedule.storage_read(true);
    present_reads
        .iter()
        .map(|&(key_len, out_len)| {
            let key_words = words32(key_len as u64);
            let out_words = words32(out_len + limits.max_storage_value_bytes);
            let cold_cost =
                cold.base + cold.per_32b_input * key_words + cold.per_32b_output * out_words;
            let warm_cost =
                warm.base + warm.per_32b_input * key_words + warm.per_32b_output * out_words;
            cold_cost - warm_cost
        })
        .sum()
}

/// Seed identical Morpho Vault V2 allocation pre-state (caps, allowlist,
/// registry, full-width initial allocations, and ERC-20 asset balances).
fn seed_morpho_allocation_state<S: VaultStorage>(storage: &mut S) -> MemoryAssetPort {
    adapter::add_adapter(storage, ADAPTER_A).expect("add adapter A");
    adapter::add_adapter(storage, ADAPTER_B).expect("add adapter B");
    adapter::add_adapter(storage, ADAPTER_UNCONFIGURED).expect("add unconfigured adapter");
    adapter::set_adapter_registry(storage, REGISTRY_ADDR).expect("set registry");

    caps::set_first_total_assets_if_unset(storage, INITIAL_FIRST_TOTAL_ASSETS)
        .expect("set first_total_assets");

    let third_wad = U256::WAD.checked_div(U256::from_u64(3)).expect("wad / 3");
    caps::increase_absolute_cap(storage, ID_0, ID0_ABS_CAP).expect("id0 abs cap");
    caps::increase_relative_cap(storage, ID_0, third_wad).expect("id0 rel cap");
    caps::increase_absolute_cap(storage, ID_1, ID1_ABS_CAP).expect("id1 abs cap");
    caps::increase_relative_cap(storage, ID_1, U256::WAD).expect("id1 rel cap");
    caps::increase_absolute_cap(storage, ID_2, u256_from_be_limbs([0, 0, 5, 0]))
        .expect("id2 abs cap");
    caps::increase_relative_cap(
        storage,
        ID_2,
        U256::WAD.checked_div(U256::from_u64(5)).expect("wad / 5"),
    )
    .expect("id2 rel cap");

    // Seed initial full-width allocations via canonical storage_codec keys.
    storage.put(
        &map_key(caps::MODULE, "allocation", &ID_0),
        &INITIAL_ID0_ALLOC.to_be_bytes(),
    );
    storage.put(
        &map_key(caps::MODULE, "allocation", &ID_1),
        &INITIAL_ID1_ALLOC.to_be_bytes(),
    );

    let mut asset_port = MemoryAssetPort::new(ASSET_DECIMALS);
    asset_port
        .mint(VAULT_ADDR, INITIAL_VAULT_IDLE_ASSETS)
        .expect("mint vault idle");
    asset_port
        .mint(ADAPTER_A, INITIAL_ADAPTER_A_ASSETS)
        .expect("mint adapter A");
    asset_port.set_allowance(ADAPTER_A, VAULT_ADDR, INITIAL_ADAPTER_A_ALLOWANCE);
    asset_port
        .mint(ADAPTER_B, INITIAL_ADAPTER_A_ASSETS)
        .expect("mint adapter B");
    asset_port.set_allowance(ADAPTER_B, VAULT_ADDR, INITIAL_ADAPTER_A_ALLOWANCE);
    asset_port
}

fn seed_vm_mock_ports<S: VaultStorage>(storage: &mut S, ids: &[Bytes32], change: I256) {
    set_vm_registry_member(storage, REGISTRY_ADDR, ADAPTER_A, true);
    set_vm_registry_member(storage, REGISTRY_ADDR, ADAPTER_UNCONFIGURED, true);
    // ADAPTER_B is allowlisted but intentionally NOT registered in REGISTRY_ADDR.
    configure_vm_adapter(storage, ADAPTER_A, ids, change);
    configure_vm_adapter(storage, ADAPTER_B, ids, change);
    seed_vm_adapter_call_zero(storage, ADAPTER_A);
    seed_vm_adapter_call_zero(storage, ADAPTER_B);
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn lowered_morpho_u256_allocation_matches_reference_oracle_and_measures_cold_warm_gas() {
    let slice = build_lowered_morpho_allocation_slice();

    // Verify full-width inputs exceed u64::MAX and trigger cross-limb carry/borrow.
    assert!(INITIAL_FIRST_TOTAL_ASSETS > U256::from_u64(u64::MAX));
    assert!(INITIAL_ID0_ALLOC > U256::from_u64(u64::MAX));
    assert!(ALLOCATE_ASSETS > U256::from_u64(u64::MAX));
    assert!(DEALLOCATE_ASSETS > U256::from_u64(u64::MAX));
    let ids_batch = vec![ID_0, ID_1];
    let alloc_delta = I256::from_u256(ALLOCATE_ASSETS);
    let dealloc_delta = I256::from_parts(true, DEALLOCATE_ASSETS);

    // 1. Run independent Rust reference oracle (`rattle_morpho_v2::allocation`).
    let mut ref_storage = MemoryStorage::new();
    let mut ref_asset = seed_morpho_allocation_state(&mut ref_storage);
    let mut ref_adapters = MockAdapterPort::new();
    let mut ref_registry = MockAdapterRegistry::new();
    ref_registry.register(ADAPTER_A);
    ref_adapters
        .configure_adapter(ADAPTER_A, ids_batch.clone(), U256::ZERO, alloc_delta)
        .expect("ref configure adapter");

    let ref_alloc_ids = allocation::allocate(
        &mut ref_storage,
        &mut ref_adapters,
        &ref_registry,
        ADAPTER_A,
        b"",
        ALLOCATE_ASSETS,
        allocation::allocate_selector(),
        ALLOCATOR_ADDR,
    )
    .expect("reference allocate");
    ref_asset
        .transfer(VAULT_ADDR, ADAPTER_A, ALLOCATE_ASSETS)
        .expect("reference allocate asset transfer");
    assert_eq!(ref_alloc_ids, ids_batch);
    let ref_after_alloc_storage = ref_storage.clone();
    let ref_after_alloc_asset = ref_asset.clone();

    ref_adapters
        .set_allocation_delta(ADAPTER_A, dealloc_delta)
        .expect("ref set dealloc delta");
    let ref_dealloc_ids = allocation::deallocate(
        &mut ref_storage,
        &mut ref_adapters,
        ADAPTER_A,
        b"",
        DEALLOCATE_ASSETS,
        allocation::deallocate_selector(),
        SENTINEL_ADDR,
    )
    .expect("reference deallocate");
    ref_asset
        .transfer_from(VAULT_ADDR, ADAPTER_A, VAULT_ADDR, DEALLOCATE_ASSETS)
        .expect("reference deallocate asset transfer_from");
    assert_eq!(ref_dealloc_ids, ids_batch);
    let ref_after_dealloc_storage = ref_storage.clone();
    let ref_after_dealloc_asset = ref_asset.clone();

    // 2. COLD allocate (fresh NearHost / empty warm_keys).
    let cold_alloc_kv = Rc::new(RefCell::new(KvState::default()));
    let mut cold_alloc_view = NamespacedKvView::new(cold_alloc_kv.clone(), slice.program_id);
    let mut cold_alloc_ports =
        HostAllocationPorts::new(seed_morpho_allocation_state(&mut cold_alloc_view));
    seed_vm_mock_ports(&mut cold_alloc_view, &ids_batch, alloc_delta);
    let mut cold_alloc_host = NearHost::new(
        TestNearBackend::new(cold_alloc_kv.clone()),
        slice.program_id,
        false,
    );

    let (vm_alloc_change, vm_alloc_ids, vm_alloc_ret, cold_alloc_gas) =
        execute_staged_allocate_u256(
            &slice.bytecode,
            &mut cold_alloc_host,
            &mut cold_alloc_ports,
            ADAPTER_A,
            ALLOCATE_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect("cold lowered allocate succeeds");
    assert_eq!(vm_alloc_change, alloc_delta);
    assert_eq!(vm_alloc_ids, ref_alloc_ids);
    assert_eq!(cold_alloc_view.morpho_snapshot(), ref_after_alloc_storage);
    assert_eq!(cold_alloc_ports.asset, ref_after_alloc_asset);
    // ID_0 has rel_cap = WAD/3 (calls MULDIV256 once); ID_1 has rel_cap = WAD (bypasses MULDIV256).
    assert_eq!(cold_alloc_kv.borrow().muldiv_calls, 1);
    assert_eq!(
        read_vm_adapter_call(&cold_alloc_view, ADAPTER_A),
        Some((1, false, ALLOCATE_ASSETS))
    );
    assert_eq!(
        cold_alloc_kv.borrow().logs,
        vec![encode_log_frame(&[], &vm_alloc_ret)]
    );

    // 3. WARM allocate (identical pre-state, warmed via read-only `c_warmup_view` on the same NearHost).
    let warm_alloc_kv = Rc::new(RefCell::new(KvState::default()));
    let mut warm_alloc_view = NamespacedKvView::new(warm_alloc_kv.clone(), slice.program_id);
    let mut warm_alloc_ports =
        HostAllocationPorts::new(seed_morpho_allocation_state(&mut warm_alloc_view));
    seed_vm_mock_ports(&mut warm_alloc_view, &ids_batch, alloc_delta);
    let mut warm_alloc_host = NearHost::new(
        TestNearBackend::new(warm_alloc_kv.clone()),
        slice.program_id,
        false,
    );

    let warmup_input = encode_call_input(ADAPTER_A, ALLOCATE_ASSETS);
    let (warmup_bytes, warmup_gas) = run_vm_raw_entry(
        &slice.bytecode,
        &mut warm_alloc_host,
        FN_WARMUP_VIEW_IDX,
        &warmup_input,
        VM_GAS_BUDGET,
    )
    .expect("warmup view succeeds");
    assert_eq!(
        warmup_bytes.as_slice(),
        &INITIAL_FIRST_TOTAL_ASSETS.to_be_bytes()
    );
    assert_eq!(warm_alloc_kv.borrow().muldiv_calls, 0);

    let (vm_alloc_change_w, vm_alloc_ids_w, _, warm_alloc_gas) = execute_staged_allocate_u256(
        &slice.bytecode,
        &mut warm_alloc_host,
        &mut warm_alloc_ports,
        ADAPTER_A,
        ALLOCATE_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("warm lowered allocate succeeds");
    assert_eq!(vm_alloc_change_w, alloc_delta);
    assert_eq!(vm_alloc_ids_w, ref_alloc_ids);
    assert_eq!(
        warm_alloc_kv.borrow().entries,
        cold_alloc_kv.borrow().entries
    );
    assert_eq!(warm_alloc_ports, cold_alloc_ports);

    // 4. COLD deallocate (fresh NearHost against post-allocate state with negative delta).
    let cold_dealloc_kv = Rc::new(RefCell::new(KvState {
        entries: cold_alloc_kv.borrow().entries.clone(),
        ..Default::default()
    }));
    let mut cold_dealloc_view = NamespacedKvView::new(cold_dealloc_kv.clone(), slice.program_id);
    configure_vm_adapter(&mut cold_dealloc_view, ADAPTER_A, &ids_batch, dealloc_delta);
    let post_alloc_dealloc_entries = cold_dealloc_kv.borrow().entries.clone();
    let mut cold_dealloc_ports = cold_alloc_ports.clone();
    let mut cold_dealloc_host = NearHost::new(
        TestNearBackend::new(cold_dealloc_kv.clone()),
        slice.program_id,
        false,
    );

    let (vm_dealloc_change, vm_dealloc_ids, vm_dealloc_ret, cold_dealloc_gas) =
        execute_staged_deallocate_u256(
            &slice.bytecode,
            &mut cold_dealloc_host,
            &mut cold_dealloc_ports,
            ADAPTER_A,
            DEALLOCATE_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect("cold lowered deallocate succeeds");
    assert_eq!(vm_dealloc_change, dealloc_delta);
    assert_eq!(vm_dealloc_ids, ref_dealloc_ids);
    assert_eq!(
        cold_dealloc_view.morpho_snapshot(),
        ref_after_dealloc_storage
    );
    assert_eq!(cold_dealloc_ports.asset, ref_after_dealloc_asset);
    // Deallocate skips allocate-only relative cap checks -> 0 MULDIV256 calls.
    assert_eq!(cold_dealloc_kv.borrow().muldiv_calls, 0);
    assert_eq!(
        read_vm_adapter_call(&cold_dealloc_view, ADAPTER_A),
        Some((2, true, DEALLOCATE_ASSETS))
    );
    assert_eq!(
        cold_dealloc_kv.borrow().logs,
        vec![encode_log_frame(&[], &vm_dealloc_ret)]
    );

    // 5. WARM deallocate (warmed via `c_warmup_view` on fresh host over identical pre-deallocate state).
    let warm_dealloc_kv = Rc::new(RefCell::new(KvState {
        entries: post_alloc_dealloc_entries,
        ..Default::default()
    }));
    let mut warm_dealloc_ports = cold_alloc_ports.clone();
    let mut warm_dealloc_host = NearHost::new(
        TestNearBackend::new(warm_dealloc_kv.clone()),
        slice.program_id,
        false,
    );
    let (_, warmup_gas_2) = run_vm_raw_entry(
        &slice.bytecode,
        &mut warm_dealloc_host,
        FN_WARMUP_VIEW_IDX,
        &encode_call_input(ADAPTER_A, DEALLOCATE_ASSETS),
        VM_GAS_BUDGET,
    )
    .expect("post-allocate warmup view");
    assert_eq!(warmup_gas_2, warmup_gas);

    let (vm_dealloc_change_w, vm_dealloc_ids_w, _, warm_dealloc_gas) =
        execute_staged_deallocate_u256(
            &slice.bytecode,
            &mut warm_dealloc_host,
            &mut warm_dealloc_ports,
            ADAPTER_A,
            DEALLOCATE_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect("warm lowered deallocate succeeds");
    assert_eq!(vm_dealloc_change_w, dealloc_delta);
    assert_eq!(vm_dealloc_ids_w, ref_dealloc_ids);
    assert_eq!(
        warm_dealloc_kv.borrow().entries,
        cold_dealloc_kv.borrow().entries
    );
    assert_eq!(warm_dealloc_ports, cold_dealloc_ports);

    // 6. Repeat cold allocate on a fresh host to verify exact determinism.
    let repeat_kv = Rc::new(RefCell::new(KvState::default()));
    let mut repeat_view = NamespacedKvView::new(repeat_kv.clone(), slice.program_id);
    let mut repeat_ports = HostAllocationPorts::new(seed_morpho_allocation_state(&mut repeat_view));
    seed_vm_mock_ports(&mut repeat_view, &ids_batch, alloc_delta);
    let mut repeat_host = NearHost::new(
        TestNearBackend::new(repeat_kv.clone()),
        slice.program_id,
        false,
    );
    let (_, _, _, cold_alloc_gas_2) = execute_staged_allocate_u256(
        &slice.bytecode,
        &mut repeat_host,
        &mut repeat_ports,
        ADAPTER_A,
        ALLOCATE_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("repeat cold allocate");
    assert_eq!(cold_alloc_gas_2, cold_alloc_gas);

    // 7. Analytical cold-vs-warm storage delta proof for BOTH allocate (12 present keys)
    //    and deallocate (5 present keys), pairing each key length with its declared `out_len`.
    let alloc_present_reads = [
        (map_key(adapter::MODULE, "is_adapter", &ADAPTER_A).len(), 1),
        (scalar_key(adapter::MODULE, "adapter_registry").len(), 20),
        (mock_registry_key(REGISTRY_ADDR, ADAPTER_A).len(), 1),
        (
            mock_adapter_config_key(ADAPTER_A).len(),
            ADAPTER_RES_MAX_BYTES,
        ),
        (mock_adapter_call_key(ADAPTER_A).len(), MCALL_RECORD_BYTES),
        (map_key(caps::MODULE, "allocation", &ID_0).len(), 32),
        (map_key(caps::MODULE, "absolute_cap", &ID_0).len(), 32),
        (map_key(caps::MODULE, "relative_cap", &ID_0).len(), 32),
        (scalar_key(caps::MODULE, "first_total_assets").len(), 32),
        (map_key(caps::MODULE, "allocation", &ID_1).len(), 32),
        (map_key(caps::MODULE, "absolute_cap", &ID_1).len(), 32),
        (map_key(caps::MODULE, "relative_cap", &ID_1).len(), 32),
    ];
    let dealloc_present_reads = [
        (map_key(adapter::MODULE, "is_adapter", &ADAPTER_A).len(), 1),
        (
            mock_adapter_config_key(ADAPTER_A).len(),
            ADAPTER_RES_MAX_BYTES,
        ),
        (mock_adapter_call_key(ADAPTER_A).len(), MCALL_RECORD_BYTES),
        (map_key(caps::MODULE, "allocation", &ID_0).len(), 32),
        (map_key(caps::MODULE, "allocation", &ID_1).len(), 32),
    ];
    let expected_alloc_delta = expected_cold_vs_warm_delta(&alloc_present_reads);
    let expected_dealloc_delta = expected_cold_vs_warm_delta(&dealloc_present_reads);

    let schedule = GasSchedule::v1();
    let muldiv_entry = schedule
        .syscall(v1::MULDIV256)
        .expect("muldiv256 gas entry");
    let computed_muldiv_cost = schedule.syscall_dispatch_base()
        + muldiv_entry.base
        + muldiv_entry.per_32b_input * words32(v1::MULDIV256_INPUT_BYTES_V1)
        + muldiv_entry.per_32b_output * words32(v1::MULDIV256_OUTPUT_BYTES_V1);

    std::println!(
        "MORPHO_ALLOCATION_U256_SLICE_METRICS: rvm_bytes={} funcs={} code_bytes={} statics={}",
        slice.bytecode.len(),
        slice.function_count,
        slice.code_bytes,
        slice.static_count,
    );
    std::println!(
        "MORPHO_ALLOCATION_U256_GAS_MEASUREMENTS: warmup_view={} allocate_cold={} allocate_warm={} allocate_delta={} deallocate_cold={} deallocate_warm={} deallocate_delta={} muldiv256_syscall={}",
        warmup_gas,
        cold_alloc_gas,
        warm_alloc_gas,
        expected_alloc_delta,
        cold_dealloc_gas,
        warm_dealloc_gas,
        expected_dealloc_delta,
        computed_muldiv_cost,
    );

    assert_eq!(slice.bytecode.len(), PINNED_RVM_BYTES);
    assert_eq!(slice.code_bytes, PINNED_CODE_BYTES);
    assert!(warm_alloc_gas < cold_alloc_gas);
    assert!(warm_dealloc_gas < cold_dealloc_gas);
    assert_eq!(cold_alloc_gas - warm_alloc_gas, expected_alloc_delta);
    assert_eq!(cold_dealloc_gas - warm_dealloc_gas, expected_dealloc_delta);
    assert_eq!(expected_alloc_delta, PINNED_ALLOCATE_DELTA_GAS);
    assert_eq!(expected_dealloc_delta, PINNED_DEALLOCATE_DELTA_GAS);
    assert_eq!(warmup_gas, PINNED_WARMUP_VIEW_GAS);
    assert_eq!(cold_alloc_gas, PINNED_ALLOCATE_COLD_GAS);
    assert_eq!(warm_alloc_gas, PINNED_ALLOCATE_WARM_GAS);
    assert_eq!(cold_dealloc_gas, PINNED_DEALLOCATE_COLD_GAS);
    assert_eq!(warm_dealloc_gas, PINNED_DEALLOCATE_WARM_GAS);
    assert_eq!(computed_muldiv_cost, EXPECTED_MULDIV256_SYSCALL_GAS);
}

#[test]
fn duplicate_ids_signed_deltas_512bit_rel_cap_and_deallocate_cap_bypass_match_oracle() {
    let slice = build_lowered_morpho_allocation_slice();

    // Setup paired oracle + VM state.
    let mut ref_storage = MemoryStorage::new();
    let mut ref_asset = seed_morpho_allocation_state(&mut ref_storage);
    let mut ref_adapters = MockAdapterPort::new();
    let mut ref_registry = MockAdapterRegistry::new();
    ref_registry.register(ADAPTER_A);

    let vm_kv = Rc::new(RefCell::new(KvState::default()));
    let mut vm_view = NamespacedKvView::new(vm_kv.clone(), slice.program_id);
    let mut vm_ports = HostAllocationPorts::new(seed_morpho_allocation_state(&mut vm_view));
    seed_vm_mock_ports(&mut vm_view, &[], I256::ZERO);

    // 1. Duplicate ids `[ID_0, ID_1, ID_0]` with positive delta -> ID_0 applies twice, ID_1 once.
    let dup_ids = vec![ID_0, ID_1, ID_0];
    let step_pos = I256::from_u256(u256_from_be_limbs([0, 0, 1, 0x0000_0000_0000_1234]));
    let step_assets = U256::from_u64(500);

    ref_adapters
        .configure_adapter(ADAPTER_A, dup_ids.clone(), U256::ZERO, step_pos)
        .expect("ref dup");
    let ref_ids = allocation::allocate(
        &mut ref_storage,
        &mut ref_adapters,
        &ref_registry,
        ADAPTER_A,
        b"",
        step_assets,
        allocation::allocate_selector(),
        ALLOCATOR_ADDR,
    )
    .expect("oracle dup allocate");
    ref_asset
        .transfer(VAULT_ADDR, ADAPTER_A, step_assets)
        .expect("oracle dup transfer");

    configure_vm_adapter(&mut vm_view, ADAPTER_A, &dup_ids, step_pos);
    let mut host_1 = NearHost::new(TestNearBackend::new(vm_kv.clone()), slice.program_id, false);
    let (vm_change, vm_ids, _, _) = execute_staged_allocate_u256(
        &slice.bytecode,
        &mut host_1,
        &mut vm_ports,
        ADAPTER_A,
        step_assets,
        VM_GAS_BUDGET,
    )
    .expect("vm dup allocate");
    assert_eq!(vm_change, step_pos);
    assert_eq!(vm_ids, ref_ids);
    assert_eq!(vm_view.morpho_snapshot(), ref_storage);
    assert_eq!(vm_ports.asset, ref_asset);

    // 2. Negative signed delta on `allocate` (market loss) + non-canonical `-0` canonicalization.
    let neg_loss = I256::from_i64(-10_000);
    ref_adapters
        .configure_adapter(ADAPTER_A, vec![ID_0], U256::ZERO, neg_loss)
        .expect("ref neg loss");
    allocation::allocate(
        &mut ref_storage,
        &mut ref_adapters,
        &ref_registry,
        ADAPTER_A,
        b"",
        U256::ZERO,
        allocation::allocate_selector(),
        ALLOCATOR_ADDR,
    )
    .expect("oracle neg allocate");

    configure_vm_adapter(&mut vm_view, ADAPTER_A, &[ID_0], neg_loss);
    let mut host_2 = NearHost::new(TestNearBackend::new(vm_kv.clone()), slice.program_id, false);
    let (vm_neg_change, _, _, _) = execute_staged_allocate_u256(
        &slice.bytecode,
        &mut host_2,
        &mut vm_ports,
        ADAPTER_A,
        U256::ZERO,
        VM_GAS_BUDGET,
    )
    .expect("vm neg allocate");
    assert_eq!(vm_neg_change, neg_loss);
    assert_eq!(vm_view.morpho_snapshot(), ref_storage);

    // Non-canonical `-0` in raw adapter config storage (`delta_neg = 1, mag = 0`)
    // must canonicalize to `+0` and match `I256::ZERO`.
    let raw_neg_zero = encode_adapter_config_raw(1, U256::ZERO, &[ID_0]);
    vm_view.put(&mock_adapter_config_key(ADAPTER_A), &raw_neg_zero);
    let mut host_2b = NearHost::new(TestNearBackend::new(vm_kv.clone()), slice.program_id, false);
    let (vm_zero_change, vm_zero_ids, _, _) = execute_staged_allocate_u256(
        &slice.bytecode,
        &mut host_2b,
        &mut vm_ports,
        ADAPTER_A,
        U256::ZERO,
        VM_GAS_BUDGET,
    )
    .expect("vm canonicalized -0 allocate");
    assert_eq!(vm_zero_change, I256::ZERO);
    assert_eq!(vm_zero_ids, vec![ID_0]);
    assert_eq!(vm_view.morpho_snapshot(), ref_storage);

    // 3. Empty `ids` slice is a valid no-op matching `caps::update_allocation` / `allocation`.
    ref_adapters
        .configure_adapter(ADAPTER_A, Vec::new(), U256::ZERO, I256::from_i64(-999))
        .expect("ref empty");
    let ref_empty = allocation::allocate(
        &mut ref_storage,
        &mut ref_adapters,
        &ref_registry,
        ADAPTER_A,
        b"",
        U256::ZERO,
        allocation::allocate_selector(),
        ALLOCATOR_ADDR,
    )
    .expect("oracle empty allocate");
    configure_vm_adapter(&mut vm_view, ADAPTER_A, &[], I256::from_i64(-999));
    let mut host_3 = NearHost::new(TestNearBackend::new(vm_kv.clone()), slice.program_id, false);
    let (_, vm_empty, _, _) = execute_staged_allocate_u256(
        &slice.bytecode,
        &mut host_3,
        &mut vm_ports,
        ADAPTER_A,
        U256::ZERO,
        VM_GAS_BUDGET,
    )
    .expect("vm empty allocate");
    assert_eq!(vm_empty, ref_empty);
    assert!(vm_empty.is_empty());
    assert_eq!(vm_view.morpho_snapshot(), ref_storage);

    // 4. Duplicate ids on `deallocate` (`[ID_0, ID_0]` with `-700`) + registry bypass on ADAPTER_B
    //    (allowlisted, NOT in non-zero registry -> deallocate STILL succeeds)
    //    + caps lowered to 0 with positive interest delta on deallocate -> SUCCEEDS!
    caps::decrease_absolute_cap(&mut ref_storage, ID_0, U256::ZERO).expect("ref zero abs cap");
    caps::decrease_relative_cap(&mut ref_storage, ID_0, U256::ZERO).expect("ref zero rel cap");
    caps::decrease_absolute_cap(&mut vm_view, ID_0, U256::ZERO).expect("vm zero abs cap");
    caps::decrease_relative_cap(&mut vm_view, ID_0, U256::ZERO).expect("vm zero rel cap");

    let dup_dealloc = vec![ID_0, ID_0];
    let pos_interest = I256::from_i64(777);
    ref_adapters
        .configure_adapter(ADAPTER_B, dup_dealloc.clone(), U256::ZERO, pos_interest)
        .expect("ref adapter B");
    let ref_b_ids = allocation::deallocate(
        &mut ref_storage,
        &mut ref_adapters,
        ADAPTER_B,
        b"",
        U256::from_u64(100),
        allocation::deallocate_selector(),
        SENTINEL_ADDR,
    )
    .expect("oracle unregistered deallocate with zeroed caps and positive delta");
    ref_asset
        .transfer_from(VAULT_ADDR, ADAPTER_B, VAULT_ADDR, U256::from_u64(100))
        .expect("oracle adapter B transfer_from");

    configure_vm_adapter(&mut vm_view, ADAPTER_B, &dup_dealloc, pos_interest);
    let mut host_4 = NearHost::new(TestNearBackend::new(vm_kv.clone()), slice.program_id, false);
    let (vm_b_change, vm_b_ids, _, _) = execute_staged_deallocate_u256(
        &slice.bytecode,
        &mut host_4,
        &mut vm_ports,
        ADAPTER_B,
        U256::from_u64(100),
        VM_GAS_BUDGET,
    )
    .expect("vm unregistered deallocate with zeroed caps and positive delta");
    assert_eq!(vm_b_change, pos_interest);
    assert_eq!(vm_b_ids, ref_b_ids);
    assert_eq!(vm_view.morpho_snapshot(), ref_storage);
    assert_eq!(vm_ports.asset, ref_asset);

    // 5. Disabled registry (`adapter_registry == [0u8; 20]`): unregistered ADAPTER_B succeeds on allocate.
    adapter::set_adapter_registry(&mut ref_storage, ZERO_ADDR).expect("ref clear reg");
    adapter::set_adapter_registry(&mut vm_view, ZERO_ADDR).expect("vm clear reg");
    ref_adapters
        .configure_adapter(ADAPTER_B, vec![ID_1], U256::ZERO, I256::from_i64(250))
        .expect("ref B alloc");
    allocation::allocate(
        &mut ref_storage,
        &mut ref_adapters,
        &ref_registry,
        ADAPTER_B,
        b"",
        U256::from_u64(250),
        allocation::allocate_selector(),
        ALLOCATOR_ADDR,
    )
    .expect("oracle allocate with disabled registry");
    ref_asset
        .transfer(VAULT_ADDR, ADAPTER_B, U256::from_u64(250))
        .expect("oracle B transfer");

    configure_vm_adapter(&mut vm_view, ADAPTER_B, &[ID_1], I256::from_i64(250));
    let mut host_5 = NearHost::new(TestNearBackend::new(vm_kv.clone()), slice.program_id, false);
    execute_staged_allocate_u256(
        &slice.bytecode,
        &mut host_5,
        &mut vm_ports,
        ADAPTER_B,
        U256::from_u64(250),
        VM_GAS_BUDGET,
    )
    .expect("vm allocate with disabled registry");
    assert_eq!(vm_view.morpho_snapshot(), ref_storage);
    assert_eq!(vm_ports.asset, ref_asset);

    // 6. 512-bit intermediate `MULDIV256` relative-cap product (> 2^256) matches oracle.
    let huge_first_ta = u256_from_be_limbs([0x0000_0000_0000_0400, 0, 0, 7]);
    let rel_cap_id2 = caps::relative_cap(&ref_storage, ID_2);
    assert!(
        huge_first_ta.checked_mul(rel_cap_id2).is_err(),
        "first_total_assets * rel_cap must overflow 256 bits (strictly requires 512-bit MULDIV256)"
    );
    ref_storage.put(
        &scalar_key(caps::MODULE, "first_total_assets"),
        &huge_first_ta.to_be_bytes(),
    );
    vm_view.put(
        &scalar_key(caps::MODULE, "first_total_assets"),
        &huge_first_ta.to_be_bytes(),
    );
    ref_adapters
        .configure_adapter(ADAPTER_A, vec![ID_2], U256::ZERO, I256::from_i64(1_000))
        .expect("ref 512bit");
    allocation::allocate(
        &mut ref_storage,
        &mut ref_adapters,
        &ref_registry,
        ADAPTER_A,
        b"",
        U256::from_u64(1_000),
        allocation::allocate_selector(),
        ALLOCATOR_ADDR,
    )
    .expect("oracle 512-bit rel cap allocate");
    ref_asset
        .transfer(VAULT_ADDR, ADAPTER_A, U256::from_u64(1_000))
        .expect("oracle 512-bit transfer");

    let muldiv_before = vm_kv.borrow().muldiv_calls;
    configure_vm_adapter(&mut vm_view, ADAPTER_A, &[ID_2], I256::from_i64(1_000));
    let mut host_6 = NearHost::new(TestNearBackend::new(vm_kv.clone()), slice.program_id, false);
    execute_staged_allocate_u256(
        &slice.bytecode,
        &mut host_6,
        &mut vm_ports,
        ADAPTER_A,
        U256::from_u64(1_000),
        VM_GAS_BUDGET,
    )
    .expect("vm 512-bit rel cap allocate");
    assert_eq!(vm_kv.borrow().muldiv_calls, muldiv_before + 1);
    assert_eq!(vm_view.morpho_snapshot(), ref_storage);
    assert_eq!(vm_ports.asset, ref_asset);
}

#[test]
fn hostile_allocation_paths_trap_and_roll_back_storage_and_ports() {
    let slice = build_lowered_morpho_allocation_slice();

    // Helper to build a fresh paired oracle + VM fixture for isolated hostile tests.
    let new_fixture = || {
        let mut ref_storage = MemoryStorage::new();
        let ref_asset = seed_morpho_allocation_state(&mut ref_storage);
        let mut ref_adapters = MockAdapterPort::new();
        let mut ref_registry = MockAdapterRegistry::new();
        ref_registry.register(ADAPTER_A);
        ref_registry.register(ADAPTER_UNCONFIGURED);
        ref_adapters
            .configure_adapter(
                ADAPTER_A,
                vec![ID_0, ID_1],
                U256::ZERO,
                I256::from_u256(ALLOCATE_ASSETS),
            )
            .expect("ref adapter A");
        ref_adapters
            .configure_adapter(ADAPTER_B, vec![ID_0], U256::ZERO, I256::from_i64(100))
            .expect("ref adapter B");

        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let ports = HostAllocationPorts::new(seed_morpho_allocation_state(&mut view));
        seed_vm_mock_ports(&mut view, &[ID_0, ID_1], I256::from_u256(ALLOCATE_ASSETS));
        (
            ref_storage,
            ref_asset,
            ref_adapters,
            ref_registry,
            kv,
            ports,
        )
    };

    // Case 1: Malformed entry input lengths on all 3 entrypoints -> UserAbort, zero mutation.
    {
        let (_, _, _, _, kv, ports) = new_fixture();
        let snap_entries = kv.borrow().entries.clone();
        for (entry_fn, bad_in) in [
            (FN_ALLOCATE_IDX, &[][..]),
            (FN_ALLOCATE_IDX, &[0xAA; 20][..]),
            (FN_ALLOCATE_IDX, &[0xAA; 51][..]),
            (FN_ALLOCATE_IDX, &[0xAA; 53][..]),
            (FN_DEALLOCATE_IDX, &[0xBB; 32][..]),
            (FN_WARMUP_VIEW_IDX, &[0xCC; 10][..]),
        ] {
            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            let err = run_vm_raw_entry(&slice.bytecode, &mut host, entry_fn, bad_in, VM_GAS_BUDGET)
                .expect_err("malformed input length must abort");
            assert_eq!(err, ErrorCode::UserAbort);
            assert_eq!(kv.borrow().entries, snap_entries);
            assert!(kv.borrow().logs.is_empty());
        }
        let _ = ports;
    }

    // Case 2: Unknown / unlisted adapter (`NotAdapter`) on both allocate & deallocate
    //         and unconfigured adapter (`AdapterFailure`) on both allocate & deallocate.
    {
        let (mut ref_s, _, mut ref_adp, ref_reg, kv, mut ports) = new_fixture();
        let snap_entries = kv.borrow().entries.clone();
        let snap_ports = ports.clone();
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);

        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_UNLISTED,
                b"",
                U256::from_u64(10),
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut host,
                &mut ports,
                ADAPTER_UNLISTED,
                U256::from_u64(10),
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(
            allocation::deallocate(
                &mut ref_s,
                &mut ref_adp,
                ADAPTER_UNLISTED,
                b"",
                U256::from_u64(10),
                allocation::deallocate_selector(),
                SENTINEL_ADDR,
            ),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(
            execute_staged_deallocate_u256(
                &slice.bytecode,
                &mut host,
                &mut ports,
                ADAPTER_UNLISTED,
                U256::from_u64(10),
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        // Unconfigured allowlisted+registered adapter -> AdapterFailure.
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_UNCONFIGURED,
                b"",
                U256::from_u64(10),
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut host,
                &mut ports,
                ADAPTER_UNCONFIGURED,
                U256::from_u64(10),
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(
            allocation::deallocate(
                &mut ref_s,
                &mut ref_adp,
                ADAPTER_UNCONFIGURED,
                b"",
                U256::from_u64(10),
                allocation::deallocate_selector(),
                SENTINEL_ADDR,
            ),
            Err(VaultError::AdapterFailure)
        );
        assert_eq!(
            execute_staged_deallocate_u256(
                &slice.bytecode,
                &mut host,
                &mut ports,
                ADAPTER_UNCONFIGURED,
                U256::from_u64(10),
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(ports, snap_ports);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 3: Registry-denied adapter (`ADAPTER_B` allowlisted but unregistered in non-zero registry)
    //         aborts BEFORE adapter dispatch.
    {
        let (mut ref_s, _, mut ref_adp, ref_reg, kv, mut ports) = new_fixture();
        let snap_entries = kv.borrow().entries.clone();
        let snap_ports = ports.clone();
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_B,
                b"",
                U256::from_u64(100),
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::NotInAdapterRegistry)
        );
        assert_eq!(ref_adp.call_count(ADAPTER_B), 0);

        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut host,
                &mut ports,
                ADAPTER_B,
                U256::from_u64(100),
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        let view = NamespacedKvView::new(kv.clone(), slice.program_id);
        assert_eq!(
            read_vm_adapter_call(&view, ADAPTER_B),
            Some((0, false, U256::ZERO))
        );
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(ports, snap_ports);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 4: Zero-id (`[ID_0, ID_ZERO]`) on BOTH allocate (`ZeroAbsoluteCap`, even with delta == 0)
    //         and deallocate (`ZeroAllocation`) rolls back `ID_0` and adapter call record atomically.
    {
        let (mut ref_s, _, mut ref_adp, ref_reg, kv, mut ports) = new_fixture();
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        configure_vm_adapter(&mut view, ADAPTER_A, &[ID_0, ID_ZERO], I256::ZERO);
        ref_adp
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_ZERO], U256::ZERO, I256::ZERO)
            .expect("ref zero id");
        let snap_entries = kv.borrow().entries.clone();
        let snap_ports = ports.clone();

        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::ZeroAbsoluteCap)
        );
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut host,
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(ports, snap_ports);

        assert_eq!(
            allocation::deallocate(
                &mut ref_s,
                &mut ref_adp,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::deallocate_selector(),
                SENTINEL_ADDR,
            ),
            Err(VaultError::ZeroAllocation)
        );
        assert_eq!(
            execute_staged_deallocate_u256(
                &slice.bytecode,
                &mut host,
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(ports, snap_ports);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 5: Cap violations on allocate:
    //   5a) AbsoluteCapExceeded on second id and via duplicate id `[ID_0, ID_0]`
    //   5b) RelativeCapExceeded at exact `floor(first_ta * rel_cap / WAD) + 1` and via duplicate id
    //   5c) RelativeCapAboveOne (corrupt `rel_cap = WAD + 1`)
    //   5d) Per-iteration duplicate negative-delta breach (`alloc=150, abs_cap=100, [id,id], -30`)
    {
        let (mut ref_s, _, mut ref_adp, ref_reg, kv, mut ports) = new_fixture();
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let fresh_host =
            || NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);

        // 5a: AbsoluteCapExceeded on duplicate `[ID_2, ID_2]` (cap = 5 * 2^64, delta = 3 * 2^64 -> 6 * 2^64 > 5 * 2^64).
        let big_dup_delta = I256::from_u256(u256_from_be_limbs([0, 0, 3, 0]));
        ref_adp
            .configure_adapter(ADAPTER_A, vec![ID_1, ID_2, ID_2], U256::ZERO, big_dup_delta)
            .expect("ref abs dup");
        configure_vm_adapter(&mut view, ADAPTER_A, &[ID_1, ID_2, ID_2], big_dup_delta);
        let snap = kv.borrow().entries.clone();
        let snap_ports = ports.clone();
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_A,
                b"",
                U256::from_u64(10),
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::AbsoluteCapExceeded)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::from_u64(10),
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap);
        assert_eq!(ports, snap_ports);

        // 5b: RelativeCapExceeded at exact `max_rel + 1` on ID_2 (20% of INITIAL_FIRST_TOTAL_ASSETS).
        let rel_cap_id2 = caps::relative_cap(&ref_s, ID_2);
        let max_rel_id2 = INITIAL_FIRST_TOTAL_ASSETS
            .mul_div_down(rel_cap_id2, U256::WAD)
            .expect("max_rel_id2");
        let breach_rel = I256::from_u256(max_rel_id2.checked_add(U256::ONE).expect("max + 1"));
        ref_adp
            .configure_adapter(ADAPTER_A, vec![ID_1, ID_2], U256::ZERO, breach_rel)
            .expect("ref rel breach");
        configure_vm_adapter(&mut view, ADAPTER_A, &[ID_1, ID_2], breach_rel);
        let snap_rel = kv.borrow().entries.clone();
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_A,
                b"",
                U256::from_u64(10),
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::RelativeCapExceeded)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::from_u64(10),
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_rel);
        assert_eq!(ports, snap_ports);

        // 5c: RelativeCapAboveOne (direct storage injection `rel_cap = WAD + 1`).
        let over_wad = U256::WAD.checked_add(U256::ONE).expect("wad+1");
        ref_s.put(
            &map_key(caps::MODULE, "relative_cap", &ID_2),
            &over_wad.to_be_bytes(),
        );
        view.put(
            &map_key(caps::MODULE, "relative_cap", &ID_2),
            &over_wad.to_be_bytes(),
        );
        ref_adp
            .configure_adapter(ADAPTER_A, vec![ID_2], U256::ZERO, I256::from_i64(1))
            .expect("ref over wad");
        configure_vm_adapter(&mut view, ADAPTER_A, &[ID_2], I256::from_i64(1));
        let snap_ow = kv.borrow().entries.clone();
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::RelativeCapAboveOne)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_ow);
        assert_eq!(ports, snap_ports);

        // 5d: Per-iteration check on duplicate negative delta (`alloc=150, abs_cap=100, [ID_0, ID_0], -30`).
        ref_s.put(
            &map_key(caps::MODULE, "absolute_cap", &ID_0),
            &U256::from_u64(100).to_be_bytes(),
        );
        ref_s.put(
            &map_key(caps::MODULE, "allocation", &ID_0),
            &U256::from_u64(150).to_be_bytes(),
        );
        view.put(
            &map_key(caps::MODULE, "absolute_cap", &ID_0),
            &U256::from_u64(100).to_be_bytes(),
        );
        view.put(
            &map_key(caps::MODULE, "allocation", &ID_0),
            &U256::from_u64(150).to_be_bytes(),
        );
        ref_adp
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_0], U256::ZERO, I256::from_i64(-30))
            .expect("ref per-iter");
        configure_vm_adapter(&mut view, ADAPTER_A, &[ID_0, ID_0], I256::from_i64(-30));
        let snap_pi = kv.borrow().entries.clone();
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::AbsoluteCapExceeded)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_pi);
        assert_eq!(ports, snap_ports);
    }

    // Case 6: Signed delta underflow (`UserAbort`) and 256-bit overflow (`ErrorCode::Overflow` 207)
    //         plus duplicate-id zero-allocation on deallocate.
    {
        let (mut ref_s, _, mut ref_adp, ref_reg, kv, mut ports) = new_fixture();
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let fresh_host =
            || NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let snap_ports = ports.clone();

        // 6a: Negative delta underflow on allocate (`[ID_1, ID_0]` where |delta| > ID_0).
        let underflow_delta = I256::from_parts(
            true,
            INITIAL_ID0_ALLOC.checked_add(U256::ONE).expect("id0 + 1"),
        );
        ref_adp
            .configure_adapter(ADAPTER_A, vec![ID_1, ID_0], U256::ZERO, underflow_delta)
            .expect("ref unf");
        configure_vm_adapter(&mut view, ADAPTER_A, &[ID_1, ID_0], underflow_delta);
        let snap_a = kv.borrow().entries.clone();
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_a);
        assert_eq!(ports, snap_ports);

        // 6b: Duplicate-id deallocate where step 0 zeroes ID_0 and step 1 hits ZeroAllocation.
        let exact_zero = I256::from_parts(true, INITIAL_ID0_ALLOC);
        ref_adp
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_0], U256::ZERO, exact_zero)
            .expect("ref dup zero");
        configure_vm_adapter(&mut view, ADAPTER_A, &[ID_0, ID_0], exact_zero);
        let snap_dz = kv.borrow().entries.clone();
        assert_eq!(
            allocation::deallocate(
                &mut ref_s,
                &mut ref_adp,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::deallocate_selector(),
                SENTINEL_ADDR,
            ),
            Err(VaultError::ZeroAllocation)
        );
        assert_eq!(
            execute_staged_deallocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_dz);
        assert_eq!(ports, snap_ports);

        // 6c: Duplicate-id deallocate where step 1 underflows (`ArithmeticOverflow`).
        let over_half = I256::from_parts(
            true,
            INITIAL_ID0_ALLOC
                .checked_div(U256::from_u64(2))
                .expect("half")
                .checked_add(U256::from_u64(10))
                .expect("+10"),
        );
        ref_adp
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_0], U256::ZERO, over_half)
            .expect("ref dup unf");
        configure_vm_adapter(&mut view, ADAPTER_A, &[ID_0, ID_0], over_half);
        let snap_du = kv.borrow().entries.clone();
        assert_eq!(
            allocation::deallocate(
                &mut ref_s,
                &mut ref_adp,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::deallocate_selector(),
                SENTINEL_ADDR,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            execute_staged_deallocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_du);
        assert_eq!(ports, snap_ports);

        // 6d: 256-bit unsigned addition overflow (`U256::MAX - 5` + `+6`) traps `ErrorCode::Overflow` (207)
        //     on both allocate and deallocate, rolling back prior writes.
        let near_max = U256::MAX.checked_sub(U256::from_u64(5)).expect("max-5");
        ref_s.put(
            &map_key(caps::MODULE, "allocation", &ID_1),
            &near_max.to_be_bytes(),
        );
        view.put(
            &map_key(caps::MODULE, "allocation", &ID_1),
            &near_max.to_be_bytes(),
        );
        ref_adp
            .configure_adapter(ADAPTER_A, vec![ID_0, ID_1], U256::ZERO, I256::from_i64(6))
            .expect("ref ovf");
        configure_vm_adapter(&mut view, ADAPTER_A, &[ID_0, ID_1], I256::from_i64(6));
        let snap_ovf = kv.borrow().entries.clone();
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(kv.borrow().entries, snap_ovf);
        assert_eq!(ports, snap_ports);

        assert_eq!(
            allocation::deallocate(
                &mut ref_s,
                &mut ref_adp,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::deallocate_selector(),
                SENTINEL_ADDR,
            ),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            execute_staged_deallocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::Overflow)
        );
        assert_eq!(kv.borrow().entries, snap_ovf);
        assert_eq!(ports, snap_ports);

        // 6e: Corrupt adapter config sign byte (`delta_neg = 2`) aborts cleanly.
        let bad_sign = encode_adapter_config_raw(2, U256::ONE, &[ID_0]);
        view.put(&mock_adapter_config_key(ADAPTER_A), &bad_sign);
        let snap_bs = kv.borrow().entries.clone();
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_bs);
        assert_eq!(ports, snap_ports);
    }

    // Case 7: Corrupt Morpho storage slots (bad bool byte, bad address len, bad U256 len)
    //         fail closed (`UserAbort`), matching oracle `StorageFailure`.
    {
        let (mut ref_s, _, mut ref_adp, ref_reg, kv, mut ports) = new_fixture();
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let fresh_host =
            || NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let snap_ports = ports.clone();

        // Corrupt `is_adapter[ADAPTER_A] = [2]`.
        let k_is = map_key(adapter::MODULE, "is_adapter", &ADAPTER_A);
        ref_s.put(&k_is, &[2]);
        view.put(&k_is, &[2]);
        let snap = kv.borrow().entries.clone();
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap);
        assert_eq!(ports, snap_ports);

        // Restore bool; corrupt `adapter_registry` to 19 bytes.
        ref_s.put(&k_is, &[1]);
        view.put(&k_is, &[1]);
        let k_reg = scalar_key(adapter::MODULE, "adapter_registry");
        ref_s.put(&k_reg, &[0xEE; 19]);
        view.put(&k_reg, &[0xEE; 19]);
        let snap2 = kv.borrow().entries.clone();
        assert_eq!(
            allocation::allocate(
                &mut ref_s,
                &mut ref_adp,
                &ref_reg,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::allocate_selector(),
                ALLOCATOR_ADDR,
            ),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            execute_staged_allocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap2);

        // Restore registry; corrupt `caps::allocation[ID_0]` to 31 bytes.
        ref_s.put(&k_reg, &REGISTRY_ADDR);
        view.put(&k_reg, &REGISTRY_ADDR);
        let k_alloc = map_key(caps::MODULE, "allocation", &ID_0);
        ref_s.put(&k_alloc, &[0xFF; 31]);
        view.put(&k_alloc, &[0xFF; 31]);
        let snap3 = kv.borrow().entries.clone();
        assert_eq!(
            allocation::deallocate(
                &mut ref_s,
                &mut ref_adp,
                ADAPTER_A,
                b"",
                U256::ZERO,
                allocation::deallocate_selector(),
                SENTINEL_ADDR,
            ),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            execute_staged_deallocate_u256(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                ADAPTER_A,
                U256::ZERO,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap3);
        assert_eq!(ports, snap_ports);
    }

    // Case 8: OutOfGas, host asset-port transfer failure, host storage-commit failure,
    //         and view-mode `ReadOnlyMode` (503) enforcement.
    {
        let (_, _, _, _, kv, mut ports) = new_fixture();
        let snap_entries = kv.borrow().entries.clone();
        let snap_ports = ports.clone();

        // 8a: Tight OutOfGas budget (including exact cold - 1 boundary) rolls back completely.
        for budget in [50_000, PINNED_ALLOCATE_COLD_GAS - 1] {
            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            assert_eq!(
                execute_staged_allocate_u256(
                    &slice.bytecode,
                    &mut host,
                    &mut ports,
                    ADAPTER_A,
                    ALLOCATE_ASSETS,
                    budget,
                ),
                Err(ErrorCode::OutOfGas)
            );
            assert_eq!(kv.borrow().entries, snap_entries);
            assert_eq!(ports, snap_ports);
            assert!(kv.borrow().logs.is_empty());
        }
        {
            let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
            configure_vm_adapter(
                &mut view,
                ADAPTER_A,
                &[ID_0, ID_1],
                I256::from_parts(true, DEALLOCATE_ASSETS),
            );
            let snap_d = kv.borrow().entries.clone();
            for budget in [120_000, PINNED_DEALLOCATE_COLD_GAS - 1] {
                let mut host =
                    NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
                assert_eq!(
                    execute_staged_deallocate_u256(
                        &slice.bytecode,
                        &mut host,
                        &mut ports,
                        ADAPTER_A,
                        DEALLOCATE_ASSETS,
                        budget,
                    ),
                    Err(ErrorCode::OutOfGas)
                );
                assert_eq!(kv.borrow().entries, snap_d);
                assert_eq!(ports, snap_ports);
            }
            // Restore allocate config.
            configure_vm_adapter(
                &mut view,
                ADAPTER_A,
                &[ID_0, ID_1],
                I256::from_u256(ALLOCATE_ASSETS),
            );
        }

        // 8b: Asset-port failure on allocate (vault insufficient balance) discards VM writes & logs.
        {
            let mut dry_ports = HostAllocationPorts::new(MemoryAssetPort::new(ASSET_DECIMALS));
            dry_ports
                .asset
                .mint(VAULT_ADDR, U256::from_u64(10))
                .expect("tiny vault");
            let dry_snap = dry_ports.clone();
            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            assert_eq!(
                execute_staged_allocate_u256(
                    &slice.bytecode,
                    &mut host,
                    &mut dry_ports,
                    ADAPTER_A,
                    ALLOCATE_ASSETS,
                    VM_GAS_BUDGET,
                ),
                Err(ErrorCode::HostError)
            );
            assert_eq!(kv.borrow().entries, snap_entries);
            assert_eq!(dry_ports, dry_snap);
            assert!(kv.borrow().logs.is_empty());
        }

        // 8c: Asset-port failure on deallocate (insufficient allowance) discards VM writes & logs.
        {
            let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
            configure_vm_adapter(
                &mut view,
                ADAPTER_A,
                &[ID_0, ID_1],
                I256::from_parts(true, DEALLOCATE_ASSETS),
            );
            let snap_d = kv.borrow().entries.clone();
            let mut low_allow_ports = ports.clone();
            low_allow_ports
                .asset
                .set_allowance(ADAPTER_A, VAULT_ADDR, U256::from_u64(50));
            let low_snap = low_allow_ports.clone();
            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            assert_eq!(
                execute_staged_deallocate_u256(
                    &slice.bytecode,
                    &mut host,
                    &mut low_allow_ports,
                    ADAPTER_A,
                    DEALLOCATE_ASSETS,
                    VM_GAS_BUDGET,
                ),
                Err(ErrorCode::HostError)
            );
            assert_eq!(kv.borrow().entries, snap_d);
            assert_eq!(low_allow_ports, low_snap);
            assert!(kv.borrow().logs.is_empty());
            configure_vm_adapter(
                &mut view,
                ADAPTER_A,
                &[ID_0, ID_1],
                I256::from_u256(ALLOCATE_ASSETS),
            );
        }

        // 8d: Storage commit failure (`StorageFault`) after BOTH VM and asset port succeed
        //     rolls back asset balances, finite allowances, adapter mirror, KV, and logs.
        {
            kv.borrow_mut().fail_storage_writes = true;
            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            assert_eq!(
                execute_staged_allocate_u256(
                    &slice.bytecode,
                    &mut host,
                    &mut ports,
                    ADAPTER_A,
                    ALLOCATE_ASSETS,
                    VM_GAS_BUDGET,
                ),
                Err(ErrorCode::StorageFault)
            );
            kv.borrow_mut().fail_storage_writes = false;
            assert_eq!(kv.borrow().entries, snap_entries);
            assert_eq!(ports, snap_ports);
            assert!(kv.borrow().logs.is_empty());

            let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
            configure_vm_adapter(
                &mut view,
                ADAPTER_A,
                &[ID_0, ID_1],
                I256::from_parts(true, DEALLOCATE_ASSETS),
            );
            let snap_d = kv.borrow().entries.clone();
            kv.borrow_mut().fail_storage_writes = true;
            let mut host_d =
                NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            assert_eq!(
                execute_staged_deallocate_u256(
                    &slice.bytecode,
                    &mut host_d,
                    &mut ports,
                    ADAPTER_A,
                    DEALLOCATE_ASSETS,
                    VM_GAS_BUDGET,
                ),
                Err(ErrorCode::StorageFault)
            );
            kv.borrow_mut().fail_storage_writes = false;
            assert_eq!(kv.borrow().entries, snap_d);
            assert_eq!(ports, snap_ports);
            assert!(kv.borrow().logs.is_empty());
        }

        // 8e: View-mode enforcement: `c_warmup_view` succeeds under `view_mode = true`,
        //     while `a_allocate` and `b_deallocate` trap `ErrorCode::ReadOnlyMode` (503).
        {
            let mut view_host =
                NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
            let (warm_out, _) = run_vm_raw_entry(
                &slice.bytecode,
                &mut view_host,
                FN_WARMUP_VIEW_IDX,
                &encode_call_input(ADAPTER_A, ALLOCATE_ASSETS),
                VM_GAS_BUDGET,
            )
            .expect("warmup view succeeds in view_mode=true");
            assert_eq!(
                warm_out.as_slice(),
                &INITIAL_FIRST_TOTAL_ASSETS.to_be_bytes()
            );

            let mut ro_alloc_host =
                NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
            assert_eq!(
                run_vm_raw_entry(
                    &slice.bytecode,
                    &mut ro_alloc_host,
                    FN_ALLOCATE_IDX,
                    &encode_call_input(ADAPTER_A, ALLOCATE_ASSETS),
                    VM_GAS_BUDGET,
                ),
                Err(ErrorCode::ReadOnlyMode)
            );

            let mut ro_dealloc_host =
                NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
            assert_eq!(
                run_vm_raw_entry(
                    &slice.bytecode,
                    &mut ro_dealloc_host,
                    FN_DEALLOCATE_IDX,
                    &encode_call_input(ADAPTER_A, DEALLOCATE_ASSETS),
                    VM_GAS_BUDGET,
                ),
                Err(ErrorCode::ReadOnlyMode)
            );
        }
    }
}

#[path = "support/morpho_install.rs"]
mod morpho_install;

pub(crate) fn fixture() -> (Vec<u8>, usize) {
    (build_lowered_morpho_allocation_slice().bytecode, 3)
}

#[test]
fn independent_state_install_and_reload() {
    let (code, exports) = fixture();
    let manifest = morpho_install::manifest_for(&code, exports)
        .encode()
        .unwrap();
    morpho_install::round_trip(&code, &manifest, exports);
}
